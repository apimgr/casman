package i2p

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestI2PBase64UsesSAMAlphabet(t *testing.T) {
	const standard = "+P//"
	encoded := strings.ReplaceAll(strings.ReplaceAll(standard, "+", "-"), "/", "~")
	decoded, err := i2pBase64.DecodeString(encoded)
	if err != nil {
		t.Fatalf("DecodeString(%q): %v", encoded, err)
	}
	if got := base64.StdEncoding.EncodeToString(decoded); got != standard {
		t.Fatalf("round trip = %q, want %q", got, standard)
	}
}

func TestDestinationUsesCertificateLength(t *testing.T) {
	raw := make([]byte, 391)
	raw[386] = 4
	priv := i2pBase64.EncodeToString(raw)
	got, err := destination(priv)
	if err != nil {
		t.Fatalf("destination: %v", err)
	}
	if len(got) != 391 {
		t.Fatalf("destination length = %d, want 391", len(got))
	}
	raw[386] = 5
	if _, err := destination(i2pBase64.EncodeToString(raw)); err == nil {
		t.Fatal("destination accepted a truncated certificate")
	}
}

func TestAddressMatchesKnownVector(t *testing.T) {
	destination := make([]byte, 391)
	destination[386] = 4
	got := address(destination)
	const want = "2gqojishy4iphofa32eliw6kouz3g7myvxlshvq5vb6m3u24hxvq.b32.i2p"
	if got != want {
		t.Fatalf("address = %q, want %q", got, want)
	}
}

func TestRenderConfigDisablesUnusedI2PDServices(t *testing.T) {
	got := renderConfig(7657, "/var/log/casman/i2pd.log", "/usr/share/i2pd/certificates")
	for _, want := range []string{"notransit = true", "floodfill = false", "certsdir = /usr/share/i2pd/certificates", "port = 7657", "[sam]\nenabled = true", "[httpproxy]\nenabled = false", "[socksproxy]\nenabled = false", "[bob]\nenabled = false", "[i2cp]\nenabled = false", "[i2pcontrol]\nenabled = false", "[upnp]\nenabled = false"} {
		if !strings.Contains(got, want) {
			t.Errorf("generated i2pd config is missing %q", want)
		}
	}
}

func TestFindCertificatesDirUsesFirstExistingDirectory(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "first")
	second := filepath.Join(root, "second")
	if err := os.Mkdir(second, 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := findCertificatesDir([]string{first, second})
	if err != nil {
		t.Fatalf("findCertificatesDir: %v", err)
	}
	if got != second {
		t.Fatalf("certificate directory = %q, want %q", got, second)
	}
	if _, err := findCertificatesDir([]string{first}); err == nil {
		t.Fatal("findCertificatesDir succeeded without an existing directory")
	}
}

func TestStatusMappingAndDisabledInvariants(t *testing.T) {
	for _, tc := range []struct {
		state, provider, status string
		active, running         bool
	}{
		{"disabled", "none", "disabled", false, false},
		{"no_provider", "none", "disabled", false, false},
		{"starting", "none", "starting", true, false},
		{"starting", "i2pd", "starting", true, false},
		{"building", "sam", "starting", true, false},
		{"running", "i2pd", "healthy", true, true},
		{"error", "sam", "unavailable", true, false},
	} {
		m := &Manager{cfg: Config{Enabled: true}, state: tc.state, provider: tc.provider, hostname: "example.b32.i2p"}
		got := m.Info()
		if got.State != tc.state || got.Status != tc.status || got.Enabled != tc.active || got.Running != tc.running {
			t.Errorf("Info(%s) = %+v", tc.state, got)
		}
		if got.Running != (got.Status == "healthy") {
			t.Errorf("running/status invariant failed for %s", tc.state)
		}
		if !got.Enabled && (got.Running || got.Status != "disabled" || got.Hostname != "" || got.Provider != "none") {
			t.Errorf("disabled invariant failed: %+v", got)
		}
	}
	m := &Manager{cfg: Config{Enabled: false}, state: "running", provider: "i2pd", hostname: "secret.b32.i2p"}
	if got := m.Info(); got.Enabled || got.Running || got.Status != "disabled" || got.Hostname != "" {
		t.Errorf("disabled config leaked active state: %+v", got)
	}
}

func TestProviderResolutionKeepsStartingUntilProbeCompletes(t *testing.T) {
	m := &Manager{cfg: Config{Enabled: true}, state: "starting", provider: "none"}
	if got := m.Info(); got.State != "starting" || got.Status != "starting" || !got.Enabled || got.Provider != "none" {
		t.Fatalf("unresolved provider state = %+v", got)
	}
	m.providerResolved = true
	if got := m.Info(); got.State != "no_provider" || got.Status != "disabled" || got.Enabled || got.Provider != "none" {
		t.Fatalf("resolved missing-provider state = %+v", got)
	}
}

func TestHealthCheckRequestsRetryOnlyWhenManagerIsWaiting(t *testing.T) {
	manager := New(Config{Enabled: true})
	if err := manager.HealthCheck(context.Background()); err != nil {
		t.Fatalf("HealthCheck before recovery wait: %v", err)
	}
	select {
	case <-manager.healthCheck:
		t.Fatal("health check queued a retry while manager was not waiting")
	default:
	}

	manager.mu.Lock()
	manager.waitingForHealth = true
	manager.mu.Unlock()
	if err := manager.HealthCheck(context.Background()); err != nil {
		t.Fatalf("HealthCheck while waiting: %v", err)
	}
	select {
	case <-manager.healthCheck:
	default:
		t.Fatal("health check did not queue provider retry")
	}
}

func TestSAMPortRetryScheduleStopsAfterThreeRetries(t *testing.T) {
	want := []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second}
	for retry, delay := range want {
		got, ok := samPortRetryDelay(retry)
		if !ok || got != delay {
			t.Errorf("retry %d = (%s, %t), want (%s, true)", retry, got, ok, delay)
		}
	}
	if delay, ok := samPortRetryDelay(len(want)); ok || delay != 0 {
		t.Fatalf("retry after schedule = (%s, %t), want (0, false)", delay, ok)
	}
}

func TestI2PDProcessArgsRequireExactBinaryAndConfigArguments(t *testing.T) {
	binary := "/usr/local/bin/i2pd"
	conf := "/var/lib/casman/i2p/i2pd.conf"
	if !matchesI2PDArgs([]string{binary, "--conf", conf, "--datadir", "/data/i2p"}, binary, conf) {
		t.Fatal("exact i2pd argv was rejected")
	}
	for _, args := range [][]string{
		{binary + "-other", "--conf", conf},
		{binary, "--config", conf},
		{binary, "--conf", conf + "-backup"},
		{binary, "--conf", "/var/lib/casman/i2p/i2pd.conf.evil"},
	} {
		if matchesI2PDArgs(args, binary, conf) {
			t.Errorf("accepted non-matching i2pd argv %#v", args)
		}
	}
}

func TestI2PBackendUsesReservedPortRange(t *testing.T) {
	listener, err := listenBackend()
	if err != nil {
		t.Fatalf("listenBackend: %v", err)
	}
	defer func() { _ = listener.Close() }()
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !address.IP.IsLoopback() || address.Port < 64000 || address.Port > 64999 {
		t.Fatalf("backend listener address = %v, want loopback port 64000-64999", listener.Addr())
	}
}

func TestPIDFileIsPreparedPrivateBeforeProviderStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "i2pd.pid")
	if err := preparePIDFile(path); err != nil {
		t.Fatalf("preparePIDFile: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat prepared PID file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("prepared PID file mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestPersistedDestinationIsReusedAfterManagerRecreation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "site-keys.dat")
	raw := make([]byte, 391)
	raw[386] = 4
	priv := i2pBase64.EncodeToString(raw)
	if err := writePrivate(path, []byte(priv+"\n")); err != nil {
		t.Fatal(err)
	}
	firstManager := New(DefaultConfig())
	restartedManager := New(DefaultConfig())
	one, err := loadKeyOrGenerate(context.Background(), nil, nil, path, firstManager.cfg.SignatureType)
	if err != nil {
		t.Fatalf("first manager load: %v", err)
	}
	two, err := loadKeyOrGenerate(context.Background(), nil, nil, path, restartedManager.cfg.SignatureType)
	if err != nil {
		t.Fatalf("restarted manager load: %v", err)
	}
	if one != two || address(mustDestination(t, one)) != address(mustDestination(t, two)) {
		t.Fatal("persisted I2P destination changed after manager recreation")
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(stored) != priv {
		t.Fatal("persisted destination key was not normalized to the bare PRIV value")
	}
}

func mustDestination(t *testing.T, priv string) []byte {
	t.Helper()
	dest, err := destination(priv)
	if err != nil {
		t.Fatal(err)
	}
	return dest
}

func TestValidateConfigRanges(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ConfigDir, cfg.DataDir, cfg.LogDir = "/config", "/data", "/logs"
	if cfg.SAMAddress != "" {
		t.Fatalf("default SAM address = %q, want empty", cfg.SAMAddress)
	}
	if err := validateConfig(cfg); err != nil {
		t.Fatalf("default config: %v", err)
	}
	cfg.SAMAddress = "not-a-host-port"
	if err := validateConfig(cfg); err == nil {
		t.Fatal("accepted invalid optional SAM address")
	}
	cfg = DefaultConfig()
	cfg.ConfigDir, cfg.DataDir, cfg.LogDir = "/config", "/data", "/logs"
	cfg.InboundLength = 8
	if err := validateConfig(cfg); err == nil {
		t.Fatal("accepted inbound length above 7")
	}
	cfg = DefaultConfig()
	cfg.ConfigDir, cfg.DataDir, cfg.LogDir = "/config", "/data", "/logs"
	cfg.BootstrapTimeout = 601 * time.Second
	if err := validateConfig(cfg); err == nil {
		t.Fatal("accepted bootstrap timeout above 600 seconds")
	}
}

func TestCorruptDestinationKeyIsNeverRegenerated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "site-keys.dat")
	corrupt := []byte("not-a-SAM-private-key\n")
	if err := os.WriteFile(path, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKeyOrGenerate(context.Background(), nil, nil, path, 7); err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("corrupt key error = %v, want path-qualified error", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(corrupt) {
		t.Fatal("corrupt destination key was replaced")
	}
}

func TestOpenEepsitePersistsKeyAndUsesSecondSilentForwardSocket(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	dataDir := t.TempDir()
	keyDir := filepath.Join(dataDir, "i2p", "site")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(keyDir, "site-keys.dat")
	raw := make([]byte, 391)
	raw[386] = 4
	priv := i2pBase64.EncodeToString(raw)
	manager := New(DefaultConfig())
	manager.cfg.ConfigDir = t.TempDir()
	manager.cfg.DataDir = dataDir
	manager.cfg.LogDir = t.TempDir()
	manager.cfg.BootstrapTimeout = 60 * time.Second
	manager.listener, err = listenBackend()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = manager.listener.Close() }()

	serverErr := make(chan error, 1)
	go func() {
		control, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer func() { _ = control.Close() }()
		controlReader := bufio.NewReader(control)
		if err := expectSAMCommand(controlReader, "HELLO VERSION MIN=3.1 MAX=3.3"); err != nil {
			serverErr <- err
			return
		}
		_, _ = control.Write([]byte("HELLO REPLY RESULT=OK VERSION=3.3\n"))
		if err := expectSAMCommand(controlReader, "DEST GENERATE SIGNATURE_TYPE=7"); err != nil {
			serverErr <- err
			return
		}
		_, _ = fmt.Fprintf(control, "DEST REPLY PUB=unused PRIV=%s\n", priv)
		first, err := controlReader.ReadString('\n')
		if err != nil {
			serverErr <- err
			return
		}
		if !strings.HasPrefix(first, "SESSION CREATE STYLE=STREAM ID=site-") {
			serverErr <- fmt.Errorf("unexpected initial session command %q", first)
			return
		}
		persisted, err := os.ReadFile(keyPath)
		if err != nil || string(persisted) != priv {
			serverErr <- fmt.Errorf("destination key was not persisted exactly before SESSION CREATE: %v", err)
			return
		}
		_, _ = control.Write([]byte("SESSION STATUS RESULT=DUPLICATED_ID\n"))
		second, err := controlReader.ReadString('\n')
		if err != nil {
			serverErr <- err
			return
		}
		if strings.TrimSpace(first) == strings.TrimSpace(second) {
			serverErr <- fmt.Errorf("duplicate session ID was retried unchanged")
			return
		}
		idField := ""
		for _, field := range strings.Fields(second) {
			if strings.HasPrefix(field, "ID=") {
				idField = strings.TrimPrefix(field, "ID=")
			}
		}
		if idField == "" {
			serverErr <- fmt.Errorf("retried session command has no ID")
			return
		}
		time.Sleep(75 * time.Millisecond)
		_, _ = control.Write([]byte("SESSION STATUS RESULT=OK\n"))

		forward, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer func() { _ = forward.Close() }()
		forwardReader := bufio.NewReader(forward)
		if err := expectSAMCommand(forwardReader, "HELLO VERSION MIN=3.1 MAX=3.3"); err != nil {
			serverErr <- err
			return
		}
		_, _ = forward.Write([]byte("HELLO REPLY RESULT=OK VERSION=3.3\n"))
		command, err := forwardReader.ReadString('\n')
		if err != nil {
			serverErr <- err
			return
		}
		if !strings.Contains(command, "STREAM FORWARD ID="+idField) || !strings.Contains(command, fmt.Sprintf("PORT=%d", manager.backendPort())) || !strings.Contains(command, " SILENT=true") || !strings.Contains(command, " HOST=127.0.0.1") {
			serverErr <- fmt.Errorf("invalid forward command %q", command)
			return
		}
		_, _ = forward.Write([]byte("STREAM STATUS RESULT=OK\n"))
		serverErr <- nil
	}()

	started := time.Now()
	gotAddress, control, forward, reader, forwardReader, err := manager.openEepsite(context.Background(), listener.Addr().String(), keyPath)
	if err != nil {
		t.Fatalf("openEepsite: %v", err)
	}
	defer func() { _ = control.Close() }()
	defer func() { _ = forward.Close() }()
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed < 75*time.Millisecond {
		t.Fatalf("SESSION CREATE returned before the simulated bootstrap completed: %s", elapsed)
	}
	if want := address(raw); gotAddress != want {
		t.Fatalf("address = %q, want %q", gotAddress, want)
	}
	if reader == nil || forwardReader == nil {
		t.Fatal("SAM stream reader is nil")
	}
	stored, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read destination key: %v", err)
	}
	if string(stored) != priv {
		t.Fatal("destination key was not persisted before the session was created")
	}
	hostnamePath := filepath.Join(keyDir, "hostname")
	hostname, err := os.ReadFile(hostnamePath)
	if err != nil {
		t.Fatalf("read public hostname: %v", err)
	}
	if string(hostname) != gotAddress+"\n" {
		t.Fatalf("persisted hostname = %q, want %q", hostname, gotAddress+"\n")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(hostnamePath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Fatalf("public hostname mode = %04o, want 0644", info.Mode().Perm())
		}
	}
	if got := manager.backendPort(); got == 0 || got == listener.Addr().(*net.TCPAddr).Port {
		t.Fatalf("invalid backend port %d", got)
	}
}

func TestSAMInvalidKeyDoesNotRegeneratePersistedDestination(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	keyDir := t.TempDir()
	keyPath := filepath.Join(keyDir, "site-keys.dat")
	raw := make([]byte, 391)
	raw[386] = 4
	priv := i2pBase64.EncodeToString(raw)
	if err := writePrivate(keyPath, []byte(priv+"\n")); err != nil {
		t.Fatal(err)
	}
	manager := New(DefaultConfig())
	manager.cfg.DataDir = keyDir
	manager.listener, err = listenBackend()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = manager.listener.Close() }()
	serverErr := make(chan error, 1)
	go func() {
		control, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer func() { _ = control.Close() }()
		reader := bufio.NewReader(control)
		if err := expectSAMCommand(reader, "HELLO VERSION MIN=3.1 MAX=3.3"); err != nil {
			serverErr <- err
			return
		}
		_, _ = control.Write([]byte("HELLO REPLY RESULT=OK VERSION=3.3\n"))
		command, err := reader.ReadString('\n')
		if err != nil {
			serverErr <- err
			return
		}
		if !strings.HasPrefix(command, "SESSION CREATE ") || !strings.Contains(command, "DESTINATION="+priv) {
			serverErr <- fmt.Errorf("unexpected command before INVALID_KEY: %q", command)
			return
		}
		_, _ = control.Write([]byte("SESSION STATUS RESULT=INVALID_KEY\n"))
		serverErr <- nil
	}()

	_, _, _, _, _, err = manager.openEepsite(context.Background(), listener.Addr().String(), keyPath)
	if !errors.Is(err, errInvalidDestinationKey) {
		t.Fatalf("openEepsite error = %v, want INVALID_KEY", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(stored) != priv {
		t.Fatal("SAM INVALID_KEY changed the persisted destination key")
	}
}

func expectSAMCommand(reader *bufio.Reader, expected string) error {
	got, err := reader.ReadString('\n')
	if err != nil {
		return err
	}
	if strings.TrimSpace(got) != expected {
		return fmt.Errorf("SAM command = %q, want %q", strings.TrimSpace(got), expected)
	}
	return nil
}

func TestI2PBackendMarksRequestAndStripsUntrustedHeaders(t *testing.T) {
	var received *http.Request
	handler := stripI2PHeaders(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		received = r
	}))
	request := httptest.NewRequest(http.MethodGet, "http://example.b32.i2p/", nil)
	request.Header.Set("X-I2P-Client", "forged")
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if received == nil || !IsI2PRequest(received) {
		t.Fatal("backend request did not receive the trusted I2P marker")
	}
	if received.Header.Get("X-I2P-Client") != "" {
		t.Fatal("untrusted X-I2P-* header was not stripped")
	}
}
