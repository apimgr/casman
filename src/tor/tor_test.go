package tor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cretz/bine/control"
	"github.com/pires/go-proxyproto"
)

func TestTorNetworkStatusTracksControlEvents(t *testing.T) {
	service := New(DefaultConfig())
	service.updateBootstrapProgress("NOTICE BOOTSTRAP PROGRESS=37 TAG=loading")
	if progress, established := service.NetworkStatus(); progress != 37 || established {
		t.Fatalf("bootstrap status = %d/%v, want 37/false", progress, established)
	}
	service.updateStatusClientEvent(control.ParseStatusEvent(control.EventCodeStatusClient, "NOTICE CIRCUIT_ESTABLISHED"))
	if progress, established := service.NetworkStatus(); progress != 37 || !established {
		t.Fatalf("circuit status = %d/%v, want 37/true", progress, established)
	}
	service.updateStatusClientEvent(control.ParseStatusEvent(control.EventCodeStatusClient, "WARN CIRCUIT_NOT_ESTABLISHED REASON=DIR_ALL_UNREACHABLE"))
	if progress, established := service.NetworkStatus(); progress != 37 || established {
		t.Fatalf("lost circuit status = %d/%v, want 37/false", progress, established)
	}
	service.updateBootstrapProgress("NOTICE BOOTSTRAP PROGRESS=101 TAG=invalid")
	if progress, _ := service.NetworkStatus(); progress != 37 {
		t.Fatalf("invalid bootstrap progress changed state to %d", progress)
	}
}

func TestDefaultConfig(t *testing.T) {
	c := DefaultConfig()
	if c.VirtualPort != 80 {
		t.Errorf("VirtualPort = %d, want 80", c.VirtualPort)
	}
	if c.BootstrapTimeout != 3*time.Minute {
		t.Errorf("BootstrapTimeout = %v", c.BootstrapTimeout)
	}
	if c.StartupTimeout != 60*time.Second {
		t.Errorf("StartupTimeout = %v", c.StartupTimeout)
	}
	if !c.SafeLogging {
		t.Error("SafeLogging should default true per AI.md PART 31.1")
	}
	if c.MaxCircuits != 32 || c.NumIntroPoints != 3 || c.MaxStreamsPerCircuit != 100 {
		t.Error("Tor performance defaults do not match AI.md")
	}
}

func TestNewAppliesDefaults(t *testing.T) {
	s := New(Config{})
	if s.cfg.VirtualPort != 80 || s.cfg.BootstrapTimeout == 0 || s.cfg.StartupTimeout == 0 {
		t.Errorf("required defaults were not applied: %+v", s.cfg)
	}
}

func TestTorRestartBackoffsAreBounded(t *testing.T) {
	want := [...]time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second}
	if len(torRestartBackoffs) != len(want) {
		t.Fatalf("restart attempts = %d, want %d", len(torRestartBackoffs), len(want))
	}
	for index, delay := range want {
		if torRestartBackoffs[index] != delay {
			t.Errorf("restart backoff %d = %s, want %s", index+1, torRestartBackoffs[index], delay)
		}
	}
}

func TestStartupRecoveryRetriesEachFailureOnce(t *testing.T) {
	service := New(Config{})
	service.mu.Lock()
	if !service.claimStartupRecoveryLocked(torAuthRecovery) {
		t.Fatal("first authentication recovery was rejected")
	}
	if service.claimStartupRecoveryLocked(torAuthRecovery) {
		t.Fatal("authentication recovery was allowed more than once")
	}
	if !service.claimStartupRecoveryLocked(torLockRecovery) {
		t.Fatal("first data-directory lock recovery was rejected")
	}
	if service.claimStartupRecoveryLocked(torLockRecovery) {
		t.Fatal("data-directory lock recovery was allowed more than once")
	}
	service.mu.Unlock()
}

func TestTorStartupRecoveryFailureDetection(t *testing.T) {
	for _, test := range []struct {
		name string
		text string
		want bool
	}{
		{name: "authentication response", text: "515 Authentication failed: Cookie authentication failed", want: true},
		{name: "unrelated control error", text: "515 Unrecognized command", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := isTorAuthenticationFailure(errors.New(test.text)); got != test.want {
				t.Fatalf("authentication failure detection = %v, want %v", got, test.want)
			}
		})
	}
	for _, test := range []struct {
		name string
		text string
		want bool
	}{
		{name: "cannot bind", text: "Could not bind to 127.0.0.1", want: true},
		{name: "already running", text: "Tor is already running", want: true},
		{name: "ordinary startup failure", text: "permission denied", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := isTorDataDirectoryLock(test.text); got != test.want {
				t.Fatalf("data-directory lock detection = %v, want %v", got, test.want)
			}
		})
	}
}

func TestAuthenticationRecoveryRemovesOnlyTorControlCookie(t *testing.T) {
	dataDir := t.TempDir()
	cookiePath := filepath.Join(dataDir, "control_auth_cookie")
	otherPath := filepath.Join(dataDir, "other")
	if err := os.WriteFile(cookiePath, []byte("stale cookie"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherPath, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeTorAuthCookie(dataDir); err != nil {
		t.Fatalf("remove Tor cookie: %v", err)
	}
	if _, err := os.Stat(cookiePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Tor cookie still exists or stat failed unexpectedly: %v", err)
	}
	if data, err := os.ReadFile(otherPath); err != nil || string(data) != "keep" {
		t.Fatalf("unrelated file changed: data=%q err=%v", data, err)
	}
}

func TestDataDirectoryRecoveryRefusesUnverifiedPID(t *testing.T) {
	dataDir := t.TempDir()
	pidFile := filepath.Join(dataDir, "tor.pid")
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	owned, err := terminateRecordedTor(pidFile, filepath.Join(dataDir, "tor"), filepath.Join(dataDir, "torrc"), os.Getpid()+1)
	if err != nil {
		t.Fatalf("terminateRecordedTor returned an error for an unverified PID: %v", err)
	}
	if owned {
		t.Fatal("the test process was accepted as an app-owned Tor process")
	}
}

func TestTorProcessIdentityRequiresConfiguredTorrc(t *testing.T) {
	binary := filepath.Join(string(filepath.Separator), "usr", "bin", "tor")
	torrc := filepath.Join(string(filepath.Separator), "etc", "casman", "tor", "torrc")
	if !torCommandUsesConfig([]string{binary, "--defaults-torrc", os.DevNull, "-f", torrc}, torrc) {
		t.Fatal("the application Tor command was not recognized")
	}
	if torCommandUsesConfig([]string{binary, "-f", filepath.Join(string(filepath.Separator), "etc", "tor", "torrc")}, torrc) {
		t.Fatal("a different Tor configuration was accepted")
	}
	if got := splitWindowsCommandLine(`"C:\Program Files\Tor\tor.exe" -f "C:\ProgramData\casman\tor\torrc"`); len(got) != 3 || got[0] != `C:\Program Files\Tor\tor.exe` || got[2] != `C:\ProgramData\casman\tor\torrc` {
		t.Fatalf("Windows command-line arguments = %#v", got)
	}
}

func TestOnionAddressIsLoggedOncePerValue(t *testing.T) {
	service := New(Config{})
	if service.setOnionAddress("") {
		t.Fatal("empty onion address requested a log")
	}
	if !service.setOnionAddress("first.onion") {
		t.Fatal("first onion address was not marked for logging")
	}
	if service.setOnionAddress("first.onion") {
		t.Fatal("unchanged onion address was marked for duplicate logging")
	}
	if !service.setOnionAddress("second.onion") {
		t.Fatal("new onion address was not marked for logging")
	}
}

func TestOnionAddressChangeCallbackOmitsInitialAndUnchangedValues(t *testing.T) {
	var changes [][2]string
	service := New(Config{OnionAddressChanged: func(oldAddress, newAddress string) {
		changes = append(changes, [2]string{oldAddress, newAddress})
	}})
	service.setOnionAddress("first.onion")
	service.setOnionAddress("first.onion")
	service.setOnionAddress("second.onion")
	if len(changes) != 1 || changes[0] != [2]string{"first.onion", "second.onion"} {
		t.Fatalf("onion address callbacks = %#v, want only the actual regeneration", changes)
	}
}

func TestStartWithoutBinaryIsDisabledNoOp(t *testing.T) {
	if DetectBinary() != "" {
		t.Skip("Tor is installed; missing-binary path cannot be exercised")
	}
	s := New(Config{})
	t.Setenv("PATH", t.TempDir())
	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start without Tor should be a successful no-op: %v", err)
	}
	if s.IsRunning() || s.Status() != "disabled" || s.OnionAddress() != "" || s.BackendListener() != nil {
		t.Fatal("Tor should remain disabled without binary")
	}
}

func TestAvailableFalseForMissingBinary(t *testing.T) {
	s := New(Config{Binary: filepath.Join(t.TempDir(), "missing-tor")})
	if s.Available() {
		t.Error("missing configured Tor binary must report unavailable")
	}
}

func TestHealthCheckQueuesRestartWithoutWaitingForFailure(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "tor")
	if err := os.WriteFile(binary, []byte("not an executable"), 0o600); err != nil {
		t.Fatal(err)
	}
	service := New(Config{Binary: binary, ConfigDir: filepath.Join(dir, "config"), DataDir: filepath.Join(dir, "data")})
	service.mu.Lock()
	service.status = "unavailable"
	service.mu.Unlock()

	if err := service.HealthCheck(context.Background()); err != nil {
		t.Fatalf("HealthCheck returned restart result instead of queueing it: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		service.mu.RLock()
		requested := service.restartRequested
		status := service.status
		service.mu.RUnlock()
		if !requested && status == "unavailable" {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("asynchronous restart did not settle back to unavailable")
}

func TestNilReceivers(t *testing.T) {
	var s *Service
	if s.Available() || s.IsRunning() || s.OnionAddress() != "" || s.Status() != "disabled" {
		t.Error("nil service must report disabled state")
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Errorf("Stop on nil service should be safe: %v", err)
	}
}

func TestStopTorClosesUnresponsiveControlConnectionPromptly(t *testing.T) {
	controlClient, controlPeer := net.Pipe()
	t.Cleanup(func() {
		if err := controlPeer.Close(); err != nil {
			t.Errorf("close peer socket: %v", err)
		}
	})

	started := time.Now()
	if err := stopTor(context.Background(), nil, controlClient, nil); err != nil {
		t.Fatalf("stopTor: %v", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("stopTor took %s to close a stalled control socket", elapsed)
	}
	if _, err := controlPeer.Write([]byte("reply\n")); err == nil {
		t.Fatal("control socket remained open after stopTor")
	}
}

func TestOutboundRequiresRunningTor(t *testing.T) {
	s := New(DefaultConfig())
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := s.Dial(ctx, "tcp", "example.com:80"); err == nil {
		t.Error("Dial must require a running Tor SOCKS listener")
	}
	if _, err := s.HTTPTransport(); err == nil {
		t.Error("HTTPTransport must require a running Tor SOCKS listener")
	}
	if _, err := s.HTTPClient(0); err == nil {
		t.Error("HTTPClient must require a running Tor SOCKS listener")
	}
}

func TestSetLocalPortCompatibility(t *testing.T) {
	s := New(DefaultConfig())
	s.SetLocalPort(9999)
	if s.cfg.LocalPort != 9999 {
		t.Errorf("LocalPort = %d, want 9999", s.cfg.LocalPort)
	}
}

func TestRenderTorrcIsolatedAndHardensRelay(t *testing.T) {
	cfg := DefaultConfig()
	cfg.UseNetwork = false
	text := renderTorrc(cfg, "/data/tor", "/data/tor/control_port", "/data/tor/site", 45678)
	for _, required := range []string{
		"ControlPort 127.0.0.1:auto", "ControlPortWriteToFile", "CookieAuthentication 1",
		"DisableNetwork 1", "__OwningControllerProcess", "SocksPort 0", "SafeLogging 1",
		"ORPort 0", "DirPort 0", "ExitRelay 0", "ExitPolicy reject *:*", "PublishServerDescriptor 0",
		"VanguardsLiteEnabled 1", "HiddenServiceVersion 3", "HiddenServicePort 80 127.0.0.1:45678",
		"HiddenServiceExportCircuitID haproxy",
	} {
		if !strings.Contains(text, required) {
			t.Errorf("torrc missing %q", required)
		}
	}
	if strings.Contains(text, "9050") || strings.Contains(text, "9051") {
		t.Error("torrc must not use default Tor ports")
	}
	cfg.UseNetwork = true
	if !strings.Contains(renderTorrc(cfg, "/data/tor", "/data/tor/control_port", "/data/tor/site", 45678), "SocksPort 127.0.0.1:auto") {
		t.Error("outbound Tor must use an auto-selected loopback SOCKS port")
	}
}

func TestValidateTorConfig(t *testing.T) {
	if err := validateTorConfig(DefaultConfig()); err != nil {
		t.Fatalf("defaults invalid: %v", err)
	}
	cfg := DefaultConfig()
	cfg.BandwidthRate = "1 MB\nControlPort 0.0.0.0:9051"
	if err := validateTorConfig(cfg); err == nil {
		t.Error("torrc directive injection must be rejected")
	}
	cfg = DefaultConfig()
	cfg.NumIntroPoints = 2
	if err := validateTorConfig(cfg); err == nil {
		t.Error("invalid intro point count must be rejected")
	}
}

func TestWaitControlPortPollsPartialFileAndRejectsInvalidAddress(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control_port")
	if err := os.WriteFile(path, []byte("PORT=127.0.0.1:"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = os.WriteFile(path, []byte("PORT=127.0.0.1:9152\n"), 0o600)
	}()
	got, err := waitControlPort(ctx, nil, path, time.Second)
	if err != nil {
		t.Fatalf("waitControlPort: %v", err)
	}
	if got != "127.0.0.1:9152" {
		t.Fatalf("control address = %q", got)
	}
	_ = os.WriteFile(path, []byte("PORT=0.0.0.0:9152\n"), 0o600)
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := waitControlPort(ctx, nil, path, time.Second); err == nil {
		t.Error("non-loopback control address must not be accepted")
	}
}

func TestWaitControlPortRejectsStaleFileWhenChildExited(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control_port")
	if err := os.WriteFile(path, []byte("PORT=127.0.0.1:9152\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	close(done)
	if _, err := waitControlPort(context.Background(), done, path, time.Second); err == nil {
		t.Error("stale control file must not be accepted after Tor exits")
	}
}

func TestTorCircuitIDUsesOnlyLow32Bits(t *testing.T) {
	header := &proxyproto.Header{
		Version: 1, Command: proxyproto.PROXY, TransportProtocol: proxyproto.TCPv6,
		SourceAddr:      &net.TCPAddr{IP: net.ParseIP("fd12:3456:789a:bcde:0000:0000:1234:5678"), Port: 12345},
		DestinationAddr: &net.TCPAddr{IP: net.ParseIP("::1"), Port: 80},
	}
	if got, ok := torCircuitID(header); !ok || got != 0x12345678 {
		t.Errorf("circuit ID = %#x, valid=%v", got, ok)
	}
}

func TestTorProxyHeaderRejectsInvalidFamiliesAndVersions(t *testing.T) {
	for _, header := range []*proxyproto.Header{
		nil,
		{Version: 2, Command: proxyproto.PROXY, TransportProtocol: proxyproto.TCPv6},
		{Version: 1, Command: proxyproto.PROXY, TransportProtocol: proxyproto.TCPv4},
		{Version: 1, Command: proxyproto.PROXY, TransportProtocol: proxyproto.TCPv6, SourceAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1")}, DestinationAddr: &net.TCPAddr{IP: net.ParseIP("::1")}},
	} {
		if err := validateTorProxyHeader(header); err == nil {
			t.Errorf("expected invalid PROXY header rejection: %#v", header)
		}
	}
}

func TestDeriveOnionAddressAndTorKeyFileEncoding(t *testing.T) {
	public := make([]byte, ed25519.PublicKeySize)
	for index := range public {
		public[index] = byte(index)
	}
	address, err := DeriveOnionAddress(public)
	if err != nil {
		t.Fatal(err)
	}
	if len(address) != 62 || !strings.HasSuffix(address, ".onion") {
		t.Fatalf("derived onion address = %q", address)
	}
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimSuffix(strings.ToUpper(address), ".ONION"))
	if err != nil || len(decoded) != 35 || decoded[34] != 3 || !bytes.Equal(decoded[:32], public) {
		t.Fatalf("decoded onion payload = %x, error = %v", decoded, err)
	}
	secret := bytes.Repeat([]byte{0x5a}, ed25519.PrivateKeySize)
	encoded, err := FormatTorKeyFile("secret", secret)
	if err != nil {
		t.Fatal(err)
	}
	wantHeader := []byte("== ed25519v1-secret: type0 ==\x00\x00\x00")
	if !bytes.HasPrefix(encoded, wantHeader) {
		t.Fatalf("secret key file header = %q", encoded[:len(wantHeader)])
	}
	parsed, err := ParseTorKeyFile("secret", encoded)
	if err != nil || !bytes.Equal(parsed, secret) {
		t.Fatalf("parsed secret key = %x, error = %v", parsed, err)
	}
}

func TestWriteVanityCandidateUsesPrivateAtomicDirectory(t *testing.T) {
	root := t.TempDir()
	public := ed25519.PublicKey(bytes.Repeat([]byte{0x21}, ed25519.PublicKeySize))
	private := bytes.Repeat([]byte{0x42}, ed25519.PrivateKeySize)
	address := strings.Repeat("a", 56) + ".onion"
	if err := writeVanityCandidate(root, address, public, private); err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(root, "vanity", address)
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("candidate directory mode = %o", info.Mode().Perm())
	}
	secretPath := filepath.Join(directory, "hs_ed25519_secret_key")
	secretInfo, err := os.Stat(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if secretInfo.Mode().Perm() != 0o600 {
		t.Fatalf("candidate secret mode = %o", secretInfo.Mode().Perm())
	}
	encoded, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseTorKeyFile("secret", encoded)
	if err != nil || !bytes.Equal(parsed, private) {
		t.Fatalf("stored candidate secret = %x, error = %v", parsed, err)
	}
}

func TestStartVanityRejectsUnsupportedPrefixAndWorkerCount(t *testing.T) {
	service := New(Config{DataDir: t.TempDir()})
	for _, test := range []struct {
		prefix  string
		workers int
	}{
		{prefix: "", workers: 1},
		{prefix: "ABCDEFG", workers: 1},
		{prefix: "0", workers: 1},
		{prefix: "a", workers: runtime.NumCPU() + 1},
	} {
		if err := service.StartVanity(test.prefix, test.workers); err == nil {
			t.Errorf("StartVanity(%q, %d) unexpectedly succeeded", test.prefix, test.workers)
		}
	}
}

func TestTorKeyDirectoryValidationAndAtomicInstall(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source")
	if err := os.Mkdir(source, 0o700); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	address, err := DeriveOnionAddress(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	secretFile, err := FormatTorKeyFile("secret", expandedEd25519Secret(privateKey))
	if err != nil {
		t.Fatal(err)
	}
	publicFile, err := FormatTorKeyFile("public", publicKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"hs_ed25519_secret_key": secretFile,
		"hs_ed25519_public_key": publicFile,
		"hostname":              []byte(address + "\n"),
	} {
		if err := os.WriteFile(filepath.Join(source, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := ValidateKeyDirectory(source); err != nil || got != address {
		t.Fatalf("validated key directory = %q, %v; want %q", got, err, address)
	}
	destination := filepath.Join(root, "live", "site")
	if got, err := InstallKeyDirectory(source, destination); err != nil || got != address {
		t.Fatalf("installed key directory = %q, %v; want %q", got, err, address)
	}
	for _, name := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"} {
		info, err := os.Stat(filepath.Join(destination, name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("installed %s info=%v err=%v", name, info, err)
		}
	}
}

func TestResolveVanityCandidateRequiresUniqueValidMatch(t *testing.T) {
	root := t.TempDir()
	vanityRoot := filepath.Join(root, "vanity")
	first := createTorKeyDirectory(t, vanityRoot)
	path, address, err := ResolveVanityCandidate(root, strings.TrimSuffix(first, ".onion")[:1])
	if err != nil || address != first || filepath.Base(path) != first {
		t.Fatalf("resolved vanity candidate = (%q, %q, %v)", path, address, err)
	}
	second := createTorKeyDirectory(t, vanityRoot)
	if _, _, err := ResolveVanityCandidate(root, ""); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("multiple candidates should be ambiguous: %v", err)
	}
	if first == second {
		t.Fatal("test key generation unexpectedly produced duplicate candidate address")
	}
}

func createTorKeyDirectory(t *testing.T, root string) string {
	t.Helper()
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	address, err := DeriveOnionAddress(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(root, address)
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	secretFile, err := FormatTorKeyFile("secret", expandedEd25519Secret(privateKey))
	if err != nil {
		t.Fatal(err)
	}
	publicFile, err := FormatTorKeyFile("public", publicKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"hs_ed25519_secret_key": secretFile, "hs_ed25519_public_key": publicFile, "hostname": []byte(address + "\n")} {
		if err := os.WriteFile(filepath.Join(directory, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return address
}

func TestBackendListenerParsesProxyHeader(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := backend.Close(); err != nil {
			t.Errorf("close backend listener: %v", err)
		}
	}()
	listener := newProxyListener(backend)
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	client, err := net.Dial("tcp", backend.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			t.Errorf("close client connection: %v", err)
		}
	}()
	_, _ = client.Write([]byte("PROXY TCP6 fd12:3456:789a:bcde::1234:5678 ::1 12345 80\r\nGET / HTTP/1.1\r\n"))
	select {
	case conn := <-accepted:
		defer func() {
			if err := conn.Close(); err != nil {
				t.Errorf("close accepted connection: %v", err)
			}
		}()
		if id, ok := CircuitID(conn); !ok || id != 0x12345678 {
			t.Errorf("circuit ID = %#x, present=%v", id, ok)
		}
		buf := make([]byte, 4)
		if _, err := conn.Read(buf); err != nil {
			t.Fatal(err)
		}
		if string(buf) != "GET " {
			t.Errorf("remaining stream = %q", buf)
		}
	case <-time.After(time.Second):
		t.Fatal("proxy listener did not accept connection")
	}
}
