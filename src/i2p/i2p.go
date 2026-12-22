// Package i2p manages the application's I2P eepsite over SAMv3.
package i2p

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config controls I2P provider and eepsite behavior.
type Config struct {
	Enabled          bool
	Expose           bool
	Binary           string
	SAMAddress       string
	VirtualPort      int
	InboundLength    int
	OutboundLength   int
	InboundQuantity  int
	OutboundQuantity int
	SignatureType    int
	BootstrapTimeout time.Duration
	ConfigDir        string
	DataDir          string
	LogDir           string
}

// Info is the operator-facing I2P lifecycle state.
type Info struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
	Provider string `json:"provider"`
}

type i2pRequestContextKey struct{}

// IsI2PRequest reports whether a request arrived through the dedicated eepsite
// backend listener, rather than merely carrying an untrusted HTTP header.
func IsI2PRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	active, _ := r.Context().Value(i2pRequestContextKey{}).(bool)
	return active
}

// WithI2PRequest marks a request as having arrived through the trusted eepsite
// backend listener so downstream cookie policy can account for its HTTP origin.
func WithI2PRequest(r *http.Request) *http.Request {
	if r == nil {
		return nil
	}
	return r.WithContext(context.WithValue(r.Context(), i2pRequestContextKey{}, true))
}

// Manager owns the provider process, SAM session, backend listener and HTTP server.
type Manager struct {
	mu               sync.RWMutex
	cfg              Config
	state            string
	provider         string
	hostname         string
	child            *exec.Cmd
	childDone        chan struct{}
	pidPath          string
	providerResolved bool
	control          net.Conn
	forward          net.Conn
	samAddr          string
	sessionLost      chan struct{}
	addressLogged    bool
	warningIssued    bool
	healthCheck      chan struct{}
	waitingForHealth bool
	listener         net.Listener
	server           *http.Server
	cancel           context.CancelFunc
	runDone          chan struct{}
}

var i2pBase64 = base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~")

// DefaultConfig returns the outside-container default. The loader sets Enabled
// to true for container defaults before reading operator overrides.
func DefaultConfig() Config {
	return Config{VirtualPort: 80, InboundLength: 3, OutboundLength: 3, InboundQuantity: 5, OutboundQuantity: 5, SignatureType: 7, BootstrapTimeout: 300 * time.Second}
}

// New creates an I2P manager with validated defaults filled in.
func New(cfg Config) *Manager {
	state := "disabled"
	if cfg.Enabled {
		state = "starting"
	}
	return &Manager{cfg: cfg, state: state, provider: "none", healthCheck: make(chan struct{}, 1)}
}

// Start returns immediately; provider startup and tunnel building happen in the background.
func (m *Manager) Start(parent context.Context, handler http.Handler) {
	if !m.cfg.Enabled {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	m.mu.Lock()
	m.cancel = cancel
	m.state = "starting"
	m.runDone = make(chan struct{})
	done := m.runDone
	m.mu.Unlock()
	go func() { defer close(done); m.run(ctx, handler) }()
}

func (m *Manager) run(ctx context.Context, handler http.Handler) {
	backoff := 5 * time.Second
	samPortRetries := 0
	for {
		if ctx.Err() != nil {
			return
		}
		m.setState("starting")
		if err := m.startOnce(ctx, handler); err != nil {
			m.closeSession()
			if errors.Is(err, errNoProvider) {
				m.setState("no_provider")
				m.warnOnce("WARN: I2P enabled but no provider is available")
				if !m.waitForHealthCheck(ctx) {
					return
				}
				continue
			}
			if errors.Is(err, errSAMPortNotReady) {
				m.warnOnce(fmt.Sprintf("WARN: I2P provider startup failed: %v", err))
				if delay, retry := samPortRetryDelay(samPortRetries); retry {
					samPortRetries++
					if !sleep(ctx, delay) {
						return
					}
					continue
				}
				m.warnOnce(fmt.Sprintf("WARN: I2P restart attempts exhausted; waiting for i2p_health: %v", err))
				m.setState("error")
				if !m.waitForHealthCheck(ctx) {
					return
				}
				samPortRetries = 0
				continue
			}
			m.warnOnce(fmt.Sprintf("WARN: I2P eepsite unavailable: %v", err))
			if ctx.Err() != nil {
				return
			}
			m.setState("error")
			if errors.Is(err, errDuplicateDestination) {
				if !sleep(ctx, 60*time.Second) {
					return
				}
				continue
			}
			if !sleep(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 300*time.Second)
			continue
		}
		m.clearWarning()
		backoff = 5 * time.Second
		samPortRetries = 0
		m.setState("running")
		log.Printf("I2P eepsite started (%s): %s:%d", m.infoProvider(), m.address(), m.cfg.VirtualPort)
		if !m.monitor(ctx) {
			return
		}
		m.closeSession()
		m.setState("error")
		if !sleep(ctx, backoff) {
			return
		}
		backoff = min(backoff*2, 300*time.Second)
	}
}

func samPortRetryDelay(retry int) (time.Duration, bool) {
	delays := [...]time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second}
	if retry < 0 || retry >= len(delays) {
		return 0, false
	}
	return delays[retry], true
}

func (m *Manager) waitForHealthCheck(ctx context.Context) bool {
	m.mu.Lock()
	m.waitingForHealth = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.waitingForHealth = false
		m.mu.Unlock()
	}()
	select {
	case <-ctx.Done():
		return false
	case <-m.healthCheck:
		return true
	}
}

// HealthCheck requests a provider retry after the scheduled I2P health task
// observes that startup is waiting for provider recovery.
func (m *Manager) HealthCheck(ctx context.Context) error {
	if m == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.RLock()
	waiting := m.cfg.Enabled && m.waitingForHealth
	m.mu.RUnlock()
	if !waiting {
		return nil
	}
	select {
	case m.healthCheck <- struct{}{}:
	default:
	}
	return nil
}

func (m *Manager) startOnce(ctx context.Context, handler http.Handler) error {
	if err := validateConfig(m.cfg); err != nil {
		return err
	}
	m.mu.Lock()
	m.provider = "none"
	m.providerResolved = false
	m.mu.Unlock()
	binary, err := resolveBinary(m.cfg.Binary)
	provider := "i2pd"
	if err != nil {
		provider = "sam"
		if !probeSAM(ctx, m.cfg.SAMAddress) {
			m.setProvider("none")
			return errNoProvider
		}
	}
	m.setProvider(provider)
	if err := ensureDirs(m.cfg, provider == "i2pd"); err != nil {
		return err
	}
	if provider == "i2pd" {
		if err := ensurePrivateFile(filepath.Join(m.cfg.LogDir, "i2pd.log")); err != nil {
			return fmt.Errorf("prepare i2pd log: %w", err)
		}
	}
	backend, err := listenBackend()
	if err != nil {
		return fmt.Errorf("allocate I2P backend listener: %w", err)
	}
	m.mu.Lock()
	m.listener = backend
	m.server = &http.Server{Handler: stripI2PHeaders(handler), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	srv := m.server
	m.mu.Unlock()
	go func() {
		if err := srv.Serve(backend); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("WARN: I2P backend listener stopped: %v", err)
		}
	}()
	samAddr := m.cfg.SAMAddress
	if provider == "i2pd" {
		samAddr, err = m.startRouter(ctx, binary)
		if err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.samAddr = samAddr
	m.mu.Unlock()
	keyPath := filepath.Join(m.cfg.DataDir, "i2p", "site", "site-keys.dat")
	addr, control, forward, reader, forwardReader, err := m.openEepsite(ctx, samAddr, keyPath)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.control = control
	m.forward = forward
	m.hostname = addr
	m.sessionLost = make(chan struct{}, 1)
	lost := m.sessionLost
	m.mu.Unlock()
	go watchControl(ctx, control, reader, lost)
	go watchControl(ctx, forward, forwardReader, lost)
	m.logAddressOnce(addr)
	return nil
}

func (m *Manager) startRouter(ctx context.Context, binary string) (string, error) {
	certsDir, err := findCertificatesDir([]string{
		"/usr/share/i2pd/certificates",
		"/var/lib/i2pd/certificates",
		"/usr/local/share/i2pd/certificates",
	})
	if err != nil {
		return "", err
	}
	confDir := filepath.Join(m.cfg.ConfigDir, "i2p")
	dataDir := filepath.Join(m.cfg.DataDir, "i2p")
	conf := filepath.Join(confDir, "i2pd.conf")
	tunnels := filepath.Join(confDir, "tunnels.conf")
	tunnelsDir := filepath.Join(confDir, "tunnels.d")
	if err := os.MkdirAll(tunnelsDir, 0o700); err != nil {
		return "", err
	}
	if err := enforcePrivate(tunnelsDir, 0o700, true); err != nil {
		return "", err
	}
	if err := clearDirectory(tunnelsDir); err != nil {
		return "", err
	}
	samPort, err := freePort()
	if err != nil {
		return "", err
	}
	for _, path := range []string{conf, tunnels} {
		content := []byte{}
		if path == conf {
			content = []byte(renderConfig(samPort, filepath.Join(m.cfg.LogDir, "i2pd.log"), certsDir))
		}
		if err := writePrivate(path, content); err != nil {
			return "", err
		}
	}
	pidPath := filepath.Join(dataDir, "i2pd.pid")
	reapPID(pidPath, binary, conf)
	if err := preparePIDFile(pidPath); err != nil {
		return "", fmt.Errorf("prepare i2pd pid file: %w", err)
	}
	cmd := exec.Command(binary, "--conf", conf, "--tunconf", tunnels, "--tunnelsdir", tunnelsDir, "--datadir", dataDir, "--pidfile", pidPath)
	setParentDeathSignal(cmd)
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start i2pd: %w", err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	m.mu.Lock()
	m.child = cmd
	m.childDone = done
	m.pidPath = pidPath
	m.mu.Unlock()
	addr := net.JoinHostPort("127.0.0.1", fmt.Sprint(samPort))
	deadline := time.NewTimer(60 * time.Second)
	defer deadline.Stop()
	for {
		if conn, _, err := samDial(ctx, addr); err == nil {
			_ = conn.Close()
			if err := enforcePrivate(pidPath, 0o600, false); err != nil {
				_ = stopChild(cmd, done)
				return "", fmt.Errorf("protect i2pd pid file: %w", err)
			}
			return addr, nil
		}
		select {
		case <-ctx.Done():
			_ = stopChild(cmd, done)
			return "", ctx.Err()
		case <-done:
			return "", errors.New("i2pd exited before SAM became ready")
		case <-deadline.C:
			_ = stopChild(cmd, done)
			return "", fmt.Errorf("%w %s", errSAMPortNotReady, filepath.Join(m.cfg.LogDir, "i2pd.log"))
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (m *Manager) openEepsite(ctx context.Context, samAddr, keyPath string) (string, net.Conn, net.Conn, *bufio.Reader, *bufio.Reader, error) {
	conn, reader, err := samDial(ctx, samAddr)
	if err != nil {
		return "", nil, nil, nil, nil, fmt.Errorf("SAM control handshake failed: %w", err)
	}
	priv, err := loadKeyOrGenerate(ctx, conn, reader, keyPath, m.cfg.SignatureType)
	if err != nil {
		_ = conn.Close()
		return "", nil, nil, nil, nil, err
	}
	dest, err := destination(priv)
	if err != nil {
		_ = conn.Close()
		return "", nil, nil, nil, nil, err
	}
	addr := address(dest)
	if err := writePublic(filepath.Join(m.cfg.DataDir, "i2p", "site", "hostname"), []byte(addr+"\n")); err != nil {
		_ = conn.Close()
		return "", nil, nil, nil, nil, fmt.Errorf("persist public I2P hostname: %w", err)
	}
	m.mu.Lock()
	m.hostname = addr
	m.mu.Unlock()
	m.logAddressOnce(addr)
	m.setState("building")
	id := fmt.Sprintf("site-%d", os.Getpid())
	timeout := m.cfg.BootstrapTimeout
	if timeout < 30*time.Second {
		timeout = 300 * time.Second
	}
	if timeout > 600*time.Second {
		timeout = 600 * time.Second
	}
	command := "SESSION CREATE STYLE=STREAM ID=%s DESTINATION=%s i2cp.leaseSetEncType=4 inbound.length=%d outbound.length=%d inbound.quantity=%d outbound.quantity=%d"
	args := []any{id, priv, m.cfg.InboundLength, m.cfg.OutboundLength, m.cfg.InboundQuantity, m.cfg.OutboundQuantity}
	reply, err := samCommandContext(ctx, conn, reader, timeout, command, args...)
	if err == nil && reply["RESULT"] == "DUPLICATED_ID" {
		id = fmt.Sprintf("%s-%d", id, time.Now().UnixNano())
		args[0] = id
		reply, err = samCommandContext(ctx, conn, reader, timeout, command, args...)
	}
	if err != nil {
		_ = conn.Close()
		return "", nil, nil, nil, nil, errors.New("SESSION CREATE failed")
	}
	if reply["RESULT"] != "OK" {
		_ = conn.Close()
		if reply["RESULT"] == "DUPLICATED_DEST" {
			return "", nil, nil, nil, nil, errDuplicateDestination
		}
		if reply["RESULT"] == "INVALID_KEY" {
			return "", nil, nil, nil, nil, errInvalidDestinationKey
		}
		return "", nil, nil, nil, nil, fmt.Errorf("SESSION CREATE returned %s", reply["RESULT"])
	}
	forward, fr, err := samDial(ctx, samAddr)
	if err != nil {
		_ = conn.Close()
		return "", nil, nil, nil, nil, err
	}
	port := m.backendPort()
	reply, err = samCommandContext(ctx, forward, fr, 10*time.Second, "STREAM FORWARD ID=%s PORT=%d HOST=127.0.0.1 SILENT=true", id, port)
	if err != nil || reply["RESULT"] != "OK" {
		_ = forward.Close()
		_ = conn.Close()
		return "", nil, nil, nil, nil, errors.New("STREAM FORWARD failed")
	}
	return addr, conn, forward, reader, fr, nil
}

func (m *Manager) monitor(ctx context.Context) bool {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	failures := 0
	m.mu.RLock()
	childDone, sessionLost := m.childDone, m.sessionLost
	m.mu.RUnlock()
	for {
		select {
		case <-ctx.Done():
			m.closeSession()
			return false
		case <-childDone:
			if childDone != nil {
				return true
			}
		case <-sessionLost:
			if sessionLost != nil {
				return true
			}
		case <-t.C:
			if !probeSAM(ctx, m.samAddress()) {
				failures++
			} else {
				failures = 0
			}
			if failures >= 3 {
				return true
			}
		}
	}
}

func (m *Manager) closeSession() {
	m.mu.Lock()
	control, forward, child, done, srv, pidPath := m.control, m.forward, m.child, m.childDone, m.server, m.pidPath
	m.control, m.forward, m.child, m.childDone, m.pidPath, m.hostname, m.listener, m.server, m.samAddr, m.sessionLost = nil, nil, nil, nil, "", "", nil, nil, "", nil
	m.mu.Unlock()
	if forward != nil {
		_ = forward.Close()
	}
	if control != nil {
		_ = control.Close()
	}
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	if child != nil {
		_ = stopChild(child, done)
		if data, err := os.ReadFile(pidPath); err == nil && strings.TrimSpace(string(data)) == fmt.Sprint(child.Process.Pid) {
			_ = os.Remove(pidPath)
		}
	}
}

// Close stops the manager and waits for owned providers and sockets to close.
func (m *Manager) Close() error {
	m.mu.RLock()
	cancel, done := m.cancel, m.runDone
	m.mu.RUnlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
	m.closeSession()
	return nil
}

// UpdateConfig restarts the manager with a newly resolved configuration.
func (m *Manager) UpdateConfig(parent context.Context, cfg Config, handler http.Handler) error {
	if cfg.Enabled {
		if err := validateConfig(cfg); err != nil {
			return err
		}
	}
	if err := m.Close(); err != nil {
		return err
	}
	m.mu.Lock()
	m.cfg = cfg
	m.provider = "none"
	m.providerResolved = false
	m.hostname = ""
	m.state = "disabled"
	m.warningIssued = false
	m.mu.Unlock()
	m.Start(parent, handler)
	return nil
}

// RegenerateAddress removes only the application's persisted I2P destination,
// then restarts the eepsite so SAM generates a fresh identity.
func (m *Manager) RegenerateAddress(parent context.Context, handler http.Handler) error {
	m.mu.RLock()
	cfg := m.cfg
	m.mu.RUnlock()
	if !cfg.Enabled {
		return ErrI2PDisabled
	}
	if err := m.Close(); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(cfg.DataDir, "i2p", "site")); err != nil {
		return fmt.Errorf("remove persisted I2P destination: %w", err)
	}
	m.mu.Lock()
	m.provider = "none"
	m.providerResolved = false
	m.hostname = ""
	m.state = "starting"
	m.warningIssued = false
	m.addressLogged = false
	m.mu.Unlock()
	m.Start(parent, handler)
	return nil
}

// Info reports a privacy-safe lifecycle snapshot.
func (m *Manager) Info() Info {
	m.mu.RLock()
	defer m.mu.RUnlock()
	state := m.state
	if !m.cfg.Enabled {
		state = "disabled"
	}
	if state == "starting" && m.providerResolved && m.provider == "none" {
		state = "no_provider"
	}
	status := state
	switch state {
	case "no_provider":
		status = "disabled"
	case "starting", "building":
		status = "starting"
	case "running":
		status = "healthy"
	case "error":
		status = "unavailable"
	case "disabled":
		status = "disabled"
	}
	provider := m.provider
	if provider == "" {
		provider = "none"
	}
	active := state == "starting" && !m.providerResolved && m.cfg.Enabled || provider != "none" && state != "disabled" && state != "no_provider"
	if !active {
		provider = "none"
	}
	info := Info{Enabled: active, Running: state == "running", State: state, Status: status, Provider: provider}
	if info.Running {
		info.Hostname = m.hostname
	}
	return info
}
func (m *Manager) setState(s string) { m.mu.Lock(); m.state = s; m.mu.Unlock() }
func (m *Manager) setProvider(s string) {
	m.mu.Lock()
	m.provider = s
	m.providerResolved = true
	m.mu.Unlock()
}
func (m *Manager) infoProvider() string { m.mu.RLock(); defer m.mu.RUnlock(); return m.provider }
func (m *Manager) address() string      { m.mu.RLock(); defer m.mu.RUnlock(); return m.hostname }

// Address returns the persisted destination while its tunnels are building.
func (m *Manager) Address() string { return m.address() }

func (m *Manager) logAddressOnce(addr string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if addr != "" && !m.addressLogged {
		log.Printf("I2P destination: %s", addr)
		m.addressLogged = true
	}
}

func (m *Manager) warnOnce(message string) {
	m.mu.Lock()
	if m.warningIssued {
		m.mu.Unlock()
		return
	}
	m.warningIssued = true
	m.mu.Unlock()
	log.Print(message)
}
func (m *Manager) clearWarning() { m.mu.Lock(); m.warningIssued = false; m.mu.Unlock() }
func (m *Manager) backendPort() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.listener == nil {
		return 0
	}
	return m.listener.Addr().(*net.TCPAddr).Port
}
func (m *Manager) samAddress() string { m.mu.RLock(); defer m.mu.RUnlock(); return m.samAddr }

func resolveBinary(configured string) (string, error) {
	if configured != "" {
		p, err := exec.LookPath(configured)
		if err != nil {
			return "", err
		}
		return p, nil
	}
	for _, p := range []string{"/usr/bin/i2pd", "/usr/sbin/i2pd", "/usr/local/bin/i2pd", "/opt/homebrew/bin/i2pd"} {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			return p, nil
		}
	}
	return exec.LookPath("i2pd")
}

func matchesI2PDArgs(args []string, binary, conf string) bool {
	return len(args) >= 3 && args[0] == binary && args[1] == "--conf" && args[2] == conf
}

func probeSAM(ctx context.Context, addr string) bool {
	c, r, err := samDial(ctx, addr)
	if err != nil {
		return false
	}
	_, err = samCommandContext(ctx, c, r, 5*time.Second, "QUIT")
	_ = c.Close()
	return err == nil
}

func samDial(ctx context.Context, addr string) (net.Conn, *bufio.Reader, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	r := bufio.NewReader(c)
	rep, err := samCommandContext(ctx, c, r, 10*time.Second, "HELLO VERSION MIN=3.1 MAX=3.3")
	if err != nil || rep["RESULT"] != "OK" {
		_ = c.Close()
		return nil, nil, errors.New("SAM HELLO did not negotiate version 3.1 or newer")
	}
	return c, r, nil
}

func samCommand(c net.Conn, r *bufio.Reader, timeout time.Duration, format string, args ...any) (map[string]string, error) {
	_ = c.SetDeadline(time.Now().Add(timeout))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	if _, err := fmt.Fprintf(c, format+"\n", args...); err != nil {
		return nil, err
	}
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	return parseReply(line), nil
}

func samCommandContext(ctx context.Context, c net.Conn, r *bufio.Reader, timeout time.Duration, format string, args ...any) (map[string]string, error) {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = c.Close()
		case <-done:
		}
	}()
	reply, err := samCommand(c, r, timeout, format, args...)
	close(done)
	return reply, err
}

func parseReply(line string) map[string]string {
	fields := strings.Fields(strings.TrimSpace(line))
	out := map[string]string{}
	for _, field := range fields {
		if key, val, ok := strings.Cut(field, "="); ok {
			out[key] = strings.Trim(val, `"`)
		}
	}
	return out
}

func loadKeyOrGenerate(ctx context.Context, c net.Conn, r *bufio.Reader, path string, sig int) (string, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		priv := strings.TrimSpace(string(data))
		if _, err := destination(priv); err != nil {
			return "", fmt.Errorf("invalid destination key file %s", path)
		}
		if string(data) != priv {
			if err := writePrivate(path, []byte(priv)); err != nil {
				return "", fmt.Errorf("normalize destination key file %s: %w", path, err)
			}
		}
		return priv, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	rep, err := samCommandContext(ctx, c, r, 10*time.Second, "DEST GENERATE SIGNATURE_TYPE=%d", sig)
	if err != nil || rep["PRIV"] == "" {
		return "", errors.New("DEST GENERATE failed")
	}
	if _, err := destination(rep["PRIV"]); err != nil {
		return "", errors.New("DEST GENERATE returned invalid key")
	}
	if err = writePrivate(path, []byte(rep["PRIV"])); err != nil {
		return "", err
	}
	return rep["PRIV"], nil
}

func watchControl(ctx context.Context, c net.Conn, r *bufio.Reader, lost chan<- struct{}) {
	for {
		_, err := r.ReadString('\n')
		if err != nil {
			select {
			case lost <- struct{}{}:
			default:
			}
			return
		}
		if ctx.Err() != nil {
			return
		}
	}
}

func stripI2PHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name := range r.Header {
			if strings.HasPrefix(strings.ToLower(name), "x-i2p-") {
				r.Header.Del(name)
			}
		}
		r = WithI2PRequest(r)
		next.ServeHTTP(w, r)
	})
}

func destination(priv string) ([]byte, error) {
	raw, err := i2pBase64.DecodeString(priv)
	if err != nil || len(raw) < 387 {
		return nil, errors.New("invalid destination key")
	}
	n := 387 + int(binary.BigEndian.Uint16(raw[385:387]))
	if len(raw) < n {
		return nil, errors.New("truncated destination key")
	}
	return raw[:n], nil
}

func address(dest []byte) string {
	sum := sha256.Sum256(dest)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:])) + ".b32.i2p"
}

func ensureDirs(cfg Config, managedRouter bool) error {
	dirs := []string{filepath.Join(cfg.DataDir, "i2p"), filepath.Join(cfg.DataDir, "i2p", "site")}
	if managedRouter {
		dirs = append(dirs, filepath.Join(cfg.ConfigDir, "i2p"))
	}
	for _, p := range dirs {
		if err := os.MkdirAll(p, 0o700); err != nil {
			return err
		}
		if err := enforcePrivate(p, 0o700, true); err != nil {
			return fmt.Errorf("private directory %s: %w", p, err)
		}
	}
	return nil
}

func clearDirectory(path string) error {
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(path, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

func enforcePrivate(path string, mode os.FileMode, directory bool) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	err := os.Chmod(path, mode)
	if err != nil {
		info, statErr := os.Stat(path)
		if statErr != nil {
			return err
		}
		if info.Mode().Perm()&0o077 != 0 {
			return err
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is accessible by group or others", path)
	}
	if directory {
		f, err := os.CreateTemp(path, ".i2p-write-check-")
		if err != nil {
			return fmt.Errorf("%s is not writable", path)
		}
		name := f.Name()
		if err = f.Close(); err != nil {
			_ = os.Remove(name)
			return err
		}
		if err = os.Remove(name); err != nil {
			return err
		}
	}
	return nil
}

func ensurePrivateFile(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return enforcePrivate(path, 0o600, false)
}
func preparePIDFile(path string) error { return writePrivate(path, nil) }
func writePrivate(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".i2p-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func writePublic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".i2p-public-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func findCertificatesDir(candidates []string) (string, error) {
	for _, candidate := range candidates {
		info, err := os.Stat(candidate)
		if err == nil && info.IsDir() {
			return candidate, nil
		}
	}
	return "", errors.New("no packaged i2pd certificates directory found; reseed trust certificates are unavailable")
}

func renderConfig(port int, logPath, certsDir string) string {
	return fmt.Sprintf("daemon = false\nipv4 = true\nipv6 = false\nnotransit = true\nfloodfill = false\ncertsdir = %s\nlog = file\nlogfile = %s\nloglevel = warn\n\n[http]\nenabled = false\n[httpproxy]\nenabled = false\n[socksproxy]\nenabled = false\n[sam]\nenabled = true\naddress = 127.0.0.1\nport = %d\n[bob]\nenabled = false\n[i2cp]\nenabled = false\n[i2pcontrol]\nenabled = false\n[upnp]\nenabled = false\n", certsDir, logPath, port)
}
func freePort() (int, error) { return randomUnusedPort() }
func randomUnusedPort() (int, error) {
	start := 64000 + time.Now().Nanosecond()%1000
	for offset := 0; offset < 1000; offset++ {
		port := 64000 + (start-64000+offset)%1000
		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
		if err == nil {
			_ = l.Close()
			return port, nil
		}
	}
	return 0, errors.New("no unused loopback port in 64000-64999")
}

func listenBackend() (net.Listener, error) {
	start := 64000 + time.Now().Nanosecond()%1000
	for offset := 0; offset < 1000; offset++ {
		port := 64000 + (start-64000+offset)%1000
		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
		if err == nil {
			return l, nil
		}
	}
	return nil, errors.New("no unused loopback backend port in 64000-64999")
}

func validateConfig(cfg Config) error {
	if cfg.VirtualPort < 1 || cfg.VirtualPort > 65535 {
		return errors.New("I2P virtual_port must be between 1 and 65535")
	}
	if cfg.InboundLength < 0 || cfg.InboundLength > 7 || cfg.OutboundLength < 0 || cfg.OutboundLength > 7 {
		return errors.New("I2P tunnel length must be between 0 and 7")
	}
	if cfg.InboundQuantity < 1 || cfg.InboundQuantity > 16 || cfg.OutboundQuantity < 1 || cfg.OutboundQuantity > 16 {
		return errors.New("I2P tunnel quantity must be between 1 and 16")
	}
	if cfg.SignatureType < 0 || cfg.SignatureType > 65535 {
		return errors.New("I2P signature_type is invalid")
	}
	if cfg.BootstrapTimeout < 30*time.Second || cfg.BootstrapTimeout > 600*time.Second {
		return errors.New("I2P bootstrap_timeout must be between 30 and 600 seconds")
	}
	if cfg.SAMAddress != "" {
		host, port, err := net.SplitHostPort(cfg.SAMAddress)
		if err != nil || host == "" {
			return errors.New("I2P sam_address must be a host:port address")
		}
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return errors.New("I2P sam_address port must be between 1 and 65535")
		}
	}
	if cfg.ConfigDir == "" || cfg.DataDir == "" || cfg.LogDir == "" {
		return errors.New("I2P directories must be configured")
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func stopChild(cmd *exec.Cmd, done <-chan struct{}) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if err := signalChild(cmd.Process); err != nil {
		return cmd.Process.Kill()
	}
	select {
	case <-done:
		return nil
	case <-time.After(10 * time.Second):
		return cmd.Process.Kill()
	}
}

var (
	errNoProvider            = errors.New("no I2P provider available")
	errSAMPortNotReady       = errors.New("i2pd SAM port did not become ready; see")
	ErrI2PDisabled           = errors.New("i2p disabled (opt-in)")
	errDuplicateDestination  = errors.New("another SAM session already uses the persisted destination")
	errInvalidDestinationKey = errors.New("SAM rejected the persisted destination key; operator regeneration is required")
)
