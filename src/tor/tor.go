// Package tor manages an application-owned Tor process and its hidden service.
package tor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cretz/bine/control"
	"github.com/pires/go-proxyproto"
	"golang.org/x/net/proxy"
)

// Config contains the operator-controlled Tor settings. Directories are owned
// by the application and are never taken from a Tor system service.
type Config struct {
	Binary                    string
	ConfigDir                 string
	DataDir                   string
	VirtualPort               int
	LocalPort                 int
	BootstrapTimeout          time.Duration
	StartupTimeout            time.Duration
	SafeLogging               bool
	UseNetwork                bool
	MaxCircuits               int
	CircuitTimeout            time.Duration
	MaxStreamsPerCircuit      int
	CloseCircuitOnStreamLimit bool
	BandwidthRate             string
	BandwidthBurst            string
	MaxMonthlyBandwidth       string
	NumIntroPoints            int
	Debug                     bool
	OnionAddressChanged       func(oldAddress, newAddress string)
}

// DefaultConfig returns the defaults required by AI.md PART 31.1.
func DefaultConfig() Config {
	return Config{
		VirtualPort: 80, BootstrapTimeout: 3 * time.Minute,
		StartupTimeout: 60 * time.Second, SafeLogging: true,
		MaxCircuits: 32, CircuitTimeout: 60 * time.Second,
		MaxStreamsPerCircuit: 100, CloseCircuitOnStreamLimit: true,
		BandwidthRate: "1 MB", BandwidthBurst: "2 MB",
		MaxMonthlyBandwidth: "100 GB", NumIntroPoints: 3,
	}
}

// Service owns one dedicated Tor process and its hidden-service backend.
type Service struct {
	cfg                Config
	restartMu          sync.Mutex
	mu                 sync.RWMutex
	restartRequested   bool
	restartSuppressed  bool
	restartAttempts    int
	authRecoveryUsed   bool
	lockRecoveryUsed   bool
	cmd                *exec.Cmd
	cmdDone            chan struct{}
	cmdErr             error
	control            *control.Conn
	controlConn        net.Conn
	backend            net.Listener
	backendPort        int
	onion              string
	loggedOnion        string
	lastOnion          string
	status             string
	bootstrapPercent   int
	circuitEstablished bool
	startCancel        context.CancelFunc
	started            bool
	stopped            bool
	dialer             proxy.ContextDialer
	stderr             *lockedBuffer
	vanity             *VanitySearch
}

// New creates a Tor service. Tor remains optional when its executable is absent.
func New(cfg Config) *Service {
	defaults := DefaultConfig()
	if cfg.VirtualPort == 0 {
		cfg.VirtualPort = defaults.VirtualPort
	}
	if cfg.BootstrapTimeout == 0 {
		cfg.BootstrapTimeout = defaults.BootstrapTimeout
	}
	if cfg.StartupTimeout == 0 {
		cfg.StartupTimeout = defaults.StartupTimeout
	}
	if cfg.CircuitTimeout == 0 {
		cfg.CircuitTimeout = defaults.CircuitTimeout
	}
	if cfg.MaxCircuits == 0 {
		cfg.MaxCircuits = defaults.MaxCircuits
	}
	if cfg.MaxStreamsPerCircuit == 0 {
		cfg.MaxStreamsPerCircuit = defaults.MaxStreamsPerCircuit
	}
	if cfg.NumIntroPoints == 0 {
		cfg.NumIntroPoints = defaults.NumIntroPoints
	}
	if cfg.BandwidthRate == "" {
		cfg.BandwidthRate = defaults.BandwidthRate
	}
	if cfg.BandwidthBurst == "" {
		cfg.BandwidthBurst = defaults.BandwidthBurst
	}
	if cfg.MaxMonthlyBandwidth == "" {
		cfg.MaxMonthlyBandwidth = defaults.MaxMonthlyBandwidth
	}
	if !cfg.SafeLogging {
		cfg.SafeLogging = defaults.SafeLogging
	}
	return &Service{cfg: cfg, status: "disabled"}
}

// DetectBinary resolves Tor from PATH.
func DetectBinary() string {
	if path, err := exec.LookPath("tor"); err == nil {
		return path
	}
	for _, path := range []string{"/usr/bin/tor", "/usr/sbin/tor", "/usr/local/bin/tor", "/opt/homebrew/bin/tor"} {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path
		}
	}
	return ""
}

// Available reports whether an executable is configured or discoverable.
func (s *Service) Available() bool {
	if s == nil {
		return false
	}
	if s.cfg.Binary != "" {
		info, err := os.Stat(s.cfg.Binary)
		return err == nil && !info.IsDir()
	}
	return DetectBinary() != ""
}

// Start prepares the isolated torrc and backend listener, then launches
// bootstrap asynchronously so clearnet startup never waits for Tor consensus.
func (s *Service) Start(ctx context.Context) error {
	return s.start(ctx, false)
}

func (s *Service) start(ctx context.Context, preserveRecoveryState bool) error {
	if s == nil {
		return errors.New("tor: nil service")
	}
	s.mu.Lock()
	if s.started && !s.stopped {
		s.mu.Unlock()
		return nil
	}
	s.restartSuppressed = false
	if !preserveRecoveryState {
		s.authRecoveryUsed = false
		s.lockRecoveryUsed = false
	}
	if s.cfg.VirtualPort < 1 || s.cfg.VirtualPort > 65535 {
		s.mu.Unlock()
		return errors.New("tor: virtual port must be between 1 and 65535")
	}
	binary := s.cfg.Binary
	if binary == "" {
		binary = DetectBinary()
	}
	if binary == "" {
		s.status, s.started, s.stopped = "disabled", true, false
		s.mu.Unlock()
		log.Printf("INFO: Tor binary not found, hidden service disabled")
		return nil
	}
	if s.cfg.DataDir == "" {
		s.mu.Unlock()
		return errors.New("tor: data directory is required")
	}
	if s.cfg.ConfigDir == "" {
		s.mu.Unlock()
		return errors.New("tor: config directory is required")
	}
	if err := validateTorConfig(s.cfg); err != nil {
		s.status = "unavailable"
		s.mu.Unlock()
		return err
	}
	dataDir, configDir := s.cfg.DataDir, s.cfg.ConfigDir
	if err := secureDir(dataDir); err != nil {
		s.status = "unavailable"
		s.mu.Unlock()
		return fmt.Errorf("tor: create data directory: %w", err)
	}
	if err := secureDir(configDir); err != nil {
		s.status = "unavailable"
		s.mu.Unlock()
		return fmt.Errorf("tor: create config directory: %w", err)
	}
	hsDir := filepath.Join(dataDir, "site")
	if err := secureDir(hsDir); err != nil {
		s.status = "unavailable"
		s.mu.Unlock()
		return fmt.Errorf("tor: create hidden-service directory: %w", err)
	}
	if s.lastOnion == "" {
		if hostname, err := os.ReadFile(filepath.Join(hsDir, "hostname")); err == nil {
			s.lastOnion = strings.TrimSpace(string(hostname))
		}
	}
	backend := s.backend
	port := s.backendPort
	if backend == nil {
		raw, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			s.status = "unavailable"
			s.mu.Unlock()
			return fmt.Errorf("tor: bind backend listener: %w", err)
		}
		backend = newProxyListener(raw)
		port = raw.Addr().(*net.TCPAddr).Port
	}
	controlFile := filepath.Join(dataDir, "control_port")
	if err := os.Remove(controlFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		if s.backend == nil {
			_ = backend.Close()
		}
		s.status = "unavailable"
		s.mu.Unlock()
		return fmt.Errorf("tor: remove stale control port file: %w", err)
	}
	torrcPath := filepath.Join(configDir, "torrc")
	if err := writePrivateFile(torrcPath, []byte(renderTorrc(s.cfg, dataDir, controlFile, hsDir, port))); err != nil {
		if s.backend == nil {
			_ = backend.Close()
		}
		s.status = "unavailable"
		s.mu.Unlock()
		return fmt.Errorf("tor: write torrc: %w", err)
	}
	procCtx, cancel := context.WithCancel(context.Background())
	stderr := &lockedBuffer{}
	cmd := exec.CommandContext(procCtx, binary, "--defaults-torrc", os.DevNull, "-f", torrcPath)
	cmd.Stdout = io.Discard
	cmd.Stderr = stderr
	if s.cfg.Debug {
		cmd.Stdout = os.Stdout
		cmd.Stderr = io.MultiWriter(os.Stderr, stderr)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		if s.backend == nil {
			_ = backend.Close()
		}
		s.status = "unavailable"
		s.mu.Unlock()
		return fmt.Errorf("tor: start process: %w", err)
	}
	done := make(chan struct{})
	go func() { s.setCommandError(cmd.Wait()); close(done) }()
	s.cmd, s.cmdDone, s.backend, s.backendPort = cmd, done, backend, port
	s.startCancel, s.stderr = cancel, stderr
	s.status, s.started, s.stopped = "starting", true, false
	s.bootstrapPercent, s.circuitEstablished = 0, false
	bootstrapTimeout, startupTimeout := s.cfg.BootstrapTimeout, s.cfg.StartupTimeout
	s.mu.Unlock()

	go s.bootstrap(procCtx, cmd, done, torrcPath, controlFile, filepath.Join(dataDir, "site", "hostname"), startupTimeout, bootstrapTimeout)
	go s.monitorProcess(cmd, done)
	return nil
}

func (s *Service) monitorProcess(cmd *exec.Cmd, done <-chan struct{}) {
	<-done
	s.mu.Lock()
	if s.stopped || s.cmd != cmd {
		s.mu.Unlock()
		return
	}
	if s.restartSuppressed {
		s.status, s.onion = "unavailable", ""
		s.bootstrapPercent, s.circuitEstablished = 0, false
		s.cmd, s.cmdDone = nil, nil
		s.started = false
		s.mu.Unlock()
		return
	}
	s.status, s.onion = "unavailable", ""
	s.bootstrapPercent, s.circuitEstablished = 0, false
	controlConn, cancel := s.controlConn, s.startCancel
	s.control, s.controlConn, s.cmd, s.cmdDone = nil, nil, nil, nil
	s.started = false
	s.mu.Unlock()
	if controlConn != nil {
		_ = controlConn.Close()
	}
	if cancel != nil {
		cancel()
	}
	log.Printf("WARN: Tor process exited; attempting restart")
	for {
		s.mu.Lock()
		if s.stopped || s.restartAttempts >= len(torRestartBackoffs) {
			s.status = "unavailable"
			s.mu.Unlock()
			log.Printf("WARN: Tor restart attempts exhausted; waiting for the next restart trigger")
			return
		}
		delay := torRestartBackoffs[s.restartAttempts]
		s.restartAttempts++
		s.mu.Unlock()
		timer := time.NewTimer(delay)
		<-timer.C
		s.restartMu.Lock()
		s.mu.RLock()
		stopped := s.stopped
		active := s.cmd != nil
		s.mu.RUnlock()
		if stopped || active {
			s.restartMu.Unlock()
			return
		}
		if err := s.Start(context.Background()); err == nil {
			s.restartMu.Unlock()
			return
		} else {
			s.restartMu.Unlock()
			log.Printf("WARN: Tor restart failed: %v", err)
		}
	}
}

var torRestartBackoffs = [...]time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second}

func (s *Service) bootstrap(ctx context.Context, cmd *exec.Cmd, done <-chan struct{}, torrcPath, controlFile, hostnameFile string, startupTimeout, bootstrapTimeout time.Duration) {
	fail := func(err error) {
		s.mu.RLock()
		stopped := s.stopped
		s.mu.RUnlock()
		if stopped {
			return
		}
		log.Printf("WARN: Tor hidden service unavailable: %v", err)
		s.mu.Lock()
		s.restartSuppressed = true
		s.status = "unavailable"
		s.bootstrapPercent, s.circuitEstablished = 0, false
		controlConn, cancel := s.controlConn, s.startCancel
		s.control, s.controlConn = nil, nil
		if cancel != nil {
			cancel()
		}
		if controlConn != nil {
			_ = controlConn.Close()
		}
		s.mu.Unlock()
	}
	addr, err := waitControlPort(ctx, done, controlFile, startupTimeout)
	if err != nil {
		if isTorDataDirectoryLock(s.stderr.String()) && s.restartAfterStartupFailure(cmd, done, nil, torLockRecovery) {
			return
		}
		fail(fmt.Errorf("control port (%s): %w; %s", torrcPath, err, s.stderr.String()))
		_ = stopTor(ctx, cmd, nil, done)
		return
	}
	ctrl, controlConn, err := dialControl(ctx, addr)
	if err != nil {
		if isTorAuthenticationFailure(err) && s.restartAfterStartupFailure(cmd, done, nil, torAuthRecovery) {
			return
		}
		fail(fmt.Errorf("control connection: %w; %s", err, s.stderr.String()))
		_ = stopTor(ctx, cmd, nil, done)
		return
	}
	events := make(chan control.Event, 32)
	if err := ctrl.AddEventListener(events, control.EventCodeStatusClient, control.EventCodeHSDesc); err != nil {
		fail(fmt.Errorf("subscribe to Tor events: %w", err))
		_ = stopTor(ctx, cmd, controlConn, done)
		return
	}
	s.mu.Lock()
	s.control, s.controlConn = ctrl, controlConn
	s.mu.Unlock()
	eventCtx, eventCancel := context.WithCancel(ctx)
	eventErr := make(chan error, 1)
	go func() { eventErr <- ctrl.HandleEvents(eventCtx) }()
	if err := ctrl.SetConf(&control.KeyVal{Key: "DisableNetwork", Val: "0"}); err != nil {
		eventCancel()
		fail(fmt.Errorf("enable Tor network: %w", err))
		_ = stopTor(ctx, cmd, controlConn, done)
		return
	}
	bootCtx, cancel := context.WithTimeout(ctx, bootstrapTimeout)
	defer cancel()
	ready := false
	if values, err := ctrl.GetInfo("status/bootstrap-phase"); err == nil && len(values) > 0 {
		s.updateBootstrapProgress(values[0].Val)
		ready = strings.Contains(values[0].Val, "PROGRESS=100")
	}
	if values, err := ctrl.GetInfo("status/circuit-established"); err == nil && len(values) > 0 {
		s.mu.Lock()
		s.circuitEstablished = strings.TrimSpace(values[0].Val) == "1"
		s.mu.Unlock()
	}
	if !ready {
		slowTimer := time.NewTimer(30 * time.Second)
		defer slowTimer.Stop()
		for !ready {
			select {
			case <-bootCtx.Done():
				eventCancel()
				fail(fmt.Errorf("bootstrap timeout: %w", bootCtx.Err()))
				_ = stopTor(ctx, cmd, controlConn, done)
				return
			case err := <-eventErr:
				eventCancel()
				fail(fmt.Errorf("control connection lost during bootstrap: %w", err))
				_ = stopTor(ctx, cmd, controlConn, done)
				return
			case <-slowTimer.C:
				log.Printf("Tor: connecting...")
			case event := <-events:
				if status, ok := event.(*control.StatusEvent); ok && status.Code() == control.EventCodeStatusClient {
					s.updateStatusClientEvent(status)
					if status.Severity == "WARN" || status.Severity == "ERR" {
						log.Printf("DEBUG: Tor bootstrap event %s %s", status.Severity, status.Raw)
					}
					if status.Action == "BOOTSTRAP" && status.Arguments["PROGRESS"] == "100" {
						ready = true
					}
				}
			}
		}
	}
	onion, err := waitHostname(bootCtx, hostnameFile)
	if err != nil {
		eventCancel()
		fail(fmt.Errorf("hidden-service hostname: %w", err))
		_ = stopTor(ctx, cmd, controlConn, done)
		return
	}
	if s.setOnionAddress(onion) {
		log.Printf("Tor: %s", onion)
	}
	s.initDialer(ctrl)
	uploadedCtx, uploadedCancel := context.WithTimeout(ctx, time.Minute)
	defer uploadedCancel()
	for {
		select {
		case <-uploadedCtx.Done():
			log.Printf("WARN: Tor hidden-service descriptor upload timed out")
			s.mu.Lock()
			if !s.stopped && s.cmd == cmd {
				s.status = "unavailable"
			}
			s.mu.Unlock()
			go s.monitorControl(cmd, events, eventErr, eventCancel)
			return
		case err := <-eventErr:
			eventCancel()
			fail(fmt.Errorf("control connection lost: %w", err))
			return
		case event := <-events:
			if status, ok := event.(*control.StatusEvent); ok {
				s.updateStatusClientEvent(status)
			}
			if desc, ok := event.(*control.HSDescEvent); ok && desc.Action == "UPLOADED" {
				s.mu.Lock()
				if !s.stopped && s.cmd == cmd {
					s.status = "healthy"
					s.restartAttempts = 0
					s.authRecoveryUsed, s.lockRecoveryUsed = false, false
				}
				s.mu.Unlock()
				go s.monitorControl(cmd, events, eventErr, eventCancel)
				return
			}
		}
	}
}

type torStartupRecovery uint8

const (
	torAuthRecovery torStartupRecovery = iota + 1
	torLockRecovery
)

func (s *Service) restartAfterStartupFailure(cmd *exec.Cmd, done <-chan struct{}, controlConn net.Conn, recovery torStartupRecovery) bool {
	s.restartMu.Lock()
	defer s.restartMu.Unlock()
	s.mu.Lock()
	if s.stopped || s.cmd != cmd {
		s.mu.Unlock()
		return true
	}
	if !s.claimStartupRecoveryLocked(recovery) {
		s.mu.Unlock()
		return false
	}
	s.restartSuppressed = true
	s.mu.Unlock()

	if recovery == torAuthRecovery {
		log.Printf("WARN: Tor control authentication failed; restarting once after removing the stale cookie")
	} else {
		log.Printf("WARN: Tor DataDirectory lock detected; checking the recorded Tor process before restarting once")
	}
	if err := stopTor(context.Background(), cmd, controlConn, done); err != nil {
		log.Printf("WARN: Tor startup recovery could not stop the child process: %v", err)
		return true
	}

	if recovery == torLockRecovery {
		owned, err := terminateRecordedTor(filepath.Join(s.cfg.DataDir, "tor.pid"), cmd.Path, filepath.Join(s.cfg.ConfigDir, "torrc"), cmd.Process.Pid)
		if err != nil || !owned {
			if err != nil {
				log.Printf("WARN: Tor DataDirectory lock recovery stopped because process ownership could not be verified: %v", err)
			} else {
				log.Printf("WARN: Tor DataDirectory lock recovery stopped because the recorded PID is not a verified app Tor process")
			}
			s.clearFailedTorCommand(cmd)
			return true
		}
	} else {
		if err := removeTorAuthCookie(s.cfg.DataDir); err != nil {
			log.Printf("WARN: Tor authentication recovery could not remove control_auth_cookie: %v", err)
			s.clearFailedTorCommand(cmd)
			return true
		}
	}

	s.clearFailedTorCommand(cmd)
	if err := s.start(context.Background(), true); err != nil {
		log.Printf("WARN: Tor startup recovery restart failed: %v", err)
	}
	return true
}

func (s *Service) claimStartupRecoveryLocked(recovery torStartupRecovery) bool {
	used := &s.authRecoveryUsed
	if recovery == torLockRecovery {
		used = &s.lockRecoveryUsed
	}
	if *used {
		return false
	}
	*used = true
	return true
}

func (s *Service) clearFailedTorCommand(cmd *exec.Cmd) {
	s.mu.Lock()
	if s.cmd == cmd {
		s.cmd, s.cmdDone, s.control, s.controlConn = nil, nil, nil, nil
		s.started, s.status, s.onion = false, "unavailable", ""
		s.bootstrapPercent, s.circuitEstablished = 0, false
	}
	s.mu.Unlock()
}

func isTorAuthenticationFailure(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "515 authentication failed")
}

func isTorDataDirectoryLock(stderr string) bool {
	message := strings.ToLower(stderr)
	return strings.Contains(message, "could not bind") || strings.Contains(message, "already running")
}

func removeTorAuthCookie(dataDir string) error {
	err := os.Remove(filepath.Join(dataDir, "control_auth_cookie"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func terminateRecordedTor(pidFile, binary, torrc string, currentPID int) (bool, error) {
	info, err := os.Lstat(pidFile)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 32 {
		return false, nil
	}
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return false, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 1 || pid == currentPID || !torProcessMatches(pid, binary, torrc) {
		return false, nil
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return false, err
	}
	if !torProcessMatches(pid, binary, torrc) {
		return false, nil
	}
	if err := process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return false, err
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if !torProcessMatches(pid, binary, torrc) {
			return true, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false, errors.New("verified Tor process did not exit after termination")
}

func torProcessMatches(pid int, binary, torrc string) bool {
	if pid <= 1 || binary == "" || torrc == "" {
		return false
	}
	var executable string
	var args []string
	switch runtime.GOOS {
	case "linux":
		base := filepath.Join("/proc", strconv.Itoa(pid))
		var err error
		executable, err = os.Readlink(filepath.Join(base, "exe"))
		if err != nil {
			return false
		}
		data, err := os.ReadFile(filepath.Join(base, "cmdline"))
		if err != nil {
			return false
		}
		for _, arg := range bytes.Split(data, []byte{0}) {
			if len(arg) > 0 {
				args = append(args, string(arg))
			}
		}
	case "windows":
		const script = "$p=Get-CimInstance Win32_Process -Filter ('ProcessId=' + [int]$args[0]); if ($p) { @{ExecutablePath=$p.ExecutablePath;CommandLine=$p.CommandLine} | ConvertTo-Json -Compress }"
		output, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script, strconv.Itoa(pid)).Output()
		if err != nil {
			return false
		}
		var processInfo struct {
			ExecutablePath string `json:"ExecutablePath"`
			CommandLine    string `json:"CommandLine"`
		}
		if json.Unmarshal(output, &processInfo) != nil {
			return false
		}
		executable, args = processInfo.ExecutablePath, splitWindowsCommandLine(processInfo.CommandLine)
	default:
		output, err := exec.Command("ps", "-ww", "-p", strconv.Itoa(pid), "-o", "command=").Output()
		if err != nil {
			return false
		}
		args = splitProcessCommandLine(strings.TrimSpace(string(output)))
		if len(args) == 0 {
			return false
		}
		executable = args[0]
	}
	return sameExecutablePath(executable, binary) && torCommandUsesConfig(args, torrc)
}

func sameExecutablePath(actual, expected string) bool {
	actualAbs, actualErr := filepath.Abs(actual)
	expectedAbs, expectedErr := filepath.Abs(expected)
	if actualErr != nil || expectedErr != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(actualAbs), filepath.Clean(expectedAbs))
	}
	if filepath.Clean(actualAbs) == filepath.Clean(expectedAbs) {
		return true
	}
	actualResolved, actualErr := filepath.EvalSymlinks(actualAbs)
	expectedResolved, expectedErr := filepath.EvalSymlinks(expectedAbs)
	return actualErr == nil && expectedErr == nil && filepath.Clean(actualResolved) == filepath.Clean(expectedResolved)
}

func torCommandUsesConfig(args []string, torrc string) bool {
	for index := 0; index+1 < len(args); index++ {
		if args[index] == "-f" && sameExecutablePath(args[index+1], torrc) {
			return true
		}
	}
	return false
}

func splitProcessCommandLine(line string) []string {
	var args []string
	var current strings.Builder
	var quote rune
	escaped := false
	started := false
	for _, char := range line {
		if escaped {
			current.WriteRune(char)
			escaped, started = false, true
			continue
		}
		if char == '\\' && quote != '\'' {
			escaped, started = true, true
			continue
		}
		if quote != 0 {
			if char == quote {
				quote = 0
			} else {
				current.WriteRune(char)
			}
			started = true
			continue
		}
		if char == '\'' || char == '"' {
			quote, started = char, true
			continue
		}
		if char == ' ' || char == '\t' {
			if started {
				args = append(args, current.String())
				current.Reset()
				started = false
			}
			continue
		}
		current.WriteRune(char)
		started = true
	}
	if escaped {
		current.WriteRune('\\')
	}
	if started {
		args = append(args, current.String())
	}
	return args
}

func splitWindowsCommandLine(line string) []string {
	var args []string
	var current strings.Builder
	inQuotes := false
	started := false
	for index := 0; index < len(line); {
		if line[index] == ' ' || line[index] == '\t' {
			if !inQuotes {
				if started {
					args = append(args, current.String())
					current.Reset()
					started = false
				}
				index++
				continue
			}
		}
		backslashes := 0
		for index < len(line) && line[index] == '\\' {
			backslashes++
			index++
		}
		if index < len(line) && line[index] == '"' {
			for count := 0; count < backslashes/2; count++ {
				current.WriteByte('\\')
			}
			if backslashes%2 == 1 {
				current.WriteByte('"')
			} else {
				inQuotes = !inQuotes
			}
			index++
			started = true
			continue
		}
		for count := 0; count < backslashes; count++ {
			current.WriteByte('\\')
		}
		if index >= len(line) {
			break
		}
		current.WriteByte(line[index])
		started = true
		index++
	}
	if started {
		args = append(args, current.String())
	}
	return args
}

func (s *Service) setOnionAddress(onion string) bool {
	s.mu.Lock()
	oldAddress := s.lastOnion
	s.onion, s.status = onion, "starting"
	if onion == "" || s.loggedOnion == onion {
		s.mu.Unlock()
		return false
	}
	s.loggedOnion = onion
	s.lastOnion = onion
	callback := s.cfg.OnionAddressChanged
	s.mu.Unlock()
	if oldAddress != "" && oldAddress != onion && callback != nil {
		callback(oldAddress, onion)
	}
	return true
}

func (s *Service) monitorControl(cmd *exec.Cmd, events <-chan control.Event, eventErr <-chan error, cancel context.CancelFunc) {
	defer cancel()
	var err error
	for err == nil {
		select {
		case event := <-events:
			if status, ok := event.(*control.StatusEvent); ok {
				s.updateStatusClientEvent(status)
			}
			if desc, ok := event.(*control.HSDescEvent); ok {
				if desc.Action == "FAILED" {
					log.Printf("WARN: Tor hidden-service descriptor failed: %s", desc.Reason)
				}
				if desc.Action == "UPLOADED" {
					s.mu.Lock()
					if !s.stopped && s.cmd == cmd {
						s.status = "healthy"
						s.restartAttempts = 0
						s.authRecoveryUsed, s.lockRecoveryUsed = false, false
					}
					s.mu.Unlock()
				}
			}
		case err = <-eventErr:
		}
	}
	s.mu.Lock()
	if s.stopped || s.cmd != cmd {
		s.mu.Unlock()
		return
	}
	s.status, s.onion = "unavailable", ""
	s.bootstrapPercent, s.circuitEstablished = 0, false
	processCancel := s.startCancel
	s.mu.Unlock()
	log.Printf("WARN: Tor control connection lost, restarting: %v", err)
	if processCancel != nil {
		processCancel()
	}
}

func (s *Service) initDialer(ctrl *control.Conn) {
	if !s.cfg.UseNetwork {
		return
	}
	values, err := ctrl.GetInfo("net/listeners/socks")
	if err != nil || len(values) == 0 {
		log.Printf("WARN: Tor outbound SOCKS listener unavailable: %v", err)
		return
	}
	addr := strings.Trim(strings.TrimSpace(values[0].Val), "\"[]")
	if strings.HasPrefix(addr, "unix:") {
		log.Printf("WARN: Tor returned an unsupported SOCKS listener address")
		return
	}
	d, err := proxy.SOCKS5("tcp", addr, nil, proxy.Direct)
	if err != nil {
		log.Printf("WARN: Tor outbound SOCKS dialer unavailable: %v", err)
		return
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		log.Printf("WARN: Tor SOCKS dialer does not support context")
		return
	}
	s.mu.Lock()
	s.dialer = cd
	s.mu.Unlock()
}

func (s *Service) BackendListener() net.Listener {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.backend
}
func (s *Service) setCommandError(err error) { s.mu.Lock(); s.cmdErr = err; s.mu.Unlock() }
func (s *Service) BackendPort() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.backendPort
}

func (s *Service) IsRunning() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status == "healthy"
}

func (s *Service) Status() string {
	if s == nil {
		return "disabled"
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status
}

// HealthCheck queues a Tor restart when the hidden service is unavailable.
// The manager performs the restart outside the scheduler task.
func (s *Service) HealthCheck(ctx context.Context) error {
	if s == nil || !s.Available() {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	status, stopped := s.status, s.stopped
	if stopped || status == "healthy" || status == "starting" || s.restartRequested {
		s.mu.Unlock()
		return nil
	}
	s.restartRequested = true
	s.mu.Unlock()
	go s.restartAfterHealthCheck()
	return nil
}

func (s *Service) restartAfterHealthCheck() {
	defer func() {
		s.mu.Lock()
		s.restartRequested = false
		s.mu.Unlock()
	}()
	s.restartMu.Lock()
	defer s.restartMu.Unlock()
	s.mu.RLock()
	status, stopped := s.status, s.stopped
	s.mu.RUnlock()
	if stopped || status == "healthy" || status == "starting" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.Stop(ctx); err != nil {
		log.Printf("WARN: Tor health restart stop failed: %v", err)
		return
	}
	if err := s.Start(context.Background()); err != nil {
		s.mu.Lock()
		s.started, s.stopped = false, false
		s.mu.Unlock()
		log.Printf("WARN: Tor health restart failed: %v", err)
	}
}

func (s *Service) NetworkStatus() (int, bool) {
	if s == nil {
		return 0, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bootstrapPercent, s.circuitEstablished
}

func (s *Service) updateBootstrapProgress(phase string) {
	for _, field := range strings.Fields(phase) {
		value, found := strings.CutPrefix(field, "PROGRESS=")
		if !found {
			continue
		}
		progress, err := strconv.Atoi(value)
		if err != nil {
			return
		}
		if progress < 0 || progress > 100 {
			return
		}
		s.mu.Lock()
		s.bootstrapPercent = progress
		s.mu.Unlock()
		return
	}
}

func (s *Service) updateStatusClientEvent(event *control.StatusEvent) {
	if s == nil || event == nil || event.Code() != control.EventCodeStatusClient {
		return
	}
	switch event.Action {
	case "BOOTSTRAP":
		if progress, found := event.Arguments["PROGRESS"]; found {
			s.updateBootstrapProgress("PROGRESS=" + progress)
		}
	case "CIRCUIT_ESTABLISHED":
		s.mu.Lock()
		s.circuitEstablished = true
		s.mu.Unlock()
	case "CIRCUIT_NOT_ESTABLISHED":
		s.mu.Lock()
		s.circuitEstablished = false
		s.mu.Unlock()
	}
}

func (s *Service) OnionAddress() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.onion
}

// Stop gracefully shuts down only the Tor child process created by this service.
func (s *Service) Stop(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.StopVanity()
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return nil
	}
	s.stopped, s.status = true, "disabled"
	s.restartAttempts = 0
	s.bootstrapPercent, s.circuitEstablished = 0, false
	cmd, done, controlConn, cancel, backend := s.cmd, s.cmdDone, s.controlConn, s.startCancel, s.backend
	s.cmd, s.cmdDone, s.control, s.controlConn, s.backend, s.dialer, s.cmdErr = nil, nil, nil, nil, nil, nil, nil
	s.onion, s.backendPort = "", 0
	s.mu.Unlock()
	if backend != nil {
		_ = backend.Close()
	}
	err := stopTor(ctx, cmd, controlConn, done)
	if cancel != nil {
		cancel()
	}
	return err
}

// SetLocalPort is retained for source compatibility. Tor no longer forwards
// to the clearnet listener; it uses BackendListener and BackendPort instead.
func (s *Service) SetLocalPort(port int) {
	if s != nil {
		s.mu.Lock()
		s.cfg.LocalPort = port
		s.mu.Unlock()
	}
}

// Dial makes a server-originated connection through the app-owned Tor SOCKS port.
func (s *Service) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if s == nil {
		return nil, errors.New("tor: outbound requires a running service")
	}
	s.mu.RLock()
	d, running := s.dialer, s.status == "healthy"
	s.mu.RUnlock()
	if !running || d == nil {
		return nil, errors.New("tor: outbound requires an enabled, running Tor SOCKS listener")
	}
	return d.DialContext(ctx, network, addr)
}

func renderTorrc(cfg Config, dataDir, controlFile, hsDir string, backendPort int) string {
	boolInt := "0"
	if cfg.CloseCircuitOnStreamLimit {
		boolInt = "1"
	}
	safeLogging := "1"
	if !cfg.SafeLogging {
		safeLogging = "0"
	}
	accounting := ""
	if cfg.MaxMonthlyBandwidth != "" && !strings.EqualFold(cfg.MaxMonthlyBandwidth, "unlimited") {
		accounting = fmt.Sprintf("AccountingStart month 1 00:00\nAccountingMax %s\n", cfg.MaxMonthlyBandwidth)
	}
	socks := "SocksPort 0"
	if cfg.UseNetwork {
		socks = "SocksPort 127.0.0.1:auto"
	}
	return fmt.Sprintf("DataDirectory %s\nControlPort 127.0.0.1:auto\nControlPortWriteToFile %s\nCookieAuthentication 1\nDisableNetwork 1\n__OwningControllerProcess %d\n%s\nSafeLogging %s\nSocksPolicy accept 127.0.0.1\nSocksPolicy reject *\nORPort 0\nDirPort 0\nExitRelay 0\nExitPolicy reject *:*\nPublishServerDescriptor 0\nVanguardsLiteEnabled 1\nMaxCircuitDirtiness 600\nMaxClientCircuitsPending %d\nLearnCircuitBuildTimeout 0\nCircuitBuildTimeout %d\nBandwidthRate %s\nBandwidthBurst %s\n%sFetchDirInfoEarly 1\nFetchDirInfoExtraEarly 1\nDisableDebuggerAttachment 1\nHiddenServiceSingleHopMode 0\nHiddenServiceDir %s\nHiddenServiceVersion 3\nHiddenServiceNumIntroductionPoints %d\nHiddenServiceMaxStreams %d\nHiddenServiceMaxStreamsCloseCircuit %s\nHiddenServicePort %d 127.0.0.1:%d\nHiddenServiceExportCircuitID haproxy\n",
		torQuote(dataDir), torQuote(controlFile), os.Getpid(), socks, safeLogging,
		cfg.MaxCircuits, int(cfg.CircuitTimeout.Seconds()), cfg.BandwidthRate, cfg.BandwidthBurst, accounting,
		torQuote(hsDir), cfg.NumIntroPoints, cfg.MaxStreamsPerCircuit, boolInt, cfg.VirtualPort, backendPort)
}

func torQuote(value string) string {
	return "\"" + strings.ReplaceAll(strings.ReplaceAll(value, "\\", "\\\\"), "\"", "\\\"") + "\""
}

func secureDir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	return os.Chmod(path, 0o700)
}

func writePrivateFile(path string, data []byte) error {
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

var (
	controlPortRE = regexp.MustCompile(`^PORT=(127\.0\.0\.1:[0-9]{1,5})\n$`)
	onionRE       = regexp.MustCompile(`^[a-z2-7]{56}\.onion$`)
	bandwidthRE   = regexp.MustCompile(`^[1-9][0-9]* (?:B|KB|MB|GB)$`)
)

func validateTorConfig(cfg Config) error {
	if cfg.MaxCircuits < 1 || cfg.MaxCircuits > 128 {
		return errors.New("tor: max circuits must be between 1 and 128")
	}
	if cfg.StartupTimeout < 10*time.Second || cfg.StartupTimeout > 300*time.Second {
		return errors.New("tor: startup timeout must be between 10 and 300 seconds")
	}
	if cfg.CircuitTimeout < 10*time.Second || cfg.CircuitTimeout > 300*time.Second {
		return errors.New("tor: circuit timeout must be between 10 and 300 seconds")
	}
	if cfg.BootstrapTimeout < 30*time.Second || cfg.BootstrapTimeout > 10*time.Minute {
		return errors.New("tor: bootstrap timeout must be between 30 and 600 seconds")
	}
	if cfg.MaxStreamsPerCircuit < 10 || cfg.MaxStreamsPerCircuit > 500 {
		return errors.New("tor: max streams per circuit must be between 10 and 500")
	}
	if cfg.NumIntroPoints < 3 || cfg.NumIntroPoints > 10 {
		return errors.New("tor: introduction points must be between 3 and 10")
	}
	if !bandwidthRE.MatchString(cfg.BandwidthRate) || !bandwidthRE.MatchString(cfg.BandwidthBurst) {
		return errors.New("tor: bandwidth rate and burst must be a positive integer followed by B, KB, MB, or GB")
	}
	if !strings.EqualFold(cfg.MaxMonthlyBandwidth, "unlimited") && !bandwidthRE.MatchString(cfg.MaxMonthlyBandwidth) {
		return errors.New("tor: monthly bandwidth must be unlimited or a positive integer followed by B, KB, MB, or GB")
	}
	return nil
}

func waitControlPort(ctx context.Context, done <-chan struct{}, path string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if done != nil {
			select {
			case <-done:
				return "", errors.New("tor: child exited before control port opened")
			default:
			}
		}
		if b, err := os.ReadFile(path); err == nil {
			if m := controlPortRE.FindSubmatch(b); m != nil {
				_, p, _ := net.SplitHostPort(string(m[1]))
				port, e := strconv.Atoi(p)
				if e == nil && port > 0 && port <= 65535 {
					return string(m[1]), nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-timer.C:
			return "", fmt.Errorf("control_port file not ready after %s", timeout)
		case <-ticker.C:
		}
	}
}

func dialControl(ctx context.Context, addr string) (*control.Conn, net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	c := control.NewConn(textproto.NewConn(conn))
	if err := c.Authenticate(""); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return c, conn, nil
}

func waitHostname(ctx context.Context, path string) (string, error) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if b, err := os.ReadFile(path); err == nil {
			value := strings.TrimSpace(string(b))
			if onionRE.MatchString(value) {
				return value, nil
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-ticker.C:
		}
	}
}

func stopTor(ctx context.Context, cmd *exec.Cmd, controlConn net.Conn, done <-chan struct{}) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if controlConn != nil {
		_ = controlConn.Close()
	}
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if done == nil {
		finished := make(chan struct{})
		done = finished
		go func() { _ = cmd.Wait(); close(finished) }()
	}
	if err := terminateChild(cmd.Process); err != nil {
		_ = cmd.Process.Kill()
		<-done
		return nil
	}
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		<-done
	case <-timer.C:
		_ = cmd.Process.Kill()
		<-done
	}
	return nil
}

const maxTorLogBytes = 16 * 1024

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	inputLen := len(p)
	if inputLen >= maxTorLogBytes {
		p = p[inputLen-maxTorLogBytes:]
		b.b.Reset()
	} else if b.b.Len()+inputLen > maxTorLogBytes {
		keep := maxTorLogBytes - inputLen
		previous := append([]byte(nil), b.b.Bytes()[b.b.Len()-keep:]...)
		b.b.Reset()
		_, _ = b.b.Write(previous)
	}
	_, err := b.b.Write(p)
	return inputLen, err
}

func (b *lockedBuffer) String() string {
	if b == nil {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func newProxyListener(inner net.Listener) net.Listener {
	return &proxyproto.Listener{
		Listener:          inner,
		ReadHeaderTimeout: 10 * time.Second,
		ValidateHeader:    validateTorProxyHeader,
	}
}

func validateTorProxyHeader(header *proxyproto.Header) error {
	if header == nil || header.Version != 1 || header.Command != proxyproto.PROXY || header.TransportProtocol != proxyproto.TCPv6 {
		return errors.New("tor: backend requires a PROXY v1 TCP6 circuit header")
	}
	source, sourceOK := header.SourceAddr.(*net.TCPAddr)
	destination, destinationOK := header.DestinationAddr.(*net.TCPAddr)
	if !sourceOK || !destinationOK || source.IP.To16() == nil || destination.IP.To16() == nil || source.IP.To4() != nil || destination.IP.To4() != nil {
		return errors.New("tor: backend PROXY header must contain IPv6 addresses")
	}
	return nil
}

func torCircuitID(header *proxyproto.Header) (uint32, bool) {
	if validateTorProxyHeader(header) != nil {
		return 0, false
	}
	source := header.SourceAddr.(*net.TCPAddr).IP.To16()
	return uint32(source[12])<<24 | uint32(source[13])<<16 | uint32(source[14])<<8 | uint32(source[15]), true
}

// CircuitID extracts the opaque low-32-bit Tor rendezvous ID from a connection
// accepted by BackendListener. It is never an IP address or deanonymizing data.
func CircuitID(conn net.Conn) (uint32, bool) {
	proxyConn, ok := conn.(*proxyproto.Conn)
	if !ok {
		return 0, false
	}
	return torCircuitID(proxyConn.ProxyHeader())
}
