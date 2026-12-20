// Package service provides system and per-user service management.
// See AI.md PART 23 and PART 24 for the service lifecycle contract.
package service

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/apimgr/casman/src/common/i18n"
)

// ErrNoUserService reports that the current init system has no per-user
// service manager. Callers should print the supported manual-start guidance
// and treat this as a successful no-op.
var ErrNoUserService = errors.New("no per-user service manager is available")

type managerKind string

const (
	managerSystemd managerKind = "systemd"
	managerOpenRC  managerKind = "openrc"
	managerLaunchd managerKind = "launchd"
	managerWindows managerKind = "windows"
)

// ServiceManager handles system and per-user service operations.
type ServiceManager struct {
	name     string
	org      string
	language string
}

// RuntimeIdentity identifies the account that a privileged Unix server
// process must switch to after root-only startup work has finished.
type RuntimeIdentity struct {
	UID            int
	GID            int
	DropPrivileges bool
}

// New creates a service manager. The optional organization is used to prepare
// the standard system-mode directories; omitting it preserves the old API.
func New(name string, organization ...string) *ServiceManager {
	service := &ServiceManager{name: strings.TrimSpace(name)}
	if len(organization) > 0 {
		service.org = strings.TrimSpace(organization[0])
	}
	return service
}

// WithLanguage selects the language for service-manager output.
func (s *ServiceManager) WithLanguage(language string) *ServiceManager {
	if s != nil {
		s.language = i18n.NormalizeLanguage(language)
	}
	return s
}

// PrepareForStartup creates the standard system account and prepares
// standard system paths when called by root. It returns the account IDs for
// the caller to use after binding privileged sockets and handling any custom
// paths. A non-root process or an unsupported platform receives an identity with
// DropPrivileges false and no startup side effects.
func (s *ServiceManager) PrepareForStartup() (RuntimeIdentity, error) {
	if s == nil || s.name == "" {
		return RuntimeIdentity{}, errors.New("service name is required")
	}
	if !supportsPrivilegeDrop(runtime.GOOS) || !isElevated() {
		return RuntimeIdentity{}, nil
	}
	if err := prepareSystemServiceStartup(s.prepareSystemIdentity, s.refreshInstalledServiceDefinition); err != nil {
		return RuntimeIdentity{}, fmt.Errorf("prepare system service identity: %w", err)
	}
	serviceUser, err := lookupPlatformAccount(runtime.GOOS, s.accountName())
	if err != nil {
		return RuntimeIdentity{}, fmt.Errorf("lookup service account %s: %w", s.accountName(), err)
	}
	uid, err := parseID(serviceUser.Uid)
	if err != nil {
		return RuntimeIdentity{}, err
	}
	gid, err := parseID(serviceUser.Gid)
	if err != nil {
		return RuntimeIdentity{}, err
	}
	return RuntimeIdentity{UID: uid, GID: gid, DropPrivileges: true}, nil
}

func prepareSystemServiceStartup(prepareIdentity, refreshDefinition func() error) error {
	if err := prepareIdentity(); err != nil {
		return err
	}
	if err := refreshDefinition(); err != nil {
		log.Printf("WARNING: installed service definition refresh failed: %v", err)
	}
	return nil
}

func (s *ServiceManager) refreshInstalledServiceDefinition() error {
	if s == nil || s.name == "" {
		return errors.New("service name is required")
	}
	binaryPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve service binary path: %w", err)
	}
	switch runtime.GOOS {
	case "linux":
		if systemdUnitExists(s.systemdUnitPath()) {
			return refreshExistingServiceDefinition(s.systemdUnitPath(), []byte(s.systemdUnit(binaryPath)), 0o644, func() error {
				return s.runCommand("systemctl", "daemon-reload")
			})
		}
		if openRCServiceExists(s.openRCPath()) {
			return refreshExistingServiceDefinition(s.openRCPath(), []byte(s.openRCInitScript(binaryPath)), 0o755, nil)
		}
	case "darwin":
		if !isElevated() {
			return nil
		}
		path := filepath.Join("/Library/LaunchDaemons", s.launchLabel()+".plist")
		return refreshExistingServiceDefinition(path, []byte(s.launchdPlist(binaryPath, false)), 0o644, nil)
	}
	return nil
}

func refreshExistingServiceDefinition(path string, contents []byte, mode os.FileMode, reloadManager func() error) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect installed service definition %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("installed service definition is not a regular file: %s", path)
	}
	changed, err := rewriteInstalledServiceDefinition(path, contents, mode)
	if err != nil {
		return err
	}
	if changed && reloadManager != nil {
		return reloadManager()
	}
	return nil
}

func rewriteInstalledServiceDefinition(path string, contents []byte, mode os.FileMode) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect installed service definition %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("installed service definition is not a regular file: %s", path)
	}
	current, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("read installed service definition %s: %w", path, err)
	}
	if bytes.Equal(current, contents) {
		return false, nil
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".service-definition-*.tmp")
	if err != nil {
		return false, fmt.Errorf("create temporary service definition beside %s: %w", path, err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if _, err := temporary.Write(contents); err != nil {
		_ = temporary.Close()
		return false, fmt.Errorf("write temporary service definition: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return false, fmt.Errorf("sync temporary service definition: %w", err)
	}
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return false, fmt.Errorf("set temporary service definition mode: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return false, fmt.Errorf("sync temporary service definition mode: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return false, fmt.Errorf("close temporary service definition: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return false, fmt.Errorf("replace installed service definition %s: %w", path, err)
	}
	return true, nil
}

// Install installs and enables a system service when elevated, or the
// platform's per-user service when running without elevation. Starting is a
// separate operation so callers can report installation and startup errors
// independently.
func (s *ServiceManager) Install() error {
	if s == nil || s.name == "" {
		return errors.New("service name is required")
	}
	switch runtime.GOOS {
	case "linux":
		manager := detectLinuxManager()
		if isElevated() {
			if manager == managerSystemd {
				return s.installSystemdSystem()
			}
			if manager == managerOpenRC {
				return s.installOpenRCSystem()
			}
			return fmt.Errorf("no supported system service manager is available")
		}
		if manager == managerSystemd {
			return s.installSystemdUser()
		}
		return ErrNoUserService
	case "darwin":
		if isElevated() {
			return s.installLaunchDaemon()
		}
		return s.installLaunchAgent()
	case "windows":
		if isElevated() {
			return s.installWindowsSystem()
		}
		return s.installWindowsUser()
	default:
		return fmt.Errorf("unsupported platform: %s", runtime.GOOS)
	}
}

// Uninstall removes the installed system or per-user service.
func (s *ServiceManager) Uninstall() error {
	if s == nil || s.name == "" {
		return errors.New("service name is required")
	}
	switch runtime.GOOS {
	case "linux":
		if systemdUnitExists(s.systemdUnitPath()) {
			return s.uninstallSystemdSystem()
		}
		if openRCServiceExists(s.openRCPath()) {
			return s.uninstallOpenRCSystem()
		}
		return s.uninstallSystemdUser()
	case "darwin":
		if isElevated() {
			return s.uninstallLaunchDaemon()
		}
		return s.uninstallLaunchAgent()
	case "windows":
		if isElevated() {
			return s.uninstallWindowsSystem()
		}
		return s.uninstallWindowsUser()
	default:
		return fmt.Errorf("unsupported platform: %s", runtime.GOOS)
	}
}

// Start starts the installed service.
func (s *ServiceManager) Start() error {
	return s.withInstalledManager("start")
}

// Stop stops the installed service.
func (s *ServiceManager) Stop() error {
	return s.withInstalledManager("stop")
}

// Restart restarts the installed service.
func (s *ServiceManager) Restart() error {
	if err := s.Stop(); err != nil {
		return err
	}
	return s.Start()
}

// Reload asks the service manager to reload the service when supported.
func (s *ServiceManager) Reload() error {
	if runtime.GOOS == "linux" {
		if systemdUnitExists(s.systemdUnitPath()) {
			return s.runCommand("systemctl", "reload", s.name)
		}
		if openRCServiceExists(s.openRCPath()) {
			return s.runCommand("rc-service", s.name, "reload")
		}
		return s.runCommand("systemctl", "--user", "reload", s.name)
	}
	return s.Restart()
}

// Disable stops the service and prevents it from starting automatically.
func (s *ServiceManager) Disable() error {
	if runtime.GOOS == "linux" {
		if systemdUnitExists(s.systemdUnitPath()) {
			_ = s.runCommand("systemctl", "stop", s.name)
			return s.runCommand("systemctl", "disable", s.name)
		}
		if openRCServiceExists(s.openRCPath()) {
			_ = s.runCommand("rc-service", s.name, "stop")
			return s.runCommand("rc-update", "del", s.name, "default")
		}
		_ = s.runCommand("systemctl", "--user", "stop", s.name)
		return s.runCommand("systemctl", "--user", "disable", s.name)
	}
	if err := s.Stop(); err != nil {
		return err
	}
	return nil
}

// Status returns the service manager's active-state output.
func (s *ServiceManager) Status() (string, error) {
	if s == nil || s.name == "" {
		return "", errors.New("service name is required")
	}
	var output []byte
	var err error
	switch runtime.GOOS {
	case "linux":
		if systemdUnitExists(s.systemdUnitPath()) {
			output, err = exec.Command("systemctl", "is-active", s.name).CombinedOutput()
		} else if openRCServiceExists(s.openRCPath()) {
			output, err = exec.Command("rc-service", s.name, "status").CombinedOutput()
		} else {
			output, err = exec.Command("systemctl", "--user", "is-active", s.name).CombinedOutput()
		}
	case "darwin":
		output, err = exec.Command("launchctl", "list", s.launchLabel()).CombinedOutput()
	case "windows":
		if isElevated() {
			output, err = exec.Command("sc", "query", s.name).CombinedOutput()
		} else {
			output, err = exec.Command("schtasks", "/Query", "/TN", s.name, "/FO", "LIST").CombinedOutput()
		}
	default:
		return "", fmt.Errorf("unsupported platform: %s", runtime.GOOS)
	}
	status := strings.TrimSpace(string(output))
	if err != nil {
		return status, err
	}
	return status, nil
}

// IsRunning returns whether the service manager reports an active service.
func (s *ServiceManager) IsRunning() bool {
	status, err := s.Status()
	if err != nil {
		return false
	}
	return serviceStatusIsRunning(status)
}

func serviceStatusIsRunning(status string) bool {
	status = strings.ToLower(strings.TrimSpace(status))
	if status == "active" || strings.Contains(status, "running") || strings.Contains(status, "started") {
		return true
	}
	for _, line := range strings.Split(status, "\n") {
		key, value, found := strings.Cut(line, "=")
		if !found || strings.TrimSpace(key) != "pid" {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(value))
		return err == nil && pid > 0
	}
	return false
}

// SuggestedStartCommand returns a command only when this service has a detected
// platform service definition. It never installs or starts the service.
func (s *ServiceManager) SuggestedStartCommand() (string, bool) {
	if s == nil || strings.TrimSpace(s.name) == "" {
		return "", false
	}
	switch runtime.GOOS {
	case "linux":
		if systemdUnitExists(s.systemdUnitPath()) {
			return "systemctl start " + s.name, true
		}
		if openRCServiceExists(s.openRCPath()) {
			return "rc-service " + s.name + " start", true
		}
		home, err := os.UserHomeDir()
		if err == nil && fileExists(filepath.Join(home, ".config", "systemd", "user", s.name+".service")) {
			return "systemctl --user start " + s.name, true
		}
	case "darwin":
		if isElevated() {
			path := filepath.Join("/Library/LaunchDaemons", s.launchLabel()+".plist")
			if fileExists(path) {
				return "launchctl load " + strconv.Quote(path), true
			}
		} else if home, err := os.UserHomeDir(); err == nil {
			path := filepath.Join(home, "Library", "LaunchAgents", s.launchLabel()+".plist")
			if fileExists(path) {
				return "launchctl load " + strconv.Quote(path), true
			}
		}
	case "windows":
		if isElevated() {
			if exec.Command("sc", "query", s.name).Run() == nil {
				return "sc start " + s.name, true
			}
		} else if exec.Command("schtasks", "/Query", "/TN", s.name).Run() == nil {
			return "schtasks /Run /TN " + s.name, true
		}
	}
	return "", false
}

func (s *ServiceManager) withInstalledManager(action string) error {
	if s == nil || s.name == "" {
		return errors.New("service name is required")
	}
	switch runtime.GOOS {
	case "linux":
		if systemdUnitExists(s.systemdUnitPath()) {
			return s.runCommand("systemctl", action, s.name)
		}
		if openRCServiceExists(s.openRCPath()) {
			return s.runCommand("rc-service", s.name, action)
		}
		return s.runCommand("systemctl", "--user", action, s.name)
	case "darwin":
		return s.runCommand("launchctl", action, s.launchLabel())
	case "windows":
		if isElevated() {
			return s.runCommand("sc", action, s.name)
		}
		if action == "start" {
			return s.runCommand("schtasks", "/Run", "/TN", s.name)
		}
		if action == "stop" {
			return s.runCommand("schtasks", "/End", "/TN", s.name)
		}
		return errors.New("the Windows user task supports start and stop; use restart for other actions")
	default:
		return fmt.Errorf("unsupported platform: %s", runtime.GOOS)
	}
}

func (s *ServiceManager) installSystemdSystem() error {
	if err := s.prepareSystemIdentity(); err != nil {
		return err
	}
	binaryPath, err := os.Executable()
	if err != nil {
		return err
	}
	unit := s.systemdUnit(binaryPath)
	if err := writeServiceFile(s.systemdUnitPath(), []byte(unit), 0o644); err != nil {
		return err
	}
	if err := s.runCommand("systemctl", "daemon-reload"); err != nil {
		return err
	}
	return s.runCommand("systemctl", "enable", s.name)
}

func (s *ServiceManager) systemdUnit(binaryPath string) string {
	configDir, dataDir, cacheDir, logDir, backupDir, runtimeDir := s.systemPaths()
	runtimeDirectory := strings.TrimPrefix(runtimeDir, string(filepath.Separator)+"run"+string(filepath.Separator))
	return fmt.Sprintf(`[Unit]
Description=%s service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=%s
Environment=HOME=%s
Environment=CONFIG_DIR=%s
Environment=DATA_DIR=%s
Environment=CACHE_DIR=%s
Environment=LOG_DIR=%s
Environment=BACKUP_DIR=%s
Environment=DATABASE_DIR=%s
RuntimeDirectory=%s
RuntimeDirectoryMode=0755
ExecStart=%s
Restart=on-failure
RestartSec=5
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
	`, s.name, dataDir, dataDir,
		configDir, dataDir, cacheDir, logDir, backupDir, filepath.Join(dataDir, "db"), runtimeDirectory, binaryPath)
}

func (s *ServiceManager) uninstallSystemdSystem() error {
	_ = s.runCommand("systemctl", "stop", s.name)
	_ = s.runCommand("systemctl", "disable", s.name)
	if err := removeIfExists(s.systemdUnitPath()); err != nil {
		return err
	}
	if err := s.runCommand("systemctl", "daemon-reload"); err != nil {
		return err
	}
	return s.cleanupLinuxSystemInstall()
}

func (s *ServiceManager) installOpenRCSystem() error {
	if err := s.prepareSystemIdentity(); err != nil {
		return err
	}
	binaryPath, err := os.Executable()
	if err != nil {
		return err
	}
	script := s.openRCInitScript(binaryPath)
	if err := writeServiceFile(s.openRCPath(), []byte(script), 0o755); err != nil {
		return err
	}
	return s.runCommand("rc-update", "add", s.name, "default")
}

func (s *ServiceManager) openRCInitScript(binaryPath string) string {
	configDir, dataDir, cacheDir, logDir, backupDir, runtimeDir := s.systemPaths()
	orgDir := s.orgOrName()
	account := s.accountName()
	script := fmt.Sprintf(`#!/sbin/openrc-run
name=%q
description=%q
command=%q
command_args=""
command_background=true
pidfile=%q
output_log=%q
error_log=%q
export HOME=%q CONFIG_DIR=%q DATA_DIR=%q CACHE_DIR=%q LOG_DIR=%q BACKUP_DIR=%q DATABASE_DIR=%q

depend() {
	need net
	after firewall
	use dns logger
}

start_pre() {
	checkpath -d -m 0755 %q
	checkpath -d -m 0755 %q
	checkpath -d -m 0755 -o %s:%s %q
	checkpath -d -m 0755 -o %s:%s %q
}
	`, s.name, s.name+" service", binaryPath,
		filepath.Join("/var/run", orgDir+"-"+s.name+".pid"),
		filepath.Join(logDir, "server.log"), filepath.Join(logDir, "error.log"),
		dataDir, configDir, dataDir, cacheDir, logDir, backupDir, filepath.Join(dataDir, "db"),
		filepath.Join("/var/run", orgDir), filepath.Join("/var/log", orgDir),
		account, account, runtimeDir, account, account, logDir)
	return script
}

func (s *ServiceManager) uninstallOpenRCSystem() error {
	_ = s.runCommand("rc-service", s.name, "stop")
	_ = s.runCommand("rc-update", "del", s.name, "default")
	if err := removeIfExists(s.openRCPath()); err != nil {
		return err
	}
	return s.cleanupLinuxSystemInstall()
}

func (s *ServiceManager) installSystemdUser() error {
	binaryPath, err := os.Executable()
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	unitPath := filepath.Join(home, ".config", "systemd", "user", s.name+".service")
	unit := fmt.Sprintf(`[Unit]
Description=%s user service
After=default.target

[Service]
Type=simple
ExecStart=%s
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`, s.name, binaryPath)
	if err := writeServiceFile(unitPath, []byte(unit), 0o644); err != nil {
		return err
	}
	if err := s.runCommand("systemctl", "--user", "daemon-reload"); err != nil {
		return err
	}
	return s.runCommand("systemctl", "--user", "enable", s.name)
}

func (s *ServiceManager) uninstallSystemdUser() error {
	_ = s.runCommand("systemctl", "--user", "stop", s.name)
	_ = s.runCommand("systemctl", "--user", "disable", s.name)
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if err := removeIfExists(filepath.Join(home, ".config", "systemd", "user", s.name+".service")); err != nil {
		return err
	}
	if err := s.runCommand("systemctl", "--user", "daemon-reload"); err != nil {
		return err
	}
	return s.cleanupServiceDirectories()
}

func (s *ServiceManager) installLaunchDaemon() error {
	if err := s.prepareSystemIdentity(); err != nil {
		return err
	}
	binaryPath, err := os.Executable()
	if err != nil {
		return err
	}
	plist := s.launchdPlist(binaryPath, false)
	path := filepath.Join("/Library/LaunchDaemons", s.launchLabel()+".plist")
	if err := writeServiceFile(path, []byte(plist), 0o644); err != nil {
		return err
	}
	return s.runCommand("launchctl", "load", path)
}

func (s *ServiceManager) installLaunchAgent() error {
	binaryPath, err := os.Executable()
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	path := filepath.Join(home, "Library", "LaunchAgents", s.launchLabel()+".plist")
	if err := writeServiceFile(path, []byte(s.launchdPlist(binaryPath, true)), 0o644); err != nil {
		return err
	}
	return s.runCommand("launchctl", "load", path)
}

func (s *ServiceManager) launchdPlist(binaryPath string, userAgent bool) string {
	label := s.launchLabel()
	runAtLoad := "true"
	if userAgent {
		runAtLoad = "true"
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>%s</string>
<key>ProgramArguments</key><array><string>%s</string></array>
<key>RunAtLoad</key><%s/>
<key>KeepAlive</key><true/>
</dict></plist>
`, label, binaryPath, runAtLoad)
}

func (s *ServiceManager) uninstallLaunchDaemon() error {
	path := filepath.Join("/Library/LaunchDaemons", s.launchLabel()+".plist")
	_ = s.runCommand("launchctl", "unload", path)
	if err := removeIfExists(path); err != nil {
		return err
	}
	return s.cleanupServiceDirectories()
}

func (s *ServiceManager) uninstallLaunchAgent() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	path := filepath.Join(home, "Library", "LaunchAgents", s.launchLabel()+".plist")
	_ = s.runCommand("launchctl", "unload", path)
	if err := removeIfExists(path); err != nil {
		return err
	}
	return s.cleanupServiceDirectories()
}

func (s *ServiceManager) installWindowsSystem() error {
	binaryPath, err := os.Executable()
	if err != nil {
		return err
	}
	return s.runCommand("sc", "create", s.name, "binPath=", binaryPath, "start=", "auto", "obj=", `NT SERVICE\`+s.name)
}

func (s *ServiceManager) uninstallWindowsSystem() error {
	_ = s.runCommand("sc", "stop", s.name)
	if err := s.runCommand("sc", "delete", s.name); err != nil {
		return err
	}
	return s.cleanupServiceDirectories()
}

func (s *ServiceManager) installWindowsUser() error {
	binaryPath, err := os.Executable()
	if err != nil {
		return err
	}
	return s.runCommand("schtasks", "/Create", "/TN", s.name, "/TR", fmt.Sprintf("\"%s\"", binaryPath), "/SC", "ONLOGON", "/F")
}

func (s *ServiceManager) uninstallWindowsUser() error {
	if err := s.runCommand("schtasks", "/Delete", "/TN", s.name, "/F"); err != nil {
		return err
	}
	return s.cleanupServiceDirectories()
}

func (s *ServiceManager) prepareSystemIdentity() error {
	if !supportsPrivilegeDrop(runtime.GOOS) {
		return nil
	}
	if !safePathComponent(s.name) || (s.org != "" && !safePathComponent(s.org)) {
		return errors.New("refusing to prepare service paths with an unsafe service name or organization")
	}
	configDir, dataDir, cacheDir, logDir, backupDir, runtimeDir := s.systemPaths()
	accountCreated := false
	if _, err := lookupPlatformAccount(runtime.GOOS, s.accountName()); errors.Is(err, user.UnknownUserError(s.accountName())) {
		accountCreated = true
	} else if err != nil {
		return fmt.Errorf("look up service account %s: %w", s.accountName(), err)
	}
	if err := ensurePlatformAccount(runtime.GOOS, s.accountName(), dataDir); err != nil {
		return err
	}
	serviceUser, err := lookupPlatformAccount(runtime.GOOS, s.accountName())
	if err != nil {
		return fmt.Errorf("lookup service account %s: %w", s.accountName(), err)
	}
	uid, err := parseID(serviceUser.Uid)
	if err != nil {
		return err
	}
	gid, err := parseID(serviceUser.Gid)
	if err != nil {
		return err
	}
	paths := []string{configDir, dataDir, filepath.Join(dataDir, "db"), filepath.Join(dataDir, "security"), cacheDir, logDir, runtimeDir}
	for _, path := range paths {
		if err := os.MkdirAll(path, 0o755); err != nil {
			return fmt.Errorf("create service directory %s: %w", path, err)
		}
	}
	if runtime.GOOS == "darwin" {
		if err := s.migrateLegacyDarwinAccount([]string{configDir, dataDir, logDir, cacheDir}, uid, gid); err != nil {
			return err
		}
	}
	for _, path := range paths {
		if err := os.Chown(path, uid, gid); err != nil {
			return fmt.Errorf("set ownership for service directory %s: %w", path, err)
		}
	}
	if err := os.Chmod(configDir, 0o700); err != nil {
		return fmt.Errorf("set config directory permissions: %w", err)
	}
	if accountCreated {
		marker := serviceAccountMarkerPath(s, dataDir)
		contents := fmt.Sprintf("%d:%d\n", uid, gid)
		if err := os.WriteFile(marker, []byte(contents), 0o600); err != nil {
			return fmt.Errorf("record service account ownership: %w", err)
		}
		if err := os.Chmod(marker, 0o600); err != nil {
			return fmt.Errorf("protect service account ownership record: %w", err)
		}
	}
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		return fmt.Errorf("create backup directory %s: %w", backupDir, err)
	}
	if err := os.Chown(backupDir, uid, gid); err != nil {
		fmt.Fprintln(os.Stderr, i18n.TranslateFormat(s.language, "cli.startup.backup_ownership_warning", map[string]string{"path": backupDir, "error": err.Error()}))
	}
	return nil
}

func (s *ServiceManager) migrateLegacyDarwinAccount(directories []string, uid, gid int) error {
	legacyName := "_" + s.accountName()
	legacyAccount, err := lookupPlatformAccount("darwin", legacyName)
	if errors.Is(err, user.UnknownUserError(legacyName)) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("look up legacy macOS service account %s: %w", legacyName, err)
	}
	legacyUID, err := parseID(legacyAccount.Uid)
	if err != nil {
		return fmt.Errorf("read legacy macOS service account %s UID: %w", legacyName, err)
	}
	legacyGID, err := parseID(legacyAccount.Gid)
	if err != nil {
		return fmt.Errorf("read legacy macOS service account %s GID: %w", legacyName, err)
	}
	marker := filepath.Join(directories[1], ".legacy-service-account-migrated")
	return migrateLegacyDirectoryOwnership(directories, marker, legacyName, s.accountName(), legacyUID, legacyGID, uid, gid)
}

func migrateLegacyDirectoryOwnership(directories []string, marker, legacyName, canonicalName string, legacyUID, legacyGID, uid, gid int) error {
	if info, err := os.Lstat(marker); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("legacy macOS service account migration marker is not a regular file: %s", marker)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect legacy macOS service account migration marker: %w", err)
	}
	lock := marker + ".lock"
	lockFile, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("legacy macOS service account migration is already in progress: %s", legacyName)
	}
	if err != nil {
		return fmt.Errorf("claim legacy macOS service account migration: %w", err)
	}
	_ = lockFile.Close()
	defer func() { _ = os.Remove(lock) }()
	for _, directory := range directories {
		if err := filepath.WalkDir(directory, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			owned, err := pathOwnedByUID(path, legacyUID)
			if err != nil {
				return err
			}
			if !owned {
				return nil
			}
			if err := os.Lchown(path, uid, gid); err != nil {
				return fmt.Errorf("re-own legacy application path %s: %w", path, err)
			}
			return nil
		}); err != nil {
			return fmt.Errorf("migrate legacy macOS application directory %s: %w", directory, err)
		}
	}
	file, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("record legacy macOS service account migration: %w", err)
	}
	if _, err := fmt.Fprintf(file, "%d:%d -> %d:%d\n", legacyUID, legacyGID, uid, gid); err != nil {
		_ = file.Close()
		return fmt.Errorf("write legacy macOS service account migration marker: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close legacy macOS service account migration marker: %w", err)
	}
	log.Printf("WARN: migrated application directory ownership from legacy macOS service account %s to %s; remove %s manually when no longer needed", legacyName, canonicalName, legacyName)
	return nil
}

func (s *ServiceManager) cleanupLinuxSystemInstall() error {
	if !safePathComponent(s.name) || (s.org != "" && !safePathComponent(s.org)) {
		return errors.New("refusing to remove service data with an unsafe service name or organization")
	}
	configDir, dataDir, cacheDir, logDir, backupDir, runtimeDir := s.systemPaths()
	marker := serviceAccountMarkerPath(s, dataDir)
	if identity, err := os.ReadFile(marker); err == nil {
		parts := strings.Split(strings.TrimSpace(string(identity)), ":")
		if len(parts) != 2 {
			return errors.New("service account ownership record is invalid; refusing to remove the account")
		}
		uid, uidErr := strconv.Atoi(parts[0])
		gid, gidErr := strconv.Atoi(parts[1])
		account, lookupErr := user.Lookup(s.accountName())
		if uidErr != nil || gidErr != nil || lookupErr != nil {
			return errors.New("service account ownership record cannot be verified; refusing to remove the account")
		}
		actualUID, uidParseErr := parseID(account.Uid)
		actualGID, gidParseErr := parseID(account.Gid)
		if uidParseErr != nil || gidParseErr != nil || actualUID != uid || actualGID != gid {
			return errors.New("service account no longer matches its ownership record; refusing to remove the account")
		}
		if err := runFirstAvailable([][]string{{"userdel", s.accountName()}, {"deluser", s.accountName()}}); err != nil {
			return fmt.Errorf("remove service account %s: %w", s.accountName(), err)
		}
		group, groupErr := user.LookupGroup(s.accountName())
		if groupErr == nil {
			actualGroupID, parseErr := parseID(group.Gid)
			if parseErr != nil || actualGroupID != gid {
				return errors.New("service group no longer matches its ownership record; refusing to remove the group")
			}
			if err := runFirstAvailable([][]string{{"groupdel", s.accountName()}, {"delgroup", s.accountName()}}); err != nil {
				return fmt.Errorf("remove service group %s: %w", s.accountName(), err)
			}
		} else if !errors.Is(groupErr, user.UnknownGroupError(s.accountName())) {
			return fmt.Errorf("look up service group %s: %w", s.accountName(), groupErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read service account ownership record: %w", err)
	}
	for _, dir := range []string{configDir, dataDir, cacheDir, logDir, backupDir, runtimeDir} {
		if err := os.RemoveAll(dir); err != nil {
			return fmt.Errorf("remove service data directory %s: %w", dir, err)
		}
	}
	if err := removeIfExists(marker); err != nil {
		return err
	}
	return removeIfExists(filepath.Join("/run", s.orgOrName()+"-"+s.name+".pid"))
}

func (s *ServiceManager) cleanupServiceDirectories() error {
	if !safePathComponent(s.name) || (s.org != "" && !safePathComponent(s.org)) {
		return errors.New("refusing to remove service data with an unsafe service name or organization")
	}
	configDir, dataDir, cacheDir, logDir, backupDir, runtimeDir := s.systemPaths()
	for _, dir := range []string{configDir, dataDir, cacheDir, logDir, backupDir, runtimeDir} {
		if dir == "" {
			continue
		}
		if err := os.RemoveAll(dir); err != nil {
			return fmt.Errorf("remove service data directory %s: %w", dir, err)
		}
	}
	if runtime.GOOS == "darwin" && !isElevated() {
		if err := removeIfExists(filepath.Join(configDir, s.name+".pid")); err != nil {
			return err
		}
	}
	if runtime.GOOS == "linux" {
		return removeIfExists(filepath.Join("/run", s.orgOrName()+"-"+s.name+".pid"))
	}
	return nil
}

func serviceAccountMarkerPath(s *ServiceManager, dataDir string) string {
	return filepath.Join(filepath.Dir(dataDir), "."+s.name+".service-account-created")
}

func safePathComponent(value string) bool {
	return value != "" && value != "." && value != ".." && filepath.Base(value) == value && !strings.ContainsRune(value, 0)
}

func supportsPrivilegeDrop(goos string) bool {
	return goos == "linux" || goos == "darwin" || goos == "freebsd"
}

func ensurePlatformAccount(goos, name, home string) error {
	if account, err := lookupPlatformAccount(goos, name); err == nil {
		uid, uidErr := parseID(account.Uid)
		gid, gidErr := parseID(account.Gid)
		shell, shellErr := passwdShell(account.Username)
		if uidErr != nil || gidErr != nil || shellErr != nil || uid < 1 || uid > 999 || gid < 1 || gid > 999 || !isNoLoginShell(shell) {
			return fmt.Errorf("existing account %s is not a reusable service account (UID/GID must be 1-999 and shell must disable login)", name)
		}
		return nil
	} else if !errors.Is(err, user.UnknownUserError(name)) {
		return fmt.Errorf("look up service account %s: %w", name, err)
	}
	if group, err := lookupPlatformGroup(goos, name); err == nil {
		return fmt.Errorf("service group %s already exists with GID %s but service account is absent", name, group.Gid)
	} else if !errors.Is(err, user.UnknownGroupError(name)) {
		return fmt.Errorf("look up service group %s: %w", name, err)
	}

	id, err := allocateServiceIDRange(goos)
	if err != nil {
		return err
	}
	groupCommands, userCommands := serviceAccountCommands(goos, name, home, id)
	if err := runAccountCommands(goos, groupCommands); err != nil {
		return fmt.Errorf("create service group %s with GID %d: %w", name, id, err)
	}
	userErr := runAccountCommands(goos, userCommands)
	if userErr != nil {
		return fmt.Errorf("create service account %s with UID/GID %d: %w", name, id, userErr)
	}
	account, err := lookupPlatformAccount(goos, name)
	if err != nil {
		return fmt.Errorf("verify created service account %s: %w", name, err)
	}
	uid, uidErr := parseID(account.Uid)
	gid, gidErr := parseID(account.Gid)
	shell, shellErr := passwdShell(account.Username)
	if uidErr != nil || gidErr != nil || shellErr != nil || uid != id || gid != id || !isNoLoginShell(shell) {
		return fmt.Errorf("created service account %s does not match requested UID/GID %d or has a login shell", name, id)
	}
	return nil
}

func runAccountCommands(goos string, commands [][]string) error {
	if goos != "darwin" {
		return runFirstAvailable(commands)
	}
	for _, args := range commands {
		if len(args) == 0 {
			continue
		}
		cmd := exec.Command(args[0], args[1:]...)
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %w: %s", args[0], err, strings.TrimSpace(string(output)))
		}
	}
	return nil
}

func serviceAccountCommands(goos, name, home string, id int) ([][]string, [][]string) {
	idText := strconv.Itoa(id)
	comment := name + " service account"
	switch goos {
	case "darwin":
		groupPath, userPath := "/Groups/"+name, "/Users/"+name
		return [][]string{
			{"dscl", ".", "-create", groupPath},
			{"dscl", ".", "-create", groupPath, "PrimaryGroupID", idText},
			{"dscl", ".", "-create", groupPath, "Password", "*"},
		}, [][]string{
			{"dscl", ".", "-create", userPath},
			{"dscl", ".", "-create", userPath, "UniqueID", idText},
			{"dscl", ".", "-create", userPath, "PrimaryGroupID", idText},
			{"dscl", ".", "-create", userPath, "UserShell", "/usr/bin/false"},
			{"dscl", ".", "-create", userPath, "RealName", comment},
			{"dscl", ".", "-create", userPath, "NFSHomeDirectory", home},
			{"dscl", ".", "-create", userPath, "Password", "*"},
			{"dscl", ".", "-create", userPath, "IsHidden", "1"},
		}
	case "freebsd":
		return [][]string{{"pw", "groupadd", "-n", name, "-g", idText}}, [][]string{{"pw", "useradd", "-n", name, "-u", idText, "-g", idText, "-d", home, "-s", "/usr/sbin/nologin", "-c", comment}}
	default:
		return [][]string{{"groupadd", "--system", "--gid", idText, name}, {"addgroup", "-S", "-g", idText, name}}, [][]string{
			{"useradd", "--system", "--uid", idText, "--gid", idText, "--no-create-home", "--home-dir", home, "--shell", "/usr/sbin/nologin", "--comment", comment, name},
			{"adduser", "-S", "-D", "-H", "-u", idText, "-G", name, "-h", home, "-s", "/sbin/nologin", "-g", comment, name},
		}
	}
}

func isNoLoginShell(shell string) bool {
	switch filepath.Clean(shell) {
	case "/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false":
		return true
	default:
		return false
	}
}

func passwdShell(name string) (string, error) {
	if runtime.GOOS == "darwin" {
		output, err := exec.Command("dscl", ".", "-read", "/Users/"+name, "UserShell").Output()
		if err != nil {
			return "", fmt.Errorf("read directory-service account shell for %s: %w", name, err)
		}
		if shell := parseDirectoryServiceAttributes(string(output))["UserShell"]; shell != "" {
			return shell, nil
		}
		return "", fmt.Errorf("directory-service account %s has no shell attribute", name)
	}
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.Split(line, ":")
		if len(parts) >= 7 && parts[0] == name {
			return parts[6], nil
		}
	}
	return "", fmt.Errorf("account %s is not present in /etc/passwd", name)
}

func allocateServiceIDRange(goos string) (int, error) {
	min, max := 200, 899
	if goos == "darwin" {
		max = 399
	}
	for id := max; id >= min; id-- {
		if reservedServiceIDs[id] {
			continue
		}
		uidInUse, err := platformIDInUse(goos, true, id)
		if err != nil {
			return 0, fmt.Errorf("check service UID %d: %w", id, err)
		}
		if uidInUse {
			continue
		}
		gidInUse, err := platformIDInUse(goos, false, id)
		if err != nil {
			return 0, fmt.Errorf("check service GID %d: %w", id, err)
		}
		if gidInUse {
			continue
		}
		if localIDInUse("/etc/passwd", id, 2) || localIDInUse("/etc/group", id, 2) {
			continue
		}
		return id, nil
	}
	return 0, fmt.Errorf("no available UID/GID in safe %s range %d-%d", goos, min, max)
}

func lookupPlatformAccount(goos, name string) (*user.User, error) {
	if goos != "darwin" {
		return user.Lookup(name)
	}
	entries, err := exec.Command("dscl", ".", "-list", "/Users").Output()
	if err != nil {
		return nil, fmt.Errorf("list directory-service users: %w", err)
	}
	found := false
	for _, entry := range strings.Fields(string(entries)) {
		if entry == name {
			found = true
			break
		}
	}
	if !found {
		return nil, user.UnknownUserError(name)
	}
	output, err := exec.Command("dscl", ".", "-read", "/Users/"+name).Output()
	if err != nil {
		return nil, fmt.Errorf("read directory-service account %s: %w", name, err)
	}
	attributes := parseDirectoryServiceAttributes(string(output))
	uid, uidErr := strconv.Atoi(attributes["UniqueID"])
	gid, gidErr := strconv.Atoi(attributes["PrimaryGroupID"])
	if uidErr != nil || gidErr != nil {
		return nil, fmt.Errorf("directory-service account %s has invalid UID or GID", name)
	}
	return &user.User{Username: name, Uid: strconv.Itoa(uid), Gid: strconv.Itoa(gid), Name: attributes["RealName"], HomeDir: attributes["NFSHomeDirectory"]}, nil
}

func lookupPlatformGroup(goos, name string) (*user.Group, error) {
	if goos != "darwin" {
		return user.LookupGroup(name)
	}
	entries, err := exec.Command("dscl", ".", "-list", "/Groups").Output()
	if err != nil {
		return nil, fmt.Errorf("list directory-service groups: %w", err)
	}
	found := false
	for _, entry := range strings.Fields(string(entries)) {
		if entry == name {
			found = true
			break
		}
	}
	if !found {
		return nil, user.UnknownGroupError(name)
	}
	output, err := exec.Command("dscl", ".", "-read", "/Groups/"+name, "PrimaryGroupID").Output()
	if err != nil {
		return nil, fmt.Errorf("read directory-service group %s: %w", name, err)
	}
	attributes := parseDirectoryServiceAttributes(string(output))
	if _, err := strconv.Atoi(attributes["PrimaryGroupID"]); err != nil {
		return nil, fmt.Errorf("directory-service group %s has invalid GID", name)
	}
	return &user.Group{Name: name, Gid: attributes["PrimaryGroupID"]}, nil
}

func platformIDInUse(goos string, userID bool, id int) (bool, error) {
	if goos != "darwin" {
		if userID {
			_, err := user.LookupId(strconv.Itoa(id))
			if err == nil {
				return true, nil
			}
			if !errors.Is(err, user.UnknownUserIdError(id)) {
				return false, err
			}
			return localIDInUse("/etc/passwd", id, 2), nil
		}
		_, err := user.LookupGroupId(strconv.Itoa(id))
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, user.UnknownGroupIdError(strconv.Itoa(id))) {
			return false, err
		}
		return localIDInUse("/etc/group", id, 2), nil
	}
	path, attribute := "/Groups", "PrimaryGroupID"
	if userID {
		path, attribute = "/Users", "UniqueID"
	}
	output, err := exec.Command("dscl", ".", "-search", path, attribute, strconv.Itoa(id)).Output()
	if err != nil {
		return false, fmt.Errorf("query directory-service IDs: %w", err)
	}
	return strings.TrimSpace(string(output)) != "", nil
}

func parseDirectoryServiceAttributes(output string) map[string]string {
	attributes := make(map[string]string)
	for _, line := range strings.Split(output, "\n") {
		key, value, found := strings.Cut(line, ":")
		if found {
			attributes[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return attributes
}

var reservedServiceIDs = map[int]bool{
	65534: true,
	999:   true, 998: true, 997: true, 996: true, 995: true, 994: true,
	993: true, 992: true, 991: true, 990: true, 989: true, 988: true,
	987: true, 986: true, 985: true, 984: true, 983: true, 982: true,
	981: true, 980: true,
	101: true, 102: true, 103: true, 104: true, 105: true,
	106: true, 107: true, 108: true, 109: true, 110: true,
	170: true, 171: true, 172: true, 173: true, 174: true,
	175: true, 176: true, 177: true, 178: true, 179: true,
}

func localIDInUse(path string, id, field int) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.Split(line, ":")
		if len(parts) <= field {
			continue
		}
		value, err := strconv.Atoi(parts[field])
		if err == nil && value == id {
			return true
		}
	}
	return false
}

func (s *ServiceManager) systemPaths() (configDir, dataDir, cacheDir, logDir, backupDir, runtimeDir string) {
	base := s.org
	if base == "" {
		base = s.name
	}
	if runtime.GOOS == "windows" {
		if isElevated() {
			root := windowsProgramDataDir()
			configDir = filepath.Join(root, base, s.name)
			dataDir = filepath.Join(configDir, "data")
			cacheDir = filepath.Join(configDir, "cache")
			logDir = filepath.Join(configDir, "logs")
			backupDir = filepath.Join(root, "Backups", base, s.name)
		} else {
			root := windowsLocalAppDataDir()
			configDir = filepath.Join(windowsAppDataDir(), base, s.name)
			dataDir = filepath.Join(root, base, s.name)
			cacheDir = filepath.Join(dataDir, "cache")
			logDir = filepath.Join(dataDir, "logs")
			backupDir = filepath.Join(root, "Backups", base, s.name)
		}
		return
	}

	if runtime.GOOS == "darwin" {
		if isElevated() {
			configDir = filepath.Join("/Library/Application Support", base, s.name)
			dataDir = filepath.Join(configDir, "data")
			cacheDir = filepath.Join("/Library/Caches", base, s.name)
			logDir = filepath.Join("/Library/Logs", base, s.name)
			backupDir = filepath.Join("/Library/Backups", base, s.name)
		} else {
			home, _ := os.UserHomeDir()
			configDir = filepath.Join(home, "Library", "Application Support", base, s.name)
			dataDir = configDir
			cacheDir = filepath.Join(home, "Library", "Caches", base, s.name)
			logDir = filepath.Join(home, "Library", "Logs", base, s.name)
			backupDir = filepath.Join(home, "Library", "Backups", base, s.name)
		}
		if isElevated() {
			runtimeDir = filepath.Join("/var/run", base, s.name)
		} else {
			runtimeDir = dataDir
		}
		return
	}

	if runtime.GOOS == "freebsd" || runtime.GOOS == "openbsd" || runtime.GOOS == "netbsd" {
		if isElevated() {
			configDir = filepath.Join("/usr/local/etc", base, s.name)
			dataDir = filepath.Join("/var/db", base, s.name)
			cacheDir = filepath.Join("/var/cache", base, s.name)
			logDir = filepath.Join("/var/log", base, s.name)
			backupDir = filepath.Join("/var/backups", base, s.name)
		} else {
			home, _ := os.UserHomeDir()
			configDir = filepath.Join(home, ".config", base, s.name)
			dataDir = filepath.Join(home, ".local", "share", base, s.name)
			cacheDir = filepath.Join(home, ".cache", base, s.name)
			logDir = filepath.Join(home, ".local", "log", base, s.name)
			backupDir = filepath.Join(home, ".local", "share", "Backups", base, s.name)
		}
		if isElevated() {
			runtimeDir = filepath.Join("/var/run", base, s.name)
		} else {
			runtimeDir = dataDir
		}
		return
	}

	if isElevated() {
		configDir = filepath.Join("/etc", base, s.name)
		dataDir = filepath.Join("/var/lib", base, s.name)
		cacheDir = filepath.Join("/var/cache", base, s.name)
		logDir = filepath.Join("/var/log", base, s.name)
		backupDir = filepath.Join("/mnt/Backups", base, s.name)
		runtimeDir = filepath.Join("/run", base, s.name)
	} else {
		home, _ := os.UserHomeDir()
		configDir = filepath.Join(home, ".config", base, s.name)
		dataDir = filepath.Join(home, ".local", "share", base, s.name)
		cacheDir = filepath.Join(home, ".cache", base, s.name)
		logDir = filepath.Join(home, ".local", "log", base, s.name)
		backupDir = filepath.Join(home, ".local", "share", "Backups", base, s.name)
		runtimeDir = dataDir
	}
	return
}

func windowsAppDataDir() string {
	if path := os.Getenv("APPDATA"); path != "" {
		return path
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "AppData", "Roaming")
}

func windowsLocalAppDataDir() string {
	if path := os.Getenv("LOCALAPPDATA"); path != "" {
		return path
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "AppData", "Local")
}

func windowsProgramDataDir() string {
	if path := os.Getenv("PROGRAMDATA"); path != "" {
		return path
	}
	if drive := os.Getenv("SystemDrive"); drive != "" {
		return filepath.Join(drive+string(filepath.Separator), "ProgramData")
	}
	return filepath.Join("C:"+string(filepath.Separator), "ProgramData")
}

func (s *ServiceManager) accountName() string { return strings.ToLower(s.name) }
func (s *ServiceManager) orgOrName() string {
	if s.org != "" {
		return s.org
	}
	return s.name
}

func (s *ServiceManager) systemdUnitPath() string {
	return filepath.Join("/etc", "systemd", "system", s.name+".service")
}

func (s *ServiceManager) openRCPath() string {
	return filepath.Join("/etc", "init.d", s.name)
}

func (s *ServiceManager) launchLabel() string { return s.name }

func detectLinuxManager() managerKind {
	if os.Getenv("INVOCATION_ID") != "" || os.Getenv("SYSTEMD_EXEC_PID") != "" || directoryExists("/run/systemd/system") {
		return managerSystemd
	}
	if os.Getenv("RC_SVCNAME") != "" || directoryExists("/run/openrc") || fileExists("/run/openrc/softlevel") {
		return managerOpenRC
	}
	return ""
}

func isElevated() bool {
	return isPrivilegedContext()
}

// IsElevated reports whether the current process has administrator privileges.
func IsElevated() bool { return isElevated() }

func systemdUnitExists(path string) bool   { return fileExists(path) }
func openRCServiceExists(path string) bool { return fileExists(path) }
func directoryExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func writeServiceFile(path string, contents []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create service directory %s: %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, contents, mode); err != nil {
		return fmt.Errorf("write service file %s: %w", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("set service file mode %s: %w", path, err)
	}
	return nil
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove service file %s: %w", path, err)
	}
	return nil
}

func parseID(value string) (int, error) {
	id, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("invalid account ID %q: %w", value, err)
	}
	return id, nil
}

func runFirstAvailable(commands [][]string) error {
	var lastErr error
	for _, args := range commands {
		if len(args) == 0 {
			continue
		}
		if _, err := exec.LookPath(args[0]); err != nil {
			lastErr = err
			continue
		}
		cmd := exec.Command(args[0], args[1:]...)
		if output, err := cmd.CombinedOutput(); err != nil {
			lastErr = fmt.Errorf("%s: %w: %s", args[0], err, strings.TrimSpace(string(output)))
			continue
		}
		return nil
	}
	if lastErr == nil {
		lastErr = errors.New("no supported account command is available")
	}
	return lastErr
}

func (s *ServiceManager) runCommand(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	if output, err := cmd.CombinedOutput(); err != nil {
		message := strings.TrimSpace(string(output))
		if message == "" {
			return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
		}
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, message)
	}
	return nil
}
