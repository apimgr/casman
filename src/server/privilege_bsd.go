//go:build darwin || freebsd

package server

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/service"
	"golang.org/x/sys/unix"
)

type StartupPlan struct {
	listeners map[string]net.Listener
	paths     config.PathConfig
	uid       int
	gid       int
	prepared  bool
}

func PrepareStartup(configPaths config.PathConfig, address, portSpec, language string) (*StartupPlan, error) {
	plan, err := PrepareStartupPaths(configPaths, language)
	if err != nil {
		return nil, err
	}
	startup := config.PeekStartupSettings(configPaths)
	if err := PrepareStartupAuditLog(plan, startup.AuditGroup, startup.AuditFilename); err != nil {
		plan.Close()
		return nil, err
	}
	if err := BindAndDropStartup(plan, address, portSpec, language); err != nil {
		return nil, err
	}
	return plan, nil
}

func PrepareStartupPaths(paths config.PathConfig, language ...string) (*StartupPlan, error) {
	plan := &StartupPlan{listeners: make(map[string]net.Listener)}
	if os.Geteuid() != 0 {
		if err := prepareUnprivilegedRuntimePaths(paths); err != nil {
			return nil, err
		}
		return plan, nil
	}
	manager := service.New(config.ProjectName, config.ProjectOrg)
	if len(language) > 0 {
		manager.WithLanguage(language[0])
	}
	identity, err := manager.PrepareForStartup()
	if err != nil {
		return nil, err
	}
	if !identity.DropPrivileges {
		return plan, nil
	}
	if err := prepareSystemRuntimePaths(paths, identity.UID, identity.GID); err != nil {
		return nil, err
	}
	plan.paths, plan.uid, plan.gid, plan.prepared = paths, identity.UID, identity.GID, true
	return plan, nil
}

func prepareUnprivilegedRuntimePaths(paths config.PathConfig) error {
	directories := runtimeDirectories(paths)
	for _, directory := range directories {
		if directory == "" {
			continue
		}
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return fmt.Errorf("create user runtime directory %s: %w", directory, err)
		}
		if err := os.Chmod(directory, 0o700); err != nil {
			return fmt.Errorf("set user runtime directory mode %s: %w", directory, err)
		}
	}
	return config.EnforcePrivatePaths(paths)
}

func prepareSystemRuntimePaths(paths config.PathConfig, uid, gid int) error {
	privateDirs := []string{
		config.ConfigAreaDir(paths.ConfigDir), filepath.Join(paths.ConfigDir, "assets"),
		filepath.Join(paths.ConfigDir, "ssl"), filepath.Join(paths.ConfigDir, "tor"), filepath.Join(paths.ConfigDir, "i2p"),
		filepath.Join(paths.DataDir, "assets"), filepath.Join(paths.DataDir, "security"), filepath.Join(paths.DataDir, "tor"), filepath.Join(paths.DataDir, "tor", "site"),
	}
	for _, directory := range runtimeDirectories(paths) {
		if directory == "" {
			continue
		}
		mode := os.FileMode(0o755)
		for _, private := range privateDirs {
			if runtimePathWithin(directory, private) {
				mode = 0o700
				break
			}
		}
		if err := os.MkdirAll(directory, mode); err != nil {
			return fmt.Errorf("create runtime directory %s: %w", directory, err)
		}
		if err := os.Chmod(directory, mode); err != nil {
			return fmt.Errorf("set runtime directory mode %s: %w", directory, err)
		}
		if directory == paths.BackupDir {
			if err := os.Chown(directory, uid, gid); err != nil {
				log.Printf("WARN: cannot set backup directory ownership for %s: %v", directory, err)
			}
			continue
		}
		if err := filepath.WalkDir(directory, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if paths.BackupDir != "" && runtimePathWithin(path, filepath.Clean(paths.BackupDir)) {
				if entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if err := os.Lchown(path, uid, gid); err != nil {
				return fmt.Errorf("set ownership for runtime path %s: %w", path, err)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	if err := config.EnforcePrivatePaths(paths); err != nil {
		return err
	}
	return nil
}

func runtimePathWithin(path, base string) bool {
	relative, err := filepath.Rel(filepath.Clean(base), filepath.Clean(path))
	return err == nil && (relative == "." || relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)))
}

func runtimeDirectories(paths config.PathConfig) []string {
	directories := []string{
		paths.ConfigDir, config.ConfigAreaDir(paths.ConfigDir), filepath.Join(paths.ConfigDir, "assets"),
		filepath.Join(paths.ConfigDir, "ssl"), filepath.Join(paths.ConfigDir, "tor"), filepath.Join(paths.ConfigDir, "i2p"),
		paths.DataDir, filepath.Join(paths.DataDir, "db"), filepath.Join(paths.DataDir, "security"),
		filepath.Join(paths.DataDir, "assets"), filepath.Join(paths.DataDir, "tor"), filepath.Join(paths.DataDir, "tor", "site"),
		paths.CacheDir, paths.LogDir, paths.BackupDir, paths.DatabaseDir,
	}
	if paths.PIDFile != "" {
		directories = append(directories, filepath.Dir(paths.PIDFile))
	}
	return directories
}

func BindAndDropStartup(plan *StartupPlan, address, portSpec, language string) error {
	if plan == nil || !plan.prepared {
		return nil
	}
	address = listenHost(address)
	for _, port := range privilegedPorts(portSpec) {
		listener, err := listenTCPWithIPv6Fallback(net.JoinHostPort(address, port), net.Listen)
		if err != nil {
			plan.Close()
			return fmt.Errorf("bind privileged port %s: %w", port, err)
		}
		plan.listeners[port] = listener
	}
	if err := unix.Setgroups([]int{plan.gid}); err != nil {
		plan.Close()
		return fmt.Errorf("set service supplementary groups: %w", err)
	}
	if err := unix.Setgid(plan.gid); err != nil {
		plan.Close()
		return fmt.Errorf("drop to service group: %w", err)
	}
	if err := unix.Setuid(plan.uid); err != nil {
		plan.Close()
		return fmt.Errorf("drop to service user: %w", err)
	}
	if os.Getuid() == 0 || os.Geteuid() != plan.uid || os.Getgid() != plan.gid || os.Getegid() != plan.gid {
		plan.Close()
		return fmt.Errorf("privilege drop verification failed: effective uid/gid is %d/%d, want %d/%d", os.Geteuid(), os.Getegid(), plan.uid, plan.gid)
	}
	if err := verifyPlatformBackupDirectory(plan.paths.BackupDir); err != nil {
		log.Printf("ERROR: %v", err)
	}
	fmt.Println(i18n.TranslateFormat(language, "cli.startup.privileges_dropped", map[string]string{
		"account": config.ProjectName,
		"uid":     strconv.Itoa(plan.uid),
		"gid":     strconv.Itoa(plan.gid),
	}))
	return nil
}

func PrepareStartupAuditLog(plan *StartupPlan, groupName, filename string) error {
	groupName = strings.TrimSpace(groupName)
	filename = strings.TrimSpace(filename)
	if filename == "" || filename == "." || filename == ".." || filepath.Base(filename) != filename {
		filename = "audit.log"
	}
	if groupName == "" {
		return nil
	}
	if plan == nil || !plan.prepared {
		warnIgnoredUserAuditGroup(os.Geteuid() != 0)
		return nil
	}
	groupIDValue, err := lookupStartupGroupID(groupName)
	if err != nil {
		log.Printf("WARNING: unknown log.audit.group; audit log permissions remain private")
		return nil
	}
	groupID, err := strconv.Atoi(groupIDValue)
	if err != nil || groupID < 0 {
		log.Printf("WARNING: invalid log.audit.group; audit log permissions remain private")
		return nil
	}
	if err := os.Chown(plan.paths.LogDir, -1, groupID); err != nil {
		return fmt.Errorf("set audit log directory group: %w", err)
	}
	if err := os.Chmod(plan.paths.LogDir, os.ModeSetgid|0o750); err != nil {
		return fmt.Errorf("set audit log directory permissions: %w", err)
	}
	path := filepath.Join(plan.paths.LogDir, filename)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create audit log: %w", err)
	}
	defer func() { _ = file.Close() }()
	if err := file.Chown(plan.uid, groupID); err != nil {
		return fmt.Errorf("set audit log ownership: %w", err)
	}
	return file.Chmod(0o640)
}

func lookupStartupGroupID(name string) (string, error) {
	if runtime.GOOS != "darwin" {
		group, err := user.LookupGroup(name)
		if err != nil {
			return "", err
		}
		return group.Gid, nil
	}
	output, err := exec.Command("dscl", ".", "-read", "/Groups/"+name, "PrimaryGroupID").Output()
	if err != nil {
		return "", err
	}
	groupID := parseDirectoryServiceGroupID(string(output))
	if groupID == "" {
		return "", fmt.Errorf("group %s has no PrimaryGroupID", name)
	}
	return groupID, nil
}

func parseDirectoryServiceGroupID(output string) string {
	for _, line := range strings.Split(output, "\n") {
		key, value, found := strings.Cut(line, ":")
		if found && strings.TrimSpace(key) == "PrimaryGroupID" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func privilegedPorts(spec string) []string {
	ports, err := config.ParsePortSpec(strings.TrimSpace(spec))
	if err != nil {
		return nil
	}
	result := make([]string, 0, len(ports))
	for _, port := range ports {
		if port > 0 && port < 1024 {
			result = append(result, strconv.Itoa(port))
		}
	}
	return result
}

func (p *StartupPlan) Take(port string) net.Listener {
	if p == nil || p.listeners == nil {
		return nil
	}
	listener := p.listeners[port]
	delete(p.listeners, port)
	return listener
}

func (p *StartupPlan) Close() {
	if p == nil {
		return
	}
	for port, listener := range p.listeners {
		_ = listener.Close()
		delete(p.listeners, port)
	}
}

type platformBackupDirectoryError struct {
	path  string
	owner string
	mode  os.FileMode
	cause error
}

func (e *platformBackupDirectoryError) Error() string {
	return fmt.Sprintf("backup directory %s is unavailable (owner=%s mode=%04o running_user=%s): %v", e.path, e.owner, e.mode.Perm(), config.ProjectName, e.cause)
}

func verifyPlatformBackupDirectory(path string) *platformBackupDirectoryError {
	if path == "" {
		return nil
	}
	probe, err := os.CreateTemp(path, ".service-write-check-*")
	if err == nil {
		name := probe.Name()
		if closeErr := probe.Close(); closeErr != nil {
			err = closeErr
		}
		if removeErr := os.Remove(name); err == nil && removeErr != nil {
			err = removeErr
		}
	}
	if err == nil {
		return nil
	}
	owner := "unknown"
	mode := os.FileMode(0)
	if info, statErr := os.Stat(path); statErr == nil {
		mode = info.Mode().Perm()
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			owner = fmt.Sprint(stat.Uid)
			if account, lookupErr := user.LookupId(owner); lookupErr == nil {
				owner = account.Username
			}
		}
	}
	return &platformBackupDirectoryError{path: path, owner: owner, mode: mode, cause: err}
}
