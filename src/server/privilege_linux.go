//go:build linux

package server

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/service"
)

// StartupPlan carries sockets bound before a root process drops privileges.
type StartupPlan struct {
	listeners map[string]net.Listener
	paths     config.PathConfig
	uid       int
	gid       int
	prepared  bool
}

// PrepareStartupPaths creates the service identity and secures runtime paths.
func PrepareStartupPaths(paths config.PathConfig, language ...string) (*StartupPlan, error) {
	plan := &StartupPlan{listeners: make(map[string]net.Listener)}
	if os.Geteuid() != 0 {
		if err := prepareUserRuntimePaths(paths); err != nil {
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
	if err := prepareRuntimePaths(paths, identity.UID, identity.GID); err != nil {
		return nil, err
	}
	plan.paths, plan.uid, plan.gid, plan.prepared = paths, identity.UID, identity.GID, true
	return plan, nil
}

func prepareUserRuntimePaths(paths config.PathConfig) error {
	directories := []string{paths.ConfigDir, paths.DataDir, filepath.Join(paths.DataDir, "db"), filepath.Join(paths.DataDir, "security"), filepath.Join(paths.DataDir, "tor"), filepath.Join(paths.DataDir, "tor", "site"), paths.CacheDir, paths.LogDir, paths.BackupDir, paths.DatabaseDir}
	if paths.PIDFile != "" {
		directories = append(directories, filepath.Dir(paths.PIDFile))
	}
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

// BindAndDropStartup binds privileged sockets and drops root after early config
// has been read from the secured paths.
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
	groupIDs := []int{plan.gid}
	_, _, errno := syscall.AllThreadsSyscall(syscall.SYS_SETGROUPS, uintptr(len(groupIDs)), uintptr(unsafe.Pointer(&groupIDs[0])), 0)
	if errno != 0 {
		plan.Close()
		return fmt.Errorf("set service supplementary groups: %w", errno)
	}
	_, _, errno = syscall.AllThreadsSyscall(syscall.SYS_SETRESGID, uintptr(plan.gid), uintptr(plan.gid), uintptr(plan.gid))
	if errno != 0 {
		plan.Close()
		return fmt.Errorf("drop to service group: %w", errno)
	}
	_, _, errno = syscall.AllThreadsSyscall(syscall.SYS_SETRESUID, uintptr(plan.uid), uintptr(plan.uid), uintptr(plan.uid))
	if errno != 0 {
		plan.Close()
		return fmt.Errorf("drop to service user: %w", errno)
	}
	if os.Geteuid() != plan.uid || os.Getegid() != plan.gid {
		plan.Close()
		return fmt.Errorf("privilege drop verification failed: effective uid/gid is %d/%d, want %d/%d", os.Geteuid(), os.Getegid(), plan.uid, plan.gid)
	}
	if err := verifyBackupDirectory(plan.paths.BackupDir, plan.uid, plan.gid); err != nil {
		log.Printf("ERROR: %v", err)
	}
	fmt.Println(i18n.TranslateFormat(language, "cli.startup.privileges_dropped", map[string]string{
		"account": config.ProjectName,
		"uid":     strconv.Itoa(plan.uid),
		"gid":     strconv.Itoa(plan.gid),
	}))
	return nil
}

// PrepareStartupAuditLog applies the optional system-mode audit reader group
// while the startup process still has the root privileges required to chown.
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
	group, err := user.LookupGroup(groupName)
	if err != nil {
		log.Printf("WARNING: unknown log.audit.group; audit log permissions remain private")
		return nil
	}
	groupID, err := strconv.Atoi(group.Gid)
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
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create audit log: %w", err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("inspect audit log: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("audit log path is not a regular file")
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Nlink != 1 {
		return fmt.Errorf("refusing audit log with multiple hard links")
	}
	if err := file.Chown(plan.uid, groupID); err != nil {
		return fmt.Errorf("set audit log ownership: %w", err)
	}
	if err := file.Chmod(0o640); err != nil {
		return fmt.Errorf("set audit log permissions: %w", err)
	}
	return nil
}

// PrepareStartup is the combined path preparation, bind, and privilege drop
// used by callers that already know their startup settings.
func PrepareStartup(paths config.PathConfig, address, portSpec, language string) (*StartupPlan, error) {
	plan, err := PrepareStartupPaths(paths, language)
	if err != nil {
		return nil, err
	}
	startup := config.PeekStartupSettings(paths)
	if err := PrepareStartupAuditLog(plan, startup.AuditGroup, startup.AuditFilename); err != nil {
		plan.Close()
		return nil, err
	}
	if err := BindAndDropStartup(plan, address, portSpec, language); err != nil {
		return nil, err
	}
	return plan, nil
}

func privilegedPorts(spec string) []string {
	ports, err := config.ParsePortSpec(strings.TrimSpace(spec))
	if err != nil {
		return nil
	}
	result := make([]string, 0, len(ports))
	for _, port := range ports {
		if port > 0 && port < 1024 {
			result = append(result, fmt.Sprint(port))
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

func prepareRuntimePaths(paths config.PathConfig, uid, gid int) error {
	privateDirs := []string{config.ConfigAreaDir(paths.ConfigDir), filepath.Join(paths.ConfigDir, "assets"), filepath.Join(paths.ConfigDir, "ssl"), filepath.Join(paths.ConfigDir, "tor"), filepath.Join(paths.ConfigDir, "i2p"), filepath.Join(paths.DataDir, "assets"), filepath.Join(paths.DataDir, "security"), filepath.Join(paths.DataDir, "tor"), filepath.Join(paths.DataDir, "tor", "site")}
	generalDirs := []string{paths.ConfigDir, paths.DataDir, paths.CacheDir, paths.LogDir, paths.BackupDir, paths.DatabaseDir, filepath.Join(paths.DataDir, "db")}
	if paths.PIDFile != "" {
		generalDirs = append(generalDirs, filepath.Dir(paths.PIDFile))
	}
	for _, dir := range append(generalDirs, privateDirs...) {
		if dir == "" {
			continue
		}
		mode := os.FileMode(0o755)
		for _, privateDir := range privateDirs {
			if pathWithin(dir, privateDir) {
				mode = 0o700
				break
			}
		}
		if err := os.MkdirAll(dir, mode); err != nil {
			return fmt.Errorf("create runtime directory %s: %w", dir, err)
		}
		if err := os.Chmod(dir, mode); err != nil {
			return fmt.Errorf("set runtime directory mode %s: %w", dir, err)
		}
	}
	if err := chownRuntimePaths(paths, uid, gid); err != nil {
		return err
	}
	if err := config.EnforcePrivatePaths(paths); err != nil {
		return err
	}
	return nil
}

func chownRuntimePaths(paths config.PathConfig, uid, gid int) error {
	backupDir := filepath.Clean(paths.BackupDir)
	roots := []string{paths.ConfigDir, paths.DataDir, paths.CacheDir, paths.LogDir, paths.DatabaseDir}
	if paths.PIDFile != "" {
		roots = append(roots, filepath.Dir(paths.PIDFile))
	}
	cleanRoots := make([]string, 0, len(roots))
	for _, root := range roots {
		if root == "" {
			continue
		}
		root = filepath.Clean(root)
		if filepath.IsAbs(root) && filepath.Dir(root) == root {
			return fmt.Errorf("refusing to change ownership of filesystem root %q", root)
		}
		redundant := false
		for _, parent := range cleanRoots {
			relative, err := filepath.Rel(parent, root)
			if err == nil && relative != ".." && !filepath.IsAbs(relative) && (relative == "." || !hasParentPrefix(relative)) {
				redundant = true
				break
			}
		}
		if !redundant {
			cleanRoots = append(cleanRoots, root)
		}
	}
	for _, root := range cleanRoots {
		if err := os.MkdirAll(root, 0o700); err != nil {
			return fmt.Errorf("create runtime path %s: %w", root, err)
		}
		if err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if backupDir != "." && pathWithin(path, backupDir) {
				if entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if err := os.Lchown(path, uid, gid); err != nil {
				return fmt.Errorf("set ownership for %s: %w", path, err)
			}
			return nil
		}); err != nil {
			return fmt.Errorf("set runtime path ownership for %s: %w", root, err)
		}
	}
	if paths.BackupDir != "" {
		if err := os.MkdirAll(paths.BackupDir, 0o755); err != nil {
			return fmt.Errorf("create backup directory %s: %w", paths.BackupDir, err)
		}
		if err := os.Lchown(paths.BackupDir, uid, gid); err != nil {
			log.Printf("WARN: cannot set backup directory ownership for %s: %v", paths.BackupDir, err)
		}
	}
	return nil
}

type backupDirectoryError struct {
	path  string
	owner string
	mode  os.FileMode
	cause error
}

func (e *backupDirectoryError) Error() string {
	return fmt.Sprintf("backup directory %s is unavailable (owner=%s mode=%04o running_user=%s): %v", e.path, e.owner, e.mode.Perm(), config.ProjectName, e.cause)
}

func verifyBackupDirectory(path string, uid, gid int) *backupDirectoryError {
	if path == "" {
		return nil
	}
	probe, err := os.CreateTemp(path, ".casman-write-check-*")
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
	if owner == "unknown" {
		owner = fmt.Sprintf("%d:%d", uid, gid)
	}
	return &backupDirectoryError{path: path, owner: owner, mode: mode, cause: err}
}

func pathWithin(path, base string) bool {
	relative, err := filepath.Rel(base, path)
	return err == nil && (relative == "." || relative != ".." && !hasParentPrefix(relative))
}

func hasParentPrefix(path string) bool {
	return path == ".." || len(path) >= 3 && path[:3] == ".."+string(filepath.Separator)
}
