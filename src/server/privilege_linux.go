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
	ops       startupPrivilegeOps
}

type startupPrivilegeOps struct {
	listen          func(string) (net.Listener, error)
	setGroups       func([]int) error
	setGID          func(int) error
	setUID          func(int) error
	uid             func() int
	gid             func() int
	prepareIdentity func(string) (service.RuntimeIdentity, error)
	prepareUserDirs func(config.PathConfig) error
	mkdirAll        func(string, os.FileMode) error
	chmod           func(string, os.FileMode) error
	lchown          func(string, int, int) error
	walkDir         func(string, func(string, bool, error) error) error
}

func systemStartupPrivilegeOps() startupPrivilegeOps {
	return startupPrivilegeOps{
		listen: func(address string) (net.Listener, error) { return listenTCPWithIPv6Fallback(address, net.Listen) },
		setGroups: func(groups []int) error {
			_, _, errno := syscall.AllThreadsSyscall(syscall.SYS_SETGROUPS, uintptr(len(groups)), uintptr(unsafe.Pointer(&groups[0])), 0)
			if errno != 0 {
				return errno
			}
			return nil
		},
		setGID: func(gid int) error {
			_, _, errno := syscall.AllThreadsSyscall(syscall.SYS_SETRESGID, uintptr(gid), uintptr(gid), uintptr(gid))
			if errno != 0 {
				return errno
			}
			return nil
		},
		setUID: func(uid int) error {
			_, _, errno := syscall.AllThreadsSyscall(syscall.SYS_SETRESUID, uintptr(uid), uintptr(uid), uintptr(uid))
			if errno != 0 {
				return errno
			}
			return nil
		},
		uid: os.Geteuid, gid: os.Getegid,
		prepareIdentity: func(language string) (service.RuntimeIdentity, error) {
			manager := service.New(config.ProjectName, config.ProjectOrg)
			if language != "" {
				manager.WithLanguage(language)
			}
			return manager.PrepareForStartup()
		},
		prepareUserDirs: prepareUserRuntimePaths,
		mkdirAll:        os.MkdirAll,
		chmod:           os.Chmod,
		lchown:          os.Lchown,
		walkDir: func(root string, visit func(string, bool, error) error) error {
			return filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
				if entry == nil {
					return visit(path, false, err)
				}
				return visit(path, entry.IsDir(), err)
			})
		},
	}
}

// PrepareStartupPaths creates the service identity and secures runtime paths.
func PrepareStartupPaths(paths config.PathConfig, language ...string) (*StartupPlan, error) {
	ops := systemStartupPrivilegeOps()
	lang := ""
	if len(language) > 0 {
		lang = language[0]
	}
	return prepareStartupPlan(paths, lang, ops)
}

func prepareStartupPlan(paths config.PathConfig, language string, ops startupPrivilegeOps) (*StartupPlan, error) {
	plan := &StartupPlan{listeners: make(map[string]net.Listener), ops: ops}
	if ops.uid() != 0 {
		if err := ops.prepareUserDirs(paths); err != nil {
			return nil, err
		}
		return plan, nil
	}
	identity, err := ops.prepareIdentity(language)
	if err != nil {
		return nil, err
	}
	if !identity.DropPrivileges {
		return plan, nil
	}
	if err := prepareRuntimePathsWithOps(paths, identity.UID, identity.GID, ops); err != nil {
		return nil, err
	}
	plan.paths, plan.uid, plan.gid, plan.prepared = paths, identity.UID, identity.GID, true
	return plan, nil
}

func prepareUserRuntimePaths(paths config.PathConfig) error {
	directories := []string{
		paths.ConfigDir, config.ConfigAreaDir(paths.ConfigDir), filepath.Join(paths.ConfigDir, "assets"),
		filepath.Join(paths.ConfigDir, "ssl"), filepath.Join(paths.ConfigDir, "ssl", "letsencrypt"), filepath.Join(paths.ConfigDir, "tor"), filepath.Join(paths.ConfigDir, "i2p"),
		paths.DataDir, filepath.Join(paths.DataDir, "db"), filepath.Join(paths.DataDir, "security"),
		filepath.Join(paths.DataDir, "security", "geoip"), filepath.Join(paths.DataDir, "security", "blocklists"),
		filepath.Join(paths.DataDir, "security", "cve"), filepath.Join(paths.DataDir, "security", "cve", "feeds"), filepath.Join(paths.DataDir, "security", "trivy"),
		filepath.Join(paths.DataDir, "assets"), filepath.Join(paths.DataDir, "update"), filepath.Join(paths.DataDir, "tor"), filepath.Join(paths.DataDir, "tor", "site"),
		paths.CacheDir, filepath.Join(paths.CacheDir, "tmp"), paths.LogDir, paths.BackupDir, paths.DatabaseDir,
	}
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
	return bindAndDropStartup(plan, address, portSpec, language)
}

func bindAndDropStartup(plan *StartupPlan, address, portSpec, language string) error {
	if plan == nil || !plan.prepared {
		return nil
	}
	address = listenHost(address)
	for _, port := range privilegedPorts(portSpec) {
		listener, err := plan.ops.listen(net.JoinHostPort(address, port))
		if err != nil {
			plan.Close()
			return fmt.Errorf("bind privileged port %s: %w", port, err)
		}
		plan.listeners[port] = listener
	}
	loopbackHost := loopbackHostForBind(address)
	if loopbackHost != "" {
		for _, loopbackPort := range privilegedPorts(portSpec) {
			listener, err := plan.ops.listen(net.JoinHostPort(loopbackHost, loopbackPort))
			if err != nil {
				plan.Close()
				return fmt.Errorf("bind internal loopback port %s: %w", loopbackPort, err)
			}
			plan.listeners[loopbackListenerKey(loopbackHost, loopbackPort)] = listener
		}
	}
	groupIDs := []int{plan.gid}
	if err := plan.ops.setGroups(groupIDs); err != nil {
		plan.Close()
		return fmt.Errorf("set service supplementary groups: %w", err)
	}
	if err := plan.ops.setGID(plan.gid); err != nil {
		plan.Close()
		return fmt.Errorf("drop to service group: %w", err)
	}
	if err := plan.ops.setUID(plan.uid); err != nil {
		plan.Close()
		return fmt.Errorf("drop to service user: %w", err)
	}
	if plan.ops.uid() != plan.uid || plan.ops.gid() != plan.gid {
		plan.Close()
		return fmt.Errorf("privilege drop verification failed: effective uid/gid is %d/%d, want %d/%d", plan.ops.uid(), plan.ops.gid(), plan.uid, plan.gid)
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
		log.Printf("WARNING: unknown logging.audit_log.group; audit log permissions remain private")
		return nil
	}
	groupID, err := strconv.Atoi(group.Gid)
	if err != nil || groupID < 0 {
		log.Printf("WARNING: invalid logging.audit_log.group; audit log permissions remain private")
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

func (p *StartupPlan) TakeLoopback(publicAddress, port string) net.Listener {
	if p == nil || p.listeners == nil {
		return nil
	}
	host := loopbackHostForBind(publicAddress)
	key := loopbackListenerKey(host, port)
	listener := p.listeners[key]
	delete(p.listeners, key)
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

func prepareRuntimePathsWithOps(paths config.PathConfig, uid, gid int, ops startupPrivilegeOps) error {
	privateDirs := []string{
		config.ConfigAreaDir(paths.ConfigDir), filepath.Join(paths.ConfigDir, "assets"), filepath.Join(paths.ConfigDir, "ssl"),
		filepath.Join(paths.ConfigDir, "ssl", "letsencrypt"), filepath.Join(paths.ConfigDir, "tor"), filepath.Join(paths.ConfigDir, "i2p"),
		filepath.Join(paths.DataDir, "assets"), filepath.Join(paths.DataDir, "security"), filepath.Join(paths.DataDir, "security", "geoip"),
		filepath.Join(paths.DataDir, "security", "blocklists"), filepath.Join(paths.DataDir, "security", "cve"), filepath.Join(paths.DataDir, "security", "cve", "feeds"),
		filepath.Join(paths.DataDir, "security", "trivy"), filepath.Join(paths.DataDir, "update"),
		filepath.Join(paths.DataDir, "tor"), filepath.Join(paths.DataDir, "tor", "site"), filepath.Join(paths.CacheDir, "tmp"),
	}
	generalDirs := []string{paths.ConfigDir, paths.DataDir, paths.CacheDir, paths.LogDir, paths.BackupDir, paths.DatabaseDir, filepath.Join(paths.DataDir, "db")}
	if paths.PIDFile != "" {
		generalDirs = append(generalDirs, filepath.Dir(paths.PIDFile))
	}
	directories := append(generalDirs, privateDirs...)
	for _, dir := range directories {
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
		if err := ops.mkdirAll(dir, mode); err != nil {
			return fmt.Errorf("create runtime directory %s: %w", dir, err)
		}
	}
	if err := chownRuntimePathsWithOps(paths, uid, gid, ops); err != nil {
		return err
	}
	for _, dir := range directories {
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
		if err := ops.chmod(dir, mode); err != nil {
			return fmt.Errorf("set runtime directory mode %s: %w", dir, err)
		}
	}
	if err := config.EnforcePrivatePaths(paths); err != nil {
		return err
	}
	return nil
}

func chownRuntimePaths(paths config.PathConfig, uid, gid int) error {
	return chownRuntimePathsWithOps(paths, uid, gid, systemStartupPrivilegeOps())
}

func chownRuntimePathsWithOps(paths config.PathConfig, uid, gid int, ops startupPrivilegeOps) error {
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
		if err := ops.walkDir(root, func(path string, isDir bool, err error) error {
			if err != nil {
				return err
			}
			if backupDir != "." && pathWithin(path, backupDir) {
				if isDir {
					return filepath.SkipDir
				}
				return nil
			}
			if err := ops.lchown(path, uid, gid); err != nil {
				return fmt.Errorf("set ownership for %s: %w", path, err)
			}
			return nil
		}); err != nil {
			return fmt.Errorf("set runtime path ownership for %s: %w", root, err)
		}
	}
	if paths.BackupDir != "" {
		if err := ops.lchown(paths.BackupDir, uid, gid); err != nil {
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
