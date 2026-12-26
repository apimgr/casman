//go:build linux

package server

import (
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/service"
)

type startupTestListener struct{}

func (startupTestListener) Accept() (net.Conn, error) { return nil, errors.New("unexpected accept") }
func (startupTestListener) Close() error              { return nil }
func (startupTestListener) Addr() net.Addr            { return &net.TCPAddr{} }

func TestStartupSequence_PermissionsBeforePrivilegeDrop(t *testing.T) {
	for _, shape := range []string{"empty-install", "previous-release-install"} {
		t.Run(shape, func(t *testing.T) {
			root := t.TempDir()
			configDir := filepath.Join(root, "config")
			if shape == "previous-release-install" {
				if err := os.MkdirAll(configDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("old: true\n"), 0o666); err != nil {
					t.Fatal(err)
				}
			}
			paths := config.PathConfig{ConfigDir: configDir, DataDir: filepath.Join(root, "data"), CacheDir: filepath.Join(root, "cache"), LogDir: filepath.Join(root, "log")}
			var steps []string
			uid, gid := 0, 0
			ops := startupPrivilegeOps{
				uid: func() int { return uid },
				gid: func() int { return gid },
				prepareIdentity: func(string) (service.RuntimeIdentity, error) {
					steps = append(steps, "identity")
					return service.RuntimeIdentity{UID: 1234, GID: 1234, DropPrivileges: true}, nil
				},
				prepareUserDirs: func(config.PathConfig) error { return errors.New("unexpected user path setup") },
				mkdirAll: func(path string, mode os.FileMode) error {
					steps = append(steps, "create-directory")
					return os.MkdirAll(path, mode)
				},
				chmod: func(path string, mode os.FileMode) error {
					steps = append(steps, "permissions")
					return os.Chmod(path, mode)
				},
				lchown: func(string, int, int) error { steps = append(steps, "ownership"); return nil },
				walkDir: func(root string, visit func(string, bool, error) error) error {
					return filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
						if entry == nil {
							return visit(path, false, err)
						}
						return visit(path, entry.IsDir(), err)
					})
				},
				listen: func(string) (net.Listener, error) {
					steps = append(steps, "bind-privileged-port")
					return startupTestListener{}, nil
				},
				setGroups: func([]int) error { steps = append(steps, "set-groups"); return nil },
				setGID:    func(value int) error { steps = append(steps, "drop-group"); gid = value; return nil },
				setUID:    func(value int) error { steps = append(steps, "drop-user"); uid = value; return nil },
			}
			plan, err := prepareStartupPlan(paths, "en", ops)
			if err != nil {
				t.Fatalf("prepare startup plan: %v", err)
			}
			if err := bindAndDropStartup(plan, "127.0.0.1", "80", "en"); err != nil {
				t.Fatalf("bind and drop startup: %v", err)
			}
			assertStartupOrder(t, steps)
			if uid != 1234 || gid != 1234 {
				t.Fatalf("effective identity = %d:%d, want 1234:1234", uid, gid)
			}
			for _, path := range []string{paths.ConfigDir, paths.DataDir, paths.CacheDir, paths.LogDir} {
				info, err := os.Stat(path)
				if err != nil {
					t.Errorf("stat runtime directory %s: %v", path, err)
					continue
				}
				if info.Mode().Perm() != 0o755 {
					t.Errorf("runtime directory %s mode = %04o, want 0755", path, info.Mode().Perm())
				}
			}
			for _, path := range []string{
				filepath.Join(paths.ConfigDir, "ssl", "letsencrypt"),
				filepath.Join(paths.DataDir, "security", "geoip"), filepath.Join(paths.DataDir, "security", "blocklists"),
				filepath.Join(paths.DataDir, "security", "cve"), filepath.Join(paths.DataDir, "security", "cve", "feeds"), filepath.Join(paths.DataDir, "security", "trivy"),
				filepath.Join(paths.DataDir, "update"), filepath.Join(paths.CacheDir, "tmp"),
			} {
				info, err := os.Stat(path)
				if err != nil || info.Mode().Perm() != 0o700 {
					t.Errorf("private runtime directory %s = %v, %v; want mode 0700", path, info, err)
				}
			}
			if shape == "previous-release-install" {
				info, err := os.Stat(filepath.Join(configDir, "server.yml"))
				if err != nil || info.Mode().Perm() != 0o600 {
					t.Errorf("previous-release server.yml mode was not repaired to 0600: info=%v error=%v", info, err)
				}
			}
		})
	}
}

func TestPrepareUserRuntimePathsCreatesRequiredSubdirectories(t *testing.T) {
	root := t.TempDir()
	paths := config.PathConfig{ConfigDir: filepath.Join(root, "config"), DataDir: filepath.Join(root, "data"), CacheDir: filepath.Join(root, "cache"), LogDir: filepath.Join(root, "log"), BackupDir: filepath.Join(root, "backup")}
	if err := prepareUserRuntimePaths(paths); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(paths.ConfigDir, "ssl", "letsencrypt"), filepath.Join(paths.DataDir, "security", "geoip"),
		filepath.Join(paths.DataDir, "security", "blocklists"), filepath.Join(paths.DataDir, "security", "cve"), filepath.Join(paths.DataDir, "security", "cve", "feeds"),
		filepath.Join(paths.DataDir, "security", "trivy"), filepath.Join(paths.DataDir, "update"), filepath.Join(paths.CacheDir, "tmp"),
	} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("user runtime directory %s = %v, %v; want mode 0700", path, info, err)
		}
	}
}

func assertStartupOrder(t *testing.T, steps []string) {
	t.Helper()
	first := func(name string) int {
		for i, step := range steps {
			if step == name {
				return i
			}
		}
		return -1
	}
	create, ownership, permissions := first("create-directory"), first("ownership"), first("permissions")
	bind, groups, dropGID, dropUID := first("bind-privileged-port"), first("set-groups"), first("drop-group"), first("drop-user")
	if first("identity") != 0 || create < 1 || ownership <= create || permissions <= ownership || bind <= permissions || groups <= bind || dropGID <= groups || dropUID <= dropGID {
		t.Fatalf("startup phase order is invalid: %v", steps)
	}
	for i, step := range steps {
		if step == "create-directory" && i >= ownership || step == "ownership" && i >= permissions || step == "permissions" && i >= bind {
			t.Fatalf("startup phase order is invalid: %v", steps)
		}
	}
}

func TestChownRuntimePathsDoesNotRecurseIntoBackupDirectory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("ownership behavior requires root")
	}
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	backupDir := filepath.Join(dataDir, "backup")
	backupFile := filepath.Join(backupDir, "existing.tar.gz")
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backupFile, []byte("preserve owner"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := chownRuntimePaths(config.PathConfig{DataDir: dataDir, BackupDir: backupDir}, 65534, 65534); err != nil {
		t.Fatalf("chownRuntimePaths: %v", err)
	}
	dirInfo, err := os.Stat(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	dirOwner := dirInfo.Sys().(*syscall.Stat_t)
	if int(dirOwner.Uid) != 65534 || int(dirOwner.Gid) != 65534 {
		t.Errorf("backup directory owner = %d:%d, want 65534:65534", dirOwner.Uid, dirOwner.Gid)
	}
	fileInfo, err := os.Stat(backupFile)
	if err != nil {
		t.Fatal(err)
	}
	fileOwner := fileInfo.Sys().(*syscall.Stat_t)
	if fileOwner.Uid != 0 || fileOwner.Gid != 0 {
		t.Errorf("existing backup owner changed to %d:%d, want 0:0", fileOwner.Uid, fileOwner.Gid)
	}
}

func TestPathWithin(t *testing.T) {
	base := filepath.Join(string(filepath.Separator), "var", "lib", "casman")
	for _, test := range []struct {
		path string
		want bool
	}{
		{path: base, want: true},
		{path: filepath.Join(base, "backup"), want: true},
		{path: filepath.Join(base+"-other", "backup")},
		{path: filepath.Join(string(filepath.Separator), "tmp", "backup")},
	} {
		if got := pathWithin(test.path, base); got != test.want {
			t.Errorf("pathWithin(%q, %q) = %t, want %t", test.path, base, got, test.want)
		}
	}
}

func TestPrepareStartupAuditLogSetsGroupScopedModes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("audit group ownership requires root")
	}
	group, err := user.LookupGroupId(strconv.Itoa(os.Getegid()))
	if err != nil {
		t.Fatalf("lookup current group: %v", err)
	}
	groupID, err := strconv.Atoi(group.Gid)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	filename := "security-events.jsonl"
	plan := &StartupPlan{
		paths: config.PathConfig{LogDir: directory}, uid: os.Geteuid(), gid: os.Getegid(), prepared: true,
	}
	if err := PrepareStartupAuditLog(plan, group.Name, filename); err != nil {
		t.Fatalf("prepare audit permissions: %v", err)
	}
	directoryInfo, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if got := directoryInfo.Mode() & (os.ModeSetgid | os.ModePerm); got != os.ModeSetgid|0o750 {
		t.Fatalf("log directory mode = %v, want setgid 2750", got)
	}
	directoryStat, ok := directoryInfo.Sys().(*syscall.Stat_t)
	if !ok || int(directoryStat.Gid) != groupID {
		t.Fatalf("log directory group = %#v, want %d", directoryInfo.Sys(), groupID)
	}
	fileInfo, err := os.Stat(filepath.Join(directory, filename))
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0o640 {
		t.Fatalf("audit file mode = %04o, want 0640", fileInfo.Mode().Perm())
	}
	fileStat, ok := fileInfo.Sys().(*syscall.Stat_t)
	if !ok || int(fileStat.Uid) != os.Geteuid() || int(fileStat.Gid) != groupID {
		t.Fatalf("audit file owner = %#v, want %d:%d", fileInfo.Sys(), os.Geteuid(), groupID)
	}
}

func TestPrepareStartupAuditLogIgnoresUnknownGroup(t *testing.T) {
	directory := t.TempDir()
	plan := &StartupPlan{paths: config.PathConfig{LogDir: directory}, prepared: true}
	if err := PrepareStartupAuditLog(plan, "casman-unregistered-group-for-test", "audit.log"); err != nil {
		t.Fatalf("unknown group must not fail startup: %v", err)
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 && info.Mode().Perm() != 0o755 {
		t.Fatalf("unknown group changed log directory mode: %04o", info.Mode().Perm())
	}
	if _, err := os.Lstat(filepath.Join(directory, "audit.log")); !os.IsNotExist(err) {
		t.Fatalf("unknown group created audit file: %v", err)
	}
}

func TestPrepareStartupAuditLogRejectsLinkedFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("audit group ownership requires root")
	}
	group, err := user.LookupGroupId(strconv.Itoa(os.Getegid()))
	if err != nil {
		t.Fatalf("lookup current group: %v", err)
	}
	for _, name := range []string{"symlink", "hardlink"} {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			victim := filepath.Join(directory, "victim")
			if err := os.WriteFile(victim, []byte("preserve owner"), 0o600); err != nil {
				t.Fatal(err)
			}
			auditPath := filepath.Join(directory, "audit.log")
			if name == "symlink" {
				if err := os.Symlink(victim, auditPath); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Link(victim, auditPath); err != nil {
				t.Fatal(err)
			}
			plan := &StartupPlan{
				paths: config.PathConfig{LogDir: directory}, uid: os.Geteuid(), gid: os.Getegid(), prepared: true,
			}
			if err := PrepareStartupAuditLog(plan, group.Name, "audit.log"); err == nil {
				t.Fatal("linked audit path was accepted")
			}
			info, err := os.Stat(victim)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("victim mode = %04o, want 0600", info.Mode().Perm())
			}
		})
	}
}

func TestBackupProbeDiagnosticMatchesBackupFailureContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(path, []byte("preserve"), 0o640); err != nil {
		t.Fatal(err)
	}
	err := verifyBackupDirectory(path, os.Geteuid(), os.Getegid())
	if err == nil {
		t.Fatal("verifyBackupDirectory() succeeded for a file path")
	}
	message := err.Error()
	for _, expected := range []string{
		"backup directory " + path + " is unavailable",
		"owner=", "mode=0640", "running_user=" + config.ProjectName,
	} {
		if !strings.Contains(message, expected) {
			t.Errorf("backup diagnostic %q does not contain %q", message, expected)
		}
	}
}
