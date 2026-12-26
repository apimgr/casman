//go:build darwin || freebsd

package server

import (
	"errors"
	"net"
	"os"
	"path/filepath"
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
				uid: func() int { return uid }, gid: func() int { return gid },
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

func TestPrepareUnprivilegedRuntimePathsCreatesRequiredSubdirectories(t *testing.T) {
	root := t.TempDir()
	paths := config.PathConfig{ConfigDir: filepath.Join(root, "config"), DataDir: filepath.Join(root, "data"), CacheDir: filepath.Join(root, "cache"), LogDir: filepath.Join(root, "log"), BackupDir: filepath.Join(root, "backup")}
	if err := prepareUnprivilegedRuntimePaths(paths); err != nil {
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

func TestPrivilegedPortsSelectsOnlyPortsBelow1024(t *testing.T) {
	got := privilegedPorts("80,443")
	if len(got) != 2 || got[0] != "80" || got[1] != "443" {
		t.Fatalf("privilegedPorts(80,443) = %#v, want [80 443]", got)
	}
	if got := privilegedPorts("8080"); len(got) != 0 {
		t.Fatalf("privilegedPorts(8080) = %#v, want empty", got)
	}
}

func TestRuntimePathWithin(t *testing.T) {
	for _, test := range []struct {
		path string
		base string
		want bool
	}{
		{path: "/var/lib/app/data/backup/archive", base: "/var/lib/app/data/backup", want: true},
		{path: "/var/lib/app/data", base: "/var/lib/app/data/backup", want: false},
		{path: "/var/lib/app/data-backup", base: "/var/lib/app/data", want: false},
	} {
		if got := runtimePathWithin(test.path, test.base); got != test.want {
			t.Errorf("runtimePathWithin(%q, %q) = %t, want %t", test.path, test.base, got, test.want)
		}
	}
}

func TestParseDirectoryServiceGroupID(t *testing.T) {
	if got := parseDirectoryServiceGroupID("PrimaryGroupID: 399\n"); got != "399" {
		t.Fatalf("parseDirectoryServiceGroupID() = %q, want 399", got)
	}
	if got := parseDirectoryServiceGroupID("GeneratedUID: ABC\n"); got != "" {
		t.Fatalf("parseDirectoryServiceGroupID() = %q, want empty", got)
	}
}

func TestVerifyPlatformBackupDirectoryReportsPathOwnerModeAndCause(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "not-a-directory")
	if err := os.WriteFile(path, []byte("keep"), 0o640); err != nil {
		t.Fatal(err)
	}
	err := verifyPlatformBackupDirectory(path)
	if err == nil {
		t.Fatal("verifyPlatformBackupDirectory() succeeded for a file path")
	}
	if err.path != path || err.owner == "" || err.mode.Perm() != 0o640 || err.cause == nil {
		t.Fatalf("backup diagnostic = %#v, want path, owner, mode 0640, and cause", err)
	}
}
