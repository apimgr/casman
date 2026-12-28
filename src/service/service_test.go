package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSystemdUnitUsesPrivilegedStartupAndPaths(t *testing.T) {
	service := New("casman", "apimgr")
	unit := service.systemdUnit("/usr/local/bin/casman")
	for _, expected := range []string{
		"WorkingDirectory=/var/lib/apimgr/casman",
		"Environment=HOME=/var/lib/apimgr/casman",
		"Environment=CONFIG_DIR=/etc/apimgr/casman",
		"Environment=DATA_DIR=/var/lib/apimgr/casman",
		"RuntimeDirectory=apimgr/casman",
		"ExecStart=/usr/local/bin/casman",
	} {
		if !strings.Contains(unit, expected) {
			t.Errorf("systemd unit missing %q:\n%s", expected, unit)
		}
	}
	if strings.Contains(unit, "User=") || strings.Contains(unit, "Group=") {
		t.Fatalf("systemd unit must start elevated so the server can bind then drop privileges:\n%s", unit)
	}
	if strings.Contains(unit, "%!") {
		t.Fatalf("systemd unit contains a formatting error:\n%s", unit)
	}
}

func TestOpenRCInitScriptSetsServiceHomeToDataDirectory(t *testing.T) {
	service := New("casman", "apimgr")
	script := service.openRCInitScript("/usr/local/bin/casman")
	if !strings.Contains(script, "export HOME=\"/var/lib/apimgr/casman\"") {
		t.Fatalf("OpenRC script does not set HOME to the data directory:\n%s", script)
	}
}

func TestRefreshInstalledServiceDefinitionReloadsAndRewritesOnlyWhenChanged(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("installed service definition refresh is supported on Unix")
	}
	path := filepath.Join(t.TempDir(), "casman.service")
	initial := []byte("old definition\n")
	if err := os.WriteFile(path, initial, 0o644); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	reloadCalls := 0
	reload := func() error {
		reloadCalls++
		return nil
	}
	if err := refreshExistingServiceDefinition(path, initial, 0o644, reload); err != nil {
		t.Fatalf("refresh unchanged definition: %v", err)
	}
	afterUnchanged, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, afterUnchanged) {
		t.Fatal("unchanged service definition was rewritten")
	}
	if reloadCalls != 0 {
		t.Fatalf("manager reload calls after unchanged definition = %d, want 0", reloadCalls)
	}
	updated := []byte("new definition\n")
	if err := refreshExistingServiceDefinition(path, updated, 0o644, reload); err != nil {
		t.Fatalf("refresh changed definition: %v", err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != string(updated) {
		t.Fatalf("installed definition = %q, want %q", contents, updated)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("installed definition mode = %04o, want 0644", info.Mode().Perm())
	}
	if os.SameFile(before, info) {
		t.Fatal("changed service definition was not replaced")
	}
	if reloadCalls != 1 {
		t.Fatalf("manager reload calls after changed definition = %d, want 1", reloadCalls)
	}
}

func TestRewriteInstalledServiceDefinitionDoesNotInstallMissingFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("installed service definition refresh is supported on Unix")
	}
	path := filepath.Join(t.TempDir(), "missing.service")
	reloadCalled := false
	err := refreshExistingServiceDefinition(path, []byte("definition"), 0o644, func() error {
		reloadCalled = true
		return nil
	})
	if err != nil || reloadCalled {
		t.Fatalf("missing definition refresh = %v, reload called = %t; want no-op", err, reloadCalled)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("missing service definition was installed: stat error = %v", err)
	}
}

func TestPrepareSystemServiceStartupPreparesThenRefreshes(t *testing.T) {
	var calls []string
	err := prepareSystemServiceStartup(
		func() error {
			calls = append(calls, "identity")
			return nil
		},
		func() error {
			calls = append(calls, "refresh")
			return nil
		},
	)
	if err != nil {
		t.Fatalf("prepare system service startup: %v", err)
	}
	if strings.Join(calls, ",") != "identity,refresh" {
		t.Fatalf("startup service calls = %v, want identity then refresh", calls)
	}
}

func TestPrepareSystemServiceStartupKeepsRunningWhenRefreshFails(t *testing.T) {
	identityPrepared := false
	err := prepareSystemServiceStartup(
		func() error {
			identityPrepared = true
			return nil
		},
		func() error { return errors.New("reload failed") },
	)
	if err != nil || !identityPrepared {
		t.Fatalf("startup refresh failure = %v, identity prepared = %t; want continue", err, identityPrepared)
	}
}

func TestMigrateLegacyDirectoryOwnershipRecordsCompletion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("ownership migration is Unix-only")
	}
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	logDir := filepath.Join(root, "logs")
	cacheDir := filepath.Join(root, "cache")
	directories := []string{configDir, dataDir, logDir, cacheDir}
	for _, directory := range directories {
		if err := os.MkdirAll(filepath.Join(directory, "nested"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, "nested", "state"), []byte("state"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if !isElevated() {
		t.Skip("requires ownership-changing privileges")
	}
	legacyFile := filepath.Join(configDir, "nested", "state")
	if err := os.Chown(legacyFile, 201, os.Getegid()); err != nil {
		t.Skipf("cannot prepare legacy ownership fixture: %v", err)
	}
	marker := filepath.Join(dataDir, ".legacy-service-account-migrated")
	if err := migrateLegacyDirectoryOwnership(directories, marker, "_casman", "casman", 201, 201, os.Geteuid(), os.Getegid()); err != nil {
		t.Fatalf("migrate legacy directory ownership: %v", err)
	}
	contents, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("read migration marker: %v", err)
	}
	want := fmt.Sprintf("201:201 -> %d:%d\n", os.Geteuid(), os.Getegid())
	if string(contents) != want {
		t.Errorf("migration marker = %q, want %q", contents, want)
	}
	if owned, err := pathOwnedByUID(legacyFile, os.Geteuid()); err != nil || !owned {
		t.Errorf("legacy-owned file did not receive canonical ownership: owned=%t err=%v", owned, err)
	}
	newFile := filepath.Join(configDir, "after-migration")
	if err := os.WriteFile(newFile, []byte("canonical"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyDirectoryOwnership(directories, marker, "_casman", "casman", 201, 201, os.Geteuid(), os.Getegid()); err != nil {
		t.Fatalf("repeat migration: %v", err)
	}
	if _, err := os.Stat(newFile); err != nil {
		t.Errorf("repeat migration changed files: %v", err)
	}
}

func TestOpenRCInitScriptCreatesBootPathsAndSeparatePIDFile(t *testing.T) {
	service := New("casman", "apimgr")
	script := service.openRCInitScript("/usr/local/bin/casman")
	for _, expected := range []string{
		"command_args=\"\"",
		"pidfile=\"/var/run/apimgr-casman.pid\"",
		"output_log=\"/var/log/apimgr/casman/server.log\"",
		"error_log=\"/var/log/apimgr/casman/error.log\"",
		"after firewall",
		"use dns logger",
		"checkpath -d -m 0755 \"/var/run/apimgr\"",
		"checkpath -d -m 0755 \"/var/log/apimgr\"",
		"checkpath -d -m 0755 -o casman:casman \"/run/apimgr/casman\"",
		"checkpath -d -m 0755 -o casman:casman \"/var/log/apimgr/casman\"",
	} {
		if !strings.Contains(script, expected) {
			t.Errorf("OpenRC script missing %q:\n%s", expected, script)
		}
	}
	if strings.Contains(script, "pidfile=\"/run/apimgr/casman/casman.pid\"") {
		t.Fatalf("OpenRC supervisor PID file must differ from the server PID file:\n%s", script)
	}
}

func TestServiceAccountNameIsLowercase(t *testing.T) {
	service := New("CasMan", "apimgr")
	if got := service.accountName(); got != "casman" {
		t.Fatalf("account name = %q, want casman", got)
	}
}

func TestPlatformServiceAccountCommands(t *testing.T) {
	tests := []struct {
		goos        string
		group       []string
		user        []string
		idMax       int
		wantGroup   string
		wantUserArg string
	}{
		{goos: "darwin", idMax: 399, wantGroup: "dscl", wantUserArg: "IsHidden"},
		{goos: "freebsd", idMax: 899, wantGroup: "pw", wantUserArg: "-d"},
		{goos: "linux", idMax: 899, wantGroup: "groupadd", wantUserArg: "--no-create-home"},
	}
	for _, test := range tests {
		t.Run(test.goos, func(t *testing.T) {
			groups, users := serviceAccountCommands(test.goos, "casman", "/var/lib/apimgr/casman", test.idMax)
			if len(groups) == 0 || groups[0][0] != test.wantGroup {
				t.Fatalf("group commands = %#v, want first command %q", groups, test.wantGroup)
			}
			found := false
			for _, command := range users {
				for _, argument := range command {
					if argument == test.wantUserArg {
						found = true
					}
				}
			}
			if !found {
				t.Errorf("user commands %#v do not contain %q", users, test.wantUserArg)
			}
			if test.goos == "darwin" && users[len(users)-1][len(users[len(users)-1])-1] != "1" {
				t.Errorf("macOS account is not hidden: %#v", users[len(users)-1])
			}
		})
	}
}

func TestPrivilegeDropPlatformSupport(t *testing.T) {
	for _, test := range []struct {
		goos string
		want bool
	}{
		{goos: "linux", want: true},
		{goos: "darwin", want: true},
		{goos: "freebsd", want: true},
		{goos: "openbsd", want: false},
		{goos: "windows", want: false},
	} {
		if got := supportsPrivilegeDrop(test.goos); got != test.want {
			t.Errorf("supportsPrivilegeDrop(%q) = %t, want %t", test.goos, got, test.want)
		}
	}
}

func TestParseDirectoryServiceAttributes(t *testing.T) {
	attributes := parseDirectoryServiceAttributes("UniqueID: 399\nPrimaryGroupID: 399\nUserShell: /usr/bin/false\n")
	for key, want := range map[string]string{
		"UniqueID":       "399",
		"PrimaryGroupID": "399",
		"UserShell":      "/usr/bin/false",
	} {
		if got := attributes[key]; got != want {
			t.Errorf("attribute %s = %q, want %q", key, got, want)
		}
	}
}

func TestServiceStatusRunning(t *testing.T) {
	for _, test := range []struct {
		name   string
		status string
		want   bool
	}{
		{name: "systemd active", status: "active", want: true},
		{name: "openrc started", status: " * status: started", want: true},
		{name: "windows running", status: "STATE              : 4  RUNNING", want: true},
		{name: "launchd running pid", status: "PID = 214\nLastExitStatus = 0", want: true},
		{name: "launchd stopped pid", status: "PID = -\nLastExitStatus = 0"},
		{name: "systemd inactive", status: "inactive"},
		{name: "windows stopped", status: "STATE              : 1  STOPPED"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := serviceStatusIsRunning(test.status); got != test.want {
				t.Errorf("serviceStatusIsRunning(%q) = %t, want %t", test.status, got, test.want)
			}
		})
	}
}

func TestSafePathComponent(t *testing.T) {
	for _, test := range []struct {
		value string
		want  bool
	}{
		{value: "casman", want: true},
		{value: "cas-apps_1", want: true},
		{value: "", want: false},
		{value: ".", want: false},
		{value: "..", want: false},
		{value: "../etc", want: false},
		{value: "casman/nested", want: false},
	} {
		if got := safePathComponent(test.value); got != test.want {
			t.Errorf("safePathComponent(%q) = %t, want %t", test.value, got, test.want)
		}
	}
}

func TestPrivilegedLinuxPathsMatchServiceContract(t *testing.T) {
	if runtime.GOOS != "linux" || !isElevated() {
		t.Skip("requires a privileged Linux context")
	}
	service := New("casman", "apimgr")
	configDir, dataDir, cacheDir, logDir, backupDir, runtimeDir := service.systemPaths()
	want := []string{
		"/etc/apimgr/casman",
		"/var/lib/apimgr/casman",
		"/var/cache/apimgr/casman",
		"/var/log/apimgr/casman",
		"/mnt/Backups/apimgr/casman",
		"/run/apimgr/casman",
	}
	got := []string{configDir, dataDir, cacheDir, logDir, backupDir, runtimeDir}
	for index := range want {
		if got[index] != want[index] {
			t.Errorf("systemPaths()[%d] = %q, want %q", index, got[index], want[index])
		}
	}
}
