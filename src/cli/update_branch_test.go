package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetServerUpdateBranchPreservesMaintenanceSettings(t *testing.T) {
	configDir := t.TempDir()
	areaDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(areaDir, "maintenance.yml")
	initial := []byte("update:\n  auto_install: true\nscheduler:\n  update_check:\n    enabled: false\n")
	if err := os.WriteFile(path, initial, 0o600); err != nil {
		t.Fatal(err)
	}
	old, err := setServerUpdateBranch(configDir, "daily")
	if err != nil {
		t.Fatalf("setServerUpdateBranch(): %v", err)
	}
	if old != "stable" {
		t.Fatalf("previous branch = %q, want stable", old)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"branch: devel", "auto_install: true", "enabled: false"} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("maintenance config does not preserve %q:\n%s", expected, data)
		}
	}
}

func TestSetServerUpdateBranchRejectsUnknownChannel(t *testing.T) {
	if _, err := setServerUpdateBranch(t.TempDir(), "nightly"); err == nil {
		t.Fatal("setServerUpdateBranch() accepted unknown channel")
	}
}
