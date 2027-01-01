package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadDoesNotResetInstallation(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	serverPath := filepath.Join(configDir, "server.yml")
	contents := []byte("server:\n  spec_version: 202612310711\n  port: '9999'\n")
	if err := os.WriteFile(serverPath, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configDir, dataDir)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.Server.Port != "9999" {
		t.Fatalf("port = %q, want preserved configuration", cfg.Server.Port)
	}
	got, err := os.ReadFile(serverPath)
	if err != nil || string(got) != string(contents) {
		t.Fatalf("configuration changed: contents=%q err=%v", got, err)
	}
}

func TestRemoveRecordedSpecVersion(t *testing.T) {
	configDir := t.TempDir()
	path := filepath.Join(configDir, "server.yml")
	contents := "# keep this comment\nserver:\n  spec_version: 202612310712\n  port: '9020'\n"
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveRecordedSpecVersion(configDir); err != nil {
		t.Fatalf("remove version: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "spec_version") || !strings.Contains(string(got), "# keep this comment") || !strings.Contains(string(got), "port: '9020'") {
		t.Fatalf("unexpected config after version removal: %s", got)
	}
}

func TestIsAppOwnedPathUsesConfiguredRootsOnly(t *testing.T) {
	projectTempRoot := filepath.Join(t.TempDir(), ProjectOrg, ProjectName)
	paths := PathConfig{
		ConfigDir:   filepath.Join(projectTempRoot, "config"),
		DataDir:     filepath.Join(projectTempRoot, "data"),
		DatabaseDir: filepath.Join(projectTempRoot, "database"),
		CacheDir:    filepath.Join(projectTempRoot, "cache"),
		LogDir:      filepath.Join(projectTempRoot, "log"),
		BackupDir:   filepath.Join(projectTempRoot, "backup"),
	}
	roots := []string{paths.ConfigDir, paths.DataDir, paths.DatabaseDir, paths.CacheDir, paths.LogDir, paths.BackupDir}
	if !IsAppOwnedPath(filepath.Join(paths.DatabaseDir, "server.db"), roots...) {
		t.Fatal("database below the configured database directory was not app-owned")
	}
	if IsAppOwnedPath(filepath.Join(projectTempRoot, "runs", "test", "operator.db"), roots...) {
		t.Fatal("project-scoped temporary data was incorrectly classified as app-owned")
	}
}

func TestHasApplicationDataRequiresAnExistingEntry(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	if HasApplicationData(dataDir) {
		t.Fatal("missing data directory was considered an existing installation")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if HasApplicationData(dataDir) {
		t.Fatal("empty data directory was considered an existing installation")
	}
	if err := os.WriteFile(filepath.Join(dataDir, "state"), []byte("stored"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !HasApplicationData(dataDir) {
		t.Fatal("data file did not identify an existing installation")
	}
}
