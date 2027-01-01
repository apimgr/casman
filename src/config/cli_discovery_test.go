package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadCLIUpdateDiscoverySettingsFromMaintenanceArea(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	content := []byte("update:\n  cli_min_version: 2.4.0\ncli:\n  binary_download:\n    dir: '{data_dir}/published-cli'\n    require_auth: true\n")
	if err := os.WriteFile(filepath.Join(areaDir, "maintenance.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, filepath.Join(dir, "data"))
	if err != nil {
		t.Fatalf("Load maintenance config: %v", err)
	}
	if cfg.Server.Update == nil || cfg.Server.Update.CLIMinVersion != "2.4.0" {
		t.Fatalf("CLI minimum version = %+v", cfg.Server.Update)
	}
	if cfg.CLI == nil || cfg.CLI.BinaryDownload.Dir != "{data_dir}/published-cli" || !cfg.CLI.BinaryDownload.RequireAuth {
		t.Fatalf("CLI binary download config = %+v", cfg.CLI)
	}
}
