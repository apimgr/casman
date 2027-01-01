package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigAreaDirUsesOnlyCurrentLayout(t *testing.T) {
	configDir := t.TempDir()
	current := filepath.Join(configDir, "server.d")
	old := filepath.Join(configDir, "yaml.d")
	if err := os.Mkdir(current, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "ignored.yml"), []byte("server:\n  port: '8102'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ConfigAreaDir(configDir); got != current {
		t.Fatalf("ConfigAreaDir() = %q, want %q", got, current)
	}
	if _, err := os.Stat(filepath.Join(old, "ignored.yml")); err != nil {
		t.Fatalf("old config directory was changed: %v", err)
	}
}
