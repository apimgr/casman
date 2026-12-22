package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPeekStartupSettingsReadsOnlyTheUpdateBranch(t *testing.T) {
	directory := t.TempDir()
	if err := os.Mkdir(filepath.Join(directory, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte("server:\n  port: 8080\n  update:\n    branch: beta\n    defer_days: 30\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "server.d", "maintenance.yml"), []byte("server:\n  update:\n    branch: devel\n    defer_days: 12\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := PeekStartupSettings(PathConfig{ConfigDir: directory, DataDir: directory})
	if settings.Port != "8080" || settings.UpdateBranch != "devel" {
		t.Fatalf("startup settings = %+v, want port 8080 and devel update branch", settings)
	}
}

func TestPeekStartupSettingsDefaultsInvalidUpdateBranchToStable(t *testing.T) {
	cases := []struct {
		name   string
		branch string
	}{
		{name: "absent"},
		{name: "invalid value", branch: "not-a-channel"},
		{name: "invalid type", branch: "true"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			content := "server:\n  port: 8080\n"
			if test.branch != "" {
				content += "  update:\n    branch: " + test.branch + "\n"
			}
			if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			settings := PeekStartupSettings(PathConfig{ConfigDir: directory, DataDir: directory})
			if settings.UpdateBranch != "stable" {
				t.Fatalf("update branch = %q, want stable", settings.UpdateBranch)
			}
		})
	}
}

func TestPeekStartupSettingsNormalizesUpdateBranchAliases(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte("server:\n  update:\n    branch: daily\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := PeekStartupSettings(PathConfig{ConfigDir: directory, DataDir: directory})
	if settings.UpdateBranch != "devel" {
		t.Fatalf("daily update branch = %q, want devel", settings.UpdateBranch)
	}
}

func TestPeekStartupSettingsAcceptsLegacyPIDFileKey(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte("server:\n  pidfile: false\n  pid: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := PeekStartupSettings(PathConfig{ConfigDir: directory, DataDir: directory})
	if !settings.PIDFile {
		t.Fatal("canonical server.pid did not take precedence over legacy server.pidfile")
	}
	if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte("server:\n  pidfile: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings = PeekStartupSettings(PathConfig{ConfigDir: directory, DataDir: directory})
	if settings.PIDFile {
		t.Fatal("legacy server.pidfile value was not read during early startup")
	}
}
