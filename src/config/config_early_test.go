package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPeekStartupSettingsMergesOnlyStartupFiles(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"server.yml":              "server:\n  port: 8080\n  address: 127.0.0.1\n  daemonize: false\n  pid: true\n",
		"server.d/10-daemon.yml":  "server:\n  daemonize: true\n",
		"server.d/20-daemon.yaml": "server:\n  daemonize: false\n",
		"secrets.yml":             "server:\n  daemonize: true\n",
	}
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	settings := PeekStartupSettings(PathConfig{ConfigDir: dir, DataDir: dir})
	if settings.Port != "8080" || settings.Address != "127.0.0.1" || settings.Daemonize || !settings.PIDFile {
		t.Fatalf("startup settings = %+v", settings)
	}
}

func TestPeekStartupSettingsSkipsMalformedFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  daemonize: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(areaDir, "10-invalid.yml"), []byte("server: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := PeekStartupSettings(PathConfig{ConfigDir: dir, DataDir: dir})
	if !settings.Daemonize {
		t.Fatal("malformed drop-in changed the valid server.yml daemonize value")
	}
}

func TestPeekStartupSettingsReadsOnlyAuditGroupForEarlyPermissions(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("logging:\n  audit_log:\n    group: operators\nserver:\n  logs:\n    server:\n      format: invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(areaDir, "logs.yml"), []byte("logging:\n  audit_log:\n    group: auditors\nserver:\n  logs:\n    server:\n      format: also-invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := PeekStartupSettings(PathConfig{ConfigDir: dir, DataDir: dir}, true)
	if settings.AuditGroup != "auditors" {
		t.Fatalf("audit group = %q, want final merged value auditors", settings.AuditGroup)
	}
}

func TestPeekStartupSettingsAuditSettingsAreSystemModeOnly(t *testing.T) {
	dir := t.TempDir()
	content := "logging:\n  audit_log:\n    group: operators\n    file: system-audit.jsonl\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	paths := PathConfig{ConfigDir: dir, DataDir: dir}
	systemSettings := PeekStartupSettings(paths, true)
	if systemSettings.AuditGroup != "operators" || systemSettings.AuditFilename != "system-audit.jsonl" {
		t.Fatalf("system-mode audit settings = %+v", systemSettings)
	}
	userSettings := PeekStartupSettings(paths, false)
	if userSettings.AuditGroup != "" || userSettings.AuditFilename != "" {
		t.Fatalf("user-mode peek included audit settings: %+v", userSettings)
	}
	fullConfig, err := LoadWithPathOverrides(paths)
	if err != nil {
		t.Fatalf("full user-mode config load: %v", err)
	}
	if fullConfig.Server.Logs.Audit.Group != "operators" || fullConfig.Server.Logs.Audit.Filename != "system-audit.jsonl" {
		t.Fatalf("full config lost deferred audit settings: %+v", fullConfig.Server.Logs.Audit)
	}
}

func TestPeekStartupSettingsRejectsMalformedAuditGroupType(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("logging:\n  audit_log:\n    group: 123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := PeekStartupSettings(PathConfig{ConfigDir: dir, DataDir: dir}, true)
	if settings.AuditGroup != "" {
		t.Fatalf("malformed audit group = %q, want unset", settings.AuditGroup)
	}
}

func TestPeekStartupSettingsReadsSafeAuditFilename(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("logging:\n  audit_log:\n    file: security-events.jsonl\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := PeekStartupSettings(PathConfig{ConfigDir: dir, DataDir: dir}, true)
	if settings.AuditFilename != "security-events.jsonl" {
		t.Fatalf("audit filename = %q, want security-events.jsonl", settings.AuditFilename)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("logging:\n  audit_log:\n    file: ../outside.log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings = PeekStartupSettings(PathConfig{ConfigDir: dir, DataDir: dir}, true)
	if settings.AuditFilename != "audit.log" {
		t.Fatalf("unsafe audit filename = %q, want audit.log", settings.AuditFilename)
	}
}

func TestResolvePathsUsesMergedDirectoryFileValues(t *testing.T) {
	for _, name := range []string{"DATA_DIR", "LOG_DIR", "CACHE_DIR", "BACKUP_DIR"} {
		t.Setenv(name, "")
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	base := "config:\n  dir: /ignored/config\ndata:\n  dir: /file/data\nlogging:\n  dir: /file/log\ncache:\n  dir: /file/cache\nbackup:\n  dir: /file/backup\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.d", "10-paths.yml"), []byte("data:\n  dir: /dropin/data\nlogging:\n  dir: /dropin/log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.d", "20-paths.yml"), []byte("data:\n  dir: /last/data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	paths := resolvePaths(PathConfig{ConfigDir: dir})
	if paths.DataDir != "/last/data" || paths.LogDir != "/dropin/log" || paths.CacheDir != "/file/cache" || paths.BackupDir != "/file/backup" {
		t.Fatalf("resolved paths = %+v", paths)
	}
	if paths.ConfigDir != dir {
		t.Fatalf("config.dir changed config location to %q", paths.ConfigDir)
	}
}

func TestResolvePathsFlagAndEnvironmentPrecedeDirectoryFile(t *testing.T) {
	for _, name := range []string{"DATA_DIR", "LOG_DIR", "CACHE_DIR", "BACKUP_DIR"} {
		t.Setenv(name, "")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("data:\n  dir: /file/data\nlog:\n  dir: /file/log\ncache:\n  dir: /file/cache\nbackup:\n  dir: /file/backup\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DATA_DIR", "/env/data")
	t.Setenv("CACHE_DIR", "/env/cache")
	paths := resolvePaths(PathConfig{ConfigDir: dir, DataDir: "/flag/data", LogDir: "/flag/log"})
	if paths.DataDir != "/flag/data" || paths.LogDir != "/flag/log" || paths.CacheDir != "/env/cache" || paths.BackupDir != "/file/backup" {
		t.Fatalf("resolved paths = %+v", paths)
	}
}
