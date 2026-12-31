package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/secret"
	"github.com/apimgr/casman/src/server/store"
	"github.com/shirou/gopsutil/v4/disk"
	"gopkg.in/yaml.v3"
)

func setupDirs(t *testing.T) (configDir, dataDir, backupDir string) {
	t.Helper()
	base := t.TempDir()
	configDir = filepath.Join(base, "config")
	dataDir = filepath.Join(base, "data")
	backupDir = filepath.Join(base, "backup")

	if err := os.MkdirAll(filepath.Join(dataDir, "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "cache", "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("port: 8080\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	db, err := store.New(filepath.Join(dataDir, "db", "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(context.Background(), `CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(context.Background(), `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, "installation_secret", "dGVzdC1zZWNyZXQ=", time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return configDir, dataDir, backupDir
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.DiskThreshold != 90 {
		t.Errorf("DiskThreshold = %v, want 90", cfg.DiskThreshold)
	}
	if cfg.Retention.MaxBackups != 1 {
		t.Errorf("MaxBackups = %d, want 1", cfg.Retention.MaxBackups)
	}
	if cfg.Encryption.Enabled {
		t.Error("Encryption should default to disabled")
	}
	if cfg.Retention.MaxTotalSize != "10%" {
		t.Errorf("MaxTotalSize = %q, want 10%%", cfg.Retention.MaxTotalSize)
	}
	limits := RestoreLimitsFromConfig(config.RestoreConfig{})
	if limits.MaxArchiveSize != 20<<30 || limits.MaxExpandedSize != 50<<30 || limits.MaxFiles != 1_000_000 || limits.MaxPathLength != 4096 {
		t.Errorf("default restore limits = %#v", limits)
	}
}

func TestAppendLocalPGPMetadataSnapshot(t *testing.T) {
	database, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	secrets := []appSecretRecord{{Name: "installation_secret", Value: "secret", UpdatedAt: "2026-12-19T00:00:00Z"}}
	if _, err := appendLocalPGPMetadataSnapshot(database, secrets); err != nil {
		t.Fatalf("metadata-less snapshot: %v", err)
	}
	if _, err := database.Exec(`CREATE TABLE security_pgp_key_metadata (id INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT, last_rotated_at TEXT, keyservers_published TEXT NOT NULL, revoked BOOLEAN NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO security_pgp_key_metadata(id, fingerprint, created_at, expires_at, last_rotated_at, keyservers_published, revoked) VALUES(1, ?, ?, ?, ?, ?, ?)`, "AABBCCDDEEFF00112233445566778899AABBCCDD", "2026-12-19T00:00:00Z", "2027-12-19T00:00:00Z", "2026-12-18T00:00:00Z", `[{"host":"keys.example","published_at":"2026-12-18T00:00:00Z"}]`, true); err != nil {
		t.Fatal(err)
	}
	secrets, err = appendLocalPGPMetadataSnapshot(database, secrets)
	if err != nil {
		t.Fatalf("metadata snapshot: %v", err)
	}
	values := make(map[string]string, len(secrets))
	for _, secret := range secrets {
		values[secret.Name] = secret.Value
	}
	for name, want := range map[string]string{
		"pgp_fingerprint":          "AABBCCDDEEFF00112233445566778899AABBCCDD",
		"pgp_created_at":           "2026-12-19T00:00:00Z",
		"pgp_expires_at":           "2027-12-19T00:00:00Z",
		"pgp_last_rotated_at":      "2026-12-18T00:00:00Z",
		"pgp_keyservers_published": `[{"host":"keys.example","published_at":"2026-12-18T00:00:00Z"}]`,
		"pgp_revoked":              "true",
	} {
		if values[name] != want {
			t.Errorf("snapshot %s = %q, want %q", name, values[name], want)
		}
	}
}

func TestShouldSkipForDiskSpaceUsesConfiguredThreshold(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	cfg.DiskThreshold = 80
	manager := New(cfg, "1.0.0", configDir, dataDir)
	usagePercent := 85.0
	manager.diskUsage = func(path string) (*disk.UsageStat, error) {
		return &disk.UsageStat{Path: path, Free: 1 << 30, UsedPercent: usagePercent}, nil
	}
	var details map[string]string
	manager.SetAuditLogger(func(_ string, values map[string]string, _ bool) {
		details = values
	})
	skipped, err := manager.ShouldSkipForDiskSpace()
	if err != nil || !skipped {
		t.Fatalf("disk-space preflight = (%t, %v), want skip at configured threshold", skipped, err)
	}
	if details["threshold_percent"] != "80.00" {
		t.Fatalf("audited threshold = %q, want 80.00", details["threshold_percent"])
	}
	manager.SetDiskThreshold(90)
	usagePercent = 95
	skipped, err = manager.ShouldSkipForDiskSpace()
	if err != nil || !skipped {
		t.Fatalf("disk-space preflight after threshold update = (%t, %v), want skip at updated threshold", skipped, err)
	}
	if details["threshold_percent"] != "90.00" {
		t.Fatalf("updated audited threshold = %q, want 90.00", details["threshold_percent"])
	}
}

func TestNewInvalidDiskThresholdUsesDefault(t *testing.T) {
	for _, threshold := range []float64{0, -1, 101} {
		cfg := DefaultConfig()
		cfg.DiskThreshold = threshold
		manager := New(cfg, "1.0.0", t.TempDir(), t.TempDir())
		if manager.config.DiskThreshold != defaultDiskUsageThreshold {
			t.Errorf("New() threshold for %v = %v, want %v", threshold, manager.config.DiskThreshold, defaultDiskUsageThreshold)
		}
	}
}

func TestRemoteBackupOmitsDatabaseAndMirrorFiles(t *testing.T) {
	configDir, dataDir, _ := setupDirs(t)
	for _, name := range []string{"cache.db", "cache.db-wal", "server.db-wal", "server.db-shm"} {
		if err := os.WriteFile(filepath.Join(dataDir, "db", name), []byte("mirror"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	usersDB := filepath.Join(dataDir, "db", "users.db")
	if err := os.WriteFile(usersDB, []byte("users"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager := New(DefaultConfig(), "1.0.0", configDir, dataDir)
	manager.setDatabaseSource(config.DatabaseConfig{Driver: "postgres", Cache: config.DatabaseCacheConfig{Path: filepath.Join(dataDir, "db", "cache.db")}})
	manager.SetSQLiteSnapshotter(filepath.Join(dataDir, "db", "server.db"), "data/db/server.db", func(context.Context, string) error { return nil })
	manager.includeData = true
	files, err := manager.collectBackupFiles()
	if err != nil {
		t.Fatalf("collectBackupFiles: %v", err)
	}
	for _, path := range files {
		if manager.isRemoteDatabaseArtifact(path) {
			t.Errorf("remote database artifact included: %s", path)
		}
	}
	foundUsers := false
	for _, path := range files {
		foundUsers = foundUsers || path == usersDB
	}
	if !foundUsers {
		t.Fatal("backup omitted users.db")
	}
}

func TestManifestSourceDriverLegacyInference(t *testing.T) {
	for _, test := range []struct {
		name     string
		manifest Manifest
		want     string
	}{
		{name: "explicit normalized alias", manifest: Manifest{SourceDriver: "mariadb", Contents: []string{"server.db"}}, want: "mysql"},
		{name: "legacy database member", manifest: Manifest{Contents: []string{"data/db/server.db"}}, want: "sqlite"},
		{name: "legacy no database member", manifest: Manifest{Contents: []string{"app_secrets.json"}}, want: "unknown"},
		{name: "invalid explicit driver does not infer", manifest: Manifest{SourceDriver: "future", Contents: []string{"server.db"}}, want: "unknown"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := manifestSourceDriver(test.manifest); got != test.want {
				t.Fatalf("manifestSourceDriver() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestCreateProjectTempDirUsesProjectScopedRunsDirectory(t *testing.T) {
	base := t.TempDir()
	t.Setenv("PROJECT_TMP_DIR", "")
	t.Setenv("TMPDIR", base)
	t.Setenv("TEMP", "")
	t.Setenv("TMP", "")
	directory, err := createProjectTempDir("backup-test")
	if err != nil {
		t.Fatalf("createProjectTempDir: %v", err)
	}
	if !strings.HasPrefix(directory, filepath.Join(base, config.ProjectOrg, config.ProjectName, "runs", config.ProjectName+"-backup-test-")) {
		t.Fatalf("temporary directory = %q, outside project-scoped runs directory", directory)
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatalf("stat temporary directory: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("temporary directory mode = %04o, want 0700", info.Mode().Perm())
	}
}

func TestValidateProjectTempRootRequiresProjectScopedDirectory(t *testing.T) {
	base := t.TempDir()
	validRoot := filepath.Join(base, config.ProjectOrg, config.ProjectName)
	if err := validateProjectTempRoot(validRoot); err != nil {
		t.Fatalf("validate project-scoped temp root: %v", err)
	}

	sharedRoot := filepath.Join(base, "shared")
	if err := os.Mkdir(sharedRoot, 0o755); err != nil {
		t.Fatalf("create shared temp root: %v", err)
	}
	if err := validateProjectTempRoot(sharedRoot); err == nil {
		t.Fatal("unscoped shared temp root was accepted")
	}
	info, err := os.Stat(sharedRoot)
	if err != nil {
		t.Fatalf("stat shared temp root: %v", err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("shared temp root mode = %04o, want 0755", info.Mode().Perm())
	}
}

func TestResolveProjectTempRootPreservesScopedPathThroughSymlinkAncestor(t *testing.T) {
	base := t.TempDir()
	actualTempRoot := filepath.Join(base, "actual-temp")
	if err := os.Mkdir(actualTempRoot, 0o700); err != nil {
		t.Fatalf("create actual temp root: %v", err)
	}
	aliasedTempRoot := filepath.Join(base, "temp-alias")
	if err := os.Symlink(actualTempRoot, aliasedTempRoot); err != nil {
		t.Skipf("create temp-root symlink: %v", err)
	}
	projectRoot := filepath.Join(aliasedTempRoot, config.ProjectOrg, config.ProjectName)
	resolved, err := resolveProjectTempRoot(projectRoot)
	if err != nil {
		t.Fatalf("resolve valid project temp root: %v", err)
	}
	want := filepath.Join(actualTempRoot, config.ProjectOrg, config.ProjectName)
	if resolved != want {
		t.Fatalf("resolved project temp root = %q, want %q", resolved, want)
	}
	if _, err := os.Stat(want); !os.IsNotExist(err) {
		t.Fatalf("resolver created project temp root, stat error = %v", err)
	}
}

func TestResolveProjectTempRootRejectsSymlinkAlias(t *testing.T) {
	base := t.TempDir()
	sharedRoot := filepath.Join(base, "shared")
	if err := os.Mkdir(sharedRoot, 0o751); err != nil {
		t.Fatalf("create shared temp root: %v", err)
	}
	aliasParent := filepath.Join(base, config.ProjectOrg)
	if err := os.Mkdir(aliasParent, 0o700); err != nil {
		t.Fatalf("create project alias parent: %v", err)
	}
	alias := filepath.Join(aliasParent, config.ProjectName)
	if err := os.Symlink(sharedRoot, alias); err != nil {
		t.Skipf("create symlink alias: %v", err)
	}
	if resolved, err := resolveProjectTempRoot(alias); err == nil {
		t.Fatalf("symlink alias resolved to unscoped shared root %q", resolved)
	}
	info, err := os.Stat(sharedRoot)
	if err != nil {
		t.Fatalf("stat shared temp root: %v", err)
	}
	if info.Mode().Perm() != 0o751 {
		t.Fatalf("shared temp root mode = %04o, want 0751", info.Mode().Perm())
	}
}

func TestCreateProjectTempDirRejectsUnscopedRootBeforeChangingIt(t *testing.T) {
	sharedRoot := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(sharedRoot, 0o755); err != nil {
		t.Fatalf("create shared temp root: %v", err)
	}
	t.Setenv("PROJECT_TMP_DIR", sharedRoot)

	if _, err := createProjectTempDir("backup-test"); err == nil {
		t.Fatal("unscoped PROJECT_TMP_DIR was accepted")
	}
	info, err := os.Stat(sharedRoot)
	if err != nil {
		t.Fatalf("stat shared temp root: %v", err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("shared temp root mode = %04o, want 0755", info.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(sharedRoot, "runs")); !os.IsNotExist(err) {
		t.Fatalf("runs directory exists after rejecting shared root, stat error = %v", err)
	}
}

func TestCreateProjectTempDirRejectsSymlinkAliasBeforeChangingTarget(t *testing.T) {
	base := t.TempDir()
	sharedRoot := filepath.Join(base, "shared")
	if err := os.Mkdir(sharedRoot, 0o751); err != nil {
		t.Fatalf("create shared temp root: %v", err)
	}
	aliasParent := filepath.Join(base, config.ProjectOrg)
	if err := os.Mkdir(aliasParent, 0o700); err != nil {
		t.Fatalf("create project alias parent: %v", err)
	}
	alias := filepath.Join(aliasParent, config.ProjectName)
	if err := os.Symlink(sharedRoot, alias); err != nil {
		t.Skipf("create symlink alias: %v", err)
	}
	t.Setenv("PROJECT_TMP_DIR", alias)

	if _, err := createProjectTempDir("backup-test"); err == nil {
		t.Fatal("symlink alias to an unscoped shared root was accepted")
	}
	info, err := os.Stat(sharedRoot)
	if err != nil {
		t.Fatalf("stat shared temp root: %v", err)
	}
	if info.Mode().Perm() != 0o751 {
		t.Fatalf("shared temp root mode = %04o, want 0751", info.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(sharedRoot, "runs")); !os.IsNotExist(err) {
		t.Fatalf("runs directory exists after rejecting symlink alias, stat error = %v", err)
	}
}

func TestRetentionConfigRejectsNonFiniteSizePercentages(t *testing.T) {
	for _, value := range []string{"NaN%", "+Inf%", "-Inf%"} {
		retention := RetentionConfigFromConfig(config.BackupRetentionConfig{MaxBackups: 1, MaxTotalSize: value})
		if retention.MaxTotalSize != "10%" {
			t.Errorf("MaxTotalSize for %q = %q, want default 10%%", value, retention.MaxTotalSize)
		}
	}
}

func TestRetentionSizeTargetRejectsByteRangeOverflow(t *testing.T) {
	backupDir := t.TempDir()
	manager := New(DefaultConfig(), "1.0.0", t.TempDir(), t.TempDir())
	manager.backupDir = backupDir
	manager.config.Retention.MaxTotalSize = "1e308%"
	if _, err := manager.retentionSizeTarget(); err == nil {
		t.Fatal("retentionSizeTarget accepted a percentage whose byte target overflows int64")
	}
}

func TestCollectBackupFilesIncludesConfigDropsAndAssets(t *testing.T) {
	configDir, dataDir, _ := setupDirs(t)
	for name, content := range map[string]string{
		"server.d/limits.yml": "server:\n  limit: 5\n",
		"secrets.yml":         "server:\n  token: secret-token\n  backup:\n    encryption:\n      password: secret-password\n",
	} {
		path := filepath.Join(configDir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	assetPath := filepath.Join(dataDir, "assets", "logo.svg")
	if err := os.MkdirAll(filepath.Dir(assetPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(assetPath, []byte("<svg></svg>\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager := New(DefaultConfig(), "1.0.0", configDir, dataDir)
	files, err := manager.collectBackupFiles()
	if err != nil {
		t.Fatalf("collectBackupFiles: %v", err)
	}
	for _, name := range []string{filepath.Join(configDir, "server.d", "limits.yml"), filepath.Join(dataDir, "assets", "logo.svg"), filepath.Join(configDir, "secrets.yml")} {
		found := false
		for _, path := range files {
			if path == name {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("backup files omit %s", name)
		}
	}
}

func TestRedactBackupSecrets(t *testing.T) {
	input := []byte("server:\n  token: secret-token\n  backup:\n    encryption_password: legacy-secret-password\n    encryption:\n      password: secret-password\n  port: 8080\n")
	got, err := redactBackupSecrets(input)
	if err != nil {
		t.Fatalf("redactBackupSecrets: %v", err)
	}
	if strings.Contains(string(got), "secret-token") || strings.Contains(string(got), "secret-password") || strings.Contains(string(got), "legacy-secret-password") {
		t.Fatalf("backup secrets were not redacted: %s", got)
	}
	if !strings.Contains(string(got), "port: 8080") || !strings.Contains(string(got), "token: \"\"") || !strings.Contains(string(got), "encryption_password: \"\"") || !strings.Contains(string(got), "password: \"\"") {
		t.Fatalf("redacted config lost data or blank values: %s", got)
	}
	if _, err := redactBackupSecrets([]byte("server: [")); err == nil {
		t.Fatal("expected malformed YAML to fail closed")
	}
}

func TestBackupArchivesBrandingAssetsWithRedactedSecrets(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	for name, content := range map[string]string{
		"server.d/limits.yml": "server:\n  limit: 5\n",
		"secrets.yml":         "server:\n  token: secret-token\n  backup:\n    encryption:\n      password: secret-password\n",
	} {
		path := filepath.Join(configDir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	assetPath := filepath.Join(dataDir, "assets", "logo.svg")
	if err := os.MkdirAll(filepath.Dir(assetPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(assetPath, []byte("<svg></svg>\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	manager := New(cfg, "1.0.0", configDir, dataDir)
	path, err := manager.Backup(context.Background(), "config.tar.gz", "", "test")
	if err != nil {
		t.Fatalf("Backup: %v", err)
	}
	_, archive, err := manager.readArchive(path, "")
	if err != nil {
		t.Fatalf("readArchive: %v", err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatalf("open archive gzip: %v", err)
	}
	tarReader := tar.NewReader(reader)
	contents := make(map[string]string)
	for {
		header, nextErr := tarReader.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			t.Fatalf("read archive member: %v", nextErr)
		}
		content, readErr := io.ReadAll(tarReader)
		if readErr != nil {
			t.Fatalf("read %s: %v", header.Name, readErr)
		}
		contents[header.Name] = string(content)
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("close archive gzip: %v", err)
	}
	for _, name := range []string{"config/server.d/limits.yml", "data/assets/logo.svg"} {
		if _, ok := contents[name]; !ok {
			t.Errorf("archive omits %s", name)
		}
	}
	if !strings.Contains(contents["app_secrets.json"], "installation_secret") {
		t.Errorf("archive app_secrets.json = %q", contents["app_secrets.json"])
	}
	secrets := contents["config/secrets.yml"]
	if secrets == "" || strings.Contains(secrets, "secret-token") || strings.Contains(secrets, "secret-password") {
		t.Fatalf("archive secrets were absent or not redacted: %q", secrets)
	}
}

func TestBackup_Unencrypted_RoundTrip(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	m := New(cfg, "1.0.0", configDir, dataDir)

	path, err := m.Backup(context.Background(), "", "", "tester")
	if err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if filepath.Ext(path) == ".enc" {
		t.Error("unencrypted backup should not have .enc suffix")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("backup file not created: %v", err)
	}

	restoreConfigDir := t.TempDir()
	restoreDataDir := t.TempDir()
	rm := New(cfg, "1.0.0", restoreConfigDir, restoreDataDir)
	if err := rm.Restore(context.Background(), path, ""); err != nil {
		t.Fatalf("Restore: %v", err)
	}

	restored, err := os.ReadFile(filepath.Join(restoreConfigDir, "server.yml"))
	if err != nil {
		t.Fatalf("restored server.yml missing: %v", err)
	}
	if string(restored) != "port: 8080\n" {
		t.Errorf("restored content mismatch: %q", string(restored))
	}
	restoredDB, err := store.OpenSQLiteFile(filepath.Join(restoreDataDir, "db", "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	var secretValue string
	if err := restoredDB.QueryRow(`SELECT value FROM app_secrets WHERE name='installation_secret'`).Scan(&secretValue); err != nil {
		t.Fatal(err)
	}
	if secretValue != "dGVzdC1zZWNyZXQ=" {
		t.Fatalf("restored installation secret = %q", secretValue)
	}
	if err := restoredDB.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestBackupRejectsFilenamePathTraversal(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	manager := New(DefaultConfig(), "1.0.0", configDir, dataDir)
	manager.config.Dir = backupDir
	manager.backupDir = backupDir
	for _, filename := range []string{"../outside.tar.gz", `..\outside.tar.gz`, ".", ".."} {
		if _, err := manager.Backup(context.Background(), filename, "", "tester"); err == nil {
			t.Errorf("Backup(%q) succeeded, want path rejection", filename)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(backupDir), "outside.tar.gz")); !os.IsNotExist(err) {
		t.Errorf("path traversal created an outside backup: %v", err)
	}
}

func TestManualBackupAppliesRetentionAfterVerification(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	manager := New(cfg, "1.0.0", configDir, dataDir)
	manager.config.Retention = RetentionConfig{MaxBackups: 1, MaxTotalSize: "0"}
	first := filepath.Join(backupDir, "casman_backup_2026-06-04.tar.gz")
	second := filepath.Join(backupDir, "casman_backup_2026-06-05.tar.gz")
	for _, path := range []string{first, second} {
		if _, err := manager.Backup(context.Background(), filepath.Base(path), "", "tester"); err != nil {
			t.Fatalf("Backup(%s): %v", filepath.Base(path), err)
		}
	}
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Errorf("old manual backup remains after retention: %v", err)
	}
	if _, err := os.Stat(second); err != nil {
		t.Errorf("new manual backup was removed by retention: %v", err)
	}
}

func TestRestoreWarnsOnApplicationVersionMismatch(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	creator := New(cfg, "1.0.0", configDir, dataDir)
	path, err := creator.Backup(context.Background(), "version.tar.gz", "", "test")
	if err != nil {
		t.Fatalf("Backup: %v", err)
	}
	output := &bytes.Buffer{}
	previousOutput := log.Writer()
	log.SetOutput(output)
	t.Cleanup(func() { log.SetOutput(previousOutput) })
	restored := New(cfg, "2.0.0", t.TempDir(), t.TempDir())
	if err := restored.Restore(context.Background(), path, ""); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if !strings.Contains(output.String(), "backup was created by application version 1.0.0; current version is 2.0.0") {
		t.Fatalf("restore log = %q, want version mismatch warning", output.String())
	}
}

func TestBackupAuditEvents(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	manager := New(cfg, "1.0.0", configDir, dataDir)
	type recordedEvent struct {
		action  string
		details map[string]string
		success bool
	}
	var events []recordedEvent
	manager.SetAuditLogger(func(action string, details map[string]string, success bool) {
		events = append(events, recordedEvent{action: action, details: details, success: success})
	})

	path, err := manager.Backup(context.Background(), "audit.tar.gz", "", "test")
	if err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if len(events) != 1 || events[0].action != "backup.created" || !events[0].success {
		t.Fatalf("backup events = %#v, want one successful backup.created event", events)
	}
	if events[0].details["filename"] != "audit.tar.gz" || events[0].details["verification_status"] != "passed" || events[0].details["encrypted"] != "false" || events[0].details["size"] == "" {
		t.Errorf("backup event details = %#v", events[0].details)
	}
	if err := manager.Restore(context.Background(), path, ""); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(events) != 2 || events[1].action != "backup.restored" || !events[1].success || events[1].details["filename"] != "audit.tar.gz" {
		t.Errorf("restore event = %#v", events)
	}
}

func TestBackupFailureAuditEvent(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	cfg.Compliance = true
	manager := New(cfg, "1.0.0", configDir, dataDir)
	var action string
	var success bool
	manager.SetAuditLogger(func(event string, _ map[string]string, ok bool) {
		action, success = event, ok
	})
	if _, err := manager.Backup(context.Background(), "", "", "test"); err == nil {
		t.Fatal("Backup succeeded without required encryption password")
	}
	if action != "backup.failed" || success {
		t.Errorf("failure event = %q, success=%t; want backup.failed, false", action, success)
	}
}

func TestBackupVerificationFailureAuditEvent(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	manager := New(cfg, "1.0.0", configDir, dataDir)
	manager.verifyArchiveFn = func(string, string) error { return errors.New("verification mismatch") }
	type auditEvent struct {
		action  string
		details map[string]string
		success bool
	}
	var events []auditEvent
	manager.SetAuditLogger(func(event string, values map[string]string, ok bool) {
		events = append(events, auditEvent{action: event, details: values, success: ok})
	})
	if _, err := manager.Backup(context.Background(), "verification.tar.gz", "", "test"); err == nil {
		t.Fatal("Backup succeeded despite the injected archive verification failure")
	}
	if len(events) != 2 || events[0].action != "backup.verification_failed" || events[0].success || events[0].details["filename"] != "verification.tar.gz" || !strings.Contains(events[0].details["check"], "verification mismatch") || events[1].action != "backup.failed" || events[1].success {
		t.Fatalf("backup verification audit events = %#v", events)
	}
}

func TestBackupSkippedForDiskSpaceAuditEvent(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	manager := New(cfg, "1.0.0", configDir, dataDir)
	manager.diskUsage = func(path string) (*disk.UsageStat, error) {
		return &disk.UsageStat{Path: path, Free: 1, UsedPercent: 1}, nil
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(backupDir, config.ProjectName+"_backup_2026-12-03.tar.gz")
	if err := os.WriteFile(backupPath, []byte("previous archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	var action string
	var details map[string]string
	var success bool
	manager.SetAuditLogger(func(event string, values map[string]string, ok bool) {
		action, details, success = event, values, ok
	})
	skipped, err := manager.ShouldSkipForDiskSpace()
	if err != nil || !skipped {
		t.Fatalf("disk-space preflight = (%t, %v), want skipped", skipped, err)
	}
	if action != "backup.skipped_disk_full" || success || details["free_space_bytes"] != "1" || details["threshold_percent"] == "" {
		t.Fatalf("disk-space audit event = (%q, %#v, %t)", action, details, success)
	}
}

func TestDiskPreflightPolicy(t *testing.T) {
	tests := []struct {
		name      string
		free      uint64
		used      float64
		previous  int64
		threshold float64
		wantSkip  bool
	}{
		{name: "sufficient", free: 2_000, used: 75, previous: 1_000, threshold: 90},
		{name: "less than two backups free", free: 1_999, used: 75, previous: 1_000, threshold: 90, wantSkip: true},
		{name: "above usage threshold", free: 10_000, used: 91, previous: 1_000, threshold: 90, wantSkip: true},
		{name: "no previous full backup", free: 1, used: 50, previous: 0, threshold: 90},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := shouldSkipForDiskSpace(test.free, test.used, test.previous, test.threshold); got != test.wantSkip {
				t.Errorf("shouldSkipForDiskSpace() = %t, want %t", got, test.wantSkip)
			}
		})
	}
}

func TestBackupRetentionKeepsExclusiveDateCategories(t *testing.T) {
	_, _, backupDir := setupDirs(t)
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	manager := New(cfg, "1.0.0", t.TempDir(), t.TempDir())
	manager.config.Retention = RetentionConfig{MaxBackups: 1, KeepWeekly: 1, KeepMonthly: 1, KeepYearly: 1, MaxTotalSize: "0"}
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	names := []string{
		"casman_backup_2026-01-01.tar.gz",
		"casman_backup_2026-02-01.tar.gz",
		"casman_backup_2026-02-08.tar.gz",
		"casman_backup_2026-02-10.tar.gz",
		"casman_backup_2026-02-11.tar.gz",
	}
	for i, name := range names {
		if err := os.WriteFile(filepath.Join(backupDir, name), []byte{byte(i)}, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := manager.ApplyRetention(); err != nil {
		t.Fatalf("ApplyRetention: %v", err)
	}
	for _, name := range []string{names[0], names[1], names[2], names[4]} {
		if _, err := os.Stat(filepath.Join(backupDir, name)); err != nil {
			t.Errorf("retained backup %s missing: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(backupDir, names[3])); !os.IsNotExist(err) {
		t.Errorf("extra daily backup still exists, stat error = %v", err)
	}
}

func TestBackupRetentionUsesDailySlotWhenSpecialCategoryIsDisabled(t *testing.T) {
	_, _, backupDir := setupDirs(t)
	manager := New(DefaultConfig(), "1.0.0", t.TempDir(), t.TempDir())
	manager.config.Dir = backupDir
	manager.backupDir = backupDir
	manager.config.Retention = RetentionConfig{MaxBackups: 3, MaxTotalSize: "0"}
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"casman_backup_2026-01-01.tar.gz",
		"casman_backup_2026-06-01.tar.gz",
		"casman_backup_2026-06-07.tar.gz",
	} {
		if err := os.WriteFile(filepath.Join(backupDir, name), []byte("backup"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := manager.ApplyRetention(); err != nil {
		t.Fatalf("ApplyRetention: %v", err)
	}
	remaining, err := manager.ListBackups()
	if err != nil {
		t.Fatalf("ListBackups: %v", err)
	}
	if len(remaining) != 3 {
		t.Fatalf("remaining backups = %d, want all 3 dates in the daily category", len(remaining))
	}
}

func TestBackupRetentionPrunesToSizeTarget(t *testing.T) {
	_, _, backupDir := setupDirs(t)
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	manager := New(DefaultConfig(), "1.0.0", t.TempDir(), t.TempDir())
	manager.config.Dir = backupDir
	manager.backupDir = backupDir
	manager.config.Retention = RetentionConfig{MaxBackups: 10, MaxTotalSize: "4B"}
	first := filepath.Join(backupDir, "casman_backup_2026-01-02.tar.gz")
	second := filepath.Join(backupDir, "casman_backup_2026-01-03.tar.gz")
	if err := os.WriteFile(first, []byte("1234"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte("5678"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2026, time.January, 2, 0, 0, 0, 0, time.UTC)
	newer := old.Add(time.Hour)
	if err := os.Chtimes(first, old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(second, newer, newer); err != nil {
		t.Fatal(err)
	}
	if err := manager.ApplyRetention(); err != nil {
		t.Fatalf("ApplyRetention: %v", err)
	}
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Errorf("old archive not pruned: %v", err)
	}
	if _, err := os.Stat(second); err != nil {
		t.Errorf("new archive was pruned: %v", err)
	}
}

func TestParseBackupByteSize(t *testing.T) {
	for _, test := range []struct {
		value string
		want  int64
	}{
		{value: "1KB", want: 1000},
		{value: "2MiB", want: 2 << 20},
		{value: "4096", want: 4096},
	} {
		got, err := parseBackupByteSize(test.value)
		if err != nil || got != test.want {
			t.Errorf("parseBackupByteSize(%q) = %d, %v; want %d", test.value, got, err, test.want)
		}
	}
}

func TestParseBackupByteSizeRejectsNonFiniteValues(t *testing.T) {
	for _, value := range []string{"NaNGB", "+InfGB", "-InfGB", "NaNKIB", "+InfKIB", "-InfKIB"} {
		t.Run(value, func(t *testing.T) {
			if got, err := parseBackupByteSize(value); err == nil {
				t.Errorf("parseBackupByteSize(%q) = %d, nil; want error", value, got)
			}
		})
	}
}

func TestManifestChecksumUsesCanonicalSortedLines(t *testing.T) {
	files := []ManifestFile{{Path: "data/b", SHA256: "bb"}, {Path: "config/a", SHA256: "aa"}}
	want := sha256.Sum256([]byte("aa  config/a\nbb  data/b\n"))
	if got := manifestFilesDigest(files); got != hex.EncodeToString(want[:]) {
		t.Fatalf("manifestFilesDigest() = %s, want %s", got, hex.EncodeToString(want[:]))
	}
}

func TestVerifySQLiteFilesRejectsCorruptDatabase(t *testing.T) {
	data := testTarGzip(t, map[string]string{"data/db/server.db": "not sqlite"})
	if err := verifySQLiteFiles(data); err == nil {
		t.Fatal("verifySQLiteFiles accepted a corrupt SQLite database")
	}
}

func TestNewestFullBackupUsesFilenameDateAndModificationTieBreak(t *testing.T) {
	_, _, backupDir := setupDirs(t)
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	older := filepath.Join(backupDir, "casman_backup_2026-01-30.tar.gz")
	newest := filepath.Join(backupDir, "casman_backup_2026-01-31.tar.gz")
	newestTie := filepath.Join(backupDir, "casman_backup_2026-01-31_120000.tar.gz")
	for _, path := range []string{older, newest, newestTie, filepath.Join(backupDir, "casman-daily.tar.gz")} {
		if err := os.WriteFile(path, []byte("archive"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	baseTime := time.Date(2026, time.February, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(newest, baseTime, baseTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(newestTie, baseTime.Add(time.Second), baseTime.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	manager := New(DefaultConfig(), "1.0.0", t.TempDir(), t.TempDir())
	manager.config.Dir = backupDir
	manager.backupDir = backupDir
	got, err := manager.NewestFullBackup()
	if err != nil || got != newestTie {
		t.Fatalf("NewestFullBackup() = %q, %v; want %q", got, err, newestTie)
	}
}

func TestRestoreLimitsRejectCombinedBaseAndIncremental(t *testing.T) {
	manager := New(DefaultConfig(), "1.0.0", t.TempDir(), t.TempDir())
	manager.config.Restore.MaxExpandedSize = 5
	manager.config.Restore.MaxFiles = 10
	manager.config.Restore.MaxPathLength = 30
	base := testTarGzip(t, map[string]string{"data/base": "abc"})
	incremental := testTarGzip(t, map[string]string{"data/change": "def"})
	archives := []struct {
		path string
		data []byte
	}{{"base", base}, {"incremental", incremental}}
	if err := manager.checkRestoreLimits(archives); err == nil || !strings.Contains(err.Error(), "ERR_RESTORE_LIMIT") {
		t.Fatalf("combined restore limit error = %v, want ERR_RESTORE_LIMIT", err)
	}
}

func TestVerifyArchiveFilesRejectsNonRegularEntries(t *testing.T) {
	var buf bytes.Buffer
	compressor := gzip.NewWriter(&buf)
	archive := tar.NewWriter(compressor)
	for _, header := range []*tar.Header{
		{Name: "manifest.json", Mode: 0o600, Size: 2, Typeflag: tar.TypeReg},
		{Name: "config/server.yml", Mode: 0o600, Typeflag: tar.TypeSymlink, Linkname: "../../outside"},
	} {
		if err := archive.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if header.Name == "manifest.json" {
			if _, err := archive.Write([]byte("{}")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressor.Close(); err != nil {
		t.Fatal(err)
	}
	err := verifyArchiveFiles(buf.Bytes(), Manifest{Files: []ManifestFile{{Path: "config/server.yml"}}})
	if err == nil || !strings.Contains(err.Error(), "unsupported archive entry type") {
		t.Fatalf("verifyArchiveFiles error = %v, want rejection of symlink entries", err)
	}
}

func TestVerifyArchiveFilesRejectsDuplicateManifest(t *testing.T) {
	var buf bytes.Buffer
	compressor := gzip.NewWriter(&buf)
	archive := tar.NewWriter(compressor)
	for range 2 {
		if err := archive.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o600, Size: 2, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte("{}")); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressor.Close(); err != nil {
		t.Fatal(err)
	}
	if err := verifyArchiveFiles(buf.Bytes(), Manifest{}); err == nil || !strings.Contains(err.Error(), "duplicate manifest.json") {
		t.Fatalf("verifyArchiveFiles() error = %v, want duplicate manifest rejection", err)
	}
}

func TestRestoreTargetPathRejectsExistingSymlinkTraversal(t *testing.T) {
	configDir := t.TempDir()
	dataDir := t.TempDir()
	outsideDir := t.TempDir()
	if err := os.Symlink(outsideDir, filepath.Join(configDir, "linked")); err != nil {
		t.Fatal(err)
	}
	manager := New(DefaultConfig(), "1.0.0", configDir, dataDir)

	if target, err := manager.restoreTargetPath("config/linked/overwrite.yml"); err == nil {
		t.Fatalf("restoreTargetPath() = %q, want symlink traversal rejection", target)
	}
	if _, err := os.Lstat(filepath.Join(outsideDir, "overwrite.yml")); !os.IsNotExist(err) {
		t.Fatalf("outside target exists after path validation: %v", err)
	}
}

func TestCheckRestoreLimitsRejectsUnknownRestoreRootsBeforeExtraction(t *testing.T) {
	manager := New(DefaultConfig(), "1.0.0", t.TempDir(), t.TempDir())
	archive := testTarGzip(t, map[string]string{"outside/file": "content"})
	archives := []struct {
		path string
		data []byte
	}{{"invalid.tar.gz", archive}}
	if err := manager.checkRestoreLimits(archives); err == nil || !strings.Contains(err.Error(), "invalid restore path") {
		t.Fatalf("checkRestoreLimits error = %v, want invalid restore path", err)
	}
}

func TestRestoreValidatesApplicationSecretsBeforeExtractingFiles(t *testing.T) {
	configDir := t.TempDir()
	dataDir := t.TempDir()
	serverConfig := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(serverConfig, []byte("port: 8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sourceDir := t.TempDir()
	configSource := filepath.Join(sourceDir, "server.yml")
	secretSource := filepath.Join(sourceDir, "app_secrets.json")
	if err := os.WriteFile(configSource, []byte("port: 9090\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretSource, []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := []archiveFile{
		{sourcePath: configSource, archiveName: "config/server.yml", sourceMode: 0o600},
		{sourcePath: secretSource, archiveName: "app_secrets.json", sourceMode: 0o600},
	}
	manifestFiles, err := manifestFiles(files)
	if err != nil {
		t.Fatalf("manifestFiles() error = %v", err)
	}
	manifest := Manifest{
		Version: "1.0.0", CreatedAt: time.Now().UTC(), SnapshotAt: time.Now().UTC(),
		AppVersion: "1.0.0", Type: "full", Contents: archiveFileNames(files),
		Files: manifestFiles,
	}
	manifest.SHA256 = manifestFilesDigest(manifest.Files)
	manager := New(DefaultConfig(), "1.0.0", configDir, dataDir)
	archive, err := manager.createArchiveInMemory(files, manifest)
	if err != nil {
		t.Fatalf("createArchiveInMemory() error = %v", err)
	}
	archivePath := filepath.Join(t.TempDir(), "malformed-secrets.tar.gz")
	if err := os.WriteFile(archivePath, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Restore(context.Background(), archivePath, ""); err == nil {
		t.Fatal("Restore() succeeded with malformed app_secrets.json")
	}
	got, err := os.ReadFile(serverConfig)
	if err != nil {
		t.Fatalf("read live server.yml: %v", err)
	}
	if string(got) != "port: 8080\n" {
		t.Fatalf("Restore() modified server.yml before rejecting secrets: %q", got)
	}
}

func TestRestoreRejectsInvalidDeletedPathBeforeChangingLiveFiles(t *testing.T) {
	configDir, dataDir, _ := setupDirs(t)
	serverConfig := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(serverConfig, []byte("port: 8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	archiveDir := t.TempDir()
	baseSource := filepath.Join(t.TempDir(), "base-server.yml")
	if err := os.WriteFile(baseSource, []byte("port: 8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseFiles := []archiveFile{{sourcePath: baseSource, archiveName: "config/server.yml", sourceMode: 0o600}}
	baseItems, err := manifestFiles(baseFiles)
	if err != nil {
		t.Fatalf("base manifestFiles() error = %v", err)
	}
	baseManifest := Manifest{
		Version: "1.0.0", CreatedAt: time.Now().UTC(), SnapshotAt: time.Now().UTC(),
		AppVersion: "1.0.0", Type: "full", Contents: archiveFileNames(baseFiles),
		Files: baseItems, SHA256: manifestFilesDigest(baseItems),
	}
	manager := New(DefaultConfig(), "1.0.0", configDir, dataDir)
	baseArchive, err := manager.createArchiveInMemory(baseFiles, baseManifest)
	if err != nil {
		t.Fatalf("create base archive: %v", err)
	}
	basePath := filepath.Join(archiveDir, "base.tar.gz")
	if err := os.WriteFile(basePath, baseArchive, 0o600); err != nil {
		t.Fatal(err)
	}
	incrementalSource := filepath.Join(t.TempDir(), "incremental-server.yml")
	if err := os.WriteFile(incrementalSource, []byte("port: 9090\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	incrementalFiles := []archiveFile{{sourcePath: incrementalSource, archiveName: "config/server.yml", sourceMode: 0o600}}
	incrementalItems, err := manifestFiles(incrementalFiles)
	if err != nil {
		t.Fatalf("incremental manifestFiles() error = %v", err)
	}
	incrementalManifest := Manifest{
		Version: "1.0.0", CreatedAt: time.Now().UTC(), SnapshotAt: time.Now().UTC(),
		AppVersion: "1.0.0", Type: "incremental", Contents: archiveFileNames(incrementalFiles),
		Files: incrementalItems, SHA256: manifestFilesDigest(incrementalItems),
		BaseBackup: filepath.Base(basePath), BaseSHA256: baseManifest.SHA256,
		Deleted: []string{"config/../../outside"},
	}
	archive, err := manager.createArchiveInMemory(incrementalFiles, incrementalManifest)
	if err != nil {
		t.Fatalf("createArchiveInMemory() error = %v", err)
	}
	archivePath := filepath.Join(archiveDir, "incremental.tar.gz")
	if err := os.WriteFile(archivePath, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Restore(context.Background(), archivePath, ""); err == nil || !strings.Contains(err.Error(), "invalid deleted manifest path") {
		t.Fatalf("Restore() error = %v, want invalid deleted path rejection", err)
	}
	got, err := os.ReadFile(serverConfig)
	if err != nil {
		t.Fatalf("read live server.yml: %v", err)
	}
	if string(got) != "port: 8080\n" {
		t.Fatalf("Restore() modified server.yml before rejecting deleted path: %q", got)
	}
}

func TestValidateAppSecretsData(t *testing.T) {
	tests := []struct {
		name    string
		data    string
		wantErr bool
	}{
		{
			name: "valid records",
			data: `[{"name":"installation_secret","value":"c2VjcmV0","updated_at":"2026-11-30T12:00:00Z"}]`,
		},
		{name: "malformed JSON", data: "not-json", wantErr: true},
		{name: "empty list", data: "[]", wantErr: true},
		{
			name:    "empty name",
			data:    `[{"name":" ","value":"secret","updated_at":"2026-11-30T12:00:00Z"}]`,
			wantErr: true,
		},
		{
			name:    "invalid timestamp",
			data:    `[{"name":"installation_secret","value":"secret","updated_at":"yesterday"}]`,
			wantErr: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateAppSecretsData([]byte(test.data))
			if (err != nil) != test.wantErr {
				t.Fatalf("validateAppSecretsData() error = %v, wantErr %t", err, test.wantErr)
			}
		})
	}
}

func TestKeyMaterialMismatchIdentifiesLiveRemoteDifferences(t *testing.T) {
	tests := []struct {
		name    string
		archive []appSecretRecord
		live    map[string]string
		want    string
	}{
		{
			name:    "same keys",
			archive: []appSecretRecord{{Name: "installation_secret", Value: "same"}, {Name: "pgp_fingerprint", Value: "AABB"}},
			live:    map[string]string{"installation_secret": "same", "pgp_fingerprint": "aabb"},
		},
		{
			name:    "installation secret differs",
			archive: []appSecretRecord{{Name: "installation_secret", Value: "archived"}},
			live:    map[string]string{"installation_secret": "live"},
			want:    "installation_secret",
		},
		{
			name:    "PGP fingerprint differs",
			archive: []appSecretRecord{{Name: "pgp_fingerprint", Value: "AABB"}},
			live:    map[string]string{"pgp_fingerprint": "CCDD"},
			want:    "pgp_fingerprint",
		},
		{name: "no live rows", archive: []appSecretRecord{{Name: "installation_secret", Value: "archived"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			archive, err := json.Marshal(test.archive)
			if err != nil {
				t.Fatal(err)
			}
			if got := keyMaterialMismatch(archive, test.live); got != test.want {
				t.Fatalf("keyMaterialMismatch() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRemoteRestorePreservesExistingPGPFilesWhenKeysDiffer(t *testing.T) {
	configDir, dataDir, _ := setupDirs(t)
	manager := New(DefaultConfig(), "1.0.0", configDir, dataDir)
	manager.remoteDatabase = true
	manager.restoreAppSecretsHandler = func(context.Context, []byte) error { return nil }
	archive := testTarGzip(t, map[string]string{
		"app_secrets.json":            `[{"name":"installation_secret","value":"archived","updated_at":"2026-11-30T12:00:00Z"}]`,
		"config/security/pgp.pub.asc": "archived public key",
	})
	if err := manager.restoreArchiveData(context.Background(), archive, nil, true, "", configDir); err != nil {
		t.Fatalf("restoreArchiveData() error = %v", err)
	}
	path := filepath.Join(configDir, "security", "pgp.pub.asc")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("archived PGP key was installed: stat error = %v", err)
	}
}

func TestRemoteRestoreStagesSQLiteDatabaseOutsideRuntimeData(t *testing.T) {
	configDir, dataDir, _ := setupDirs(t)
	manager := New(DefaultConfig(), "1.0.0", configDir, dataDir)
	manager.remoteDatabase = true
	runtimeDatabase := filepath.Join(dataDir, "db", "server.db")
	original, err := os.ReadFile(runtimeDatabase)
	if err != nil {
		t.Fatal(err)
	}
	stagedPath := filepath.Join(t.TempDir(), "restore", "server.db")
	archive := testTarGzip(t, map[string]string{"data/db/server.db": "SQLite backup bytes"})
	if err := manager.restoreArchiveData(context.Background(), archive, nil, false, stagedPath, configDir); err != nil {
		t.Fatalf("restoreArchiveData() error = %v", err)
	}
	staged, err := os.ReadFile(stagedPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(staged) != "SQLite backup bytes" {
		t.Fatalf("staged SQLite backup = %q", staged)
	}
	current, err := os.ReadFile(runtimeDatabase)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(current, original) {
		t.Fatal("remote restore replaced the local runtime server.db")
	}
}

func TestRestoreKeepsLiveFilesWhenRemoteDatabaseSeedFails(t *testing.T) {
	sourceConfig, sourceData, backupDir := setupDirs(t)
	backupConfig := DefaultConfig()
	backupConfig.Dir = backupDir
	backupManager := New(backupConfig, "1.0.0", sourceConfig, sourceData)
	if err := os.WriteFile(filepath.Join(sourceConfig, "server.yml"), []byte("port: 9090\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	archivePath, err := backupManager.Backup(context.Background(), "", "", "tester")
	if err != nil {
		t.Fatalf("create backup: %v", err)
	}

	configDir, dataDir, _ := setupDirs(t)
	manager := New(DefaultConfig(), "1.0.0", configDir, dataDir)
	manager.remoteDatabase = true
	secretsRestored := false
	manager.restoreAppSecretsHandler = func(context.Context, []byte) error {
		secretsRestored = true
		return nil
	}
	manager.seedRemoteDatabase = func(context.Context, string) error {
		restored, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
		if err != nil {
			return err
		}
		if string(restored) != "port: 9090\n" {
			return fmt.Errorf("restored configuration was not committed before remote seeding: %q", restored)
		}
		return os.ErrInvalid
	}
	before, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Restore(context.Background(), archivePath, ""); err == nil {
		t.Fatal("Restore() succeeded after remote database seeding failed")
	}
	if secretsRestored {
		t.Fatal("Restore() changed remote secrets before remote database seeding succeeded")
	}
	after, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, before) {
		t.Fatalf("failed restore changed live server.yml: before %q, after %q", before, after)
	}
}

func testTarGzip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	compressor := gzip.NewWriter(&buf)
	archive := tar.NewWriter(compressor)
	for name, content := range files {
		if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressor.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestBackupHourlyCreatesCumulativeIncremental(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	manager := New(cfg, "1.0.0", configDir, dataDir)
	if _, err := manager.BackupDaily(context.Background(), "", "test"); err != nil {
		t.Fatalf("daily full: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("port: 8090\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path, err := manager.BackupHourly(context.Background(), "", "test")
	if err != nil {
		t.Fatalf("BackupHourly: %v", err)
	}
	if path == "" {
		t.Fatal("hourly incremental path is empty")
	}
	manifest, err := manager.readArchiveManifest(path, "")
	if err != nil {
		t.Fatalf("read hourly manifest: %v", err)
	}
	if manifest.Type != "incremental" || manifest.BaseBackup == "" || len(manifest.Files) != 1 {
		t.Fatalf("hourly manifest = %#v", manifest)
	}
	if manifest.Files[0].Path != "config/server.yml" {
		t.Fatalf("hourly incremental path = %q", manifest.Files[0].Path)
	}
}

func TestBackupDailyCreatesAndRestoresRollingIncremental(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	manager := New(cfg, "1.0.0", configDir, dataDir)
	var actions []string
	manager.SetAuditLogger(func(action string, _ map[string]string, _ bool) { actions = append(actions, action) })
	dayOne := time.Date(2026, time.January, 1, 2, 0, 0, 0, time.UTC)
	basePath, err := manager.backupDailyAt(context.Background(), "", "test", dayOne)
	if err != nil {
		t.Fatalf("first daily backup: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("port: 8081\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	secondPath, err := manager.backupDailyAt(context.Background(), "", "test", dayOne.Add(24*time.Hour))
	if err != nil {
		t.Fatalf("second daily backup: %v", err)
	}
	if secondPath == basePath {
		t.Fatal("daily full backups unexpectedly reused the same dated filename")
	}
	incrementalPath := filepath.Join(backupDir, "casman-daily.tar.gz")
	manifest, err := manager.readArchiveManifest(incrementalPath, "")
	if err != nil {
		t.Fatalf("read daily incremental manifest: %v", err)
	}
	if manifest.Type != "incremental" || manifest.BaseBackup != filepath.Base(basePath) || len(manifest.Files) != 1 || len(manifest.Deleted) != 0 {
		t.Fatalf("incremental manifest = %#v", manifest)
	}
	restoreConfig, restoreData := t.TempDir(), t.TempDir()
	restoreManager := New(cfg, "1.0.0", restoreConfig, restoreData)
	if err := restoreManager.Restore(context.Background(), incrementalPath, ""); err != nil {
		t.Fatalf("restore incremental: %v", err)
	}
	content, err := os.ReadFile(filepath.Join(restoreConfig, "server.yml"))
	if err != nil || string(content) != "port: 8081\n" {
		t.Fatalf("restored config = %q, %v", content, err)
	}
	if !containsString(actions, "backup.daily_updated") {
		t.Errorf("audit actions = %#v, want backup.daily_updated", actions)
	}
}

func TestBackupTestTargetsAndVerification(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	manager := New(cfg, "1.0.0", configDir, dataDir)
	dayOne := time.Date(2026, time.January, 1, 2, 0, 0, 0, time.UTC)
	fullPath, err := manager.backupDailyAt(context.Background(), "", "test", dayOne)
	if err != nil {
		t.Fatalf("first daily backup: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("port: 8081\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.backupDailyAt(context.Background(), "", "test", dayOne.Add(24*time.Hour)); err != nil {
		t.Fatalf("second daily backup: %v", err)
	}

	targets, err := manager.BackupTestTargets("")
	if err != nil {
		t.Fatalf("BackupTestTargets default: %v", err)
	}
	if len(targets) != 2 || targets[0] == "" || filepath.Base(targets[1]) != "casman-daily.tar.gz" {
		t.Fatalf("default targets = %#v, want newest full and daily incremental", targets)
	}
	for _, path := range targets {
		if err := manager.VerifyBackup(path, ""); err != nil {
			t.Errorf("VerifyBackup(%s): %v", filepath.Base(path), err)
		}
	}

	selected, err := manager.BackupTestTargets(filepath.Base(fullPath))
	if err != nil {
		t.Fatalf("BackupTestTargets explicit: %v", err)
	}
	if len(selected) != 1 || selected[0] != fullPath {
		t.Fatalf("explicit targets = %#v, want only %q", selected, fullPath)
	}
	content, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil || string(content) != "port: 8081\n" {
		t.Fatalf("verification changed live config: %q, %v", content, err)
	}
}

func TestBackupTestRejectsMissingAndNonArchivePaths(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	manager := New(cfg, "1.0.0", configDir, dataDir)
	if _, err := manager.BackupTestTargets(""); err == nil {
		t.Fatal("BackupTestTargets without a full backup succeeded")
	}
	if _, err := manager.BackupTestTargets("missing.tar.gz"); err == nil {
		t.Fatal("BackupTestTargets with a missing path succeeded")
	}
	if err := os.MkdirAll(filepath.Join(backupDir, "directory.tar.gz"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.BackupTestTargets("directory.tar.gz"); err == nil {
		t.Fatal("BackupTestTargets accepted a directory")
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestBackupSnapshotsLiveSQLiteThroughWriter(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	databasePath := filepath.Join(dataDir, "db", "server.db")
	if err := os.Remove(databasePath); err != nil {
		t.Fatal(err)
	}
	db, err := store.New(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	manager := New(cfg, "1.0.0", configDir, dataDir)
	var snapshotDir string
	manager.SetSQLiteSnapshotter(db.Path(), "data/db/server.db", func(ctx context.Context, destination string) error {
		snapshotDir = filepath.Dir(destination)
		return db.Snapshot(ctx, destination)
	})
	path, err := manager.Backup(context.Background(), "snapshot.tar.gz", "", "test")
	if err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if _, err := os.Stat(snapshotDir); !os.IsNotExist(err) {
		t.Fatalf("temporary SQLite snapshot directory remains: %q (%v)", snapshotDir, err)
	}
	restoreDataDir := t.TempDir()
	restoreConfigDir := t.TempDir()
	restoreManager := New(cfg, "1.0.0", restoreConfigDir, restoreDataDir)
	if err := restoreManager.Restore(context.Background(), path, ""); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	restored, err := store.New(filepath.Join(restoreDataDir, "db", "server.db"))
	if err != nil {
		t.Fatalf("open restored SQLite snapshot: %v", err)
	}
	if err := restored.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestBackup_Encrypted_RoundTrip(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	m := New(cfg, "1.0.0", configDir, dataDir)

	path, err := m.Backup(context.Background(), "", "hunter2", "tester")
	if err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if filepath.Ext(path) != ".enc" {
		t.Errorf("encrypted backup should have .enc suffix, got %q", path)
	}

	restoreConfigDir := t.TempDir()
	restoreDataDir := t.TempDir()
	rm := New(cfg, "1.0.0", restoreConfigDir, restoreDataDir)

	if err := rm.Restore(context.Background(), path, "wrongpassword"); err == nil {
		t.Error("expected error restoring with wrong password")
	}

	if err := rm.Restore(context.Background(), path, "hunter2"); err != nil {
		t.Fatalf("Restore with correct password: %v", err)
	}
	if _, err := os.Stat(filepath.Join(restoreConfigDir, "server.yml")); err != nil {
		t.Fatalf("restored file missing: %v", err)
	}
}

func TestRestoreStoresNewScheduledBackupPasswordEncrypted(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	key := bytes.Repeat([]byte{0x42}, 32)
	secretsPath := filepath.Join(configDir, "secrets.yml")
	secrets := fmt.Sprintf("security:\n  encryption_key: \"%s\"\nbackup:\n  encryption:\n    password: old-password\n", hex.EncodeToString(key))
	if err := os.WriteFile(secretsPath, []byte(secrets), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	manager := New(cfg, "1.0.0", configDir, dataDir)
	archivePath, err := manager.Backup(context.Background(), "", "archive-password", "tester")
	if err != nil {
		t.Fatalf("create encrypted backup: %v", err)
	}

	restoredConfigDir, restoredDataDir := t.TempDir(), t.TempDir()
	restored := New(cfg, "1.0.0", restoredConfigDir, restoredDataDir)
	if err := restored.SetRestoreBackupPassword("future-password"); err != nil {
		t.Fatal(err)
	}
	if err := restored.Restore(context.Background(), archivePath, "archive-password"); err != nil {
		t.Fatalf("restore encrypted backup: %v", err)
	}

	restoredSecrets, err := os.ReadFile(filepath.Join(restoredConfigDir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read restored secrets: %v", err)
	}
	if strings.Contains(string(restoredSecrets), "future-password") {
		t.Fatal("restored scheduled-backup password is stored in plaintext")
	}
	var values map[string]any
	if err := yaml.Unmarshal(restoredSecrets, &values); err != nil {
		t.Fatalf("parse restored secrets: %v", err)
	}
	serverValues := values["server"].(map[string]any)
	backupValues := serverValues["backup"].(map[string]any)
	encryptionValues := backupValues["encryption"].(map[string]any)
	encrypted, ok := encryptionValues["password"].(string)
	if !ok || !strings.HasPrefix(encrypted, "enc:v1:") {
		t.Fatalf("restored backup.encryption.password = %q, want enc:v1 value", encrypted)
	}
	activeKey, err := secret.ReadEncryptionKey(restoredConfigDir)
	if err != nil {
		t.Fatalf("read restored encryption key: %v", err)
	}
	vault, err := secret.NewVault(activeKey)
	if err != nil {
		t.Fatalf("initialize restored vault: %v", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encrypted, "enc:v1:"))
	if err != nil {
		t.Fatalf("decode restored password: %v", err)
	}
	plaintext, err := vault.Decrypt(ciphertext)
	if err != nil || string(plaintext) != "future-password" {
		t.Fatalf("decrypt restored password = %q, %v", plaintext, err)
	}
	info, err := os.Stat(filepath.Join(restoredConfigDir, "secrets.yml"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("restored secrets mode = %v, %v", info, err)
	}
}

func TestBackup_ComplianceRequiresPassword(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	cfg.Compliance = true
	m := New(cfg, "1.0.0", configDir, dataDir)

	if _, err := m.Backup(context.Background(), "", "", "tester"); err == nil {
		t.Error("expected error when compliance mode set without password")
	}

	if _, err := m.Backup(context.Background(), "", "hunter2", "tester"); err != nil {
		t.Errorf("compliance mode with password should succeed: %v", err)
	}
}

func TestBackupCompliancePolicyCanChangeOnReload(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	manager := New(cfg, "1.0.0", configDir, dataDir)
	manager.SetCompliance(true)
	if _, err := manager.Backup(context.Background(), "", "", "tester"); err == nil {
		t.Fatal("backup succeeded after compliance was enabled without a password")
	}
	manager.SetCompliance(false)
	if _, err := manager.Backup(context.Background(), "", "", "tester"); err != nil {
		t.Fatalf("backup failed after compliance was disabled: %v", err)
	}
}

func TestBackup_NoFilesToBackup(t *testing.T) {
	configDir := t.TempDir()
	dataDir := t.TempDir()
	backupDir := t.TempDir()
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	m := New(cfg, "1.0.0", configDir, dataDir)

	if _, err := m.Backup(context.Background(), "", "", "tester"); err == nil || !strings.Contains(err.Error(), filepath.Join(configDir, "server.yml")) {
		t.Errorf("backup without required server.yml = %v", err)
	}
}

func TestBackupRequiresStartupCacheTemporaryDirectory(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	cacheTmp := filepath.Join(dataDir, "cache", "tmp")
	if err := os.Remove(cacheTmp); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	m := New(cfg, "1.0.0", configDir, dataDir)
	if _, err := m.Backup(context.Background(), "", "", "tester"); err == nil || !strings.Contains(err.Error(), cacheTmp) {
		t.Fatalf("backup with missing startup cache temp dir = %v", err)
	}
}

func TestBackupReadsOnlyNamedConfigItems(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	for path, contents := range map[string]string{
		filepath.Join(configDir, "server.d", "allowed.yml"):  "server: {}\n",
		filepath.Join(configDir, "template", "welcome.html"): "<p>Welcome</p>",
		filepath.Join(configDir, "theme", "custom.css"):      "body {}",
		filepath.Join(configDir, ".service-account-created"): "created",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	m := New(cfg, "1.0.0", configDir, dataDir)
	path, err := m.Backup(context.Background(), "", "", "tester")
	if err != nil {
		t.Fatalf("Backup: %v", err)
	}
	manifest, _, err := m.readArchive(path, "")
	if err != nil {
		t.Fatalf("read archive: %v", err)
	}
	paths := make(map[string]bool, len(manifest.Files))
	for _, file := range manifest.Files {
		paths[file.Path] = true
	}
	for _, name := range []string{"config/server.yml", "config/server.d/allowed.yml", "config/template/welcome.html"} {
		if !paths[name] {
			t.Errorf("backup is missing listed item %s", name)
		}
	}
	for _, name := range []string{"config/theme/custom.css", "config/.service-account-created"} {
		if paths[name] {
			t.Errorf("backup contains unlisted config item %s", name)
		}
	}
}

func TestRemoteBackupFailsClosedWithoutSecretsHandler(t *testing.T) {
	configDir := t.TempDir()
	dataDir, backupDir := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(dataDir, "cache", "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{Database: config.DatabaseConfig{Driver: "libsql"}}}
	m := New(DefaultConfig(), "1.0.0", configDir, dataDir)
	m.backupDir = backupDir
	m.ConfigureTLSFiles(cfg)
	if _, err := m.Backup(context.Background(), "", "", "tester"); err == nil || !strings.Contains(err.Error(), "remote app_secrets backup requires") {
		t.Fatalf("remote backup error = %v", err)
	}
}

func TestBackupIncludesConfiguredTLSAndOptionalSSLData(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.MkdirAll(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"ca.pem": "ca", "unused.pem": "optional"} {
		if err := os.WriteFile(filepath.Join(sslDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "extra.dat"), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	externalDir := t.TempDir()
	certPath, keyPath := filepath.Join(externalDir, "cert", "tls.pem"), filepath.Join(externalDir, "key", "tls.pem")
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, []byte("cert"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  ssl:\n    cert: "+certPath+"\n    key: "+keyPath+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	appConfig := &config.Config{Server: config.ServerConfig{
		Cache: config.CacheConfig{TLSCA: "ca.pem"},
		SSL:   config.SSLConfig{Cert: certPath, Key: keyPath},
	}}
	m := New(DefaultConfig(), "1.0.0", configDir, dataDir)
	m.backupDir = backupDir
	m.ConfigureTLSFiles(appConfig)
	m.SetOptionalContents(true, true)
	path, err := m.Backup(context.Background(), "", "", "tester")
	if err != nil {
		t.Fatal(err)
	}
	manifest, _, err := m.readArchive(path, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"config/ssl/ca.pem", "config/ssl/unused.pem", "data/extra.dat", "ssl-external/cert/tls.pem", "ssl-external/key/tls.pem"} {
		found := false
		for _, file := range manifest.Files {
			if file.Path == expected {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("backup manifest is missing %s", expected)
		}
	}
	restoreConfigDir, restoreDataDir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(restoreConfigDir, "server.yml"), []byte("server:\n  ssl:\n    cert: old-cert\n    key: old-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	restore := New(DefaultConfig(), "1.0.0", restoreConfigDir, restoreDataDir)
	if err := restore.Restore(context.Background(), path, ""); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct{ path, want string }{{filepath.Join("external-cert", "tls.pem"), "cert"}, {filepath.Join("external-key", "tls.pem"), "private key"}} {
		got, err := os.ReadFile(filepath.Join(restoreConfigDir, "ssl", item.path))
		if err != nil || string(got) != item.want {
			t.Errorf("restored %s = %q, %v", item.path, got, err)
		}
	}
	var restored struct {
		Server struct {
			SSL struct{ Cert, Key string } `yaml:"ssl"`
		} `yaml:"server"`
	}
	configBytes, err := os.ReadFile(filepath.Join(restoreConfigDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(configBytes, &restored); err != nil {
		t.Fatal(err)
	}
	if restored.Server.SSL.Cert != filepath.Join(restoreConfigDir, "ssl", "external-cert", "tls.pem") || restored.Server.SSL.Key != filepath.Join(restoreConfigDir, "ssl", "external-key", "tls.pem") {
		t.Fatalf("restored SSL paths = (%q, %q)", restored.Server.SSL.Cert, restored.Server.SSL.Key)
	}
	keyInfo, err := os.Stat(filepath.Join(restoreConfigDir, "ssl", "external-key", "tls.pem"))
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("restored key mode = %v, %v", keyInfo, err)
	}
}

func TestBackupRestoresRemoteSyslogTLSFilesAtConfiguredPaths(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	for name, content := range map[string]string{
		"syslog/ca.pem":     "collector CA",
		"syslog/client.pem": "client certificate",
		"syslog/client.key": "client private key",
	} {
		path := filepath.Join(configDir, "ssl", name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := DefaultConfig()
	cfg.Dir = backupDir
	appConfig := &config.Config{}
	appConfig.Server.Logs.Remote.Syslog.TLS.CAFile = "syslog/ca.pem"
	appConfig.Server.Logs.Remote.Syslog.TLS.ClientCertFile = "syslog/client.pem"
	appConfig.Server.Logs.Remote.Syslog.TLS.ClientKeyFile = "syslog/client.key"
	manager := New(cfg, "1.0.0", configDir, dataDir)
	manager.ConfigureTLSFiles(appConfig)
	archivePath, err := manager.Backup(context.Background(), "", "", "tester")
	if err != nil {
		t.Fatalf("create backup: %v", err)
	}

	restoredConfigDir, restoredDataDir := t.TempDir(), t.TempDir()
	restored := New(cfg, "1.0.0", restoredConfigDir, restoredDataDir)
	restored.ConfigureTLSFiles(appConfig)
	if err := restored.Restore(context.Background(), archivePath, ""); err != nil {
		t.Fatalf("restore backup: %v", err)
	}
	for name, want := range map[string]string{
		"syslog/ca.pem":     "collector CA",
		"syslog/client.pem": "client certificate",
		"syslog/client.key": "client private key",
	} {
		got, err := os.ReadFile(filepath.Join(restoredConfigDir, "ssl", name))
		if err != nil || string(got) != want {
			t.Errorf("restored TLS file %s = %q, %v", name, got, err)
		}
	}
}

func TestEncryptDecrypt_RoundTrip(t *testing.T) {
	m := &Manager{}
	plaintext := []byte("super secret backup contents")

	ciphertext, err := m.encrypt(plaintext, "correct-password")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if string(ciphertext) == string(plaintext) {
		t.Error("ciphertext should not equal plaintext")
	}

	decrypted, err := m.decrypt(ciphertext, "correct-password")
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if string(decrypted) != string(plaintext) {
		t.Errorf("decrypted = %q, want %q", decrypted, plaintext)
	}

	if _, err := m.decrypt(ciphertext, "wrong-password"); err == nil {
		t.Error("expected error decrypting with wrong password")
	}
}

func TestDecrypt_TooShort(t *testing.T) {
	m := &Manager{}
	if _, err := m.decrypt([]byte("short"), "password"); err == nil {
		t.Error("expected error for too-short ciphertext")
	}
}

func TestDecrypt_RejectsArgon2ParametersAboveSpecCeilings(t *testing.T) {
	m := &Manager{}
	for _, tc := range []struct {
		name   string
		offset int
		value  uint32
	}{
		{"memory", 21, 65537},
		{"iterations", 25, 4},
		{"parallelism", 29, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archive, err := m.encrypt([]byte("contents"), "password")
			if err != nil {
				t.Fatal(err)
			}
			binary.BigEndian.PutUint32(archive[tc.offset:tc.offset+4], tc.value)
			if _, err := m.decrypt(archive, "password"); err == nil || !strings.Contains(err.Error(), "invalid encrypted backup parameters") {
				t.Fatalf("decrypt with out-of-range %s = %v", tc.name, err)
			}
		})
	}
}

func TestArchivePasswordMatchesRejectsArgon2ParametersAboveSpecCeilings(t *testing.T) {
	manager := &Manager{}
	for _, tc := range []struct {
		name   string
		offset int
		value  uint32
	}{
		{"memory", 21, 65537},
		{"iterations", 25, 4},
		{"parallelism", 29, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archive, err := manager.encrypt([]byte("contents"), "password")
			if err != nil {
				t.Fatal(err)
			}
			binary.BigEndian.PutUint32(archive[tc.offset:tc.offset+4], tc.value)
			path := filepath.Join(t.TempDir(), "backup.tar.gz.enc")
			if err := os.WriteFile(path, archive, 0o600); err != nil {
				t.Fatal(err)
			}
			if matches, err := manager.archivePasswordMatches(path, "password"); err == nil || matches || !strings.Contains(err.Error(), "invalid encrypted backup parameters") {
				t.Fatalf("archivePasswordMatches() = (%t, %v), want invalid-parameter error", matches, err)
			}
		})
	}
}

func TestListBackups_EmptyDir(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Dir = t.TempDir()
	m := New(cfg, "1.0.0", t.TempDir(), t.TempDir())

	backups, err := m.ListBackups()
	if err != nil {
		t.Fatalf("ListBackups: %v", err)
	}
	if len(backups) != 0 {
		t.Errorf("expected no backups, got %d", len(backups))
	}
}

func TestListBackups_MissingDir(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Dir = filepath.Join(t.TempDir(), "does-not-exist")
	m := New(cfg, "1.0.0", t.TempDir(), t.TempDir())

	backups, err := m.ListBackups()
	if err != nil {
		t.Fatalf("ListBackups on missing dir should not error: %v", err)
	}
	if backups != nil {
		t.Errorf("expected nil backups, got %v", backups)
	}
}

func TestListBackups_FiltersAndSorts(t *testing.T) {
	dir := t.TempDir()
	names := []string{
		"casman_backup_2024-01-01_000000.tar.gz",
		"casman_backup_2024-06-01_000000.tar.gz.enc",
		"not-a-backup.tar.gz",
		"casman_backup_ignored.txt",
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cfg := DefaultConfig()
	cfg.Dir = dir
	m := New(cfg, "1.0.0", t.TempDir(), t.TempDir())

	backups, err := m.ListBackups()
	if err != nil {
		t.Fatalf("ListBackups: %v", err)
	}
	if len(backups) != 2 {
		t.Fatalf("expected 2 valid backups, got %d: %+v", len(backups), backups)
	}
	for _, b := range backups {
		if b.Name == "not-a-backup.tar.gz" || b.Name == "casman_backup_ignored.txt" {
			t.Errorf("unexpected backup included: %s", b.Name)
		}
	}
}

func TestApplyRetention_DeletesOldest(t *testing.T) {
	dir := t.TempDir()
	files := []string{
		"casman_backup_a.tar.gz",
		"casman_backup_b.tar.gz",
		"casman_backup_c.tar.gz",
	}
	for i, n := range files {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		modTime := time.Date(2025, time.February, 10, i, 0, 0, 0, time.UTC)
		if err := os.Chtimes(p, modTime, modTime); err != nil {
			t.Fatal(err)
		}
	}

	cfg := DefaultConfig()
	cfg.Dir = dir
	cfg.Retention.MaxBackups = 1
	m := New(cfg, "1.0.0", t.TempDir(), t.TempDir())
	type auditRecord struct {
		action  string
		details map[string]string
		success bool
	}
	var events []auditRecord
	m.SetAuditLogger(func(action string, details map[string]string, success bool) {
		events = append(events, auditRecord{action: action, details: details, success: success})
	})

	if err := m.ApplyRetention(); err != nil {
		t.Fatalf("ApplyRetention: %v", err)
	}

	remaining, err := m.ListBackups()
	if err != nil {
		t.Fatalf("ListBackups: %v", err)
	}
	if len(remaining) != 1 {
		t.Fatalf("expected 1 backup remaining, got %d", len(remaining))
	}
	if remaining[0].Name != "casman_backup_c.tar.gz" {
		t.Errorf("expected newest backup retained, got %s", remaining[0].Name)
	}
	if len(events) != 3 {
		t.Fatalf("retention audit events = %#v, want two backup.deleted and one backup.retention_cleanup", events)
	}
	deleted := make(map[string]bool)
	for _, event := range events[:2] {
		if event.action != "backup.deleted" || !event.success {
			t.Errorf("retention deletion audit event = %#v", event)
		}
		deleted[event.details["filename"]] = true
	}
	if !deleted["casman_backup_a.tar.gz"] || !deleted["casman_backup_b.tar.gz"] {
		t.Errorf("deleted backup audit records = %#v", deleted)
	}
	summary := events[2]
	if summary.action != "backup.retention_cleanup" || !summary.success || summary.details["reason"] != "retention_policy" || summary.details["remaining_count"] != "1" {
		t.Errorf("retention summary audit event = %#v", summary)
	}
	deletedFiles := strings.Split(summary.details["deleted_files"], ",")
	if len(deletedFiles) != 2 || !strings.Contains(summary.details["deleted_files"], "casman_backup_a.tar.gz") || !strings.Contains(summary.details["deleted_files"], "casman_backup_b.tar.gz") {
		t.Errorf("retention summary deleted_files = %#v", deletedFiles)
	}
}

func TestApplyRetention_SkipsIncrementals(t *testing.T) {
	dir := t.TempDir()
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: {}\n"), 0o600); err != nil {
		t.Fatalf("write server config: %v", err)
	}
	cfg := DefaultConfig()
	cfg.Dir = dir
	cfg.Retention.MaxBackups = 1
	dataDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dataDir, "cache", "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	m := New(cfg, "1.0.0", configDir, dataDir)
	base, err := m.Backup(context.Background(), "", "", "tester")
	if err != nil {
		t.Fatalf("create full backup: %v", err)
	}
	if _, err := m.BackupHourly(context.Background(), "", "tester"); err != nil {
		t.Fatalf("create hourly incremental: %v", err)
	}

	if err := m.ApplyRetention(); err != nil {
		t.Fatalf("ApplyRetention: %v", err)
	}

	remaining, err := m.ListBackups()
	if err != nil {
		t.Fatalf("ListBackups: %v", err)
	}
	if len(remaining) != 2 {
		t.Fatalf("expected full and incremental retained, got %d", len(remaining))
	}
	if remaining[0].Path != base && remaining[1].Path != base {
		t.Errorf("incremental retention removed its base backup %s", base)
	}
}

func TestFileExistsAndDirExists(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	if !fileExists(f) {
		t.Error("expected fileExists true")
	}
	if fileExists(dir) {
		t.Error("expected fileExists false for a directory")
	}
	if !dirExists(dir) {
		t.Error("expected dirExists true")
	}
	if dirExists(f) {
		t.Error("expected dirExists false for a file")
	}
	if fileExists(filepath.Join(dir, "missing")) {
		t.Error("expected fileExists false for missing path")
	}
}

func TestVerifyBackup_MissingFile(t *testing.T) {
	m := &Manager{}
	if err := m.verifyBackup("/nonexistent/path.tar.gz", ""); err == nil {
		t.Error("expected error for missing file")
	}
}

func TestVerifyBackup_EmptyFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "empty.tar.gz")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	m := &Manager{}
	if err := m.verifyBackup(p, ""); err == nil {
		t.Error("expected error for empty file")
	}
}
