package server

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/config"
)

func TestResetInstallationDeletesLocalDatabaseAndUnrelatedData(t *testing.T) {
	root := filepath.Join(t.TempDir(), config.ProjectOrg, config.ProjectName)
	paths := config.ResolvePaths(config.PathConfig{
		ConfigDir:   filepath.Join(root, "config"),
		DataDir:     filepath.Join(root, "data"),
		DatabaseDir: filepath.Join(root, "database"),
		CacheDir:    filepath.Join(root, "cache"),
		LogDir:      filepath.Join(root, "log"),
		BackupDir:   filepath.Join(root, "backup"),
		PIDFile:     filepath.Join(root, "server.pid"),
	})
	if err := os.MkdirAll(paths.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(paths.DatabaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(paths.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(paths.DatabaseDir, "server.db")
	connection := openResetTestDatabase(t, databasePath)
	for _, statement := range []string{
		`CREATE TABLE server_state (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
		`INSERT INTO server_state (key, value) VALUES ('server.spec_version', '202612310711')`,
		`CREATE TABLE manpages (id TEXT PRIMARY KEY)`,
		`INSERT INTO manpages (id) VALUES ('old-app-row')`,
		`CREATE TABLE operator_state (id TEXT PRIMARY KEY, value TEXT NOT NULL)`,
		`INSERT INTO operator_state (id, value) VALUES ('keep', 'operator data')`,
	} {
		if _, err := connection.Exec(statement); err != nil {
			t.Fatalf("execute setup statement %q: %v", statement, err)
		}
	}
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	serverConfig := "db:\n  url: " + databasePath + "\nserver:\n  spec_version: 202612310711\n  port: '9999'\n"
	if err := os.WriteFile(filepath.Join(paths.ConfigDir, "server.yml"), []byte(serverConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.ConfigDir, "secrets.yml"), []byte("db:\n  password: keep-this-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.DataDir, "discard.me"), []byte("old data"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := ResetInstallation(paths); err != nil {
		t.Fatalf("reset installation: %v", err)
	}
	if _, err := os.Stat(databasePath); !os.IsNotExist(err) {
		t.Fatalf("local database survived destructive reset: %v", err)
	}
	serverConfigBytes, err := os.ReadFile(filepath.Join(paths.ConfigDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(serverConfigBytes), databasePath) || !strings.Contains(string(serverConfigBytes), `spec_version: "`+config.SpecVersion+`"`) || strings.Contains(string(serverConfigBytes), "9999") {
		t.Fatalf("reset server.yml did not retain connection settings and final version: %s", serverConfigBytes)
	}
	if _, err := os.Stat(filepath.Join(paths.ConfigDir, "instance.lock")); err != nil {
		t.Fatalf("reset removed the instance lock: %v", err)
	}
	secretBytes, err := os.ReadFile(filepath.Join(paths.ConfigDir, "secrets.yml"))
	if err != nil || !strings.Contains(string(secretBytes), "keep-this-secret") {
		t.Fatalf("database credential was not preserved: %s err=%v", secretBytes, err)
	}
	if _, err := os.Stat(filepath.Join(paths.DataDir, "discard.me")); !os.IsNotExist(err) {
		t.Fatalf("old data survived reset: %v", err)
	}
}

func TestResetInstallationKeepsCurrentDatabaseWhenNodeRecordWasRemoved(t *testing.T) {
	root := filepath.Join(t.TempDir(), config.ProjectOrg, config.ProjectName)
	paths := config.ResolvePaths(config.PathConfig{
		ConfigDir:   filepath.Join(root, "config"),
		DataDir:     filepath.Join(root, "data"),
		DatabaseDir: filepath.Join(root, "database"),
		CacheDir:    filepath.Join(root, "cache"),
		LogDir:      filepath.Join(root, "log"),
		BackupDir:   filepath.Join(root, "backup"),
		PIDFile:     filepath.Join(root, "server.pid"),
	})
	if err := os.MkdirAll(paths.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(paths.DatabaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(paths.DatabaseDir, "server.db")
	connection := openResetTestDatabase(t, databasePath)
	for _, statement := range []string{
		`CREATE TABLE server_state (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
		`INSERT INTO server_state (key, value) VALUES ('server.spec_version', '` + config.SpecVersion + `')`,
		`CREATE TABLE operator_state (id TEXT PRIMARY KEY, value TEXT NOT NULL)`,
	} {
		if _, err := connection.Exec(statement); err != nil {
			t.Fatalf("execute setup statement %q: %v", statement, err)
		}
	}
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.ConfigDir, "server.yml"), []byte("db:\n  url: "+databasePath+"\nserver:\n  port: '9999'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dataPath := filepath.Join(paths.DataDir, "keep.me")
	if err := os.MkdirAll(paths.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dataPath, []byte("current data"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := ResetInstallation(paths); err != nil {
		t.Fatalf("check current installation: %v", err)
	}
	if _, err := os.Stat(dataPath); err != nil {
		t.Fatalf("current installation data was removed: %v", err)
	}
	serverConfig, err := os.ReadFile(filepath.Join(paths.ConfigDir, "server.yml"))
	if err != nil || !strings.Contains(string(serverConfig), "9999") {
		t.Fatalf("current server config was reset: %s err=%v", serverConfig, err)
	}
}

func TestResetInstallationLeavesConfiguredDatabaseOutsideAppTreeUntouched(t *testing.T) {
	root := filepath.Join(t.TempDir(), config.ProjectOrg, config.ProjectName)
	externalDatabasePath := filepath.Join(t.TempDir(), "operator.db")
	paths := config.ResolvePaths(config.PathConfig{
		ConfigDir:   filepath.Join(root, "config"),
		DataDir:     filepath.Join(root, "data"),
		DatabaseDir: filepath.Join(root, "database"),
		CacheDir:    filepath.Join(root, "cache"),
		LogDir:      filepath.Join(root, "log"),
		BackupDir:   filepath.Join(root, "backup"),
		PIDFile:     filepath.Join(root, "server.pid"),
	})
	if err := os.MkdirAll(paths.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	connection := openResetTestDatabase(t, externalDatabasePath)
	for _, statement := range []string{
		`CREATE TABLE server_state (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
		`INSERT INTO server_state (key, value) VALUES ('server.spec_version', '202612310711')`,
		`CREATE TABLE manpages (id TEXT PRIMARY KEY)`,
		`INSERT INTO manpages (id) VALUES ('operator-page')`,
	} {
		if _, err := connection.Exec(statement); err != nil {
			t.Fatalf("execute setup statement %q: %v", statement, err)
		}
	}
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	contents := "db:\n  url: " + externalDatabasePath + "\nserver:\n  spec_version: 202612310711\n"
	if err := os.WriteFile(filepath.Join(paths.ConfigDir, "server.yml"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ResetInstallation(paths); err != nil {
		t.Fatalf("reset installation: %v", err)
	}
	connection = openResetTestDatabase(t, externalDatabasePath)
	defer func() { _ = connection.Close() }()
	var pageID string
	if err := connection.QueryRow(`SELECT id FROM manpages`).Scan(&pageID); err != nil || pageID != "operator-page" {
		t.Fatalf("external application table changed: pageID=%q err=%v", pageID, err)
	}
}

func openResetTestDatabase(t *testing.T, path string) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open reset test database: %v", err)
	}
	if err := database.Ping(); err != nil {
		_ = database.Close()
		t.Fatalf("ping reset test database: %v", err)
	}
	return database
}
