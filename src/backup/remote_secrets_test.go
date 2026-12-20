package backup

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/store"
)

func TestConfigureRemoteDatabaseRecognizesEveryRemoteDriver(t *testing.T) {
	for _, driver := range []string{"libsql", "turso", "postgres", "pgsql", "postgresql", "pgx", "mysql", "mariadb", "mssql", "sqlserver"} {
		t.Run(driver, func(t *testing.T) {
			manager := New(DefaultConfig(), "test", t.TempDir(), t.TempDir())
			database := config.DatabaseConfig{Driver: driver}
			manager.ConfigureRemoteDatabase(database)
			if !manager.remoteDatabase || manager.exportAppSecrets == nil || manager.restoreAppSecretsHandler == nil || manager.restoreRemoteDatabase == nil {
				t.Fatalf("remote handlers were not configured for driver %q", driver)
			}
			manager.ConfigureTLSFiles(&config.Config{Server: config.ServerConfig{Database: database}})
			if !manager.remoteDatabase {
				t.Fatalf("TLS configuration reset remote mode for driver %q", driver)
			}
		})
	}
}

func TestLocalSQLiteDoesNotConfigureRemoteDatabaseHandlers(t *testing.T) {
	for _, driver := range []string{"", "sqlite", "sqlite2", "sqlite3"} {
		t.Run(driver, func(t *testing.T) {
			manager := New(DefaultConfig(), "test", t.TempDir(), t.TempDir())
			database := config.DatabaseConfig{Driver: driver}
			manager.ConfigureRemoteDatabase(database)
			manager.ConfigureTLSFiles(&config.Config{Server: config.ServerConfig{Database: database}})
			if manager.remoteDatabase || manager.exportAppSecrets != nil || manager.restoreAppSecretsHandler != nil {
				t.Fatalf("local SQLite driver %q configured remote handlers", driver)
			}
		})
	}
}

func TestRemoteStoreConfigPreservesConnectionFields(t *testing.T) {
	database := config.DatabaseConfig{
		Driver: "postgres", URL: "postgres://user:password@db.example.test/app", Token: "remote-token", // trufflehog:ignore
		Path: "postgres://user:password@db.example.test/app", Host: "db.example.test", Port: "5433", // trufflehog:ignore
		Name: "app", Username: "user", Password: "password", SSLMode: "verify-full",
		SSLCA: "ca.pem", SSLCert: "client.pem", SSLKey: "client-key.pem",
		Pool:  config.DatabasePoolConfig{MaxOpen: 12, MaxIdle: 4, MaxLifetime: "6m", MaxIdleTime: "2m"},
		Cache: config.DatabaseCacheConfig{Path: "/tmp/cache.db", SyncInterval: "1m", MaxAge: "2h"},
	}
	got := remoteStoreConfig(database)
	if got.Driver != database.Driver || got.URL != database.URL || got.Token != database.Token || got.Path != database.Path ||
		got.Host != database.Host || got.Port != database.Port || got.Name != database.Name || got.Username != database.Username ||
		got.Password != database.Password || got.SSLMode != database.SSLMode || got.SSLCA != database.SSLCA ||
		got.SSLCert != database.SSLCert || got.SSLKey != database.SSLKey {
		t.Fatalf("remote store connection fields were not preserved: %#v", got)
	}
	if got.Pool.MaxOpen != 12 || got.Cache.Path != database.Cache.Path || got.Cache.SyncInterval != database.Cache.SyncInterval || got.Cache.MaxAge != database.Cache.MaxAge {
		t.Fatalf("remote store pool/cache fields were not preserved: %#v", got)
	}
}

func TestRemoteSQLiteRestoreSeedsSqldWithAppSecrets(t *testing.T) {
	remoteURL := strings.TrimSpace(os.Getenv("CASMAN_TEST_LIBSQL_URL"))
	if remoteURL == "" {
		t.Skip("CASMAN_TEST_LIBSQL_URL is unset")
	}
	database := config.DatabaseConfig{
		Driver: "libsql",
		URL:    remoteURL,
		Cache:  config.DatabaseCacheConfig{Path: filepath.Join(t.TempDir(), "cache.db")},
	}
	manager := New(DefaultConfig(), "test", t.TempDir(), t.TempDir())
	manager.ConfigureRemoteDatabase(database)
	if manager.exportAppSecrets == nil || manager.restoreAppSecretsHandler == nil || manager.restoreRemoteDatabase == nil {
		t.Fatal("remote app_secrets handlers were not configured")
	}
	ctx := context.Background()
	seedValue := base64.StdEncoding.EncodeToString(make([]byte, 32))
	seed := []appSecretRecord{{Name: "installation_secret", Value: seedValue, UpdatedAt: "2025-01-01T00:00:00Z"}}
	seedData, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}
	sourcePath := filepath.Join(t.TempDir(), "server.db")
	source, err := store.New(sourcePath)
	if err != nil {
		t.Fatalf("create SQLite archive source: %v", err)
	}
	page := &model.ManPage{
		Name: "sqld-restore-fixture", Section: "1", Title: "SQLite archive fixture", Platform: "linux", Language: "en",
		SourceFormat: "groff", SourceRaw: ".TH sqld-restore-fixture", ContentHTML: "<p>archive row</p>",
		ContentText: "archive row", ContentMarkdown: "# archive row", Synopsis: "archive row",
		Description: "SQLite archive restore fixture", SearchText: "sqld restore archive fixture",
	}
	if err := source.InsertManPage(page); err != nil {
		_ = source.Close()
		t.Fatalf("insert SQLite archive fixture: %v", err)
	}
	if err := source.Close(); err != nil {
		t.Fatalf("close SQLite archive source: %v", err)
	}
	if err := manager.restoreRemoteDatabase(ctx, sourcePath, seedData); err != nil {
		t.Fatalf("seed empty sqld database from SQLite archive: %v", err)
	}
	exported, err := manager.exportAppSecrets(ctx)
	if err != nil {
		t.Fatalf("export remote application secrets: %v", err)
	}
	var secrets []appSecretRecord
	if err := json.Unmarshal(exported, &secrets); err != nil {
		t.Fatalf("decode exported secrets: %v", err)
	}
	found := false
	for _, secret := range secrets {
		if secret.Name == "installation_secret" {
			found = true
			if secret.Value != seed[0].Value || secret.UpdatedAt != seed[0].UpdatedAt {
				t.Fatalf("restored secret changed during export: %+v", secret)
			}
		}
	}
	if !found {
		t.Fatal("export omitted restored installation_secret")
	}
	remote, err := store.NewWithDatabaseConfig(remoteStoreConfig(database), nil)
	if err != nil {
		t.Fatalf("open seeded sqld database: %v", err)
	}
	seededPage, err := remote.GetManPageByName(page.Name, page.Section, page.Platform)
	if err != nil {
		_ = remote.Close()
		t.Fatalf("read seeded sqld archive row: %v", err)
	}
	if seededPage == nil {
		_ = remote.Close()
		t.Fatal("SQLite archive row was not seeded into sqld")
	}
	if seededPage.Title != page.Title {
		_ = remote.Close()
		t.Fatalf("seeded sqld title = %q, want %q", seededPage.Title, page.Title)
	}
	if err := remote.Close(); err != nil {
		t.Fatalf("close seeded sqld database: %v", err)
	}
	source, err = store.New(sourcePath)
	if err != nil {
		t.Fatalf("reopen SQLite archive source: %v", err)
	}
	page.Title = "Changed source archive title"
	if err := source.InsertManPage(page); err != nil {
		_ = source.Close()
		t.Fatalf("update SQLite archive fixture: %v", err)
	}
	if err := source.Close(); err != nil {
		t.Fatalf("close changed SQLite archive source: %v", err)
	}
	seed[0].Value = "bmV3LWtleQ=="
	changedData, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.restoreRemoteDatabase(ctx, sourcePath, changedData); err != nil {
		t.Fatalf("restore into populated remote database: %v", err)
	}
	exported, err = manager.exportAppSecrets(ctx)
	if err != nil {
		t.Fatalf("re-export remote application secrets: %v", err)
	}
	secrets = nil
	if err := json.Unmarshal(exported, &secrets); err != nil {
		t.Fatalf("decode re-exported secrets: %v", err)
	}
	for _, secret := range secrets {
		if secret.Name == "installation_secret" && secret.Value != seedValue {
			t.Fatalf("restore overwrote existing remote secret: %+v", secret)
		}
	}
	remote, err = store.NewWithDatabaseConfig(remoteStoreConfig(database), nil)
	if err != nil {
		t.Fatalf("reopen seeded sqld database: %v", err)
	}
	seededPage, err = remote.GetManPageByName(page.Name, page.Section, page.Platform)
	if err != nil {
		_ = remote.Close()
		t.Fatalf("re-read seeded sqld archive row: %v", err)
	}
	if seededPage == nil || seededPage.Title != "SQLite archive fixture" {
		_ = remote.Close()
		t.Fatalf("existing sqld archive row changed after restore: %#v", seededPage)
	}
	if err := remote.Close(); err != nil {
		t.Fatalf("close re-opened sqld database: %v", err)
	}
}

func TestRemoteSQLMissingAppSecretsTable(t *testing.T) {
	services := []struct {
		driver string
		env    string
	}{
		{driver: "postgres", env: "CASMAN_TEST_POSTGRES_URL"},
		{driver: "mysql", env: "CASMAN_TEST_MYSQL_URL"},
		{driver: "mssql", env: "CASMAN_TEST_MSSQL_URL"},
	}
	for _, service := range services {
		service := service
		t.Run(service.driver, func(t *testing.T) {
			url := strings.TrimSpace(os.Getenv(service.env))
			if url == "" {
				t.Skipf("%s is not configured", service.env)
			}
			root := t.TempDir()
			database := config.DatabaseConfig{
				Driver: service.driver,
				URL:    url,
				Cache:  config.DatabaseCacheConfig{Path: filepath.Join(root, "cache.db"), SyncInterval: "1h", MaxAge: "1h"},
			}
			if remoteApplicationTablesExist(t, service.driver, url) {
				t.Fatal("application tables exist before inspection; expected a fresh service database")
			}
			manager := New(DefaultConfig(), "test", filepath.Join(root, "config"), filepath.Join(root, "data"))
			manager.ConfigureRemoteDatabase(database)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			secrets, err := manager.inspectRemoteSecrets(ctx)
			if err != nil {
				t.Fatalf("inspect absent %s app_secrets table: %v", service.driver, err)
			}
			if len(secrets) != 0 {
				t.Fatalf("secrets from absent %s app_secrets table = %v", service.driver, secrets)
			}
			if remoteApplicationTablesExist(t, service.driver, url) {
				t.Fatal("inspecting absent application secrets initialized the remote database")
			}
		})
	}
}

func remoteApplicationTablesExist(t *testing.T, driver, dataSource string) bool {
	t.Helper()
	connection, dialect, err := store.OpenRemoteConnection(remoteStoreConfig(config.DatabaseConfig{Driver: driver, URL: dataSource}))
	if err != nil {
		t.Fatalf("open %s metadata connection: %v", driver, err)
	}
	defer func() { _ = connection.Close() }()
	query := ""
	switch dialect {
	case "pgx":
		query = "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=current_schema() AND LEFT(table_name, 4) IN ('srv_', 'usr_') AND table_type='BASE TABLE'"
	case "mysql":
		query = "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND LEFT(table_name, 4) IN ('srv_', 'usr_') AND table_type='BASE TABLE'"
	case "sqlserver":
		query = "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=N'dbo' AND LEFT(table_name, 4) IN ('srv_', 'usr_') AND table_type='BASE TABLE'"
	default:
		t.Fatalf("unsupported test dialect %q", dialect)
	}
	var count int
	ctx, cancel := context.WithTimeout(context.Background(), remoteSecretQueryTimeout)
	defer cancel()
	if err := connection.QueryRowContext(ctx, query).Scan(&count); err != nil {
		t.Fatalf("inspect %s application-table metadata: %v", driver, err)
	}
	return count > 0
}

func TestRemoteSQLAppSecretsRoundTrip(t *testing.T) {
	services := []struct {
		driver string
		env    string
	}{
		{driver: "postgres", env: "CASMAN_TEST_POSTGRES_URL"},
		{driver: "mysql", env: "CASMAN_TEST_MYSQL_URL"},
		{driver: "mssql", env: "CASMAN_TEST_MSSQL_URL"},
	}
	for _, service := range services {
		service := service
		t.Run(service.driver, func(t *testing.T) {
			url := strings.TrimSpace(os.Getenv(service.env))
			if url == "" {
				t.Skipf("%s is not configured", service.env)
			}
			root := t.TempDir()
			database := config.DatabaseConfig{
				Driver: service.driver,
				URL:    url,
				Cache:  config.DatabaseCacheConfig{Path: filepath.Join(root, "cache.db"), SyncInterval: "1h", MaxAge: "1h"},
			}
			manager := New(DefaultConfig(), "test", filepath.Join(root, "config"), filepath.Join(root, "data"))
			manager.ConfigureRemoteDatabase(database)
			if manager.exportAppSecrets == nil || manager.restoreRemoteDatabase == nil {
				t.Fatalf("remote secret handlers were not configured for %s", service.driver)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			inspected, err := manager.inspectRemoteSecrets(ctx)
			if err != nil {
				t.Fatalf("inspect %s application secrets: %v", service.driver, err)
			}
			if inspected["installation_secret"] != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" {
				t.Fatalf("inspected %s installation secret = %q", service.driver, inspected["installation_secret"])
			}
			exported, err := manager.exportAppSecrets(ctx)
			if err != nil {
				t.Fatalf("export %s application secrets: %v", service.driver, err)
			}
			secrets := make([]appSecretRecord, 0)
			if err := json.Unmarshal(exported, &secrets); err != nil {
				t.Fatalf("decode %s application secrets: %v", service.driver, err)
			}
			var installationSecret string
			for _, secret := range secrets {
				if secret.Name == "installation_secret" {
					installationSecret = secret.Value
					break
				}
			}
			if installationSecret != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" {
				t.Fatalf("exported %s installation secret = %q", service.driver, installationSecret)
			}
			replacement, err := json.Marshal([]appSecretRecord{{
				Name: "installation_secret", Value: "bmV3LWtleQ==", UpdatedAt: "2026-12-19T00:00:00Z",
			}})
			if err != nil {
				t.Fatal(err)
			}
			if err := manager.restoreRemoteDatabase(ctx, "", replacement); err != nil {
				t.Fatalf("restore into populated %s database: %v", service.driver, err)
			}
			restored, err := manager.exportAppSecrets(ctx)
			if err != nil {
				t.Fatalf("re-export %s application secrets: %v", service.driver, err)
			}
			secrets = nil
			if err := json.Unmarshal(restored, &secrets); err != nil {
				t.Fatalf("decode restored %s application secrets: %v", service.driver, err)
			}
			for _, secret := range secrets {
				if secret.Name == "installation_secret" && secret.Value != installationSecret {
					t.Fatalf("restore overwrote %s installation secret", service.driver)
				}
			}
		})
	}
}

func TestInspectRemoteAppSecretsTreatsMissingTableAsEmpty(t *testing.T) {
	db, err := store.New(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	var secrets map[string]string
	err = db.Read(context.Background(), func(ctx context.Context, connection *sql.DB) error {
		var inspectErr error
		secrets, inspectErr = inspectRemoteAppSecrets(ctx, connection, db.SQLDialect())
		return inspectErr
	})
	if err != nil {
		t.Fatalf("inspect uninitialized application secrets: %v", err)
	}
	if len(secrets) != 0 {
		t.Fatalf("uninitialized application secrets = %#v, want empty", secrets)
	}
	if _, err := db.ExecContext(context.Background(), `CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatalf("create application secrets table: %v", err)
	}
	if _, err := db.ExecContext(context.Background(), `INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?)`, "installation_secret", "test-value", "2026-12-19T00:00:00Z"); err != nil {
		t.Fatalf("insert application secret: %v", err)
	}
	err = db.Read(context.Background(), func(ctx context.Context, connection *sql.DB) error {
		var inspectErr error
		secrets, inspectErr = inspectRemoteAppSecrets(ctx, connection, db.SQLDialect())
		return inspectErr
	})
	if err != nil {
		t.Fatalf("inspect initialized application secrets: %v", err)
	}
	if secrets["installation_secret"] != "test-value" {
		t.Fatalf("inspected installation secret = %q, want test-value", secrets["installation_secret"])
	}
	if _, err := db.ExecContext(context.Background(), `CREATE TABLE security_pgp_key_metadata (id INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT, last_rotated_at TEXT, keyservers_published TEXT NOT NULL, revoked BOOLEAN NOT NULL)`); err != nil {
		t.Fatalf("create PGP metadata table: %v", err)
	}
	if _, err := db.ExecContext(context.Background(), `INSERT INTO security_pgp_key_metadata(id, fingerprint, created_at, keyservers_published, revoked) VALUES(1, ?, ?, '[]', 0)`, "AABBCCDDEEFF00112233445566778899AABBCCDD", "2026-12-19T00:00:00Z"); err != nil {
		t.Fatalf("insert PGP metadata: %v", err)
	}
	err = db.Read(context.Background(), func(ctx context.Context, connection *sql.DB) error {
		var inspectErr error
		secrets, inspectErr = inspectRemoteAppSecrets(ctx, connection, db.SQLDialect())
		return inspectErr
	})
	if err != nil {
		t.Fatalf("inspect PGP metadata: %v", err)
	}
	if secrets["pgp_fingerprint"] != "AABBCCDDEEFF00112233445566778899AABBCCDD" {
		t.Fatalf("inspected PGP fingerprint = %q", secrets["pgp_fingerprint"])
	}
}
