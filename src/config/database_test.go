package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateDatabaseConfigPoolDefaultsAndRemoteURL(t *testing.T) {
	cfg := DatabaseConfig{
		Driver: "turso",
		URL:    "libsql://db.example.test?authToken=fixture",
		Pool:   DatabasePoolConfig{MaxOpen: 0, MaxIdle: 30, MaxLifetime: "invalid", MaxIdleTime: "0s"},
	}
	validateDatabaseConfig(&cfg, "server.yml", "/var/lib/casman/db")
	if cfg.Driver != "libsql" || cfg.URL != "libsql://db.example.test?authToken=fixture" {
		t.Fatalf("normalized remote database = (%q, %q)", cfg.Driver, cfg.URL)
	}
	if got, want := cfg.Pool, (DatabasePoolConfig{MaxOpen: 25, MaxIdle: 5, MaxLifetime: "5m", MaxIdleTime: "1m"}); got != want {
		t.Fatalf("invalid pool settings = %+v, want %+v", got, want)
	}
}

func TestValidateDatabaseTLSCanonicalFields(t *testing.T) {
	cfg := DatabaseConfig{Driver: "postgres", TLS: TLSConfig{CA: "root.pem", Cert: "client.pem", Key: "client-key.pem"}}
	validateDatabaseConfig(&cfg, "server.yml", "/var/lib/casman/db")
	if cfg.TLSInvalid || cfg.SSLMode != "verify-full" || cfg.SSLCA != "root.pem" || cfg.SSLCert != "client.pem" || cfg.SSLKey != "client-key.pem" {
		t.Fatalf("canonical TLS settings were not mapped: %+v", cfg)
	}

	cfg = DatabaseConfig{Driver: "postgres", TLS: TLSConfig{Mode: "disable", CA: "root.pem"}}
	validateDatabaseConfig(&cfg, "server.yml", "/var/lib/casman/db")
	if !cfg.TLSInvalid {
		t.Fatal("disable with a configured CA must reject the connection")
	}

	cfg = DatabaseConfig{Driver: "libsql", TLS: TLSConfig{CA: "root.pem"}}
	validateDatabaseConfig(&cfg, "server.yml", "/var/lib/casman/db")
	if cfg.TLSInvalid {
		t.Fatal("libSQL must ignore private CA settings")
	}
}

func TestLoadDatabasePoolSettings(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	contents := []byte("db:\n  pool:\n    max_open: 60\n    max_idle: 10\n    max_lifetime: 10m\n    max_idle_time: 2m\n")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), contents, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configDir, filepath.Join(root, "data"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got, want := cfg.Server.Database.Pool, (DatabasePoolConfig{MaxOpen: 60, MaxIdle: 10, MaxLifetime: "10m", MaxIdleTime: "2m"}); got != want {
		t.Fatalf("database pool config = %+v, want %+v", got, want)
	}
}

func TestValidateDatabaseConfigPreservesRemoteURLWithoutCredentials(t *testing.T) {
	cfg := DatabaseConfig{Driver: "libsql", URL: "https://db.example.test"}
	validateDatabaseConfig(&cfg, "server.yml", "/var/lib/casman/db")
	if cfg.Driver != "libsql" || cfg.URL != "https://db.example.test" {
		t.Fatalf("remote config was replaced by a fallback: %+v", cfg)
	}
}

func TestValidateDatabaseConfigPreservesPlainHTTPForPrivateHostValidation(t *testing.T) {
	cfg := DatabaseConfig{Driver: "libsql", URL: "http://db.example.test"}
	validateDatabaseConfig(&cfg, "server.yml", "/var/lib/casman/db")
	if cfg.Driver != "libsql" || cfg.URL != "http://db.example.test" {
		t.Fatalf("private HTTP URL was replaced during generic validation: %+v", cfg)
	}
}

func TestNormalizeDatabaseDriverTreatsHTTPAsLibSQL(t *testing.T) {
	if got := normalizeDatabaseDriver("", "http://db.example.test"); got != "libsql" {
		t.Fatalf("private HTTP database driver = %q, want libsql", got)
	}
}

func TestNormalizeDatabaseDriverAliases(t *testing.T) {
	tests := []struct {
		name   string
		driver string
		want   string
	}{
		{name: "PostgreSQL", driver: " PostgreSQL ", want: "postgres"},
		{name: "Postgres alias", driver: "pgsql", want: "postgres"},
		{name: "MySQL", driver: "MYSQL", want: "mysql"},
		{name: "MariaDB", driver: "mariadb", want: "mysql"},
		{name: "MSSQL", driver: "mssql", want: "mssql"},
		{name: "SQL Server alias", driver: "sqlserver", want: "mssql"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := normalizeDatabaseDriver(test.driver, ""); got != test.want {
				t.Fatalf("normalizeDatabaseDriver(%q, empty URL) = %q, want %q", test.driver, got, test.want)
			}
		})
	}
}

func TestConfigURLHasCredentialRecognizesNativeAndURLForms(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want bool
	}{
		{name: "URL userinfo", url: "postgres://user:secret@db.example.test/app", want: true},                                           // trufflehog:ignore
		{name: "raw URL password reserved characters", url: "postgresql://user:p@ss:/?#[] with spaces@db.example.test/app", want: true}, // trufflehog:ignore
		{name: "URL token alias", url: "libsql://db.example.test?auth_token=secret", want: true},
		{name: "SQL Server native password", url: "Server=db.example.test;Database=app;Password={secret;value}", want: true}, // trufflehog:ignore
		{name: "SQL Server native empty password", url: "Server=db.example.test;Database=app;Password=", want: false},
		{name: "libpq native password", url: "host=db.example.test dbname=app password=secret", want: true},
		{name: "libpq quoted password with spaces", url: "host=db.example.test password='secret with spaces'", want: true},
		{name: "libpq empty password", url: "host=db.example.test password=''", want: false},
		{name: "native non-secret options", url: "host=db.example.test dbname=app user=casman", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := configURLHasCredential(test.url); got != test.want {
				t.Errorf("configURLHasCredential(%q) = %v, want %v", test.url, got, test.want)
			}
		})
	}
}

func TestNormalizeDatabaseDriverFromNativeConnectionString(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want string
	}{
		{name: "PostgreSQL libpq", url: "host=db.example.test dbname=app user=casman", want: "postgres"},
		{name: "PostgreSQL sslmode", url: "host=db.example.test sslmode=require", want: "postgres"},
		{name: "SQL Server ADO.NET", url: "Server=db.example.test;Database=app;User Id=casman", want: "mssql"},
		{name: "SQL Server data source", url: "Data Source=db.example.test;Initial Catalog=app", want: "mssql"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := normalizeDatabaseDriver("", test.url); got != test.want {
				t.Errorf("normalizeDatabaseDriver(native) = %q, want %q", got, test.want)
			}
		})
	}
}

func TestNormalizeDatabaseDriverFromRawPasswordURL(t *testing.T) {
	input := "postgresql://user:p@ss:/?#[] with spaces@db.example.test/app" // trufflehog:ignore
	if got := normalizeDatabaseDriver("mysql", input); got != "postgres" {
		t.Fatalf("URL scheme did not take precedence over DB_TYPE: %q", got)
	}
}

func TestLoadStoresNativeDatabasePasswordInSecrets(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	t.Setenv("DATABASE_URL", "host=db.example.test dbname=app user=casman password='native secret'")
	for _, name := range []string{"DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"} {
		t.Setenv(name, "")
	}
	cfg, err := Load(configDir, dataDir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Database.Driver != "postgres" {
		t.Fatalf("native PostgreSQL form selected driver %q", cfg.Server.Database.Driver)
	}
	serverData, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "native secret") {
		t.Fatal("native connection password was written to server.yml")
	}
	if !strings.Contains(string(secretData), "native secret") || !strings.Contains(string(secretData), "password") {
		t.Fatal("native connection password was not stored as db.url in secrets.yml")
	}
}

func TestNormalizeDatabaseDriverConnectionURLSchemes(t *testing.T) {
	tests := []struct {
		scheme string
		want   string
	}{
		{scheme: "postgres", want: "postgres"},
		{scheme: "postgresql", want: "postgres"},
		{scheme: "mysql", want: "mysql"},
		{scheme: "mariadb", want: "mysql"},
		{scheme: "sqlserver", want: "mssql"},
		{scheme: "mssql", want: "mssql"},
	}
	for _, test := range tests {
		t.Run(test.scheme, func(t *testing.T) {
			rawURL := test.scheme + "://db.example.test/database"
			if got := normalizeDatabaseDriver("", rawURL); got != test.want {
				t.Fatalf("normalizeDatabaseDriver(empty driver, %q) = %q, want %q", rawURL, got, test.want)
			}
		})
	}
}

func TestRootHealthzAliasDefaultsDisabledAndCanBeEnabled(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "data")

	defaults, err := Load(configDir, dataDir)
	if err != nil {
		t.Fatalf("load default config: %v", err)
	}
	if defaults.Server.Healthz.RootAlias {
		t.Fatal("root health alias is enabled by default")
	}

	settings := []byte("healthz:\n  root_alias: true\n")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), settings, 0o600); err != nil {
		t.Fatal(err)
	}
	enabled, err := Load(configDir, dataDir)
	if err != nil {
		t.Fatalf("load configured health alias: %v", err)
	}
	if !enabled.Server.Healthz.RootAlias {
		t.Fatal("explicit root health alias setting was ignored")
	}
}
