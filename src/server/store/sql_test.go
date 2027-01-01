package store

import (
	"context"
	"database/sql"
	"net/url"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

func TestSQLTableColumnsReadsLocalAndRemoteSQLiteSchemas(t *testing.T) {
	db := newTestDB(t)
	err := db.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(`CREATE TABLE metadata_probe (id INTEGER PRIMARY KEY, value TEXT)`); err != nil {
			return err
		}
		columns, err := sqlTableColumns(tx, "metadata_probe", dialectSQLite, false)
		if err != nil {
			return err
		}
		if _, ok := columns["value"]; !ok {
			t.Fatal("local SQLite metadata omitted value column")
		}
		types, err := sqlTableColumnTypes(tx, "metadata_probe", dialectSQLite, false)
		if err != nil {
			return err
		}
		if types["value"] != "TEXT" {
			t.Fatalf("local SQLite value type = %q, want TEXT", types["value"])
		}
		if _, err := tx.Exec(`CREATE TABLE srv_remote_metadata_probe (id INTEGER PRIMARY KEY, value TEXT)`); err != nil {
			return err
		}
		columns, err = sqlTableColumns(tx, "remote_metadata_probe", dialectLibSQL, true)
		if err != nil {
			return err
		}
		if _, ok := columns["value"]; !ok {
			t.Fatal("remote SQLite metadata omitted value column")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("read SQLite table metadata: %v", err)
	}
}

func TestSQLTableColumnTypesQueryUsesDialectPlaceholders(t *testing.T) {
	tests := []struct {
		dialect sqlDialect
		want    string
	}{
		{dialect: dialectSQLite, want: `PRAGMA table_info("srv_items")`},
		{dialect: dialectPostgres, want: "SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 ORDER BY ordinal_position"},
		{dialect: dialectMySQL, want: "SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? ORDER BY ordinal_position"},
		{dialect: dialectMSSQL, want: "SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = N'dbo' AND table_name = @p1 ORDER BY ordinal_position"},
	}
	for _, test := range tests {
		t.Run(string(test.dialect), func(t *testing.T) {
			if got := sqlTableColumnTypesQuery("srv_items", test.dialect); got != test.want {
				t.Errorf("sqlTableColumnTypesQuery() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestMetadataDialectFollowsOfflineMirrorState(t *testing.T) {
	cache := &remoteSQLiteCache{}
	db := &DB{remote: true, dialect: dialectPostgres, cache: cache}
	dialect, remote := db.metadataDialect()
	if dialect != dialectPostgres || !remote {
		t.Fatalf("online metadata dialect = (%q, %v), want (%q, true)", dialect, remote, dialectPostgres)
	}
	cache.remoteDown.Store(true)
	dialect, remote = db.metadataDialect()
	if dialect != dialectSQLite || remote {
		t.Fatalf("offline metadata dialect = (%q, %v), want (%q, false)", dialect, remote, dialectSQLite)
	}
}

func TestSQLDataSourcesBuildConfiguredConnections(t *testing.T) {
	postgres, err := postgresDataSource(DatabaseConfig{
		Host:     "db.example.internal",
		Port:     "5433",
		Name:     "casman",
		Username: "casman-user",
		Password: "postgres-secret",
		SSLMode:  "require",
	})
	if err != nil {
		t.Fatalf("postgresDataSource() error = %v", err)
	}
	postgresURL, err := url.Parse(postgres)
	if err != nil {
		t.Fatalf("parse PostgreSQL DSN: %v", err)
	}
	if postgresURL.Host != "db.example.internal:5433" || postgresURL.Path != "/casman" || postgresURL.Query().Get("sslmode") != "require" {
		t.Errorf("PostgreSQL DSN has wrong endpoint or TLS mode: %q", postgres)
	}
	if redacted := redactSQLDataSource(postgres); strings.Contains(redacted, "postgres-secret") {
		t.Errorf("PostgreSQL credential is not redacted: %q", redacted)
	} else if parsedRedacted, parseErr := url.Parse(redacted); parseErr != nil {
		t.Errorf("parse redacted PostgreSQL DSN: %v", parseErr)
	} else if password, ok := parsedRedacted.User.Password(); !ok || password != "********" { // trufflehog:ignore
		t.Errorf("PostgreSQL password redaction = %q, %v", password, ok)
	}

	mysqlDSN, err := mysqlDataSource(DatabaseConfig{
		Host:     "db.example.internal",
		Port:     "3307",
		Name:     "casman",
		Username: "casman-user",
		Password: "mysql-secret",
	}, nil)
	if err != nil {
		t.Fatalf("mysqlDataSource() error = %v", err)
	}
	mysqlConfig, err := mysql.ParseDSN(mysqlDSN)
	if err != nil {
		t.Fatalf("parse MySQL DSN: %v", err)
	}
	if mysqlConfig.Addr != "db.example.internal:3307" || mysqlConfig.DBName != "casman" || mysqlConfig.Passwd != "mysql-secret" {
		t.Errorf("MySQL DSN lost configured connection fields: %#v", mysqlConfig)
	}
	if redacted := redactSQLDataSource(mysqlDSN); strings.Contains(redacted, "mysql-secret") {
		t.Errorf("MySQL credentials are not redacted: %q", redacted)
	}

	mssql, err := mssqlDataSource(DatabaseConfig{
		Host:     "db.example.internal",
		Port:     "1434",
		Name:     "casman",
		Username: "casman-user",
		Password: "mssql-secret",
		SSLMode:  "require",
	})
	if err != nil {
		t.Fatalf("mssqlDataSource() error = %v", err)
	}
	mssqlURL, err := url.Parse(mssql)
	if err != nil {
		t.Fatalf("parse SQL Server DSN: %v", err)
	}
	if mssqlURL.Host != "db.example.internal:1434" || mssqlURL.Query().Get("database") != "casman" || mssqlURL.Query().Get("encrypt") != "true" {
		t.Errorf("SQL Server DSN has wrong endpoint, database, or TLS mode: %q", mssql)
	}
	if redacted := redactSQLDataSource(mssql); strings.Contains(redacted, "mssql-secret") {
		t.Errorf("SQL Server credentials are not redacted: %q", redacted)
	}
}

func TestSQLDataSourceRejectsInvalidTLSConfiguration(t *testing.T) {
	if _, err := sqlDataSource(DatabaseConfig{URL: "postgres://db.example.test/app", TLSInvalid: true}, "pgx"); err == nil {
		t.Fatal("invalid TLS configuration must reject the database connection")
	}
}

func TestNormalizeSQLDataSourceAcceptsOnlySelectedDriverForms(t *testing.T) {
	tests := []struct {
		name       string
		driverName string
		input      string
		wantError  bool
	}{
		{name: "postgres URL", driverName: "pgx", input: "postgresql://user:pass@db.example.internal/app"}, // trufflehog:ignore
		{name: "postgres native", driverName: "pgx", input: "host=db.example.internal dbname=app user=user password=pass"},
		{name: "mysql URL", driverName: "mysql", input: "mariadb://user:pass@db.example.internal/app?parseTime=true"},
		{name: "sql server URL", driverName: "sqlserver", input: "mssql://user:pass@db.example.internal?database=app"},
		{name: "sql server native", driverName: "sqlserver", input: "Server=db.example.internal;Database=app;User Id=user;Password=pass"},
		{name: "postgres rejects mysql URL", driverName: "pgx", input: "mysql://user:pass@db.example.internal/app", wantError: true},
		{name: "mysql rejects JDBC URL", driverName: "mysql", input: "jdbc:mysql://db.example.internal/app", wantError: true}, // trufflehog:ignore
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := normalizeSQLDataSource(test.input, test.driverName)
			if (err != nil) != test.wantError {
				t.Fatalf("normalizeSQLDataSource() error = %v, wantError %v", err, test.wantError)
			}
			if err == nil && test.driverName == "sqlserver" && strings.HasPrefix(test.input, "mssql://") && !strings.HasPrefix(got, "sqlserver://") {
				t.Errorf("SQL Server alias URL was not normalized: %q", got)
			}
		})
	}
}

func TestNormalizeSQLDataSourceAcceptsRawSpecialCharactersInPassword(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "raw reserved characters",
			raw:  "postgresql://app-user:p@ss:/?#[] with spaces@db.example.test:5432/app", // trufflehog:ignore
			want: "p@ss:/?#[] with spaces",
		},
		{
			name: "valid percent escape is decoded",
			raw:  "postgresql://app-user:secret%41@db.example.test/app",
			want: "secretA",
		},
		{
			name: "invalid percent escape stays literal",
			raw:  "postgresql://app-user:secret%XZ@db.example.test/app",
			want: "secret%XZ",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := normalizeSQLDataSource(test.raw, "pgx")
			if err != nil {
				t.Fatalf("normalizeSQLDataSource() error = %v", err)
			}
			parsed, err := url.Parse(got)
			if err != nil {
				t.Fatalf("parse normalized PostgreSQL DSN: %v", err)
			}
			password, ok := parsed.User.Password()
			if !ok || password != test.want {
				t.Errorf("normalized password = %q, %v; want %q", password, ok, test.want)
			}
		})
	}
}

func TestMySQLURLTLSOptionsMapToCommonModes(t *testing.T) {
	tests := []struct {
		option string
		value  string
		want   string
	}{
		{option: "ssl", value: "optional", want: "preferred"},
		{option: "tls", value: "true", want: "skip-verify"},
		{option: "sslmode", value: "verify-full", want: "casman-"},
		{option: "tls", value: "false", want: "false"},
	}
	for _, test := range tests {
		got, err := mysqlURLTLSMode(test.option, test.value)
		if err != nil {
			t.Errorf("mysqlURLTLSMode(%q, %q) error = %v", test.option, test.value, err)
			continue
		}
		if !strings.HasPrefix(got, test.want) {
			t.Errorf("mysqlURLTLSMode(%q, %q) = %q, want prefix %q", test.option, test.value, got, test.want)
		}
	}
	for _, test := range []struct {
		url  string
		want string
	}{
		{url: "mysql://user:pass@db.example.test/app?ssl=optional", want: "preferred"},
		{url: "mysql://user:pass@db.example.test/app?tls=true", want: "skip-verify"},
		{url: "mysql://user:pass@db.example.test/app?ssl=disabled", want: "false"},
	} {
		dsn, err := normalizeSQLDataSource(test.url, "mysql")
		if err != nil {
			t.Errorf("normalizeSQLDataSource(%q) error = %v", test.url, err)
			continue
		}
		parsed, err := mysql.ParseDSN(dsn)
		if err != nil {
			t.Errorf("parse MySQL DSN: %v", err)
			continue
		}
		if parsed.TLSConfig != test.want {
			t.Errorf("MySQL URL TLS config for %q = %q, want %q", test.url, parsed.TLSConfig, test.want)
		}
	}
}

func TestSQLHostPortHandlesIPv6Literals(t *testing.T) {
	for _, test := range []struct {
		host string
		port string
		want string
	}{
		{host: "::1", port: "", want: "[::1]:5432"},
		{host: "[2001:db8::1]", port: "6543", want: "[2001:db8::1]:6543"},
		{host: "[::1]:6543", port: "", want: "[::1]:6543"},
	} {
		if got := sqlHostPort(test.host, test.port, "5432"); got != test.want {
			t.Errorf("sqlHostPort(%q, %q) = %q, want %q", test.host, test.port, got, test.want)
		}
	}
}
