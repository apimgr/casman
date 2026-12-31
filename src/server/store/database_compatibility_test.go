package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDatabaseCompatibility(t *testing.T) {
	services := []struct {
		name       string
		driver     string
		env        string
		mappedType string
		textType   string
	}{
		{name: "postgres", driver: "postgres", env: "CASMAN_COMPAT_POSTGRES_URL", mappedType: "timestamp", textType: "text"},
		{name: "mysql", driver: "mysql", env: "CASMAN_COMPAT_MYSQL_URL", mappedType: "datetime", textType: "text"},
		{name: "mariadb", driver: "mysql", env: "CASMAN_COMPAT_MARIADB_URL", mappedType: "datetime", textType: "text"},
		{name: "libsql", driver: "libsql", env: "CASMAN_COMPAT_LIBSQL_URL", mappedType: "text", textType: "text"},
		{name: "mssql", driver: "mssql", env: "CASMAN_COMPAT_MSSQL_URL", mappedType: "datetime2", textType: "nvarchar"},
	}
	values := []struct {
		seconds int64
		text    string
	}{
		{2147483647, "2038-01-19T03:14:07Z"},
		{2147483648, "2038-01-19T03:14:08Z"},
		{2208988800, "2040-01-01T00:00:00Z"},
		{253402207200, "9999-12-30T22:00:00Z"},
	}
	for _, service := range services {
		service := service
		t.Run(service.name, func(t *testing.T) {
			rawURL := os.Getenv(service.env)
			if rawURL == "" {
				t.Skipf("%s is not configured", service.env)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			connection, _, err := openRemoteSQLConnection(DatabaseConfig{Driver: service.driver, URL: rawURL}, nil, configuredConnectionPool(4, 2, "2m", "1m"))
			if err != nil {
				t.Fatalf("open %s connection: %v", service.name, err)
			}
			defer func() { _ = connection.Close() }()
			for {
				if err := connection.PingContext(ctx); err == nil {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatalf("%s did not become ready: %v", service.name, ctx.Err())
				case <-time.After(time.Second):
				}
			}
			dialect, err := normalizeSQLDialect(service.driver)
			if err != nil {
				t.Fatal(err)
			}
			table := "srv_ai_timestamp_compatibility"
			mappedType := map[string]string{
				"postgres": "TIMESTAMP",
				"mysql":    "DATETIME",
				"mariadb":  "DATETIME",
				"libsql":   "TEXT",
				"mssql":    "DATETIME2",
			}[service.name]
			if _, err := connection.ExecContext(ctx, fmt.Sprintf("CREATE TABLE %s (epoch_value BIGINT NOT NULL, mapped_value %s NOT NULL, text_value TEXT NOT NULL)", table, mappedType)); err != nil {
				t.Fatalf("create %s compatibility table: %v", service.name, err)
			}
			tx, err := connection.BeginTx(ctx, nil)
			if err != nil {
				t.Fatalf("begin %s compatibility transaction: %v", service.name, err)
			}
			columns, err := sqlTableColumnTypes(tx, table, dialect, true)
			if err != nil {
				_ = tx.Rollback()
				t.Fatalf("inspect %s compatibility schema: %v", service.name, err)
			}
			if got := strings.ToLower(columns["mapped_value"]); !strings.Contains(got, service.mappedType) {
				_ = tx.Rollback()
				t.Fatalf("%s mapped timestamp type = %q, want a type containing %q", service.name, got, service.mappedType)
			}
			if got := strings.ToLower(columns["text_value"]); !strings.Contains(got, service.textType) {
				_ = tx.Rollback()
				t.Fatalf("%s text timestamp type = %q, want a type containing %q", service.name, got, service.textType)
			}
			if service.name == "mysql" || service.name == "mariadb" {
				if strings.Contains(strings.ToLower(columns["mapped_value"]), "timestamp") {
					_ = tx.Rollback()
					t.Fatalf("%s mapped timestamp unexpectedly uses TIMESTAMP: %q", service.name, columns["mapped_value"])
				}
			}
			for _, value := range values {
				instant, err := time.Parse(time.RFC3339, value.text)
				if err != nil {
					_ = tx.Rollback()
					t.Fatal(err)
				}
				if _, err := tx.ExecContext(ctx, "INSERT INTO "+table+" (epoch_value, mapped_value, text_value) VALUES (?, ?, ?)", value.seconds, instant.UTC(), value.text); err != nil {
					_ = tx.Rollback()
					t.Fatalf("%s bind %s: %v", service.name, value.text, err)
				}
			}
			if err := tx.Commit(); err != nil {
				t.Fatalf("commit %s compatibility values: %v", service.name, err)
			}
			rows, err := connection.QueryContext(ctx, "SELECT epoch_value, mapped_value, text_value FROM "+table+" ORDER BY epoch_value")
			if err != nil {
				t.Fatalf("read %s compatibility values: %v", service.name, err)
			}
			defer func() { _ = rows.Close() }()
			for index, value := range values {
				if !rows.Next() {
					t.Fatalf("%s returned %d rows, want %d: %v", service.name, index, len(values), rows.Err())
				}
				var epoch int64
				var mapped any
				var textValue any
				if err := rows.Scan(&epoch, &mapped, &textValue); err != nil {
					t.Fatalf("%s scan %s: %v", service.name, value.text, err)
				}
				if epoch != value.seconds {
					t.Errorf("%s epoch round-trip = %d, want %d", service.name, epoch, value.seconds)
				}
				parsedMapped, err := ParseAppSecretTimestamp(mapped)
				if err != nil {
					t.Errorf("%s mapped timestamp %T: %v", service.name, mapped, err)
				} else if got := parsedMapped.UTC().Format(time.RFC3339); got != value.text {
					t.Errorf("%s mapped timestamp = %s, want %s", service.name, got, value.text)
				}
				parsedText, err := ParseAppSecretTimestamp(textValue)
				if err != nil {
					t.Errorf("%s text timestamp %T: %v", service.name, textValue, err)
				} else if got := parsedText.UTC().Format(time.RFC3339); got != value.text {
					t.Errorf("%s text timestamp = %s, want %s", service.name, got, value.text)
				}
			}
			if rows.Next() {
				t.Errorf("%s returned more than %d compatibility rows", service.name, len(values))
			}
			if err := rows.Err(); err != nil {
				t.Errorf("read %s compatibility rows: %v", service.name, err)
			}
			if err := rows.Close(); err != nil && err != sql.ErrNoRows {
				t.Errorf("close %s compatibility rows: %v", service.name, err)
			}
		})
	}
}
