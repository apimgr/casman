package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestRemoteSQLServiceIntegration(t *testing.T) {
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
			rawURL := os.Getenv(service.env)
			if rawURL == "" {
				t.Skipf("%s is not configured", service.env)
			}
			cfg := DatabaseConfig{
				Driver: service.driver,
				URL:    rawURL,
				Cache: DatabaseCacheConfig{
					Path:         filepath.Join(t.TempDir(), "cache.db"),
					SyncInterval: "1h",
					MaxAge:       "1h",
				},
			}
			pool := configuredConnectionPool(4, 2, "2m", "1m")
			connection, _, err := openRemoteSQLConnection(cfg, nil, pool)
			if err != nil {
				t.Fatalf("open %s connection: %v", service.driver, err)
			}
			defer func() { _ = connection.Close() }()
			readyContext, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			var lastError error
			for {
				pingContext, pingCancel := context.WithTimeout(readyContext, 5*time.Second)
				lastError = connection.PingContext(pingContext)
				pingCancel()
				if lastError == nil {
					break
				}
				select {
				case <-readyContext.Done():
					t.Fatalf("%s did not become ready: %v", service.driver, lastError)
				case <-time.After(time.Second):
				}
			}
			if service.driver == "mssql" {
				var defaultSchema string
				if err := connection.QueryRowContext(readyContext, `SELECT SCHEMA_NAME()`).Scan(&defaultSchema); err != nil {
					t.Fatalf("read SQL Server login default schema: %v", err)
				}
				if defaultSchema != "casman" {
					t.Fatalf("SQL Server login default schema = %q, want casman to exercise dbo metadata discovery", defaultSchema)
				}
			}
			page := samplePage("casman-sql-integration", "8", "linux")
			page.Title = "Remote SQL integration"
			sourcePath := filepath.Join(t.TempDir(), "backup.db")
			source, err := NewWithDatabaseConfig(DatabaseConfig{Driver: "sqlite", Path: sourcePath}, nil)
			if err != nil {
				t.Fatalf("initialize SQLite backup source for %s: %v", service.driver, err)
			}
			if err := source.InsertManPage(page); err != nil {
				t.Fatalf("write SQLite backup source for %s: %v", service.driver, err)
			}
			rowIDFixtures := []struct {
				table      string
				column     string
				constraint string
				seedID     int64
			}{
				{table: "archive_rowid", column: "entry_number", constraint: "PRIMARY KEY(entry_number)", seedID: 41},
				{table: "archive_rowid_asc", column: "entry_number", constraint: "PRIMARY KEY(entry_number ASC)", seedID: 43},
				{table: "archive_rowid_desc", column: "entry_number", constraint: "PRIMARY KEY(entry_number DESC)", seedID: 47},
			}
			for _, fixture := range rowIDFixtures {
				statement := fmt.Sprintf("CREATE TABLE %s (%s INTEGER, payload TEXT NOT NULL, %s)", fixture.table, fixture.column, fixture.constraint)
				if _, err := source.conn.ExecContext(readyContext, statement); err != nil {
					t.Fatalf("create SQLite %s rowid table for %s: %v", fixture.table, service.driver, err)
				}
				statement = fmt.Sprintf("INSERT INTO %s (%s, payload) VALUES (?, ?)", fixture.table, fixture.column)
				if _, err := source.conn.ExecContext(readyContext, statement, fixture.seedID, "seeded"); err != nil {
					t.Fatalf("write SQLite %s rowid fixture for %s: %v", fixture.table, service.driver, err)
				}
			}
			if service.driver == "postgres" {
				if _, err := source.conn.ExecContext(readyContext, `CREATE TABLE "MixedCaseRowID" (entry_number INTEGER PRIMARY KEY, payload TEXT NOT NULL)`); err != nil {
					t.Fatalf("create mixed-case SQLite rowid table for %s: %v", service.driver, err)
				}
				if _, err := source.conn.ExecContext(readyContext, `INSERT INTO "MixedCaseRowID" (entry_number, payload) VALUES (?, ?)`, 73, "seeded mixed case"); err != nil {
					t.Fatalf("write mixed-case SQLite rowid fixture for %s: %v", service.driver, err)
				}
				if _, err := source.conn.ExecContext(readyContext, `CREATE TABLE quoted_key_rowid ("Record_Key" INTEGER, payload TEXT NOT NULL, PRIMARY KEY(record_key DESC))`); err != nil {
					t.Fatalf("create quoted-key SQLite rowid table for %s: %v", service.driver, err)
				}
				if _, err := source.conn.ExecContext(readyContext, `INSERT INTO quoted_key_rowid ("Record_Key", payload) VALUES (?, ?)`, 79, "seeded quoted key"); err != nil {
					t.Fatalf("write quoted-key SQLite rowid fixture for %s: %v", service.driver, err)
				}
			}
			if err := source.Close(); err != nil {
				t.Fatalf("close SQLite backup source for %s: %v", service.driver, err)
			}
			dialect, err := normalizeSQLDialect(service.driver)
			if err != nil {
				t.Fatal(err)
			}
			seedTarget := &DB{conn: connection, readConn: connection, writeConn: connection, remote: true, dialect: dialect}
			appSecrets := []byte(`[{"name":"installation_secret","value":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","updated_at":"2026-12-19T00:00:00Z"}]`)
			seeded, err := seedTarget.SeedFromSQLiteWithAppSecrets(readyContext, sourcePath, appSecrets)
			if err != nil || !seeded {
				t.Fatalf("seed empty %s from SQLite backup: seeded=%t error=%v", service.driver, seeded, err)
			}
			var seededSecret string
			if err := connection.QueryRowContext(readyContext, `SELECT value FROM app_secrets WHERE name=?`, "installation_secret").Scan(&seededSecret); err != nil {
				t.Fatalf("read seeded %s application secret: %v", service.driver, err)
			}
			if seededSecret != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" {
				t.Fatalf("%s seeded application secret = %q", service.driver, seededSecret)
			}
			var seededTitle string
			if err := connection.QueryRowContext(readyContext, `SELECT title FROM manpages WHERE name=? AND section=? AND platform=? AND language=?`, page.Name, page.Section, page.Platform, page.Language).Scan(&seededTitle); err != nil {
				t.Fatalf("read raw seeded %s page: %v", service.driver, err)
			}
			if seededTitle != page.Title {
				t.Fatalf("raw seeded %s title = %q, want %q", service.driver, seededTitle, page.Title)
			}
			for _, fixture := range rowIDFixtures {
				table := quoteOwnerResourceIdentifier(databaseObjectName(fixture.table, true), dialect)
				column := quoteOwnerResourceIdentifier(fixture.column, dialect)
				statement := fmt.Sprintf("INSERT INTO %s (payload) VALUES (?)", table)
				if _, err := connection.ExecContext(readyContext, statement, "generated"); err != nil {
					t.Fatalf("insert generated %s %s rowid after seeding: %v", service.driver, fixture.table, err)
				}
				statement = fmt.Sprintf("SELECT %s FROM %s WHERE payload=?", column, table)
				var generatedID int64
				if err := connection.QueryRowContext(readyContext, statement, "generated").Scan(&generatedID); err != nil {
					t.Fatalf("read generated %s %s rowid after seeding: %v", service.driver, fixture.table, err)
				}
				if generatedID <= fixture.seedID {
					t.Fatalf("generated %s %s rowid = %d, want a value above seeded rowid %d", service.driver, fixture.table, generatedID, fixture.seedID)
				}
			}
			if service.driver == "postgres" {
				mixedCaseTable := quoteOwnerResourceIdentifier(databaseObjectName("MixedCaseRowID", true), dialect)
				generatedInsert := `INSERT INTO ` + mixedCaseTable + ` (payload) VALUES (?)`
				if _, err := connection.ExecContext(readyContext, generatedInsert, "generated mixed case"); err != nil {
					t.Fatalf("insert generated %s mixed-case rowid after seeding: %v", service.driver, err)
				}
				var generatedMixedCaseID int64
				if err := connection.QueryRowContext(readyContext, `SELECT entry_number FROM `+mixedCaseTable+` WHERE payload=?`, "generated mixed case").Scan(&generatedMixedCaseID); err != nil {
					t.Fatalf("read generated %s mixed-case rowid after seeding: %v", service.driver, err)
				}
				if generatedMixedCaseID <= 73 {
					t.Fatalf("generated %s mixed-case rowid = %d, want a value above seeded rowid 73", service.driver, generatedMixedCaseID)
				}
				quotedKeyTable := quoteOwnerResourceIdentifier(databaseObjectName("quoted_key_rowid", true), dialect)
				quotedKeyColumn := quoteOwnerResourceIdentifier("Record_Key", dialect)
				generatedInsert = `INSERT INTO ` + quotedKeyTable + ` (payload) VALUES (?)`
				if _, err := connection.ExecContext(readyContext, generatedInsert, "generated quoted key"); err != nil {
					t.Fatalf("insert generated %s quoted-key rowid after seeding: %v", service.driver, err)
				}
				var generatedQuotedKeyID int64
				statement := `SELECT ` + quotedKeyColumn + ` FROM ` + quotedKeyTable + ` WHERE payload=?`
				if err := connection.QueryRowContext(readyContext, statement, "generated quoted key").Scan(&generatedQuotedKeyID); err != nil {
					t.Fatalf("read generated %s quoted-key rowid after seeding: %v", service.driver, err)
				}
				if generatedQuotedKeyID <= 79 {
					t.Fatalf("generated %s quoted-key rowid = %d, want a value above seeded rowid 79", service.driver, generatedQuotedKeyID)
				}
			}
			if err := connection.Close(); err != nil {
				t.Fatalf("close %s seed connection: %v", service.driver, err)
			}

			db, err := NewWithDatabaseConfig(cfg, nil)
			if err != nil {
				t.Fatalf("initialize %s schema and mirror: %v", service.driver, err)
			}
			defer func() {
				if err := db.Close(); err != nil {
					t.Errorf("close %s database: %v", service.driver, err)
				}
			}()
			if err := db.PingContext(readyContext); err != nil {
				t.Fatalf("ping %s database: %v", service.driver, err)
			}
			var directTitle string
			if err := db.readConn.QueryRowContext(readyContext, `SELECT title FROM manpages WHERE name=? AND section=? AND platform=? AND language=?`, page.Name, page.Section, page.Platform, page.Language).Scan(&directTitle); err != nil {
				t.Fatalf("read directly seeded %s page after startup: %v", service.driver, err)
			}
			var mirrorCount int
			if err := db.cache.readConn.QueryRowContext(readyContext, `SELECT COUNT(*) FROM manpages WHERE name=? AND section=? AND platform=? AND language=?`, page.Name, page.Section, page.Platform, page.Language).Scan(&mirrorCount); err != nil {
				t.Fatalf("count seeded %s mirror page: %v", service.driver, err)
			}
			loaded, err := db.GetManPage("linux", "8", "casman-sql-integration")
			if err != nil {
				t.Fatalf("read seeded page through %s: %v", service.driver, err)
			}
			if loaded == nil || loaded.Title != page.Title {
				t.Fatalf("%s seeded page = (%+v), direct=%q mirror_count=%d offline=%t schema_degraded=%t, want title %q", service.driver, loaded, directTitle, mirrorCount, db.RemoteOffline(), db.SchemaDegraded(), page.Title)
			}
			page.Title = "Remote SQL integration updated"
			page.UpdatedAt = page.UpdatedAt.Add(time.Second)
			if err := db.InsertManPage(page); err != nil {
				t.Fatalf("upsert through %s: %v", service.driver, err)
			}
			loaded, err = db.GetManPage("linux", "8", "casman-sql-integration")
			if err != nil {
				t.Fatalf("read through %s: %v", service.driver, err)
			}
			if loaded == nil || loaded.Title != page.Title {
				var remoteTitle, mirrorTitle sql.NullString
				remoteErr := db.readConn.QueryRowContext(readyContext, `SELECT title FROM manpages WHERE name=? AND section=? AND platform=? AND language=?`, page.Name, page.Section, page.Platform, page.Language).Scan(&remoteTitle)
				mirrorErr := db.cache.readConn.QueryRowContext(readyContext, `SELECT title FROM manpages WHERE name=? AND section=? AND platform=? AND language=?`, page.Name, page.Section, page.Platform, page.Language).Scan(&mirrorTitle)
				t.Fatalf("%s read returned (%+v), want updated title %q; remote=%q (err=%v), mirror=%q (err=%v), offline=%t", service.driver, loaded, page.Title, remoteTitle.String, remoteErr, mirrorTitle.String, mirrorErr, db.RemoteOffline())
			}
			results, total, err := db.Search("updated", "8", "linux", 1, 10)
			if err != nil {
				t.Fatalf("search through %s: %v", service.driver, err)
			}
			if total != 1 || len(results) != 1 || results[0].Name != page.Name {
				var directSearchCount int
				if err := db.readConn.QueryRowContext(readyContext, `SELECT COUNT(*) FROM manpages WHERE LOWER(COALESCE(title, '')) LIKE '%updated%' AND section='8' AND platform='linux'`).Scan(&directSearchCount); err != nil {
					t.Fatalf("%s direct search diagnostic failed: %v", service.driver, err)
				}
				t.Fatalf("%s search returned total=%d results=%+v, direct_title=%q direct_search_count=%d, want the inserted page", service.driver, total, results, directTitle, directSearchCount)
			}
			if service.driver == "mysql" {
				now := time.Now().UTC().Unix()
				ownerID := fmt.Sprintf("sql-integration-owner-%d", time.Now().UnixNano())
				owner := TokenOwner{ID: ownerID, CreatedAt: now, Token: APIToken{ID: ownerID + "-primary", Hash: ownerID + "-hash", Prefix: "own_integration", Last4: "tion", Encrypted: "ciphertext", CreatedAt: now}}
				if err := db.CreateTokenOwner(owner); err != nil {
					t.Fatalf("create MySQL token owner: %v", err)
				}
				insertPrimary := func(id string) error {
					return db.Write(readyContext, func(tx *sql.Tx) error {
						_, err := tx.Exec(`INSERT INTO api_tokens (id, owner_id, kind, scope, token_hash, token_prefix, token_last4, token_enc, created_at) VALUES (?, ?, 'primary', 'global', ?, 'own_integration', 'tion', 'ciphertext', ?)`, id, ownerID, id+"-hash", now)
						return err
					})
				}
				if err := insertPrimary(ownerID + "-duplicate"); err == nil {
					t.Fatal("MySQL accepted a second active primary token for one owner")
				}
				if err := db.Write(readyContext, func(tx *sql.Tx) error {
					_, err := tx.Exec(`UPDATE api_tokens SET revoked_at=? WHERE id=?`, now, owner.Token.ID)
					return err
				}); err != nil {
					t.Fatalf("revoke MySQL primary token: %v", err)
				}
				if err := insertPrimary(ownerID + "-replacement"); err != nil {
					t.Fatalf("insert replacement MySQL primary token after revocation: %v", err)
				}
			}
			if service.driver == "mssql" {
				var writers sync.WaitGroup
				errors := make(chan error, 16)
				for index := 0; index < cap(errors); index++ {
					writers.Add(1)
					go func(index int) {
						defer writers.Done()
						concurrentPage := *page
						concurrentPage.Title = fmt.Sprintf("Concurrent SQL Server writer %d", index)
						errors <- db.InsertManPage(&concurrentPage)
					}(index)
				}
				writers.Wait()
				close(errors)
				for err := range errors {
					if err != nil {
						t.Errorf("concurrent SQL Server page upsert: %v", err)
					}
				}
			}
		})
	}
}
