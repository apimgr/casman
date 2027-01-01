package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"modernc.org/sqlite"
)

func TestIsMySQLPrimaryTokenPartialIndex(t *testing.T) {
	if !isMySQLPrimaryTokenPartialIndex("CREATE UNIQUE INDEX idx_api_tokens_primary ON api_tokens(owner_id) WHERE kind = 'primary' AND revoked_at IS NULL") {
		t.Fatal("primary-token partial unique index was not identified")
	}
	for _, statement := range []string{
		"CREATE UNIQUE INDEX idx_other ON api_tokens(owner_id) WHERE kind = 'primary'",
		"CREATE INDEX idx_api_tokens_primary ON api_tokens(owner_id) WHERE revoked_at IS NULL",
		"CREATE UNIQUE INDEX idx_api_tokens_primary ON api_tokens(owner_id)",
	} {
		if isMySQLPrimaryTokenPartialIndex(statement) {
			t.Errorf("isMySQLPrimaryTokenPartialIndex(%q) = true, want false", statement)
		}
	}
}

func TestSeedFromSQLiteCopiesTablesIntoSharedNamespaceOnce(t *testing.T) {
	sourcePath := filepath.Join(t.TempDir(), "source.db")
	source, err := sql.Open("sqlite", sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`CREATE TABLE records (id INTEGER PRIMARY KEY, value TEXT NOT NULL, "select" TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`CREATE INDEX idx_records_value ON records(value)`); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`PRAGMA foreign_keys=ON`); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`CREATE TABLE z_parents (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`CREATE TABLE a_children (id INTEGER PRIMARY KEY, parent_id INTEGER NOT NULL REFERENCES z_parents(id))`); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`INSERT INTO z_parents(id) VALUES(7)`); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`INSERT INTO a_children(id, parent_id) VALUES(9, 7)`); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`INSERT INTO records(id, value, "select") VALUES(1, 'archived', 'quoted column')`); err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	destinationPath := filepath.Join(t.TempDir(), "remote.db")
	dsn, err := sqliteDataSource(destinationPath, true)
	if err != nil {
		t.Fatal(err)
	}
	readConn := openWithDriver(&sqlite.Driver{}, dsn, nil, true)
	writeConn := openWithDriver(&sqlite.Driver{}, dsn, nil, true)
	readConn.SetMaxOpenConns(25)
	writeConn.SetMaxOpenConns(1)
	destination := &DB{conn: writeConn, readConn: readConn, writeConn: writeConn, remote: true}
	defer func() { _ = destination.Close() }()
	appSecrets := []byte(`[{"name":"installation_secret","value":"seeded","updated_at":"2026-11-30T12:00:00Z"}]`)
	seeded, err := destination.SeedFromSQLiteWithAppSecrets(context.Background(), sourcePath, appSecrets)
	if err != nil || !seeded {
		t.Fatalf("SeedFromSQLite() = (%t, %v), want (true, nil)", seeded, err)
	}
	var value string
	if err := destination.readConn.QueryRow(`SELECT value FROM records WHERE id=1`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	if value != "archived" {
		t.Fatalf("seeded value = %q, want archived", value)
	}
	var selected string
	if err := destination.readConn.QueryRow(`SELECT "select" FROM records WHERE id=1`).Scan(&selected); err != nil {
		t.Fatal(err)
	}
	if selected != "quoted column" {
		t.Fatalf("seeded reserved-name column = %q, want quoted column", selected)
	}
	var secret string
	if err := destination.readConn.QueryRow(`SELECT value FROM app_secrets WHERE name='installation_secret'`).Scan(&secret); err != nil {
		t.Fatalf("read atomically seeded application secret: %v", err)
	}
	if secret != "seeded" {
		t.Fatalf("seeded secret = %q, want seeded", secret)
	}
	var parentID int
	if err := destination.readConn.QueryRow(`SELECT parent_id FROM a_children WHERE id=9`).Scan(&parentID); err != nil {
		t.Fatal(err)
	}
	if parentID != 7 {
		t.Fatalf("seeded foreign key = %d, want 7", parentID)
	}
	seeded, err = destination.SeedFromSQLiteWithAppSecrets(context.Background(), sourcePath, appSecrets)
	if err != nil || seeded {
		t.Fatalf("second SeedFromSQLite() = (%t, %v), want (false, nil)", seeded, err)
	}
}

func TestSQLiteSeedSelectQueryNamesAndQuotesColumns(t *testing.T) {
	got := sqliteSeedSelectQuery(`records"archive`, []string{"id", "select"})
	want := `SELECT "id","select" FROM "records""archive"`
	if got != want {
		t.Fatalf("sqliteSeedSelectQuery() = %q, want %q", got, want)
	}
}

func TestSQLiteSeedAddsMySQLPrimaryTokenOwnerColumn(t *testing.T) {
	statement := "CREATE TABLE api_tokens (id INTEGER PRIMARY KEY, owner_id TEXT NOT NULL, kind TEXT NOT NULL, revoked_at INTEGER)"
	seedDDL, _, _ := sqliteSeedTableDDL("api_tokens", statement, dialectMySQL)
	want := "primary_owner_id VARCHAR(191) GENERATED ALWAYS AS (CASE WHEN kind = 'primary' AND revoked_at IS NULL THEN owner_id ELSE NULL END) STORED"
	if !strings.Contains(seedDDL, want) {
		t.Fatalf("MySQL seed DDL = %q, want generated primary owner column", seedDDL)
	}
	if got := addMySQLPrimaryTokenOwnerColumn(seedDDL); got != seedDDL {
		t.Fatalf("adding primary owner column twice changed DDL: %q", got)
	}
	unchanged, _, _ := sqliteSeedTableDDL("records", statement, dialectMySQL)
	if strings.Contains(unchanged, "primary_owner_id") {
		t.Fatalf("unrelated MySQL seed DDL = %q, unexpectedly has primary owner column", unchanged)
	}
}

func TestMSSQLSeedMapsTimestampToDateTime2(t *testing.T) {
	statement := "CREATE TABLE server_state (updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)"
	got := rewriteSQLDialectTypes(statement, dialectMSSQL)
	if !strings.Contains(got, "updated_at DATETIME2 NOT NULL DEFAULT CURRENT_TIMESTAMP") {
		t.Fatalf("MSSQL seed DDL = %q, want DATETIME2 timestamp column", got)
	}
}

func TestSQLiteSeedMapsImplicitRowIDPrimaryKeysForRemoteDialects(t *testing.T) {
	statement := "CREATE TABLE records (id INTEGER PRIMARY KEY, value TEXT NOT NULL)"
	tests := []struct {
		dialect sqlDialect
		want    string
	}{
		{dialect: dialectPostgres, want: "id BIGSERIAL PRIMARY KEY"},
		{dialect: dialectMySQL, want: "id BIGINT PRIMARY KEY AUTO_INCREMENT"},
		{dialect: dialectMSSQL, want: "id BIGINT IDENTITY(1,1) PRIMARY KEY"},
	}
	for _, test := range tests {
		t.Run(string(test.dialect), func(t *testing.T) {
			seedDDL, autoIncrement, column := sqliteSeedTableDDL("records", statement, test.dialect)
			if !autoIncrement {
				t.Fatal("implicit SQLite rowid primary key was not marked for auto increment")
			}
			if column != "id" {
				t.Fatalf("auto-increment column = %q, want id", column)
			}
			if !strings.Contains(seedDDL, "id INTEGER PRIMARY KEY AUTOINCREMENT") {
				t.Fatalf("seed DDL = %q, want explicit SQLite auto increment", seedDDL)
			}
			if mapped := rewriteSQLDialectTypes(seedDDL, test.dialect); !strings.Contains(mapped, test.want) {
				t.Fatalf("mapped seed DDL = %q, want %q", mapped, test.want)
			}
		})
	}

	explicitStatement := "CREATE TABLE records (id INTEGER PRIMARY KEY AUTOINCREMENT, value TEXT NOT NULL)"
	for _, test := range tests {
		t.Run(string(test.dialect)+"_preserves_explicit_autoincrement", func(t *testing.T) {
			seedDDL, autoIncrement, column := sqliteSeedTableDDL("records", explicitStatement, test.dialect)
			if !autoIncrement || column != "id" || seedDDL != explicitStatement {
				t.Fatalf("explicit auto-increment seed = (%q, %t, %q), want unchanged DDL and id", seedDDL, autoIncrement, column)
			}
			if mapped := rewriteSQLDialectTypes(seedDDL, test.dialect); !strings.Contains(mapped, test.want) {
				t.Fatalf("mapped explicit seed DDL = %q, want %q", mapped, test.want)
			}
		})
	}

	localDDL, autoIncrement, column := sqliteSeedTableDDL("records", statement, dialectSQLite)
	if !autoIncrement || localDDL != statement {
		t.Fatalf("SQLite seed DDL = (%q, %t), want unchanged DDL with rowid semantics", localDDL, autoIncrement)
	}
	if column != "id" {
		t.Fatalf("SQLite auto-increment column = %q, want id", column)
	}
}

func TestSQLiteSeedMapsTableLevelRowIDPrimaryKeysForRemoteDialects(t *testing.T) {
	statements := []struct {
		name       string
		constraint string
	}{
		{name: "default ordering", constraint: "PRIMARY KEY(record_key)"},
		{name: "ascending ordering", constraint: "PRIMARY KEY(record_key ASC)"},
		{name: "descending ordering", constraint: "PRIMARY KEY(record_key DESC)"},
	}
	tests := []struct {
		dialect sqlDialect
		want    string
	}{
		{dialect: dialectPostgres, want: "record_key BIGSERIAL PRIMARY KEY"},
		{dialect: dialectMySQL, want: "record_key BIGINT PRIMARY KEY AUTO_INCREMENT"},
		{dialect: dialectMSSQL, want: "record_key BIGINT IDENTITY(1,1) PRIMARY KEY"},
	}
	for _, statement := range statements {
		for _, test := range tests {
			t.Run(statement.name+"/"+string(test.dialect), func(t *testing.T) {
				ddl := "CREATE TABLE records (record_key INTEGER, value TEXT NOT NULL, " + statement.constraint + ")"
				seedDDL, autoIncrement, column := sqliteSeedTableDDL("records", ddl, test.dialect)
				if !autoIncrement || column != "record_key" {
					t.Fatalf("table-level rowid metadata = (%t, %q), want (true, record_key)", autoIncrement, column)
				}
				if !strings.Contains(seedDDL, "record_key INTEGER PRIMARY KEY AUTOINCREMENT") || strings.Contains(seedDDL, "PRIMARY KEY(record_key") {
					t.Fatalf("table-level seed DDL = %q, want inline auto-increment key", seedDDL)
				}
				if mapped := rewriteSQLDialectTypes(seedDDL, test.dialect); !strings.Contains(mapped, test.want) {
					t.Fatalf("mapped table-level seed DDL = %q, want %q", mapped, test.want)
				}
			})
		}
	}
}

func TestSQLiteSeedRetainsQuotedTableLevelPrimaryKeyColumnSpelling(t *testing.T) {
	statement := `CREATE TABLE records ("Record_Key" INTEGER, value TEXT NOT NULL, PRIMARY KEY(record_key DESC))`
	seedDDL, autoIncrement, column := sqliteSeedTableDDL("records", statement, dialectPostgres)
	if !autoIncrement || column != "Record_Key" {
		t.Fatalf("quoted table-level rowid metadata = (%t, %q), want (true, Record_Key)", autoIncrement, column)
	}
	if !strings.Contains(seedDDL, `"Record_Key" INTEGER PRIMARY KEY AUTOINCREMENT`) {
		t.Fatalf("quoted table-level seed DDL = %q, want declared column spelling", seedDDL)
	}
	mapped := rewriteSQLDialectTypes(seedDDL, dialectPostgres)
	if !strings.Contains(mapped, `"Record_Key" BIGSERIAL PRIMARY KEY`) {
		t.Fatalf("mapped quoted seed DDL = %q, want quoted BIGSERIAL column", mapped)
	}
}

func TestSQLiteSeedPreservesFixedMaintenanceProbePrimaryKey(t *testing.T) {
	statement := "CREATE TABLE maintenance_probe (id INTEGER PRIMARY KEY CHECK (id = 1), generation INTEGER NOT NULL)"
	dialects := []sqlDialect{dialectPostgres, dialectMySQL, dialectMSSQL}
	for _, dialect := range dialects {
		t.Run(string(dialect), func(t *testing.T) {
			seedDDL, autoIncrement, column := sqliteSeedTableDDL("maintenance_probe", statement, dialect)
			if autoIncrement || column != "" || seedDDL != statement {
				t.Fatalf("fixed singleton seed = (%q, %t, %q), want unchanged non-generated primary key", seedDDL, autoIncrement, column)
			}
			mapped := rewriteSQLDialectTypes(seedDDL, dialect)
			if !strings.Contains(mapped, "CHECK (id = 1)") {
				t.Fatalf("mapped fixed singleton DDL = %q, want its CHECK constraint", mapped)
			}
			for _, generated := range []string{"AUTOINCREMENT", "AUTO_INCREMENT", "BIGSERIAL", "IDENTITY("} {
				if strings.Contains(mapped, generated) {
					t.Fatalf("mapped fixed singleton DDL = %q, unexpectedly contains %q", mapped, generated)
				}
			}
		})
	}
}

func TestSQLiteSeedDoesNotMapNonRowIDPrimaryKeys(t *testing.T) {
	statements := []string{
		"CREATE TABLE records (id BIGINT PRIMARY KEY, value TEXT)",
		"CREATE TABLE records (id TEXT, value TEXT, PRIMARY KEY(id))",
		"CREATE TABLE records (id INTEGER, value TEXT, PRIMARY KEY(id, value))",
		"CREATE TABLE records (id INTEGER PRIMARY KEY DESC, value TEXT)",
		"CREATE TABLE records (id INTEGER PRIMARY KEY, value TEXT) WITHOUT ROWID",
	}
	for _, statement := range statements {
		if got, autoIncrement, _ := sqliteSeedTableDDL("records", statement, dialectPostgres); autoIncrement || got != statement {
			t.Errorf("sqliteSeedTableDDL(%q) = (%q, %t), want unchanged without auto increment", statement, got, autoIncrement)
		}
	}
}
