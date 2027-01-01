package store

import (
	"database/sql/driver"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/microsoft/go-mssqldb"
)

func TestNormalizeSQLDialect(t *testing.T) {
	tests := []struct {
		input string
		want  sqlDialect
		bad   bool
	}{
		{input: "sqlite3", want: dialectSQLite},
		{input: "turso", want: dialectLibSQL},
		{input: " PostgreSQL ", want: dialectPostgres},
		{input: "mariadb", want: dialectMySQL},
		{input: "mssql", want: dialectMSSQL},
		{input: "mongo", bad: true},
	}
	for _, test := range tests {
		got, err := normalizeSQLDialect(test.input)
		if test.bad {
			if err == nil {
				t.Errorf("normalizeSQLDialect(%q) unexpectedly succeeded", test.input)
			}
			continue
		}
		if err != nil || got != test.want {
			t.Errorf("normalizeSQLDialect(%q) = %q, %v; want %q", test.input, got, err, test.want)
		}
	}
}

func TestRebindSQLPlaceholdersPreservesQuotedText(t *testing.T) {
	tests := []struct {
		name    string
		dialect sqlDialect
		query   string
		want    string
	}{
		{
			name:    "postgres",
			dialect: dialectPostgres,
			query:   "SELECT '?' AS literal, value FROM sample WHERE left = ? AND right = ? -- ? stays a comment\n",
			want:    "SELECT '?' AS literal, value FROM sample WHERE left = $1 AND right = $2 -- ? stays a comment\n",
		},
		{
			name:    "mssql",
			dialect: dialectMSSQL,
			query:   "SELECT `?` FROM sample WHERE value = ?",
			want:    "SELECT `?` FROM sample WHERE value = @p1",
		},
		{
			name:    "sqlite unchanged",
			dialect: dialectSQLite,
			query:   "SELECT * FROM sample WHERE value = ?",
			want:    "SELECT * FROM sample WHERE value = ?",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := rebindSQLPlaceholders(test.query, test.dialect); got != test.want {
				t.Errorf("rebindSQLPlaceholders() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRewriteIdempotentDDL(t *testing.T) {
	tests := []struct {
		name    string
		dialect sqlDialect
		query   string
		want    string
	}{
		{
			name:    "sqlite keeps native add column",
			dialect: dialectSQLite,
			query:   "ALTER TABLE example ADD COLUMN value TEXT",
			want:    "ALTER TABLE example ADD COLUMN value TEXT",
		},
		{
			name:    "postgres add column guard",
			dialect: dialectPostgres,
			query:   "ALTER TABLE example ADD COLUMN value TEXT NOT NULL DEFAULT ''",
			want:    "ALTER TABLE example ADD COLUMN IF NOT EXISTS value TEXT NOT NULL DEFAULT ''",
		},
		{
			name:    "postgres guard remains idempotent",
			dialect: dialectPostgres,
			query:   "ALTER TABLE example ADD COLUMN IF NOT EXISTS value TEXT",
			want:    "ALTER TABLE example ADD COLUMN IF NOT EXISTS value TEXT",
		},
		{
			name:    "mysql removes unsupported index guard",
			dialect: dialectMySQL,
			query:   "CREATE INDEX IF NOT EXISTS idx_example_value ON example(value)",
			want:    "CREATE INDEX idx_example_value ON example(value)",
		},
		{
			name:    "mssql table guard and schema",
			dialect: dialectMSSQL,
			query:   "CREATE TABLE IF NOT EXISTS srv_example (id INTEGER PRIMARY KEY)",
			want:    "IF OBJECT_ID(N'[dbo].[srv_example]', N'U') IS NULL CREATE TABLE [dbo].[srv_example] (id INTEGER PRIMARY KEY)",
		},
		{
			name:    "mssql index guard and schema",
			dialect: dialectMSSQL,
			query:   "CREATE INDEX IF NOT EXISTS srv_idx_example ON srv_example(value)",
			want:    "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'srv_idx_example' AND object_id = OBJECT_ID(N'[dbo].[srv_example]')) CREATE INDEX srv_idx_example ON [dbo].[srv_example](value)",
		},
		{
			name:    "mssql add column guard",
			dialect: dialectMSSQL,
			query:   "ALTER TABLE srv_example ADD COLUMN value TEXT NOT NULL DEFAULT ''",
			want:    "IF COL_LENGTH(N'[dbo].[srv_example]', N'value') IS NULL ALTER TABLE [dbo].[srv_example] ADD value TEXT NOT NULL DEFAULT ''",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := rewriteIdempotentDDL(test.query, test.dialect)
			if err != nil {
				t.Fatalf("rewriteIdempotentDDL() error = %v", err)
			}
			if got != test.want {
				t.Errorf("rewriteIdempotentDDL() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRewriteMySQLPartialIndexPreservesUniqueInvariant(t *testing.T) {
	query := "CREATE UNIQUE INDEX idx_api_tokens_primary ON api_tokens(owner_id) WHERE kind = 'primary' AND revoked_at IS NULL"
	if got := rewriteMySQLPartialIndex(query); got != query {
		t.Fatalf("rewriteMySQLPartialIndex() = %q, want unique partial index unchanged", got)
	}
	query = "CREATE INDEX idx_api_tokens_active ON api_tokens(revoked_at) WHERE revoked_at IS NULL"
	want := "CREATE INDEX idx_api_tokens_active ON api_tokens(revoked_at)"
	if got := rewriteMySQLPartialIndex(query); got != want {
		t.Fatalf("rewriteMySQLPartialIndex() = %q, want %q", got, want)
	}
}

func TestRewriteIdempotentDDLLeavesSQLLiteralsUntouched(t *testing.T) {
	query := `ALTER TABLE "srv_example" ADD COLUMN note TEXT DEFAULT 'ADD COLUMN value TEXT'`
	got, err := rewriteIdempotentDDL(query, dialectPostgres)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(got, "IF NOT EXISTS") != 1 || !strings.Contains(got, "DEFAULT 'ADD COLUMN value TEXT'") {
		t.Errorf("rewrite changed literal or missed column guard: %q", got)
	}
}

func TestRewriteSQLDialectTypesAndTimestampFunctions(t *testing.T) {
	query := `CREATE TABLE example (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), count INTEGER NOT NULL)`
	tests := []struct {
		name    string
		dialect sqlDialect
		want    string
	}{
		{
			name:    "postgres",
			dialect: dialectPostgres,
			want:    `CREATE TABLE example (id BIGSERIAL PRIMARY KEY , created_at BIGINT NOT NULL DEFAULT (EXTRACT(EPOCH FROM NOW())::BIGINT), count BIGINT NOT NULL)`,
		},
		{
			name:    "mysql",
			dialect: dialectMySQL,
			want:    `CREATE TABLE example (id BIGINT PRIMARY KEY AUTO_INCREMENT, created_at BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP()), count BIGINT NOT NULL)`,
		},
		{
			name:    "mssql",
			dialect: dialectMSSQL,
			want:    `CREATE TABLE example (id BIGINT IDENTITY(1,1) PRIMARY KEY , created_at BIGINT NOT NULL DEFAULT (DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME())), count BIGINT NOT NULL)`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := rewriteSQLDialectTypes(query, test.dialect)
			got = rewriteSQLDialectFunctions(got, test.dialect)
			if got != test.want {
				t.Errorf("dialect rewrite = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRewriteSQLDialectTypesForAddedColumns(t *testing.T) {
	tests := []struct {
		name    string
		dialect sqlDialect
		query   string
		want    string
	}{
		{name: "postgres integer", dialect: dialectPostgres, query: "ALTER TABLE rate_limits ADD COLUMN prev_count INTEGER NOT NULL DEFAULT 0", want: "ALTER TABLE rate_limits ADD COLUMN prev_count BIGINT NOT NULL DEFAULT 0"},
		{name: "mysql integer", dialect: dialectMySQL, query: "ALTER TABLE rate_limits ADD COLUMN prev_count INTEGER NOT NULL DEFAULT 0", want: "ALTER TABLE rate_limits ADD COLUMN prev_count BIGINT NOT NULL DEFAULT 0"},
		{name: "mssql text", dialect: dialectMSSQL, query: "ALTER TABLE api_tokens ADD COLUMN scope TEXT NOT NULL DEFAULT 'read-write'", want: "ALTER TABLE api_tokens ADD COLUMN scope NVARCHAR(MAX) NOT NULL DEFAULT 'read-write'"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := rewriteSQLDialectTypes(test.query, test.dialect); got != test.want {
				t.Errorf("rewriteSQLDialectTypes() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRewriteMSSQLLimit(t *testing.T) {
	tests := []struct {
		name  string
		query string
		want  string
	}{
		{name: "limit and offset", query: "SELECT id FROM items WHERE owner = ? ORDER BY id LIMIT ? OFFSET ?", want: "SELECT id FROM items WHERE owner = ? ORDER BY id OFFSET ? ROWS FETCH NEXT ? ROWS ONLY"},
		{name: "limit without order", query: "SELECT id FROM items LIMIT 25", want: "SELECT id FROM items ORDER BY (SELECT NULL) OFFSET 0 ROWS FETCH NEXT 25 ROWS ONLY"},
		{name: "limit one", query: "SELECT id FROM items WHERE id = ? LIMIT 1", want: "SELECT id FROM items WHERE id = ? ORDER BY (SELECT NULL) OFFSET 0 ROWS FETCH NEXT 1 ROWS ONLY"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := rewriteMSSQLLimit(test.query); got != test.want {
				t.Errorf("rewriteMSSQLLimit() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestReorderMSSQLLimitArgs(t *testing.T) {
	args := []driver.NamedValue{{Ordinal: 1, Value: "owner"}, {Ordinal: 2, Value: int64(25)}, {Ordinal: 3, Value: int64(50)}}
	got := reorderMSSQLLimitArgs("SELECT id FROM items WHERE owner = ? ORDER BY id LIMIT ? OFFSET ?", args)
	want := []driver.NamedValue{{Ordinal: 1, Value: "owner"}, {Ordinal: 2, Value: int64(50)}, {Ordinal: 3, Value: int64(25)}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("reorderMSSQLLimitArgs() = %#v, want %#v", got, want)
	}
}

func TestQuoteReservedKeyIdentifier(t *testing.T) {
	tests := []struct {
		dialect sqlDialect
		query   string
		want    string
	}{
		{dialect: dialectMySQL, query: "CREATE TABLE rate_limits (key TEXT PRIMARY KEY, count INTEGER)", want: "CREATE TABLE rate_limits (`key` TEXT PRIMARY KEY, count INTEGER)"},
		{dialect: dialectMySQL, query: "INSERT INTO rate_limits(key) VALUES(?) ON DUPLICATE KEY UPDATE count=VALUES(count)", want: "INSERT INTO rate_limits(`key`) VALUES(?) ON DUPLICATE KEY UPDATE count=VALUES(count)"},
		{dialect: dialectMSSQL, query: "SELECT key FROM rate_limits WHERE key = ?", want: "SELECT [key] FROM rate_limits WHERE [key] = ?"},
		{dialect: dialectMSSQL, query: "INSERT INTO [srv_server_state] ([key],[value]) VALUES (@p1,@p2)", want: "INSERT INTO [srv_server_state] ([key],[value]) VALUES (@p1,@p2)"},
	}
	for _, test := range tests {
		if got := quoteReservedKeyIdentifier(test.query, test.dialect); got != test.want {
			t.Errorf("quoteReservedKeyIdentifier(%q) = %q, want %q", test.query, got, test.want)
		}
	}
}

func TestRewriteRemoteBinaryAndTimestampTypes(t *testing.T) {
	tests := []struct {
		dialect sqlDialect
		query   string
		want    string
	}{
		{dialect: dialectPostgres, query: "CREATE TABLE files (payload BLOB, created DATETIME)", want: "CREATE TABLE files (payload BYTEA, created TIMESTAMP)"},
		{dialect: dialectMSSQL, query: "CREATE TABLE files (payload BLOB)", want: "CREATE TABLE files (payload VARBINARY(MAX))"},
	}
	for _, test := range tests {
		if got := rewriteSQLDialectTypes(test.query, test.dialect); got != test.want {
			t.Errorf("rewriteSQLDialectTypes(%q) = %q, want %q", test.query, got, test.want)
		}
	}
}

func TestRewriteIndexedTextColumns(t *testing.T) {
	query := "CREATE TABLE rate_limits (key TEXT PRIMARY KEY, value TEXT);"
	if got, want := rewriteSQLDialectTypes(query, dialectMySQL), "CREATE TABLE rate_limits (key VARCHAR(191) PRIMARY KEY, value TEXT);"; got != want {
		t.Errorf("MySQL indexed text rewrite = %q, want %q", got, want)
	}
	query = "CREATE TABLE audit_log (category TEXT NOT NULL, details TEXT);"
	if got, want := rewriteSQLDialectTypes(query, dialectMSSQL), "CREATE TABLE audit_log (category NVARCHAR(450) NOT NULL, details NVARCHAR(MAX));"; got != want {
		t.Errorf("MSSQL indexed text rewrite = %q, want %q", got, want)
	}
	query = "CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value TEXT, updated_at TEXT); CREATE TABLE IF NOT EXISTS security_reports (tracking_id TEXT PRIMARY KEY, status TEXT, created_at TEXT, body TEXT); CREATE INDEX IF NOT EXISTS idx_security_reports_status ON security_reports(status,created_at);"
	if got, want := rewriteSQLDialectTypes(query, dialectMySQL), "CREATE TABLE IF NOT EXISTS app_secrets (name VARCHAR(191) PRIMARY KEY, value TEXT, updated_at TEXT); CREATE TABLE IF NOT EXISTS security_reports (tracking_id VARCHAR(191) PRIMARY KEY, status VARCHAR(191), created_at VARCHAR(191), body TEXT); CREATE INDEX IF NOT EXISTS idx_security_reports_status ON security_reports(status,created_at);"; got != want {
		t.Errorf("MySQL indexed text rewrite for multi-statement schema = %q, want %q", got, want)
	}
	if got, want := rewriteSQLDialectTypes(query, dialectMSSQL), "CREATE TABLE IF NOT EXISTS app_secrets (name NVARCHAR(450) PRIMARY KEY, value NVARCHAR(MAX), updated_at NVARCHAR(MAX)); CREATE TABLE IF NOT EXISTS security_reports (tracking_id NVARCHAR(450) PRIMARY KEY, status NVARCHAR(450), created_at NVARCHAR(450), body NVARCHAR(MAX)); CREATE INDEX IF NOT EXISTS idx_security_reports_status ON security_reports(status,created_at);"; got != want {
		t.Errorf("MSSQL indexed text rewrite for multi-statement schema = %q, want %q", got, want)
	}
}

func TestRewriteSQLUpsertToMySQLSyntax(t *testing.T) {
	tests := []struct {
		name  string
		query string
		want  string
	}{
		{
			name:  "update conflict",
			query: "INSERT INTO rate_limits(key,count) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET count=excluded.count, prev_count=excluded.prev_count",
			want:  "INSERT INTO rate_limits(key,count) VALUES(?,?) ON DUPLICATE KEY UPDATE count=VALUES(count), prev_count=VALUES(prev_count)",
		},
		{
			name:  "ignore conflict",
			query: "INSERT INTO app_secrets(name,value) VALUES(?,?) ON CONFLICT(name) DO NOTHING",
			want:  "INSERT IGNORE INTO app_secrets(name,value) VALUES(?,?)",
		},
		{
			name:  "SQLite ignore form",
			query: "INSERT OR IGNORE INTO manpages(name) VALUES(?)",
			want:  "INSERT IGNORE INTO manpages(name) VALUES(?)",
		},
		{
			name:  "PostgreSQL ignore form",
			query: "INSERT OR IGNORE INTO manpages(name) VALUES(?); -- retain comment",
			want:  "INSERT INTO manpages(name) VALUES(?) ON CONFLICT DO NOTHING; -- retain comment",
		},
		{
			name:  "MSSQL update conflict",
			query: "INSERT INTO rate_limits(key,count) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET count=excluded.count, prev_count=excluded.prev_count",
			want:  "MERGE INTO rate_limits WITH (HOLDLOCK) AS target USING (VALUES (?,?)) AS source (key,count) ON target.key = source.key WHEN MATCHED THEN UPDATE SET count=source.count, prev_count=source.prev_count WHEN NOT MATCHED THEN INSERT (key,count) VALUES (source.key, source.count);",
		},
		{
			name:  "MSSQL ignore conflict",
			query: "INSERT INTO app_secrets(name,value) VALUES(?,?) ON CONFLICT(name) DO NOTHING",
			want:  "MERGE INTO app_secrets WITH (HOLDLOCK) AS target USING (VALUES (?,?)) AS source (name,value) ON target.name = source.name WHEN NOT MATCHED THEN INSERT (name,value) VALUES (source.name, source.value);",
		},
		{
			name:  "MSSQL target reference",
			query: "INSERT INTO ip_blocks(ip, offense_count) VALUES(?,?) ON CONFLICT(ip) DO UPDATE SET offense_count=ip_blocks.offense_count+1",
			want:  "MERGE INTO ip_blocks WITH (HOLDLOCK) AS target USING (VALUES (?,?)) AS source (ip, offense_count) ON target.ip = source.ip WHEN MATCHED THEN UPDATE SET offense_count=target.offense_count+1 WHEN NOT MATCHED THEN INSERT (ip, offense_count) VALUES (source.ip, source.offense_count);",
		},
		{
			name:  "MSSQL catalog ignore",
			query: "INSERT OR IGNORE INTO srv_manpages(name,section,platform,language,title) VALUES(?,?,?,?,?),(?,?,?,?,?)",
			want:  "MERGE INTO srv_manpages WITH (HOLDLOCK) AS target USING (VALUES (?,?,?,?,?),(?,?,?,?,?)) AS source (name,section,platform,language,title) ON target.name = source.name AND target.section = source.section AND target.platform = source.platform AND target.language = source.language WHEN NOT MATCHED THEN INSERT (name,section,platform,language,title) VALUES (source.name, source.section, source.platform, source.language, source.title);",
		},
		{
			name:  "MSSQL singleton ignore",
			query: "INSERT OR IGNORE INTO srv_maintenance_probe (id, generation) VALUES (1, 0)",
			want:  "MERGE INTO srv_maintenance_probe WITH (HOLDLOCK) AS target USING (VALUES (1, 0)) AS source (id, generation) ON target.id = source.id WHEN NOT MATCHED THEN INSERT (id, generation) VALUES (source.id, source.generation);",
		},
		{
			name:  "other dialect stays unchanged",
			query: "INSERT INTO sample(id) VALUES(?) ON CONFLICT(id) DO NOTHING",
			want:  "INSERT INTO sample(id) VALUES(?) ON CONFLICT(id) DO NOTHING",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dialect := dialectMySQL
			if test.name == "other dialect stays unchanged" || test.name == "PostgreSQL ignore form" {
				dialect = dialectPostgres
			} else if strings.HasPrefix(test.name, "MSSQL") {
				dialect = dialectMSSQL
			}
			if got := rewriteSQLUpsert(test.query, dialect); got != test.want {
				t.Errorf("rewriteSQLUpsert() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestIdempotentSchemaErrorsUseDriverCodesAndStatementShape(t *testing.T) {
	tests := []struct {
		name    string
		dialect sqlDialect
		query   string
		err     error
		want    bool
	}{
		{name: "sqlite duplicate column", dialect: dialectSQLite, query: "ALTER TABLE example ADD COLUMN value TEXT", err: errors.New("duplicate column name: value"), want: true},
		{name: "libsql duplicate column", dialect: dialectLibSQL, query: "ALTER TABLE example ADD COLUMN value TEXT", err: errors.New("duplicate column name: value"), want: true},
		{name: "postgres duplicate column code", dialect: dialectPostgres, query: "ALTER TABLE example ADD COLUMN value TEXT", err: &pgconn.PgError{Code: "42701"}, want: true},
		{name: "mysql duplicate column code", dialect: dialectMySQL, query: "ALTER TABLE example ADD COLUMN value TEXT", err: &mysql.MySQLError{Number: 1060}, want: true},
		{name: "mssql duplicate column code", dialect: dialectMSSQL, query: "ALTER TABLE example ADD COLUMN value TEXT", err: mssql.Error{Number: 2705}, want: true},
		{name: "wrong code", dialect: dialectMySQL, query: "ALTER TABLE example ADD COLUMN value TEXT", err: &mysql.MySQLError{Number: 1061}},
		{name: "same code outside add column", dialect: dialectMySQL, query: "INSERT INTO example (value) VALUES (?)", err: &mysql.MySQLError{Number: 1060}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := isIdempotentSchemaError(test.query, test.err, test.dialect); got != test.want {
				t.Errorf("isIdempotentSchemaError() = %v, want %v", got, test.want)
			}
		})
	}
}
