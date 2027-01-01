package store

import "testing"

func TestPrefixDatabaseObjects(t *testing.T) {
	tests := []struct {
		name  string
		query string
		want  string
	}{
		{
			name:  "schema tables and indexes",
			query: "CREATE TABLE IF NOT EXISTS api_tokens (owner_id TEXT REFERENCES owners(id)); CREATE INDEX IF NOT EXISTS idx_api_tokens_owner ON api_tokens(owner_id)",
			want:  "CREATE TABLE IF NOT EXISTS srv_api_tokens (owner_id TEXT REFERENCES srv_owners(id)); CREATE INDEX IF NOT EXISTS srv_idx_api_tokens_owner ON srv_api_tokens(owner_id)",
		},
		{
			name:  "queries and aliases",
			query: "SELECT r.key FROM rate_limits AS r JOIN ip_blocks b ON b.ip = r.key WHERE r.key = ?",
			want:  "SELECT r.key FROM srv_rate_limits AS r JOIN srv_ip_blocks b ON b.ip = r.key WHERE r.key = ?",
		},
		{
			name:  "quoted names and rename destination",
			query: "ALTER TABLE `app_secrets` RENAME TO \"app_secrets_legacy\"",
			want:  "ALTER TABLE `srv_app_secrets` RENAME TO \"srv_app_secrets_legacy\"",
		},
		{
			name:  "canonical column rename does not map column identifiers",
			query: "ALTER TABLE scheduler_tasks RENAME COLUMN task_id TO id",
			want:  "ALTER TABLE srv_scheduler_tasks RENAME COLUMN task_id TO id",
		},
		{
			name:  "pragma and table-valued pragma",
			query: "PRAGMA table_info(security_reports); SELECT name FROM pragma_table_info('app_secrets')",
			want:  "PRAGMA table_info(srv_security_reports); SELECT name FROM pragma_table_info('srv_app_secrets')",
		},
		{
			name:  "full-text content reference",
			query: "CREATE VIRTUAL TABLE IF NOT EXISTS manpages_fts USING fts5(content='manpages', content_rowid='id')",
			want:  "CREATE VIRTUAL TABLE IF NOT EXISTS srv_manpages_fts USING fts5(content='srv_manpages', content_rowid='id')",
		},
		{
			name:  "full-text maintenance control column",
			query: "INSERT INTO manpages_fts(manpages_fts) VALUES('rebuild')",
			want:  "INSERT INTO srv_manpages_fts(srv_manpages_fts) VALUES('rebuild')",
		},
		{
			name:  "full-text match control column",
			query: "SELECT m.name FROM manpages m JOIN manpages_fts ON m.id=manpages_fts.rowid WHERE manpages_fts MATCH ?",
			want:  "SELECT m.name FROM srv_manpages m JOIN srv_manpages_fts ON m.id=srv_manpages_fts.rowid WHERE srv_manpages_fts MATCH ?",
		},
		{
			name:  "upsert update clause",
			query: "INSERT INTO rate_limits (key, count) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET count=excluded.count",
			want:  "INSERT INTO srv_rate_limits (key, count) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET count=excluded.count",
		},
		{
			name:  "mysql duplicate key update clause",
			query: "INSERT INTO server_state(key,value) VALUES(?,?) ON DUPLICATE KEY UPDATE value=VALUES(value)",
			want:  "INSERT INTO srv_server_state(key,value) VALUES(?,?) ON DUPLICATE KEY UPDATE value=VALUES(value)",
		},
		{
			name:  "SQL Server bracket identifiers",
			query: "INSERT INTO [srv_server_state] ([key],[value]) VALUES (@p1,@p2)",
			want:  "INSERT INTO [srv_server_state] ([key],[value]) VALUES (@p1,@p2)",
		},
		{
			name:  "strings and comments remain untouched",
			query: "-- FROM manpages\nSELECT 'FROM manpages; owners' AS literal FROM manpages",
			want:  "-- FROM manpages\nSELECT 'FROM manpages; owners' AS literal FROM srv_manpages",
		},
		{
			name:  "already prefixed names are stable",
			query: "SELECT * FROM srv_owners JOIN srv_api_tokens ON srv_api_tokens.owner_id=srv_owners.id",
			want:  "SELECT * FROM srv_owners JOIN srv_api_tokens ON srv_api_tokens.owner_id=srv_owners.id",
		},
		{
			name:  "remote SQL metadata schema is not prefixed",
			query: "SELECT column_name FROM information_schema.columns WHERE table_name = ?",
			want:  "SELECT column_name FROM information_schema.columns WHERE table_name = ?",
		},
		{
			name:  "PostgreSQL system catalogs are not prefixed",
			query: "SELECT index_meta.indisunique FROM pg_catalog.pg_index index_meta, pg_catalog.pg_class table_class WHERE table_class.oid=index_meta.indrelid",
			want:  "SELECT index_meta.indisunique FROM pg_catalog.pg_index index_meta, pg_catalog.pg_class table_class WHERE table_class.oid=index_meta.indrelid",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := prefixDatabaseObjects(test.query); got != test.want {
				t.Fatalf("prefixDatabaseObjects() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestSplitSQLStatementsPreservesSemicolonsInsideLiteralsAndComments(t *testing.T) {
	query := "CREATE TABLE a (value TEXT DEFAULT 'one;two'); -- ; ignored\nINSERT INTO a(value) VALUES ('three;four');"
	got := splitSQLStatements(query)
	if len(got) != 2 {
		t.Fatalf("splitSQLStatements() returned %d statements, want 2: %#v", len(got), got)
	}
	if got[0] != "CREATE TABLE a (value TEXT DEFAULT 'one;two')" {
		t.Fatalf("first statement = %q", got[0])
	}
	if got[1] != "-- ; ignored\nINSERT INTO a(value) VALUES ('three;four')" {
		t.Fatalf("second statement = %q", got[1])
	}
}
