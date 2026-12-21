package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/server/model"
)

func newTestDB(t *testing.T) *DB {
	t.Helper()
	dir := t.TempDir()
	db, err := New(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestSeparateSchemaIndexesDefersIndexesAndPreservesOrder(t *testing.T) {
	tableSchema, indexes := SeparateSchemaIndexes("CREATE TABLE a (id INTEGER PRIMARY KEY);\nCREATE INDEX idx_a_id ON a(id);\nCREATE TABLE b (id INTEGER PRIMARY KEY);\nCREATE UNIQUE INDEX idx_b_id ON b(id);")
	if strings.Contains(tableSchema, "CREATE INDEX") || strings.Contains(tableSchema, "CREATE UNIQUE INDEX") {
		t.Fatalf("table phase still contains an index: %s", tableSchema)
	}
	if !strings.Contains(tableSchema, "CREATE TABLE a") || !strings.Contains(tableSchema, "CREATE TABLE b") {
		t.Fatalf("table phase lost table statements: %s", tableSchema)
	}
	want := []string{"CREATE INDEX idx_a_id ON a(id);", "CREATE UNIQUE INDEX idx_b_id ON b(id);"}
	if len(indexes) != len(want) {
		t.Fatalf("deferred indexes = %#v, want %#v", indexes, want)
	}
	for i := range want {
		if indexes[i] != want[i] {
			t.Errorf("deferred index %d = %q, want %q", i, indexes[i], want[i])
		}
	}
}

func samplePage(name, section, platform string) *model.ManPage {
	return &model.ManPage{
		Name:            name,
		Section:         section,
		Title:           name + " - list directory contents",
		Platform:        platform,
		SourceFormat:    "groff",
		SourceRaw:       ".TH " + name,
		ContentHTML:     "<p>" + name + " content</p>",
		ContentText:     name + " content",
		ContentMarkdown: "# " + name,
		Synopsis:        name + " [OPTIONS]",
		Description:     "Lists directory contents for " + name,
		SearchText:      name + " list directory contents",
		SeeAlso: []model.SeeAlsoEntry{
			{Name: "cd", Section: "1"},
			{Name: "pwd"},
		},
	}
}

func TestNewCreatesSchema(t *testing.T) {
	db := newTestDB(t)
	if db.conn == nil {
		t.Fatal("conn is nil")
	}
	for _, table := range []string{"config", "config_meta"} {
		var count int
		if err := db.conn.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&count); err != nil {
			t.Fatalf("check %s table: %v", table, err)
		}
		if count != 0 {
			t.Errorf("fresh schema created legacy %s table", table)
		}
	}
}

func TestTokenViewNonceIsOneUseAndExpires(t *testing.T) {
	db := newTestDB(t)
	now := time.Now().UTC()
	if err := db.ConsumeTokenViewNonce(context.Background(), "nonce-1", now.Add(time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := db.ConsumeTokenViewNonce(context.Background(), "nonce-1", now.Add(time.Minute).Unix()); err == nil {
		t.Fatal("reused token view nonce was accepted")
	}
	if err := db.CleanupTokenViewNonces(context.Background(), now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := db.ConsumeTokenViewNonce(context.Background(), "nonce-1", now.Add(3*time.Minute).Unix()); err != nil {
		t.Fatalf("expired token view nonce was not removed: %v", err)
	}
	if err := db.ConsumeTokenViewNonce(context.Background(), "expired", now.Add(-time.Second).Unix()); err == nil {
		t.Fatal("expired token view nonce was accepted")
	}
}

func TestInitSchemaPreservesLegacyConfigTablesWithoutUsingThem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-config.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	legacySchema := `
		CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL, type TEXT NOT NULL, updated_at INTEGER NOT NULL);
		CREATE INDEX idx_config_key_prefix ON config(key);
		CREATE TABLE config_meta (id INTEGER PRIMARY KEY, version INTEGER NOT NULL, updated_at INTEGER NOT NULL);
		INSERT INTO config(key,value,type,updated_at) VALUES('legacy.key','legacy-value','string',123);
		INSERT INTO config_meta(id,version,updated_at) VALUES(1,7,456);`
	if _, err := legacy.Exec(legacySchema); err != nil {
		_ = legacy.Close()
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := New(path)
	if err != nil {
		t.Fatalf("open database with legacy configuration tables: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	var value string
	var version, timestamp int64
	if err := db.conn.QueryRow("SELECT value FROM config WHERE key='legacy.key'").Scan(&value); err != nil || value != "legacy-value" {
		t.Fatalf("legacy config value = %q, %v", value, err)
	}
	if err := db.conn.QueryRow("SELECT version, updated_at FROM config_meta WHERE id=1").Scan(&version, &timestamp); err != nil || version != 7 || timestamp != 456 {
		t.Fatalf("legacy config metadata = (%d, %d), %v; want (7, 456)", version, timestamp, err)
	}
	var indexCount int
	if err := db.conn.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_config_key_prefix' AND tbl_name='config'").Scan(&indexCount); err != nil || indexCount != 1 {
		t.Fatalf("legacy config index count = %d, %v; want 1", indexCount, err)
	}

	t.Setenv("SOURCE_DATE_EPOCH", "0")
	if err := db.CompactCatalog(); err != nil {
		t.Fatalf("CompactCatalog with legacy config tables: %v", err)
	}
	if err := db.conn.QueryRow("SELECT version, updated_at FROM config_meta WHERE id=1").Scan(&version, &timestamp); err != nil || version != 7 || timestamp != 456 {
		t.Fatalf("legacy config metadata after compaction = (%d, %d), %v; want (7, 456)", version, timestamp, err)
	}
}

func TestCriticalDatabaseWriteEntersMaintenanceAndRecovers(t *testing.T) {
	db := newTestDB(t)
	db.selfHealingInterval = 10 * time.Millisecond
	var before int
	if err := db.QueryRow("SELECT generation FROM maintenance_probe WHERE id=1").Scan(&before); err != nil {
		t.Fatalf("read initial write probe: %v", err)
	}
	err := db.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec("PRAGMA query_only=ON"); err != nil {
			return err
		}
		_, writeErr := tx.Exec("CREATE TABLE critical_write_probe (value TEXT)")
		if _, err := tx.Exec("PRAGMA query_only=OFF"); err != nil {
			return err
		}
		return writeErr
	})
	if err == nil {
		t.Fatal("read-only write unexpectedly succeeded")
	}
	if !db.SchemaDegraded() || db.MaintenanceReason() != "database_write" || db.SchemaDegradedSince().IsZero() {
		t.Fatalf("critical write state: degraded=%t reason=%q since=%v", db.SchemaDegraded(), db.MaintenanceReason(), db.SchemaDegradedSince())
	}
	deadline := time.Now().Add(2 * time.Second)
	for db.SchemaDegraded() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if db.SchemaDegraded() || db.MaintenanceReason() != "" || !db.SchemaDegradedSince().IsZero() {
		t.Fatalf("automatic recovery left maintenance active: degraded=%t reason=%q since=%v", db.SchemaDegraded(), db.MaintenanceReason(), db.SchemaDegradedSince())
	}
	var after int
	if err := db.QueryRow("SELECT generation FROM maintenance_probe WHERE id=1").Scan(&after); err != nil || after != before+1 {
		t.Fatalf("write-based recovery probe = (%d, %v), want %d", after, err, before+1)
	}
}

func TestOrdinaryDatabaseConstraintFailureDoesNotEnterMaintenance(t *testing.T) {
	db := newTestDB(t)
	for _, statement := range []string{
		"CREATE TABLE constraint_probe (value TEXT UNIQUE)",
		"INSERT INTO constraint_probe (value) VALUES ('duplicate')",
	} {
		if _, err := db.ExecContext(context.Background(), statement); err != nil {
			t.Fatalf("prepare constraint case: %v", err)
		}
	}
	if _, err := db.ExecContext(context.Background(), "INSERT INTO constraint_probe (value) VALUES ('duplicate')"); err == nil {
		t.Fatal("duplicate unique value unexpectedly succeeded")
	}
	if db.SchemaDegraded() || db.MaintenanceReason() != "" {
		t.Fatalf("constraint failure entered maintenance: degraded=%t reason=%q", db.SchemaDegraded(), db.MaintenanceReason())
	}
}

func TestGetCatalogMetadataExcludesRestrictedRowsFromAllCounts(t *testing.T) {
	db := newTestDB(t)
	page := samplePage("hidden", "1", "linux")
	page.Language = "en"
	if err := db.InsertManPage(page); err != nil {
		t.Fatal(err)
	}
	contentID := model.ManPageContentID("hidden", "1", "linux", "en")
	stats, sections, platforms, languages, err := db.GetCatalogMetadata(map[string]struct{}{contentID: {}})
	if err != nil {
		t.Fatal(err)
	}
	if stats.TotalPages != 0 || stats.TotalSections != 0 || stats.TotalPlatforms != 0 || stats.TotalLanguages != 0 || len(stats.BySection) != 0 || len(stats.ByPlatform) != 0 {
		t.Fatalf("restricted stats = %#v", stats)
	}
	for _, section := range sections {
		if section.ID == "1" && section.Count != 0 {
			t.Fatalf("restricted section count = %d", section.Count)
		}
	}
	for _, platform := range platforms {
		if platform.ID == "linux" && platform.Count != 0 {
			t.Fatalf("restricted platform count = %d", platform.Count)
		}
	}
	if len(languages) != 0 {
		t.Fatalf("restricted language coverage = %#v", languages)
	}
}

func TestSchemaMigrationFailureDegradesAndCanRecover(t *testing.T) {
	db, err := OpenSQLiteFile(filepath.Join(t.TempDir(), "migration.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	failed := true
	db.applySchemaMigrations([]schemaMigration{{
		statement: "ALTER TABLE example ADD COLUMN value TEXT",
		run: func(*sql.Tx) error {
			if failed {
				return errors.New("injected migration failure")
			}
			return nil
		},
	}})
	if !db.SchemaDegraded() || db.SchemaDegradedSince().IsZero() {
		t.Fatal("failed migration did not mark schema degraded")
	}
	failed = false
	db.RetrySchemaMigrations()
	if db.SchemaDegraded() || !db.SchemaDegradedSince().IsZero() {
		t.Fatal("successful migration retry did not clear degraded state")
	}
}

func TestSchemaMigrationRetriesStopAtConfiguredLimit(t *testing.T) {
	db := newTestDB(t)
	db.selfHealingInterval = time.Hour
	db.selfHealingMaxAttempts = 1
	db.applySchemaMigrations([]schemaMigration{{
		statement: "ALTER TABLE example ADD COLUMN value TEXT",
		run:       func(*sql.Tx) error { return errors.New("injected migration failure") },
	}})
	exhaustedEvents := 0
	db.SetSelfHealingObserver(func(attempts int, reason string) {
		if attempts != 1 || reason != "database_schema_migration" {
			t.Errorf("exhaustion event = (%d, %q)", attempts, reason)
		}
		exhaustedEvents++
	})
	db.RetrySchemaMigrations()
	attempts, last, next, exhausted := db.SelfHealingState()
	if !exhausted || attempts != 1 || last.IsZero() || !next.IsZero() || exhaustedEvents != 1 {
		t.Fatalf("state=(attempts=%d,last=%v,next=%v,exhausted=%t), events=%d", attempts, last, next, exhausted, exhaustedEvents)
	}
	db.RetrySchemaMigrations()
	if events := exhaustedEvents; events != 1 {
		t.Fatalf("exhaustion event repeated %d times", events)
	}
}

func TestSchemaMigrationExhaustionNotifiesLateObserver(t *testing.T) {
	db := newTestDB(t)
	db.selfHealingInterval = time.Hour
	db.selfHealingMaxAttempts = 1
	db.applySchemaMigrations([]schemaMigration{{
		statement: "ALTER TABLE example ADD COLUMN value TEXT",
		run:       func(*sql.Tx) error { return errors.New("injected migration failure") },
	}})
	db.RetrySchemaMigrations()
	notified := false
	db.SetSelfHealingObserver(func(attempts int, reason string) {
		notified = attempts == 1 && reason == "database_schema_migration"
	})
	if !notified {
		t.Fatal("late observer did not receive the exhausted recovery event")
	}
}

func TestUpdateSelfHealingPolicy(t *testing.T) {
	db := newTestDB(t)
	if err := db.UpdateSelfHealingPolicy("5s", 2); err != nil {
		t.Fatalf("update valid policy: %v", err)
	}
	if err := db.UpdateSelfHealingPolicy("0s", 2); err == nil {
		t.Fatal("zero retry interval was accepted")
	}
	if err := db.UpdateSelfHealingPolicy("5s", -1); err == nil {
		t.Fatal("negative retry cap was accepted")
	}
}

func TestManPageProvenanceColumnsMigrateWithoutLosingRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-catalog.db")
	conn, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	legacySchema := `CREATE TABLE manpages (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL, section TEXT NOT NULL, title TEXT NOT NULL, platform TEXT NOT NULL,
		distro TEXT DEFAULT '', version TEXT DEFAULT '', language TEXT DEFAULT 'en',
		source_format TEXT DEFAULT 'groff', source_raw TEXT, source_url TEXT DEFAULT '',
		content_html TEXT, content_text TEXT, content_markdown TEXT, synopsis TEXT DEFAULT '',
		description TEXT DEFAULT '', see_also TEXT DEFAULT '', search_text TEXT,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP, created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(name, section, platform, language)
	);
	INSERT INTO manpages (name, section, title, platform, search_text) VALUES ('legacy', '1', 'legacy', 'linux', 'legacy');`
	if _, err := conn.Exec(legacySchema); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	page, err := db.GetManPage("linux", "1", "legacy")
	if err != nil || page == nil {
		t.Fatalf("legacy page after migration = (%+v, %v)", page, err)
	}
	if page.SourceRevision != "" || page.SourceLicense != "" || page.SourceLicenseURL != "" {
		t.Fatalf("legacy provenance = (%q, %q, %q), want empty unknown values", page.SourceRevision, page.SourceLicense, page.SourceLicenseURL)
	}
}

func TestRateLimitCounterPersistsAndEnforcesWindow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ratelimit.db")
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(120, 0).UTC()
	for i, wantAllowed := range []bool{true, true, false} {
		allowed, _, _, err := db.AllowRateLimit("ip:192.0.2.1:read", 2, time.Minute, start.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if allowed != wantAllowed {
			t.Fatalf("request %d allowed = %v, want %v", i+1, allowed, wantAllowed)
		}
	}
	var queuedRows int
	if err := db.conn.QueryRow(`SELECT COUNT(*) FROM rate_limits WHERE key = ?`, "ip:192.0.2.1:read").Scan(&queuedRows); err != nil {
		t.Fatal(err)
	}
	if queuedRows != 0 {
		t.Fatal("rate-limit request wrote its counter synchronously")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = New(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	allowed, _, _, err := db.AllowRateLimit("ip:192.0.2.1:read", 2, time.Minute, start.Add(4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Fatal("rate limit counter reset after reopening the database")
	}
	if err := db.FlushHotCounters(context.Background()); err != nil {
		t.Fatalf("FlushHotCounters: %v", err)
	}
	var count, previous int
	if err := db.conn.QueryRow(`SELECT count, prev_count FROM rate_limits WHERE key = ?`, "ip:192.0.2.1:read").Scan(&count, &previous); err != nil {
		t.Fatal(err)
	}
	if count != 4 || previous != 0 {
		t.Fatalf("persisted counts = current %d, previous %d; want 4, 0", count, previous)
	}
}

func TestCleanupRateLimitsDeletesAtSharedRetentionCutoff(t *testing.T) {
	db := newTestDB(t)
	for _, row := range []struct {
		key         string
		windowStart int64
	}{
		{key: "older", windowStart: 99},
		{key: "at-cutoff", windowStart: 100},
		{key: "newer", windowStart: 101},
	} {
		if _, err := db.conn.Exec(`INSERT INTO rate_limits (key, count, prev_count, window_start, updated_at) VALUES (?, 1, 0, ?, ?)`, row.key, row.windowStart, row.windowStart); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.CleanupRateLimits(time.Unix(100, 0)); err != nil {
		t.Fatal(err)
	}
	var remaining int
	if err := db.conn.QueryRow(`SELECT COUNT(*) FROM rate_limits`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 1 {
		t.Fatalf("rate-limit rows after retention cutoff = %d, want only the newer row", remaining)
	}
}

func TestRateLimitCounterUsesPreviousWindowWeight(t *testing.T) {
	db := newTestDB(t)
	start := time.Unix(120, 0).UTC()
	for i := 0; i < 3; i++ {
		allowed, _, _, err := db.AllowRateLimit("ip:192.0.2.2:read", 3, time.Minute, start.Add(time.Duration(i)*time.Second))
		if err != nil || !allowed {
			t.Fatalf("initial request %d: allowed=%v err=%v", i+1, allowed, err)
		}
	}
	allowed, _, _, err := db.AllowRateLimit("ip:192.0.2.2:read", 3, time.Minute, time.Unix(180, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Fatal("previous-window weight was not applied at rollover")
	}
	blocked, _, err := db.RateLimitExceeded("ip:192.0.2.2:read", 3, time.Minute, time.Unix(220, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	if blocked {
		t.Fatal("previous-window weight did not decay in the sliding window")
	}
	allowed, _, _, err = db.AllowRateLimit("ip:192.0.2.2:read", 3, time.Minute, time.Unix(220, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	if !allowed {
		t.Fatal("request should be allowed after the previous-window weight decayed")
	}
}

func TestRateLimitSchemaAddsPreviousCountWithoutLosingRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old-ratelimit.db")
	conn, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`CREATE TABLE rate_limits (key TEXT PRIMARY KEY, count INTEGER NOT NULL DEFAULT 1, window_start INTEGER NOT NULL, updated_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`INSERT INTO rate_limits (key, count, window_start, updated_at) VALUES ('ip:192.0.2.3:read', 7, 120, 121)`); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var count, previous int
	if err := db.conn.QueryRow(`SELECT count, prev_count FROM rate_limits WHERE key = ?`, "ip:192.0.2.3:read").Scan(&count, &previous); err != nil {
		t.Fatal(err)
	}
	if count != 7 || previous != 0 {
		t.Fatalf("migrated rate limit counts = current %d, previous %d; want 7, 0", count, previous)
	}
}

func TestSchemaMigrationAddsTokenScopes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-tokens.db")
	conn, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	legacySchema := `
		CREATE TABLE owners (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL);
		CREATE TABLE api_tokens (
			id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, kind TEXT NOT NULL, name TEXT,
			token_hash TEXT NOT NULL UNIQUE, token_prefix TEXT NOT NULL, token_last4 TEXT NOT NULL,
			token_enc TEXT NOT NULL, created_at INTEGER NOT NULL, rotated_at INTEGER,
			expires_at INTEGER, last_used_at INTEGER, revoked_at INTEGER, revoked_reason TEXT
		);
		INSERT INTO owners (id, created_at, last_seen_at) VALUES ('owner', 1, 1);
		INSERT INTO api_tokens (id, owner_id, kind, name, token_hash, token_prefix, token_last4, token_enc, created_at)
		VALUES ('primary', 'owner', 'primary', NULL, 'primary-hash', 'own_primary', 'last', 'cipher', 1);
		INSERT INTO api_tokens (id, owner_id, kind, name, token_hash, token_prefix, token_last4, token_enc, created_at)
		VALUES ('linked', 'owner', 'linked', 'automation', 'linked-hash', 'own_linked', 'last', 'cipher', 1);
	`
	if _, err := conn.Exec(legacySchema); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, expected := range []struct{ id, scope string }{{"primary", "global"}, {"linked", "read-write"}} {
		var scope string
		if err := db.conn.QueryRow(`SELECT scope FROM api_tokens WHERE id=?`, expected.id).Scan(&scope); err != nil {
			t.Fatal(err)
		}
		if scope != expected.scope {
			t.Errorf("migrated token %q scope = %q, want %q", expected.id, scope, expected.scope)
		}
	}
	if _, err := db.conn.Exec(`UPDATE api_tokens SET scope='invalid' WHERE id='linked'`); err == nil {
		t.Fatal("migrated scope column accepted an invalid scope")
	}
}

func TestOwnerTokenLifecycleLookup(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	owner := TokenOwner{ID: "owner-id", CreatedAt: now.Unix(), Token: APIToken{
		ID: "token-id", Hash: "token-hash", Prefix: "own_abcdefgh", Last4: "wxyz",
		Encrypted: "ciphertext", CreatedAt: now.Unix(),
	}}
	if err := db.CreateTokenOwner(owner); err != nil {
		t.Fatalf("CreateTokenOwner: %v", err)
	}
	token, err := db.TokenByHash("token-hash", now)
	if err != nil {
		t.Fatalf("TokenByHash: %v", err)
	}
	if token.ID != "token-id" || token.OwnerID != "owner-id" || token.Kind != "primary" {
		t.Fatalf("token lookup = %#v", token)
	}
	if token.Scope != "global" {
		t.Fatalf("primary token scope = %q, want global", token.Scope)
	}
	if err := db.FlushHotCounters(context.Background()); err != nil {
		t.Fatalf("FlushHotCounters: %v", err)
	}
	var ownerLastSeen, tokenLastUsed int64
	if err := db.conn.QueryRow(`SELECT last_seen_at FROM owners WHERE id = ?`, owner.ID).Scan(&ownerLastSeen); err != nil {
		t.Fatal(err)
	}
	if err := db.conn.QueryRow(`SELECT last_used_at FROM api_tokens WHERE id = ?`, token.ID).Scan(&tokenLastUsed); err != nil {
		t.Fatal(err)
	}
	if ownerLastSeen != now.Unix() || tokenLastUsed != now.Unix() {
		t.Fatalf("last-seen timestamps = owner %d, token %d; want %d", ownerLastSeen, tokenLastUsed, now.Unix())
	}
	var auditDetails string
	if err := db.conn.QueryRow(`SELECT details FROM audit_log WHERE action = 'token.created'`).Scan(&auditDetails); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(auditDetails, owner.Token.Hash) || strings.Contains(auditDetails, owner.Token.Encrypted) {
		t.Fatalf("token audit event contains credential material: %q", auditDetails)
	}

	if _, err := db.conn.Exec(`UPDATE api_tokens SET revoked_at = ? WHERE id = ?`, now.Unix(), token.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.TokenByHash("token-hash", now.Add(time.Second)); err == nil {
		t.Fatal("revoked token lookup succeeded")
	}
}

func TestActiveOwnerTokenCounts(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	owners := []TokenOwner{
		{ID: "primary-active", CreatedAt: now.Unix(), Token: APIToken{ID: "primary-active-token", Hash: "primary-active-hash", Prefix: "own_primaryactive", Last4: "tive", Encrypted: "ciphertext", CreatedAt: now.Unix()}},
		{ID: "primary-expired", CreatedAt: now.Unix(), Token: APIToken{ID: "primary-expired-token", Hash: "primary-expired-hash", Prefix: "own_primaryexpire", Last4: "ired", Encrypted: "ciphertext", CreatedAt: now.Unix()}},
		{ID: "primary-revoked", CreatedAt: now.Unix(), Token: APIToken{ID: "primary-revoked-token", Hash: "primary-revoked-hash", Prefix: "own_primaryrevok", Last4: "oked", Encrypted: "ciphertext", CreatedAt: now.Unix()}},
	}
	for _, owner := range owners {
		if err := db.CreateTokenOwner(owner); err != nil {
			t.Fatalf("CreateTokenOwner(%q): %v", owner.ID, err)
		}
	}
	if _, err := db.conn.Exec(`UPDATE api_tokens SET expires_at = ? WHERE id = ?`, now.Unix(), "primary-expired-token"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.Exec(`UPDATE api_tokens SET revoked_at = ? WHERE id = ?`, now.Unix(), "primary-revoked-token"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.Exec(`INSERT INTO api_tokens (id, owner_id, kind, scope, token_hash, token_prefix, token_last4, token_enc, created_at) VALUES ('linked-active-token', 'primary-active', 'linked', 'read', 'linked-active-hash', 'lnk_active', 'tive', 'ciphertext', ?)`, now.Unix()); err != nil {
		t.Fatal(err)
	}
	primary, linked, err := db.ActiveOwnerTokenCounts(now)
	if err != nil {
		t.Fatalf("ActiveOwnerTokenCounts: %v", err)
	}
	if primary != 1 || linked != 1 {
		t.Fatalf("active token counts = primary %d, linked %d; want 1 each", primary, linked)
	}
}

func TestMergeTokenOwnerMovesTokensResourcesAndResolvesConflicts(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, time.April, 5, 12, 0, 0, 0, time.UTC)
	makeOwner := func(id, tokenID, prefix string) TokenOwner {
		return TokenOwner{ID: id, CreatedAt: now.Unix(), Token: APIToken{ID: tokenID, Hash: tokenID + "-hash", Prefix: prefix, Last4: "last", Encrypted: "encrypted", CreatedAt: now.Unix()}}
	}
	if err := db.CreateTokenOwner(makeOwner("source", "source-primary", "own_source")); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateTokenOwner(makeOwner("target", "target-primary", "own_target")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.Exec(`INSERT INTO api_tokens (id, owner_id, kind, scope, name, token_hash, token_prefix, token_last4, token_enc, created_at, expires_at) VALUES ('source-linked','source','linked','read','shared','source-linked-hash','lnk_source','last','encrypted',?,?)`, now.Unix(), now.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.Exec(`INSERT INTO api_tokens (id, owner_id, kind, scope, name, token_hash, token_prefix, token_last4, token_enc, created_at) VALUES ('target-linked','target','linked','read-write','shared','target-linked-hash','lnk_target','last','encrypted',?)`, now.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.Exec(`CREATE TABLE bookmarks (id TEXT NOT NULL, owner_id TEXT NOT NULL, name TEXT NOT NULL, url TEXT NOT NULL, PRIMARY KEY(owner_id,id), UNIQUE(owner_id,name))`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.Exec(`INSERT INTO bookmarks VALUES ('same','source','duplicate','https://same.test'), ('source-reading','source','reading','https://source.test'), ('same','target','duplicate','https://same.test'), ('target-reading','target','reading','https://target.test')`); err != nil {
		t.Fatal(err)
	}
	result, err := db.MergeTokenOwner("source", "target", "Linked from this browser (2026-04-05)", 4, now, AuditMetadata{Source: "web", ActorType: "owner", ActorID: "source"})
	if err != nil {
		t.Fatalf("MergeTokenOwner: %v", err)
	}
	if result.LinkedTokensMoved != 2 || result.ResourcesMoved != 2 {
		t.Fatalf("merge result = %+v, want two tokens and two resources", result)
	}
	var kind, scope, name string
	var expiry sql.NullInt64
	if err := db.conn.QueryRow(`SELECT kind,scope,name,expires_at FROM api_tokens WHERE id='source-primary'`).Scan(&kind, &scope, &name, &expiry); err != nil {
		t.Fatal(err)
	}
	if kind != "linked" || scope != "read-write" || name != "Linked from this browser (2026-04-05)" || expiry.Valid {
		t.Fatalf("converted primary = %q %q %q expiry=%v", kind, scope, name, expiry)
	}
	if err := db.conn.QueryRow(`SELECT name FROM api_tokens WHERE id='source-linked'`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if name != "shared (2)" {
		t.Fatalf("linked token collision name = %q", name)
	}
	var bookmarkCount, conflictNameCount, duplicateCount int
	if err := db.conn.QueryRow(`SELECT COUNT(*) FROM bookmarks WHERE owner_id='target'`).Scan(&bookmarkCount); err != nil {
		t.Fatal(err)
	}
	if err := db.conn.QueryRow(`SELECT COUNT(*) FROM bookmarks WHERE owner_id='target' AND name='reading (2)'`).Scan(&conflictNameCount); err != nil {
		t.Fatal(err)
	}
	if err := db.conn.QueryRow(`SELECT COUNT(*) FROM bookmarks WHERE owner_id='target' AND name='duplicate'`).Scan(&duplicateCount); err != nil {
		t.Fatal(err)
	}
	if bookmarkCount != 3 || conflictNameCount != 1 || duplicateCount != 1 {
		t.Fatalf("merged bookmarks = count %d, collision %d, duplicate %d", bookmarkCount, conflictNameCount, duplicateCount)
	}
	var remainingOwners int
	if err := db.conn.QueryRow(`SELECT COUNT(*) FROM owners WHERE id='source'`).Scan(&remainingOwners); err != nil {
		t.Fatal(err)
	}
	if remainingOwners != 0 {
		t.Fatal("source owner still exists after merge")
	}
	var auditDetails string
	if err := db.conn.QueryRow(`SELECT details FROM audit_log WHERE action='token.merged'`).Scan(&auditDetails); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(auditDetails, "source-primary-hash") || !strings.Contains(auditDetails, "own_source") || !strings.Contains(auditDetails, "resources_moved") {
		t.Fatalf("merge audit details lack safe metadata: %s", auditDetails)
	}
}

func TestMergeTokenOwnerLimitRefusalIsAtomic(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, time.April, 5, 12, 0, 0, 0, time.UTC)
	for _, owner := range []TokenOwner{
		{ID: "source", CreatedAt: now.Unix(), Token: APIToken{ID: "source-primary", Hash: "source-hash", Prefix: "own_source", Last4: "last", Encrypted: "encrypted", CreatedAt: now.Unix()}},
		{ID: "target", CreatedAt: now.Unix(), Token: APIToken{ID: "target-primary", Hash: "target-hash", Prefix: "own_target", Last4: "last", Encrypted: "encrypted", CreatedAt: now.Unix()}},
	} {
		if err := db.CreateTokenOwner(owner); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.conn.Exec(`CREATE TABLE bookmarks (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, name TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.Exec(`INSERT INTO bookmarks VALUES ('source-bookmark','source','saved')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.Exec(`INSERT INTO api_tokens (id, owner_id, kind, scope, token_hash, token_prefix, token_last4, token_enc, created_at) VALUES ('target-linked','target','linked','read','linked-hash','lnk_target','last','encrypted',?)`, now.Unix()); err != nil {
		t.Fatal(err)
	}
	_, err := db.MergeTokenOwner("source", "target", "Linked from this browser (2026-04-05)", 1, now, AuditMetadata{})
	var limitError *TokenMergeLimitError
	if !errors.As(err, &limitError) || limitError.MaxLinked != 1 || limitError.ActiveLinked != 2 {
		t.Fatalf("merge error = %v, want limit 1 and projected count 2", err)
	}
	var sourceExists, sourceTokenKind, bookmarkOwner string
	if err := db.conn.QueryRow(`SELECT id FROM owners WHERE id='source'`).Scan(&sourceExists); err != nil {
		t.Fatal(err)
	}
	if err := db.conn.QueryRow(`SELECT kind FROM api_tokens WHERE id='source-primary'`).Scan(&sourceTokenKind); err != nil {
		t.Fatal(err)
	}
	if err := db.conn.QueryRow(`SELECT owner_id FROM bookmarks WHERE id='source-bookmark'`).Scan(&bookmarkOwner); err != nil {
		t.Fatal(err)
	}
	if sourceExists != "source" || sourceTokenKind != "primary" || bookmarkOwner != "source" {
		t.Fatalf("limit refusal partially changed state: owner=%q token=%q bookmark=%q", sourceExists, sourceTokenKind, bookmarkOwner)
	}
}

func TestOwnerResourceSQLDialectMetadataAndEquality(t *testing.T) {
	tests := []struct {
		dialect       sqlDialect
		nameQueryPart string
		uniqueQuery   string
		quote         string
		equality      string
		arguments     int
	}{
		{dialect: dialectSQLite, nameQueryPart: "sqlite_master", quote: `"name"`, equality: `"name" IS ?`, arguments: 1},
		{dialect: dialectLibSQL, nameQueryPart: "sqlite_master", quote: `"name"`, equality: `"name" IS ?`, arguments: 1},
		{dialect: dialectPostgres, nameQueryPart: "information_schema.tables", uniqueQuery: "pg_catalog.pg_index", quote: `"name"`, equality: `"name" IS NOT DISTINCT FROM ?`, arguments: 1},
		{dialect: dialectMySQL, nameQueryPart: "information_schema.tables", uniqueQuery: "sub_part IS NULL", quote: "`name`", equality: "`name` <=> ?", arguments: 1},
		{dialect: dialectMSSQL, nameQueryPart: "table_schema=N'dbo'", uniqueQuery: "s.name=N'dbo'", quote: "[name]", equality: "([name]=? OR ([name] IS NULL AND ? IS NULL))", arguments: 2},
	}
	for _, test := range tests {
		t.Run(string(test.dialect), func(t *testing.T) {
			if query := ownerResourceTableNamesQuery(test.dialect); !strings.Contains(query, test.nameQueryPart) {
				t.Fatalf("table names query %q does not contain %q", query, test.nameQueryPart)
			}
			if test.uniqueQuery != "" {
				query := ownerResourceUniqueKeysQuery(test.dialect)
				if !strings.Contains(query, test.uniqueQuery) {
					t.Fatalf("unique-key query %q does not contain %q", query, test.uniqueQuery)
				}
			}
			if got := quoteOwnerResourceIdentifier("name", test.dialect); got != test.quote {
				t.Errorf("quoted identifier = %q, want %q", got, test.quote)
			}
			query, args := ownerResourceNullSafeEqual("name", nil, test.dialect)
			if query != test.equality || len(args) != test.arguments {
				t.Errorf("null-safe equality = %q with %d arguments, want %q with %d", query, len(args), test.equality, test.arguments)
			}
		})
	}
	for _, name := range []string{"owners", "api_tokens", "srv_owners", "srv_api_tokens"} {
		if !isOwnerResourceSystemTable(name) {
			t.Errorf("system table %q was treated as an owner resource", name)
		}
	}
	if isOwnerResourceSystemTable("srv_bookmarks") {
		t.Fatal("owner resource table was treated as a system table")
	}
	if !sqliteOwnerResourceUniqueIndexEligible(1, 0) || sqliteOwnerResourceUniqueIndexEligible(1, 1) || sqliteOwnerResourceUniqueIndexEligible(0, 0) {
		t.Fatal("SQLite partial or non-unique indexes were included in owner merge conflict handling")
	}
	if got, ok := ownerResourceStringValue([]byte("favorite")); !ok || got != "favorite" {
		t.Fatalf("byte-backed SQL text value = %q, %t", got, ok)
	}
	postgresIndexes := ownerResourceUniqueKeysQuery(dialectPostgres)
	for _, required := range []string{"indisunique", "indpred IS NULL", "indexprs IS NULL", "ordinality<=index_meta.indnkeyatts"} {
		if !strings.Contains(postgresIndexes, required) {
			t.Errorf("PostgreSQL unique-index query %q does not contain %q", postgresIndexes, required)
		}
	}
	legacyPostgresIndexes := postgresOwnerResourceUniqueKeysQuery(90600)
	if !strings.Contains(legacyPostgresIndexes, "ordinality<=index_meta.indnatts") || strings.Contains(legacyPostgresIndexes, "indnkeyatts") {
		t.Errorf("PostgreSQL 9.6 unique-index query is not backward compatible: %q", legacyPostgresIndexes)
	}
	if modernPostgresIndexes := postgresOwnerResourceUniqueKeysQuery(110000); !strings.Contains(modernPostgresIndexes, "ordinality<=index_meta.indnkeyatts") {
		t.Errorf("PostgreSQL 11 unique-index query does not exclude included columns: %q", modernPostgresIndexes)
	}
}

func TestVerifyCatalog(t *testing.T) {
	db := newTestDB(t)
	if err := db.VerifyCatalog(); err == nil {
		t.Fatal("VerifyCatalog succeeded for empty catalog")
	}
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}
	if err := db.VerifyCatalog(); err != nil {
		t.Fatalf("VerifyCatalog: %v", err)
	}
}

func TestVerifyRemoteCatalogUsesLogicalChecks(t *testing.T) {
	db := newTestDB(t)
	db.remote = true
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}
	if err := db.VerifyCatalog(); err != nil {
		t.Fatalf("VerifyCatalog: %v", err)
	}
}

func TestCompactCatalogPreservesVerifiedData(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatal(err)
	}
	if err := db.CompactCatalog(); err != nil {
		t.Fatalf("CompactCatalog: %v", err)
	}
	if err := db.VerifyCatalog(); err != nil {
		t.Fatalf("VerifyCatalog after compaction: %v", err)
	}
	var count int
	if err := db.conn.QueryRow("SELECT COUNT(*) FROM manpages WHERE name = 'ls'").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("page count after compaction = %d, want 1", count)
	}
}

func TestLargePageFieldsAreStoredCompressedAndReadExpanded(t *testing.T) {
	db := newTestDB(t)
	page := samplePage("large", "1", "linux")
	page.SourceRaw = strings.Repeat(".SH DESCRIPTION\nA manual page.\n", 200)
	page.ContentHTML = "<pre>" + strings.Repeat("A manual page.\n", 200) + "</pre>"
	page.ContentText = strings.Repeat("A manual page.\n", 200)
	page.ContentMarkdown = strings.Repeat("A manual page.\n", 200)
	if err := db.InsertManPage(page); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}
	var storageType string
	if err := db.conn.QueryRow("SELECT typeof(content_html) FROM manpages WHERE name = 'large'").Scan(&storageType); err != nil {
		t.Fatal(err)
	}
	if storageType != "blob" {
		t.Fatalf("content_html storage type = %q, want compressed blob", storageType)
	}
	got, err := db.GetManPage("linux", "1", "large")
	if err != nil {
		t.Fatal(err)
	}
	if got.SourceRaw != page.SourceRaw || got.ContentHTML != page.ContentHTML || got.ContentText != page.ContentText || got.ContentMarkdown != page.ContentMarkdown {
		t.Fatal("compressed page fields did not round-trip")
	}
	compared, err := db.Compare("large", "1")
	if err != nil || len(compared.Platforms) != 1 || compared.Platforms[0].ContentHTML != page.ContentHTML {
		t.Fatalf("Compare HTML = (%+v, %v), want decoded page HTML", compared, err)
	}
}

func TestInsertAndGetManPage(t *testing.T) {
	db := newTestDB(t)
	page := samplePage("ls", "1", "linux")
	page.SourceID = "gnu_coreutils"
	page.SourceNoticeID = "gnu_coreutils:BSD-2-Clause"
	page.SourcePublisher = "GNU Project"
	page.SourceURL = "https://example.org/ls.1"
	page.SourceVersion = "9.11"
	page.SourceRevision = "v1.2.3"
	page.SourceLicense = "BSD-2-Clause"
	page.SourceLicenseURL = "https://spdx.org/licenses/BSD-2-Clause.html"
	page.SourceLicenseBasis = "SPDX-License-Identifier"
	page.SourceRetrievedAt = "2026-11-29T00:00:00Z"
	page.SourceModifications = "Rendered source for display"
	if err := db.InsertManPage(page); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}
	if page.ID == 0 {
		t.Fatal("expected non-zero ID after insert")
	}

	got, err := db.GetManPage("linux", "1", "ls")
	if err != nil {
		t.Fatalf("GetManPage: %v", err)
	}
	if got == nil || got.Name != "ls" {
		t.Fatalf("GetManPage = %+v, want name ls", got)
	}
	if len(got.SeeAlso) != 2 {
		t.Errorf("SeeAlso = %+v, want 2 entries", got.SeeAlso)
	}
	if got.SourceID != page.SourceID || got.SourceNoticeID != page.SourceNoticeID || got.SourcePublisher != page.SourcePublisher || got.SourceURL != page.SourceURL || got.SourceVersion != page.SourceVersion || got.SourceRevision != page.SourceRevision || got.SourceLicense != page.SourceLicense || got.SourceLicenseURL != page.SourceLicenseURL || got.SourceLicenseBasis != page.SourceLicenseBasis || got.SourceRetrievedAt != page.SourceRetrievedAt || got.SourceModifications != page.SourceModifications {
		t.Errorf("source provenance = (%+v), want persisted page values", got)
	}
}

func TestGetSourceNoticesIncludesCompleteAttribution(t *testing.T) {
	db := newTestDB(t)
	page := samplePage("intro", "1", "linux")
	page.SourceID = "linux_manpages"
	page.SourceNoticeID = "linux_manpages:Linux-man-pages-copyleft"
	page.SourcePublisher = "Linux man-pages project"
	page.SourceVersion = "6.20"
	page.SourceRevision = "6.20"
	page.SourceURL = "https://example.org/man/intro.1"
	page.SourceLicense = "Linux-man-pages-copyleft"
	page.SourceLicenseURL = "https://spdx.org/licenses/Linux-man-pages-copyleft.html"
	page.SourceLicenseBasis = "SPDX-License-Identifier"
	page.SourceRetrievedAt = "2026-11-29T19:04:57Z"
	page.SourceModifications = "Rendered source for display; original source retained."
	if err := db.InsertManPage(page); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	notices, err := db.GetSourceNotices()
	if err != nil {
		t.Fatalf("GetSourceNotices: %v", err)
	}
	if len(notices) != 1 {
		t.Fatalf("GetSourceNotices returned %d notices, want 1", len(notices))
	}
	want := model.SourceNotice{
		ID:            page.SourceNoticeID,
		SourceID:      page.SourceID,
		Publisher:     page.SourcePublisher,
		Version:       page.SourceVersion,
		Revision:      page.SourceRevision,
		URL:           page.SourceURL,
		License:       page.SourceLicense,
		LicenseURL:    page.SourceLicenseURL,
		LicenseBasis:  page.SourceLicenseBasis,
		RetrievedAt:   page.SourceRetrievedAt,
		Modifications: page.SourceModifications,
	}
	if notices[0] != want {
		t.Fatalf("source notice = %+v, want %+v", notices[0], want)
	}
}

func TestGetManPageLanguage(t *testing.T) {
	db := newTestDB(t)
	page := samplePage("ls", "1", "linux")
	page.Language = "de"
	if err := db.InsertManPage(page); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	got, err := db.GetManPageLanguage("de", "linux", "1", "ls")
	if err != nil || got == nil {
		t.Fatalf("GetManPageLanguage = (%+v, %v), want stored page", got, err)
	}
	if got.Language != "de" {
		t.Errorf("language = %q, want de", got.Language)
	}

	if missing, err := db.GetManPageLanguage("fr", "linux", "1", "ls"); err != nil || missing != nil {
		t.Errorf("GetManPageLanguage for missing translation = (%+v, %v), want (nil, nil)", missing, err)
	}
}

func TestInsertManPage_UpdateOnConflict(t *testing.T) {
	db := newTestDB(t)
	page := samplePage("ls", "1", "linux")
	if err := db.InsertManPage(page); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}
	firstID := page.ID

	page2 := samplePage("ls", "1", "linux")
	page2.Title = "ls - updated title"
	if err := db.InsertManPage(page2); err != nil {
		t.Fatalf("InsertManPage (update): %v", err)
	}
	if page2.ID != firstID {
		t.Errorf("ID changed on update: got %d, want %d", page2.ID, firstID)
	}

	got, err := db.GetManPage("linux", "1", "ls")
	if err != nil {
		t.Fatalf("GetManPage: %v", err)
	}
	if got.Title != "ls - updated title" {
		t.Errorf("Title = %q, want updated title", got.Title)
	}
}

func TestGetManPage_NotFound(t *testing.T) {
	db := newTestDB(t)
	page, err := db.GetManPage("linux", "1", "nonexistent")
	if err == nil && page != nil {
		t.Fatalf("expected error or nil page, got %+v", page)
	}
}

func TestGetManPageByName(t *testing.T) {
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("grep", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	got, err := db.GetManPageByName("grep", "", "")
	if err != nil {
		t.Fatalf("GetManPageByName: %v", err)
	}
	if got == nil || got.Name != "grep" {
		t.Fatalf("GetManPageByName = %+v, want name grep", got)
	}
}

func TestGetOtherPlatforms(t *testing.T) {
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage linux: %v", err)
	}
	if err := db.InsertManPage(samplePage("ls", "1", "macos")); err != nil {
		t.Fatalf("InsertManPage macos: %v", err)
	}

	platforms, err := db.GetOtherPlatforms("ls", "1", "linux")
	if err != nil {
		t.Fatalf("GetOtherPlatforms: %v", err)
	}
	if len(platforms) != 1 || platforms[0] != "macos" {
		t.Errorf("GetOtherPlatforms = %v, want [macos]", platforms)
	}
}

func TestSearch(t *testing.T) {
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	results, total, err := db.Search("directory", "", "", 1, 20)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if total == 0 || len(results) == 0 {
		t.Errorf("Search returned no results: total=%d results=%+v", total, results)
	}
}

func TestSearch_NoMatch(t *testing.T) {
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	results, total, err := db.Search("zzz_no_such_term", "", "", 1, 20)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if total != 0 || len(results) != 0 {
		t.Errorf("Search = total=%d results=%+v, want empty", total, results)
	}
}

func TestAutocomplete(t *testing.T) {
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	suggestions, err := db.Autocomplete("ls", 10)
	if err != nil {
		t.Fatalf("Autocomplete: %v", err)
	}
	if len(suggestions) == 0 {
		t.Error("Autocomplete returned no suggestions")
	}
}

func TestGetSections(t *testing.T) {
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	sections, err := db.GetSections()
	if err != nil {
		t.Fatalf("GetSections: %v", err)
	}
	if len(sections) == 0 {
		t.Error("GetSections returned nothing")
	}
}

func TestGetPlatforms(t *testing.T) {
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	platforms, err := db.GetPlatforms()
	if err != nil {
		t.Fatalf("GetPlatforms: %v", err)
	}
	if len(platforms) == 0 {
		t.Error("GetPlatforms returned nothing")
	}
}

func TestGetStats(t *testing.T) {
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	stats, err := db.GetStats()
	if err != nil {
		t.Fatalf("GetStats: %v", err)
	}
	if stats.TotalPages == 0 {
		t.Errorf("GetStats.TotalPages = 0, want > 0")
	}
}

func TestGetPopular(t *testing.T) {
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	popular, err := db.GetPopular(10)
	if err != nil {
		t.Fatalf("GetPopular: %v", err)
	}
	_ = popular
}

func TestRecordView(t *testing.T) {
	db := newTestDB(t)
	page := samplePage("ls", "1", "linux")
	if err := db.InsertManPage(page); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}
	if err := db.RecordView(page.ID); err != nil {
		t.Fatalf("RecordView: %v", err)
	}
	var views int
	if err := db.conn.QueryRow("SELECT COUNT(*) FROM page_views").Scan(&views); err != nil {
		t.Fatal(err)
	}
	if views != 0 {
		t.Fatal("page view was written synchronously")
	}
	if err := db.FlushHotCounters(context.Background()); err != nil {
		t.Fatalf("FlushHotCounters: %v", err)
	}
	if err := db.conn.QueryRow("SELECT COUNT(*) FROM page_views").Scan(&views); err != nil {
		t.Fatal(err)
	}
	if views != 1 {
		t.Fatalf("flushed page views = %d, want 1", views)
	}
}

func TestWhatis(t *testing.T) {
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	results, err := db.Whatis("ls")
	if err != nil {
		t.Fatalf("Whatis: %v", err)
	}
	if len(results) == 0 {
		t.Error("Whatis returned no results")
	}
}

func TestApropos(t *testing.T) {
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	results, err := db.Apropos("directory")
	if err != nil {
		t.Fatalf("Apropos: %v", err)
	}
	if len(results) == 0 {
		t.Error("Apropos returned no results")
	}
}

func TestBrowse(t *testing.T) {
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	pages, total, err := db.Browse("", "", 1, 50)
	if err != nil {
		t.Fatalf("Browse: %v", err)
	}
	if total == 0 || len(pages) == 0 {
		t.Errorf("Browse = total=%d pages=%+v, want non-empty", total, pages)
	}
}

func TestBrowse_FilteredBySection(t *testing.T) {
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	pages, total, err := db.Browse("1", "", 1, 50)
	if err != nil {
		t.Fatalf("Browse: %v", err)
	}
	if total == 0 || len(pages) == 0 {
		t.Errorf("Browse(section=1) = total=%d pages=%+v, want non-empty", total, pages)
	}
}

func TestCompare(t *testing.T) {
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage linux: %v", err)
	}
	if err := db.InsertManPage(samplePage("ls", "1", "macos")); err != nil {
		t.Fatalf("InsertManPage macos: %v", err)
	}

	result, err := db.Compare("ls", "1")
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	if result == nil {
		t.Fatal("Compare returned nil result")
	}
}

func TestGetTLDR(t *testing.T) {
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	tldr, err := db.GetTLDR("ls", "1")
	if err != nil {
		t.Fatalf("GetTLDR: %v", err)
	}
	if tldr == nil {
		t.Fatal("GetTLDR returned nil")
	}
}

func TestGetTLDRForLanguageLocalizesGeneratedDescriptions(t *testing.T) {
	db := newTestDB(t)
	page := samplePage("ls", "1", "linux")
	page.Synopsis = "ls -l [OPTIONS]"
	if err := db.InsertManPage(page); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	tldr, err := db.GetTLDRForLanguage("ls", "1", "es")
	if err != nil {
		t.Fatalf("GetTLDRForLanguage: %v", err)
	}
	if len(tldr.CommonExamples) == 0 || tldr.CommonExamples[0].Description != "Listar todos los archivos con detalles" {
		t.Errorf("Spanish example description = %#v", tldr.CommonExamples)
	}
	foundLongFormat := false
	for _, option := range tldr.KeyOptions {
		if option.Flag == "-l" {
			foundLongFormat = option.Description == "Formato largo"
		}
	}
	if !foundLongFormat {
		t.Errorf("Spanish -l option description was not localized: %#v", tldr.KeyOptions)
	}
}

func TestGetRecentPages(t *testing.T) {
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	entries, err := db.GetRecentPages("", "", 50)
	if err != nil {
		t.Fatalf("GetRecentPages: %v", err)
	}
	if len(entries) == 0 {
		t.Error("GetRecentPages returned nothing")
	}
}

func TestGetAllPageURLs(t *testing.T) {
	db := newTestDB(t)
	if err := db.InsertManPage(samplePage("ls", "1", "linux")); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	urls, err := db.GetAllPageURLs()
	if err != nil {
		t.Fatalf("GetAllPageURLs: %v", err)
	}
	if len(urls) == 0 {
		t.Error("GetAllPageURLs returned nothing")
	}
}

func TestInsertManPageUsesSourceDateEpoch(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	db := newTestDB(t)
	page := samplePage("stable", "1", "linux")
	if err := db.InsertManPage(page); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}
	var updatedAt, createdAt string
	if err := db.conn.QueryRow("SELECT updated_at, created_at FROM manpages WHERE name = ?", page.Name).Scan(&updatedAt, &createdAt); err != nil {
		t.Fatal(err)
	}
	want := time.Unix(0, 0).UTC().Format(time.RFC3339)
	if updatedAt != want || createdAt != want {
		t.Fatalf("timestamps = (%q, %q), want (%q, %q)", updatedAt, createdAt, want, want)
	}
}

func TestLogAndGetAuditLogs(t *testing.T) {
	db := newTestDB(t)
	event := AuditEvent{
		Level:      "info",
		Category:   "system",
		Action:     "test_action",
		ActorType:  "system",
		ActorID:    "tester",
		ActorIP:    "127.0.0.1",
		TargetType: "test",
		TargetID:   "1",
		Details:    `{"key":"value"}`,
		Success:    true,
	}
	if err := db.LogAudit(event); err != nil {
		t.Fatalf("LogAudit: %v", err)
	}

	logs, err := db.GetAuditLogs(10, 0)
	if err != nil {
		t.Fatalf("GetAuditLogs: %v", err)
	}
	if len(logs) == 0 {
		t.Error("GetAuditLogs returned nothing")
	}
}

func TestCleanupAuditMirrorUsesRetentionPolicy(t *testing.T) {
	tests := []struct {
		name        string
		keep        string
		wantRemoved int64
	}{
		{name: "none defaults to ninety days", keep: "none", wantRemoved: 1},
		{name: "count defaults to ninety days", keep: "5", wantRemoved: 1},
		{name: "age retention", keep: "30d", wantRemoved: 2},
		{name: "forever", keep: "forever", wantRemoved: 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			db := newTestDB(t)
			now := time.Date(2026, time.December, 19, 0, 0, 0, 0, time.UTC)
			for _, entry := range []struct {
				action string
				age    time.Duration
			}{
				{action: "audit_old", age: 100 * 24 * time.Hour},
				{action: "audit_middle", age: 60 * 24 * time.Hour},
				{action: "audit_recent", age: 24 * time.Hour},
			} {
				if err := db.LogAudit(AuditEvent{Level: "info", Category: "system", Action: entry.action, ActorType: "system", Success: true}); err != nil {
					t.Fatal(err)
				}
				if _, err := db.conn.Exec(`UPDATE audit_log SET timestamp=? WHERE action=?`, now.Add(-entry.age).Unix(), entry.action); err != nil {
					t.Fatal(err)
				}
			}
			removed, err := db.CleanupAuditMirror(now, test.keep)
			if err != nil {
				t.Fatal(err)
			}
			if removed != test.wantRemoved {
				t.Fatalf("removed %d mirror rows, want %d", removed, test.wantRemoved)
			}
		})
	}
}
