package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var cacheIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

const remoteCacheSyncPageSize = 500
const remoteCacheInsertVariableLimit = 30000
const remoteCacheWriteSyncTimeout = 5 * time.Second
const remoteDatabaseProbeTimeout = 2 * time.Second
const remoteCacheProbeTimeout = 5 * time.Second

type remoteSQLiteCache struct {
	readConn     *sql.DB
	writeConn    *sql.DB
	path         string
	dirtyPath    string
	interval     time.Duration
	maxAge       time.Duration
	stop         chan struct{}
	done         chan struct{}
	wake         chan struct{}
	syncLock     chan struct{}
	mu           sync.Mutex
	syncCancelMu sync.Mutex
	syncCancel   context.CancelFunc
	dirtyMu      sync.Mutex
	allDirty     atomic.Bool
	remoteDown   atomic.Bool
	forceFull    atomic.Bool
	generation   atomic.Uint64
	lastWarning  time.Time
	replayed     atomic.Uint64
	conflicts    atomic.Uint64
	closed       sync.Once
	started      atomic.Bool
	bulkWrites   atomic.Int32
}

func openRemoteSQLiteCache(cfg DatabaseCacheConfig, pool connectionPoolConfig) (*remoteSQLiteCache, error) {
	path := strings.TrimSpace(cfg.Path)
	if path == "" {
		return nil, fmt.Errorf("enabled remote database cache requires a path")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create remote database cache directory: %w", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("inspect remote database cache directory: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("remote database cache path parent is not a directory")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("protect remote database cache directory: %w", err)
	}
	cacheDB, err := openSQLiteFileWithPool(path, nil, pool)
	if err != nil {
		return nil, fmt.Errorf("open remote database SQLite cache: %w", err)
	}
	readConn, writeConn := cacheDB.readConn, cacheDB.writeConn
	if err := cacheDB.initSchema(); err != nil {
		_ = readConn.Close()
		_ = writeConn.Close()
		return nil, fmt.Errorf("initialize remote database SQLite cache schema: %w", err)
	}
	if _, err := writeConn.Exec(`CREATE TABLE IF NOT EXISTS app_secrets (
		name TEXT PRIMARY KEY,
		value TEXT NOT NULL,
		updated_at TEXT NOT NULL
	)`); err != nil {
		_ = readConn.Close()
		_ = writeConn.Close()
		return nil, fmt.Errorf("initialize mirrored application secrets schema: %w", err)
	}
	if _, err := writeConn.Exec(`CREATE TABLE IF NOT EXISTS mirror_state (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		degraded INTEGER NOT NULL DEFAULT 0,
		syncing INTEGER NOT NULL DEFAULT 0
	);
	INSERT OR IGNORE INTO mirror_state(id,degraded,syncing) VALUES(1,0,0);
	CREATE TABLE IF NOT EXISTS mirror_journal (
		seq INTEGER PRIMARY KEY AUTOINCREMENT,
		table_name TEXT NOT NULL,
		row_key TEXT NOT NULL,
		op TEXT NOT NULL CHECK (op IN ('insert','update','delete')),
		row_data TEXT NOT NULL,
		base_updated_at TEXT NOT NULL DEFAULT '',
		base_row TEXT,
		new_row TEXT,
		written_at TEXT NOT NULL
	)`); err != nil {
		_ = readConn.Close()
		_ = writeConn.Close()
		return nil, fmt.Errorf("initialize remote mirror journal schema: %w", err)
	}
	if err := ensureMirrorJournalColumns(writeConn); err != nil {
		_ = readConn.Close()
		_ = writeConn.Close()
		return nil, fmt.Errorf("upgrade remote mirror journal schema: %w", err)
	}
	if err := ensureMirrorStateSyncing(writeConn); err != nil {
		_ = readConn.Close()
		_ = writeConn.Close()
		return nil, fmt.Errorf("initialize remote mirror synchronization state: %w", err)
	}
	if _, err := writeConn.Exec(`CREATE TABLE IF NOT EXISTS cache_meta (
		table_name TEXT PRIMARY KEY,
		synced_at TEXT NOT NULL,
		watermark TEXT NOT NULL DEFAULT '',
		dirty INTEGER NOT NULL DEFAULT 0
	)`); err != nil {
		_ = readConn.Close()
		_ = writeConn.Close()
		return nil, fmt.Errorf("initialize remote database cache metadata: %w", err)
	}
	interval := parseCacheDuration(cfg.SyncInterval, 30*time.Second)
	maxAge := parseCacheDuration(cfg.MaxAge, time.Hour)
	cache := &remoteSQLiteCache{
		readConn: readConn, writeConn: writeConn, path: path, dirtyPath: path + ".dirty",
		interval: interval, maxAge: maxAge,
		stop: make(chan struct{}), done: make(chan struct{}), wake: make(chan struct{}, 1), syncLock: make(chan struct{}, 1),
	}
	cache.syncLock <- struct{}{}
	cache.allDirty.Store(cacheDirtyMarkerExists(path + ".dirty"))
	if err := installMirrorJournalTriggers(cache); err != nil {
		_ = readConn.Close()
		_ = writeConn.Close()
		return nil, fmt.Errorf("install remote mirror journal triggers: %w", err)
	}
	return cache, nil
}

func ensureMirrorJournalColumns(conn *sql.DB) error {
	rows, err := conn.Query(`PRAGMA table_info(mirror_journal)`)
	if err != nil {
		return err
	}
	columns := map[string]bool{}
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for name, definition := range map[string]string{"base_row": "TEXT", "new_row": "TEXT"} {
		if !columns[name] {
			if _, err := conn.Exec(`ALTER TABLE mirror_journal ADD COLUMN ` + name + ` ` + definition); err != nil {
				return err
			}
		}
	}
	return nil
}

func ensureMirrorStateSyncing(conn *sql.DB) error {
	rows, err := conn.Query(`PRAGMA table_info(mirror_state)`)
	if err != nil {
		return err
	}
	hasSyncing := false
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		if name == "syncing" {
			hasSyncing = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if hasSyncing {
		return nil
	}
	_, err = conn.Exec(`ALTER TABLE mirror_state ADD COLUMN syncing INTEGER NOT NULL DEFAULT 0`)
	return err
}

func installMirrorJournalTriggers(cache *remoteSQLiteCache) error {
	tables, err := cache.tableNames(context.Background())
	if err != nil {
		return err
	}
	sort.Strings(tables)
	for _, table := range tables {
		if !cacheableTable(table) || strings.HasPrefix(table, "manpages_fts") {
			continue
		}
		columns, err := cache.columns(context.Background(), table)
		if err != nil {
			return fmt.Errorf("inspect mirrored table %s: %w", table, err)
		}
		var primaryKey []cacheColumn
		hasUpdatedAt := false
		for _, column := range columns {
			if column.primaryKey > 0 {
				primaryKey = append(primaryKey, column)
			}
			if strings.EqualFold(column.name, "updated_at") {
				hasUpdatedAt = true
			}
		}
		if len(primaryKey) == 0 {
			return fmt.Errorf("mirrored table %s has no primary key for offline writes", table)
		}
		sort.Slice(primaryKey, func(i, j int) bool { return primaryKey[i].primaryKey < primaryKey[j].primaryKey })
		prefix := "mirror_journal_" + table + "_"
		for _, operation := range []string{"insert", "update", "delete"} {
			trigger := prefix + operation
			if _, err := cache.writeConn.Exec(`DROP TRIGGER IF EXISTS ` + quoteCacheIdentifier(trigger)); err != nil {
				return fmt.Errorf("replace trigger %s: %w", trigger, err)
			}
		}
		oldUpdatedAt := `''`
		if hasUpdatedAt {
			oldUpdatedAt = `COALESCE(CAST(OLD."updated_at" AS TEXT),'')`
		}
		rowKeyOld := cacheJournalJSON(primaryKey, "OLD")
		rowKeyNew := cacheJournalJSON(primaryKey, "NEW")
		rowDataNew := cacheJournalJSON(columns, "NEW")
		definitions := []struct {
			operation string
			rowKey    string
			rowData   string
			base      string
			baseRow   string
			newRow    string
		}{
			{operation: "insert", rowKey: rowKeyNew, rowData: rowDataNew, newRow: rowDataNew},
			{operation: "update", rowKey: rowKeyNew, rowData: rowDataNew, base: oldUpdatedAt, baseRow: cacheJournalJSON(columns, "OLD"), newRow: rowDataNew},
			{operation: "delete", rowKey: rowKeyOld, rowData: `json_object()`, base: oldUpdatedAt, baseRow: cacheJournalJSON(columns, "OLD")},
		}
		for _, definition := range definitions {
			base := definition.base
			if base == "" {
				base = `''`
			}
			statement := `CREATE TRIGGER ` + quoteCacheIdentifier(prefix+definition.operation) +
				` AFTER ` + strings.ToUpper(definition.operation) + ` ON ` + quoteCacheIdentifier(table) +
				` WHEN (SELECT degraded FROM mirror_state WHERE id=1)=1 AND (SELECT syncing FROM mirror_state WHERE id=1)=0 BEGIN ` +
				`INSERT INTO mirror_journal(table_name,row_key,op,row_data,base_updated_at,base_row,new_row,written_at) VALUES(` +
				sqlLiteral(table) + `,` + definition.rowKey + `,` + sqlLiteral(definition.operation) + `,` + definition.rowData + `,` + base +
				`,` + nullableJSON(definition.baseRow) + `,` + nullableJSON(definition.newRow) + `,strftime('%Y-%m-%dT%H:%M:%fZ','now')); END`
			if _, err := cache.writeConn.Exec(statement); err != nil {
				return fmt.Errorf("create trigger %s: %w", prefix+definition.operation, err)
			}
		}
	}
	return nil
}

func nullableJSON(value string) string {
	if value == "" {
		return `NULL`
	}
	return value
}

func cacheJournalJSON(columns []cacheColumn, prefix string) string {
	parts := make([]string, 0, len(columns)*2)
	for _, column := range columns {
		value := prefix + "." + quoteCacheIdentifier(column.name)
		encoded := `json(CASE WHEN typeof(` + value + `)='blob' THEN json_object('__mirror_blob_hex__',hex(` + value + `)) ELSE json_quote(` + value + `) END)`
		parts = append(parts, sqlLiteral(column.name), encoded)
	}
	return `json_object(` + strings.Join(parts, ",") + `)`
}

func sqlLiteral(value string) string {
	return `'` + strings.ReplaceAll(value, `'`, `''`) + `'`
}

func cacheDirtyMarkerExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func parseCacheDuration(value string, fallback time.Duration) time.Duration {
	duration, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil || duration <= 0 {
		return fallback
	}
	return duration
}

func (cache *remoteSQLiteCache) close() error {
	if cache == nil {
		return nil
	}
	cache.closed.Do(func() {
		if cache.started.Load() {
			close(cache.stop)
			<-cache.done
		}
	})
	return errors.Join(cache.readConn.Close(), cache.writeConn.Close())
}

func (cache *remoteSQLiteCache) start(db *DB) {
	if cache.started.CompareAndSwap(false, true) {
		go cache.run(db)
	}
}

func (cache *remoteSQLiteCache) run(db *DB) {
	defer close(cache.done)
	ticker := time.NewTicker(cache.interval)
	defer ticker.Stop()
	var lastDegradedNotice time.Time
	for {
		select {
		case <-cache.stop:
			return
		case <-ticker.C:
		case <-cache.wake:
		}
		if cache.bulkWrites.Load() > 0 {
			continue
		}
		if db.RemoteOffline() {
			since, _, _ := db.RemoteRecoveryStats()
			if lastDegradedNotice.IsZero() {
				lastDegradedNotice = since
			}
			if !lastDegradedNotice.IsZero() && time.Since(lastDegradedNotice) >= 15*time.Minute {
				log.Printf("ERROR: Database degraded: the remote database is unreachable (remote connection probe failed); running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns.")
				lastDegradedNotice = time.Now()
			}
		}
		recovering := db.remoteRecoveryPending.Load()
		if recovering {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
			replayErr := cache.replayJournal(ctx, db)
			cancel()
			if replayErr != nil {
				if db.remoteCachePingFailed() {
					db.markRemoteDegraded("remote journal replay failed")
				}
				cache.warnSyncFailure(replayErr)
				continue
			}
			db.remoteRecoveryRunning.Store(true)
			cache.forceFull.Store(true)
		}
		err, completed := cache.syncWhileMonitoringRemote(db, ticker)
		if !completed {
			if recovering {
				db.remoteRecoveryRunning.Store(false)
			}
			return
		}
		if err != nil {
			if recovering {
				db.remoteRecoveryRunning.Store(false)
			}
			if db.remoteCachePingFailed() {
				db.markRemoteDegraded("remote mirror synchronization failed")
			}
			cache.warnSyncFailure(err)
			continue
		}
		if db.SchemaDegraded() {
			if recovering {
				db.remoteRecoveryRunning.Store(false)
			}
			continue
		}
		if recoveryErr := db.finishRemoteRecovery(); recoveryErr != nil {
			db.markRemoteDegraded("remote recovery finalization failed")
			cache.warnSyncFailure(recoveryErr)
			continue
		}
		cache.forceFull.Store(false)
		cache.remoteDown.Store(false)
	}
}

type mirrorJournalEntry struct {
	seq           int64
	table         string
	rowKey        string
	operation     string
	rowData       string
	baseUpdatedAt string
	baseRow       string
	newRow        string
}

func (cache *remoteSQLiteCache) replayJournal(ctx context.Context, db *DB) error {
	for {
		entry, found, err := cache.nextJournalEntry(ctx)
		if err != nil || !found {
			return err
		}
		conflict, localUpdatedAt, remoteUpdatedAt, err := cache.applyJournalEntry(ctx, db, entry)
		if err != nil {
			return fmt.Errorf("replay remote mirror journal entry %d: %w", entry.seq, err)
		}
		if conflict {
			key := map[string]any{}
			if err := json.Unmarshal([]byte(entry.rowKey), &key); err != nil {
				return fmt.Errorf("decode journal row key %d: %w", entry.seq, err)
			}
			details, err := json.Marshal(map[string]any{
				"table": entry.table, "row_key": key,
				"local_updated_at": localUpdatedAt, "remote_updated_at": remoteUpdatedAt,
			})
			if err != nil {
				return fmt.Errorf("encode journal conflict details: %w", err)
			}
			if err := db.LogAudit(AuditEvent{
				Level: "warning", Category: "system", Action: "db.sync_conflict",
				ActorType: "system", TargetType: entry.table, TargetID: entry.rowKey,
				Details: string(details), Success: false,
			}); err != nil {
				return fmt.Errorf("audit remote mirror journal conflict: %w", err)
			}
		}
		if _, err := cache.writeConn.ExecContext(ctx, `DELETE FROM mirror_journal WHERE seq=?`, entry.seq); err != nil {
			return fmt.Errorf("remove applied mirror journal entry %d: %w", entry.seq, err)
		}
		cache.replayed.Add(1)
		if conflict {
			cache.conflicts.Add(1)
		}
	}
}

func (cache *remoteSQLiteCache) nextJournalEntry(ctx context.Context) (mirrorJournalEntry, bool, error) {
	var entry mirrorJournalEntry
	err := cache.readConn.QueryRowContext(ctx, `SELECT seq,table_name,row_key,op,row_data,base_updated_at,COALESCE(base_row,''),COALESCE(new_row,'') FROM mirror_journal ORDER BY seq LIMIT 1`).Scan(
		&entry.seq, &entry.table, &entry.rowKey, &entry.operation, &entry.rowData, &entry.baseUpdatedAt, &entry.baseRow, &entry.newRow,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return mirrorJournalEntry{}, false, nil
	}
	if err != nil {
		return mirrorJournalEntry{}, false, err
	}
	if !cacheableTable(entry.table) || entry.operation != "insert" && entry.operation != "update" && entry.operation != "delete" {
		return mirrorJournalEntry{}, false, fmt.Errorf("invalid journal entry %d", entry.seq)
	}
	return entry, true, nil
}

func (cache *remoteSQLiteCache) applyJournalEntry(ctx context.Context, db *DB, entry mirrorJournalEntry) (bool, string, string, error) {
	var key map[string]any
	if err := json.Unmarshal([]byte(entry.rowKey), &key); err != nil || len(key) == 0 {
		return false, "", "", fmt.Errorf("decode row key: %w", err)
	}
	var row map[string]any
	decoder := json.NewDecoder(strings.NewReader(entry.rowData))
	decoder.UseNumber()
	if err := decoder.Decode(&row); err != nil {
		return false, "", "", fmt.Errorf("decode row data: %w", err)
	}
	columns, err := cache.columns(ctx, entry.table)
	if err != nil {
		return false, "", "", err
	}
	hasUpdatedAt := false
	for _, column := range columns {
		hasUpdatedAt = hasUpdatedAt || strings.EqualFold(column.name, "updated_at")
	}
	keys := make([]string, 0, len(key))
	for name := range key {
		if !cacheIdentifier.MatchString(name) {
			return false, "", "", fmt.Errorf("invalid primary key column")
		}
		keys = append(keys, name)
	}
	sort.Strings(keys)
	where := make([]string, 0, len(keys))
	keyArgs := make([]any, 0, len(keys))
	for _, name := range keys {
		where = append(where, quoteRemoteCacheIdentifier(name, db.dialect)+"=?")
		keyArgs = append(keyArgs, mirrorJournalValue(key[name]))
	}
	remoteTable := quoteRemoteCacheIdentifier(databaseObjectName(entry.table, true), db.dialect)
	tx, err := db.writeConn.BeginTx(ctx, nil)
	if err != nil {
		return false, "", "", err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	remoteUpdatedAt := ""
	exists := true
	selectColumns := make([]string, len(columns))
	for index, column := range columns {
		selectColumns[index] = quoteRemoteCacheIdentifier(column.name, db.dialect)
	}
	query := `SELECT ` + strings.Join(selectColumns, ",") + ` FROM ` + remoteTable + ` WHERE ` + strings.Join(where, " AND ")
	currentRow, readErr := scanJournalRow(tx, ctx, query, keyArgs, columns)
	if readErr != nil {
		if errors.Is(readErr, sql.ErrNoRows) {
			exists = false
		} else {
			return false, "", "", readErr
		}
	}
	if exists {
		remoteUpdatedAt = fmt.Sprint(currentRow["updated_at"])
	}
	localUpdatedAt := entry.baseUpdatedAt
	if value, ok := row["updated_at"]; ok {
		localUpdatedAt, _ = value.(string)
	}
	newRow, err := decodeJournalRow(entry.newRow)
	if err != nil && entry.newRow != "" {
		return false, "", "", fmt.Errorf("decode journal new row: %w", err)
	}
	if newRow == nil && entry.operation != "delete" {
		newRow = row
	}
	baseRow, err := decodeJournalRow(entry.baseRow)
	if err != nil && entry.baseRow != "" {
		return false, "", "", fmt.Errorf("decode journal base row: %w", err)
	}
	conflict := false
	alreadyApplied := false
	switch entry.operation {
	case "insert":
		alreadyApplied = exists && journalRowsEqual(currentRow, newRow)
		if exists && !alreadyApplied && entry.newRow == "" && hasUpdatedAt {
			alreadyApplied = remoteUpdatedAt == localUpdatedAt
		}
		conflict = exists && !alreadyApplied
	case "update":
		alreadyApplied = exists && journalRowsEqual(currentRow, newRow)
		if exists && !alreadyApplied && entry.newRow == "" && hasUpdatedAt {
			alreadyApplied = remoteUpdatedAt == localUpdatedAt
		}
		baseMatches := exists && (hasUpdatedAt && remoteUpdatedAt == entry.baseUpdatedAt || !hasUpdatedAt && journalRowsEqual(currentRow, baseRow))
		conflict = !alreadyApplied && !baseMatches
	case "delete":
		alreadyApplied = !exists
		baseMatches := exists && (hasUpdatedAt && remoteUpdatedAt == entry.baseUpdatedAt || !hasUpdatedAt && journalRowsEqual(currentRow, baseRow))
		conflict = !alreadyApplied && !baseMatches
	}
	if !conflict && !alreadyApplied {
		switch entry.operation {
		case "insert":
			if err := mirrorJournalInsert(ctx, tx, remoteTable, row, db.dialect); err != nil {
				return false, "", "", err
			}
		case "update":
			if err := mirrorJournalUpdate(ctx, tx, remoteTable, row, key, keys, db.dialect); err != nil {
				return false, "", "", err
			}
		case "delete":
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+remoteTable+` WHERE `+strings.Join(where, " AND "), keyArgs...); err != nil {
				return false, "", "", err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return false, "", "", err
	}
	committed = true
	return conflict, localUpdatedAt, remoteUpdatedAt, nil
}

func scanJournalRow(tx *sql.Tx, ctx context.Context, query string, args []any, columns []cacheColumn) (map[string]any, error) {
	values := make([]any, len(columns))
	destinations := make([]any, len(columns))
	for index := range values {
		destinations[index] = &values[index]
	}
	if err := tx.QueryRowContext(ctx, query, args...).Scan(destinations...); err != nil {
		return nil, err
	}
	return normalizeJournalRow(columns, values), nil
}

func normalizeJournalRow(columns []cacheColumn, values []any) map[string]any {
	row := make(map[string]any, len(columns))
	for index, column := range columns {
		value := values[index]
		if bytes, ok := value.([]byte); ok && !strings.Contains(strings.ToUpper(column.columnType), "BLOB") {
			value = string(bytes)
		}
		row[column.name] = value
	}
	return row
}

func decodeJournalRow(encoded string) (map[string]any, error) {
	if encoded == "" {
		return nil, nil
	}
	var row map[string]any
	decoder := json.NewDecoder(strings.NewReader(encoded))
	decoder.UseNumber()
	if err := decoder.Decode(&row); err != nil {
		return nil, err
	}
	return row, nil
}

func journalRowsEqual(left, right map[string]any) bool {
	if len(left) != len(right) {
		return false
	}
	for name, value := range left {
		other, ok := right[name]
		if !ok || !reflect.DeepEqual(normalizeJournalValue(value), normalizeJournalValue(other)) {
			return false
		}
	}
	return true
}

func normalizeJournalValue(value any) any {
	switch typed := value.(type) {
	case []byte:
		return map[string]any{"__mirror_blob_hex__": hex.EncodeToString(typed)}
	case json.Number:
		if integer, err := typed.Int64(); err == nil {
			return integer
		}
		if decimal, err := typed.Float64(); err == nil {
			return decimal
		}
	}
	return value
}

func mirrorJournalInsert(ctx context.Context, tx *sql.Tx, table string, row map[string]any, dialect sqlDialect) error {
	columns := make([]string, 0, len(row))
	for name := range row {
		if !cacheIdentifier.MatchString(name) {
			return fmt.Errorf("invalid journal data column")
		}
		columns = append(columns, name)
	}
	sort.Strings(columns)
	if len(columns) == 0 {
		return fmt.Errorf("journal insert has no columns")
	}
	quoted := make([]string, len(columns))
	placeholders := make([]string, len(columns))
	args := make([]any, len(columns))
	for index, name := range columns {
		quoted[index] = quoteRemoteCacheIdentifier(name, dialect)
		placeholders[index] = "?"
		args[index] = mirrorJournalValue(row[name])
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO `+table+`(`+strings.Join(quoted, ",")+`) VALUES(`+strings.Join(placeholders, ",")+`)`, args...)
	return err
}

func mirrorJournalUpdate(ctx context.Context, tx *sql.Tx, table string, row, key map[string]any, keys []string, dialect sqlDialect) error {
	keySet := make(map[string]bool, len(keys))
	for _, name := range keys {
		keySet[name] = true
	}
	columns := make([]string, 0, len(row))
	for name := range row {
		if !keySet[name] {
			columns = append(columns, name)
		}
	}
	sort.Strings(columns)
	if len(columns) == 0 {
		return nil
	}
	assignments := make([]string, len(columns))
	args := make([]any, 0, len(columns)+len(keys))
	for index, name := range columns {
		assignments[index] = quoteRemoteCacheIdentifier(name, dialect) + "=?"
		args = append(args, mirrorJournalValue(row[name]))
	}
	where := make([]string, len(keys))
	for index, name := range keys {
		where[index] = quoteRemoteCacheIdentifier(name, dialect) + "=?"
		args = append(args, mirrorJournalValue(key[name]))
	}
	_, err := tx.ExecContext(ctx, `UPDATE `+table+` SET `+strings.Join(assignments, ",")+` WHERE `+strings.Join(where, " AND "), args...)
	return err
}

func mirrorJournalValue(value any) any {
	switch typed := value.(type) {
	case json.Number:
		if integer, err := typed.Int64(); err == nil {
			return integer
		}
		if decimal, err := typed.Float64(); err == nil {
			return decimal
		}
		return typed.String()
	case map[string]any:
		if encoded, ok := typed["__mirror_blob_hex__"].(string); ok {
			decoded, err := hex.DecodeString(encoded)
			if err == nil {
				return decoded
			}
		}
	}
	return value
}

func (cache *remoteSQLiteCache) syncWhileMonitoringRemote(db *DB, ticker *time.Ticker) (error, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	syncResult := make(chan error, 1)
	go func() { syncResult <- cache.sync(ctx, db) }()
	for {
		select {
		case <-cache.stop:
			cancel()
			if syncErr := <-syncResult; syncErr != nil && !errors.Is(syncErr, context.Canceled) {
				cache.warnSyncFailure(syncErr)
			}
			return nil, false
		case <-ticker.C:
			if db.remoteCachePingFailed() {
				db.markRemoteDegraded("remote mirror synchronization failed")
				cancel()
			}
		case err := <-syncResult:
			return err, true
		}
	}
}

func (cache *remoteSQLiteCache) warnSyncFailure(err error) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if time.Since(cache.lastWarning) < time.Minute {
		return
	}
	cache.lastWarning = time.Now()
	log.Printf("WARN: remote database SQLite cache synchronization failed: %v", err)
}

func (cache *remoteSQLiteCache) invalidate() {
	if cache == nil {
		return
	}
	cache.markDirty()
	cache.wakeSync()
}

func (cache *remoteSQLiteCache) invalidateWithoutWake() {
	if cache == nil {
		return
	}
	cache.markDirty()
}

func (cache *remoteSQLiteCache) markDirty() {
	cache.dirtyMu.Lock()
	cache.allDirty.Store(true)
	cache.generation.Add(1)
	err := cache.persistDirtyMarker()
	cache.dirtyMu.Unlock()
	if err != nil {
		cache.warnSyncFailure(fmt.Errorf("persist cache dirty state: %w", err))
	}
}

func (cache *remoteSQLiteCache) wakeSync() {
	if cache == nil {
		return
	}
	select {
	case cache.wake <- struct{}{}:
	default:
	}
}

func (db *DB) beginBulkCacheUpdate() func() {
	if db == nil || !db.remote || db.cache == nil {
		return func() {}
	}
	db.cache.bulkWrites.Add(1)
	return func() {
		if db.cache.bulkWrites.Add(-1) == 0 {
			db.cache.wakeSync()
		}
	}
}

// BeginBulkCacheUpdate defers remote cache reconciliation until the returned
// function is called. Use it while a startup or bulk operation performs writes.
func (db *DB) BeginBulkCacheUpdate() func() {
	return db.beginBulkCacheUpdate()
}

func (cache *remoteSQLiteCache) persistDirtyMarker() error {
	file, err := os.OpenFile(cache.dirtyPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err == nil {
		_, err = file.WriteString("dirty\n")
		if err == nil {
			err = file.Sync()
		}
		err = errors.Join(err, file.Close())
	}
	return err
}

func (cache *remoteSQLiteCache) clearDirtyIfGeneration(generation uint64) error {
	cache.dirtyMu.Lock()
	defer cache.dirtyMu.Unlock()
	if cache.generation.Load() != generation {
		return nil
	}
	if err := os.Remove(cache.dirtyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		cache.allDirty.Store(true)
		return fmt.Errorf("clear cache dirty marker: %w", err)
	}
	cache.allDirty.Store(false)
	return nil
}

func (cache *remoteSQLiteCache) canServe(query string) bool {
	if cache == nil || cache.allDirty.Load() {
		return false
	}
	tables, ok := queryCacheTables(query)
	if !ok || len(tables) == 0 {
		return false
	}
	for _, table := range tables {
		metaTable := table
		if strings.HasPrefix(metaTable, "manpages_fts") {
			metaTable = "manpages"
		}
		if !cacheableTable(metaTable) {
			return false
		}
		var syncedAt string
		var dirty int
		if err := cache.readConn.QueryRow(`SELECT synced_at,dirty FROM cache_meta WHERE table_name=?`, metaTable).Scan(&syncedAt, &dirty); err != nil || dirty != 0 {
			return false
		}
		parsed, err := time.Parse(time.RFC3339Nano, syncedAt)
		if err != nil || time.Until(parsed) > time.Minute || (!cache.remoteDown.Load() && time.Since(parsed) > cache.maxAge) {
			return false
		}
	}
	return true
}

func queryCacheTables(query string) ([]string, bool) {
	tokens := lexSQL(query)
	if len(tokens) == 0 || strings.EqualFold(tokens[0].text, "WITH") {
		return nil, false
	}
	tables := make(map[string]struct{})
	fromRegion := false
	expectTable := false
	for index, token := range tokens {
		if token.kind != 'w' {
			if fromRegion && token.kind == ',' {
				expectTable = true
			}
			if expectTable && token.kind == '(' {
				expectTable = false
			}
			continue
		}
		word := strings.ToUpper(token.text)
		if expectTable {
			if word == "ONLY" || word == "LATERAL" {
				continue
			}
			if word == "SELECT" || word == "FROM" {
				continue
			}
			name := strings.Trim(token.text, "`\"[]")
			if index+1 < len(tokens) && tokens[index+1].kind == '(' {
				expectTable = false
				continue
			}
			if dot := strings.LastIndexByte(name, '.'); dot >= 0 {
				name = name[dot+1:]
			}
			name = strings.ToLower(name)
			if !cacheIdentifier.MatchString(name) || strings.HasPrefix(name, "sqlite_") || strings.HasPrefix(name, "pragma_") {
				return nil, false
			}
			tables[name] = struct{}{}
			expectTable = false
			fromRegion = true
			continue
		}
		switch word {
		case "FROM", "JOIN":
			expectTable = true
			fromRegion = true
		case "WHERE", "GROUP", "HAVING", "ORDER", "LIMIT", "OFFSET", "UNION", "EXCEPT", "INTERSECT", "WINDOW", "RETURNING", "ON":
			fromRegion = false
		}
	}
	if len(tables) == 0 {
		return nil, false
	}
	out := make([]string, 0, len(tables))
	for table := range tables {
		out = append(out, table)
	}
	sort.Strings(out)
	return out, true
}

func cacheableTable(table string) bool {
	if !cacheIdentifier.MatchString(table) {
		return false
	}
	lower := strings.ToLower(table)
	return lower != "rate_limits" && lower != "cache_meta" && lower != "mirror_journal" && lower != "mirror_state" &&
		!strings.HasPrefix(lower, "sqlite_") &&
		!strings.HasPrefix(lower, "pragma_")
}

func (cache *remoteSQLiteCache) sync(ctx context.Context, db *DB) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := cache.validateSync(ctx, db); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-cache.syncLock:
	}
	defer func() { cache.syncLock <- struct{}{} }()
	syncCtx, cancel := context.WithCancel(ctx)
	clearCancel := cache.registerSyncCancel(cancel)
	defer func() {
		clearCancel()
		cancel()
	}()
	return cache.syncLocked(syncCtx, db)
}

func (cache *remoteSQLiteCache) syncIfIdle(ctx context.Context, db *DB) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := cache.validateSync(ctx, db); err != nil {
		return true, err
	}
	select {
	case <-cache.syncLock:
		defer func() { cache.syncLock <- struct{}{} }()
		syncCtx, cancel := context.WithCancel(ctx)
		clearCancel := cache.registerSyncCancel(cancel)
		defer func() {
			clearCancel()
			cancel()
		}()
		return true, cache.syncLocked(syncCtx, db)
	default:
		return false, nil
	}
}

func (cache *remoteSQLiteCache) registerSyncCancel(cancel context.CancelFunc) func() {
	cache.syncCancelMu.Lock()
	cache.syncCancel = cancel
	cache.syncCancelMu.Unlock()
	return func() {
		cache.syncCancelMu.Lock()
		cache.syncCancel = nil
		cache.syncCancelMu.Unlock()
	}
}

func (cache *remoteSQLiteCache) cancelSync() {
	cache.syncCancelMu.Lock()
	cancel := cache.syncCancel
	cache.syncCancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (cache *remoteSQLiteCache) validateSync(ctx context.Context, db *DB) error {
	if cache == nil || db == nil || !db.remote || db.readConn == nil {
		return fmt.Errorf("remote database cache requires an open libSQL database")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func (cache *remoteSQLiteCache) syncLocked(ctx context.Context, db *DB) error {
	return cache.syncUntilStable(ctx, func() error {
		return cache.syncPass(ctx, db)
	})
}

func (cache *remoteSQLiteCache) syncUntilStable(ctx context.Context, syncPass func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	startGeneration := cache.generation.Load()
	if err := syncPass(); err != nil {
		return err
	}
	if cache.generation.Load() != startGeneration {
		cache.wakeSync()
		return nil
	}
	if err := cache.clearDirtyIfGeneration(startGeneration); err != nil {
		return err
	}
	if cache.generation.Load() != startGeneration || cache.allDirty.Load() {
		cache.wakeSync()
	}
	return nil
}

func (cache *remoteSQLiteCache) syncPass(ctx context.Context, db *DB) error {
	localTables, err := cache.tableNames(ctx)
	if err != nil {
		return err
	}
	remoteTables, err := remoteCacheTableNames(ctx, db.readConn, db.dialect)
	if err != nil {
		return fmt.Errorf("list remote tables: %w", redactLibSQLError(err, ""))
	}
	var tables []string
	for _, table := range localTables {
		if !cacheableTable(table) || strings.HasPrefix(table, "manpages_fts") {
			continue
		}
		if remoteTables[table] {
			tables = append(tables, table)
		}
	}
	sort.Strings(tables)
	tables, err = cacheTablesInForeignKeyOrder(ctx, cache.readConn, tables)
	if err != nil {
		return fmt.Errorf("order cache tables by foreign-key dependency: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, table := range tables {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Keep the transaction alive long enough to roll it back after an
		// individual remote query reaches its deadline.
		tx, err := cache.writeConn.BeginTx(context.Background(), nil)
		if err != nil {
			return fmt.Errorf("begin cache synchronization transaction for %s: %w", table, err)
		}
		if _, err := tx.ExecContext(ctx, `PRAGMA defer_foreign_keys=ON`); err != nil {
			return fmt.Errorf("defer cache foreign keys for %s: %w", table, errors.Join(err, rollbackRemoteCacheTransaction(cache.writeConn, tx)))
		}
		if _, err := tx.ExecContext(ctx, `UPDATE mirror_state SET syncing=1 WHERE id=1`); err != nil {
			return fmt.Errorf("mark mirror synchronization in progress for %s: %w", table, errors.Join(err, rollbackRemoteCacheTransaction(cache.writeConn, tx)))
		}
		if err := cache.syncTable(ctx, db.readConn, tx, table, now, db.dialect); err != nil {
			return fmt.Errorf("synchronize cached table %s: %w", table, errors.Join(err, rollbackRemoteCacheTransaction(cache.writeConn, tx)))
		}
		if table == "manpages" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO manpages_fts(manpages_fts) VALUES('rebuild')`); err != nil {
				return fmt.Errorf("rebuild cached man-page search index: %w", errors.Join(err, rollbackRemoteCacheTransaction(cache.writeConn, tx)))
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE mirror_state SET syncing=0 WHERE id=1`); err != nil {
			return fmt.Errorf("clear mirror synchronization state for %s: %w", table, errors.Join(err, rollbackRemoteCacheTransaction(cache.writeConn, tx)))
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit cache synchronization transaction for %s: %w", table, errors.Join(err, rollbackRemoteCacheTransaction(cache.writeConn, tx)))
		}
	}
	return nil
}

func cacheTablesInForeignKeyOrder(ctx context.Context, conn *sql.DB, tables []string) ([]string, error) {
	included := make(map[string]bool, len(tables))
	dependencies := make(map[string]map[string]bool, len(tables))
	for _, table := range tables {
		included[table] = true
	}
	for _, table := range tables {
		rows, err := conn.QueryContext(ctx, `PRAGMA foreign_key_list(`+quoteCacheIdentifier(table)+`)`)
		if err != nil {
			return nil, fmt.Errorf("inspect foreign keys for %s: %w", table, err)
		}
		for rows.Next() {
			var id, sequence int
			var parent, from, to, onUpdate, onDelete, match string
			if err := rows.Scan(&id, &sequence, &parent, &from, &to, &onUpdate, &onDelete, &match); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("read foreign keys for %s: %w", table, err)
			}
			if included[parent] && parent != table {
				if dependencies[table] == nil {
					dependencies[table] = make(map[string]bool)
				}
				dependencies[table][parent] = true
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("finish foreign-key lookup for %s: %w", table, err)
		}
	}

	remaining := make(map[string]bool, len(tables))
	for _, table := range tables {
		remaining[table] = true
	}
	ordered := make([]string, 0, len(tables))
	for len(remaining) > 0 {
		var ready []string
		for table := range remaining {
			blocked := false
			for parent := range dependencies[table] {
				if remaining[parent] {
					blocked = true
					break
				}
			}
			if !blocked {
				ready = append(ready, table)
			}
		}
		if len(ready) == 0 {
			return nil, fmt.Errorf("foreign-key dependency cycle among %d tables", len(remaining))
		}
		sort.Strings(ready)
		for _, table := range ready {
			ordered = append(ordered, table)
			delete(remaining, table)
		}
	}
	return ordered, nil
}

func rollbackRemoteCacheTransaction(writeConn *sql.DB, tx *sql.Tx) error {
	rollbackErr := tx.Rollback()
	_, cleanupErr := writeConn.ExecContext(context.Background(), `ROLLBACK`)
	if cleanupErr != nil && !strings.Contains(strings.ToLower(cleanupErr.Error()), "no transaction is active") {
		return errors.Join(rollbackErr, fmt.Errorf("reset cache writer transaction: %w", cleanupErr))
	}
	if errors.Is(rollbackErr, sql.ErrTxDone) {
		return nil
	}
	return rollbackErr
}

func containsCacheTable(tables []string, target string) bool {
	for _, table := range tables {
		if table == target {
			return true
		}
	}
	return false
}

func (cache *remoteSQLiteCache) tableNames(ctx context.Context) ([]string, error) {
	rows, err := cache.readConn.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			return nil, err
		}
		tables = append(tables, table)
	}
	return tables, rows.Err()
}

func remoteCacheTableNames(ctx context.Context, remote *sql.DB, dialect sqlDialect) (map[string]bool, error) {
	query := `SELECT name FROM sqlite_master WHERE type='table' AND substr(name,1,4)='srv_' ORDER BY name`
	if dialect != "" && dialect != dialectSQLite && dialect != dialectLibSQL {
		schema := "current_schema()"
		switch dialect {
		case dialectMySQL:
			schema = "DATABASE()"
		case dialectMSSQL:
			schema = "N'dbo'"
		}
		query = "SELECT table_name FROM information_schema.tables WHERE table_schema = " + schema + " AND table_type = 'BASE TABLE' AND SUBSTRING(table_name,1,4)='srv_' ORDER BY table_name"
	}
	rows, err := remote.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	tables := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		name = strings.TrimPrefix(name, "srv_")
		if cacheIdentifier.MatchString(name) {
			tables[name] = true
		}
	}
	return tables, rows.Err()
}

type cacheColumn struct {
	name       string
	columnType string
	primaryKey int
}

func (cache *remoteSQLiteCache) tableNeedsFullSync(metaErr error, updatedAt bool, primaryKeyCount, dirty int) bool {
	return cache.forceFull.Load() || errors.Is(metaErr, sql.ErrNoRows) || !updatedAt || primaryKeyCount == 0 || dirty != 0
}

func (cache *remoteSQLiteCache) syncTable(ctx context.Context, remote *sql.DB, tx *sql.Tx, table, syncedAt string, dialect sqlDialect) error {
	columns, err := cache.columns(ctx, table)
	if err != nil {
		return err
	}
	if len(columns) == 0 {
		return fmt.Errorf("table has no columns")
	}
	columnNames := make([]string, 0, len(columns))
	primaryKey := make([]cacheColumn, 0, len(columns))
	updatedAt := false
	for _, column := range columns {
		columnNames = append(columnNames, quoteRemoteCacheIdentifier(column.name, dialect))
		if column.primaryKey > 0 {
			primaryKey = append(primaryKey, column)
		}
		if strings.EqualFold(column.name, "updated_at") {
			updatedAt = true
		}
	}
	sort.Slice(primaryKey, func(i, j int) bool { return primaryKey[i].primaryKey < primaryKey[j].primaryKey })
	var watermark string
	var synced string
	var dirty int
	metaErr := tx.QueryRowContext(ctx, `SELECT watermark,synced_at,dirty FROM cache_meta WHERE table_name=?`, table).Scan(&watermark, &synced, &dirty)
	full := cache.tableNeedsFullSync(metaErr, updatedAt, len(primaryKey), dirty)
	if metaErr != nil && !errors.Is(metaErr, sql.ErrNoRows) {
		return metaErr
	}
	var nextWatermark string
	if updatedAt {
		var remoteWatermark sql.NullString
		query := `SELECT MAX(` + quoteRemoteCacheIdentifier("updated_at", dialect) + `) FROM ` + quoteRemoteCacheIdentifier(databaseObjectName(table, true), dialect)
		if err := remote.QueryRowContext(ctx, query).Scan(&remoteWatermark); err != nil {
			return redactLibSQLError(err, "")
		}
		if remoteWatermark.Valid {
			nextWatermark = remoteWatermark.String
		}
	}
	if full {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+quoteCacheIdentifier(table)); err != nil {
			return err
		}
	}
	primaryKeyIndexes := make([]int, len(primaryKey))
	for index, key := range primaryKey {
		for columnIndex, column := range columns {
			if column.name == key.name {
				primaryKeyIndexes[index] = columnIndex
				break
			}
		}
	}
	var cursor []any
	var offset int
	pageSize := remoteCacheSyncPageSize
	readRows := full || !updatedAt || nextWatermark != watermark
	for readRows {
		query, args := remoteCachePageQuery(table, columnNames, updatedAt, full, watermark, nextWatermark, primaryKey, cursor, pageSize, offset, dialect)
		rows, err := remote.QueryContext(ctx, query, args...)
		if err != nil {
			if isRemoteResponseTooLarge(err) && pageSize > 1 {
				pageSize /= 2
				continue
			}
			return redactLibSQLError(err, "")
		}
		var pageCount int
		var nextCursor []any
		pageRows := make([][]any, 0, pageSize)
		for rows.Next() {
			values := make([]any, len(columns))
			destinations := make([]any, len(values))
			for index := range values {
				destinations[index] = &values[index]
			}
			if err := rows.Scan(destinations...); err != nil {
				_ = rows.Close()
				return err
			}
			pageRows = append(pageRows, values)
			pageCount++
			if len(primaryKeyIndexes) > 0 {
				nextCursor = make([]any, len(primaryKeyIndexes))
				for index, columnIndex := range primaryKeyIndexes {
					nextCursor[index] = values[columnIndex]
				}
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			if isRemoteResponseTooLarge(err) && pageSize > 1 {
				pageSize /= 2
				continue
			}
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, values := range pageRows {
			for index, column := range columns {
				if !strings.Contains(strings.ToUpper(column.columnType), "BLOB") {
					if bytes, ok := values[index].([]byte); ok {
						values[index] = string(bytes)
					}
				}
			}
		}
		rowsPerInsert := remoteCacheInsertVariableLimit / len(columns)
		if rowsPerInsert < 1 {
			rowsPerInsert = 1
		}
		for start := 0; start < len(pageRows); start += rowsPerInsert {
			end := min(start+rowsPerInsert, len(pageRows))
			batch := pageRows[start:end]
			batchValues := make([]any, 0, len(batch)*len(columns))
			for _, values := range batch {
				batchValues = append(batchValues, values...)
			}
			batchSQL := cacheUpsertSQL(table, columnNames, primaryKey, len(batch))
			if _, err := tx.ExecContext(ctx, batchSQL, batchValues...); err != nil {
				return fmt.Errorf("write local cache batch: %w", err)
			}
		}
		if pageCount == 0 {
			break
		}
		if len(primaryKeyIndexes) > 0 {
			cursor = nextCursor
		} else {
			offset += pageCount
		}
		if pageCount < pageSize {
			break
		}
	}
	if len(primaryKey) > 0 && !full {
		if err := cache.reconcileDeletes(ctx, remote, tx, table, primaryKey, dialect); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO cache_meta(table_name,synced_at,watermark,dirty) VALUES(?,?,?,0)
		ON CONFLICT(table_name) DO UPDATE SET synced_at=excluded.synced_at,watermark=excluded.watermark,dirty=0`, table, syncedAt, nextWatermark)
	return err
}

func remoteCachePageQuery(table string, columnNames []string, updatedAt, full bool, watermark, upperWatermark string, primaryKey []cacheColumn, cursor []any, limit, offset int, dialect sqlDialect) (string, []any) {
	query := `SELECT ` + strings.Join(columnNames, ",") + ` FROM ` + quoteRemoteCacheIdentifier(databaseObjectName(table, true), dialect)
	var args []any
	whereAdded := false
	if updatedAt && !full && watermark != "" && upperWatermark != "" {
		query += ` WHERE ` + quoteRemoteCacheIdentifier("updated_at", dialect) + ` >= ? AND ` + quoteRemoteCacheIdentifier("updated_at", dialect) + ` <= ?`
		args = append(args, watermark, upperWatermark)
		whereAdded = true
	}
	if len(primaryKey) > 0 {
		keyNames := make([]string, len(primaryKey))
		for index, key := range primaryKey {
			keyNames[index] = quoteRemoteCacheIdentifier(key.name, dialect)
		}
		if len(cursor) > 0 {
			if dialect == dialectMSSQL && len(cursor) > 1 {
				var comparisons []string
				for index := range cursor {
					parts := make([]string, 0, index+1)
					for equalIndex := 0; equalIndex < index; equalIndex++ {
						parts = append(parts, keyNames[equalIndex]+" = ?")
						args = append(args, cursor[equalIndex])
					}
					parts = append(parts, keyNames[index]+" > ?")
					args = append(args, cursor[index])
					comparisons = append(comparisons, "("+strings.Join(parts, " AND ")+")")
				}
				separator := " WHERE "
				if whereAdded {
					separator = " AND "
				}
				query += separator + "(" + strings.Join(comparisons, " OR ") + ")"
			} else if len(cursor) == 1 {
				if whereAdded {
					query += ` AND ` + keyNames[0] + ` > ?`
				} else {
					query += ` WHERE ` + keyNames[0] + ` > ?`
				}
				args = append(args, cursor...)
			} else {
				placeholders := strings.TrimSuffix(strings.Repeat("?,", len(cursor)), ",")
				if whereAdded {
					query += ` AND `
				} else {
					query += ` WHERE `
				}
				query += `(` + strings.Join(keyNames, ",") + `) > (` + placeholders + `)`
				args = append(args, cursor...)
			}
		}
		query += ` ORDER BY ` + strings.Join(keyNames, ",")
	} else if updatedAt {
		query += ` ORDER BY ` + quoteRemoteCacheIdentifier("updated_at", dialect)
	}
	if dialect == dialectMSSQL {
		if !strings.Contains(query, ` ORDER BY `) {
			query += ` ORDER BY (SELECT NULL)`
		}
		if len(primaryKey) == 0 {
			query += ` OFFSET ? ROWS FETCH NEXT ? ROWS ONLY`
			args = append(args, offset, limit)
		} else {
			query += ` OFFSET 0 ROWS FETCH NEXT ? ROWS ONLY`
			args = append(args, limit)
		}
	} else {
		query += ` LIMIT ?`
		args = append(args, limit)
		if len(primaryKey) == 0 {
			query += ` OFFSET ?`
			args = append(args, offset)
		}
	}
	return query, args
}

func isRemoteResponseTooLarge(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "response is too large")
}

func (cache *remoteSQLiteCache) columns(ctx context.Context, table string) ([]cacheColumn, error) {
	rows, err := cache.readConn.QueryContext(ctx, `PRAGMA table_info(`+quoteCacheIdentifier(table)+`)`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var columns []cacheColumn
	for rows.Next() {
		var cid, notNull, primary int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primary); err != nil {
			return nil, err
		}
		columns = append(columns, cacheColumn{name: name, columnType: columnType, primaryKey: primary})
	}
	return columns, rows.Err()
}

func cacheUpsertSQL(table string, columns []string, primaryKey []cacheColumn, rowCount int) string {
	rowValues := `(` + strings.TrimSuffix(strings.Repeat("?,", len(columns)), ",") + `)`
	placeholders := strings.TrimSuffix(strings.Repeat(rowValues+",", rowCount), ",")
	query := `INSERT INTO ` + quoteCacheIdentifier(table) + `(` + strings.Join(columns, ",") + `) VALUES` + placeholders
	if len(primaryKey) == 0 {
		return query
	}
	keys := make([]string, 0, len(primaryKey))
	keyNames := make(map[string]bool, len(primaryKey))
	for _, column := range primaryKey {
		name := quoteCacheIdentifier(column.name)
		keys = append(keys, name)
		keyNames[column.name] = true
	}
	var updates []string
	for _, column := range columns {
		name := strings.Trim(column, "\"")
		if keyNames[name] {
			continue
		}
		updates = append(updates, column+`=excluded.`+column)
	}
	query += ` ON CONFLICT(` + strings.Join(keys, ",") + `) `
	if len(updates) == 0 {
		return query + `DO NOTHING`
	}
	return query + `DO UPDATE SET ` + strings.Join(updates, ",")
}

func (cache *remoteSQLiteCache) reconcileDeletes(ctx context.Context, remote *sql.DB, tx *sql.Tx, table string, primaryKey []cacheColumn, dialect sqlDialect) error {
	keyColumns := make([]string, 0, len(primaryKey))
	for _, key := range primaryKey {
		keyColumns = append(keyColumns, quoteCacheIdentifier(key.name))
	}
	remoteKeyColumns := make([]string, len(primaryKey))
	for index, key := range primaryKey {
		remoteKeyColumns[index] = quoteRemoteCacheIdentifier(key.name, dialect)
	}
	remoteQuery := `SELECT ` + strings.Join(remoteKeyColumns, ",") + ` FROM ` + quoteRemoteCacheIdentifier(databaseObjectName(table, true), dialect)
	remoteRows, err := remote.QueryContext(ctx, remoteQuery)
	if err != nil {
		return redactLibSQLError(err, "")
	}
	remoteKeys := make(map[string]bool)
	for remoteRows.Next() {
		values := make([]any, len(primaryKey))
		destinations := make([]any, len(primaryKey))
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := remoteRows.Scan(destinations...); err != nil {
			_ = remoteRows.Close()
			return err
		}
		remoteKeys[cacheKey(values)] = true
	}
	if err := remoteRows.Err(); err != nil {
		_ = remoteRows.Close()
		return err
	}
	if err := remoteRows.Close(); err != nil {
		return err
	}
	localRows, err := tx.QueryContext(ctx, queryCacheLocalKeys(table, keyColumns))
	if err != nil {
		return err
	}
	deleteSQL := `DELETE FROM ` + quoteCacheIdentifier(table) + ` WHERE `
	conditions := make([]string, 0, len(primaryKey))
	for _, key := range primaryKey {
		conditions = append(conditions, quoteCacheIdentifier(key.name)+`=?`)
	}
	deleteSQL += strings.Join(conditions, ` AND `)
	for localRows.Next() {
		values := make([]any, len(primaryKey))
		destinations := make([]any, len(primaryKey))
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := localRows.Scan(destinations...); err != nil {
			_ = localRows.Close()
			return err
		}
		if !remoteKeys[cacheKey(values)] {
			if _, err := tx.ExecContext(ctx, deleteSQL, values...); err != nil {
				_ = localRows.Close()
				return err
			}
		}
	}
	if err := localRows.Err(); err != nil {
		_ = localRows.Close()
		return err
	}
	return localRows.Close()
}

func queryCacheLocalKeys(table string, keyColumns []string) string {
	return `SELECT ` + strings.Join(keyColumns, ",") + ` FROM ` + quoteCacheIdentifier(table)
}

func cacheKey(values []any) string {
	var key strings.Builder
	for _, value := range values {
		fmt.Fprintf(&key, "%T:%v\x00", value, value)
	}
	return key.String()
}

func quoteCacheIdentifier(value string) string {
	if !cacheIdentifier.MatchString(value) {
		panic("invalid cache table or column identifier")
	}
	return `"` + value + `"`
}

func quoteRemoteCacheIdentifier(value string, dialect sqlDialect) string {
	if !cacheIdentifier.MatchString(value) {
		panic("invalid remote cache table or column identifier")
	}
	return quoteOwnerResourceIdentifier(value, dialect)
}

func (db *DB) readCacheFirst(query string, args ...any) (*readRows, bool) {
	if db == nil || db.cache == nil || !db.cache.canServe(query) {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), sqliteReadTimeoutFor(query))
	rows, err := db.cache.readConn.QueryContext(ctx, query, args...)
	if err != nil {
		cancel()
		return nil, false
	}
	return &readRows{Rows: rows, cancel: cancel}, true
}

func (db *DB) remotePingFailed() bool {
	return db.remotePingFailedWithin(remoteDatabaseProbeTimeout)
}

func (db *DB) remoteCachePingFailed() bool {
	return db.remotePingFailedWithin(remoteCacheProbeTimeout)
}

func (db *DB) remotePingFailedWithin(timeout time.Duration) bool {
	if db == nil || !db.remote {
		return false
	}
	connection := db.probeConn
	if connection == nil {
		connection = db.readConn
	}
	if connection == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var value int
	return connection.QueryRowContext(ctx, "SELECT 1").Scan(&value) != nil
}

func (db *DB) RemoteOffline() bool {
	return db != nil && db.remote && db.cache != nil && (db.cache.remoteDown.Load() || db.remoteRecoveryPending.Load())
}

func (db *DB) HasRemotePrimary() bool {
	return db != nil && db.remote
}

func (db *DB) RemoteRecoveryRunning() bool {
	return db != nil && db.remoteRecoveryRunning.Load()
}

// RemoteRecoveryStats returns the number of journal entries replayed and conflicts
// observed during the current remote database outage.
func (db *DB) RemoteRecoveryStats() (time.Time, uint64, uint64) {
	if db == nil || db.cache == nil {
		return time.Time{}, 0, 0
	}
	db.remoteRecoveryMu.RLock()
	since := db.remoteOfflineSince
	db.remoteRecoveryMu.RUnlock()
	return since, db.cache.replayed.Load(), db.cache.conflicts.Load()
}

func (db *DB) HasUsableCache() bool {
	if db == nil || db.cache == nil || db.cache.allDirty.Load() {
		return false
	}
	rows, err := db.cache.readConn.Query(`SELECT table_name,synced_at,dirty FROM cache_meta`)
	if err != nil {
		return false
	}
	defer func() { _ = rows.Close() }()
	metadata := make(map[string]string)
	for rows.Next() {
		var table, syncedAt string
		var dirty int
		if err := rows.Scan(&table, &syncedAt, &dirty); err != nil || dirty != 0 {
			return false
		}
		metadata[table] = syncedAt
	}
	if rows.Err() != nil {
		return false
	}
	tables, err := db.cache.tableNames(context.Background())
	if err != nil {
		return false
	}
	offline := db.cache.remoteDown.Load() || db.remoteRecoveryPending.Load()
	mirrored := 0
	for _, table := range tables {
		if !cacheableTable(table) || strings.HasPrefix(table, "manpages_fts") {
			continue
		}
		syncedAt, ok := metadata[table]
		if !ok {
			return false
		}
		synced, err := time.Parse(time.RFC3339Nano, syncedAt)
		if err != nil || time.Until(synced) > time.Minute || !offline && time.Since(synced) > db.cache.maxAge {
			return false
		}
		mirrored++
	}
	return mirrored > 0
}

func (db *DB) writeCacheAfterCommit() {
	if db == nil || !db.remote || db.cache == nil {
		return
	}
	if db.cache.bulkWrites.Load() > 0 {
		db.cache.invalidateWithoutWake()
		return
	}
	db.cache.invalidate()
	ctx, cancel := context.WithTimeout(context.Background(), remoteCacheWriteSyncTimeout)
	synced, err := db.cache.syncIfIdle(ctx, db)
	cancel()
	if !synced {
		return
	}
	if err != nil {
		// The remote commit is authoritative. Remove potentially stale local
		// rows when possible, while the dirty marker blocks reads until resync.
		clearErr := db.cache.clearRowsAfterWriteSyncFailure()
		db.cache.remoteDown.Store(db.remoteCachePingFailed())
		db.cache.warnSyncFailure(errors.Join(err, clearErr))
		return
	}
	db.cache.remoteDown.Store(false)
}

func (cache *remoteSQLiteCache) clearRowsAfterWriteSyncFailure() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	tx, err := cache.writeConn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin stale cache cleanup: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if _, err := tx.ExecContext(ctx, `PRAGMA defer_foreign_keys=ON`); err != nil {
		return fmt.Errorf("defer cache cleanup foreign keys: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE mirror_state SET syncing=1 WHERE id=1`); err != nil {
		return fmt.Errorf("suppress mirror journaling during stale cache cleanup: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' ORDER BY name`)
	if err != nil {
		return fmt.Errorf("list tables for stale cache cleanup: %w", err)
	}
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read stale cache table name: %w", err)
		}
		tables = append(tables, table)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("read stale cache table list: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close stale cache table list: %w", err)
	}
	for _, table := range tables {
		if !cacheableTable(table) || strings.HasPrefix(table, "manpages_fts") {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+quoteCacheIdentifier(table)); err != nil {
			return fmt.Errorf("delete stale cache rows from %s: %w", table, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE cache_meta SET dirty=1`); err != nil {
		return fmt.Errorf("mark stale cache metadata dirty: %w", err)
	}
	if containsCacheTable(tables, "manpages_fts") {
		if _, err := tx.ExecContext(ctx, `INSERT INTO manpages_fts(manpages_fts) VALUES('rebuild')`); err != nil {
			return fmt.Errorf("rebuild cleared man-page cache index: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE mirror_state SET syncing=0 WHERE id=1`); err != nil {
		return fmt.Errorf("restore mirror synchronization state after stale cache cleanup: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit stale cache cleanup: %w", err)
	}
	committed = true
	return nil
}
