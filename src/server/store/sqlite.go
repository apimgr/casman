package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	sqlite3 "modernc.org/sqlite/lib"
)

var ErrRemoteUnavailable = errors.New("remote database unavailable")

const (
	sqliteReaderMaxOpen      = 25
	sqliteReaderMaxIdle      = 5
	sqliteReadTimeout        = 5 * time.Second
	sqliteComplexTimeout     = 15 * time.Second
	sqliteBulkTimeout        = 60 * time.Second
	sqliteReportTimeout      = 2 * time.Minute
	sqliteWriteTimeout       = 10 * time.Second
	remoteTransactionTimeout = 30 * time.Second
	sqliteWriteMaxAttempts   = 5
)

type readRows struct {
	*sql.Rows
	cancel context.CancelFunc
	db     *DB
}

func (rows *readRows) Close() error {
	defer rows.cancel()
	return rows.Rows.Close()
}

func (rows *readRows) Next() bool {
	next := rows.Rows.Next()
	if !next {
		rows.cancel()
	}
	return next
}

func (rows *readRows) Err() error {
	return rows.db.classifyRemoteError(rows.Rows.Err())
}

type readRow struct {
	row    *sql.Row
	cancel context.CancelFunc
	db     *DB
	query  string
	args   []any
}

func (row *readRow) Scan(dest ...any) error {
	defer row.cancel()
	err := row.row.Scan(dest...)
	if err != nil && row.db != nil && row.db.remote && !errors.Is(err, sql.ErrNoRows) {
		if !row.db.remotePingFailed() {
			return row.db.classifyRemoteError(err)
		}
		if row.db.cache != nil {
			row.db.markRemoteDegraded("remote read failed")
		}
		if row.db.cache != nil && row.db.cache.canServe(row.query) {
			ctx, cancel := context.WithTimeout(context.Background(), sqliteReadTimeoutFor(row.query))
			defer cancel()
			return row.db.cache.readConn.QueryRowContext(ctx, row.query, row.args...).Scan(dest...)
		}
		return fmt.Errorf("%w: %v", ErrRemoteUnavailable, err)
	}
	return err
}

func (row *readRow) Err() error {
	defer row.cancel()
	return row.db.classifyRemoteError(row.row.Err())
}

func (db *DB) classifyRemoteError(err error) error {
	if err == nil || db == nil || !db.remote || errors.Is(err, sql.ErrNoRows) {
		return err
	}
	err = redactLibSQLError(err, db.remoteDSN)
	if !db.remotePingFailed() {
		if db.cache != nil {
			db.cache.remoteDown.Store(false)
		}
		return err
	}
	db.markRemoteDegraded(err.Error())
	return fmt.Errorf("%w: %v", ErrRemoteUnavailable, err)
}

// Query reads through the query-only pool with a bounded request lifetime.
func (db *DB) Query(query string, args ...any) (*readRows, error) {
	if rows, ok := db.readCacheFirst(query, args...); ok {
		return rows, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), sqliteReadTimeoutFor(query))
	rows, err := db.readConn.QueryContext(ctx, query, args...)
	if err != nil {
		cancel()
		if db != nil && db.remote && db.remotePingFailed() {
			db.markRemoteDegraded(err.Error())
			if db.cache != nil {
				if cachedRows, ok := db.readCacheFirst(query, args...); ok {
					return cachedRows, nil
				}
			}
			return nil, db.classifyRemoteError(err)
		}
		if db != nil && db.remote {
			return nil, db.classifyRemoteError(err)
		}
		return nil, err
	}
	if db != nil && db.cache != nil {
		db.cache.remoteDown.Store(false)
	}
	return &readRows{Rows: rows, cancel: cancel, db: db}, nil
}

// QueryRow reads one row through the query-only pool with a bounded lifetime.
func (db *DB) QueryRow(query string, args ...any) *readRow {
	if db != nil && db.cache != nil && db.cache.canServe(query) {
		ctx, cancel := context.WithTimeout(context.Background(), sqliteReadTimeoutFor(query))
		return &readRow{row: db.cache.readConn.QueryRowContext(ctx, query, args...), cancel: cancel}
	}
	ctx, cancel := context.WithTimeout(context.Background(), sqliteReadTimeoutFor(query))
	return &readRow{row: db.readConn.QueryRowContext(ctx, query, args...), cancel: cancel, db: db, query: query, args: append([]any(nil), args...)}
}

// TableColumns returns the column names for a table using the active SQL dialect.
func (db *DB) TableColumns(tx *sql.Tx, table string) (map[string]struct{}, error) {
	if db == nil || tx == nil {
		return nil, errors.New("database transaction is unavailable")
	}
	dialect, remote := db.metadataDialect()
	return sqlTableColumns(tx, table, dialect, remote)
}

// TableColumnTypes returns column names and declared types for the active SQL dialect.
func (db *DB) TableColumnTypes(tx *sql.Tx, table string) (map[string]string, error) {
	if db == nil || tx == nil {
		return nil, errors.New("database transaction is unavailable")
	}
	dialect, remote := db.metadataDialect()
	return sqlTableColumnTypes(tx, table, dialect, remote)
}

func (db *DB) metadataDialect() (sqlDialect, bool) {
	if db.remote && db.cache != nil && (db.cache.remoteDown.Load() || db.remoteRecoveryPending.Load() && !db.remoteRecoveryRunning.Load()) {
		return dialectSQLite, false
	}
	return db.dialect, db.remote
}

// UsesSQLite reports whether the store uses SQLite-compatible schema behavior.
func (db *DB) UsesSQLite() bool {
	return db != nil && (db.dialect == "" || db.dialect == dialectSQLite || db.dialect == dialectLibSQL)
}

func (db *DB) usesFTS() bool {
	return db == nil || !db.remote || db.dialect == dialectLibSQL
}

// SQLDialect reports the normalized dialect used by the active database.
func (db *DB) SQLDialect() string {
	if db == nil || db.dialect == "" {
		return string(dialectSQLite)
	}
	return string(db.dialect)
}

func sqliteReadTimeoutFor(query string) time.Duration {
	statement := strings.ToLower(query)
	if strings.Contains(statement, "security_reports") || strings.Contains(statement, "security_thanks") || strings.Contains(statement, "audit_log") {
		return sqliteReportTimeout
	}
	if strings.Contains(statement, "bulk") || strings.Contains(statement, "import") ||
		(strings.Contains(statement, "from manpages") && !strings.Contains(statement, "limit")) {
		return sqliteBulkTimeout
	}
	if strings.Contains(statement, "join") {
		return sqliteComplexTimeout
	}
	return sqliteReadTimeout
}

// Write runs a bounded transaction and retries SQLite busy/locked failures.
func (db *DB) Write(ctx context.Context, fn func(*sql.Tx) error) error {
	return db.write(ctx, fn, false)
}

func (db *DB) writeDeferredCacheSync(ctx context.Context, fn func(*sql.Tx) error) error {
	return db.write(ctx, fn, true)
}

func (db *DB) write(ctx context.Context, fn func(*sql.Tx) error, deferCacheSync bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, databaseWriteTimeout(db))
	defer cancel()
	var waited time.Duration
	var retries int
	var result error
	localMirrorActive := db.remote && db.cache != nil && (db.cache.remoteDown.Load() || db.remoteRecoveryPending.Load() && !db.remoteRecoveryRunning.Load())
	if localMirrorActive {
		result = ErrRemoteUnavailable
	}
	for attempt := 0; result == nil && attempt < sqliteWriteMaxAttempts; attempt++ {
		wait, err := db.writeOnce(ctx, fn)
		waited += wait
		if !sqliteBusy(err) {
			result = err
			break
		}
		result = err
		if attempt+1 == sqliteWriteMaxAttempts {
			break
		}
		delay := time.Duration(25<<attempt)*time.Millisecond + time.Duration(rand.Intn(25))*time.Millisecond
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			result = ctx.Err()
			attempt = sqliteWriteMaxAttempts
		case <-timer.C:
			retries++
		}
	}
	if waited > time.Second {
		logSQLiteBusy(waited, sqliteCaller())
	}
	result = db.classifyRemoteError(result)
	offlineWrite := false
	if db.remote && errors.Is(result, ErrRemoteUnavailable) && db.cache != nil {
		db.markRemoteDegraded("remote write failed")
	}
	localMirrorActive = db.remote && db.cache != nil && (db.cache.remoteDown.Load() || db.remoteRecoveryPending.Load() && !db.remoteRecoveryRunning.Load())
	if localMirrorActive && db.HasUsableCache() {
		localCtx, localCancel := context.WithTimeout(context.Background(), sqliteWriteTimeout)
		wait, offlineErr := db.writeMirrorOffline(localCtx, fn)
		localCancel()
		waited += wait
		if offlineErr == nil {
			result = nil
			offlineWrite = true
		} else {
			result = offlineErr
		}
	}
	db.notifyWrite(waited, retries)
	if result == nil {
		if offlineWrite {
			// The local transaction already updated the mirror and journal.
		} else if deferCacheSync {
			db.invalidateCacheAfterCommit()
		} else {
			db.writeCacheAfterCommit()
		}
	}
	result = db.classifyRemoteError(result)
	if isCriticalDatabaseWriteFailure(result) {
		db.markDatabaseWriteFailure()
	}
	return result
}

func databaseWriteTimeout(db *DB) time.Duration {
	if db != nil && db.remote {
		return remoteTransactionTimeout
	}
	return sqliteWriteTimeout
}

func (db *DB) writeMirrorOffline(ctx context.Context, fn func(*sql.Tx) error) (time.Duration, error) {
	started := time.Now()
	if db == nil || db.cache == nil {
		return 0, errors.New("remote database cache is unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-ctx.Done():
		return time.Since(started), ctx.Err()
	case <-db.cache.syncLock:
	}
	defer func() { db.cache.syncLock <- struct{}{} }()
	tx, err := db.cache.writeConn.BeginTx(ctx, nil)
	waited := time.Since(started)
	if err != nil {
		return waited, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE mirror_state SET degraded=1 WHERE id=1`); err != nil {
		_ = tx.Rollback()
		return waited, err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return waited, err
	}
	return waited, tx.Commit()
}

func (db *DB) invalidateCacheAfterCommit() {
	if db == nil || !db.remote || db.cache == nil {
		return
	}
	db.cache.invalidateWithoutWake()
}

func sqliteCaller() string {
	pcs := make([]uintptr, 16)
	n := runtime.Callers(2, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	for {
		frame, more := frames.Next()
		if frame.Function != "" && !strings.Contains(frame.Function, "/src/server/store.") {
			return frame.Function
		}
		if !more {
			return "unknown"
		}
	}
}

func (db *DB) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, sqliteWriteTimeout)
	defer cancel()
	var result sql.Result
	err := db.Write(ctx, func(tx *sql.Tx) error {
		var err error
		result, err = tx.ExecContext(ctx, query, args...)
		return err
	})
	return result, err
}

func (db *DB) exec(query string, args ...any) (sql.Result, error) {
	return db.ExecContext(context.Background(), query, args...)
}

func (db *DB) maintenanceExec(query string, args ...any) (sql.Result, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	return db.writeConn.ExecContext(ctx, query, args...)
}

// Snapshot writes a consistent VACUUM INTO snapshot through the maintenance writer.
func (db *DB) Snapshot(ctx context.Context, destination string) error {
	if db != nil && db.remote {
		return fmt.Errorf("remote libsql databases do not support SQLite file snapshots")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(destination) == "" {
		return fmt.Errorf("SQLite snapshot destination is empty")
	}
	destinationPath, err := filepath.Abs(destination)
	if err != nil {
		return fmt.Errorf("resolve SQLite snapshot destination: %w", err)
	}
	if destinationPath == db.databasePath {
		return fmt.Errorf("SQLite snapshot destination matches the source database")
	}
	if err := validateSQLiteFilesystem(destinationPath); err != nil {
		return fmt.Errorf("SQLite snapshot destination %q must be on a local filesystem: %w", destinationPath, err)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if _, err := db.writeConn.ExecContext(ctx, "VACUUM INTO ?", destinationPath); err != nil {
		return fmt.Errorf("create SQLite snapshot: %w", err)
	}
	if err := os.Chmod(destinationPath, 0o600); err != nil {
		_ = os.Remove(destinationPath)
		return fmt.Errorf("protect SQLite snapshot: %w", err)
	}
	return nil
}

// SetWriteObserver receives bounded lock-wait duration and the retry count for
// completed write transactions.
func (db *DB) SetWriteObserver(observer func(time.Duration, int)) {
	if db == nil {
		return
	}
	db.writeObserverMu.Lock()
	db.writeObserver = observer
	db.writeObserverMu.Unlock()
}

func (db *DB) notifyWrite(wait time.Duration, retries int) {
	db.writeObserverMu.RLock()
	observer := db.writeObserver
	db.writeObserverMu.RUnlock()
	if observer != nil {
		observer(wait, retries)
	}
}

func (db *DB) writeOnce(ctx context.Context, fn func(*sql.Tx) error) (time.Duration, error) {
	started := time.Now()
	tx, err := db.writeConn.BeginTx(ctx, nil)
	waited := time.Since(started)
	if err != nil {
		return waited, err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return waited, err
	}
	return waited, tx.Commit()
}

func sqliteBusy(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToUpper(err.Error())
	return strings.Contains(message, "SQLITE_BUSY") || strings.Contains(message, "SQLITE_LOCKED") || strings.Contains(message, "DATABASE IS LOCKED")
}

func isCriticalDatabaseWriteFailure(err error) bool {
	if err == nil {
		return false
	}
	var sqliteError interface{ Code() int }
	if !errors.As(err, &sqliteError) {
		return false
	}
	switch sqliteError.Code() & 0xff {
	case sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_FULL,
		sqlite3.SQLITE_IOERR, sqlite3.SQLITE_NOTADB, sqlite3.SQLITE_PERM,
		sqlite3.SQLITE_READONLY:
		return true
	default:
		return false
	}
}

func logSQLiteBusy(wait time.Duration, caller string) {
	log.Printf("WARN db.busy wait_ms=%d caller=%s", wait.Milliseconds(), caller)
}

func openSQLiteHandles(path string, logger QueryLogger, pool connectionPoolConfig) (*sql.DB, *sql.DB, error) {
	writerDSN, err := sqliteDataSource(path, true)
	if err != nil {
		return nil, nil, err
	}
	readerDSN, err := sqliteDataSource(path, false)
	if err != nil {
		return nil, nil, err
	}
	writeConn, err := openWithQueryLogger(writerDSN, logger)
	if err != nil {
		return nil, nil, err
	}
	writeConn.SetMaxOpenConns(1)
	writeConn.SetMaxIdleConns(1)
	writeConn.SetConnMaxLifetime(0)
	var journalMode string
	if err := writeConn.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
		log.Printf("ERROR SQLite journal mode check failed for %q: %v", path, err)
		_ = writeConn.Close()
		return nil, nil, fmt.Errorf("checking SQLite journal mode for %q: %w", path, err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		log.Printf("ERROR SQLite database %q uses journal mode %q; WAL is required", path, journalMode)
		_ = writeConn.Close()
		return nil, nil, fmt.Errorf("SQLite database %q uses journal mode %q; WAL is required", path, journalMode)
	}
	readConn, err := openWithQueryLogger(readerDSN, logger)
	if err != nil {
		_ = writeConn.Close()
		return nil, nil, err
	}
	readConn.SetMaxOpenConns(pool.maxOpen)
	readConn.SetMaxIdleConns(pool.maxIdle)
	readConn.SetConnMaxLifetime(pool.maxLifetime)
	readConn.SetConnMaxIdleTime(pool.maxIdleTime)
	return readConn, writeConn, nil
}

func sqliteDataSource(path string, writer bool) (string, error) {
	if strings.TrimSpace(path) == "" || path == ":memory:" {
		return "", fmt.Errorf("SQLite requires a local database file path")
	}
	var databaseURL *url.URL
	if strings.HasPrefix(path, "file:") {
		parsed, err := url.Parse(path)
		if err != nil {
			return "", fmt.Errorf("parse SQLite database URL: %w", err)
		}
		databaseURL = parsed
	} else {
		absolutePath, err := filepath.Abs(path)
		if err != nil {
			return "", fmt.Errorf("resolve SQLite database path: %w", err)
		}
		databaseURL = &url.URL{Scheme: "file", Path: filepath.ToSlash(absolutePath)}
	}
	localPath, err := sqliteFilePath(path)
	if err != nil {
		return "", err
	}
	if err := validateSQLiteFilesystem(localPath); err != nil {
		return "", fmt.Errorf("SQLite database %q must be on a local filesystem: %w", path, err)
	}
	query := databaseURL.Query()
	query.Add("_pragma", "busy_timeout(10000)")
	query.Add("_pragma", "foreign_keys(1)")
	if writer {
		query.Add("_pragma", "journal_mode(WAL)")
		query.Add("_pragma", "synchronous(NORMAL)")
		query.Set("_txlock", "immediate")
	} else {
		query.Add("_pragma", "query_only(1)")
	}
	databaseURL.RawQuery = query.Encode()
	return databaseURL.String(), nil
}

func sqliteFilePath(path string) (string, error) {
	if strings.TrimSpace(path) == "" || path == ":memory:" {
		return "", fmt.Errorf("SQLite requires a local database file path")
	}
	if strings.HasPrefix(path, "file:") {
		parsed, err := url.Parse(path)
		if err != nil {
			return "", fmt.Errorf("parse SQLite database URL: %w", err)
		}
		if parsed.Host != "" || parsed.Query().Get("mode") == "memory" || parsed.Path == "" {
			return "", fmt.Errorf("SQLite requires a local database file path")
		}
		path = parsed.Path
	}
	if runtime.GOOS == "windows" && len(path) >= 3 && path[0] == '/' && path[2] == ':' {
		path = path[1:]
	}
	absolutePath, err := filepath.Abs(filepath.FromSlash(path))
	if err != nil {
		return "", fmt.Errorf("resolve SQLite database path: %w", err)
	}
	return absolutePath, nil
}
