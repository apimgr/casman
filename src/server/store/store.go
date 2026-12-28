// Package store provides SQLite database operations for casman.
package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/model"
	_ "modernc.org/sqlite"
)

// DB wraps the SQL database connection.
type DB struct {
	schemaInitRetry              bool
	remoteRecoveryMu             sync.RWMutex
	remoteRecoveryObserver       func() error
	remoteOfflineObserver        func(string, time.Time)
	remoteRecoveryPending        atomic.Bool
	remoteRecoveryRunning        atomic.Bool
	remoteOfflineSince           time.Time
	conn                         *sql.DB
	readConn                     *sql.DB
	writeConn                    *sql.DB
	probeConn                    *sql.DB
	databasePath                 string
	remoteDSN                    string
	remote                       bool
	dialect                      sqlDialect
	cache                        *remoteSQLiteCache
	auditLogMu                   sync.RWMutex
	auditLog                     *AuditLog
	auditDeliver                 func(AuditEntry)
	auditEventPolicy             map[string]bool
	auditTokenUsage              bool
	auditDisabled                bool
	auditIncludeUserAgent        bool
	auditUserAgentPolicySet      bool
	writeObserverMu              sync.RWMutex
	writeObserver                func(time.Duration, int)
	hotMu                        sync.Mutex
	rateCounters                 map[string]hotRateCounter
	pendingViews                 []hotPageView
	tokenActivity                map[string]hotTokenActivity
	flushStop                    chan struct{}
	flushDone                    chan struct{}
	closeOnce                    sync.Once
	closeErr                     error
	schemaMu                     sync.RWMutex
	schemaMigrations             []schemaMigration
	schemaDegraded               bool
	schemaFailedAt               time.Time
	maintenanceReason            string
	selfHealingLoop              atomic.Bool
	runtimeClosed                atomic.Bool
	selfHealingMu                sync.RWMutex
	selfHealingInterval          time.Duration
	selfHealingMaxAttempts       int
	selfHealingAttempts          int
	selfHealingLastAttempt       time.Time
	selfHealingNextAttempt       time.Time
	selfHealingExhausted         bool
	selfHealingExhaustedNotified bool
	selfHealingObserver          func(attempts int, reason string)
}

type schemaMigration struct {
	statement string
	run       func(*sql.Tx) error
}

type connectionPoolConfig struct {
	maxOpen     int
	maxIdle     int
	maxLifetime time.Duration
	maxIdleTime time.Duration
}

// DatabaseConfig contains the database settings consumed by this package.
type DatabaseConfig struct {
	Driver                   string
	Path                     string
	URL                      string
	Token                    string
	Host                     string
	Port                     string
	Name                     string
	Username                 string
	Password                 string
	SSLMode                  string
	SSLCA                    string
	SSLCert                  string
	SSLKey                   string
	Pool                     DatabasePoolConfig
	Cache                    DatabaseCacheConfig
	SelfHealingRetryInterval string
	SelfHealingMaxAttempts   int
}

type DatabaseCacheConfig struct {
	Path         string
	SyncInterval string
	MaxAge       string
}

type DatabasePoolConfig struct {
	MaxOpen     int
	MaxIdle     int
	MaxLifetime string
	MaxIdleTime string
}

// APIToken stores credential metadata; raw token values are never stored.
type APIToken struct {
	ID         string
	OwnerID    string
	Kind       string
	Scope      string
	Name       string
	Hash       string
	Prefix     string
	Last4      string
	Encrypted  string
	CreatedAt  int64
	RotatedAt  sql.NullInt64
	ExpiresAt  sql.NullInt64
	LastUsedAt sql.NullInt64
	RevokedAt  sql.NullInt64
	RevokedWhy string
}

// TokenOwner pairs an owner identity with its first primary token.
type TokenOwner struct {
	ID        string
	CreatedAt int64
	Token     APIToken
}

// New creates a new database connection.
func New(path string) (*DB, error) {
	return NewWithQueryLogger(path, nil)
}

// NewWithQueryLogger opens SQLite and reports completed statements when logger
// is provided. Argument values are never sent to the logger.
func NewWithQueryLogger(path string, logger queryLogFunc) (*DB, error) {
	db, err := openSQLiteFile(path, logger)
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}
	return initializeDB(db)
}

// NewWithDatabaseConfig opens the configured SQLite or remote SQL store.
func NewWithDatabaseConfig(cfg DatabaseConfig, logger QueryLogger) (*DB, error) {
	driverName := strings.ToLower(strings.TrimSpace(cfg.Driver))
	if driverName == "" {
		driverName = "sqlite"
	}
	switch driverName {
	case "sqlite", "sqlite2", "sqlite3":
		path := strings.TrimSpace(cfg.Path)
		if path == "" {
			path = strings.TrimSpace(cfg.URL)
		}
		pool := configuredConnectionPool(cfg.Pool.MaxOpen, cfg.Pool.MaxIdle, cfg.Pool.MaxLifetime, cfg.Pool.MaxIdleTime)
		db, err := openSQLiteFileWithPool(path, logger, pool)
		if err != nil {
			return nil, fmt.Errorf("opening database: %w", err)
		}
		configureSelfHealing(db, cfg)
		return initializeDB(db)
	case "libsql", "turso":
		pool := configuredConnectionPool(cfg.Pool.MaxOpen, cfg.Pool.MaxIdle, cfg.Pool.MaxLifetime, cfg.Pool.MaxIdleTime)
		readConn, writeConn, err := openLibSQLHandlesWithOffline(cfg.URL, cfg.Token, logger, pool, true)
		if err != nil {
			return nil, err
		}
		probeConn, err := openLibSQLDataSource(cfg.URL, cfg.Token, logger)
		if err != nil {
			_ = readConn.Close()
			_ = writeConn.Close()
			return nil, err
		}
		configureRemoteProbeConnection(probeConn, pool, dialectLibSQL)
		db := &DB{conn: writeConn, readConn: readConn, writeConn: writeConn, probeConn: probeConn, remote: true, remoteDSN: cfg.URL, dialect: dialectLibSQL}
		configureSelfHealing(db, cfg)
		db.cache, err = openRemoteSQLiteCache(cfg.Cache, pool)
		if err != nil {
			_ = readConn.Close()
			_ = writeConn.Close()
			_ = probeConn.Close()
			return nil, err
		}
		return initializeRemoteDatabase(db)
	case "postgres", "pgsql", "postgresql", "mysql", "mariadb", "mssql":
		pool := configuredConnectionPool(cfg.Pool.MaxOpen, cfg.Pool.MaxIdle, cfg.Pool.MaxLifetime, cfg.Pool.MaxIdleTime)
		connection, redactedDSN, err := openRemoteSQLConnection(cfg, logger, pool)
		if err != nil {
			return nil, fmt.Errorf("opening remote database: %w", err)
		}
		probeConn, _, err := openRemoteSQLConnection(cfg, logger, pool)
		if err != nil {
			_ = connection.Close()
			return nil, fmt.Errorf("opening remote database probe: %w", err)
		}
		dialect, err := normalizeSQLDialect(driverName)
		if err != nil {
			_ = connection.Close()
			_ = probeConn.Close()
			return nil, err
		}
		configureRemoteProbeConnection(probeConn, pool, dialect)
		db := &DB{conn: connection, readConn: connection, writeConn: connection, probeConn: probeConn, remote: true, remoteDSN: redactedDSN, dialect: dialect}
		configureSelfHealing(db, cfg)
		db.cache, err = openRemoteSQLiteCache(cfg.Cache, pool)
		if err != nil {
			_ = connection.Close()
			_ = probeConn.Close()
			return nil, err
		}
		return initializeRemoteDatabase(db)
	default:
		return nil, fmt.Errorf("unsupported database driver %q", driverName)
	}
}

func initializeRemoteDatabase(db *DB) (*DB, error) {
	initialized, err := initializeDB(db)
	if err != nil {
		return nil, err
	}
	if initialized.cache != nil {
		cache := initialized.cache
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		syncErr := cache.sync(ctx, initialized)
		cancel()
		if syncErr != nil {
			cache.remoteDown.Store(initialized.remotePingFailed())
			cache.warnSyncFailure(syncErr)
		}
		cache.start(initialized)
	}
	return initialized, nil
}

func configureSelfHealing(db *DB, cfg DatabaseConfig) {
	db.selfHealingInterval = 30 * time.Second
	if interval, err := time.ParseDuration(cfg.SelfHealingRetryInterval); err == nil && interval > 0 {
		db.selfHealingInterval = interval
	}
	db.selfHealingMaxAttempts = cfg.SelfHealingMaxAttempts
}

func configureRemoteProbeConnection(connection *sql.DB, pool connectionPoolConfig, dialect sqlDialect) {
	connection.SetMaxOpenConns(1)
	connection.SetMaxIdleConns(1)
	lifetime := pool.maxLifetime
	idleTime := pool.maxIdleTime
	if dialect == dialectLibSQL {
		lifetime = libSQLConnMaxLifetime(lifetime)
		idleTime = libSQLConnMaxIdleTime(idleTime)
	}
	connection.SetConnMaxLifetime(lifetime)
	connection.SetConnMaxIdleTime(idleTime)
}

func configuredConnectionPool(maxOpen, maxIdle int, maxLifetime, maxIdleTime string) connectionPoolConfig {
	pool := connectionPoolConfig{maxOpen: sqliteReaderMaxOpen, maxIdle: sqliteReaderMaxIdle, maxLifetime: 5 * time.Minute, maxIdleTime: time.Minute}
	if maxOpen > 0 {
		pool.maxOpen = maxOpen
	}
	if maxIdle > 0 {
		pool.maxIdle = maxIdle
	}
	if value, err := time.ParseDuration(maxLifetime); err == nil && value >= 0 {
		pool.maxLifetime = value
	}
	if value, err := time.ParseDuration(maxIdleTime); err == nil && value >= 0 {
		pool.maxIdleTime = value
	}
	return pool
}

func initializeDB(db *DB) (*DB, error) {
	if db.selfHealingInterval <= 0 {
		db.selfHealingInterval = 30 * time.Second
	}
	db.rateCounters = make(map[string]hotRateCounter)
	db.tokenActivity = make(map[string]hotTokenActivity)

	// Initialize schema
	if err := db.initSchema(); err != nil {
		if db.enterRemoteOfflineMaintenance() {
			return db, nil
		}
		if db.SchemaDegraded() {
			db.startRuntime()
			return db, nil
		}
		_ = db.Close()
		return nil, fmt.Errorf("initializing schema: %w", err)
	}
	if _, err := db.DeleteExpiredIPBlocks(context.Background(), time.Now()); err != nil {
		if db.enterRemoteOfflineMaintenance() {
			return db, nil
		}
		if db.SchemaDegraded() {
			db.startRuntime()
			return db, nil
		}
		_ = db.Close()
		return nil, fmt.Errorf("cleaning expired IP blocks: %w", err)
	}
	db.startRuntime()
	return db, nil
}

func (db *DB) enterRemoteOfflineMaintenance() bool {
	if db == nil || !db.remote || db.cache == nil || !db.remotePingFailed() {
		return false
	}
	db.cache.remoteDown.Store(true)
	if db.HasUsableCache() {
		db.markRemoteDegraded("remote connection probe failed")
		db.schemaMu.Lock()
		db.schemaInitRetry = false
		db.schemaDegraded = false
		db.maintenanceReason = ""
		db.schemaFailedAt = time.Time{}
		db.schemaMu.Unlock()
		db.startRuntime()
		return true
	}
	db.cache.remoteDown.Store(true)
	db.remoteRecoveryPending.Store(true)
	db.schemaMu.Lock()
	db.schemaInitRetry = true
	db.schemaDegraded = true
	db.maintenanceReason = "database_connection"
	if db.schemaFailedAt.IsZero() {
		db.schemaFailedAt = time.Now().UTC()
	}
	db.schemaMu.Unlock()
	log.Printf("ERROR: remote database unavailable during startup; entering maintenance mode")
	db.startRuntime()
	return true
}

func (db *DB) markRemoteDegraded(reason string) {
	if db == nil || !db.remote || db.cache == nil {
		return
	}
	db.cache.remoteDown.Store(true)
	db.cache.cancelSync()
	if db.remoteRecoveryPending.Swap(true) {
		return
	}
	_, _ = db.cache.writeConn.Exec(`UPDATE mirror_state SET degraded=1 WHERE id=1`)
	db.remoteRecoveryMu.Lock()
	db.remoteOfflineSince = time.Now().UTC()
	since := db.remoteOfflineSince
	db.remoteRecoveryMu.Unlock()
	db.cache.replayed.Store(0)
	db.cache.conflicts.Store(0)
	if strings.TrimSpace(reason) == "" {
		reason = "remote connection probe failed"
	}
	log.Printf("ERROR: Database degraded: the remote database is unreachable (%s); running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns.", reason)
	_ = db.LogAudit(AuditEvent{Level: "error", Category: "system", Action: "db.degraded", ActorType: "system", Details: fmt.Sprintf(`{"error":%q,"since":%q}`, reason, since.Format(time.RFC3339)), Success: false})
	db.remoteRecoveryMu.RLock()
	offlineObserver := db.remoteOfflineObserver
	db.remoteRecoveryMu.RUnlock()
	if offlineObserver != nil {
		offlineObserver(reason, since)
	}
	select {
	case db.cache.wake <- struct{}{}:
	default:
	}
}

// SetRemoteOfflineObserver registers a callback for the transition to the
// local mirror after a remote database outage.
func (db *DB) SetRemoteOfflineObserver(observer func(string, time.Time)) {
	if db == nil {
		return
	}
	db.remoteRecoveryMu.Lock()
	db.remoteOfflineObserver = observer
	db.remoteRecoveryMu.Unlock()
}

func (db *DB) startRuntime() {
	db.flushStop = make(chan struct{})
	db.flushDone = make(chan struct{})
	db.startHotCounterFlusher()
	db.startSelfHealingLoop()
}

func (db *DB) startSelfHealingLoop() {
	if db == nil || db.runtimeClosed.Load() || !db.selfHealingLoop.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer func() {
			db.selfHealingLoop.Store(false)
			db.selfHealingMu.RLock()
			exhausted := db.selfHealingExhausted
			db.selfHealingMu.RUnlock()
			if db.SchemaDegraded() && !exhausted && !db.runtimeClosed.Load() {
				db.startSelfHealingLoop()
			}
		}()
		db.retrySchemaMigrations()
	}()
}

// OpenSQLiteFile opens the read and write handles for a SQLite file without
// creating application-specific tables.
func OpenSQLiteFile(path string) (*DB, error) {
	return openSQLiteFile(path, nil)
}

func openSQLiteFile(path string, logger queryLogFunc) (*DB, error) {
	return openSQLiteFileWithPool(path, logger, configuredConnectionPool(0, 0, "", ""))
}

func openSQLiteFileWithPool(path string, logger QueryLogger, pool connectionPoolConfig) (*DB, error) {
	databasePath, err := sqliteFilePath(path)
	if err != nil {
		return nil, err
	}
	readConn, writeConn, err := openSQLiteHandles(path, logger, pool)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(databasePath, 0o600); err != nil {
		_ = readConn.Close()
		_ = writeConn.Close()
		return nil, fmt.Errorf("protect SQLite database %q: %w", databasePath, err)
	}
	return &DB{conn: writeConn, readConn: readConn, writeConn: writeConn, databasePath: databasePath}, nil
}

// Path returns the resolved file path used by this SQLite store.
func (db *DB) Path() string {
	if db == nil || db.remote {
		return ""
	}
	return db.databasePath
}

// Read runs a callback against the query-only pool with the standard read timeout.
func (db *DB) Read(ctx context.Context, read func(context.Context, *sql.DB) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, sqliteReadTimeout)
	defer cancel()
	if db.remote && db.cache != nil && db.RemoteOffline() && db.HasUsableCache() {
		return read(ctx, db.cache.readConn)
	}
	err := db.classifyRemoteError(read(ctx, db.readConn))
	if errors.Is(err, ErrRemoteUnavailable) && db.cache != nil && db.HasUsableCache() {
		return read(ctx, db.cache.readConn)
	}
	return err
}

// PingContext checks the query-only SQLite handle within the caller's deadline.
func (db *DB) PingContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, sqliteReadTimeout)
	defer cancel()
	return db.readConn.PingContext(ctx)
}

// PingWriteContext runs a read-only probe through the write handle without
// creating a transaction or invalidating the remote read cache.
func (db *DB) PingWriteContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, sqliteReadTimeout)
	defer cancel()
	var value int
	err := db.writeConn.QueryRowContext(ctx, "SELECT 1").Scan(&value)
	return db.classifyRemoteError(err)
}

func (db *DB) probeDatabaseWrite(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	return db.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, "UPDATE maintenance_probe SET generation=generation+1 WHERE id=1")
		if err != nil {
			return err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if rows != 1 {
			return fmt.Errorf("database maintenance write probe affected %d rows", rows)
		}
		return nil
	})
}

// Close closes the database connection.
func (db *DB) Close() error {
	if db == nil {
		return nil
	}
	db.closeOnce.Do(func() {
		db.runtimeClosed.Store(true)
		var cacheErr error
		if db.cache != nil {
			cacheErr = db.cache.close()
		}
		if db.flushStop != nil {
			close(db.flushStop)
			<-db.flushDone
		}
		flushErr := db.FlushHotCounters(context.Background())
		var checkpointErr error
		if db.writeConn != nil && !db.remote {
			var busy, logFrames, checkpointed int
			checkpointErr = db.writeConn.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logFrames, &checkpointed)
			if checkpointErr == nil && busy != 0 {
				checkpointErr = fmt.Errorf("WAL checkpoint remained busy (%d frames, %d checkpointed)", logFrames, checkpointed)
			}
		}
		var readErr, writeErr, probeErr error
		if db.readConn != nil {
			readErr = db.readConn.Close()
		}
		if db.writeConn != nil {
			writeErr = db.writeConn.Close()
		}
		if db.probeConn != nil {
			probeErr = db.probeConn.Close()
		}
		db.closeErr = errors.Join(cacheErr, flushErr, checkpointErr, readErr, writeErr, probeErr)
	})
	return db.closeErr
}

// ConnectionStats returns the underlying pool counters without exposing SQL data.
func (db *DB) ConnectionStats() sql.DBStats {
	if db == nil || db.readConn == nil || db.writeConn == nil {
		return sql.DBStats{}
	}
	read, write := db.readConn.Stats(), db.writeConn.Stats()
	read.MaxOpenConnections += write.MaxOpenConnections
	read.OpenConnections += write.OpenConnections
	read.InUse += write.InUse
	read.Idle += write.Idle
	read.WaitCount += write.WaitCount
	read.WaitDuration += write.WaitDuration
	read.MaxIdleClosed += write.MaxIdleClosed
	read.MaxIdleTimeClosed += write.MaxIdleTimeClosed
	read.MaxLifetimeClosed += write.MaxLifetimeClosed
	return read
}

// ActiveOwnerTokenCounts reports unrevoked, unexpired token counts by kind.
func (db *DB) ActiveOwnerTokenCounts(now time.Time) (int, int, error) {
	rows, err := db.Query(`SELECT kind, COUNT(*) FROM api_tokens WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) GROUP BY kind`, now.Unix())
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = rows.Close() }()
	var primary, linked int
	for rows.Next() {
		var kind string
		var count int
		if err := rows.Scan(&kind, &count); err != nil {
			return 0, 0, err
		}
		switch kind {
		case "primary":
			primary = count
		case "linked":
			linked = count
		}
	}
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	return primary, linked, nil
}

// CreateTokenOwner atomically creates a new owner and its primary token.
func (db *DB) CreateTokenOwner(owner TokenOwner) error {
	return db.CreateTokenOwnerWithAudit(owner, AuditMetadata{ActorType: "owner", ActorID: owner.ID})
}

// CreateTokenOwnerWithAudit records the request identity that issued an owner token.
func (db *DB) CreateTokenOwnerWithAudit(owner TokenOwner, audit AuditMetadata) error {
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO owners (id, created_at, last_seen_at) VALUES (?, ?, ?)`, owner.ID, owner.CreatedAt, owner.CreatedAt); err != nil {
			return err
		}
		token := owner.Token
		if _, err := tx.Exec(`INSERT INTO api_tokens (id, owner_id, kind, scope, name, token_hash, token_prefix, token_last4, token_enc, created_at) VALUES (?, ?, 'primary', 'global', NULL, ?, ?, ?, ?, ?)`, token.ID, owner.ID, token.Hash, token.Prefix, token.Last4, token.Encrypted, token.CreatedAt); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return err
	}
	return db.LogAudit(applyAuditMetadata(AuditEvent{Level: "info", Category: "auth", Action: "token.created", ActorType: "owner", ActorID: owner.ID, TargetType: "owner_token", TargetID: owner.Token.Prefix, Details: `{"source":"issue"}`, Success: true}, audit))
}

// TokenOwnerMergeResult reports the amount of owner data linked into the
// destination owner. Resource counts include deduplicated source rows.
type TokenOwnerMergeResult struct {
	LinkedTokensMoved int
	ResourcesMoved    int
}

// TokenMergeLimitError reports the projected active linked-token count.
type TokenMergeLimitError struct {
	MaxLinked    int
	ActiveLinked int
}

func (e *TokenMergeLimitError) Error() string {
	return fmt.Sprintf("merging would leave %d active linked tokens; the limit is %d", e.ActiveLinked, e.MaxLinked)
}

type ownerResourceColumn struct {
	name     string
	typeName string
}

type ownerResourceIndex struct {
	name    string
	columns []string
}

type ownerResourceTable struct {
	name           string
	columns        []ownerResourceColumn
	primaryKey     []string
	uniquePerOwner []ownerResourceIndex
}

type ownerResourceRow struct {
	values   map[string]any
	identity map[string]any
}

// MergeTokenOwner links every source owner's data into the target and converts
// the source primary token into a linked read-write token in one transaction.
func (db *DB) MergeTokenOwner(sourceOwnerID, targetOwnerID, linkedPrimaryName string, maxLinked int, now time.Time, audit AuditMetadata) (TokenOwnerMergeResult, error) {
	var result TokenOwnerMergeResult
	if sourceOwnerID == "" || targetOwnerID == "" || sourceOwnerID == targetOwnerID || maxLinked < 1 {
		return result, fmt.Errorf("source, target, and a positive linked-token limit are required")
	}
	var sourcePrimary, targetPrimary APIToken
	err := db.Write(context.Background(), func(tx *sql.Tx) error {
		if err := scanOwnerPrimary(tx, sourceOwnerID, &sourcePrimary); err != nil {
			return err
		}
		if err := scanOwnerPrimary(tx, targetOwnerID, &targetPrimary); err != nil {
			return err
		}
		var activeTarget, activeSource int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM api_tokens WHERE owner_id=? AND kind='linked' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`, targetOwnerID, now.Unix()).Scan(&activeTarget); err != nil {
			return err
		}
		if err := tx.QueryRow(`SELECT COUNT(*) FROM api_tokens WHERE owner_id=? AND kind='linked' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`, sourceOwnerID, now.Unix()).Scan(&activeSource); err != nil {
			return err
		}
		projected := activeTarget + activeSource + 1
		if projected > maxLinked {
			return &TokenMergeLimitError{MaxLinked: maxLinked, ActiveLinked: projected}
		}

		rows, err := tx.Query(`SELECT id, kind, COALESCE(scope, CASE kind WHEN 'primary' THEN 'global' ELSE 'read-write' END), COALESCE(name,''), token_hash, token_prefix, token_last4, token_enc, created_at, expires_at FROM api_tokens WHERE owner_id=? ORDER BY CASE kind WHEN 'primary' THEN 0 ELSE 1 END, created_at, id`, sourceOwnerID)
		if err != nil {
			return err
		}
		type sourceToken struct {
			id, kind, scope, name string
			expires               sql.NullInt64
		}
		var sourceTokens []sourceToken
		for rows.Next() {
			var token sourceToken
			var hash, prefix, last4, encrypted string
			var created int64
			if err := rows.Scan(&token.id, &token.kind, &token.scope, &token.name, &hash, &prefix, &last4, &encrypted, &created, &token.expires); err != nil {
				_ = rows.Close()
				return err
			}
			sourceTokens = append(sourceTokens, token)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if len(sourceTokens) == 0 || sourceTokens[0].kind != "primary" {
			return sql.ErrNoRows
		}
		var targetNames []string
		nameRows, err := tx.Query(`SELECT COALESCE(name,'') FROM api_tokens WHERE owner_id=? AND kind='linked'`, targetOwnerID)
		if err != nil {
			return err
		}
		for nameRows.Next() {
			var name string
			if err := nameRows.Scan(&name); err != nil {
				_ = nameRows.Close()
				return err
			}
			targetNames = append(targetNames, name)
		}
		if err := nameRows.Err(); err != nil {
			_ = nameRows.Close()
			return err
		}
		if err := nameRows.Close(); err != nil {
			return err
		}
		usedNames := make(map[string]struct{}, len(targetNames)+len(sourceTokens))
		for _, name := range targetNames {
			usedNames[name] = struct{}{}
		}
		for index, token := range sourceTokens {
			if token.kind != "primary" && token.kind != "linked" {
				continue
			}
			name := token.name
			scope := token.scope
			expires := nullableInt(token.expires)
			if token.kind == "primary" {
				name = linkedPrimaryName
				scope = "read-write"
				expires = nil
			}
			name = uniqueOwnerTokenName(name, usedNames)
			usedNames[name] = struct{}{}
			resultUpdate, err := tx.Exec(`UPDATE api_tokens SET owner_id=?, kind='linked', scope=?, name=?, expires_at=? WHERE id=? AND owner_id=?`, targetOwnerID, scope, name, expires, token.id, sourceOwnerID)
			if err != nil {
				return err
			}
			changed, err := resultUpdate.RowsAffected()
			if err != nil {
				return err
			}
			if changed != 1 {
				return sql.ErrNoRows
			}
			if index == 0 || token.kind == "linked" {
				result.LinkedTokensMoved++
			}
		}
		resources, err := mergeOwnerResourceRows(tx, sourceOwnerID, targetOwnerID, db.dialect, db.remote)
		if err != nil {
			return err
		}
		result.ResourcesMoved = resources
		deleted, err := tx.Exec(`DELETE FROM owners WHERE id=?`, sourceOwnerID)
		if err != nil {
			return err
		}
		count, err := deleted.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return sql.ErrNoRows
		}
		return nil
	})
	if err != nil {
		return TokenOwnerMergeResult{}, err
	}
	details, _ := json.Marshal(map[string]any{
		"source_owner_id":       sourceOwnerID,
		"target_owner_id":       targetOwnerID,
		"source_primary_prefix": sourcePrimary.Prefix,
		"target_primary_prefix": targetPrimary.Prefix,
		"linked_count_moved":    result.LinkedTokensMoved,
		"resources_moved":       result.ResourcesMoved,
	})
	event := applyAuditMetadata(AuditEvent{Level: "info", Category: "auth", Action: "token.merged", ActorType: "owner", ActorID: sourceOwnerID, TargetType: "owner", TargetID: targetOwnerID, Details: string(details), Success: true}, audit)
	if err := db.LogAudit(event); err != nil {
		log.Printf("WARN: merged owner tokens but could not record token.merged audit event")
	}
	return result, nil
}

func scanOwnerPrimary(tx *sql.Tx, ownerID string, token *APIToken) error {
	return tx.QueryRow(`SELECT id, owner_id, kind, scope, COALESCE(name,''), token_hash, token_prefix, token_last4, token_enc, created_at, rotated_at, expires_at, last_used_at, revoked_at, COALESCE(revoked_reason,'') FROM api_tokens WHERE owner_id=? AND kind='primary' AND revoked_at IS NULL`, ownerID).Scan(&token.ID, &token.OwnerID, &token.Kind, &token.Scope, &token.Name, &token.Hash, &token.Prefix, &token.Last4, &token.Encrypted, &token.CreatedAt, &token.RotatedAt, &token.ExpiresAt, &token.LastUsedAt, &token.RevokedAt, &token.RevokedWhy)
}

func uniqueOwnerTokenName(name string, used map[string]struct{}) string {
	if _, exists := used[name]; !exists {
		return name
	}
	for suffix := 2; ; suffix++ {
		candidate := fmt.Sprintf("%s (%d)", name, suffix)
		if _, exists := used[candidate]; !exists {
			return candidate
		}
	}
}

func mergeOwnerResourceRows(tx *sql.Tx, sourceOwnerID, targetOwnerID string, dialect sqlDialect, remote bool) (int, error) {
	tables, err := listOwnerResourceTables(tx, dialect, remote)
	if err != nil {
		return 0, err
	}
	moved := 0
	for _, table := range tables {
		rows, err := loadOwnerResourceRows(tx, table, sourceOwnerID, dialect)
		if err != nil {
			return 0, err
		}
		for _, row := range rows {
			duplicate, err := ownerResourceDuplicateExists(tx, table, targetOwnerID, row, dialect)
			if err != nil {
				return 0, err
			}
			if duplicate {
				if err := deleteOwnerResourceRow(tx, table, sourceOwnerID, row, dialect); err != nil {
					return 0, err
				}
				moved++
				continue
			}
			if err := resolveOwnerResourceUniqueConflicts(tx, table, targetOwnerID, row, dialect); err != nil {
				return 0, err
			}
			if err := updateOwnerResourceRow(tx, table, sourceOwnerID, targetOwnerID, row, dialect); err != nil {
				return 0, err
			}
			moved++
		}
	}
	return moved, nil
}

func listOwnerResourceTables(tx *sql.Tx, dialect sqlDialect, remote bool) ([]ownerResourceTable, error) {
	if dialect == "" {
		dialect = dialectSQLite
	}
	query := ownerResourceTableNamesQuery(dialect)
	rows, err := tx.Query(query)
	if err != nil {
		return nil, err
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return nil, err
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	tables := make([]ownerResourceTable, 0)
	for _, name := range names {
		if isOwnerResourceSystemTable(name) {
			continue
		}
		var table ownerResourceTable
		table.name = name
		columnTypes, err := sqlTableColumnTypes(tx, name, dialect, remote)
		if err != nil {
			return nil, err
		}
		hasOwner := false
		for column, typeName := range columnTypes {
			table.columns = append(table.columns, ownerResourceColumn{name: column, typeName: typeName})
			if strings.EqualFold(column, "owner_id") {
				hasOwner = true
			}
		}
		sort.Slice(table.columns, func(i, j int) bool { return table.columns[i].name < table.columns[j].name })
		if !hasOwner {
			continue
		}
		table.primaryKey, table.uniquePerOwner, err = ownerResourceKeys(tx, name, dialect, remote)
		if err != nil {
			return nil, err
		}
		tables = append(tables, table)
	}
	sort.Slice(tables, func(i, j int) bool { return tables[i].name < tables[j].name })
	return tables, nil
}

func isOwnerResourceSystemTable(name string) bool {
	logicalName := strings.TrimPrefix(strings.ToLower(name), "srv_")
	return logicalName == "owners" || logicalName == "api_tokens"
}

func ownerResourceTableNamesQuery(dialect sqlDialect) string {
	if dialect == dialectSQLite || dialect == dialectLibSQL || dialect == "" {
		return `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`
	}
	schema := "current_schema()"
	switch dialect {
	case dialectMySQL:
		schema = "DATABASE()"
	case dialectMSSQL:
		schema = "N'dbo'"
	}
	return `SELECT table_name FROM information_schema.tables WHERE table_schema=` + schema + ` AND table_type='BASE TABLE' ORDER BY table_name`
}

func ownerResourceKeys(tx *sql.Tx, table string, dialect sqlDialect, remote bool) ([]string, []ownerResourceIndex, error) {
	if dialect == dialectSQLite || dialect == dialectLibSQL || dialect == "" {
		return sqliteOwnerResourceKeys(tx, table)
	}
	physicalTable := databaseObjectName(table, remote)
	query := `SELECT kcu.column_name FROM information_schema.table_constraints tc JOIN information_schema.key_column_usage kcu ON kcu.constraint_catalog=tc.constraint_catalog AND kcu.constraint_schema=tc.constraint_schema AND kcu.constraint_name=tc.constraint_name AND kcu.table_name=tc.table_name WHERE tc.table_schema=` + ownerResourceSchema(dialect) + ` AND tc.table_name=? AND tc.constraint_type='PRIMARY KEY' ORDER BY kcu.ordinal_position`
	primaryRows, err := tx.Query(query, physicalTable)
	if err != nil {
		return nil, nil, err
	}
	var primary []string
	for primaryRows.Next() {
		var column string
		if err := primaryRows.Scan(&column); err != nil {
			_ = primaryRows.Close()
			return nil, nil, err
		}
		primary = append(primary, strings.ToLower(column))
	}
	if err := primaryRows.Err(); err != nil {
		_ = primaryRows.Close()
		return nil, nil, err
	}
	if err := primaryRows.Close(); err != nil {
		return nil, nil, err
	}
	uniqueQuery := ownerResourceUniqueKeysQuery(dialect)
	if dialect == dialectPostgres {
		var version int
		if err := tx.QueryRow(`SELECT current_setting('server_version_num')::INTEGER`).Scan(&version); err != nil {
			return nil, nil, fmt.Errorf("read PostgreSQL server version: %w", err)
		}
		uniqueQuery = postgresOwnerResourceUniqueKeysQuery(version)
	}
	uniqueRows, err := tx.Query(uniqueQuery, physicalTable)
	if err != nil {
		return nil, nil, err
	}
	byName := make(map[string]*ownerResourceIndex)
	for uniqueRows.Next() {
		var indexName, column string
		if err := uniqueRows.Scan(&indexName, &column); err != nil {
			_ = uniqueRows.Close()
			return nil, nil, err
		}
		key := strings.ToLower(indexName)
		index := byName[key]
		if index == nil {
			index = &ownerResourceIndex{name: indexName}
			byName[key] = index
		}
		index.columns = append(index.columns, strings.ToLower(column))
	}
	if err := uniqueRows.Err(); err != nil {
		_ = uniqueRows.Close()
		return nil, nil, err
	}
	if err := uniqueRows.Close(); err != nil {
		return nil, nil, err
	}
	indexes := make([]ownerResourceIndex, 0, len(byName))
	for _, index := range byName {
		if containsString(index.columns, "owner_id") {
			indexes = append(indexes, *index)
		}
	}
	sort.Slice(indexes, func(i, j int) bool { return indexes[i].name < indexes[j].name })
	return primary, indexes, nil
}

func sqliteOwnerResourceKeys(tx *sql.Tx, table string) ([]string, []ownerResourceIndex, error) {
	quoted := quoteSQLiteIdentifier(table)
	columns, err := tx.Query(`PRAGMA table_info(` + quoted + `)`)
	if err != nil {
		return nil, nil, err
	}
	var primary []string
	for columns.Next() {
		var cid, notNull, keyPosition int
		var name, typeName string
		var defaultValue sql.NullString
		if err := columns.Scan(&cid, &name, &typeName, &notNull, &defaultValue, &keyPosition); err != nil {
			_ = columns.Close()
			return nil, nil, err
		}
		if keyPosition > 0 {
			primary = append(primary, name)
		}
	}
	if err := columns.Err(); err != nil {
		_ = columns.Close()
		return nil, nil, err
	}
	if err := columns.Close(); err != nil {
		return nil, nil, err
	}
	indexes, err := tx.Query(`PRAGMA index_list(` + quoted + `)`)
	if err != nil {
		return nil, nil, err
	}
	var indexNames []string
	for indexes.Next() {
		var sequence, unique, partial int
		var indexName, origin string
		if err := indexes.Scan(&sequence, &indexName, &unique, &origin, &partial); err != nil {
			_ = indexes.Close()
			return nil, nil, err
		}
		if sqliteOwnerResourceUniqueIndexEligible(unique, partial) {
			indexNames = append(indexNames, indexName)
		}
	}
	if err := indexes.Err(); err != nil {
		_ = indexes.Close()
		return nil, nil, err
	}
	if err := indexes.Close(); err != nil {
		return nil, nil, err
	}
	var uniquePerOwner []ownerResourceIndex
	for _, indexName := range indexNames {
		indexRows, err := tx.Query(`PRAGMA index_info(` + quoteSQLiteIdentifier(indexName) + `)`)
		if err != nil {
			return nil, nil, err
		}
		index := ownerResourceIndex{name: indexName}
		for indexRows.Next() {
			var sequence, columnID int
			var column sql.NullString
			if err := indexRows.Scan(&sequence, &columnID, &column); err != nil {
				_ = indexRows.Close()
				return nil, nil, err
			}
			if column.Valid {
				index.columns = append(index.columns, column.String)
			}
		}
		if err := indexRows.Err(); err != nil {
			_ = indexRows.Close()
			return nil, nil, err
		}
		if err := indexRows.Close(); err != nil {
			return nil, nil, err
		}
		if containsString(index.columns, "owner_id") {
			uniquePerOwner = append(uniquePerOwner, index)
		}
	}
	return primary, uniquePerOwner, nil
}

func sqliteOwnerResourceUniqueIndexEligible(unique, partial int) bool {
	return unique == 1 && partial == 0
}

func ownerResourceSchema(dialect sqlDialect) string {
	switch dialect {
	case dialectMySQL:
		return "DATABASE()"
	case dialectMSSQL:
		return "N'dbo'"
	default:
		return "current_schema()"
	}
}

func ownerResourceUniqueKeysQuery(dialect sqlDialect) string {
	switch dialect {
	case dialectPostgres:
		return `SELECT index_class.relname, attribute.attname FROM pg_catalog.pg_index index_meta, pg_catalog.pg_class table_class, pg_catalog.pg_class index_class, pg_catalog.pg_namespace table_schema, unnest(index_meta.indkey) WITH ORDINALITY AS key_column(attnum,ordinality), pg_catalog.pg_attribute attribute WHERE table_class.oid=index_meta.indrelid AND index_class.oid=index_meta.indexrelid AND table_schema.oid=table_class.relnamespace AND attribute.attrelid=table_class.oid AND attribute.attnum=key_column.attnum AND table_schema.nspname=current_schema() AND table_class.relname=? AND index_meta.indisunique AND index_meta.indpred IS NULL AND index_meta.indexprs IS NULL AND key_column.ordinality<=index_meta.indnkeyatts ORDER BY index_class.relname,key_column.ordinality`
	case dialectMySQL:
		return `SELECT index_name, column_name FROM information_schema.statistics WHERE table_schema=DATABASE() AND table_name=? AND non_unique=0 AND sub_part IS NULL ORDER BY index_name,seq_in_index`
	case dialectMSSQL:
		return `SELECT i.name, c.name FROM sys.indexes i JOIN sys.index_columns ic ON ic.object_id=i.object_id AND ic.index_id=i.index_id JOIN sys.columns c ON c.object_id=ic.object_id AND c.column_id=ic.column_id JOIN sys.tables t ON t.object_id=i.object_id JOIN sys.schemas s ON s.schema_id=t.schema_id WHERE s.name=N'dbo' AND t.name=? AND i.is_unique=1 AND i.has_filter=0 AND ic.key_ordinal>0 ORDER BY i.name,ic.key_ordinal`
	default:
		return `SELECT tc.constraint_name, kcu.column_name FROM information_schema.table_constraints tc JOIN information_schema.key_column_usage kcu ON kcu.constraint_catalog=tc.constraint_catalog AND kcu.constraint_schema=tc.constraint_schema AND kcu.constraint_name=tc.constraint_name AND kcu.table_name=tc.table_name WHERE tc.table_schema=current_schema() AND tc.table_name=? AND tc.constraint_type IN ('UNIQUE','PRIMARY KEY') ORDER BY tc.constraint_name,kcu.ordinal_position`
	}
}

func postgresOwnerResourceUniqueKeysQuery(version int) string {
	query := ownerResourceUniqueKeysQuery(dialectPostgres)
	if version > 0 && version < 110000 {
		query = strings.Replace(query, "index_meta.indnkeyatts", "index_meta.indnatts", 1)
	}
	return query
}

func loadOwnerResourceRows(tx *sql.Tx, table ownerResourceTable, ownerID string, dialect sqlDialect) ([]ownerResourceRow, error) {
	columns := make([]string, len(table.columns))
	for i, column := range table.columns {
		columns[i] = quoteOwnerResourceIdentifier(column.name, dialect)
	}
	query := `SELECT ` + strings.Join(columns, ",") + ` FROM ` + quoteOwnerResourceIdentifier(table.name, dialect) + ` WHERE ` + quoteOwnerResourceIdentifier("owner_id", dialect) + `=?`
	rows, err := tx.Query(query, ownerID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var result []ownerResourceRow
	for rows.Next() {
		values := make([]any, len(table.columns))
		pointers := make([]any, len(values))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err := rows.Scan(pointers...); err != nil {
			return nil, err
		}
		row := ownerResourceRow{values: make(map[string]any, len(values)), identity: make(map[string]any, len(table.primaryKey))}
		for i, column := range table.columns {
			row.values[column.name] = values[i]
		}
		for _, key := range table.primaryKey {
			row.identity[key] = row.values[key]
		}
		if len(table.primaryKey) == 0 {
			return nil, fmt.Errorf("owner resource table %q must declare a primary key", table.name)
		}
		result = append(result, row)
	}
	return result, rows.Err()
}

func ownerResourceDuplicateExists(tx *sql.Tx, table ownerResourceTable, targetOwnerID string, row ownerResourceRow, dialect sqlDialect) (bool, error) {
	conditions := []string{quoteOwnerResourceIdentifier("owner_id", dialect) + `=?`}
	args := []any{targetOwnerID}
	for _, column := range table.columns {
		if column.name == "owner_id" {
			continue
		}
		condition, values := ownerResourceNullSafeEqual(column.name, row.values[column.name], dialect)
		conditions = append(conditions, condition)
		args = append(args, values...)
	}
	var count int
	err := tx.QueryRow(`SELECT COUNT(*) FROM `+quoteOwnerResourceIdentifier(table.name, dialect)+` WHERE `+strings.Join(conditions, ` AND `), args...).Scan(&count)
	return count > 0, err
}

func resolveOwnerResourceUniqueConflicts(tx *sql.Tx, table ownerResourceTable, targetOwnerID string, row ownerResourceRow, dialect sqlDialect) error {
	for _, index := range table.uniquePerOwner {
		conflict, err := resourceIndexConflict(tx, table, index, targetOwnerID, row, dialect)
		if err != nil {
			return err
		}
		if !conflict {
			continue
		}
		var rename *ownerResourceColumn
		for columnIndex := range table.columns {
			column := &table.columns[columnIndex]
			if column.name == "owner_id" || !containsString(index.columns, column.name) {
				continue
			}
			kind := strings.ToUpper(column.typeName)
			if strings.Contains(kind, "CHAR") || strings.Contains(kind, "TEXT") || strings.Contains(kind, "CLOB") {
				rename = column
				break
			}
		}
		if rename == nil {
			return fmt.Errorf("owner resource unique conflict in %s.%s cannot be resolved", table.name, index.name)
		}
		base, ok := ownerResourceStringValue(row.values[rename.name])
		if !ok {
			return fmt.Errorf("owner resource unique conflict in %s.%s has a non-text key", table.name, index.name)
		}
		resolved := false
		for suffix := 2; suffix < 10000; suffix++ {
			row.values[rename.name] = fmt.Sprintf("%s (%d)", base, suffix)
			conflict, err := resourceIndexConflict(tx, table, index, targetOwnerID, row, dialect)
			if err != nil {
				return err
			}
			if !conflict {
				resolved = true
				break
			}
		}
		if !resolved {
			return fmt.Errorf("owner resource unique conflict in %s.%s could not be resolved", table.name, index.name)
		}
	}
	return nil
}

func ownerResourceStringValue(value any) (string, bool) {
	switch typed := value.(type) {
	case string:
		return typed, true
	case []byte:
		return string(typed), true
	default:
		return "", false
	}
}

func resourceIndexConflict(tx *sql.Tx, table ownerResourceTable, index ownerResourceIndex, targetOwnerID string, row ownerResourceRow, dialect sqlDialect) (bool, error) {
	conditions := make([]string, 0, len(index.columns))
	args := make([]any, 0, len(index.columns))
	for _, column := range index.columns {
		if column == "owner_id" {
			conditions = append(conditions, quoteOwnerResourceIdentifier(column, dialect)+`=?`)
			args = append(args, targetOwnerID)
		} else {
			if row.values[column] == nil && dialect != dialectMSSQL {
				return false, nil
			}
			condition, values := ownerResourceNullSafeEqual(column, row.values[column], dialect)
			conditions = append(conditions, condition)
			args = append(args, values...)
		}
	}
	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM `+quoteOwnerResourceIdentifier(table.name, dialect)+` WHERE `+strings.Join(conditions, ` AND `), args...).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func updateOwnerResourceRow(tx *sql.Tx, table ownerResourceTable, sourceOwnerID, targetOwnerID string, row ownerResourceRow, dialect sqlDialect) error {
	sets := []string{quoteOwnerResourceIdentifier("owner_id", dialect) + `=?`}
	args := []any{targetOwnerID}
	updatedColumns := make(map[string]struct{})
	for _, index := range table.uniquePerOwner {
		for _, column := range index.columns {
			if column != "owner_id" {
				if _, exists := updatedColumns[column]; exists {
					continue
				}
				updatedColumns[column] = struct{}{}
				sets = append(sets, quoteOwnerResourceIdentifier(column, dialect)+`=?`)
				args = append(args, row.values[column])
			}
		}
	}
	where := make([]string, 0, len(table.primaryKey)+1)
	where = append(where, quoteOwnerResourceIdentifier("owner_id", dialect)+`=?`)
	args = append(args, sourceOwnerID)
	for _, key := range table.primaryKey {
		condition, values := ownerResourceNullSafeEqual(key, row.identity[key], dialect)
		where = append(where, condition)
		args = append(args, values...)
	}
	result, err := tx.Exec(`UPDATE `+quoteOwnerResourceIdentifier(table.name, dialect)+` SET `+strings.Join(sets, `,`)+` WHERE `+strings.Join(where, ` AND `), args...)
	if err != nil {
		return err
	}
	updatedRows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if updatedRows != 1 {
		return fmt.Errorf("owner resource %s row disappeared during merge", table.name)
	}
	return nil
}

func deleteOwnerResourceRow(tx *sql.Tx, table ownerResourceTable, ownerID string, row ownerResourceRow, dialect sqlDialect) error {
	where := []string{quoteOwnerResourceIdentifier("owner_id", dialect) + `=?`}
	args := []any{ownerID}
	for _, key := range table.primaryKey {
		condition, values := ownerResourceNullSafeEqual(key, row.identity[key], dialect)
		where = append(where, condition)
		args = append(args, values...)
	}
	result, err := tx.Exec(`DELETE FROM `+quoteOwnerResourceIdentifier(table.name, dialect)+` WHERE `+strings.Join(where, ` AND `), args...)
	if err != nil {
		return err
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if deleted != 1 {
		return fmt.Errorf("owner resource %s duplicate row disappeared during merge", table.name)
	}
	return nil
}

func quoteOwnerResourceIdentifier(name string, dialect sqlDialect) string {
	switch dialect {
	case dialectMySQL:
		return "`" + strings.ReplaceAll(name, "`", "``") + "`"
	case dialectMSSQL:
		return "[" + strings.ReplaceAll(name, "]", "]]") + "]"
	default:
		return quoteSQLiteIdentifier(name)
	}
}

func ownerResourceNullSafeEqual(column string, value any, dialect sqlDialect) (string, []any) {
	quoted := quoteOwnerResourceIdentifier(column, dialect)
	switch dialect {
	case dialectPostgres:
		return quoted + ` IS NOT DISTINCT FROM ?`, []any{value}
	case dialectMySQL:
		return quoted + ` <=> ?`, []any{value}
	case dialectMSSQL:
		return `(` + quoted + `=? OR (` + quoted + ` IS NULL AND ? IS NULL))`, []any{value, value}
	default:
		return quoted + ` IS ?`, []any{value}
	}
}

func containsString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

// TokenByHash returns active token metadata and queues last-use timestamps.
// Expired and revoked tokens are intentionally indistinguishable from missing ones.
func (db *DB) TokenByHash(hash string, now time.Time) (*APIToken, error) {
	var token APIToken
	err := db.QueryRow(`SELECT id, owner_id, kind, COALESCE(scope, CASE kind WHEN 'primary' THEN 'global' ELSE 'read-write' END), COALESCE(name, ''), token_hash, token_prefix, token_last4, token_enc, created_at, rotated_at, expires_at, last_used_at, revoked_at, COALESCE(revoked_reason, '') FROM api_tokens WHERE token_hash = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`, hash, now.Unix()).Scan(&token.ID, &token.OwnerID, &token.Kind, &token.Scope, &token.Name, &token.Hash, &token.Prefix, &token.Last4, &token.Encrypted, &token.CreatedAt, &token.RotatedAt, &token.ExpiresAt, &token.LastUsedAt, &token.RevokedAt, &token.RevokedWhy)
	if err != nil {
		return nil, err
	}
	if !token.LastUsedAt.Valid || token.LastUsedAt.Int64 <= now.Add(-time.Minute).Unix() {
		db.queueTokenActivity(token.ID, token.OwnerID, now.Unix())
	}
	return &token, nil
}

// UpdateTokenEncrypted replaces only a token's protected recoverable copy.
func (db *DB) UpdateTokenEncrypted(tokenID, expected, encrypted string) error {
	if tokenID == "" || expected == "" || encrypted == "" {
		return fmt.Errorf("token identifier and encrypted value are required")
	}
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		result, err := tx.Exec(`UPDATE api_tokens SET token_enc=? WHERE id=? AND token_enc=? AND revoked_at IS NULL`, encrypted, tokenID, expected)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return sql.ErrNoRows
		}
		return nil
	})
}

// ListOwnerTokens returns credential metadata in creation order, never raw tokens.
func (db *DB) ListOwnerTokens(ownerID string) ([]APIToken, error) {
	rows, err := db.Query(`SELECT id, owner_id, kind, COALESCE(scope, CASE kind WHEN 'primary' THEN 'global' ELSE 'read-write' END), COALESCE(name, ''), token_hash, token_prefix, token_last4, token_enc, created_at, rotated_at, expires_at, last_used_at, revoked_at, COALESCE(revoked_reason, '') FROM api_tokens WHERE owner_id = ? ORDER BY CASE kind WHEN 'primary' THEN 0 ELSE 1 END, created_at, id`, ownerID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	tokens := make([]APIToken, 0)
	for rows.Next() {
		var token APIToken
		if err := rows.Scan(&token.ID, &token.OwnerID, &token.Kind, &token.Scope, &token.Name, &token.Hash, &token.Prefix, &token.Last4, &token.Encrypted, &token.CreatedAt, &token.RotatedAt, &token.ExpiresAt, &token.LastUsedAt, &token.RevokedAt, &token.RevokedWhy); err != nil {
			return nil, err
		}
		tokens = append(tokens, token)
	}
	return tokens, rows.Err()
}

// CreateLinkedToken inserts a linked credential after enforcing owner limits.
func (db *DB) CreateLinkedToken(token APIToken, maxActive int) error {
	return db.CreateLinkedTokenWithAudit(token, maxActive, AuditMetadata{ActorType: "owner", ActorID: token.OwnerID})
}

// CreateLinkedTokenWithAudit records the request identity that created a linked token.
func (db *DB) CreateLinkedTokenWithAudit(token APIToken, maxActive int, audit AuditMetadata) error {
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM api_tokens WHERE owner_id=? AND kind='linked' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`, token.OwnerID, token.CreatedAt).Scan(&count); err != nil {
			return err
		}
		if count >= maxActive {
			return ErrTokenLimit
		}
		var duplicate int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM api_tokens WHERE owner_id=? AND name=?`, token.OwnerID, token.Name).Scan(&duplicate); err != nil {
			return err
		}
		if duplicate != 0 {
			return ErrTokenNameConflict
		}
		if _, err := tx.Exec(`INSERT INTO api_tokens (id, owner_id, kind, scope, name, token_hash, token_prefix, token_last4, token_enc, created_at, expires_at) VALUES (?, ?, 'linked', ?, ?, ?, ?, ?, ?, ?, ?)`, token.ID, token.OwnerID, token.Scope, token.Name, token.Hash, token.Prefix, token.Last4, token.Encrypted, token.CreatedAt, nullableInt(token.ExpiresAt)); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return err
	}
	return db.LogAudit(applyAuditMetadata(AuditEvent{Level: "info", Category: "auth", Action: "token.created", ActorType: "owner", ActorID: token.OwnerID, TargetType: "owner_token", TargetID: token.Prefix, Details: `{"source":"linked"}`, Success: true}, audit))
}

// ReplaceTokenValue rotates a token in place while preserving owner resources.
func (db *DB) ReplaceTokenValue(ownerID, tokenID string, replacement APIToken, now time.Time) error {
	return db.ReplaceTokenValueWithAudit(ownerID, tokenID, replacement, now, AuditMetadata{ActorType: "owner", ActorID: ownerID})
}

// ReplaceTokenValueWithAudit records the request identity that rotated a token.
func (db *DB) ReplaceTokenValueWithAudit(ownerID, tokenID string, replacement APIToken, now time.Time, audit AuditMetadata) error {
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		result, err := tx.Exec(`UPDATE api_tokens SET token_hash=?, token_prefix=?, token_last4=?, token_enc=?, rotated_at=? WHERE id=? AND owner_id=? AND revoked_at IS NULL`, replacement.Hash, replacement.Prefix, replacement.Last4, replacement.Encrypted, now.Unix(), tokenID, ownerID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			return sql.ErrNoRows
		}
		return nil
	}); err != nil {
		return err
	}
	return db.LogAudit(applyAuditMetadata(AuditEvent{Level: "info", Category: "auth", Action: "token.rotated", ActorType: "owner", ActorID: ownerID, TargetType: "owner_token", TargetID: replacement.Prefix, Details: `{"source":"owner"}`, Success: true}, audit))
}

// UpdateLinkedToken changes a linked token's name or expiration.
func (db *DB) UpdateLinkedToken(ownerID, tokenID, name string, expiresAt sql.NullInt64) error {
	return db.UpdateLinkedTokenWithAudit(ownerID, tokenID, name, expiresAt, AuditMetadata{ActorType: "owner", ActorID: ownerID})
}

// UpdateLinkedTokenWithAudit records the request identity that updated a linked token.
func (db *DB) UpdateLinkedTokenWithAudit(ownerID, tokenID, name string, expiresAt sql.NullInt64, audit AuditMetadata) error {
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		if name != "" {
			var count int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM api_tokens WHERE owner_id=? AND name=? AND id<>?`, ownerID, name, tokenID).Scan(&count); err != nil {
				return err
			}
			if count > 0 {
				return ErrTokenNameConflict
			}
		}
		result, err := tx.Exec(`UPDATE api_tokens SET name=CASE WHEN ? = '' THEN name ELSE ? END, expires_at=? WHERE id=? AND owner_id=? AND kind='linked' AND revoked_at IS NULL`, name, name, nullableInt(expiresAt), tokenID, ownerID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			return sql.ErrNoRows
		}
		return nil
	}); err != nil {
		return err
	}
	return db.LogAudit(applyAuditMetadata(AuditEvent{Level: "info", Category: "auth", Action: "token.updated", ActorType: "owner", ActorID: ownerID, TargetType: "owner_token", TargetID: tokenID, Details: `{}`, Success: true}, audit))
}

// RevokeLinkedToken permanently revokes one linked token.
func (db *DB) RevokeLinkedToken(ownerID, tokenID string, now time.Time) error {
	return db.RevokeLinkedTokenWithAudit(ownerID, tokenID, now, AuditMetadata{ActorType: "owner", ActorID: ownerID})
}

// RevokeLinkedTokenWithAudit records the request identity that revoked a linked token.
func (db *DB) RevokeLinkedTokenWithAudit(ownerID, tokenID string, now time.Time, audit AuditMetadata) error {
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		result, err := tx.Exec(`UPDATE api_tokens SET revoked_at=?, revoked_reason='owner_action' WHERE id=? AND owner_id=? AND kind='linked' AND revoked_at IS NULL`, now.Unix(), tokenID, ownerID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			return sql.ErrNoRows
		}
		return nil
	}); err != nil {
		return err
	}
	source := audit.Source
	if source == "" {
		source = "owner"
	}
	details, _ := json.Marshal(map[string]string{"source": source})
	return db.LogAudit(applyAuditMetadata(AuditEvent{Level: "info", Category: "auth", Action: "token.revoked", ActorType: "owner", ActorID: ownerID, TargetType: "owner_token", TargetID: tokenID, Details: string(details), Success: true}, audit))
}

// DeleteTokenOwner revokes an owner's primary identity and cascades its tokens.
func (db *DB) DeleteTokenOwner(ownerID string) error {
	return db.DeleteTokenOwnerWithAudit(ownerID, AuditMetadata{ActorType: "owner", ActorID: ownerID})
}

// DeleteTokenOwnerWithAudit records the request identity that revoked an owner.
func (db *DB) DeleteTokenOwnerWithAudit(ownerID string, audit AuditMetadata) error {
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`DELETE FROM owners WHERE id=?`, ownerID)
		return err
	}); err != nil {
		return err
	}
	return db.LogAudit(applyAuditMetadata(AuditEvent{Level: "info", Category: "auth", Action: "token.revoked", ActorType: "owner", ActorID: ownerID, TargetType: "owner", TargetID: ownerID, Details: `{"source":"owner"}`, Success: true}, audit))
}

var (
	ErrTokenLimit        = fmt.Errorf("linked token limit reached")
	ErrTokenNameConflict = fmt.Errorf("token name already exists")
)

func nullableInt(value sql.NullInt64) interface{} {
	if value.Valid {
		return value.Int64
	}
	return nil
}

// CompactCatalog packs imported rows into a stable, contiguous SQLite layout.
func (db *DB) CompactCatalog() error {
	if _, err := db.maintenanceExec("VACUUM"); err != nil {
		return fmt.Errorf("compacting catalog database: %w", err)
	}
	return nil
}

// VerifyCatalog checks that SQLite and its external-content search index are
// structurally sound and that the catalog contains searchable page content.
func (db *DB) VerifyCatalog() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if !db.remote {
		var integrity string
		if err := db.readConn.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil {
			return fmt.Errorf("checking SQLite integrity: %w", err)
		}
		if integrity != "ok" {
			return fmt.Errorf("SQLite integrity check: %s", integrity)
		}
	}
	var pages int64
	if err := db.QueryRow("SELECT COUNT(*) FROM manpages").Scan(&pages); err != nil {
		return fmt.Errorf("counting catalog pages: %w", err)
	}
	if pages == 0 {
		return fmt.Errorf("catalog has no pages")
	}
	var searchable int
	if err := db.QueryRow("SELECT 1 FROM manpages WHERE search_text <> '' LIMIT 1").Scan(&searchable); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("catalog has no searchable pages (pages=%d)", pages)
		}
		return fmt.Errorf("checking searchable catalog pages: %w", err)
	}
	if !db.remote {
		if _, err := db.maintenanceExec("INSERT INTO manpages_fts(manpages_fts) VALUES('integrity-check')"); err != nil {
			return fmt.Errorf("checking full-text index: %w", err)
		}
	}
	return nil
}

// initSchema creates the database tables if they don't exist.
func (db *DB) initSchema() error {
	schema := `
	CREATE TABLE IF NOT EXISTS manpages (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		section TEXT NOT NULL,
		title TEXT NOT NULL,
		platform TEXT NOT NULL,
		distro TEXT DEFAULT '',
		version TEXT DEFAULT '',
		language TEXT DEFAULT 'en',
		source_format TEXT DEFAULT 'groff',
		source_raw TEXT,
		source_id TEXT DEFAULT '',
		source_notice_id TEXT DEFAULT '',
		source_publisher TEXT DEFAULT '',
		source_url TEXT DEFAULT '',
		source_version TEXT DEFAULT '',
		source_revision TEXT DEFAULT '',
		source_license TEXT DEFAULT '',
		source_license_url TEXT DEFAULT '',
		source_license_basis TEXT DEFAULT '',
		source_retrieved_at TEXT DEFAULT '',
		source_modifications TEXT DEFAULT '',
		content_html TEXT,
		content_text TEXT,
		content_markdown TEXT,
		synopsis TEXT DEFAULT '',
		description TEXT DEFAULT '',
		see_also TEXT DEFAULT '',
		search_text TEXT,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(name, section, platform, language)
	);

	CREATE INDEX IF NOT EXISTS idx_manpages_name ON manpages(name);
	CREATE INDEX IF NOT EXISTS idx_manpages_section ON manpages(section);
	CREATE INDEX IF NOT EXISTS idx_manpages_platform ON manpages(platform);
	CREATE INDEX IF NOT EXISTS idx_manpages_language ON manpages(language);

	CREATE VIRTUAL TABLE IF NOT EXISTS manpages_fts USING fts5(
		name,
		title,
		synopsis,
		description,
		search_text,
		content='manpages',
		content_rowid='id'
	);

	CREATE TABLE IF NOT EXISTS page_views (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		manpage_id INTEGER NOT NULL,
		viewed_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (manpage_id) REFERENCES manpages(id)
	);

	CREATE INDEX IF NOT EXISTS idx_page_views_manpage ON page_views(manpage_id);
	CREATE INDEX IF NOT EXISTS idx_page_views_date ON page_views(viewed_at);

	-- Rate limiting per AI.md PART 11
	CREATE TABLE IF NOT EXISTS rate_limits (
		key         TEXT PRIMARY KEY,
		count       INTEGER NOT NULL DEFAULT 1,
		prev_count  INTEGER NOT NULL DEFAULT 0,
		window_start INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		updated_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	);

	CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start);

	CREATE TABLE IF NOT EXISTS ip_blocks (
		ip TEXT PRIMARY KEY,
		cidr TEXT NOT NULL DEFAULT '',
		block_type TEXT NOT NULL CHECK (block_type IN ('temporary', 'permanent')),
		reason TEXT NOT NULL DEFAULT '',
		blocked_at INTEGER NOT NULL,
		expires_at INTEGER,
		offense_count INTEGER NOT NULL DEFAULT 1,
		auto_blocked INTEGER NOT NULL DEFAULT 0
	);

	CREATE INDEX IF NOT EXISTS idx_ip_blocks_expires ON ip_blocks(expires_at);

	-- Audit log per AI.md PART 11
	CREATE TABLE IF NOT EXISTS audit_log (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp   INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		level       TEXT NOT NULL DEFAULT 'info',
		category    TEXT NOT NULL,
		action      TEXT NOT NULL,
		actor_type  TEXT,
		actor_id    TEXT,
		actor_ip    TEXT,
		target_type TEXT,
		target_id   TEXT,
		user_agent  TEXT,
		details     TEXT,
		success     INTEGER NOT NULL DEFAULT 1
	);

	CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp);
	CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_log(category);
	CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_type, actor_id);

	-- Scheduler tasks per AI.md PART 19
	CREATE TABLE IF NOT EXISTS scheduler_tasks (
		id          TEXT PRIMARY KEY,
		name        TEXT NOT NULL,
		task_type   TEXT NOT NULL DEFAULT 'global',
		enabled     INTEGER NOT NULL DEFAULT 1,
		schedule    TEXT NOT NULL,
		last_run    INTEGER,
		next_run    INTEGER,
		last_status TEXT,
		last_error  TEXT,
		run_count   INTEGER NOT NULL DEFAULT 0,
		fail_count  INTEGER NOT NULL DEFAULT 0,
		locked_by   TEXT,
		locked_at   INTEGER
	);

	CREATE TABLE IF NOT EXISTS scheduler_history (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		task_id     TEXT NOT NULL,
		started_at  INTEGER NOT NULL,
		finished_at INTEGER,
		status      TEXT NOT NULL,
		error       TEXT,
		duration_ms INTEGER
	);

	CREATE INDEX IF NOT EXISTS idx_scheduler_history_task ON scheduler_history(task_id);
	CREATE INDEX IF NOT EXISTS idx_scheduler_history_started ON scheduler_history(started_at);

	-- Last successful release-channel check consumed by --status without network access.
	CREATE TABLE IF NOT EXISTS update_check_state (
		id              TEXT PRIMARY KEY,
		channel         TEXT NOT NULL,
		current_version TEXT NOT NULL,
		latest_version  TEXT NOT NULL,
		available       INTEGER NOT NULL,
		checked_at      INTEGER NOT NULL
	);

	CREATE TABLE IF NOT EXISTS maintenance_probe (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		generation INTEGER NOT NULL
	);
	INSERT OR IGNORE INTO maintenance_probe (id, generation) VALUES (1, 0);

	-- Owner identities and recoverable API tokens per AI.md PART 8.
	CREATE TABLE IF NOT EXISTS owners (
		id TEXT PRIMARY KEY,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		last_seen_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	);

	CREATE TABLE IF NOT EXISTS api_tokens (
		id TEXT PRIMARY KEY,
		owner_id TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
		kind TEXT NOT NULL CHECK (kind IN ('primary', 'linked')),
		scope TEXT NOT NULL DEFAULT 'read-write' CHECK (scope IN ('global', 'read-write', 'read')),
		name TEXT,
		token_hash TEXT NOT NULL UNIQUE,
		token_prefix TEXT NOT NULL,
		token_last4 TEXT NOT NULL,
		token_enc TEXT NOT NULL,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		rotated_at INTEGER,
		expires_at INTEGER,
		last_used_at INTEGER,
		revoked_at INTEGER,
		revoked_reason TEXT
	);

	CREATE UNIQUE INDEX IF NOT EXISTS idx_api_tokens_primary ON api_tokens(owner_id) WHERE kind = 'primary' AND revoked_at IS NULL;
	CREATE INDEX IF NOT EXISTS idx_api_tokens_hash ON api_tokens(token_hash);
	CREATE INDEX IF NOT EXISTS idx_api_tokens_prefix ON api_tokens(token_prefix);
	CREATE INDEX IF NOT EXISTS idx_api_tokens_owner ON api_tokens(owner_id);
	CREATE INDEX IF NOT EXISTS idx_api_tokens_active ON api_tokens(revoked_at) WHERE revoked_at IS NULL;

	CREATE TABLE IF NOT EXISTS token_view_nonces (
		nonce TEXT PRIMARY KEY,
		expires_at INTEGER NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_token_view_nonces_expiry ON token_view_nonces(expires_at);

	-- Backups per AI.md PART 22
	CREATE TABLE IF NOT EXISTS backups (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		filename    TEXT NOT NULL UNIQUE,
		filepath    TEXT NOT NULL,
		size_bytes  INTEGER NOT NULL,
		type        TEXT NOT NULL DEFAULT 'auto',
		created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		checksum    TEXT,
		notes       TEXT
	);

	CREATE INDEX IF NOT EXISTS idx_backups_created ON backups(created_at);

	CREATE TABLE IF NOT EXISTS webhook_outbox (
		id TEXT PRIMARY KEY,
		role TEXT NOT NULL,
		transport TEXT NOT NULL,
		event TEXT NOT NULL,
		payload BLOB NOT NULL,
		attempts INTEGER NOT NULL DEFAULT 0,
		next_attempt INTEGER NOT NULL,
		lease_until INTEGER NOT NULL DEFAULT 0,
		lease_id TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_webhook_outbox_due ON webhook_outbox(next_attempt, lease_until, created_at);
	`
	if !db.usesFTS() {
		schema = withoutManPageFTSSchema(schema)
	}
	if db.dialect == dialectMySQL {
		schema = strings.Replace(schema, "\tCREATE UNIQUE INDEX IF NOT EXISTS idx_api_tokens_primary ON api_tokens(owner_id) WHERE kind = 'primary' AND revoked_at IS NULL;\n", "", 1)
	}
	tableSchema, indexes := SeparateSchemaIndexes(schema)

	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(tableSchema); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return err
	}
	migrations := []schemaMigration{
		{statement: "ALTER TABLE api_tokens ADD COLUMN scope TEXT NOT NULL DEFAULT 'read-write' CHECK (scope IN ('read', 'read-write', 'global'))", run: func(tx *sql.Tx) error { return ensureTokenScopeColumn(tx, db.dialect, db.remote) }},
		{statement: "ALTER TABLE manpages ADD COLUMN source provenance columns", run: func(tx *sql.Tx) error { return ensureManPageProvenanceColumns(tx, db.dialect, db.remote) }},
		{statement: "ALTER TABLE rate_limits ADD COLUMN prev_count INTEGER NOT NULL DEFAULT 0", run: func(tx *sql.Tx) error { return ensureRateLimitPreviousCountColumn(tx, db.dialect, db.remote) }},
		{statement: "ALTER TABLE audit_log ADD COLUMN user_agent TEXT", run: func(tx *sql.Tx) error { return ensureAuditUserAgentColumn(tx, db.dialect, db.remote) }},
	}
	if db.dialect == dialectMySQL {
		migrations = append(migrations, schemaMigration{
			statement: "ALTER TABLE api_tokens ADD COLUMN primary_owner_id",
			run:       func(tx *sql.Tx) error { return ensureMySQLPrimaryTokenOwnerColumn(tx, db.remote) },
		})
	}
	db.applySchemaMigrations(migrations)
	indexMigrations := make([]schemaMigration, 0, len(indexes))
	for _, statement := range indexes {
		statement := statement
		indexMigrations = append(indexMigrations, schemaMigration{statement: statement, run: func(tx *sql.Tx) error {
			_, err := tx.Exec(statement)
			return err
		}})
	}
	if db.dialect == dialectMySQL {
		indexMigrations = append(indexMigrations, schemaMigration{
			statement: "CREATE UNIQUE INDEX idx_api_tokens_primary_owner ON api_tokens(primary_owner_id)",
			run:       func(tx *sql.Tx) error { return ensureMySQLPrimaryTokenUniqueIndex(tx, db.remote) },
		})
	}
	if !db.SchemaDegraded() {
		db.applySchemaMigrations(indexMigrations)
	}
	return nil
}

var schemaIndexStatement = regexp.MustCompile(`(?m)^[\t ]*CREATE (?:UNIQUE )?INDEX\b[^;]*;`)

// SeparateSchemaIndexes keeps indexes out of the table-creation phase so
// upgrades can add their columns before index statements refer to them.
func SeparateSchemaIndexes(schema string) (string, []string) {
	indexes := schemaIndexStatement.FindAllString(schema, -1)
	return schemaIndexStatement.ReplaceAllString(schema, ""), indexes
}

func withoutManPageFTSSchema(schema string) string {
	start := strings.Index(schema, "\tCREATE VIRTUAL TABLE IF NOT EXISTS manpages_fts")
	if start < 0 {
		return schema
	}
	endOffset := strings.Index(schema[start:], "\n\t);")
	if endOffset < 0 {
		return schema
	}
	end := start + endOffset + len("\n\t);")
	return schema[:start] + schema[end:]
}

// ConsumeTokenViewNonce atomically claims a signed one-use token reveal nonce.
func (db *DB) ConsumeTokenViewNonce(ctx context.Context, nonce string, expiresAt int64) error {
	if strings.TrimSpace(nonce) == "" || expiresAt <= time.Now().Unix() {
		return fmt.Errorf("token view nonce is invalid or expired")
	}
	return db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO token_view_nonces(nonce,expires_at) VALUES(?,?)`, nonce, expiresAt)
		return err
	})
}

// CleanupTokenViewNonces removes expired one-use reveal claims.
func (db *DB) CleanupTokenViewNonces(ctx context.Context, now time.Time) error {
	return db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`DELETE FROM token_view_nonces WHERE expires_at<=?`, now.UTC().Unix())
		return err
	})
}

func (db *DB) applySchemaMigrations(migrations []schemaMigration) {
	for _, migration := range migrations {
		if err := db.runSchemaMigration(migration); err != nil {
			log.Printf("ERROR: schema migration failed (%s): %v; database is in degraded maintenance mode", migration.statement, err)
			db.schemaMu.Lock()
			db.schemaMigrations = append(db.schemaMigrations, migration)
			db.schemaDegraded = true
			if db.schemaFailedAt.IsZero() {
				db.schemaFailedAt = time.Now().UTC()
			}
			db.schemaMu.Unlock()
		}
	}
}

func ensureRateLimitPreviousCountColumn(tx *sql.Tx, dialect sqlDialect, remote bool) error {
	hasPreviousCount, err := tableHasColumn(tx, "rate_limits", "prev_count", dialect, remote)
	if err != nil {
		return err
	}
	if !hasPreviousCount {
		if _, err := tx.Exec(`ALTER TABLE rate_limits ADD COLUMN prev_count INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("adding rate_limits.prev_count: %w", err)
		}
	}
	return nil
}

func ensureAuditUserAgentColumn(tx *sql.Tx, dialect sqlDialect, remote bool) error {
	hasUserAgent, err := tableHasColumn(tx, "audit_log", "user_agent", dialect, remote)
	if err != nil {
		return err
	}
	if !hasUserAgent {
		if _, err := tx.Exec(`ALTER TABLE audit_log ADD COLUMN user_agent TEXT`); err != nil {
			return fmt.Errorf("adding audit_log.user_agent: %w", err)
		}
	}
	return nil
}

func (db *DB) runSchemaMigration(migration schemaMigration) error {
	return db.Write(context.Background(), migration.run)
}

// SchemaDegraded reports whether one or more schema upgrades need retrying.
func (db *DB) SchemaDegraded() bool {
	db.schemaMu.RLock()
	defer db.schemaMu.RUnlock()
	return db.schemaDegraded
}

// MarkSchemaDegraded keeps the database in maintenance after an application
// schema upgrade fails outside the store's built-in migration sequence.
func (db *DB) MarkSchemaDegraded() {
	if db == nil {
		return
	}
	db.schemaMu.Lock()
	if db.schemaFailedAt.IsZero() {
		db.schemaFailedAt = time.Now().UTC()
	}
	db.schemaDegraded = true
	db.maintenanceReason = "database_schema_migration"
	db.schemaMu.Unlock()
}

// MaintenanceReason reports the active database maintenance cause.
func (db *DB) MaintenanceReason() string {
	if db == nil {
		return "database_schema_migration"
	}
	db.schemaMu.RLock()
	reason := db.maintenanceReason
	degraded := db.schemaDegraded
	db.schemaMu.RUnlock()
	if reason != "" {
		return reason
	}
	if db.RemoteOffline() {
		return "database_connection"
	}
	if degraded {
		return "database_schema_migration"
	}
	return ""
}

func (db *DB) markDatabaseWriteFailure() {
	if db == nil || db.remote {
		return
	}
	db.schemaMu.Lock()
	if !db.schemaDegraded && db.schemaFailedAt.IsZero() {
		db.schemaFailedAt = time.Now().UTC()
	}
	db.schemaInitRetry = true
	db.schemaDegraded = true
	db.maintenanceReason = "database_write"
	db.schemaMu.Unlock()
	if db.flushStop != nil {
		db.startSelfHealingLoop()
	}
}

func (db *DB) SetRemoteRecoveryObserver(observer func() error) {
	if db == nil {
		return
	}
	db.remoteRecoveryMu.Lock()
	db.remoteRecoveryObserver = observer
	db.remoteRecoveryMu.Unlock()
	if db.cache != nil {
		select {
		case db.cache.wake <- struct{}{}:
		default:
		}
	}
}

func (db *DB) finishRemoteRecovery() error {
	if db == nil || !db.remoteRecoveryPending.Load() {
		return nil
	}
	db.remoteRecoveryMu.RLock()
	observer := db.remoteRecoveryObserver
	db.remoteRecoveryMu.RUnlock()
	if observer == nil {
		return fmt.Errorf("remote database recovery initialization is pending")
	}
	if !db.remoteRecoveryRunning.CompareAndSwap(false, true) && !db.remoteRecoveryRunning.Load() {
		return fmt.Errorf("remote database recovery initialization is already running")
	}
	defer db.remoteRecoveryRunning.Store(false)
	if db.cache != nil {
		// The remote mirror is synchronized before initialization observers run.
		// Route their schema writes to the recovered primary, not the offline mirror.
		db.cache.remoteDown.Store(false)
	}
	if err := observer(); err != nil {
		return err
	}
	if db.cache != nil {
		if db.cache.remoteDown.Load() {
			return fmt.Errorf("remote database became unavailable during recovery initialization")
		}
		if _, err := db.cache.writeConn.Exec(`UPDATE mirror_state SET degraded=0,syncing=0 WHERE id=1`); err != nil {
			return fmt.Errorf("finish remote mirror recovery state: %w", err)
		}
		db.cache.replayed.Store(0)
		db.cache.conflicts.Store(0)
	}
	db.remoteRecoveryMu.Lock()
	db.remoteOfflineSince = time.Time{}
	db.remoteRecoveryMu.Unlock()
	db.remoteRecoveryPending.Store(false)
	return nil
}

// SchemaDegradedSince returns when an unresolved schema upgrade was first seen.
func (db *DB) SchemaDegradedSince() time.Time {
	db.schemaMu.RLock()
	defer db.schemaMu.RUnlock()
	return db.schemaFailedAt
}

func (db *DB) retrySchemaMigrations() {
	for {
		db.selfHealingMu.Lock()
		if db.selfHealingExhausted || !db.SchemaDegraded() {
			db.selfHealingNextAttempt = time.Time{}
			db.selfHealingMu.Unlock()
			return
		}
		interval := db.selfHealingInterval
		db.selfHealingNextAttempt = time.Now().Add(interval)
		db.selfHealingMu.Unlock()
		timer := time.NewTimer(interval)
		select {
		case <-db.flushStop:
			timer.Stop()
			return
		case <-timer.C:
		}
		db.RetrySchemaMigrations()
	}
}

// RetrySchemaMigrations retries failed startup upgrades immediately.
func (db *DB) RetrySchemaMigrations() {
	db.selfHealingMu.Lock()
	if db.selfHealingExhausted {
		db.selfHealingNextAttempt = time.Time{}
		db.selfHealingMu.Unlock()
		return
	}
	db.selfHealingAttempts++
	db.selfHealingLastAttempt = time.Now().UTC()
	db.selfHealingNextAttempt = time.Time{}
	db.selfHealingMu.Unlock()

	db.schemaMu.RLock()
	initRetry := db.schemaInitRetry
	db.schemaMu.RUnlock()
	var initErr error
	if initRetry {
		initErr = db.initSchema()
		if initErr == nil {
			_, initErr = db.DeleteExpiredIPBlocks(context.Background(), time.Now())
		}
		if initErr == nil && db.MaintenanceReason() == "database_write" {
			initErr = db.probeDatabaseWrite(context.Background())
		}
		if initErr == nil {
			db.schemaMu.Lock()
			db.schemaInitRetry = false
			db.schemaMu.Unlock()
		}
	}
	db.schemaMu.RLock()
	pending := append([]schemaMigration(nil), db.schemaMigrations...)
	db.schemaMu.RUnlock()
	remaining := make([]schemaMigration, 0, len(pending))
	if initErr == nil {
		for _, migration := range pending {
			if err := db.runSchemaMigration(migration); err != nil {
				remaining = append(remaining, migration)
			}
		}
	} else {
		remaining = pending
	}
	db.schemaMu.Lock()
	db.schemaMigrations = remaining
	db.schemaDegraded = initErr != nil || db.schemaInitRetry || len(remaining) != 0
	if !db.schemaDegraded {
		db.schemaFailedAt = time.Time{}
		db.maintenanceReason = ""
	}
	db.schemaMu.Unlock()
	db.selfHealingMu.Lock()
	var observer func(int, string)
	if db.schemaDegraded && db.selfHealingMaxAttempts > 0 && db.selfHealingAttempts >= db.selfHealingMaxAttempts {
		db.selfHealingExhausted = true
		db.selfHealingNextAttempt = time.Time{}
		if !db.selfHealingExhaustedNotified && db.selfHealingObserver != nil {
			db.selfHealingExhaustedNotified = true
			observer = db.selfHealingObserver
		}
	} else if !db.schemaDegraded {
		db.selfHealingAttempts = 0
		db.selfHealingLastAttempt = time.Time{}
		db.selfHealingNextAttempt = time.Time{}
		db.selfHealingExhausted = false
		db.selfHealingExhaustedNotified = false
	}
	attempts := db.selfHealingAttempts
	db.selfHealingMu.Unlock()
	if observer != nil {
		observer(attempts, db.MaintenanceReason())
	}
}

// SelfHealingState reports the active schema recovery retry state.
func (db *DB) SelfHealingState() (attempts int, lastAttempt, nextAttempt time.Time, exhausted bool) {
	db.selfHealingMu.RLock()
	defer db.selfHealingMu.RUnlock()
	return db.selfHealingAttempts, db.selfHealingLastAttempt, db.selfHealingNextAttempt, db.selfHealingExhausted
}

// SetSelfHealingObserver receives the one-time event emitted when retries exhaust.
func (db *DB) SetSelfHealingObserver(observer func(attempts int, reason string)) {
	if db == nil {
		return
	}
	db.selfHealingMu.Lock()
	db.selfHealingObserver = observer
	var attempts int
	shouldNotify := db.selfHealingExhausted && !db.selfHealingExhaustedNotified && observer != nil
	if shouldNotify {
		db.selfHealingExhaustedNotified = true
		attempts = db.selfHealingAttempts
	}
	db.selfHealingMu.Unlock()
	if shouldNotify {
		observer(attempts, db.MaintenanceReason())
	}
}

// UpdateSelfHealingPolicy applies hot-reloaded retry settings without clearing
// an exhausted state or resetting the current attempt history.
func (db *DB) UpdateSelfHealingPolicy(retryInterval string, maxAttempts int) error {
	if db == nil {
		return nil
	}
	interval, err := time.ParseDuration(retryInterval)
	if err != nil || interval <= 0 || maxAttempts < 0 {
		return fmt.Errorf("invalid self-healing retry policy")
	}
	db.selfHealingMu.Lock()
	db.selfHealingInterval = interval
	db.selfHealingMaxAttempts = maxAttempts
	db.selfHealingMu.Unlock()
	return nil
}

func ensureManPageProvenanceColumns(tx *sql.Tx, dialect sqlDialect, remote bool) error {
	columns, err := sqlTableColumns(tx, "manpages", dialect, remote)
	if err != nil {
		return err
	}
	missing := map[string]bool{
		"source_id": true, "source_notice_id": true, "source_publisher": true,
		"source_version": true, "source_revision": true, "source_license": true,
		"source_license_url": true, "source_license_basis": true,
		"source_retrieved_at": true, "source_modifications": true,
	}
	for name := range missing {
		if _, exists := columns[name]; exists {
			missing[name] = false
		}
	}
	for _, column := range []string{"source_id", "source_notice_id", "source_publisher", "source_version", "source_revision", "source_license", "source_license_url", "source_license_basis", "source_retrieved_at", "source_modifications"} {
		if missing[column] {
			if _, err := tx.Exec(`ALTER TABLE manpages ADD COLUMN ` + column + ` TEXT NOT NULL DEFAULT ''`); err != nil {
				return fmt.Errorf("adding manpages.%s: %w", column, err)
			}
		}
	}
	return nil
}

func ensureTokenScopeColumn(tx *sql.Tx, dialect sqlDialect, remote bool) error {
	hasScope, err := tableHasColumn(tx, "api_tokens", "scope", dialect, remote)
	if err != nil {
		return err
	}
	if !hasScope {
		if _, err := tx.Exec(`ALTER TABLE api_tokens ADD COLUMN scope TEXT NOT NULL DEFAULT 'read-write' CHECK (scope IN ('read', 'read-write', 'global'))`); err != nil {
			return fmt.Errorf("adding api_tokens.scope: %w", err)
		}
	}
	if _, err := tx.Exec(`UPDATE api_tokens SET scope=CASE kind WHEN 'primary' THEN 'global' ELSE 'read-write' END WHERE kind='primary' OR scope IS NULL OR scope=''`); err != nil {
		return fmt.Errorf("migrating api_tokens.scope: %w", err)
	}
	return nil
}

// AllowRateLimit updates an in-memory two-window sliding counter.
func (db *DB) AllowRateLimit(key string, limit int, window time.Duration, now time.Time) (bool, int, time.Time, error) {
	windowSeconds := int64(window / time.Second)
	if key == "" || limit < 1 || windowSeconds < 1 {
		return false, 0, time.Time{}, fmt.Errorf("invalid rate limit parameters")
	}
	nowUnix := now.Unix()
	windowStart := nowUnix - nowUnix%windowSeconds
	db.hotMu.Lock()
	counter, err := db.rateCounterLocked(key, windowStart)
	if err != nil {
		db.hotMu.Unlock()
		return false, 0, time.Time{}, err
	}
	counter = advanceRateCounter(counter, windowStart, windowSeconds)
	counter.count++
	counter.updatedAt = nowUnix
	counter.version++
	counter.dirty = true
	db.rateCounters[key] = counter
	effectiveCount := effectiveRateCount(counter, nowUnix, windowSeconds)
	allowed := effectiveCount <= float64(limit)
	remaining := int(math.Floor(float64(limit) - effectiveCount))
	if remaining < 0 {
		remaining = 0
	}
	db.hotMu.Unlock()
	return allowed, remaining, time.Unix(counter.windowStart+windowSeconds, 0), nil
}

// RateLimitExceeded checks a persisted sliding counter without consuming a
// request.
func (db *DB) RateLimitExceeded(key string, limit int, window time.Duration, now time.Time) (bool, time.Time, error) {
	windowSeconds := int64(window / time.Second)
	if key == "" || limit < 1 || windowSeconds < 1 {
		return false, time.Time{}, fmt.Errorf("invalid rate limit parameters")
	}
	nowUnix := now.Unix()
	currentStart := nowUnix - nowUnix%windowSeconds
	db.hotMu.Lock()
	counter, err := db.rateCounterLocked(key, currentStart)
	db.hotMu.Unlock()
	if err != nil {
		return false, time.Time{}, err
	}
	counter = advanceRateCounter(counter, currentStart, windowSeconds)
	effectiveCount := effectiveRateCount(counter, nowUnix, windowSeconds)
	return effectiveCount >= float64(limit), time.Unix(counter.windowStart+windowSeconds, 0), nil
}

// CleanupRateLimits removes counters older than the retention cutoff.
func (db *DB) CleanupRateLimits(before time.Time) error {
	if err := db.FlushHotCounters(context.Background()); err != nil {
		return err
	}
	db.hotMu.Lock()
	defer db.hotMu.Unlock()
	err := db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`DELETE FROM rate_limits WHERE window_start <= ?`, before.Unix())
		return err
	})
	if err != nil {
		return err
	}
	for key, counter := range db.rateCounters {
		if counter.windowStart <= before.Unix() {
			delete(db.rateCounters, key)
		}
	}
	return nil
}

// GetManPage retrieves a man page by platform, section, and name.
func (db *DB) GetManPage(platform, section, name string) (*model.ManPage, error) {
	query := `
		SELECT id, name, section, title, platform, distro, version, language,
		       source_format, source_raw, source_id, source_notice_id, source_publisher, source_url, source_version,
		       source_revision, source_license, source_license_url, source_license_basis, source_retrieved_at, source_modifications,
		       content_html, content_text, content_markdown,
		       synopsis, description, see_also, search_text,
		       updated_at, created_at
		FROM manpages
		WHERE name = ? AND section = ? AND platform = ?
		LIMIT 1
	`

	row := db.QueryRow(query, name, section, platform)
	return db.scanManPage(row)
}

// GetSourceNotices returns notices referenced by imported catalog records.
func (db *DB) GetSourceNotices() (notices []model.SourceNotice, resultErr error) {
	rows, err := db.Query(`SELECT source_notice_id, source_id, source_publisher,
		MIN(source_version), MIN(source_revision), MIN(source_url), source_license,
		MIN(source_license_url), MIN(source_license_basis), MIN(source_retrieved_at),
		MIN(source_modifications)
		FROM manpages WHERE source_notice_id <> '' AND source_license <> ''
		GROUP BY source_notice_id, source_id, source_publisher, source_license
		ORDER BY source_notice_id`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && resultErr == nil {
			resultErr = closeErr
		}
	}()
	notices = make([]model.SourceNotice, 0)
	for rows.Next() {
		var notice model.SourceNotice
		if err := rows.Scan(&notice.ID, &notice.SourceID, &notice.Publisher, &notice.Version,
			&notice.Revision, &notice.URL, &notice.License, &notice.LicenseURL,
			&notice.LicenseBasis, &notice.RetrievedAt, &notice.Modifications); err != nil {
			return nil, err
		}
		notices = append(notices, notice)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return notices, nil
}

// GetManPageLanguage retrieves a translated man page by language and its
// platform, section, and name. It never falls back to another language.
func (db *DB) GetManPageLanguage(language, platform, section, name string) (*model.ManPage, error) {
	query := `
		SELECT id, name, section, title, platform, distro, version, language,
		       source_format, source_raw, source_id, source_notice_id, source_publisher, source_url, source_version,
		       source_revision, source_license, source_license_url, source_license_basis, source_retrieved_at, source_modifications,
		       content_html, content_text, content_markdown,
		       synopsis, description, see_also, search_text,
		       updated_at, created_at
		FROM manpages
		WHERE language = ? AND name = ? AND section = ? AND platform = ?
		LIMIT 1
	`
	return db.scanManPage(db.QueryRow(query, language, name, section, platform))
}

// GetManPageByName retrieves the best matching man page by name with optional section/platform.
func (db *DB) GetManPageByName(name, section, platform string) (*model.ManPage, error) {
	var query string
	var args []interface{}

	if platform != "" && section != "" {
		return db.GetManPage(platform, section, name)
	}

	if section != "" {
		query = `
			SELECT id, name, section, title, platform, distro, version, language,
			       source_format, source_raw, source_id, source_notice_id, source_publisher, source_url, source_version,
			       source_revision, source_license, source_license_url, source_license_basis, source_retrieved_at, source_modifications,
			       content_html, content_text, content_markdown,
			       synopsis, description, see_also, search_text,
			       updated_at, created_at
			FROM manpages
			WHERE name = ? AND section = ?
			ORDER BY
				CASE WHEN platform = 'linux' THEN 0 ELSE 1 END
			LIMIT 1
		`
		args = []interface{}{name, section}
	} else {
		// Priority: linux section 1, then any linux, then any platform
		query = `
			SELECT id, name, section, title, platform, distro, version, language,
			       source_format, source_raw, source_id, source_notice_id, source_publisher, source_url, source_version,
			       source_revision, source_license, source_license_url, source_license_basis, source_retrieved_at, source_modifications,
			       content_html, content_text, content_markdown,
			       synopsis, description, see_also, search_text,
			       updated_at, created_at
			FROM manpages
			WHERE name = ?
			ORDER BY
				CASE WHEN platform = 'linux' AND section = '1' THEN 0
				     WHEN platform = 'linux' THEN 1
				     WHEN section = '1' THEN 2
				     ELSE 3
				END,
				section ASC
			LIMIT 1
		`
		args = []interface{}{name}
	}

	row := db.QueryRow(query, args...)
	return db.scanManPage(row)
}

func (db *DB) scanManPage(row interface{ Scan(...any) error }) (*model.ManPage, error) {
	var page model.ManPage
	var seeAlsoStr string
	var sourceRaw, contentHTML, contentText, contentMD sql.NullString
	var updatedAt, createdAt databaseTimestamp

	err := row.Scan(
		&page.ID, &page.Name, &page.Section, &page.Title,
		&page.Platform, &page.Distro, &page.Version, &page.Language,
		&page.SourceFormat, &sourceRaw, &page.SourceID, &page.SourceNoticeID, &page.SourcePublisher,
		&page.SourceURL, &page.SourceVersion, &page.SourceRevision, &page.SourceLicense, &page.SourceLicenseURL,
		&page.SourceLicenseBasis, &page.SourceRetrievedAt, &page.SourceModifications,
		&contentHTML, &contentText, &contentMD,
		&page.Synopsis, &page.Description, &seeAlsoStr, &page.SearchText,
		&updatedAt, &createdAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	page.UpdatedAt = updatedAt.Time
	page.CreatedAt = createdAt.Time

	// Handle nullable fields
	if sourceRaw.Valid {
		page.SourceRaw, err = expandStoredText(sourceRaw.String)
		if err != nil {
			return nil, fmt.Errorf("decompressing source: %w", err)
		}
		page.ContentRaw = page.SourceRaw
	}
	if contentHTML.Valid {
		page.ContentHTML, err = expandStoredText(contentHTML.String)
		if err != nil {
			return nil, fmt.Errorf("decompressing HTML: %w", err)
		}
	}
	if contentText.Valid {
		page.ContentText, err = expandStoredText(contentText.String)
		if err != nil {
			return nil, fmt.Errorf("decompressing text: %w", err)
		}
	}
	if contentMD.Valid {
		page.ContentMarkdown, err = expandStoredText(contentMD.String)
		if err != nil {
			return nil, fmt.Errorf("decompressing Markdown: %w", err)
		}
	}
	if page.ContentText == "" {
		page.ContentText = page.SearchText
	}
	if page.ContentMarkdown == "" {
		page.ContentMarkdown = page.ContentText
	}

	// Parse see_also as comma-separated into SeeAlsoEntry slice
	if seeAlsoStr != "" {
		parts := strings.Split(seeAlsoStr, ",")
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			entry := model.SeeAlsoEntry{Name: part}
			// Try to parse name(section) format
			if idx := strings.Index(part, "("); idx > 0 {
				entry.Name = part[:idx]
				if endIdx := strings.Index(part, ")"); endIdx > idx {
					entry.Section = part[idx+1 : endIdx]
				}
			}
			entry.URL = fmt.Sprintf("/man/%s", entry.Name)
			if entry.Section != "" {
				entry.URL = fmt.Sprintf("/man/%s/%s", entry.Section, entry.Name)
			}
			page.SeeAlso = append(page.SeeAlso, entry)
		}
	}

	return &page, nil
}

// GetOtherPlatforms returns other platforms that have this man page.
func (db *DB) GetOtherPlatforms(name, section, excludePlatform string) ([]string, error) {
	query := `
		SELECT DISTINCT platform
		FROM manpages
		WHERE name = ? AND section = ? AND platform != ?
		ORDER BY platform
	`

	rows, err := db.Query(query, name, section, excludePlatform)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var platforms []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		platforms = append(platforms, p)
	}

	return platforms, nil
}

// Search performs a full-text search across man pages.
func (db *DB) Search(query, section, platform string, page, limit int) ([]model.SearchResult, int, error) {
	if !db.usesFTS() {
		return db.searchWithoutFTS(query, section, platform, page, limit)
	}
	offset := (page - 1) * limit

	// Build the search query
	var conditions []string
	var args []interface{}

	conditions = append(conditions, "manpages_fts MATCH ?")
	args = append(args, query)

	if section != "" && section != "any" {
		conditions = append(conditions, "m.section = ?")
		args = append(args, section)
	}
	if platform != "" && platform != "any" {
		conditions = append(conditions, "m.platform = ?")
		args = append(args, platform)
	}

	whereClause := strings.Join(conditions, " AND ")

	// Count total
	countQuery := fmt.Sprintf(`
		SELECT COUNT(*)
		FROM manpages m
		JOIN manpages_fts ON m.id = manpages_fts.rowid
		WHERE %s
	`, whereClause)

	var total int
	if err := db.QueryRow(countQuery, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	// Get results
	searchQuery := fmt.Sprintf(`
		SELECT m.name, m.section, m.title, m.platform, m.distro, m.language,
		       snippet(manpages_fts, 4, '<mark>', '</mark>', '...', 32) as snippet,
		       bm25(manpages_fts) as score
		FROM manpages m
		JOIN manpages_fts ON m.id = manpages_fts.rowid
		WHERE %s
		ORDER BY score
		LIMIT ? OFFSET ?
	`, whereClause)

	args = append(args, limit, offset)
	rows, err := db.Query(searchQuery, args...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()

	var results []model.SearchResult
	for rows.Next() {
		var r model.SearchResult
		var language string
		if err := rows.Scan(&r.Name, &r.Section, &r.Title, &r.Platform, &r.Distro, &language, &r.Snippet, &r.Score); err != nil {
			return nil, 0, err
		}
		r.ContentID = model.ManPageContentID(r.Name, r.Section, r.Platform, language)
		r.URL = fmt.Sprintf("/man/%s/%s/%s", r.Platform, r.Section, r.Name)
		results = append(results, r)
	}

	return results, total, nil
}

func (db *DB) searchWithoutFTS(query, section, platform string, page, limit int) ([]model.SearchResult, int, error) {
	if page < 1 {
		page = 1
	}
	if limit < 1 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	needle := strings.ToLower(strings.TrimSpace(query))
	if needle == "" {
		return []model.SearchResult{}, 0, nil
	}
	pattern := "%" + strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(needle) + "%"
	conditions := []string{`(LOWER(COALESCE(m.name, '')) LIKE ? ESCAPE '!'
		OR LOWER(COALESCE(m.title, '')) LIKE ? ESCAPE '!'
		OR LOWER(COALESCE(m.synopsis, '')) LIKE ? ESCAPE '!'
		OR LOWER(COALESCE(m.description, '')) LIKE ? ESCAPE '!'
		OR LOWER(COALESCE(m.search_text, '')) LIKE ? ESCAPE '!')`}
	args := []any{pattern, pattern, pattern, pattern, pattern}
	if section != "" && section != "any" {
		conditions = append(conditions, "m.section = ?")
		args = append(args, section)
	}
	if platform != "" && platform != "any" {
		conditions = append(conditions, "m.platform = ?")
		args = append(args, platform)
	}
	where := strings.Join(conditions, " AND ")
	var total int
	if err := db.QueryRow("SELECT COUNT(*) FROM manpages m WHERE "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	searchQuery := `SELECT m.name, m.section, m.title, m.platform, m.distro, m.language, m.search_text
		FROM manpages m WHERE ` + where + ` ORDER BY m.name, m.section, m.platform LIMIT ? OFFSET ?`
	args = append(args, limit, (page-1)*limit)
	rows, err := db.Query(searchQuery, args...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	results := make([]model.SearchResult, 0, limit)
	for rows.Next() {
		var result model.SearchResult
		var language, searchText string
		if err := rows.Scan(&result.Name, &result.Section, &result.Title, &result.Platform, &result.Distro, &language, &searchText); err != nil {
			return nil, 0, err
		}
		result.ContentID = model.ManPageContentID(result.Name, result.Section, result.Platform, language)
		result.URL = fmt.Sprintf("/man/%s/%s/%s", result.Platform, result.Section, result.Name)
		result.Snippet = searchExcerpt(searchText, needle)
		results = append(results, result)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return results, total, nil
}

func searchExcerpt(content, needle string) string {
	content = strings.Join(strings.Fields(content), " ")
	if len(content) <= 180 {
		return content
	}
	index := strings.Index(strings.ToLower(content), needle)
	if index < 0 {
		return content[:180] + "..."
	}
	start := index - 60
	if start < 0 {
		start = 0
	}
	end := start + 180
	if end > len(content) {
		end = len(content)
	}
	if start > 0 {
		content = "..." + content[start:]
		end = len(content)
	}
	if end < len(content) {
		content = content[:end] + "..."
	}
	return content
}

// Autocomplete returns quick name matches for autocomplete.
func (db *DB) Autocomplete(query string, limit int) ([]model.ManPageSummary, error) {
	sqlQuery := `
		SELECT DISTINCT name, section, title, platform, language
		FROM manpages
		WHERE name LIKE ? || '%'
		ORDER BY
			CASE WHEN name = ? THEN 0
			     WHEN name LIKE ? || '%' THEN 1
			     ELSE 2
			END,
			LENGTH(name),
			name
		LIMIT ?
	`

	rows, err := db.Query(sqlQuery, query, query, query, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var results []model.ManPageSummary
	for rows.Next() {
		var r model.ManPageSummary
		var language string
		if err := rows.Scan(&r.Name, &r.Section, &r.Title, &r.Platform, &language); err != nil {
			return nil, err
		}
		r.ContentID = model.ManPageContentID(r.Name, r.Section, r.Platform, language)
		r.URL = fmt.Sprintf("/man/%s/%s/%s", r.Platform, r.Section, r.Name)
		results = append(results, r)
	}

	return results, nil
}

// GetSections returns all sections with page counts.
func (db *DB) GetSections() ([]model.Section, error) {
	query := `
		SELECT section, COUNT(*) as count
		FROM manpages
		GROUP BY section
		ORDER BY section
	`

	rows, err := db.Query(query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	sectionMap := make(map[string]int)
	for rows.Next() {
		var section string
		var count int
		if err := rows.Scan(&section, &count); err != nil {
			return nil, err
		}
		sectionMap[section] = count
	}

	// Merge with predefined sections
	result := make([]model.Section, len(model.Sections))
	for i, s := range model.Sections {
		result[i] = s
		if count, ok := sectionMap[s.ID]; ok {
			result[i].Count = count
		}
	}

	return result, nil
}

// GetPlatforms returns all platforms with page counts.
func (db *DB) GetPlatforms() ([]model.Platform, error) {
	query := `
		SELECT platform, COUNT(*) as count
		FROM manpages
		GROUP BY platform
		ORDER BY count DESC
	`

	rows, err := db.Query(query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	platformMap := make(map[string]int)
	for rows.Next() {
		var platform string
		var count int
		if err := rows.Scan(&platform, &count); err != nil {
			return nil, err
		}
		platformMap[platform] = count
	}

	// Merge with predefined platforms
	result := make([]model.Platform, len(model.Platforms))
	for i, p := range model.Platforms {
		result[i] = p
		if count, ok := platformMap[p.ID]; ok {
			result[i].Count = count
		}
	}

	return result, nil
}

// GetStats returns database statistics.
func (db *DB) GetStats() (model.Stats, error) {
	stats := model.Stats{
		BySection:  make(map[string]int),
		ByPlatform: make(map[string]int),
	}
	if db.remote && db.cache != nil && db.RemoteOffline() && !db.HasUsableCache() {
		return stats, ErrRemoteUnavailable
	}

	// Total pages
	if err := db.QueryRow("SELECT COUNT(*) FROM manpages").Scan(&stats.TotalPages); err != nil {
		return stats, err
	}

	// Sections count
	if err := db.QueryRow("SELECT COUNT(DISTINCT section) FROM manpages").Scan(&stats.TotalSections); err != nil {
		return stats, err
	}

	// Platforms count
	if err := db.QueryRow("SELECT COUNT(DISTINCT platform) FROM manpages").Scan(&stats.TotalPlatforms); err != nil {
		return stats, err
	}

	// Languages count
	if err := db.QueryRow("SELECT COUNT(DISTINCT language) FROM manpages").Scan(&stats.TotalLanguages); err != nil {
		return stats, err
	}

	// By section
	rows, err := db.Query("SELECT section, COUNT(*) FROM manpages GROUP BY section")
	if err != nil {
		return stats, err
	}
	for rows.Next() {
		var section string
		var count int
		if err := rows.Scan(&section, &count); err != nil {
			_ = rows.Close()
			return stats, err
		}
		stats.BySection[section] = count
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return stats, err
	}
	_ = rows.Close()

	// By platform
	rows, err = db.Query("SELECT platform, COUNT(*) FROM manpages GROUP BY platform")
	if err != nil {
		return stats, err
	}
	for rows.Next() {
		var platform string
		var count int
		if err := rows.Scan(&platform, &count); err != nil {
			_ = rows.Close()
			return stats, err
		}
		stats.ByPlatform[platform] = count
	}
	_ = rows.Close()

	// Last updated. MAX() loses the column's DATETIME type affinity, so the
	// driver returns a raw string here instead of converting it the way a
	// plain column scan would; parse it manually rather than scanning into
	// sql.NullTime.
	var lastUpdated sql.NullString
	if err := db.QueryRow("SELECT MAX(updated_at) FROM manpages").Scan(&lastUpdated); err != nil {
		return stats, err
	}
	if lastUpdated.Valid {
		parsed, err := time.Parse("2006-01-02 15:04:05", lastUpdated.String)
		if err != nil {
			parsed, err = time.Parse(time.RFC3339, lastUpdated.String)
		}
		if err != nil {
			return stats, err
		}
		stats.LastUpdated = parsed
	} else {
		stats.LastUpdated = time.Now()
	}

	return stats, nil
}

// GetLanguages returns the language codes and row counts present in the
// database so callers do not advertise translations that are unavailable.
func (db *DB) GetLanguages() ([]model.LanguageCoverage, error) {
	rows, err := db.Query(`
		SELECT language, COUNT(*)
		FROM manpages
		GROUP BY language
		ORDER BY language
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var languages []model.LanguageCoverage
	for rows.Next() {
		var language model.LanguageCoverage
		if err := rows.Scan(&language.Code, &language.PageCount); err != nil {
			return nil, err
		}
		languages = append(languages, language)
	}
	return languages, rows.Err()
}

// GetPopular returns the most viewed man pages.
func (db *DB) GetPopular(limit int) ([]model.ManPageSummary, error) {
	query := `
		SELECT m.name, m.section, m.title, m.platform, COUNT(pv.id) as views, m.language
		FROM manpages m
		LEFT JOIN page_views pv ON m.id = pv.manpage_id
		GROUP BY m.id
		ORDER BY views DESC, m.name
		LIMIT ?
	`

	rows, err := db.Query(query, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var results []model.ManPageSummary
	for rows.Next() {
		var p model.ManPageSummary
		var views int
		var language string
		if err := rows.Scan(&p.Name, &p.Section, &p.Title, &p.Platform, &views, &language); err != nil {
			return nil, err
		}
		p.ContentID = model.ManPageContentID(p.Name, p.Section, p.Platform, language)
		p.URL = fmt.Sprintf("/man/%s/%s/%s", p.Platform, p.Section, p.Name)
		results = append(results, p)
	}

	return results, nil
}

// RecordView records a page view for popularity tracking.
func (db *DB) RecordView(pageID int64) error {
	db.hotMu.Lock()
	db.pendingViews = append(db.pendingViews, hotPageView{pageID: pageID, at: time.Now().UTC()})
	db.hotMu.Unlock()
	return nil
}

// Whatis returns one-line descriptions matching the name.
func (db *DB) Whatis(name string) ([]model.ManPageSummary, error) {
	query := `
		SELECT name, section, title, platform, language
		FROM manpages
		WHERE name = ?
		ORDER BY platform, section
	`

	rows, err := db.Query(query, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var results []model.ManPageSummary
	for rows.Next() {
		var r model.ManPageSummary
		var language string
		if err := rows.Scan(&r.Name, &r.Section, &r.Title, &r.Platform, &language); err != nil {
			return nil, err
		}
		r.ContentID = model.ManPageContentID(r.Name, r.Section, r.Platform, language)
		r.URL = fmt.Sprintf("/man/%s/%s/%s", r.Platform, r.Section, r.Name)
		results = append(results, r)
	}

	return results, nil
}

// Apropos searches man page descriptions.
func (db *DB) Apropos(query string) ([]model.ManPageSummary, error) {
	sqlQuery := `
		SELECT name, section, title, platform, language
		FROM manpages
		WHERE title LIKE '%' || ? || '%'
		   OR description LIKE '%' || ? || '%'
		ORDER BY
			CASE WHEN title LIKE ? || '%' THEN 0
			     WHEN title LIKE '%' || ? || '%' THEN 1
			     ELSE 2
			END,
			name
		LIMIT 100
	`

	rows, err := db.Query(sqlQuery, query, query, query, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var results []model.ManPageSummary
	for rows.Next() {
		var r model.ManPageSummary
		var language string
		if err := rows.Scan(&r.Name, &r.Section, &r.Title, &r.Platform, &language); err != nil {
			return nil, err
		}
		r.ContentID = model.ManPageContentID(r.Name, r.Section, r.Platform, language)
		r.URL = fmt.Sprintf("/man/%s/%s/%s", r.Platform, r.Section, r.Name)
		results = append(results, r)
	}

	return results, nil
}

// Browse lists man pages with optional filtering.
func (db *DB) Browse(section, platform string, page, limit int) ([]model.ManPageSummary, int, error) {
	offset := (page - 1) * limit

	var conditions []string
	var args []interface{}

	if section != "" && section != "any" {
		conditions = append(conditions, "section = ?")
		args = append(args, section)
	}
	if platform != "" && platform != "any" {
		conditions = append(conditions, "platform = ?")
		args = append(args, platform)
	}

	whereClause := ""
	if len(conditions) > 0 {
		whereClause = "WHERE " + strings.Join(conditions, " AND ")
	}

	// Count total
	countQuery := fmt.Sprintf("SELECT COUNT(*) FROM manpages %s", whereClause)
	var total int
	if err := db.QueryRow(countQuery, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	// Get pages
	selectQuery := fmt.Sprintf(`
		SELECT name, section, title, platform, language
		FROM manpages
		%s
		ORDER BY name, section
		LIMIT ? OFFSET ?
	`, whereClause)

	args = append(args, limit, offset)
	rows, err := db.Query(selectQuery, args...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()

	var pages []model.ManPageSummary
	for rows.Next() {
		var p model.ManPageSummary
		var language string
		if err := rows.Scan(&p.Name, &p.Section, &p.Title, &p.Platform, &language); err != nil {
			return nil, 0, err
		}
		p.Language = language
		p.ContentID = model.ManPageContentID(p.Name, p.Section, p.Platform, language)
		p.URL = fmt.Sprintf("/man/%s/%s/%s", p.Platform, p.Section, p.Name)
		pages = append(pages, p)
	}

	return pages, total, nil
}

// Compare gets all versions of a man page across platforms.
func (db *DB) Compare(name, section string) (*model.CompareResult, error) {
	query := `
		SELECT platform, section, title, synopsis, content_html, language
		FROM manpages
		WHERE name = ?
	`
	args := []interface{}{name}

	if section != "" {
		query += " AND section = ?"
		args = append(args, section)
	}
	query += " ORDER BY platform"

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	result := &model.CompareResult{
		Name:    name,
		Section: section,
	}

	for rows.Next() {
		var cp model.ComparePlatform
		var contentHTML sql.NullString
		var language string
		if err := rows.Scan(&cp.Platform, &result.Section, &cp.Title, &cp.Synopsis, &contentHTML, &language); err != nil {
			return nil, err
		}
		cp.ContentID = model.ManPageContentID(name, result.Section, cp.Platform, language)
		if contentHTML.Valid {
			content, err := expandStoredText(contentHTML.String)
			if err != nil {
				return nil, fmt.Errorf("decompressing comparison HTML: %w", err)
			}
			cp.ContentHTML = content
		}
		cp.Available = true
		result.Platforms = append(result.Platforms, cp)
	}

	if len(result.Platforms) == 0 {
		return nil, fmt.Errorf("no pages found for %s", name)
	}

	return result, nil
}

// GetTLDR generates a TLDR summary for a man page.
func (db *DB) GetTLDR(name, section string) (*model.TLDR, error) {
	return db.GetTLDRForLanguage(name, section, "en")
}

// GetTLDRForLanguage generates a TLDR summary using the requested interface language.
func (db *DB) GetTLDRForLanguage(name, section, language string) (*model.TLDR, error) {
	var page *model.ManPage
	var err error

	if section != "" {
		page, err = db.GetManPageByName(name, section, "")
	} else {
		page, err = db.GetManPageByName(name, "", "")
	}

	if err != nil || page == nil {
		return nil, fmt.Errorf("page not found: %s", name)
	}

	tldr := &model.TLDR{
		Name:        page.Name,
		Section:     page.Section,
		ContentID:   page.GeoIPContentID(),
		OneLiner:    page.Title,
		Source:      "auto",
		GeneratedAt: time.Now(),
	}

	// Extract key options from synopsis
	tldr.KeyOptions = extractKeyOptions(language, page.Synopsis, page.ContentText)

	// Generate common examples based on the command
	tldr.CommonExamples = generateExamples(language, page.Name, page.Section, page.Synopsis)

	return tldr, nil
}

// extractKeyOptions extracts key options from synopsis and content.
func extractKeyOptions(language, synopsis, content string) []model.TLDROption {
	var options []model.TLDROption

	// Common option patterns to look for
	commonOpts := map[string]string{
		"-h":     "show_help",
		"--help": "show_help",
		"-v":     "verbose_output",
		"-V":     "show_version",
		"-a":     "all",
		"-l":     "long_format",
		"-r":     "recursive",
		"-R":     "recursive",
		"-f":     "force",
		"-i":     "interactive",
		"-n":     "dry_run_or_numeric",
		"-q":     "quiet",
		"-d":     "directory_or_debug",
	}

	// Check which common options appear in synopsis or content
	for flag, descriptionKey := range commonOpts {
		if strings.Contains(synopsis, flag) || strings.Contains(content, flag+" ") || strings.Contains(content, flag+",") {
			description := i18n.Translate(language, "server_ui.tldr_options."+descriptionKey)
			options = append(options, model.TLDROption{Flag: flag, Description: description})
			if len(options) >= 5 {
				break
			}
		}
	}

	return options
}

// generateExamples generates common usage examples for a command.
func generateExamples(language, name, section, synopsis string) []model.TLDRExample {
	var examples []model.TLDRExample
	example := func(command, descriptionKey string) model.TLDRExample {
		return model.TLDRExample{
			Command:     command,
			Description: i18n.Translate(language, "server_ui.tldr_examples."+descriptionKey),
		}
	}

	// Section 1 = user commands
	switch section {
	case "1":
		switch name {
		case "ls":
			examples = []model.TLDRExample{
				example("ls -la", "ls_details"),
				example("ls -lh", "ls_human_sizes"),
				example("ls -lt", "ls_modified_time"),
				example("ls *.txt", "ls_txt_files"),
			}
		case "grep":
			examples = []model.TLDRExample{
				example("grep pattern file", "grep_pattern"),
				example("grep -r pattern dir/", "grep_recursive"),
				example("grep -i pattern file", "grep_case_insensitive"),
				example("grep -n pattern file", "grep_line_numbers"),
			}
		case "find":
			examples = []model.TLDRExample{
				example("find . -name '*.txt'", "find_by_name"),
				example("find . -type d", "find_directories"),
				example("find . -mtime -7", "find_recently_modified"),
				example("find . -size +10M", "find_large_files"),
			}
		case "chmod":
			examples = []model.TLDRExample{
				example("chmod +x file", "chmod_executable"),
				example("chmod 755 file", "chmod_permissions"),
				example("chmod -R 644 dir/", "chmod_recursive"),
			}
		case "cat":
			examples = []model.TLDRExample{
				example("cat file", "cat_contents"),
				example("cat file1 file2", "cat_concatenate"),
				example("cat -n file", "cat_line_numbers"),
			}
		case "ssh":
			examples = []model.TLDRExample{
				example("ssh user@server", "ssh_remote"),
				example("ssh -p 2222 user@server", "ssh_custom_port"),
				example("ssh -i key.pem user@server", "ssh_identity"),
				example("ssh -L 8080:localhost:80 user@server", "ssh_local_forward"),
			}
		default:
			// Generic example
			examples = []model.TLDRExample{
				example(name+" --help", "generic_help"),
			}
		}
	case "8":
		// Admin commands
		examples = []model.TLDRExample{
			example("sudo "+name+" --help", "admin_help"),
		}
	}

	return examples
}

// GetRecentPages returns recently updated pages for feeds.
func (db *DB) GetRecentPages(platform, section string, limit int) ([]model.FeedEntry, error) {
	query := `
		SELECT name, section, title, platform, description, updated_at, created_at, language
		FROM manpages
		WHERE 1=1
	`
	args := []interface{}{}

	if platform != "" {
		query += " AND platform = ?"
		args = append(args, platform)
	}
	if section != "" {
		query += " AND section = ?"
		args = append(args, section)
	}

	query += " ORDER BY created_at DESC, id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var entries []model.FeedEntry
	for rows.Next() {
		var e model.FeedEntry
		var desc sql.NullString
		var language string
		if err := rows.Scan(&e.Name, &e.Section, &e.Title, &e.Platform, &desc, &e.UpdatedAt, &e.CreatedAt, &language); err != nil {
			return nil, err
		}
		if e.CreatedAt.IsZero() || e.CreatedAt.Unix() <= 0 {
			continue
		}
		if e.UpdatedAt.IsZero() || e.UpdatedAt.Before(e.CreatedAt) {
			e.UpdatedAt = e.CreatedAt
		}
		if desc.Valid {
			e.Summary = desc.String
		}
		e.URL = fmt.Sprintf("/man/%s/%s/%s", e.Platform, e.Section, e.Name)
		e.ContentID = model.ManPageContentID(e.Name, e.Section, e.Platform, language)
		entries = append(entries, e)
	}

	return entries, nil
}

// GetAllPageURLs returns all page URLs for sitemap.
func (db *DB) GetAllPageURLs() ([]model.ManPageSummary, error) {
	query := `
		SELECT name, section, title, platform, updated_at, language
		FROM manpages
		ORDER BY name, section, platform
	`

	rows, err := db.Query(query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var pages []model.ManPageSummary
	for rows.Next() {
		var p model.ManPageSummary
		var language string
		if err := rows.Scan(&p.Name, &p.Section, &p.Title, &p.Platform, &p.LastModified, &language); err != nil {
			return nil, err
		}
		p.ContentID = model.ManPageContentID(p.Name, p.Section, p.Platform, language)
		p.URL = fmt.Sprintf("/man/%s/%s/%s", p.Platform, p.Section, p.Name)
		pages = append(pages, p)
	}

	return pages, nil
}

// InsertManPage inserts or updates a man page.
func (db *DB) InsertManPage(page *model.ManPage) error {
	// Convert SeeAlso entries to comma-separated string
	var seeAlsoParts []string
	for _, e := range page.SeeAlso {
		if e.Section != "" {
			seeAlsoParts = append(seeAlsoParts, fmt.Sprintf("%s(%s)", e.Name, e.Section))
		} else {
			seeAlsoParts = append(seeAlsoParts, e.Name)
		}
	}
	seeAlso := strings.Join(seeAlsoParts, ", ")
	sourceRaw, err := compactStoredText(page.SourceRaw)
	if err != nil {
		return fmt.Errorf("compressing source: %w", err)
	}
	contentHTML, err := compactStoredText(page.ContentHTML)
	if err != nil {
		return fmt.Errorf("compressing HTML: %w", err)
	}
	contentText, err := compactStoredText(page.ContentText)
	if err != nil {
		return fmt.Errorf("compressing text: %w", err)
	}
	contentMarkdown, err := compactStoredText(page.ContentMarkdown)
	if err != nil {
		return fmt.Errorf("compressing Markdown: %w", err)
	}
	updatedAt, createdAt, err := manPageTimestamps(page)
	if err != nil {
		return err
	}

	query := `
		INSERT INTO manpages (
			name, section, title, platform, distro, version, language,
			source_format, source_raw, source_id, source_notice_id, source_publisher, source_url, source_version,
			source_revision, source_license, source_license_url, source_license_basis, source_retrieved_at, source_modifications,
			content_html, content_text, content_markdown,
			synopsis, description, see_also, search_text,
			updated_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(name, section, platform, language) DO UPDATE SET
			title = excluded.title,
			distro = excluded.distro,
			version = excluded.version,
			source_format = excluded.source_format,
			source_raw = excluded.source_raw,
			source_id = excluded.source_id,
			source_notice_id = excluded.source_notice_id,
			source_publisher = excluded.source_publisher,
			source_url = excluded.source_url,
			source_version = excluded.source_version,
			source_revision = excluded.source_revision,
			source_license = excluded.source_license,
			source_license_url = excluded.source_license_url,
			source_license_basis = excluded.source_license_basis,
			source_retrieved_at = excluded.source_retrieved_at,
			source_modifications = excluded.source_modifications,
			content_html = excluded.content_html,
			content_text = excluded.content_text,
			content_markdown = excluded.content_markdown,
			synopsis = excluded.synopsis,
			description = excluded.description,
			see_also = excluded.see_also,
			search_text = excluded.search_text,
			updated_at = excluded.updated_at
	`

	var id int64
	err = db.Write(context.Background(), func(tx *sql.Tx) error {
		var previousID int64
		var previousName, previousTitle, previousSynopsis, previousDescription, previousSearchText string
		lookupErr := tx.QueryRow(`
			SELECT id, name, title, synopsis, description, search_text
			FROM manpages
			WHERE name = ? AND section = ? AND platform = ? AND language = ?
		`, page.Name, page.Section, page.Platform, page.Language).Scan(
			&previousID, &previousName, &previousTitle, &previousSynopsis, &previousDescription, &previousSearchText,
		)
		if lookupErr != nil && lookupErr != sql.ErrNoRows {
			return lookupErr
		}
		result, err := tx.Exec(query,
			page.Name, page.Section, page.Title, page.Platform,
			page.Distro, page.Version, page.Language,
			page.SourceFormat, sourceRaw, page.SourceID, page.SourceNoticeID, page.SourcePublisher,
			page.SourceURL, page.SourceVersion, page.SourceRevision, page.SourceLicense, page.SourceLicenseURL,
			page.SourceLicenseBasis, page.SourceRetrievedAt, page.SourceModifications,
			contentHTML, contentText, contentMarkdown,
			page.Synopsis, page.Description, seeAlso, page.SearchText, updatedAt, createdAt,
		)
		if err != nil {
			return err
		}
		id, err = result.LastInsertId()
		if err != nil || id == 0 {
			if scanErr := tx.QueryRow("SELECT id FROM manpages WHERE name = ? AND section = ? AND platform = ? AND language = ?", page.Name, page.Section, page.Platform, page.Language).Scan(&id); scanErr != nil {
				return scanErr
			}
		}
		if db.usesFTS() && previousID != 0 {
			if _, err := tx.Exec(`
				INSERT INTO manpages_fts(manpages_fts, rowid, name, title, synopsis, description, search_text)
				VALUES ('delete', ?, ?, ?, ?, ?, ?)
			`, previousID, previousName, previousTitle, previousSynopsis, previousDescription, previousSearchText); err != nil {
				return err
			}
		}
		if !db.usesFTS() {
			return nil
		}
		_, err = tx.Exec(`
			INSERT INTO manpages_fts(rowid, name, title, synopsis, description, search_text)
			VALUES (?, ?, ?, ?, ?, ?)
		`, id, page.Name, page.Title, page.Synopsis, page.Description, page.SearchText)
		return err
	})
	if err != nil {
		return err
	}
	page.ID = id
	return nil
}

func manPageTimestamps(page *model.ManPage) (string, string, error) {
	updatedAt := page.UpdatedAt
	createdAt := page.CreatedAt
	if epochText, ok := os.LookupEnv("SOURCE_DATE_EPOCH"); ok {
		epoch, err := strconv.ParseInt(epochText, 10, 64)
		if err != nil {
			return "", "", fmt.Errorf("invalid SOURCE_DATE_EPOCH: %w", err)
		}
		fixed := time.Unix(epoch, 0).UTC()
		if updatedAt.IsZero() {
			updatedAt = fixed
		}
		if createdAt.IsZero() {
			createdAt = updatedAt
		}
	}
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	if createdAt.IsZero() {
		createdAt = updatedAt
	}
	page.UpdatedAt, page.CreatedAt = updatedAt, createdAt
	const sqliteDateTime = "2006-01-02 15:04:05"
	return updatedAt.UTC().Format(sqliteDateTime), createdAt.UTC().Format(sqliteDateTime), nil
}

func compactStoredText(value string) (any, error) {
	if len(value) < 1024 {
		return value, nil
	}
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write([]byte(value)); err != nil {
		_ = writer.Close()
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return compressed.Bytes(), nil
}

func expandStoredText(value string) (string, error) {
	if !strings.HasPrefix(value, "\x1f\x8b") {
		return value, nil
	}
	reader, err := gzip.NewReader(strings.NewReader(value))
	if err != nil {
		return "", err
	}
	defer func() { _ = reader.Close() }()
	plain, err := io.ReadAll(reader)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// AuditEvent represents an audit log entry per AI.md PART 11.
type AuditEvent struct {
	Level      string // info, warning, error, security
	Category   string // auth, config, admin, api, system
	Action     string // login, logout, config_change, etc.
	Source     string
	ActorType  string // owner, operator, anonymous, system
	ActorID    string
	ActorIP    string
	UserAgent  string
	TargetType string // user, config, api_key, etc.
	TargetID   string
	Details    string // JSON with additional context
	Success    bool
}

// AuditMetadata identifies the request that caused a store-level audit event.
type AuditMetadata struct {
	Source    string
	ActorType string
	ActorID   string
	ActorIP   string
	UserAgent string
}

func applyAuditMetadata(event AuditEvent, metadata AuditMetadata) AuditEvent {
	if metadata.Source != "" {
		event.Source = metadata.Source
	}
	if metadata.ActorType != "" {
		event.ActorType = metadata.ActorType
		event.ActorID = metadata.ActorID
	}
	if metadata.ActorIP != "" {
		event.ActorIP = metadata.ActorIP
	}
	if metadata.UserAgent != "" {
		event.UserAgent = metadata.UserAgent
	}
	return event
}

// SetAuditLog installs the append-only JSONL authority for future audit
// events. A detected startup chain break is itself recorded in the file.
func (db *DB) SetAuditLog(path string) error {
	return db.SetAuditLogWithMode(path, 0o600)
}

// SetAuditLogWithMode installs the append-only JSONL authority with its
// already-prepared startup permission mode.
func (db *DB) SetAuditLogWithMode(path string, mode os.FileMode) error {
	writer, err := OpenAuditLogWithMode(path, mode)
	if err != nil {
		return err
	}
	db.auditLogMu.Lock()
	db.auditLog = writer
	db.auditLogMu.Unlock()
	if err := writer.RecordChainIssue(path); err != nil {
		return fmt.Errorf("record audit chain failure: %w", err)
	}
	return nil
}

// HasAuditLog reports whether the authoritative JSONL writer is configured.
func (db *DB) HasAuditLog() bool {
	if db == nil {
		return false
	}
	db.auditLogMu.RLock()
	defer db.auditLogMu.RUnlock()
	return db.auditLog != nil
}

// SetAuditEventPolicy applies the configured audit category switches. Missing
// category values remain enabled, matching AI.md's true defaults.
func (db *DB) SetAuditEventPolicy(events map[string]bool, tokenUsage, enabled bool) {
	if db == nil {
		return
	}
	policy := make(map[string]bool, len(events))
	for category, enabled := range events {
		policy[category] = enabled
	}
	db.auditLogMu.Lock()
	db.auditEventPolicy = policy
	db.auditTokenUsage = tokenUsage
	db.auditDisabled = !enabled
	db.auditLogMu.Unlock()
}

// SetAuditIncludeUserAgent applies the configured request metadata policy.
func (db *DB) SetAuditIncludeUserAgent(enabled bool) {
	if db == nil {
		return
	}
	db.auditLogMu.Lock()
	db.auditIncludeUserAgent = enabled
	db.auditUserAgentPolicySet = true
	db.auditLogMu.Unlock()
}

// SetAuditDelivery installs a nonblocking delivery callback for authoritative entries.
func (db *DB) SetAuditDelivery(deliver func(AuditEntry)) {
	if db == nil {
		return
	}
	db.auditLogMu.Lock()
	db.auditDeliver = deliver
	db.auditLogMu.Unlock()
}

// RotateAuditLog performs a synchronized rotation of the authoritative file.
func (db *DB) RotateAuditLog(now time.Time, keep string, compress bool) error {
	db.auditLogMu.RLock()
	writer := db.auditLog
	db.auditLogMu.RUnlock()
	if writer == nil {
		return nil
	}
	return writer.Rotate(now, keep, compress)
}

// CleanupAuditMirror removes query-mirror rows past the effective retention.
func (db *DB) CleanupAuditMirror(now time.Time, keep string) (int64, error) {
	if db == nil {
		return 0, errors.New("database is unavailable")
	}
	keep = strings.ToLower(strings.TrimSpace(keep))
	if keep == "forever" {
		return 0, nil
	}
	if keep == "" || keep == "none" {
		keep = "90d"
	} else if _, err := strconv.Atoi(keep); err == nil {
		keep = "90d"
	}
	cutoff, err := auditRetentionDeadline(now.UTC(), keep)
	if err != nil {
		return 0, err
	}
	var removed int64
	err = db.Write(context.Background(), func(tx *sql.Tx) error {
		result, err := tx.Exec(`DELETE FROM audit_log WHERE timestamp < ?`, cutoff.Unix())
		if err != nil {
			return err
		}
		removed, err = result.RowsAffected()
		return err
	})
	return removed, err
}

// LogAudit records an audit event per AI.md PART 11.
func (db *DB) LogAudit(event AuditEvent) error {
	db.auditLogMu.RLock()
	writer := db.auditLog
	deliver := db.auditDeliver
	policy := db.auditEventPolicy
	tokenUsage := db.auditTokenUsage
	auditDisabled := db.auditDisabled
	includeUserAgent := !db.auditUserAgentPolicySet || db.auditIncludeUserAgent
	enabled, hasPolicy := policy[auditEventCategory(event)]
	db.auditLogMu.RUnlock()
	if auditDisabled || hasPolicy && !enabled || isTokenUsageAuditEvent(event) && !tokenUsage {
		return nil
	}
	if !includeUserAgent || auditActorType(event.ActorType) == "system" {
		event.UserAgent = ""
	} else {
		event.UserAgent = sanitizeAuditUserAgent(event.UserAgent)
	}
	details, err := auditDetails(event.Details)
	if err != nil {
		return err
	}
	details = sanitizeAuditDetails(details, event.Action)
	encodedDetails, err := json.Marshal(details)
	if err != nil {
		return fmt.Errorf("encode sanitized audit details: %w", err)
	}
	event.Details = string(encodedDetails)
	if writer != nil {
		entry, err := writer.Append(event)
		if err != nil {
			return err
		}
		if deliver != nil {
			deliver(entry)
		}
		mirrorDetails := auditMirrorDetails(details, entry.ID)
		if err := db.insertAuditMirror(event, mirrorDetails); err != nil {
			log.Printf("WARN: audit.mirror_failed audit_id=%s event=%s: %v", entry.ID, event.Action, err)
			failure := AuditEvent{
				Level:      "error",
				Category:   "system",
				Action:     "audit.mirror_failed",
				ActorType:  "system",
				TargetType: "audit_log",
				TargetID:   entry.ID,
				Details:    fmt.Sprintf(`{"event":%q}`, event.Action),
				Success:    false,
			}
			if _, appendErr := writer.Append(failure); appendErr != nil {
				log.Printf("ERROR: could not append audit.mirror_failed audit_id=%s: %v", entry.ID, appendErr)
			}
		}
		return nil
	}
	return db.insertAuditMirror(event, event.Details)
}

func auditEventCategory(event AuditEvent) string {
	switch {
	case event.Category == "config" || strings.HasPrefix(event.Action, "config."):
		return "configuration"
	case event.Category == "security" || strings.HasPrefix(event.Action, "security."):
		return "security"
	case event.Category == "backup" || strings.HasPrefix(event.Action, "backup."):
		return "backup"
	default:
		return "server"
	}
}

func isTokenUsageAuditEvent(event AuditEvent) bool {
	return event.Action == "token.used" || event.Action == "token_usage"
}

func (db *DB) insertAuditMirror(event AuditEvent, details string) error {
	successVal := 1
	if !event.Success {
		successVal = 0
	}
	var userAgent interface{}
	if event.UserAgent != "" {
		userAgent = event.UserAgent
	}

	_, err := db.exec(`
		INSERT INTO audit_log (level, category, action, actor_type, actor_id, actor_ip, target_type, target_id, user_agent, details, success)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, event.Level, event.Category, event.Action, event.ActorType, event.ActorID,
		event.ActorIP, event.TargetType, event.TargetID, userAgent, details, successVal)
	return err
}

// GetAuditLogs retrieves recent audit log entries.
func (db *DB) GetAuditLogs(limit, offset int) ([]map[string]interface{}, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 1000 {
		limit = 1000
	}

	rows, err := db.Query(`
		SELECT id, timestamp, level, category, action, actor_type, actor_id, actor_ip,
		       target_type, target_id, user_agent, details, success
		FROM audit_log
		ORDER BY timestamp DESC
		LIMIT ? OFFSET ?
	`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var logs []map[string]interface{}
	for rows.Next() {
		var id, timestamp, success int64
		var level, category, action string
		var actorType, actorID, actorIP, targetType, targetID, userAgent, details sql.NullString

		err := rows.Scan(&id, &timestamp, &level, &category, &action,
			&actorType, &actorID, &actorIP, &targetType, &targetID, &userAgent, &details, &success)
		if err != nil {
			continue
		}

		entry := map[string]interface{}{
			"id":        id,
			"timestamp": time.Unix(timestamp, 0).Format(time.RFC3339),
			"level":     level,
			"category":  category,
			"action":    action,
			"success":   success == 1,
		}

		actor := make(map[string]interface{})
		if actorType.Valid && actorType.String != "" {
			actor["type"] = actorType.String
		}
		if actorID.Valid && actorID.String != "" {
			actor["id"] = actorID.String
		}
		if actorIP.Valid && actorIP.String != "" {
			actor["ip"] = actorIP.String
		}
		if userAgent.Valid && userAgent.String != "" {
			actor["user_agent"] = userAgent.String
		}
		if len(actor) > 0 {
			entry["actor"] = actor
		}
		if targetType.Valid {
			entry["target_type"] = targetType.String
		}
		if targetID.Valid {
			entry["target_id"] = targetID.String
		}
		if details.Valid {
			entry["details"] = details.String
		}

		logs = append(logs, entry)
	}

	return logs, nil
}
