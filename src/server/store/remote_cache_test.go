package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRemoteSQLiteCacheSyncsChangesAndRemovalsAtomically(t *testing.T) {
	root := t.TempDir()
	remotePath := filepath.Join(root, "remote.db")
	remoteConn, err := sql.Open("sqlite", remotePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remoteConn.Close() }()
	if _, err := remoteConn.Exec(`CREATE TABLE srv_items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
		INSERT INTO srv_items(id,value,updated_at) VALUES(1,'one','2026-01-01T00:00:00Z'),(2,'two','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	cachePath := filepath.Join(root, "cache", "cache.db")
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{
		Path: cachePath, SyncInterval: "1m", MaxAge: "1h",
	}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	cacheDirInfo, err := os.Stat(filepath.Dir(cache.path))
	if err != nil {
		t.Fatal(err)
	}
	if cacheDirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("cache directory permissions = %v", cacheDirInfo.Mode().Perm())
	}
	cacheFileInfo, err := os.Stat(cache.path)
	if err != nil {
		t.Fatal(err)
	}
	if cacheFileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("cache file permissions = %v", cacheFileInfo.Mode().Perm())
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	db := &DB{readConn: remoteConn, remote: true}
	ctx := context.Background()
	if err := cache.sync(ctx, db); err != nil {
		t.Fatalf("initial cache sync: %v", err)
	}
	if !cache.canServe(`SELECT value FROM items WHERE id=?`) {
		t.Fatal("freshly synchronized table is not cacheable")
	}
	if _, err := remoteConn.Exec(`UPDATE srv_items SET value='updated',updated_at='2026-01-02T00:00:00Z' WHERE id=1;
		DELETE FROM srv_items WHERE id=2;
		INSERT INTO srv_items(id,value,updated_at) VALUES(3,'three','2026-01-02T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := cache.sync(ctx, db); err != nil {
		t.Fatalf("incremental cache sync: %v", err)
	}
	var updated string
	if err := cache.readConn.QueryRow(`SELECT value FROM items WHERE id=1`).Scan(&updated); err != nil || updated != "updated" {
		t.Fatalf("updated cached row = %q, %v", updated, err)
	}
	var count int
	if err := cache.readConn.QueryRow(`SELECT COUNT(*) FROM items WHERE id=2`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("deleted cached row count = %d, %v", count, err)
	}
	if err := cache.readConn.QueryRow(`SELECT COUNT(*) FROM items WHERE id=3`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("inserted cached row count = %d, %v", count, err)
	}
	if _, err := remoteConn.Exec(`UPDATE srv_items SET value='watermark-advanced-update',updated_at='2026-01-03T00:00:00Z' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if err := cache.sync(ctx, db); err != nil {
		t.Fatalf("advanced-watermark cache sync: %v", err)
	}
	if err := cache.readConn.QueryRow(`SELECT value FROM items WHERE id=1`).Scan(&updated); err != nil || updated != "watermark-advanced-update" {
		t.Fatalf("advanced-watermark cached row = %q, %v", updated, err)
	}
}

func TestRemoteSQLiteCacheSkipsUnchangedWatermarkRows(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	if _, err := remote.Exec(`CREATE TABLE srv_items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
		INSERT INTO srv_items(id,value,updated_at) VALUES(1,'one','2026-01-01T00:00:00Z'),(2,'two','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{Path: filepath.Join(root, "cache", "cache.db")}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	db := &DB{readConn: remote, remote: true}
	if err := cache.sync(context.Background(), db); err != nil {
		t.Fatalf("initial cache sync: %v", err)
	}
	if _, err := cache.writeConn.Exec(`CREATE TRIGGER reject_unchanged_row_refresh BEFORE UPDATE ON items
		BEGIN SELECT RAISE(ABORT,'unchanged watermark rows were rewritten'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.Exec(`DELETE FROM srv_items WHERE id=2`); err != nil {
		t.Fatal(err)
	}
	if err := cache.sync(context.Background(), db); err != nil {
		t.Fatalf("sync unchanged watermark: %v", err)
	}
	var deletedRows int
	if err := cache.readConn.QueryRow(`SELECT COUNT(*) FROM items WHERE id=2`).Scan(&deletedRows); err != nil {
		t.Fatal(err)
	}
	if deletedRows != 0 {
		t.Fatalf("unchanged-watermark deleted row count = %d, want 0", deletedRows)
	}
}

func TestRemoteCacheSyncRollbackLeavesWriterUsable(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	if _, err := remote.Exec(`CREATE TABLE srv_items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
		INSERT INTO srv_items(id,value,updated_at) VALUES(1,'one','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{Path: filepath.Join(root, "cache", "cache.db")}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	db := &DB{readConn: remote, remote: true}
	if err := cache.sync(context.Background(), db); err != nil {
		t.Fatalf("initial cache sync: %v", err)
	}
	if _, err := remote.Exec(`UPDATE srv_items SET value='two',updated_at='2026-01-02T00:00:00Z' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.writeConn.Exec(`CREATE TRIGGER reject_cache_sync BEFORE INSERT ON items BEGIN SELECT RAISE(ABORT,'forced cache sync failure'); END`); err != nil {
		t.Fatal(err)
	}
	cache.invalidate()
	if err := cache.sync(context.Background(), db); err == nil {
		t.Fatal("cache sync unexpectedly succeeded with the rejecting trigger")
	}
	if _, err := cache.writeConn.Exec(`DROP TRIGGER reject_cache_sync`); err != nil {
		t.Fatalf("drop cache sync trigger after rollback: %v", err)
	}
	if err := cache.sync(context.Background(), db); err != nil {
		t.Fatalf("cache sync after rollback: %v", err)
	}
	var value string
	if err := cache.readConn.QueryRow(`SELECT value FROM items WHERE id=1`).Scan(&value); err != nil || value != "two" {
		t.Fatalf("cached row after recovery sync = %q, %v", value, err)
	}
}

func TestStaleCacheCleanupDoesNotJournalLocalDeletes(t *testing.T) {
	root := t.TempDir()
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{Path: filepath.Join(root, "cache", "cache.db")}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
		INSERT INTO items(id,value,updated_at) VALUES(1,'stale','2026-01-01T00:00:00Z');
		INSERT INTO cache_meta(table_name,synced_at,watermark,dirty) VALUES('items','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z',0);
		UPDATE mirror_state SET degraded=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if err := installMirrorJournalTriggers(cache); err != nil {
		t.Fatal(err)
	}
	if err := cache.clearRowsAfterWriteSyncFailure(); err != nil {
		t.Fatalf("clear stale cache rows: %v", err)
	}
	var rows, journalEntries, syncing, dirty int
	if err := cache.readConn.QueryRow(`SELECT COUNT(*) FROM items`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if err := cache.readConn.QueryRow(`SELECT COUNT(*) FROM mirror_journal`).Scan(&journalEntries); err != nil {
		t.Fatal(err)
	}
	if err := cache.readConn.QueryRow(`SELECT syncing FROM mirror_state WHERE id=1`).Scan(&syncing); err != nil {
		t.Fatal(err)
	}
	if err := cache.readConn.QueryRow(`SELECT dirty FROM cache_meta WHERE table_name='items'`).Scan(&dirty); err != nil {
		t.Fatal(err)
	}
	if rows != 0 || journalEntries != 0 || syncing != 0 || dirty != 1 {
		t.Fatalf("stale cache cleanup left rows=%d journal_entries=%d syncing=%d dirty=%d", rows, journalEntries, syncing, dirty)
	}
	if !cache.tableNeedsFullSync(nil, true, 1, dirty) {
		t.Fatal("stale cache cleanup left metadata eligible for incremental sync")
	}
}

func TestRemoteSQLiteCacheSyncsParentTablesBeforeForeignKeyChildren(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	remote.SetMaxOpenConns(1)
	if _, err := remote.Exec(`PRAGMA foreign_keys=ON;
		CREATE TABLE srv_z_parents (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
		CREATE TABLE srv_a_children (id TEXT PRIMARY KEY, parent_id TEXT NOT NULL REFERENCES srv_z_parents(id), updated_at TEXT NOT NULL);
		INSERT INTO srv_z_parents(id,created_at) VALUES('parent-1',1);
		INSERT INTO srv_a_children(id,parent_id,updated_at) VALUES('child-1','parent-1','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{Path: filepath.Join(root, "cache", "cache.db")}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE z_parents (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
		CREATE TABLE a_children (id TEXT PRIMARY KEY, parent_id TEXT NOT NULL REFERENCES z_parents(id), updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := cache.sync(context.Background(), &DB{readConn: remote, remote: true}); err != nil {
		t.Fatalf("sync parent and child tables: %v", err)
	}
	var parentID, childParentID string
	if err := cache.readConn.QueryRow(`SELECT id FROM z_parents WHERE id=?`, "parent-1").Scan(&parentID); err != nil {
		t.Fatalf("read synchronized parent: %v", err)
	}
	if err := cache.readConn.QueryRow(`SELECT parent_id FROM a_children WHERE id=?`, "child-1").Scan(&childParentID); err != nil {
		t.Fatalf("read synchronized child: %v", err)
	}
	if parentID != childParentID {
		t.Fatalf("synchronized child parent = %q, parent = %q", childParentID, parentID)
	}
}

func TestRemoteCacheSyncHonorsContextWhileAnotherSyncIsRunning(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{
		Path: filepath.Join(root, "cache", "cache.db"),
	}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	<-cache.syncLock
	defer func() { cache.syncLock <- struct{}{} }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	err = cache.sync(ctx, &DB{readConn: remote, remote: true})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cache sync error = %v, want context deadline exceeded", err)
	}
}

func TestRemoteWriteSynchronizesCacheBeforeReturning(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	if _, err := remote.Exec(`CREATE TABLE srv_items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
		INSERT INTO srv_items(id,value,updated_at) VALUES(1,'before','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{
		Path: filepath.Join(root, "cache", "cache.db"), SyncInterval: "1m", MaxAge: "1h",
	}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	db := &DB{readConn: remote, writeConn: remote, remote: true, cache: cache}
	if err := cache.sync(context.Background(), db); err != nil {
		t.Fatalf("initial cache sync: %v", err)
	}
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE srv_items SET value='after',updated_at='2026-01-02T00:00:00Z' WHERE id=1`)
		return err
	}); err != nil {
		t.Fatalf("remote write: %v", err)
	}
	var value string
	if err := cache.readConn.QueryRow(`SELECT value FROM items WHERE id=1`).Scan(&value); err != nil || value != "after" {
		t.Fatalf("cached value after successful remote write = %q, %v; want after", value, err)
	}
	if cache.allDirty.Load() || !cache.canServe(`SELECT value FROM items WHERE id=1`) {
		t.Fatal("successful remote write returned before the synchronized cache became readable")
	}
}

func TestRemoteWriteDoesNotWaitForCacheSyncInProgress(t *testing.T) {
	root := t.TempDir()
	remotePath := filepath.Join(root, "remote.db")
	remote, err := sql.Open("sqlite", remotePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	if _, err := remote.Exec(`CREATE TABLE srv_items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
		INSERT INTO srv_items(id,value,updated_at) VALUES(1,'before','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{
		Path: filepath.Join(root, "cache", "cache.db"), SyncInterval: "1m", MaxAge: "1h",
	}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	db := &DB{readConn: remote, writeConn: remote, remote: true, cache: cache}
	if err := cache.sync(context.Background(), db); err != nil {
		t.Fatalf("initial cache sync: %v", err)
	}
	<-cache.syncLock
	started := time.Now()
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE srv_items SET value='after',updated_at='2026-01-02T00:00:00Z' WHERE id=1`)
		return err
	}); err != nil {
		t.Fatalf("remote write while cache sync is active: %v", err)
	}
	if elapsed := time.Since(started); elapsed >= time.Second {
		t.Fatalf("remote write waited %s for an active cache sync", elapsed)
	}
	if !cache.allDirty.Load() || !cacheDirtyMarkerExists(cache.dirtyPath) {
		t.Fatal("active cache sync did not leave the cache marked dirty after the remote write")
	}
	cache.syncLock <- struct{}{}
	if err := cache.sync(context.Background(), db); err != nil {
		t.Fatalf("cache sync after concurrent write: %v", err)
	}
	var value string
	if err := cache.readConn.QueryRow(`SELECT value FROM items WHERE id=1`).Scan(&value); err != nil || value != "after" {
		t.Fatalf("cached value after follow-up sync = %q, %v; want after", value, err)
	}
	if !cache.canServe(`SELECT value FROM items WHERE id=1`) {
		t.Fatal("cache remained unavailable after successful follow-up sync")
	}
}

func TestWriteHandlePingDoesNotInvalidateRemoteCache(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{
		Path: filepath.Join(root, "cache", "cache.db"), SyncInterval: "1m", MaxAge: "1h",
	}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	db := &DB{readConn: remote, writeConn: remote, remote: true, cache: cache}
	if err := db.PingWriteContext(context.Background()); err != nil {
		t.Fatalf("write-handle probe: %v", err)
	}
	if cache.generation.Load() != 0 || cache.allDirty.Load() {
		t.Fatal("write-handle probe invalidated the remote read cache")
	}
}

func TestRemoteBulkWriteDefersCacheSyncUntilBatchEnds(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	if _, err := remote.Exec(`CREATE TABLE srv_items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{
		Path: filepath.Join(root, "cache", "cache.db"), SyncInterval: "1h", MaxAge: "1h",
	}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	db := &DB{readConn: remote, writeConn: remote, remote: true, cache: cache}
	if err := cache.sync(context.Background(), db); err != nil {
		t.Fatalf("initial cache sync: %v", err)
	}
	finishBatch := db.beginBulkCacheUpdate()
	if err := db.writeDeferredCacheSync(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO srv_items(id,value,updated_at) VALUES(1,'one','2026-01-01T00:00:00Z')`)
		return err
	}); err != nil {
		t.Fatalf("deferred remote bulk write: %v", err)
	}
	if !cache.allDirty.Load() || cache.canServe(`SELECT value FROM items WHERE id=1`) {
		t.Fatal("deferred bulk write did not block reads from the stale cache")
	}
	var cachedRows int
	if err := cache.readConn.QueryRow(`SELECT COUNT(*) FROM items`).Scan(&cachedRows); err != nil || cachedRows != 0 {
		t.Fatalf("deferred write unexpectedly copied rows into cache: rows=%d err=%v", cachedRows, err)
	}
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO srv_items(id,value,updated_at) VALUES(2,'two','2026-01-01T00:00:00Z')`)
		return err
	}); err != nil {
		t.Fatalf("ordinary write during bulk cache update: %v", err)
	}
	if err := cache.readConn.QueryRow(`SELECT COUNT(*) FROM items`).Scan(&cachedRows); err != nil || cachedRows != 0 {
		t.Fatalf("ordinary write unexpectedly copied rows during bulk update: rows=%d err=%v", cachedRows, err)
	}
	finishBatch()
	if err := cache.sync(context.Background(), db); err != nil {
		t.Fatalf("cache sync after bulk batch: %v", err)
	}
	var value string
	if err := cache.readConn.QueryRow(`SELECT value FROM items WHERE id=1`).Scan(&value); err != nil || value != "one" {
		t.Fatalf("cached row after bulk reconciliation = %q, %v", value, err)
	}
	if err := cache.readConn.QueryRow(`SELECT value FROM items WHERE id=2`).Scan(&value); err != nil || value != "two" {
		t.Fatalf("cached ordinary row after bulk reconciliation = %q, %v", value, err)
	}
}

func TestRemoteWriteSuccessSurvivesCacheSyncFailure(t *testing.T) {
	root := t.TempDir()
	remotePath := filepath.Join(root, "remote.db")
	remote, err := sql.Open("sqlite", remotePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	if _, err := remote.Exec(`CREATE TABLE srv_items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
		INSERT INTO srv_items(id,value,updated_at) VALUES(1,'before','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	remoteRead, err := sql.Open("sqlite", remotePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remoteRead.Close() }()
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{
		Path: filepath.Join(root, "cache", "cache.db"), SyncInterval: "1m", MaxAge: "1h",
	}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	db := &DB{readConn: remoteRead, writeConn: remote, remote: true, cache: cache}
	if err := cache.sync(context.Background(), db); err != nil {
		t.Fatalf("initial cache sync: %v", err)
	}
	if err := remoteRead.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE srv_items SET value='after',updated_at='2026-01-02T00:00:00Z' WHERE id=1`)
		return err
	}); err != nil {
		t.Fatalf("cache sync failure changed the successful remote write result: %v", err)
	}
	var value string
	if err := remote.QueryRow(`SELECT value FROM srv_items WHERE id=1`).Scan(&value); err != nil || value != "after" {
		t.Fatalf("remote value after cache sync failure = %q, %v; want after", value, err)
	}
	var cachedRows int
	if err := cache.readConn.QueryRow(`SELECT COUNT(*) FROM items`).Scan(&cachedRows); err != nil || cachedRows != 0 {
		t.Fatalf("cached row count after failed cache refresh = %d, %v; want stale rows removed", cachedRows, err)
	}
	if !cache.allDirty.Load() {
		t.Fatal("failed cache refresh did not set the in-memory dirty state")
	}
	if !cacheDirtyMarkerExists(cache.dirtyPath) {
		t.Fatal("failed cache refresh did not persist the dirty marker")
	}
	if cache.canServe(`SELECT value FROM items`) {
		t.Fatal("failed cache refresh left stale reads enabled")
	}
}

func TestRemoteSQLiteCacheSyncsRowsInStablePages(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	if _, err := remote.Exec(`CREATE TABLE srv_items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for id := 1; id <= remoteCacheSyncPageSize*2+7; id++ {
		if _, err := remote.Exec(`INSERT INTO srv_items(id,value,updated_at) VALUES(?,?,?)`, id, fmt.Sprintf("value-%d", id), "2026-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{
		Path: filepath.Join(root, "cache", "cache.db"), SyncInterval: "1m", MaxAge: "1h",
	}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	db := &DB{readConn: remote, remote: true}
	if err := cache.sync(context.Background(), db); err != nil {
		t.Fatalf("synchronize paged table: %v", err)
	}
	var got int
	if err := cache.readConn.QueryRow(`SELECT COUNT(*) FROM items`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := remoteCacheSyncPageSize*2 + 7; got != want {
		t.Fatalf("synchronized row count = %d, want %d", got, want)
	}
}

func TestRemoteCachePageQueryUsesValidKeysetAndOffsetPredicates(t *testing.T) {
	tests := []struct {
		name       string
		dialect    sqlDialect
		updatedAt  bool
		full       bool
		watermark  string
		upper      string
		primaryKey []cacheColumn
		cursor     []any
		offset     int
		want       string
		wantArgs   []any
	}{
		{
			name:       "single primary key full scan",
			full:       true,
			primaryKey: []cacheColumn{{name: "id"}},
			cursor:     []any{int64(25)},
			want:       `SELECT "id" FROM "srv_items" WHERE "id" > ? ORDER BY "id" LIMIT ?`,
			wantArgs:   []any{int64(25), 10},
		},
		{
			name:      "updated composite primary key incremental scan",
			updatedAt: true,
			watermark: "2026-01-01T00:00:00Z",
			upper:     "2026-01-02T00:00:00Z",
			primaryKey: []cacheColumn{
				{name: "part_a"}, {name: "part_b"},
			},
			cursor:   []any{"a", "b"},
			want:     `SELECT "id" FROM "srv_items" WHERE "updated_at" >= ? AND "updated_at" <= ? AND ("part_a","part_b") > (?,?) ORDER BY "part_a","part_b" LIMIT ?`,
			wantArgs: []any{"2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z", "a", "b", 10},
		},
		{
			name:      "no primary key uses offset",
			updatedAt: true,
			full:      true,
			offset:    10,
			want:      `SELECT "id" FROM "srv_items" ORDER BY "updated_at" LIMIT ? OFFSET ?`,
			wantArgs:  []any{10, 10},
		},
		{
			name:       "MSSQL composite key uses expanded keyset pagination",
			dialect:    dialectMSSQL,
			full:       true,
			primaryKey: []cacheColumn{{name: "part_a"}, {name: "part_b"}},
			cursor:     []any{"a", "b"},
			want:       `SELECT [id] FROM [srv_items] WHERE (([part_a] > ?) OR ([part_a] = ? AND [part_b] > ?)) ORDER BY [part_a],[part_b] OFFSET 0 ROWS FETCH NEXT ? ROWS ONLY`,
			wantArgs:   []any{"a", "a", "b", 10},
		},
		{
			name:     "MSSQL missing key uses deterministic offset pagination",
			dialect:  dialectMSSQL,
			full:     true,
			offset:   10,
			want:     `SELECT [id] FROM [srv_items] ORDER BY (SELECT NULL) OFFSET ? ROWS FETCH NEXT ? ROWS ONLY`,
			wantArgs: []any{10, 10},
		},
		{
			name:     "MySQL uses backtick identifiers",
			dialect:  dialectMySQL,
			full:     true,
			want:     "SELECT `id` FROM `srv_items` LIMIT ? OFFSET ?",
			wantArgs: []any{10, 0},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			query, args := remoteCachePageQuery("items", []string{quoteRemoteCacheIdentifier("id", test.dialect)}, test.updatedAt, test.full, test.watermark, test.upper, test.primaryKey, test.cursor, 10, test.offset, test.dialect)
			if query != test.want {
				t.Fatalf("query = %q, want %q", query, test.want)
			}
			if !reflect.DeepEqual(args, test.wantArgs) {
				t.Fatalf("args = %#v, want %#v", args, test.wantArgs)
			}
		})
	}
}

func TestRemoteSQLiteCacheExcludesSensitiveAndStaleReads(t *testing.T) {
	if cacheableTable("cache_meta") {
		t.Fatal("internal cache metadata table was considered a mirrored application table")
	}
	root := t.TempDir()
	cacheDir := filepath.Join(root, "cache")
	if err := os.Mkdir(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{
		Path: filepath.Join(cacheDir, "cache.db"), SyncInterval: "1m", MaxAge: "1h",
	}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE pages (id INTEGER PRIMARY KEY, updated_at TEXT)`); err != nil {
		t.Fatal(err)
	}
	tables, err := cache.tableNames(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range tables {
		if !cacheableTable(table) || strings.HasPrefix(table, "manpages_fts") {
			continue
		}
		if _, err := cache.writeConn.Exec(`INSERT INTO cache_meta(table_name,synced_at,watermark,dirty) VALUES(?,?, '',0)`, table, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatalf("seed cache metadata for %s: %v", table, err)
		}
	}
	db := &DB{remote: true, cache: cache}
	if !db.HasUsableCache() {
		t.Fatal("fresh cache was not considered usable")
	}
	appSecretsCacheable := cache.canServe(`SELECT * FROM app_secrets`)
	auditLogCacheable := cache.canServe(`SELECT * FROM audit_log`)
	rateLimitsCacheable := cache.canServe(`SELECT * FROM rate_limits`)
	if !appSecretsCacheable || !auditLogCacheable || rateLimitsCacheable {
		t.Fatalf("mirror table eligibility = app_secrets:%t audit_log:%t rate_limits:%t", appSecretsCacheable, auditLogCacheable, rateLimitsCacheable)
	}
	if _, err := cache.writeConn.Exec(`UPDATE cache_meta SET synced_at=? WHERE table_name='pages'`, time.Now().UTC().Add(-2*time.Hour).Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if cache.canServe(`SELECT * FROM pages`) {
		t.Fatal("stale cache table was eligible for reads")
	}
	if db.HasUsableCache() {
		t.Fatal("stale cache was considered usable")
	}
	cache.remoteDown.Store(true)
	if !cache.canServe(`SELECT * FROM pages`) || !db.HasUsableCache() {
		t.Fatal("completed mirror was not usable during a remote outage")
	}
	cache.invalidate()
	if cache.canServe(`SELECT * FROM pages`) {
		t.Fatal("dirty cache table was eligible for reads")
	}
	if _, err := os.Stat(cache.dirtyPath); err != nil {
		t.Fatalf("dirty marker was not persisted: %v", err)
	}
}

func TestRemoteOfflineHealthStatsDoNotQueryUnavailablePrimary(t *testing.T) {
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{Path: filepath.Join(t.TempDir(), "cache", "cache.db")}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	cache.remoteDown.Store(true)
	db := &DB{remote: true, cache: cache}
	if _, err := db.GetStats(); !errors.Is(err, ErrRemoteUnavailable) {
		t.Fatalf("offline health stats error = %v, want %v", err, ErrRemoteUnavailable)
	}
}

func TestRemoteQueryRowFallsBackToFreshCacheWhenOffline(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := remote.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{
		Path: filepath.Join(root, "cache", "cache.db"), SyncInterval: "1m", MaxAge: "1h",
	}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		_ = remote.Close()
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL);
		INSERT INTO items(id,value) VALUES(1,'cached')`); err != nil {
		_ = remote.Close()
		t.Fatal(err)
	}
	if _, err := cache.writeConn.Exec(`INSERT INTO cache_meta(table_name,synced_at,watermark,dirty) VALUES('items',?, '',0)`, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		_ = remote.Close()
		t.Fatal(err)
	}
	tables, err := cache.tableNames(context.Background())
	if err != nil {
		_ = remote.Close()
		t.Fatal(err)
	}
	for _, table := range tables {
		if !cacheableTable(table) || strings.HasPrefix(table, "manpages_fts") || table == "items" {
			continue
		}
		if _, err := cache.writeConn.Exec(`INSERT INTO cache_meta(table_name,synced_at,watermark,dirty) VALUES(?,?, '',0)`, table, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			_ = remote.Close()
			t.Fatal(err)
		}
	}
	_ = remote.Close()
	db := &DB{readConn: remote, remote: true, cache: cache}
	cache.remoteDown.Store(true)
	var value string
	if err := db.QueryRow(`SELECT value FROM items WHERE id=?`, 1).Scan(&value); err != nil || value != "cached" {
		t.Fatalf("offline cached row = %q, %v", value, err)
	}
	if err := db.Read(context.Background(), func(ctx context.Context, conn *sql.DB) error {
		return conn.QueryRowContext(ctx, `SELECT value FROM items WHERE id=?`, 1).Scan(&value)
	}); err != nil || value != "cached" {
		t.Fatalf("offline callback read = %q, %v; want cached", value, err)
	}
}

func TestRemoteSQLiteCacheRebuildsManPageSearchIndex(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{
		Path: filepath.Join(root, "cache", "cache.db"), SyncInterval: "1m", MaxAge: "1h",
	}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	columns, err := cache.columns(context.Background(), "manpages")
	if err != nil {
		t.Fatal(err)
	}
	columnNames := make([]string, 0, len(columns))
	for _, column := range columns {
		columnNames = append(columnNames, quoteCacheIdentifier(column.name))
	}
	if _, err := remote.Exec(`CREATE TABLE srv_manpages (` + strings.Join(columnNames, ",") + `)`); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.Exec(`INSERT INTO srv_manpages(id,name,section,title,platform,search_text,updated_at,created_at)
		VALUES(1,'cacheprobe','1','Cached probe','linux','cacheprobe searchable content','2026-11-01T00:00:00Z','2026-11-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := cache.sync(context.Background(), &DB{readConn: remote, remote: true}); err != nil {
		t.Fatalf("synchronize man-page cache: %v", err)
	}
	var name string
	err = cache.readConn.QueryRow(`SELECT m.name FROM manpages m JOIN manpages_fts ON m.id=manpages_fts.rowid WHERE manpages_fts MATCH ?`, "cacheprobe").Scan(&name)
	if err != nil || name != "cacheprobe" {
		t.Fatalf("cached FTS result = %q, %v", name, err)
	}
}

func TestRemoteDatabaseStartsInMaintenanceWhenCacheIsEnabledAndRemoteIsDown(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Close(); err != nil {
		t.Fatal(err)
	}
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{
		Path: filepath.Join(root, "cache", "cache.db"), SyncInterval: "1m", MaxAge: "1h",
	}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	db, err := initializeDB(&DB{conn: remote, readConn: remote, writeConn: remote, remote: true, cache: cache})
	if err != nil {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
		t.Fatalf("initialize offline remote database: %v", err)
	}
	if !db.SchemaDegraded() || !db.RemoteOffline() {
		_ = db.Close()
		t.Fatalf("offline startup state: degraded=%t offline=%t", db.SchemaDegraded(), db.RemoteOffline())
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close offline store: %v", err)
	}
}

func TestRemoteOfflineWritesUpdateMirrorAndJournalAtomically(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := remote.Exec(`CREATE TABLE srv_items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := remote.Close(); err != nil {
		t.Fatal(err)
	}
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{Path: filepath.Join(root, "cache", "cache.db")}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := installMirrorJournalTriggers(cache); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	tables, err := cache.tableNames(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range tables {
		if !cacheableTable(table) || strings.HasPrefix(table, "manpages_fts") {
			continue
		}
		if _, err := cache.writeConn.Exec(`INSERT INTO cache_meta(table_name,synced_at,watermark,dirty) VALUES(?,?,?,0)`, table, now, ""); err != nil {
			t.Fatal(err)
		}
	}
	db := &DB{conn: remote, readConn: remote, writeConn: remote, remote: true, cache: cache}
	defer func() { _ = db.Close() }()
	if !db.enterRemoteOfflineMaintenance() {
		t.Fatal("failed to recognize unreachable remote")
	}
	operations := []func(*sql.Tx) error{
		func(tx *sql.Tx) error {
			_, err := tx.Exec(`INSERT INTO items(id,value,updated_at) VALUES(1,'one','2026-01-01T00:00:00Z')`)
			return err
		},
		func(tx *sql.Tx) error {
			_, err := tx.Exec(`UPDATE items SET value='two',updated_at='2026-01-02T00:00:00Z' WHERE id=1`)
			return err
		},
		func(tx *sql.Tx) error { _, err := tx.Exec(`DELETE FROM items WHERE id=1`); return err },
	}
	for _, operation := range operations {
		if err := db.Write(context.Background(), operation); err != nil {
			t.Fatalf("offline write failed: %v", err)
		}
	}
	var journalCount int
	if err := cache.readConn.QueryRow(`SELECT COUNT(*) FROM mirror_journal WHERE table_name='items'`).Scan(&journalCount); err != nil || journalCount != 3 {
		t.Fatalf("journal count = %d, %v; want all three writes", journalCount, err)
	}
	var localCount int
	if err := cache.readConn.QueryRow(`SELECT COUNT(*) FROM items`).Scan(&localCount); err != nil || localCount != 0 {
		t.Fatalf("local row count after journaled writes = %d, %v; want deleted row", localCount, err)
	}
	if cache.allDirty.Load() {
		t.Fatal("journaled mirror write incorrectly marked the complete mirror dirty")
	}
}

func TestEnsureMirrorJournalColumnsPreservesPendingEntries(t *testing.T) {
	conn, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Exec(`CREATE TABLE mirror_journal (
		seq INTEGER PRIMARY KEY AUTOINCREMENT,
		table_name TEXT NOT NULL,
		row_key TEXT NOT NULL,
		op TEXT NOT NULL,
		row_data TEXT NOT NULL,
		base_updated_at TEXT NOT NULL DEFAULT '',
		written_at TEXT NOT NULL
	);
	INSERT INTO mirror_journal(table_name,row_key,op,row_data,base_updated_at,written_at)
	VALUES('items','{"id":1}','update','{"id":1,"value":"offline"}','before','2026-12-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := ensureMirrorJournalColumns(conn); err != nil {
		t.Fatalf("upgrade mirror journal schema: %v", err)
	}
	var table, rowKey, operation, rowData, baseUpdatedAt string
	var baseRow, newRow sql.NullString
	if err := conn.QueryRow(`SELECT table_name,row_key,op,row_data,base_updated_at,base_row,new_row FROM mirror_journal WHERE seq=1`).Scan(
		&table, &rowKey, &operation, &rowData, &baseUpdatedAt, &baseRow, &newRow,
	); err != nil {
		t.Fatal(err)
	}
	if table != "items" || rowKey != `{"id":1}` || operation != "update" || rowData != `{"id":1,"value":"offline"}` || baseUpdatedAt != "before" {
		t.Fatalf("pending journal entry changed during upgrade: %q %q %q %q %q", table, rowKey, operation, rowData, baseUpdatedAt)
	}
	if baseRow.Valid || newRow.Valid {
		t.Fatalf("legacy pending entry unexpectedly received snapshots: base=%v new=%v", baseRow, newRow)
	}
}

func TestRemoteMirrorReplaysJournalBeforeSync(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	if _, err := remote.Exec(`CREATE TABLE srv_items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
		INSERT INTO srv_items(id,value,updated_at) VALUES(1,'before','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{Path: filepath.Join(root, "cache", "cache.db")}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := installMirrorJournalTriggers(cache); err != nil {
		t.Fatal(err)
	}
	db := &DB{conn: remote, readConn: remote, writeConn: remote, remote: true, cache: cache}
	if err := cache.sync(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.writeConn.Exec(`UPDATE mirror_state SET degraded=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.writeMirrorOffline(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE items SET value='offline',updated_at='2026-01-02T00:00:00Z' WHERE id=1`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	db.remoteRecoveryPending.Store(true)
	if err := cache.replayJournal(context.Background(), db); err != nil {
		t.Fatalf("replay offline journal: %v", err)
	}
	var value, updatedAt string
	if err := remote.QueryRow(`SELECT value,updated_at FROM srv_items WHERE id=1`).Scan(&value, &updatedAt); err != nil || value != "offline" || updatedAt != "2026-01-02T00:00:00Z" {
		t.Fatalf("remote row after journal replay = %q %q, %v", value, updatedAt, err)
	}
	var journalCount int
	if err := cache.readConn.QueryRow(`SELECT COUNT(*) FROM mirror_journal`).Scan(&journalCount); err != nil || journalCount != 0 {
		t.Fatalf("remaining journal count = %d, %v", journalCount, err)
	}
}

func TestRemoteMirrorOfflineWriteWaitsForActiveSync(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	if _, err := remote.Exec(`CREATE TABLE srv_items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
		INSERT INTO srv_items(id,value,updated_at) VALUES(1,'before','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{Path: filepath.Join(root, "cache", "cache.db")}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := installMirrorJournalTriggers(cache); err != nil {
		t.Fatal(err)
	}
	db := &DB{conn: remote, readConn: remote, writeConn: remote, remote: true, cache: cache, auditDisabled: true}
	if err := cache.sync(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	cache.remoteDown.Store(true)
	<-cache.syncLock
	syncCtx, cancelSync := context.WithCancel(context.Background())
	clearSyncCancel := cache.registerSyncCancel(cancelSync)
	defer clearSyncCancel()
	defer cancelSync()

	writeResult := make(chan error, 1)
	go func() {
		writeCtx, cancelWrite := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelWrite()
		_, writeErr := db.writeMirrorOffline(writeCtx, func(tx *sql.Tx) error {
			_, execErr := tx.Exec(`UPDATE items SET value='offline',updated_at='2026-01-02T00:00:00Z' WHERE id=1`)
			return execErr
		})
		writeResult <- writeErr
	}()
	select {
	case err := <-writeResult:
		t.Fatalf("offline mirror write finished while sync still owned the cache: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	syncReleased := make(chan struct{})
	go func() {
		<-syncCtx.Done()
		cache.syncLock <- struct{}{}
		close(syncReleased)
	}()
	db.markRemoteDegraded("test remote outage")
	select {
	case <-syncReleased:
	case <-time.After(time.Second):
		t.Fatal("remote degradation did not cancel the active mirror sync")
	}
	select {
	case err := <-writeResult:
		if err != nil {
			t.Fatalf("offline mirror write after sync cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("offline mirror write did not resume after sync cancellation")
	}
	var journalCount int
	if err := cache.readConn.QueryRow(`SELECT COUNT(*) FROM mirror_journal`).Scan(&journalCount); err != nil || journalCount != 1 {
		t.Fatalf("offline write journal entries = %d, %v; want one", journalCount, err)
	}
}

func TestRemoteMirrorReplayUsesRowsWithoutUpdatedAtAndResumesAfterCommit(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	if _, err := remote.Exec(`CREATE TABLE srv_items (id INTEGER PRIMARY KEY, value TEXT NOT NULL);
		INSERT INTO srv_items(id,value) VALUES(1,'before')`); err != nil {
		t.Fatal(err)
	}
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{Path: filepath.Join(root, "cache", "cache.db")}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := installMirrorJournalTriggers(cache); err != nil {
		t.Fatal(err)
	}
	db := &DB{conn: remote, readConn: remote, writeConn: remote, remote: true, cache: cache}
	if err := cache.sync(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.writeConn.Exec(`UPDATE mirror_state SET degraded=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.writeMirrorOffline(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE items SET value='offline' WHERE id=1`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	entry, found, err := cache.nextJournalEntry(context.Background())
	if err != nil || !found || entry.baseRow == "" || entry.newRow == "" {
		t.Fatalf("journal row snapshots missing: found=%t entry=%+v err=%v", found, entry, err)
	}
	if conflict, _, _, err := cache.applyJournalEntry(context.Background(), db, entry); err != nil || conflict {
		t.Fatalf("first remote replay = conflict %t, %v", conflict, err)
	}
	if err := cache.replayJournal(context.Background(), db); err != nil {
		t.Fatalf("resume replay after remote commit: %v", err)
	}
	var value string
	if err := remote.QueryRow(`SELECT value FROM srv_items WHERE id=1`).Scan(&value); err != nil || value != "offline" {
		t.Fatalf("remote row after resumed replay = %q, %v", value, err)
	}
	var count int
	if err := cache.readConn.QueryRow(`SELECT COUNT(*) FROM mirror_journal`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("journal entries after resumed replay = %d, %v", count, err)
	}
}

func TestJournalRowsEqualNormalizesRemoteTextBytesByColumnType(t *testing.T) {
	columns := []cacheColumn{
		{name: "title", columnType: "TEXT"},
		{name: "body_enc", columnType: "BLOB"},
	}
	current := normalizeJournalRow(columns, []any{[]byte("same title"), []byte{0xde, 0xad}})
	snapshot := map[string]any{
		"title":    "same title",
		"body_enc": map[string]any{"__mirror_blob_hex__": "dead"},
	}
	if !journalRowsEqual(current, snapshot) {
		t.Fatalf("remote row %v did not match its journal snapshot %v", current, snapshot)
	}
}

func TestRemoteRecoveryWaitsForObserverSuccess(t *testing.T) {
	db := &DB{}
	db.remoteRecoveryPending.Store(true)
	if err := db.finishRemoteRecovery(); err == nil || !db.remoteRecoveryPending.Load() {
		t.Fatal("recovery without an observer unexpectedly completed")
	}
	if err := db.finishRemoteRecovery(); err == nil || !db.remoteRecoveryPending.Load() {
		t.Fatal("recovery observer was not required")
	}
	db.SetRemoteRecoveryObserver(func() error { return errors.New("temporary recovery failure") })
	if err := db.finishRemoteRecovery(); err == nil || !db.remoteRecoveryPending.Load() {
		t.Fatal("failed recovery observer cleared the pending state")
	}
	db.SetRemoteRecoveryObserver(func() error { return nil })
	if err := db.finishRemoteRecovery(); err != nil || db.remoteRecoveryPending.Load() {
		t.Fatalf("successful recovery observer left pending state: %v", err)
	}
}

func TestRemoteCacheRunCompletesRecoveryAfterFullSync(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	remote.SetMaxOpenConns(1)
	defer func() { _ = remote.Close() }()
	probe, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = probe.Close() }()
	if _, err := remote.Exec(`CREATE TABLE srv_items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
		INSERT INTO srv_items(id,value,updated_at) VALUES(1,'remote','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{
		Path: filepath.Join(root, "cache", "cache.db"), SyncInterval: "1ms",
	}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	db := &DB{conn: remote, readConn: remote, writeConn: remote, probeConn: probe, remote: true, cache: cache}
	db.remoteRecoveryPending.Store(true)
	cache.remoteDown.Store(true)
	db.SetRemoteRecoveryObserver(func() error { return nil })
	go cache.run(db)
	cache.wake <- struct{}{}
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for db.remoteRecoveryPending.Load() {
		select {
		case <-deadline.C:
			close(cache.stop)
			<-cache.done
			t.Fatal("remote cache run did not finish recovery after synchronizing the mirror")
		case <-time.After(5 * time.Millisecond):
		}
	}
	close(cache.stop)
	<-cache.done
	if cache.remoteDown.Load() {
		t.Fatal("remote cache remained marked offline after recovery")
	}
	var value string
	if err := cache.readConn.QueryRow(`SELECT value FROM items WHERE id=1`).Scan(&value); err != nil || value != "remote" {
		t.Fatalf("recovered mirror value = %q, %v", value, err)
	}
}

func TestRemotePingUsesDedicatedProbeConnection(t *testing.T) {
	readConn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	if err := readConn.Close(); err != nil {
		t.Fatal(err)
	}
	probeConn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = probeConn.Close() }()
	db := &DB{readConn: readConn, probeConn: probeConn, remote: true}
	if db.remotePingFailed() {
		t.Fatal("remote ping used the unavailable query connection instead of its dedicated probe connection")
	}
	if err := probeConn.Close(); err != nil {
		t.Fatal(err)
	}
	if !db.remotePingFailed() {
		t.Fatal("remote ping reported a closed probe connection as healthy")
	}
}

func TestRemoteCacheProbeDoesNotChangeCoreProbeDeadline(t *testing.T) {
	if remoteDatabaseProbeTimeout != 2*time.Second {
		t.Fatalf("core remote database probe timeout = %s, want 2s", remoteDatabaseProbeTimeout)
	}
	if remoteCacheProbeTimeout != 5*time.Second {
		t.Fatalf("remote cache sync probe timeout = %s, want 5s", remoteCacheProbeTimeout)
	}
}

func TestRemoteRecoveryConflictUsesCanonicalAuditEvent(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	if _, err := remote.Exec(`CREATE TABLE srv_items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
		INSERT INTO srv_items(id,value,updated_at) VALUES(1,'before','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{Path: filepath.Join(root, "cache", "cache.db")}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	if _, err := cache.writeConn.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := installMirrorJournalTriggers(cache); err != nil {
		t.Fatal(err)
	}
	db := &DB{conn: remote, readConn: remote, writeConn: remote, remote: true, cache: cache}
	auditPath := filepath.Join(root, "audit.log")
	if err := db.SetAuditLog(auditPath); err != nil {
		t.Fatal(err)
	}
	if err := cache.sync(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.writeConn.Exec(`UPDATE mirror_state SET degraded=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.writeMirrorOffline(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE items SET value='offline',updated_at='2026-01-02T00:00:00Z' WHERE id=1`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.Exec(`UPDATE srv_items SET value='remote',updated_at='2026-01-03T00:00:00Z' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	db.remoteRecoveryPending.Store(true)
	if err := cache.replayJournal(context.Background(), db); err != nil {
		t.Fatalf("replay conflicting offline write: %v", err)
	}
	content, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), `"event":"db.sync_conflict"`) {
		t.Fatalf("audit log omitted canonical conflict event: %s", content)
	}
	var value string
	if err := remote.QueryRow(`SELECT value FROM srv_items WHERE id=1`).Scan(&value); err != nil || value != "remote" {
		t.Fatalf("conflicting remote value = %q, %v; want remote", value, err)
	}
}

func TestRemoteRecoveryObserverWritesToRecoveredPrimary(t *testing.T) {
	root := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	if _, err := remote.Exec(`CREATE TABLE recovery_probe (value TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{Path: filepath.Join(root, "cache", "cache.db")}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	cache.remoteDown.Store(true)
	db := &DB{conn: remote, readConn: remote, writeConn: remote, remote: true, cache: cache}
	db.remoteRecoveryPending.Store(true)
	db.SetRemoteRecoveryObserver(func() error {
		if cache.remoteDown.Load() || !db.RemoteRecoveryRunning() {
			return errors.New("recovery observer did not run against the available primary")
		}
		return db.Write(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(`INSERT INTO recovery_probe(value) VALUES('initialized')`)
			return err
		})
	})
	if err := db.finishRemoteRecovery(); err != nil {
		t.Fatalf("finish remote recovery: %v", err)
	}
	var count int
	if err := remote.QueryRow(`SELECT COUNT(*) FROM recovery_probe WHERE value='initialized'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("recovery observer primary write count = %d, %v", count, err)
	}
	if db.remoteRecoveryPending.Load() || cache.remoteDown.Load() {
		t.Fatal("successful recovery left the remote database degraded")
	}
}

func TestRemoteCacheDoesNotClearConcurrentInvalidation(t *testing.T) {
	root := t.TempDir()
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{
		Path: filepath.Join(root, "cache", "cache.db"), SyncInterval: "1m", MaxAge: "1h",
	}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()
	cache.invalidate()
	if err := cache.clearDirtyIfGeneration(0); err != nil {
		t.Fatal(err)
	}
	if !cache.allDirty.Load() || !cacheDirtyMarkerExists(cache.dirtyPath) {
		t.Fatal("cache sync cleared a newer invalidation")
	}
	if err := cache.clearDirtyIfGeneration(cache.generation.Load()); err != nil {
		t.Fatal(err)
	}
	if cache.allDirty.Load() || cacheDirtyMarkerExists(cache.dirtyPath) {
		t.Fatal("cache sync did not clear the current generation")
	}
}

func TestRemoteCacheSyncRepeatsAfterConcurrentInvalidation(t *testing.T) {
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{Path: filepath.Join(t.TempDir(), "cache", "cache.db")}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()

	cache.invalidate()
	select {
	case <-cache.wake:
	default:
	}
	passes := 0
	err = cache.syncUntilStable(context.Background(), func() error {
		passes++
		if passes == 1 {
			cache.invalidate()
		}
		return nil
	})
	if err != nil {
		t.Fatalf("sync with concurrent invalidation: %v", err)
	}
	if passes != 1 || !cache.allDirty.Load() || !cacheDirtyMarkerExists(cache.dirtyPath) {
		t.Fatalf("first sync passes = %d, dirty = %t; want one pass and dirty state", passes, cache.allDirty.Load())
	}
	select {
	case <-cache.wake:
	default:
		t.Fatal("concurrent invalidation did not queue a follow-up sync")
	}
	err = cache.syncUntilStable(context.Background(), func() error {
		passes++
		return nil
	})
	if err != nil {
		t.Fatalf("follow-up sync: %v", err)
	}
	if passes != 2 {
		t.Fatalf("sync passes = %d, want 2", passes)
	}
	if cache.allDirty.Load() || cacheDirtyMarkerExists(cache.dirtyPath) {
		t.Fatal("stable synchronization left the cache dirty")
	}
}

func TestRemoteCacheInvalidationUsesIncrementalRefreshWhenPossible(t *testing.T) {
	cache, err := openRemoteSQLiteCache(DatabaseCacheConfig{Path: filepath.Join(t.TempDir(), "cache", "cache.db")}, configuredConnectionPool(0, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cache.readConn.Close()
		_ = cache.writeConn.Close()
	}()

	cache.invalidate()
	if !cache.allDirty.Load() {
		t.Fatal("cache invalidation did not block stale reads")
	}
	if cache.tableNeedsFullSync(nil, true, 1, 0) {
		t.Fatal("global cache invalidation forced a full table refresh")
	}
	cache.forceFull.Store(true)
	if !cache.tableNeedsFullSync(nil, true, 1, 0) {
		t.Fatal("remote recovery did not force a full table refresh")
	}
}

func TestRemoteUnavailableIsClassifiedWithoutLeakingDriverDetails(t *testing.T) {
	remote, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Close(); err != nil {
		t.Fatal(err)
	}
	db := &DB{remote: true, readConn: remote}
	err = db.classifyRemoteError(errors.New("connection refused"))
	if !errors.Is(err, ErrRemoteUnavailable) {
		t.Fatalf("classified remote error = %v", err)
	}
}
