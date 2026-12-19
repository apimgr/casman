package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSQLiteBusyRecognizesPrimaryAndExtendedCodes(t *testing.T) {
	for _, test := range []struct {
		message string
		want    bool
	}{
		{"SQLITE_BUSY", true},
		{"SQLITE_BUSY_SNAPSHOT", true},
		{"SQLITE_LOCKED_SHAREDCACHE", true},
		{"database is locked", true},
		{"constraint failed", false},
		{"", false},
	} {
		if got := sqliteBusy(errors.New(test.message)); got != test.want {
			t.Errorf("sqliteBusy(%q) = %t, want %t", test.message, got, test.want)
		}
	}
}

func TestSQLiteUsesSingleWriterAndQueryOnlyReaderPool(t *testing.T) {
	db := newTestDB(t)
	if got := db.writeConn.Stats().MaxOpenConnections; got != 1 {
		t.Fatalf("writer max open connections = %d, want 1", got)
	}
	if got := db.readConn.Stats().MaxOpenConnections; got != sqliteReaderMaxOpen {
		t.Fatalf("reader max open connections = %d, want %d", got, sqliteReaderMaxOpen)
	}
	var journalMode string
	if err := db.writeConn.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatal(err)
	}
	if journalMode != "wal" {
		t.Fatalf("journal mode = %q, want wal", journalMode)
	}
	var busyTimeout int
	if err := db.readConn.QueryRow("PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		t.Fatal(err)
	}
	if busyTimeout != 10000 {
		t.Fatalf("reader busy timeout = %d, want 10000ms", busyTimeout)
	}
	if _, err := db.readConn.Exec("UPDATE maintenance_probe SET generation = generation WHERE id = 1"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "readonly") {
		t.Fatalf("query-only reader write error = %v, want readonly error", err)
	}
}

func TestSQLitePathRejectsMemoryAndRemoteURLs(t *testing.T) {
	for _, path := range []string{":memory:", "file::memory:?mode=memory", "file://db.example.test/remote.db"} {
		if _, err := sqliteFilePath(path); err == nil {
			t.Errorf("sqliteFilePath(%q) accepted a non-local database", path)
		}
	}
}

func TestSQLiteReadTimeoutsFollowQueryClass(t *testing.T) {
	for _, test := range []struct {
		query string
		want  time.Duration
	}{
		{"SELECT 1", sqliteReadTimeout},
		{"SELECT * FROM manpages m JOIN page_views p ON p.manpage_id=m.id LIMIT 20", sqliteComplexTimeout},
		{"SELECT * FROM manpages", sqliteBulkTimeout},
		{"SELECT COUNT(*) FROM security_reports", sqliteReportTimeout},
	} {
		if got := sqliteReadTimeoutFor(test.query); got != test.want {
			t.Errorf("sqliteReadTimeoutFor(%q) = %s, want %s", test.query, got, test.want)
		}
	}
}

func TestDatabaseWriteTimeoutMatchesTransactionContract(t *testing.T) {
	for _, test := range []struct {
		name   string
		remote bool
		want   time.Duration
	}{
		{name: "SQLite", want: sqliteWriteTimeout},
		{name: "remote SQL", remote: true, want: remoteTransactionTimeout},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := databaseWriteTimeout(&DB{remote: test.remote}); got != test.want {
				t.Fatalf("databaseWriteTimeout() = %s, want %s", got, test.want)
			}
		})
	}
}

func TestSQLiteConcurrentReadersAndWriters(t *testing.T) {
	db := newTestDB(t)
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`CREATE TABLE concurrency_probe (id INTEGER PRIMARY KEY, value INTEGER NOT NULL)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO concurrency_probe (id, value) VALUES (1, 0)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	var stopped atomic.Bool
	var workers sync.WaitGroup
	var firstErr error
	var errOnce sync.Once
	recordError := func(err error) {
		errOnce.Do(func() { firstErr = err })
		stopped.Store(true)
	}
	for range 20 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for !stopped.Load() {
				err := db.Write(context.Background(), func(tx *sql.Tx) error {
					_, err := tx.Exec(`UPDATE concurrency_probe SET value = value + 1 WHERE id = 1`)
					return err
				})
				if err != nil {
					recordError(err)
					return
				}
			}
		}()
	}
	for range 20 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for !stopped.Load() {
				var value int
				if err := db.QueryRow(`SELECT value FROM concurrency_probe WHERE id = 1`).Scan(&value); err != nil {
					recordError(err)
					return
				}
			}
		}()
	}
	timer := time.NewTimer(10 * time.Second)
	<-timer.C
	stopped.Store(true)
	workers.Wait()
	if firstErr != nil {
		if strings.Contains(strings.ToLower(firstErr.Error()), "database is locked") || strings.Contains(strings.ToLower(firstErr.Error()), "sqlite_busy") || strings.Contains(strings.ToLower(firstErr.Error()), "sqlite_locked") {
			t.Fatalf("concurrency test encountered a locked database: %v", firstErr)
		}
		t.Fatalf("concurrency test failed: %v", firstErr)
	}
}

func TestSQLiteSnapshotUsesMaintenanceWriter(t *testing.T) {
	db := newTestDB(t)
	snapshotPath := filepath.Join(t.TempDir(), "snapshot.db")
	if err := db.Snapshot(context.Background(), snapshotPath); err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	snapshot, err := OpenSQLiteFile(snapshotPath)
	if err != nil {
		t.Fatalf("open snapshot: %v", err)
	}
	defer func() { _ = snapshot.Close() }()
	var schemaCount int
	if err := snapshot.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='manpages'`).Scan(&schemaCount); err != nil {
		t.Fatal(err)
	}
	if schemaCount != 1 {
		t.Fatalf("snapshot schema count = %d, want 1", schemaCount)
	}
}
