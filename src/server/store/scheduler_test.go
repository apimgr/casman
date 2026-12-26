package store

import (
	"context"
	"testing"
	"time"

	"github.com/apimgr/casman/src/scheduler"
)

var _ scheduler.Persistence = (*DB)(nil)

func TestSchedulerLeaseHistoryAndStaleTakeover(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, time.December, 24, 12, 0, 0, 0, time.UTC)
	if err := db.SaveSchedulerTask(ctx, scheduler.PersistedTask{ID: "dataset", Name: "Dataset update", Enabled: true, Schedule: "@daily", LastStatus: scheduler.StatusPending}); err != nil {
		t.Fatal(err)
	}
	firstID, acquired, err := db.BeginSchedulerRun(ctx, "dataset", "node-a", now, 10*time.Minute)
	if err != nil || !acquired || firstID == 0 {
		t.Fatalf("first lease = (%d, %t, %v), want acquired", firstID, acquired, err)
	}
	if id, acquired, err := db.BeginSchedulerRun(ctx, "dataset", "node-b", now.Add(time.Minute), 10*time.Minute); err != nil || acquired || id != 0 {
		t.Fatalf("overlapping lease = (%d, %t, %v), want denied", id, acquired, err)
	}
	secondID, acquired, err := db.BeginSchedulerRun(ctx, "dataset", "node-b", now.Add(11*time.Minute), 10*time.Minute)
	if err != nil || !acquired || secondID == 0 || secondID == firstID {
		t.Fatalf("stale takeover = (%d, %t, %v), want new acquired history", secondID, acquired, err)
	}
	var oldStatus string
	if err := db.conn.QueryRow(`SELECT status FROM scheduler_history WHERE id=?`, firstID).Scan(&oldStatus); err != nil || oldStatus != "interrupted" {
		t.Fatalf("old history status = %q, %v; want interrupted", oldStatus, err)
	}
	finish := now.Add(12 * time.Minute)
	if err := db.FinishSchedulerRun(ctx, scheduler.PersistedTask{ID: "dataset", RunCount: 1, FailCount: 0}, "node-b", secondID, now.Add(11*time.Minute), finish, time.Minute, nil); err != nil {
		t.Fatal(err)
	}
	var status string
	var lockedBy string
	var historyStatus string
	if err := db.conn.QueryRow(`SELECT last_status,COALESCE(locked_by,'') FROM scheduler_tasks WHERE id='dataset'`).Scan(&status, &lockedBy); err != nil {
		t.Fatal(err)
	}
	if status != "success" || lockedBy != "" {
		t.Fatalf("finished task = status %q, lock %q; want success and unlocked", status, lockedBy)
	}
	if err := db.conn.QueryRow(`SELECT status FROM scheduler_history WHERE id=?`, secondID).Scan(&historyStatus); err != nil || historyStatus != "success" {
		t.Fatalf("new history status = %q, %v; want success", historyStatus, err)
	}
}

func TestRecoverSchedulerTasksInterruptsOwnedAndNormalizesLegacyStates(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, time.December, 24, 12, 0, 0, 0, time.UTC)
	for _, task := range []scheduler.PersistedTask{
		{ID: "owned", Name: "Owned", Schedule: "@daily", LastStatus: scheduler.StatusRunning},
		{ID: "legacy", Name: "Legacy", Schedule: "@daily", LastStatus: "mystery"},
		{ID: "other", Name: "Other", Schedule: "@daily", LastStatus: scheduler.StatusRunning},
	} {
		if err := db.SaveSchedulerTask(ctx, task); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.conn.Exec(`UPDATE scheduler_tasks SET locked_by='node-a',locked_at=? WHERE id='owned'`, now.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.Exec(`UPDATE scheduler_tasks SET locked_by='node-b',locked_at=? WHERE id='other'`, now.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.Exec(`INSERT INTO scheduler_history(task_id,started_at,status) VALUES('owned',?,'running'),('other',?,'running')`, now.Unix(), now.Unix()); err != nil {
		t.Fatal(err)
	}
	if err := db.RecoverSchedulerTasks(ctx, "node-a", now, func(string) time.Duration { return 10 * time.Minute }, func(int) bool { return false }); err != nil {
		t.Fatal(err)
	}
	var ownedStatus, ownedLock, legacyStatus, otherStatus, otherLock string
	if err := db.conn.QueryRow(`SELECT last_status,COALESCE(locked_by,'') FROM scheduler_tasks WHERE id='owned'`).Scan(&ownedStatus, &ownedLock); err != nil {
		t.Fatal(err)
	}
	if err := db.conn.QueryRow(`SELECT last_status FROM scheduler_tasks WHERE id='legacy'`).Scan(&legacyStatus); err != nil {
		t.Fatal(err)
	}
	if err := db.conn.QueryRow(`SELECT last_status,COALESCE(locked_by,'') FROM scheduler_tasks WHERE id='other'`).Scan(&otherStatus, &otherLock); err != nil {
		t.Fatal(err)
	}
	if ownedStatus != "interrupted" || ownedLock != "" || legacyStatus != "interrupted" {
		t.Fatalf("owned/legacy recovery = (%q,%q,%q), want interrupted, unlocked, interrupted", ownedStatus, ownedLock, legacyStatus)
	}
	if otherStatus != "running" || otherLock != "node-b" {
		t.Fatalf("live remote task = (%q,%q), want running and node-b lock", otherStatus, otherLock)
	}
}

func TestRecordSkippedSchedulerRunAdvancesTaskAndWritesHistory(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	if err := db.SaveSchedulerTask(ctx, scheduler.PersistedTask{ID: "overlap", Name: "Overlap", Enabled: true, Schedule: "@every 1h", LastStatus: scheduler.StatusRunning}); err != nil {
		t.Fatal(err)
	}
	scheduledAt := time.Date(2026, time.December, 24, 12, 0, 0, 0, time.UTC)
	nextRun := scheduledAt.Add(time.Hour)
	if err := db.RecordSkippedSchedulerRun(ctx, "overlap", scheduledAt, nextRun); err != nil {
		t.Fatal(err)
	}
	var status string
	var started, next int64
	if err := db.conn.QueryRow(`SELECT status,started_at FROM scheduler_history WHERE task_id='overlap'`).Scan(&status, &started); err != nil {
		t.Fatal(err)
	}
	if err := db.conn.QueryRow(`SELECT next_run FROM scheduler_tasks WHERE id='overlap'`).Scan(&next); err != nil {
		t.Fatal(err)
	}
	if status != "skipped" || started != scheduledAt.Unix() || next != nextRun.Unix() {
		t.Fatalf("skipped history/state = (%q,%d,%d), want (%q,%d,%d)", status, started, next, "skipped", scheduledAt.Unix(), nextRun.Unix())
	}
}
