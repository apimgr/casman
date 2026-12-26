package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/casman/src/scheduler"
)

// LoadSchedulerTasks returns persisted task state without replacing configured schedules.
func (db *DB) LoadSchedulerTasks(ctx context.Context) ([]scheduler.PersistedTask, error) {
	tasks := make([]scheduler.PersistedTask, 0)
	err := db.Read(ctx, func(ctx context.Context, reader *sql.DB) (readErr error) {
		rows, err := reader.QueryContext(ctx, `SELECT id,name,enabled,schedule,last_run,next_run,last_status,last_error,run_count,fail_count,locked_by,locked_at FROM scheduler_tasks`)
		if err != nil {
			return err
		}
		defer func() { readErr = errors.Join(readErr, rows.Close()) }()
		for rows.Next() {
			var task scheduler.PersistedTask
			var enabled int
			var lastRun, nextRun, lockedAt sql.NullInt64
			var status, lastError, lockedBy sql.NullString
			if err := rows.Scan(&task.ID, &task.Name, &enabled, &task.Schedule, &lastRun, &nextRun, &status, &lastError, &task.RunCount, &task.FailCount, &lockedBy, &lockedAt); err != nil {
				return err
			}
			task.Enabled = enabled != 0
			if lastRun.Valid {
				task.LastRun = time.Unix(lastRun.Int64, 0).UTC()
			}
			if nextRun.Valid {
				task.NextRun = time.Unix(nextRun.Int64, 0).UTC()
			}
			if status.Valid {
				task.LastStatus = scheduler.TaskStatus(status.String)
			}
			if lastError.Valid {
				task.LastError = lastError.String
			}
			if lockedBy.Valid {
				task.LockedBy = lockedBy.String
			}
			if lockedAt.Valid {
				task.LockedAt = time.Unix(lockedAt.Int64, 0).UTC()
			}
			tasks = append(tasks, task)
		}
		return rows.Err()
	})
	return tasks, err
}

// SaveSchedulerTask upserts configuration and run counters without changing a live lease.
func (db *DB) SaveSchedulerTask(ctx context.Context, task scheduler.PersistedTask) error {
	if strings.TrimSpace(task.ID) == "" || strings.TrimSpace(task.Name) == "" || strings.TrimSpace(task.Schedule) == "" {
		return errors.New("invalid scheduler task state")
	}
	return db.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET name=?,enabled=?,schedule=?,last_run=?,next_run=?,last_status=?,last_error=?,run_count=?,fail_count=? WHERE id=?`,
			task.Name, schedulerBoolInt(task.Enabled), task.Schedule, nullableUnix(task.LastRun), nullableUnix(task.NextRun), nullableStatus(task.LastStatus), nullableText(task.LastError), task.RunCount, task.FailCount, task.ID)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 0 {
			return err
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM scheduler_tasks WHERE id=?`, task.ID).Scan(&exists); err != nil {
			return err
		}
		if exists != 0 {
			return nil
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO scheduler_tasks(id,name,enabled,schedule,last_run,next_run,last_status,last_error,run_count,fail_count) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			task.ID, task.Name, schedulerBoolInt(task.Enabled), task.Schedule, nullableUnix(task.LastRun), nullableUnix(task.NextRun), nullableStatus(task.LastStatus), nullableText(task.LastError), task.RunCount, task.FailCount)
		return err
	})
}

// BeginSchedulerRun acquires the task lease and creates its running history row atomically.
func (db *DB) BeginSchedulerRun(ctx context.Context, id, holder string, now time.Time, lease time.Duration) (int64, bool, error) {
	if id == "" || holder == "" || lease <= 0 {
		return 0, false, errors.New("invalid scheduler lease request")
	}
	var historyID int64
	err := db.Write(ctx, func(tx *sql.Tx) error {
		cutoff := now.UTC().Add(-lease).Unix()
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET locked_by=?,locked_at=?,last_run=?,last_status='running' WHERE id=? AND (locked_by IS NULL OR locked_at<?)`, holder, now.UTC().Unix(), now.UTC().Unix(), id, cutoff)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed == 0 {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE scheduler_history SET status='interrupted',finished_at=?,error=NULL WHERE task_id=? AND status='running'`, now.UTC().Unix(), id); err != nil {
			return err
		}
		result, err = tx.ExecContext(ctx, `INSERT INTO scheduler_history(task_id,started_at,status) VALUES(?,?,'running')`, id, now.UTC().Unix())
		if err != nil {
			return err
		}
		historyID, err = result.LastInsertId()
		return err
	})
	if err != nil {
		return 0, false, err
	}
	return historyID, historyID != 0, nil
}

// RecordSkippedSchedulerRun records an overlapping occurrence and its next scheduled time.
func (db *DB) RecordSkippedSchedulerRun(ctx context.Context, id string, now, nextRun time.Time) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("invalid skipped scheduler task")
	}
	return db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO scheduler_history(task_id,started_at,finished_at,status) VALUES(?,?,?,'skipped')`, id, now.UTC().Unix(), now.UTC().Unix()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET next_run=? WHERE id=?`, nullableUnix(nextRun), id)
		return err
	})
}

// FinishSchedulerRun records the result and releases the matching task lease in one transaction.
func (db *DB) FinishSchedulerRun(ctx context.Context, task scheduler.PersistedTask, holder string, historyID int64, started, finished time.Time, duration time.Duration, runErr error) error {
	if task.ID == "" || holder == "" || historyID <= 0 {
		return errors.New("invalid scheduler completion")
	}
	status := string(scheduler.StatusSuccess)
	var failure any
	if errors.Is(runErr, context.Canceled) {
		status = string(scheduler.StatusInterrupted)
	} else if runErr != nil {
		status = string(scheduler.StatusFailed)
		failure = runErr.Error()
	}
	return db.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_run=?,last_status=?,last_error=?,run_count=?,fail_count=?,locked_by=NULL,locked_at=NULL WHERE id=? AND locked_by=?`,
			finished.UTC().Unix(), status, failure, task.RunCount, task.FailCount, task.ID, holder)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return errors.New("scheduler task lease was lost")
		}
		result, err = tx.ExecContext(ctx, `UPDATE scheduler_history SET finished_at=?,status=?,error=?,duration_ms=? WHERE id=? AND task_id=? AND status='running'`,
			finished.UTC().Unix(), status, failure, duration.Milliseconds(), historyID, task.ID)
		if err != nil {
			return err
		}
		changed, err = result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return fmt.Errorf("scheduler history row %d was not running", historyID)
		}
		return nil
	})
}

// RecoverSchedulerTasks marks locally owned, unlocked, and expired running rows interrupted.
func (db *DB) RecoverSchedulerTasks(ctx context.Context, nodeID string, now time.Time, leaseFor func(string) time.Duration, cliProcessAlive func(int) bool) error {
	type row struct {
		id, lockedBy, status string
		lockedAt             sql.NullInt64
	}
	return db.Write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id,locked_by,locked_at,last_status FROM scheduler_tasks`)
		if err != nil {
			return err
		}
		items := make([]row, 0)
		for rows.Next() {
			var item row
			var lockedBy, status sql.NullString
			if err := rows.Scan(&item.id, &lockedBy, &item.lockedAt, &status); err != nil {
				_ = rows.Close()
				return err
			}
			item.lockedBy, item.status = lockedBy.String, status.String
			items = append(items, item)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, item := range items {
			lease := 10 * time.Minute
			if leaseFor != nil {
				if configured := leaseFor(item.id); configured > lease {
					lease = configured
				}
			}
			stale := !item.lockedAt.Valid || item.lockedAt.Int64 < now.UTC().Add(-lease).Unix()
			owned := item.lockedBy == "" || item.lockedBy == nodeID || stale
			if strings.HasPrefix(item.lockedBy, "cli:") && !stale {
				pid, parseErr := strconv.Atoi(strings.TrimPrefix(item.lockedBy, "cli:"))
				if parseErr == nil && cliProcessAlive != nil && cliProcessAlive(pid) {
					owned = false
				} else {
					owned = true
				}
			}
			if !owned {
				continue
			}
			valid := item.status == "success" || item.status == "failed" || item.status == "running" || item.status == "skipped" || item.status == "interrupted"
			if item.status == "running" || item.status != "" && !valid {
				if item.status == "running" {
					if _, err := tx.ExecContext(ctx, `UPDATE scheduler_history SET status='interrupted',finished_at=?,error=NULL WHERE task_id=? AND status='running'`, now.UTC().Unix(), item.id); err != nil {
						return err
					}
				}
				if _, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_status='interrupted',locked_by=NULL,locked_at=NULL WHERE id=?`, item.id); err != nil {
					return err
				}
			} else if stale && item.lockedBy != "" {
				if _, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET locked_by=NULL,locked_at=NULL WHERE id=?`, item.id); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func nullableUnix(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value.UTC().Unix()
}

func nullableStatus(value scheduler.TaskStatus) any {
	if value == "" {
		return nil
	}
	return string(value)
}

func nullableText(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func schedulerBoolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
