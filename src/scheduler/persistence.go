package scheduler

import (
	"context"
	"time"
)

// PersistedTask is the database-backed state for one registered task.
type PersistedTask struct {
	ID         string
	Name       string
	Enabled    bool
	Schedule   string
	LastRun    time.Time
	NextRun    time.Time
	LastStatus TaskStatus
	LastError  string
	RunCount   int64
	FailCount  int64
	LockedBy   string
	LockedAt   time.Time
}

// Persistence stores scheduler state and acquires one lease for each run.
type Persistence interface {
	LoadSchedulerTasks(context.Context) ([]PersistedTask, error)
	SaveSchedulerTask(context.Context, PersistedTask) error
	RecoverSchedulerTasks(context.Context, string, time.Time, func(string) time.Duration, func(int) bool) error
	BeginSchedulerRun(context.Context, string, string, time.Time, time.Duration) (int64, bool, error)
	RecordSkippedSchedulerRun(context.Context, string, time.Time, time.Time) error
	FinishSchedulerRun(context.Context, PersistedTask, string, int64, time.Time, time.Time, time.Duration, error) error
}
