package scheduler

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type testSchedulerPersistence struct {
	state       []PersistedTask
	recovered   bool
	saved       []PersistedTask
	beginID     int64
	finishedErr error
	skippedAt   []time.Time
	skippedNext []time.Time
}

func (p *testSchedulerPersistence) LoadSchedulerTasks(context.Context) ([]PersistedTask, error) {
	return append([]PersistedTask(nil), p.state...), nil
}

func (p *testSchedulerPersistence) SaveSchedulerTask(_ context.Context, state PersistedTask) error {
	p.saved = append(p.saved, state)
	return nil
}

func (p *testSchedulerPersistence) RecoverSchedulerTasks(context.Context, string, time.Time, func(string) time.Duration, func(int) bool) error {
	p.recovered = true
	return nil
}

func (p *testSchedulerPersistence) BeginSchedulerRun(context.Context, string, string, time.Time, time.Duration) (int64, bool, error) {
	return p.beginID, p.beginID != 0, nil
}

func (p *testSchedulerPersistence) RecordSkippedSchedulerRun(_ context.Context, _ string, now, nextRun time.Time) error {
	p.skippedAt = append(p.skippedAt, now)
	p.skippedNext = append(p.skippedNext, nextRun)
	return nil
}

func (p *testSchedulerPersistence) FinishSchedulerRun(_ context.Context, _ PersistedTask, _ string, _ int64, _, _ time.Time, _ time.Duration, err error) error {
	p.finishedErr = err
	return nil
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Timezone != "America/New_York" {
		t.Errorf("Timezone = %q", cfg.Timezone)
	}
	if cfg.CatchUpWindow != time.Hour {
		t.Errorf("CatchUpWindow = %v", cfg.CatchUpWindow)
	}
}

func TestNew(t *testing.T) {
	s := New("UTC")
	if s.timezone != time.UTC {
		t.Errorf("timezone = %v, want UTC", s.timezone)
	}
}

func TestNewWithConfig_InvalidTimezoneFallsBackToUTC(t *testing.T) {
	s := NewWithConfig(Config{Timezone: "Not/A/Real/Zone"})
	if s.timezone != time.UTC {
		t.Errorf("expected fallback to UTC for invalid timezone, got %v", s.timezone)
	}
}

func TestConfigurePersistenceRestoresRuntimeStateAndQueuesInterruptedTask(t *testing.T) {
	previous := time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)
	persistence := &testSchedulerPersistence{state: []PersistedTask{{
		ID: "geoip_update", Name: "GeoIP", Enabled: true, Schedule: "@daily", LastRun: previous,
		NextRun: previous.Add(time.Hour), LastStatus: StatusInterrupted, LastError: "keep this", RunCount: 4, FailCount: 2,
	}}}
	s := New("UTC")
	s.AddTask("geoip_update", "@daily", true, func(context.Context) error { return nil })
	if err := s.ConfigurePersistence(context.Background(), persistence, "node-a", nil); err != nil {
		t.Fatal(err)
	}
	task, _ := s.GetTask("geoip_update")
	if !persistence.recovered || task.LastStatus != StatusInterrupted || task.LastError != "keep this" || task.RunCount != 4 || task.FailCount != 2 {
		t.Fatalf("restored state = %#v, recovery ran=%t", task, persistence.recovered)
	}
	if task.NextRun.Before(time.Now().Add(-time.Second)) {
		t.Fatalf("interrupted task next run = %s, want immediate startup retry", task.NextRun)
	}
	if len(persistence.saved) != 1 || persistence.saved[0].Schedule != "@daily" {
		t.Fatalf("saved configured scheduler tasks = %#v, want one configured task", persistence.saved)
	}
}

func TestAddTask(t *testing.T) {
	s := New("UTC")
	s.AddTask("task1", "@hourly", true, func(context.Context) error { return nil })
	if s.TaskCount() != 1 {
		t.Fatalf("TaskCount = %d, want 1", s.TaskCount())
	}
	task, ok := s.GetTask("task1")
	if !ok {
		t.Fatal("expected task1 to exist")
	}
	if task.LastStatus != StatusPending {
		t.Errorf("LastStatus = %q, want pending", task.LastStatus)
	}
	if task.NextRun.IsZero() {
		t.Error("NextRun should be calculated")
	}
}

func TestNextRunReturnsTaskScheduleAndNotFound(t *testing.T) {
	s := New("UTC")
	s.AddTask("hourly", "@hourly", true, func(context.Context) error { return nil })
	want, ok := s.GetTask("hourly")
	if !ok {
		t.Fatal("hourly task missing")
	}
	got, ok := s.NextRun("hourly")
	if !ok || !got.Equal(want.NextRun) {
		t.Fatalf("NextRun() = %v, %v; want %v, true", got, ok, want.NextRun)
	}
	if _, ok := s.NextRun("missing"); ok {
		t.Fatal("NextRun() found a missing task")
	}
	var nilScheduler *Scheduler
	if _, ok := nilScheduler.NextRun("hourly"); ok {
		t.Fatal("NextRun() succeeded on a nil scheduler")
	}
	after := time.Date(2026, 1, 1, 10, 5, 0, 0, time.UTC)
	next, ok := s.NextRunAfter("hourly", after)
	if !ok || !next.Equal(time.Date(2026, 1, 1, 11, 0, 0, 0, time.UTC)) {
		t.Fatalf("NextRunAfter() = %v, %v", next, ok)
	}
}

func TestApplyEnabledSettingsOverridesAndRestoresDefaults(t *testing.T) {
	s := New("UTC")
	s.AddTask("default_on", "@hourly", true, func(context.Context) error { return nil })
	s.AddTask("default_off", "@hourly", false, func(context.Context) error { return nil })
	s.ApplyEnabledSettings(map[string]bool{"default_on": false, "default_off": true})
	if task, _ := s.GetTask("default_on"); task.Enabled {
		t.Error("configured false did not disable default_on")
	}
	if task, _ := s.GetTask("default_off"); !task.Enabled {
		t.Error("configured true did not enable default_off")
	}
	s.ApplyEnabledSettings(nil)
	if task, _ := s.GetTask("default_on"); !task.Enabled {
		t.Error("removed override did not restore default_on")
	}
	if task, _ := s.GetTask("default_off"); task.Enabled {
		t.Error("removed override did not restore default_off")
	}
}

func TestAddTaskWithOptions_DefaultsIDToName(t *testing.T) {
	s := New("UTC")
	s.AddTaskWithOptions(&Task{Name: "myname", Schedule: "@daily", Enabled: true})
	if _, ok := s.GetTask("myname"); !ok {
		t.Error("expected task registered under Name when ID is empty")
	}
}

func TestGetTask_NotFound(t *testing.T) {
	s := New("UTC")
	if _, ok := s.GetTask("missing"); ok {
		t.Error("expected ok=false for missing task")
	}
}

func TestGetTask_ReturnsCopy(t *testing.T) {
	s := New("UTC")
	s.AddTask("t", "@daily", true, func(context.Context) error { return nil })
	task, _ := s.GetTask("t")
	task.Name = "mutated"

	original, _ := s.GetTask("t")
	if original.Name == "mutated" {
		t.Error("GetTask should return an independent copy")
	}
}

func TestEnableDisableTask(t *testing.T) {
	s := New("UTC")
	s.AddTask("t", "@daily", false, func(context.Context) error { return nil })

	s.EnableTask("t")
	task, _ := s.GetTask("t")
	if !task.Enabled {
		t.Error("expected task enabled")
	}

	s.DisableTask("t")
	task, _ = s.GetTask("t")
	if task.Enabled {
		t.Error("expected task disabled")
	}

	// no-op on missing task should not panic
	s.EnableTask("missing")
	s.DisableTask("missing")
}

func TestRemoveTaskRemovesTaskAndDefault(t *testing.T) {
	s := New("UTC")
	s.AddTask("t", "@daily", true, func(context.Context) error { return nil })
	s.RemoveTask("t")
	if _, ok := s.GetTask("t"); ok {
		t.Fatal("removed task remains registered")
	}
	if err := s.RunNow("t"); err == nil {
		t.Fatal("RunNow succeeded for removed task")
	}
}

func TestUpdateSchedule(t *testing.T) {
	s := New("UTC")
	s.AddTask("t", "@daily", true, func(context.Context) error { return nil })

	if err := s.UpdateSchedule("t", "@hourly"); err != nil {
		t.Fatalf("UpdateSchedule: %v", err)
	}
	task, _ := s.GetTask("t")
	if task.Schedule != "@hourly" {
		t.Errorf("Schedule = %q, want @hourly", task.Schedule)
	}
	if task.Timeout != 30*time.Minute {
		t.Errorf("Timeout = %s, want 30m after schedule update", task.Timeout)
	}
}

func TestDefaultTaskTimeout(t *testing.T) {
	tests := []struct {
		schedule string
		want     time.Duration
	}{
		{schedule: "@every 10m", want: 5 * time.Minute},
		{schedule: "@every 30s", want: 15 * time.Second},
		{schedule: "@every 10s", want: 10 * time.Second},
		{schedule: "@daily", want: time.Hour},
		{schedule: "*/20 * * * *", want: 10 * time.Minute},
	}
	for _, test := range tests {
		if got := DefaultTaskTimeout(test.schedule); got != test.want {
			t.Errorf("DefaultTaskTimeout(%q) = %s, want %s", test.schedule, got, test.want)
		}
	}
}

func TestUpdateSchedulePreservesConfiguredTimeout(t *testing.T) {
	s := New("UTC")
	s.AddTaskWithOptions(&Task{ID: "t", Name: "t", Schedule: "@every 10m", Timeout: 2 * time.Minute})
	if err := s.UpdateSchedule("t", "@every 30s"); err != nil {
		t.Fatal(err)
	}
	task, _ := s.GetTask("t")
	if task.Timeout != 2*time.Minute || !task.TimeoutConfigured {
		t.Fatalf("configured timeout after schedule update = %s configured=%t", task.Timeout, task.TimeoutConfigured)
	}
}

func TestUpdateTimeoutResetsToScheduleDefault(t *testing.T) {
	s := New("UTC")
	s.AddTask("t", "@every 10m", true, func(context.Context) error { return nil })
	if err := s.UpdateTimeout("t", 8*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateTimeout("t", 0); err != nil {
		t.Fatal(err)
	}
	task, _ := s.GetTask("t")
	if task.Timeout != 5*time.Minute || task.TimeoutConfigured {
		t.Fatalf("reset timeout = %s configured=%t; want 5m derived default", task.Timeout, task.TimeoutConfigured)
	}
}

func TestRunTaskDeadlineCancelsAndFailsPromptly(t *testing.T) {
	s := New("UTC")
	s.ctx, s.cancel = context.WithCancel(context.Background())
	defer s.cancel()
	task := &Task{
		ID: "deadline", Name: "deadline", Schedule: "@daily", Timeout: 20 * time.Millisecond,
		TimeoutConfigured: true,
		Func: func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		},
	}
	started := time.Now()
	s.runTask(task, false)
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("deadline task took %s to stop", elapsed)
	}
	if task.LastStatus != StatusFailed || task.LastError != "task exceeded its 20ms deadline" {
		t.Fatalf("deadline result = status %q, error %q", task.LastStatus, task.LastError)
	}
}

func TestRunTaskRecordsOverlappingOccurrenceAndAdvancesSchedule(t *testing.T) {
	s := New("UTC")
	persistence := &testSchedulerPersistence{}
	s.persistence = persistence
	scheduledAt := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	task := &Task{ID: "overlap", Name: "overlap", Schedule: "@every 1h", NextRun: scheduledAt, Running: true}
	s.mu.Lock()
	s.tasks[task.ID] = task
	s.mu.Unlock()

	s.runTask(task, false)
	if !task.Running {
		t.Fatal("overlapping occurrence changed the active run state")
	}
	if !task.NextRun.After(time.Now()) {
		t.Fatalf("next run was not advanced past the skipped occurrence: %s", task.NextRun)
	}
	if len(persistence.skippedAt) != 1 || !persistence.skippedAt[0].Equal(scheduledAt) {
		t.Fatalf("skipped occurrence times = %v, want one occurrence at %s", persistence.skippedAt, scheduledAt)
	}
	if len(persistence.skippedNext) != 1 || !persistence.skippedNext[0].Equal(task.NextRun) {
		t.Fatalf("persisted next runs = %v, want %s", persistence.skippedNext, task.NextRun)
	}
}

func TestUpdateSchedule_NotFound(t *testing.T) {
	s := New("UTC")
	if err := s.UpdateSchedule("missing", "@hourly"); err == nil {
		t.Error("expected error for missing task")
	}
}

func TestUpdateSchedule_InvalidSchedule(t *testing.T) {
	s := New("UTC")
	s.AddTask("t", "@daily", true, func(context.Context) error { return nil })
	if err := s.UpdateSchedule("t", "not a valid cron"); err == nil {
		t.Error("expected error for invalid schedule")
	}
}

func TestRunNow(t *testing.T) {
	s := New("UTC")
	s.ctx, s.cancel = context.WithCancel(context.Background())
	defer s.cancel()
	done := make(chan struct{})
	manual := false
	s.AddTask("t", "@daily", true, func(ctx context.Context) error {
		manual = IsManualRun(ctx)
		close(done)
		return nil
	})

	if err := s.RunNow("t"); err != nil {
		t.Fatalf("RunNow: %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("task did not run in time")
	}
	if !manual {
		t.Fatal("RunNow context did not identify a manual execution")
	}
}

func TestRunNow_NotFound(t *testing.T) {
	s := New("UTC")
	if err := s.RunNow("missing"); err == nil {
		t.Error("expected error for missing task")
	}
}

func TestRunTask_SuccessUpdatesState(t *testing.T) {
	s := New("UTC")
	s.ctx, s.cancel = context.WithCancel(context.Background())
	defer s.cancel()

	task := &Task{ID: "t", Name: "t", Schedule: "@hourly", Func: func(context.Context) error { return nil }}
	s.runTask(task, false)

	if task.LastStatus != StatusSuccess {
		t.Errorf("LastStatus = %q, want success", task.LastStatus)
	}
	if task.RunCount != 1 {
		t.Errorf("RunCount = %d, want 1", task.RunCount)
	}
	if task.Running {
		t.Error("Running should be false after completion")
	}
}

func TestRunTask_PanicIsFailedAndDoesNotAffectLaterTasks(t *testing.T) {
	s := New("UTC")
	s.ctx, s.cancel = context.WithCancel(context.Background())
	defer s.cancel()
	panicking := &Task{ID: "panic", Name: "panic", Schedule: "@hourly", Func: func(context.Context) error {
		panic("task failure")
	}}
	s.runTask(panicking, false)
	if panicking.LastStatus != StatusFailed || !strings.Contains(panicking.LastError, "scheduled task panicked") || panicking.Running {
		t.Fatalf("panic task state = status %q, error %q, running %t", panicking.LastStatus, panicking.LastError, panicking.Running)
	}
	completed := &Task{ID: "healthy", Name: "healthy", Schedule: "@hourly", Func: func(context.Context) error { return nil }}
	s.runTask(completed, false)
	if completed.LastStatus != StatusSuccess || completed.RunCount != 1 {
		t.Fatalf("later task state = status %q, runs %d; want success and one run", completed.LastStatus, completed.RunCount)
	}
}

type taskObserverRecorder struct {
	started  string
	finished string
	duration time.Duration
	err      error
}

func (r *taskObserverRecorder) TaskStarted(name string) { r.started = name }

func (r *taskObserverRecorder) TaskFinished(name string, duration time.Duration, err error) {
	r.finished = name
	r.duration = duration
	r.err = err
}

func TestRunTaskNotifiesObserver(t *testing.T) {
	s := New("UTC")
	s.ctx, s.cancel = context.WithCancel(context.Background())
	defer s.cancel()
	observer := &taskObserverRecorder{}
	s.SetObserver(observer)
	wantErr := errors.New("task failed")
	task := &Task{Name: "task", Schedule: "@hourly", Func: func(context.Context) error { return wantErr }}
	s.runTask(task, false)
	if observer.started != "task" || observer.finished != "task" {
		t.Fatalf("observer task names = (%q, %q)", observer.started, observer.finished)
	}
	if observer.duration < 0 || observer.err != wantErr {
		t.Fatalf("observer duration/error = %s, %v", observer.duration, observer.err)
	}
}

func TestSchedulerAuditEvents(t *testing.T) {
	s := New("UTC")
	s.ctx, s.cancel = context.WithCancel(context.Background())
	defer s.cancel()
	var actions []string
	s.SetAuditLogger(func(action, _ string, _ string) { actions = append(actions, action) })
	task := &Task{Name: "ordinary", Schedule: "@hourly", Func: func(context.Context) error { return errors.New("failed") }}
	s.runTask(task, false)
	if len(actions) != 1 || actions[0] != "scheduler.task_failed" {
		t.Fatalf("failure audit actions = %#v", actions)
	}

	s.AddTask("manual", "@hourly", true, func(context.Context) error { return nil })
	if err := s.RunNow("manual"); err != nil {
		t.Fatalf("RunNow: %v", err)
	}
	if len(actions) != 2 || actions[1] != "scheduler.task_manual_run" {
		t.Errorf("manual audit actions = %#v", actions)
	}
}

func TestBackupFailureSuppressesSchedulerFailureAudit(t *testing.T) {
	for _, name := range []string{"backup_daily", "backup_hourly"} {
		t.Run(name, func(t *testing.T) {
			s := New("UTC")
			s.ctx, s.cancel = context.WithCancel(context.Background())
			defer s.cancel()
			var actions []string
			s.SetAuditLogger(func(action, _ string, _ string) { actions = append(actions, action) })
			s.runTask(&Task{Name: name, Schedule: "@hourly", Func: func(context.Context) error { return errors.New("backup failed") }}, false)
			if len(actions) != 0 {
				t.Errorf("backup scheduler failure emitted duplicate events: %#v", actions)
			}
		})
	}
}

func TestRunTask_FailureUpdatesState(t *testing.T) {
	s := New("UTC")
	s.ctx, s.cancel = context.WithCancel(context.Background())
	defer s.cancel()

	wantErr := errors.New("boom")
	task := &Task{ID: "t", Name: "t", Schedule: "@hourly", Func: func(context.Context) error { return wantErr }}
	s.runTask(task, false)

	if task.LastStatus != StatusFailed {
		t.Errorf("LastStatus = %q, want failed", task.LastStatus)
	}
	if task.LastError != "boom" {
		t.Errorf("LastError = %q, want boom", task.LastError)
	}
	if task.FailCount != 1 {
		t.Errorf("FailCount = %d, want 1", task.FailCount)
	}
}

func TestRunTask_RetryOnFail(t *testing.T) {
	s := New("UTC")
	s.ctx, s.cancel = context.WithCancel(context.Background())
	defer s.cancel()

	task := &Task{
		ID:          "t",
		Name:        "t",
		Schedule:    "@hourly",
		RetryOnFail: true,
		RetryDelay:  5 * time.Minute,
		Func:        func(context.Context) error { return errors.New("fail") },
	}
	before := time.Now()
	s.runTask(task, false)

	if task.NextRun.Sub(before) > 6*time.Minute || task.NextRun.Sub(before) < 4*time.Minute {
		t.Errorf("NextRun not scheduled via retry delay: %v", task.NextRun)
	}
}

func TestStartStop(t *testing.T) {
	s := New("UTC")
	s.Start()
	if !s.IsRunning() {
		t.Error("expected scheduler running after Start")
	}
	// starting again should be a no-op, not block or panic
	s.Start()
	s.Stop()
	if s.IsRunning() {
		t.Error("expected scheduler stopped after Stop")
	}
	// stopping again should be a no-op
	s.Stop()
}

func TestCalculateNextRun_Every(t *testing.T) {
	s := New("UTC")
	from := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)
	next, err := s.calculateNextRun("@every 5m", from)
	if err != nil {
		t.Fatalf("calculateNextRun: %v", err)
	}
	want := from.Add(5 * time.Minute)
	if !next.Equal(want) {
		t.Errorf("next = %v, want %v", next, want)
	}
}

func TestCalculateNextRun_EveryInvalidDuration(t *testing.T) {
	s := New("UTC")
	if _, err := s.calculateNextRun("@every notaduration", time.Now()); err == nil {
		t.Error("expected error for invalid duration")
	}
}

func TestCalculateNextRun_Hourly(t *testing.T) {
	s := New("UTC")
	from := time.Date(2024, 1, 1, 12, 30, 0, 0, time.UTC)
	next, err := s.calculateNextRun("@hourly", from)
	if err != nil {
		t.Fatalf("calculateNextRun: %v", err)
	}
	want := time.Date(2024, 1, 1, 13, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Errorf("next = %v, want %v", next, want)
	}
}

func TestCalculateNextRun_Daily(t *testing.T) {
	s := New("UTC")
	from := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)
	next, err := s.calculateNextRun("@daily", from)
	if err != nil {
		t.Fatalf("calculateNextRun: %v", err)
	}
	want := time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Errorf("next = %v, want %v", next, want)
	}
}

func TestCalculateNextRun_Weekly(t *testing.T) {
	s := New("UTC")
	// 2024-01-01 is a Monday.
	from := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)
	next, err := s.calculateNextRun("@weekly", from)
	if err != nil {
		t.Fatalf("calculateNextRun: %v", err)
	}
	if next.Weekday() != time.Sunday {
		t.Errorf("expected next Sunday, got %v", next.Weekday())
	}
	if !next.After(from) {
		t.Error("expected next weekly run to be after from")
	}
}

func TestCalculateNextRun_Monthly(t *testing.T) {
	s := New("UTC")
	from := time.Date(2024, 1, 15, 12, 0, 0, 0, time.UTC)
	next, err := s.calculateNextRun("@monthly", from)
	if err != nil {
		t.Fatalf("calculateNextRun: %v", err)
	}
	want := time.Date(2024, 2, 1, 0, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Errorf("next = %v, want %v", next, want)
	}
}

func TestCalculateNextRun_CronExpression(t *testing.T) {
	s := New("UTC")
	from := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)
	// Every day at 15:30
	next, err := s.calculateNextRun("30 15 * * *", from)
	if err != nil {
		t.Fatalf("calculateNextRun: %v", err)
	}
	want := time.Date(2024, 1, 1, 15, 30, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Errorf("next = %v, want %v", next, want)
	}
}

func TestParseDuration(t *testing.T) {
	cases := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{"5s", 5 * time.Second, false},
		{"5m", 5 * time.Minute, false},
		{"5h", 5 * time.Hour, false},
		{"2d", 48 * time.Hour, false},
		{"5x", 0, true},
		{"x", 0, true},
		{"", 0, true},
	}
	for _, c := range cases {
		got, err := parseDuration(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("parseDuration(%q) expected error", c.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseDuration(%q): %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("parseDuration(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestParseCronExpression_WrongFieldCount(t *testing.T) {
	if _, err := parseCronExpression("* * *", time.Now(), time.UTC); err == nil {
		t.Error("expected error for wrong field count")
	}
}

func TestParseCronExpression_InvalidField(t *testing.T) {
	cases := []string{
		"xx * * * *",
		"* xx * * *",
		"* * xx * *",
		"* * * xx *",
		"* * * * xx",
	}
	for _, expr := range cases {
		if _, err := parseCronExpression(expr, time.Now(), time.UTC); err == nil {
			t.Errorf("expected error for invalid cron %q", expr)
		}
	}
}

func TestParseCronField(t *testing.T) {
	all, err := parseCronField("*", 0, 3)
	if err != nil || len(all) != 4 {
		t.Errorf("parseCronField(*) = %v, %v", all, err)
	}

	step, err := parseCronField("*/2", 0, 6)
	if err != nil {
		t.Fatalf("parseCronField(*/2): %v", err)
	}
	wantStep := []int{0, 2, 4, 6}
	if len(step) != len(wantStep) {
		t.Fatalf("parseCronField(*/2) = %v, want %v", step, wantStep)
	}
	for i := range wantStep {
		if step[i] != wantStep[i] {
			t.Errorf("parseCronField(*/2)[%d] = %d, want %d", i, step[i], wantStep[i])
		}
	}

	rng, err := parseCronField("1-3", 0, 10)
	if err != nil || len(rng) != 3 {
		t.Errorf("parseCronField(1-3) = %v, %v", rng, err)
	}

	list, err := parseCronField("1,3,5", 0, 10)
	if err != nil || len(list) != 3 {
		t.Errorf("parseCronField(1,3,5) = %v, %v", list, err)
	}

	single, err := parseCronField("7", 0, 10)
	if err != nil || len(single) != 1 || single[0] != 7 {
		t.Errorf("parseCronField(7) = %v, %v", single, err)
	}

	if _, err := parseCronField("*/bad", 0, 10); err == nil {
		t.Error("expected error for */bad")
	}
	if _, err := parseCronField("1-2-3", 0, 10); err == nil {
		t.Error("expected error for malformed range")
	}
	if _, err := parseCronField("a-3", 0, 10); err == nil {
		t.Error("expected error for non-numeric range start")
	}
	if _, err := parseCronField("1-b", 0, 10); err == nil {
		t.Error("expected error for non-numeric range end")
	}
	if _, err := parseCronField("notanumber", 0, 10); err == nil {
		t.Error("expected error for non-numeric field")
	}
}

func TestMatches(t *testing.T) {
	if !matches(5, []int{1, 5, 9}) {
		t.Error("expected match")
	}
	if matches(6, []int{1, 5, 9}) {
		t.Error("expected no match")
	}
}

func TestGetTasks(t *testing.T) {
	s := New("UTC")
	s.AddTask("a", "@daily", true, func(context.Context) error { return nil })
	s.AddTask("b", "@daily", true, func(context.Context) error { return nil })

	tasks := s.GetTasks()
	if len(tasks) != 2 {
		t.Errorf("GetTasks length = %d, want 2", len(tasks))
	}
}

func TestCheckCatchUp_RunsMissedTasks(t *testing.T) {
	s := New("UTC")
	s.ctx, s.cancel = context.WithCancel(context.Background())
	defer s.cancel()

	ran := make(chan struct{}, 1)
	s.AddTask("t", "@hourly", true, func(context.Context) error {
		ran <- struct{}{}
		return nil
	})
	// Force the task to look overdue but within the catch-up window.
	task, _ := s.GetTask("t")
	_ = task
	s.mu.Lock()
	s.tasks["t"].NextRun = time.Now().In(s.timezone).Add(-time.Minute)
	s.mu.Unlock()

	s.checkCatchUp()

	select {
	case <-ran:
	case <-time.After(2 * time.Second):
		t.Fatal("expected catch-up task to run")
	}
}
