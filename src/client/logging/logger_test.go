package logging

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLoggerWritesPlainTextWithPrivatePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "cli.log")
	logger, err := New(path, "debug", "weekly,50MB", "none")
	if err != nil {
		t.Fatal(err)
	}
	logger.Info("command started", "command", "search")
	logger.Debug("request sent", "server", "https://example.test")
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "command started") || !strings.Contains(string(content), "request sent") || strings.Contains(string(content), "\033[") {
		t.Fatalf("log content is incomplete or not plain text: %q", content)
	}
	fileInfo, err := os.Stat(path)
	if err != nil || runtime.GOOS != "windows" && fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("log file permissions = %v, %v; want 0600", fileInfo, err)
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil || runtime.GOOS != "windows" && dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("log directory permissions = %v, %v; want 0700", dirInfo, err)
	}
}

func TestLoggerRotatesAndRetainsConfiguredFileCount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.log")
	logger, err := New(path, "info", "80B", "2")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		logger.Info(strings.Repeat("x", 100))
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	archives := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "cli.log.rotated.") {
			archives++
		}
	}
	if archives != 2 {
		t.Fatalf("retained archive count = %d, want 2", archives)
	}
}

func TestLoggerDefaultRetentionDeletesRotatedLogs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.log")
	logger, err := New(path, "info", "80B", "none")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		logger.Info(strings.Repeat("x", 100))
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "cli.log.rotated.") {
			t.Fatalf("default retention kept archive %q", entry.Name())
		}
	}
}

func TestRotationPolicyUsesCalendarBoundaries(t *testing.T) {
	for _, test := range []struct {
		name   string
		period string
		opened time.Time
		now    time.Time
	}{
		{"daily", "daily", time.Date(2026, 1, 4, 23, 59, 0, 0, time.UTC), time.Date(2026, 1, 5, 0, 1, 0, 0, time.UTC)},
		{"weekly", "weekly", time.Date(2026, 1, 4, 23, 59, 0, 0, time.UTC), time.Date(2026, 1, 5, 0, 1, 0, 0, time.UTC)},
		{"monthly", "monthly", time.Date(2026, 1, 31, 23, 59, 0, 0, time.UTC), time.Date(2026, 2, 1, 0, 1, 0, 0, time.UTC)},
		{"yearly", "yearly", time.Date(2025, 12, 31, 23, 59, 0, 0, time.UTC), time.Date(2026, 1, 1, 0, 1, 0, 0, time.UTC)},
	} {
		t.Run(test.name, func(t *testing.T) {
			writer := rotatingWriter{policy: rotationPolicy{period: test.period}, lastRotation: test.opened}
			if !writer.rotationDue(test.now, 0) {
				t.Fatalf("%s policy did not rotate at calendar boundary", test.period)
			}
			if writer.rotationDue(test.opened.Add(time.Second), 0) {
				t.Fatalf("%s policy rotated within the same period", test.period)
			}
		})
	}
}

func TestLoggerAgeRetentionRemovesOnlyExpiredArchives(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "cli.log")
	oldArchive := path + ".rotated.20200101T000000.000000000"
	newArchive := path + ".rotated.20261220T000000.000000000"
	for _, archive := range []string{oldArchive, newArchive} {
		if err := os.WriteFile(archive, []byte("archive"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	if err := os.Chtimes(oldArchive, now.AddDate(0, 0, -2), now.AddDate(0, 0, -2)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(newArchive, now.Add(-12*time.Hour), now.Add(-12*time.Hour)); err != nil {
		t.Fatal(err)
	}
	writer := rotatingWriter{path: path, retention: retentionPolicy{mode: "age", quantity: 1, unit: 'd'}}
	if err := writer.pruneArchives(now); err != nil {
		t.Fatalf("pruneArchives() error = %v", err)
	}
	if _, err := os.Stat(oldArchive); !os.IsNotExist(err) {
		t.Fatalf("expired archive remains: %v", err)
	}
	if _, err := os.Stat(newArchive); err != nil {
		t.Fatalf("recent archive was removed: %v", err)
	}
}

func TestValidateRotationSettings(t *testing.T) {
	for _, test := range []struct {
		rotate string
		keep   string
		valid  bool
	}{
		{"weekly,50MB", "none", true},
		{"monthly", "4w", true},
		{"10MB", "forever", true},
		{"weekly,daily", "none", false},
		{"", "none", false},
		{"weekly", "2x", false},
	} {
		err := Validate(test.rotate, test.keep)
		if (err == nil) != test.valid {
			t.Errorf("Validate(%q, %q) error = %v; valid = %v", test.rotate, test.keep, err, test.valid)
		}
	}
}

func TestLoggerRejectsSymlinkLogPath(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.log")
	link := filepath.Join(dir, "cli.log")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := New(link, "warn", "weekly,50MB", "none"); err == nil {
		t.Fatal("logger accepted a symlink path")
	}
	content, err := os.ReadFile(target)
	if err != nil || string(content) != "keep" {
		t.Fatalf("symlink target changed: %q, %v", content, err)
	}
}
