// Package logging provides the CLI's private plain-text rotating log.
package logging

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/casman/src/client/permissions"
)

type rotationPolicy struct {
	period   string
	maxBytes int64
}

type retentionPolicy struct {
	mode     string
	quantity int
	unit     byte
}

type rotatingWriter struct {
	path         string
	markerPath   string
	policy       rotationPolicy
	retention    retentionPolicy
	lastRotation time.Time
	file         *os.File
	mu           sync.Mutex
}

// Logger writes structured plain-text records to a private rotating file.
type Logger struct {
	logger *slog.Logger
	writer *rotatingWriter
}

// Validate checks the CLI log rotation and retention settings.
func Validate(rotate, keep string) error {
	if _, err := parseRotation(rotate); err != nil {
		return fmt.Errorf("logging.rotate: %w", err)
	}
	if _, err := parseRetention(keep); err != nil {
		return fmt.Errorf("logging.retention: %w", err)
	}
	return nil
}

// New creates a logger and secures its directory and file for the current user.
func New(path, level, rotate, keep string) (*Logger, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("log file path is empty")
	}
	policy, err := parseRotation(rotate)
	if err != nil {
		return nil, fmt.Errorf("logging.rotate: %w", err)
	}
	retention, err := parseRetention(keep)
	if err != nil {
		return nil, fmt.Errorf("logging.retention: %w", err)
	}
	var slogLevel slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		slogLevel = slog.LevelDebug
	case "info":
		slogLevel = slog.LevelInfo
	case "warn", "warning", "":
		slogLevel = slog.LevelWarn
	case "error":
		slogLevel = slog.LevelError
	default:
		return nil, fmt.Errorf("unsupported log level %q", level)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}
	directoryInfo, err := os.Lstat(filepath.Dir(path))
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		if err == nil {
			err = errors.New("path is not a real directory")
		}
		return nil, fmt.Errorf("inspect log directory: %w", err)
	}
	if err := permissions.VerifyOwner(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("verify log directory owner: %w", err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("secure log directory: %w", err)
	}
	w := &rotatingWriter{
		path:       path,
		markerPath: path + ".rotation",
		policy:     policy,
		retention:  retention,
	}
	if err := w.open(); err != nil {
		return nil, err
	}
	if err := w.initializeRotation(); err != nil {
		_ = w.file.Close()
		return nil, err
	}
	if w.rotationDue(time.Now(), 0) {
		if err := w.rotate(time.Now()); err != nil {
			_ = w.file.Close()
			return nil, err
		}
	}
	return &Logger{logger: slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slogLevel})), writer: w}, nil
}

func parseRotation(value string) (rotationPolicy, error) {
	var policy rotationPolicy
	parts := strings.Split(strings.ToLower(strings.TrimSpace(value)), ",")
	if len(parts) == 0 || len(parts) > 2 {
		return policy, errors.New("must be a schedule, size, or schedule and size")
	}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		switch part {
		case "daily", "weekly", "monthly", "yearly":
			if policy.period != "" {
				return rotationPolicy{}, errors.New("must include at most one schedule")
			}
			policy.period = part
		default:
			size, err := parseSize(part)
			if err != nil || policy.maxBytes != 0 {
				return rotationPolicy{}, errors.New("size must be a positive byte count with an optional KB, MB, or GB suffix")
			}
			policy.maxBytes = size
		}
	}
	if policy.period == "" && policy.maxBytes == 0 {
		return rotationPolicy{}, errors.New("must include a schedule or size limit")
	}
	return policy, nil
}

func parseSize(value string) (int64, error) {
	value = strings.TrimSpace(strings.ToUpper(value))
	multiplier := int64(1)
	for _, suffix := range []struct {
		name  string
		value int64
	}{{"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(value, suffix.name) {
			value = strings.TrimSpace(strings.TrimSuffix(value, suffix.name))
			multiplier = suffix.value
			break
		}
	}
	number, err := strconv.ParseInt(value, 10, 64)
	if err != nil || number <= 0 || number > int64(^uint64(0)>>1)/multiplier {
		return 0, errors.New("invalid size")
	}
	return number * multiplier, nil
}

func parseRetention(value string) (retentionPolicy, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "none" || value == "forever" {
		return retentionPolicy{mode: value}, nil
	}
	if value == "" {
		return retentionPolicy{}, errors.New("must be none, a count, an age, or forever")
	}
	var unit byte
	last := value[len(value)-1]
	if last < '0' || last > '9' {
		switch last {
		case 'd', 'w', 'm':
			unit = last
		default:
			return retentionPolicy{}, errors.New("age suffix must be d, w, or m")
		}
		value = value[:len(value)-1]
	}
	quantity, err := strconv.Atoi(value)
	if err != nil || quantity < 0 {
		return retentionPolicy{}, errors.New("must be none, a non-negative count, an age, or forever")
	}
	if unit != 0 {
		return retentionPolicy{mode: "age", quantity: quantity, unit: unit}, nil
	}
	return retentionPolicy{mode: "count", quantity: quantity}, nil
}

func (w *rotatingWriter) open() error {
	info, err := os.Lstat(w.path)
	if err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return errors.New("log file must be a regular non-symlink file")
	}
	if err == nil {
		if err := permissions.VerifyOwner(w.path); err != nil {
			return fmt.Errorf("verify log file owner: %w", err)
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect log file: %w", err)
	}
	file, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open log file: %w", err)
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return fmt.Errorf("secure log file: %w", err)
	}
	w.file = file
	return nil
}

func (w *rotatingWriter) initializeRotation() error {
	if info, err := os.Lstat(w.markerPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("log rotation marker must be a regular non-symlink file")
		}
		if err := permissions.VerifyOwner(w.markerPath); err != nil {
			return fmt.Errorf("verify log rotation marker owner: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect log rotation marker: %w", err)
	}
	data, err := os.ReadFile(w.markerPath)
	if err == nil {
		parsed, parseErr := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(data)))
		if parseErr != nil {
			return fmt.Errorf("parse log rotation marker: %w", parseErr)
		}
		w.lastRotation = parsed
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read log rotation marker: %w", err)
	} else if info, statErr := w.file.Stat(); statErr == nil && info.Size() > 0 {
		w.lastRotation = info.ModTime()
	} else {
		w.lastRotation = time.Now()
	}
	return w.writeRotationMarker(w.lastRotation)
}

func (w *rotatingWriter) writeRotationMarker(at time.Time) error {
	if info, err := os.Lstat(w.markerPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("log rotation marker must be a regular non-symlink file")
		}
		if err := permissions.VerifyOwner(w.markerPath); err != nil {
			return fmt.Errorf("verify log rotation marker owner: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect log rotation marker: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(w.markerPath), filepath.Base(w.markerPath)+".tmp-*")
	if err != nil {
		return fmt.Errorf("write log rotation marker: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.WriteString(at.UTC().Format(time.RFC3339Nano) + "\n"); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write log rotation marker: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("secure log rotation marker: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sync log rotation marker: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close log rotation marker: %w", err)
	}
	if err := replaceRotationMarker(tmpPath, w.markerPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("replace log rotation marker: %w", err)
	}
	return nil
}

func (w *rotatingWriter) rotationDue(now time.Time, size int64) bool {
	if w.policy.maxBytes > 0 && size >= w.policy.maxBytes {
		return true
	}
	opened := w.lastRotation.UTC()
	now = now.UTC()
	switch w.policy.period {
	case "daily":
		return opened.Year() != now.Year() || opened.YearDay() != now.YearDay()
	case "weekly":
		return startOfWeek(opened) != startOfWeek(now)
	case "monthly":
		return opened.Year() != now.Year() || opened.Month() != now.Month()
	case "yearly":
		return opened.Year() != now.Year()
	default:
		return false
	}
}

func startOfWeek(value time.Time) time.Time {
	value = time.Date(value.Year(), value.Month(), value.Day(), 0, 0, 0, 0, time.UTC)
	daysSinceMonday := (int(value.Weekday()) + 6) % 7
	return value.AddDate(0, 0, -daysSinceMonday)
}

func (w *rotatingWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	info, err := w.file.Stat()
	if err != nil {
		return 0, err
	}
	if w.rotationDue(time.Now(), info.Size()+int64(len(data))) {
		if err := w.rotate(time.Now()); err != nil {
			return 0, err
		}
	}
	return w.file.Write(data)
}

func (w *rotatingWriter) rotate(now time.Time) error {
	if err := w.file.Close(); err != nil {
		return err
	}
	if w.retention.mode == "none" || w.retention.mode == "count" && w.retention.quantity == 0 || w.retention.mode == "age" && w.retention.quantity == 0 {
		if err := os.Truncate(w.path, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else if _, err := os.Stat(w.path); err == nil {
		archive := fmt.Sprintf("%s.rotated.%s", w.path, now.UTC().Format("20060102T150405.000000000"))
		if err := os.Rename(w.path, archive); err != nil {
			_ = w.open()
			return err
		}
	}
	if err := w.open(); err != nil {
		return err
	}
	w.lastRotation = now
	if err := w.writeRotationMarker(now); err != nil {
		return err
	}
	return w.pruneArchives(now)
}

func (w *rotatingWriter) pruneArchives(now time.Time) error {
	entries, err := os.ReadDir(filepath.Dir(w.path))
	if err != nil {
		return err
	}
	archivePrefix := filepath.Base(w.path) + ".rotated."
	archives := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), archivePrefix) {
			continue
		}
		path := filepath.Join(filepath.Dir(w.path), entry.Name())
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || permissions.VerifyOwner(path) != nil {
			continue
		}
		archives = append(archives, path)
	}
	sort.Slice(archives, func(i, j int) bool {
		left, leftErr := os.Stat(archives[i])
		right, rightErr := os.Stat(archives[j])
		return leftErr == nil && rightErr == nil && left.ModTime().After(right.ModTime())
	})
	for index, path := range archives {
		remove := false
		switch w.retention.mode {
		case "none":
			remove = true
		case "count":
			remove = index >= w.retention.quantity
		case "age":
			info, statErr := os.Stat(path)
			if statErr == nil {
				cutoff := now
				switch w.retention.unit {
				case 'd':
					cutoff = now.AddDate(0, 0, -w.retention.quantity)
				case 'w':
					cutoff = now.AddDate(0, 0, -7*w.retention.quantity)
				case 'm':
					cutoff = now.AddDate(0, -w.retention.quantity, 0)
				}
				remove = info.ModTime().Before(cutoff)
			}
		}
		if remove {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove expired log archive: %w", err)
			}
		}
	}
	return nil
}

// Debug writes a debug-level diagnostic.
func (l *Logger) Debug(message string, args ...any) { l.logger.Debug(message, args...) }

// Info writes an info-level event.
func (l *Logger) Info(message string, args ...any) { l.logger.Info(message, args...) }

// Warn writes a warning event.
func (l *Logger) Warn(message string, args ...any) { l.logger.Warn(message, args...) }

// Error writes an error event.
func (l *Logger) Error(message string, args ...any) { l.logger.Error(message, args...) }

// Close flushes and closes the log file.
func (l *Logger) Close() error { return l.writer.file.Close() }
