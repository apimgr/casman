// Package pidfile manages the server's own process ID file.
package pidfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Acquire removes a stale PID file or reports an already-running process, then
// creates a PID file for the current process. The returned function removes
// only the file that still contains this process's PID.
func Acquire(path string) (func(), error) {
	if path == "" {
		return func() {}, nil
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("PID file path must be absolute: %q", path)
	}
	mode := os.FileMode(0o600)
	dirMode := os.FileMode(0o700)
	if os.Geteuid() == 0 {
		mode = 0o644
		dirMode = 0o755
	}
	pidDir := filepath.Dir(path)
	_, statErr := os.Lstat(pidDir)
	pidDirCreated := errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !pidDirCreated {
		return nil, fmt.Errorf("inspect PID directory: %w", statErr)
	}
	if err := os.MkdirAll(pidDir, dirMode); err != nil {
		return nil, fmt.Errorf("create PID directory: %w", err)
	}
	if pidDirCreated {
		if err := os.Chmod(pidDir, dirMode); err != nil {
			return nil, fmt.Errorf("set PID directory permissions: %w", err)
		}
	}

	for attempt := 0; attempt < 3; attempt++ {
		if err := removeStale(path); err != nil {
			return nil, err
		}
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("create PID file: %w", err)
		}
		pid := os.Getpid()
		if _, err := fmt.Fprintf(file, "%d\n", pid); err != nil {
			_ = file.Close()
			_ = os.Remove(path)
			return nil, fmt.Errorf("write PID file: %w", err)
		}
		if err := file.Chmod(mode); err != nil {
			_ = file.Close()
			_ = os.Remove(path)
			return nil, fmt.Errorf("set PID file permissions: %w", err)
		}
		if err := file.Close(); err != nil {
			_ = os.Remove(path)
			return nil, fmt.Errorf("close PID file: %w", err)
		}
		return func() {
			data, err := os.ReadFile(path)
			if err == nil && strings.TrimSpace(string(data)) == strconv.Itoa(pid) {
				_ = os.Remove(path)
			}
		}, nil
	}
	return nil, fmt.Errorf("could not acquire PID file %q after concurrent changes", path)
}

// ProcessAlive reports whether pid identifies a live casman process.
func ProcessAlive(pid int) bool {
	return pid > 0 && processExists(pid)
}

func removeStale(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect PID file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular PID file %q", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read PID file: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove invalid PID file: %w", err)
		}
		return nil
	}
	if processExists(pid) {
		return fmt.Errorf("already running (PID %d)", pid)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale PID file: %w", err)
	}
	return nil
}
