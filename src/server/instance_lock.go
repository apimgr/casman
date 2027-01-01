package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/gofrs/flock"
)

var ErrInstanceAlreadyRunning = errors.New("another server instance is running")

type InstanceLock struct {
	lock      *flock.Flock
	exclusive bool
}

func AcquireInstanceLock(configDir string) (*InstanceLock, error) {
	if strings.TrimSpace(configDir) == "" {
		return nil, fmt.Errorf("configuration directory is required for the instance lock")
	}
	if err := makeInstanceConfigDirectory(configDir); err != nil {
		return nil, fmt.Errorf("create configuration directory for instance lock: %w", err)
	}
	lockPath := filepath.Join(configDir, "instance.lock")
	lock := flock.New(lockPath)
	if err := lock.RLock(); err != nil {
		return nil, fmt.Errorf("acquire shared instance lock: %w", err)
	}
	if err := os.Chmod(lockPath, 0o600); err != nil {
		_ = lock.Unlock()
		return nil, fmt.Errorf("secure instance lock: %w", err)
	}
	return &InstanceLock{lock: lock}, nil
}

func makeInstanceConfigDirectory(path string) error {
	path = filepath.Clean(path)
	missing := make([]string, 0)
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err == nil {
			if !info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
				return fmt.Errorf("configuration path %s is not a directory", current)
			}
			break
		}
		if !os.IsNotExist(err) {
			return err
		}
		missing = append(missing, current)
		parent := filepath.Dir(current)
		if parent == current {
			return fmt.Errorf("configuration path %s has no existing parent", path)
		}
	}
	for index := len(missing) - 1; index >= 0; index-- {
		mode := os.FileMode(0o755)
		if missing[index] == path {
			mode = 0o700
		}
		if err := os.Mkdir(missing[index], mode); err != nil && !os.IsExist(err) {
			return err
		}
		if err := os.Chmod(missing[index], mode); err != nil {
			return err
		}
	}
	return nil
}

func (l *InstanceLock) TryUpgrade() error {
	if l == nil || l.lock == nil {
		return fmt.Errorf("instance lock is unavailable")
	}
	if l.exclusive {
		return nil
	}
	if err := l.lock.Unlock(); err != nil {
		return fmt.Errorf("release shared instance lock: %w", err)
	}
	acquired, err := l.lock.TryLock()
	if err != nil {
		return fmt.Errorf("acquire exclusive instance lock: %w", err)
	}
	if !acquired {
		return ErrInstanceAlreadyRunning
	}
	l.exclusive = true
	return nil
}

func (l *InstanceLock) Close() error {
	if l == nil || l.lock == nil {
		return nil
	}
	err := l.lock.Unlock()
	l.lock = nil
	return err
}
