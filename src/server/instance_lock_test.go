package server

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestInstanceLockAllowsSharedStartsAndRejectsExclusiveReset(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "config")
	first, err := AcquireInstanceLock(configDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Close() }()
	second, err := AcquireInstanceLock(configDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	if err := first.TryUpgrade(); !errors.Is(err, ErrInstanceAlreadyRunning) {
		t.Fatalf("exclusive upgrade error = %v, want another-instance error", err)
	}
	info, err := os.Stat(filepath.Join(configDir, "instance.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("instance lock mode = %o, want 600", info.Mode().Perm())
	}
}

func TestInstanceLockCanUpgradeWithoutCompetingStart(t *testing.T) {
	instanceLock, err := AcquireInstanceLock(filepath.Join(t.TempDir(), "config"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = instanceLock.Close() }()
	if err := instanceLock.TryUpgrade(); err != nil {
		t.Fatalf("upgrade sole shared lock: %v", err)
	}
	if err := instanceLock.TryUpgrade(); err != nil {
		t.Fatalf("repeat exclusive upgrade: %v", err)
	}
}
