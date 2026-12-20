//go:build !windows
// +build !windows

// Package updater implements self-update functionality.
// This file contains Unix-specific implementations.
package updater

import (
	"fmt"
	"os"
	"syscall"
)

// UpdateRollbackError reports a manual update that entered rollback.
type UpdateRollbackError struct {
	PreviousVersion  string
	AttemptedVersion string
	FailureStage     string
	Reason           string
	RollbackFailed   bool
}

func (e *UpdateRollbackError) Error() string {
	if e == nil {
		return "server update rollback failed"
	}
	return e.Reason
}

// PrepareWindowsUpdateStartup is a no-op on Unix platforms.
func PrepareWindowsUpdateStartup(string, string, string, string, bool) (bool, error) {
	return false, nil
}

// MarkWindowsUpdateReady is a no-op on Unix platforms.
func MarkWindowsUpdateReady(string, string) error { return nil }

// ReadWindowsRollbackNotification is a no-op on Unix platforms.
func ReadWindowsRollbackNotification(string) (map[string]string, bool, error) {
	return nil, false, nil
}

// AcknowledgeWindowsRollbackNotification is a no-op on Unix platforms.
func AcknowledgeWindowsRollbackNotification(string, string) error { return nil }

// WindowsUpdateIsPending always returns false on Unix platforms.
func WindowsUpdateIsPending(string) (bool, error) { return false, nil }

// ReplaceBinary replaces the running binary (Unix).
// On Unix, we can replace a running binary - the old binary stays in memory
// until the process exits, then the new one takes over on next start.
func ReplaceBinary(currentPath, newBinaryPath string) error {
	// Get current binary permissions
	info, err := os.Stat(currentPath)
	if err != nil {
		return fmt.Errorf("failed to stat current binary: %w", err)
	}

	// Atomic rename: new binary replaces current
	// This works because Unix allows renaming over a running executable
	if err := os.Rename(newBinaryPath, currentPath); err != nil {
		return fmt.Errorf("failed to replace binary: %w", err)
	}

	// Restore permissions
	if err := os.Chmod(currentPath, info.Mode()); err != nil {
		return fmt.Errorf("failed to restore permissions: %w", err)
	}

	return nil
}

// RestartSelf re-executes the current process (Unix).
func RestartSelf() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}

	// syscall.Exec replaces the current process
	return syscall.Exec(exe, os.Args, os.Environ())
}

// RestartServer re-executes the server entry point without the one-shot
// maintenance command that requested the restart.
func RestartServer() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(exe, append([]string{exe}, serverRestartArgs(os.Args[1:])...), os.Environ())
}
