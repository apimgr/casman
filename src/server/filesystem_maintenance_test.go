package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/backup"
	"github.com/apimgr/casman/src/config"
	serverlogging "github.com/apimgr/casman/src/server/logging"
	"github.com/shirou/gopsutil/v4/disk"
)

func filesystemTestPaths(t *testing.T, root string) config.PathConfig {
	t.Helper()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	logDir := filepath.Join(root, "logs")
	backupDir := filepath.Join(root, "backups")
	dbDir := filepath.Join(dataDir, "db")
	for _, directory := range []string{configDir, dataDir, logDir, backupDir, filepath.Join(configDir, "ssl"), filepath.Join(configDir, "security"), dbDir} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	configFile := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configFile, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.PathConfig{
		ConfigDir: configDir, DataDir: dataDir,
		DatabaseDir: dbDir, LogDir: logDir, BackupDir: backupDir,
	}
}

func TestFilesystemMaintenanceDetectsAndRecoversWriteFailure(t *testing.T) {
	root := t.TempDir()
	configPaths := filesystemTestPaths(t, root)
	blockedDataDir := filepath.Join(root, "blocked-data")
	if err := os.WriteFile(blockedDataDir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	configPaths.DataDir = blockedDataDir
	maintenance := newFilesystemMaintenance(configPaths, "1s", 2, config.MaintenanceCleanupConfig{DiskThreshold: 90, LogRetentionDays: 7})
	if err := maintenance.probe(); err == nil {
		t.Fatal("probe succeeded with an unwritable required directory")
	}
	if !maintenance.degraded() || maintenance.reasonCode() != "filesystem_write" {
		t.Fatalf("write failure state: degraded=%t reason=%q", maintenance.degraded(), maintenance.reasonCode())
	}
	health := maintenance.healthInfo()
	if health == nil || health.Reason != "filesystem_write" || !health.SelfHealing.Enabled {
		t.Fatalf("health details did not expose filesystem recovery: %#v", health)
	}
	if localized := maintenance.healthInfo("es"); localized == nil || !strings.Contains(localized.Message, "No se pudo escribir en un directorio necesario del servidor") {
		t.Fatalf("Spanish filesystem write message = %#v", localized)
	}
	if err := os.Remove(blockedDataDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(blockedDataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := maintenance.probe(); err != nil {
		t.Fatalf("probe after restoring directory: %v", err)
	}
	if maintenance.degraded() || maintenance.reasonCode() != "" || maintenance.healthInfo() != nil {
		t.Fatal("successful filesystem probe did not clear maintenance")
	}
}

func TestFilesystemMaintenanceCreatesOptionalStorageDirectories(t *testing.T) {
	root := t.TempDir()
	paths := filesystemTestPaths(t, root)
	for _, directory := range []string{filepath.Join(paths.ConfigDir, "ssl"), filepath.Join(paths.ConfigDir, "security")} {
		if err := os.Remove(directory); err != nil {
			t.Fatal(err)
		}
	}
	maintenance := newFilesystemMaintenance(paths, "1s", 2, config.MaintenanceCleanupConfig{DiskThreshold: 90, LogRetentionDays: 7})
	if err := maintenance.probe(); err != nil {
		t.Fatalf("probe recreated optional storage directories: %v", err)
	}
	for _, directory := range []string{filepath.Join(paths.ConfigDir, "ssl"), filepath.Join(paths.ConfigDir, "security")} {
		info, err := os.Stat(directory)
		if err != nil || !info.IsDir() {
			t.Fatalf("required storage directory %q was not initialized: info=%v err=%v", directory, info, err)
		}
	}
}

func TestFilesystemMaintenanceReadFailureAndRetryExhaustion(t *testing.T) {
	root := t.TempDir()
	configPaths := filesystemTestPaths(t, root)
	serverConfig := filepath.Join(configPaths.ConfigDir, "server.yml")
	if err := os.Remove(serverConfig); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(serverConfig, 0o700); err != nil {
		t.Fatal(err)
	}
	maintenance := newFilesystemMaintenance(configPaths, time.Hour.String(), 2, config.MaintenanceCleanupConfig{DiskThreshold: 90, LogRetentionDays: 7})
	for attempt := 0; attempt < 2; attempt++ {
		if err := maintenance.probe(); err == nil {
			t.Fatal("probe succeeded while required config path was a directory")
		}
	}
	health := maintenance.healthInfo()
	if health == nil || health.Reason != "filesystem_read" || health.SelfHealing.Enabled || !health.SelfHealing.Exhausted || health.SelfHealing.Attempts != 2 || health.SelfHealing.NextAttempt != nil {
		t.Fatalf("exhausted filesystem recovery state = %#v", health)
	}
	if localized := maintenance.healthInfo("es"); localized == nil || !strings.Contains(localized.Message, "No se pudo leer un archivo necesario del servidor") || !strings.Contains(localized.Message, "Se agotaron los reintentos automáticos") {
		t.Fatalf("Spanish filesystem maintenance message = %#v", localized)
	}
}

func TestFilesystemMaintenancePolicyReloadPreservesAttempts(t *testing.T) {
	maintenance := newFilesystemMaintenance(config.PathConfig{}, "1s", 3, config.MaintenanceCleanupConfig{DiskThreshold: 90, LogRetentionDays: 7})
	notifications := 0
	maintenance.setExhaustionObserver(func(attempts int, reason string) {
		if attempts != 1 || reason != "filesystem_write" {
			t.Errorf("exhaustion callback = (%d, %q)", attempts, reason)
		}
		notifications++
	})
	maintenance.fail("filesystem_write", true)
	if err := maintenance.updatePolicy("2s", 1, config.MaintenanceCleanupConfig{DiskThreshold: 80, LogRetentionDays: 7}); err != nil {
		t.Fatalf("update maintenance policy: %v", err)
	}
	state := maintenance.healthInfo()
	if state == nil || state.SelfHealing.Attempts != 1 || !state.SelfHealing.Exhausted || state.SelfHealing.NextAttempt != nil || notifications != 1 {
		t.Fatalf("updated maintenance policy state = %#v", state)
	}
	maintenance.fail("filesystem_write", true)
	if notifications != 1 {
		t.Fatalf("exhaustion callback repeated: %d", notifications)
	}
	if err := maintenance.updatePolicy("0s", 0, config.MaintenanceCleanupConfig{DiskThreshold: 90, LogRetentionDays: 7}); err == nil {
		t.Fatal("accepted a non-positive retry interval")
	}
	if err := maintenance.updatePolicy("1s", -1, config.MaintenanceCleanupConfig{DiskThreshold: 90, LogRetentionDays: 7}); err == nil {
		t.Fatal("accepted a negative retry limit")
	}
	if err := maintenance.updatePolicy("1s", 1, config.MaintenanceCleanupConfig{DiskThreshold: 101, LogRetentionDays: 7}); err == nil {
		t.Fatal("accepted an invalid disk pressure threshold")
	}
}

func TestDiskPressureCleanupHonorsThresholdAndCooldown(t *testing.T) {
	root := t.TempDir()
	paths := filesystemTestPaths(t, root)
	maintenance := newFilesystemMaintenance(paths, time.Hour.String(), 0, config.MaintenanceCleanupConfig{DiskThreshold: 90, LogRetentionDays: 7})
	maintenance.partitionStats = func() ([]disk.PartitionStat, error) {
		return []disk.PartitionStat{{Device: "test-volume", Mountpoint: root}}, nil
	}
	usedPercent := 89.99
	maintenance.volumeUsage = func(string) (*disk.UsageStat, error) {
		return &disk.UsageStat{UsedPercent: usedPercent}, nil
	}
	cleanupCalls := 0
	maintenance.setCleanup(func() { cleanupCalls++ })
	maintenance.cleanupDiskPressure()
	if cleanupCalls != 0 {
		t.Fatal("disk cleanup ran below the configured threshold")
	}
	usedPercent = 90
	maintenance.cleanupDiskPressure()
	if cleanupCalls != 1 {
		t.Fatalf("disk cleanup calls at threshold = %d, want 1", cleanupCalls)
	}
	maintenance.cleanupDiskPressure()
	if cleanupCalls != 1 {
		t.Fatalf("disk cleanup ignored its cooldown: %d calls", cleanupCalls)
	}
}

func TestDiskPressureCleanupAppliesLogAndBackupRetention(t *testing.T) {
	root := t.TempDir()
	paths := filesystemTestPaths(t, root)
	logArchive := filepath.Join(paths.LogDir, "server.log."+time.Now().UTC().Add(-8*24*time.Hour).Format("20060102T150405.000000000Z"))
	activeLog := filepath.Join(paths.LogDir, "server.log")
	for _, file := range []string{logArchive, activeLog} {
		if err := os.WriteFile(file, []byte("log data"), 0o640); err != nil {
			t.Fatalf("create log %s: %v", filepath.Base(file), err)
		}
	}
	oldLogTime := time.Now().UTC().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(logArchive, oldLogTime, oldLogTime); err != nil {
		t.Fatalf("age log archive: %v", err)
	}

	oldBackup := filepath.Join(paths.BackupDir, "casman_backup_old.tar.gz")
	newBackup := filepath.Join(paths.BackupDir, "casman_backup_new.tar.gz")
	for index, file := range []string{oldBackup, newBackup} {
		if err := os.WriteFile(file, []byte("backup"), 0o640); err != nil {
			t.Fatalf("create backup %s: %v", filepath.Base(file), err)
		}
		modified := time.Date(2026, time.December, 1+index, 0, 0, 0, 0, time.UTC)
		if err := os.Chtimes(file, modified, modified); err != nil {
			t.Fatalf("age backup %s: %v", filepath.Base(file), err)
		}
	}

	cfg := &config.Config{Paths: paths}
	cfg.Server.Maintenance.Cleanup.LogRetentionDays = 7
	cfg.Server.Backup = &config.BackupConfig{Dir: paths.BackupDir}
	logManager, err := serverlogging.New(cfg)
	if err != nil {
		t.Fatalf("create log manager: %v", err)
	}
	t.Cleanup(func() {
		if err := logManager.Close(); err != nil {
			t.Errorf("close log manager: %v", err)
		}
	})
	backupManager := backup.New(backup.Config{
		Dir:       paths.BackupDir,
		Retention: backup.RetentionConfig{MaxBackups: 1, MaxTotalSize: "0"},
	}, "1.0.0", paths.ConfigDir, paths.DataDir)
	server := &Server{cfg: cfg, logManager: logManager, backup: backupManager}
	server.cleanupDiskPressure()
	for _, file := range []string{logArchive, oldBackup} {
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Errorf("expired file remains after disk-pressure cleanup: %s (stat error %v)", filepath.Base(file), err)
		}
	}
	for _, file := range []string{activeLog, newBackup} {
		if _, err := os.Stat(file); err != nil {
			t.Errorf("disk-pressure cleanup removed retained file %s: %v", filepath.Base(file), err)
		}
	}
}
