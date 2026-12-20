package server

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/model"
	"github.com/shirou/gopsutil/v4/disk"
)

type filesystemMaintenance struct {
	mu                 sync.RWMutex
	paths              config.PathConfig
	interval           time.Duration
	maxAttempts        int
	diskThreshold      int
	partitionStats     func() ([]disk.PartitionStat, error)
	volumeUsage        func(string) (*disk.UsageStat, error)
	cleanup            func()
	lastCleanup        time.Time
	reason             string
	alternateWritable  bool
	since              time.Time
	attempts           int
	lastAttempt        time.Time
	nextAttempt        time.Time
	exhausted          bool
	exhaustionNotified bool
	exhaustionObserver func(int, string)
}

func newFilesystemMaintenance(configPaths config.PathConfig, retryInterval string, maxAttempts int, cleanupConfig config.MaintenanceCleanupConfig) *filesystemMaintenance {
	interval, err := time.ParseDuration(retryInterval)
	if err != nil || interval <= 0 {
		interval = 30 * time.Second
	}
	threshold := cleanupConfig.DiskThreshold
	if threshold < 1 || threshold > 100 {
		threshold = 90
	}
	return &filesystemMaintenance{
		paths: configPaths, interval: interval, maxAttempts: maxAttempts, diskThreshold: threshold,
		partitionStats: func() ([]disk.PartitionStat, error) { return disk.Partitions(false) },
		volumeUsage:    disk.Usage,
	}
}

func (m *filesystemMaintenance) setCleanup(cleanup func()) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.cleanup = cleanup
	m.mu.Unlock()
}

func (m *filesystemMaintenance) degraded() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.reason != ""
}

func (m *filesystemMaintenance) reasonCode() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.reason
}

func (m *filesystemMaintenance) setExhaustionObserver(observer func(int, string)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.exhaustionObserver = observer
	shouldNotify := m.exhausted && !m.exhaustionNotified && observer != nil
	attempts, reason := m.attempts, m.reason
	if shouldNotify {
		m.exhaustionNotified = true
	}
	m.mu.Unlock()
	if shouldNotify {
		observer(attempts, reason)
	}
}

func (m *filesystemMaintenance) healthInfo(languages ...string) *model.MaintenanceInfo {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.reason == "" {
		return nil
	}
	language := "en"
	if len(languages) > 0 {
		language = languages[0]
	}
	message := i18n.Translate(language, "health.maintenance.filesystem_read")
	if m.reason == "filesystem_write" {
		message = i18n.Translate(language, "health.maintenance.filesystem_write")
		if m.alternateWritable {
			message += " " + i18n.Translate(language, "health.maintenance.filesystem_alternate_writable")
		}
	}
	var lastAttempt, nextAttempt *string
	if !m.lastAttempt.IsZero() {
		value := m.lastAttempt.UTC().Format(time.RFC3339)
		lastAttempt = &value
	}
	if !m.nextAttempt.IsZero() && !m.exhausted {
		value := m.nextAttempt.UTC().Format(time.RFC3339)
		nextAttempt = &value
	}
	if m.exhausted {
		message += " " + i18n.Translate(language, "health.maintenance.retry_exhausted")
	}
	return &model.MaintenanceInfo{
		Reason: m.reason, Message: message, Since: m.since.UTC().Format(time.RFC3339),
		SelfHealing: model.SelfHealingInfo{
			Enabled: !m.exhausted, Exhausted: m.exhausted, Attempts: m.attempts,
			LastAttempt: lastAttempt, NextAttempt: nextAttempt,
		},
	}
}

func (m *filesystemMaintenance) probe() error {
	if m == nil {
		return nil
	}
	m.cleanupDiskPressure()
	reason, err := m.probeStorage()
	if err != nil && reason == "filesystem_write" && isDiskSpaceError(err) {
		m.runCleanupNow()
		reason, err = m.probeStorage()
	}
	if err != nil {
		alternateWritable := reason == "filesystem_write" && probeAlternateWrite() == nil
		m.fail(reason, alternateWritable)
		return err
	}
	m.recovered()
	return nil
}

func (m *filesystemMaintenance) probeStorage() (string, error) {
	if err := probeConfigRead(m.paths.ConfigDir); err != nil {
		return "filesystem_read", err
	}
	directories := []string{m.paths.ConfigDir, m.paths.DataDir, m.paths.DatabaseDir, m.paths.LogDir, m.paths.BackupDir}
	if strings.TrimSpace(m.paths.ConfigDir) != "" {
		for _, directory := range []string{filepath.Join(m.paths.ConfigDir, "ssl"), filepath.Join(m.paths.ConfigDir, "security")} {
			if err := os.MkdirAll(directory, 0o750); err != nil {
				return "filesystem_write", fmt.Errorf("create required directory %s: %w", filepath.Clean(directory), err)
			}
			directories = append(directories, directory)
		}
	}
	for _, directory := range directories {
		if strings.TrimSpace(directory) == "" {
			continue
		}
		if err := probeDirectoryWrite(directory); err != nil {
			return "filesystem_write", err
		}
	}
	return "", nil
}

func isDiskSpaceError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "no space left") || strings.Contains(message, "disk full") || strings.Contains(message, "quota exceeded")
}

func (m *filesystemMaintenance) runCleanupNow() {
	m.mu.Lock()
	cleanup := m.cleanup
	m.lastCleanup = time.Now().UTC()
	m.mu.Unlock()
	if cleanup != nil {
		cleanup()
	}
}

func probeConfigRead(configDir string) error {
	if strings.TrimSpace(configDir) == "" {
		return nil
	}
	entries, err := os.ReadDir(configDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list required configuration: %w", err)
	}
	for _, entry := range entries {
		if entry.Name() == "server.yml" {
			if err := readRequiredConfigFile(filepath.Join(configDir, entry.Name())); err != nil {
				return err
			}
		}
	}
	areaDir := config.ConfigAreaDir(configDir)
	if info, statErr := os.Stat(areaDir); statErr == nil && info.IsDir() {
		areaFiles, err := os.ReadDir(areaDir)
		if err != nil {
			return fmt.Errorf("list required area configuration: %w", err)
		}
		for _, areaFile := range areaFiles {
			if areaFile.IsDir() {
				continue
			}
			if err := readRequiredConfigFile(filepath.Join(areaDir, areaFile.Name())); err != nil {
				return err
			}
		}
	} else if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
		return fmt.Errorf("inspect required area configuration: %w", statErr)
	}
	return nil
}

func readRequiredConfigFile(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open required configuration: %w", err)
	}
	if _, err := io.Copy(io.Discard, file); err != nil {
		_ = file.Close()
		return fmt.Errorf("read required configuration: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close required configuration: %w", err)
	}
	return nil
}

func probeAlternateWrite() error {
	base := filepath.Join(os.TempDir(), config.ProjectOrg)
	if err := os.MkdirAll(base, 0o700); err != nil {
		return fmt.Errorf("create alternate temporary root: %w", err)
	}
	directory, err := os.MkdirTemp(base, config.ProjectName+"-")
	if err != nil {
		return fmt.Errorf("create alternate temporary location: %w", err)
	}
	probeErr := probeDirectoryWrite(directory)
	if removeErr := os.RemoveAll(directory); removeErr != nil {
		return errors.Join(probeErr, fmt.Errorf("remove alternate temporary location: %w", removeErr))
	}
	return probeErr
}

func probeDirectoryWrite(directory string) error {
	file, err := os.CreateTemp(directory, ".casman-maintenance-*")
	if err != nil {
		return fmt.Errorf("write probe in %s: %w", filepath.Clean(directory), err)
	}
	name := file.Name()
	if _, err := file.Write([]byte("casman filesystem health probe\n")); err != nil {
		_ = file.Close()
		_ = os.Remove(name)
		return fmt.Errorf("write probe in %s: %w", filepath.Clean(directory), err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(name)
		return fmt.Errorf("sync probe in %s: %w", filepath.Clean(directory), err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("close probe in %s: %w", filepath.Clean(directory), err)
	}
	if err := os.Remove(name); err != nil {
		return fmt.Errorf("remove probe in %s: %w", filepath.Clean(directory), err)
	}
	return nil
}

func (m *filesystemMaintenance) fail(reason string, alternateWritable bool) {
	m.mu.Lock()
	now := time.Now().UTC()
	entered := m.reason == ""
	if m.reason == "" {
		m.since = now
	}
	m.reason = reason
	m.alternateWritable = alternateWritable
	m.attempts++
	m.lastAttempt = now
	m.nextAttempt = now.Add(m.interval)
	if m.maxAttempts > 0 && m.attempts >= m.maxAttempts {
		m.exhausted = true
		m.nextAttempt = time.Time{}
	}
	shouldNotify := m.exhausted && !m.exhaustionNotified && m.exhaustionObserver != nil
	observer, attempts := m.exhaustionObserver, m.attempts
	exhausted := m.exhausted
	if shouldNotify {
		m.exhaustionNotified = true
	}
	m.mu.Unlock()
	if entered {
		log.Printf("ERROR: filesystem maintenance started reason=%s; check required file and directory permissions, disk capacity, and mount state", reason)
	} else {
		log.Printf("WARN: filesystem self-healing attempt=%d reason=%s exhausted=%t", attempts, reason, exhausted)
	}
	if shouldNotify {
		observer(attempts, reason)
	}
}

func (m *filesystemMaintenance) recovered() {
	m.mu.Lock()
	wasDegraded := m.reason != ""
	m.reason = ""
	m.alternateWritable = false
	m.since = time.Time{}
	m.attempts = 0
	m.lastAttempt = time.Time{}
	m.nextAttempt = time.Time{}
	m.exhausted = false
	m.exhaustionNotified = false
	m.mu.Unlock()
	if wasDegraded {
		log.Print("INFO: filesystem storage recovered; leaving maintenance mode")
	}
}

func (m *filesystemMaintenance) updatePolicy(retryInterval string, maxAttempts int, cleanupConfig config.MaintenanceCleanupConfig) error {
	if m == nil {
		return nil
	}
	interval, err := time.ParseDuration(retryInterval)
	if err != nil || interval <= 0 {
		return fmt.Errorf("maintenance retry interval must be a positive duration")
	}
	if maxAttempts < 0 {
		return fmt.Errorf("maintenance retry limit cannot be negative")
	}
	if cleanupConfig.DiskThreshold < 1 || cleanupConfig.DiskThreshold > 100 {
		return fmt.Errorf("maintenance disk threshold must be between 1 and 100")
	}
	m.mu.Lock()
	m.interval = interval
	m.maxAttempts = maxAttempts
	m.diskThreshold = cleanupConfig.DiskThreshold
	m.exhausted = maxAttempts > 0 && m.attempts >= maxAttempts
	if m.reason != "" && m.exhausted {
		m.nextAttempt = time.Time{}
	} else if m.reason != "" {
		m.nextAttempt = time.Now().UTC().Add(interval)
	}
	shouldNotify := m.exhausted && !m.exhaustionNotified && m.exhaustionObserver != nil
	observer, attempts, reason := m.exhaustionObserver, m.attempts, m.reason
	if shouldNotify {
		m.exhaustionNotified = true
	}
	m.mu.Unlock()
	if shouldNotify {
		observer(attempts, reason)
	}
	return nil
}

func (m *filesystemMaintenance) cleanupDiskPressure() {
	m.mu.RLock()
	threshold := m.diskThreshold
	cleanup := m.cleanup
	lastCleanup := m.lastCleanup
	interval := m.interval
	m.mu.RUnlock()
	if cleanup == nil || !lastCleanup.IsZero() && time.Since(lastCleanup) < interval {
		return
	}
	partitions, err := m.partitionStats()
	if err != nil {
		return
	}
	seen := make(map[string]struct{})
	for _, directory := range []string{m.paths.ConfigDir, m.paths.DataDir, m.paths.DatabaseDir, m.paths.LogDir, m.paths.BackupDir} {
		if strings.TrimSpace(directory) == "" {
			continue
		}
		usage, err := m.volumeUsage(directory)
		if err != nil || usage.UsedPercent < float64(threshold) {
			continue
		}
		key := diskVolumeKey(directory, partitions)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		m.mu.Lock()
		m.lastCleanup = time.Now().UTC()
		m.mu.Unlock()
		cleanup()
		return
	}
}

func (m *filesystemMaintenance) run(ctxDone <-chan struct{}) {
	if m == nil {
		return
	}
	for {
		m.mu.RLock()
		interval := m.interval
		m.mu.RUnlock()
		timer := time.NewTimer(interval)
		select {
		case <-ctxDone:
			timer.Stop()
			return
		case <-timer.C:
			m.mu.RLock()
			exhausted := m.exhausted
			m.mu.RUnlock()
			if !exhausted {
				if err := m.probe(); err != nil {
					log.Printf("WARN: filesystem self-healing probe failed: %v", err)
				}
			}
		}
	}
}
