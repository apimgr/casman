package notify

import (
	"log"
	"regexp"
	"strings"
	"sync"
	"time"
)

var databaseURLCredentialPattern = regexp.MustCompile(`(?i)(://)[^/@\s:]+:[^/@\s]+@`)
var databaseSecretPattern = regexp.MustCompile(`(?i)(password|token|secret)(\s*[=:]\s*)[^\s,;]+`)

type DiskVolumeUsage struct {
	Key              string
	Path             string
	UsedPercent      float64
	FreeBytes        uint64
	ThresholdPercent float64
}

type diskNoticeState struct {
	lastNotice time.Time
}

type HealthMonitor struct {
	mu                 sync.Mutex
	notifier           *Notifier
	databaseFailures   int
	databaseSince      time.Time
	databaseLastNotice time.Time
	disk               map[string]diskNoticeState
}

func NewHealthMonitor(notifier *Notifier) *HealthMonitor {
	return &HealthMonitor{notifier: notifier, disk: make(map[string]diskNoticeState)}
}

func (m *HealthMonitor) DatabaseProbe(now time.Time, probeErr error, failureLimit int, repeat time.Duration) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if probeErr == nil {
		if m.databaseFailures > 0 {
			log.Printf("INFO: Database connection recovered")
		}
		m.databaseFailures = 0
		m.databaseSince = time.Time{}
		m.databaseLastNotice = time.Time{}
		return
	}
	if failureLimit < 1 {
		failureLimit = 3
	}
	if repeat <= 0 {
		repeat = 24 * time.Hour
	}
	if m.databaseFailures == 0 {
		m.databaseSince = now
	}
	m.databaseFailures++
	if m.databaseFailures < failureLimit || !m.databaseLastNotice.IsZero() && now.Sub(m.databaseLastNotice) < repeat {
		return
	}
	message := sanitizeDatabaseError(probeErr.Error())
	log.Printf("WARN: database connection problem: %s", message)
	m.databaseLastNotice = now
	if m.notifier != nil {
		m.notifier.DatabaseError(m.databaseSince.UTC().Format(time.RFC3339), message)
	}
}

func (m *HealthMonitor) DiskUsage(now time.Time, volumes []DiskVolumeUsage, repeat time.Duration) {
	if m == nil {
		return
	}
	if repeat <= 0 {
		repeat = 24 * time.Hour
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := make(map[string]bool, len(volumes))
	for _, volume := range volumes {
		key := strings.TrimSpace(volume.Key)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		threshold := volume.ThresholdPercent
		if threshold <= 0 || threshold > 100 {
			threshold = 85
		}
		state := m.disk[key]
		if volume.UsedPercent < threshold-5 {
			if !state.lastNotice.IsZero() {
				log.Printf("INFO: Disk space recovered for %s", volume.Path)
				delete(m.disk, key)
			}
			continue
		}
		if volume.UsedPercent < threshold || !state.lastNotice.IsZero() && now.Sub(state.lastNotice) < repeat {
			continue
		}
		state.lastNotice = now
		m.disk[key] = state
		free := formatBytes(int64(volume.FreeBytes))
		log.Printf("WARN: disk space low path=%s used_percent=%.1f free_space=%s threshold=%.1f", volume.Path, volume.UsedPercent, free, threshold)
		if m.notifier != nil {
			m.notifier.DiskLow(volume.Path, volume.UsedPercent, volume.FreeBytes, threshold)
		}
	}
	for key := range m.disk {
		if !seen[key] {
			delete(m.disk, key)
		}
	}
}

func sanitizeDatabaseError(message string) string {
	message = databaseURLCredentialPattern.ReplaceAllString(message, `${1}xxxxx:xxxxx@`)
	message = databaseSecretPattern.ReplaceAllString(message, `${1}${2}xxxxx`)
	return strings.TrimSpace(message)
}
