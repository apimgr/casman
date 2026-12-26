package server

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const datasetHealthMaxAge = 72 * time.Hour

type datasetHealth struct {
	mu       sync.RWMutex
	statuses map[string]string
}

func newDatasetHealth(dataDir string, trivyEnabled bool) *datasetHealth {
	health := &datasetHealth{statuses: make(map[string]string)}
	health.refresh("cve_nvd", filepath.Join(dataDir, "security", "cve", "nvd.json"), filepath.Join(dataDir, "security", "cve", "nvd.last_updated"))
	if trivyEnabled {
		health.refresh("trivy_db", filepath.Join(dataDir, "security", "trivy", "trivy.db"), filepath.Join(dataDir, "security", "trivy.last_updated"))
	}
	return health
}

func (h *datasetHealth) HealthStatus() map[string]string {
	if h == nil {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	statuses := make(map[string]string, len(h.statuses))
	for key, status := range h.statuses {
		statuses[key] = status
	}
	return statuses
}

func (h *datasetHealth) RefreshFromFiles(check, dataPath, timestampPath string) {
	if h == nil {
		return
	}
	h.refresh(check, dataPath, timestampPath)
}

func (h *datasetHealth) MarkFailure(check, dataPath string) {
	if h == nil {
		return
	}
	status := "error"
	if info, err := os.Stat(dataPath); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
		status = "degraded"
	}
	h.set(check, status)
}

func (h *datasetHealth) refresh(check, dataPath, timestampPath string) {
	status := "error"
	info, err := os.Stat(dataPath)
	if err == nil && info.Mode().IsRegular() && info.Size() > 0 {
		stamp, stampErr := os.ReadFile(timestampPath)
		if stampErr == nil {
			updated, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(string(stamp)))
			if parseErr == nil && time.Since(updated) <= datasetHealthMaxAge {
				status = "ok"
			} else {
				status = "degraded"
			}
		} else {
			status = "degraded"
		}
	}
	h.set(check, status)
}

func (h *datasetHealth) set(check, status string) {
	h.mu.Lock()
	h.statuses[check] = status
	h.mu.Unlock()
}
