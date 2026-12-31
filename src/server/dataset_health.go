package server

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	staticdata "github.com/apimgr/casman/src/data"
)

const datasetHealthMaxAge = 72 * time.Hour

type datasetHealth struct {
	mu       sync.RWMutex
	statuses map[string]string
	critical map[string]bool
}

func newDatasetHealth(dataDir string, trivyEnabled bool) *datasetHealth {
	health := &datasetHealth{statuses: make(map[string]string), critical: make(map[string]bool)}
	health.Register("cve_nvd", false, func() string {
		return fileDatasetStatus(filepath.Join(dataDir, "security", "cve", "nvd.json"), filepath.Join(dataDir, "security", "cve", "nvd.last_updated"))
	})
	if trivyEnabled {
		health.Register("trivy_db", false, func() string {
			return fileDatasetStatus(filepath.Join(dataDir, "security", "trivy", "trivy.db"), filepath.Join(dataDir, "security", "trivy.last_updated"))
		})
	}
	health.Register("data_man", false, func() string {
		if staticdata.ManPagesAvailable() {
			return "ok"
		}
		return "error"
	})
	return health
}

// Register adds a dataset health check and caches its initial result.
func (h *datasetHealth) Register(key string, critical bool, check func() string) {
	if h == nil || key == "" || check == nil {
		return
	}
	status := check()
	if status != "ok" && status != "degraded" && status != "error" {
		status = "error"
	}
	h.mu.Lock()
	if h.statuses == nil {
		h.statuses = make(map[string]string)
	}
	if h.critical == nil {
		h.critical = make(map[string]bool)
	}
	h.statuses[key] = status
	h.critical[key] = critical
	h.mu.Unlock()
}

// CriticalHealthChecks returns the criticality of each registered dataset.
func (h *datasetHealth) CriticalHealthChecks() map[string]bool {
	if h == nil {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	critical := make(map[string]bool, len(h.critical))
	for key, value := range h.critical {
		critical[key] = value
	}
	return critical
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
	h.set(check, fileDatasetStatus(dataPath, timestampPath))
}

func fileDatasetStatus(dataPath, timestampPath string) string {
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
	return status
}

func (h *datasetHealth) set(check, status string) {
	h.mu.Lock()
	h.statuses[check] = status
	h.mu.Unlock()
}
