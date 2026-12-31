package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDatasetHealthReportsMissingStaleAndFreshData(t *testing.T) {
	dir := t.TempDir()
	dataPath := filepath.Join(dir, "nvd.json")
	stampPath := filepath.Join(dir, "nvd.last_updated")
	health := &datasetHealth{statuses: make(map[string]string)}

	health.RefreshFromFiles("cve_nvd", dataPath, stampPath)
	if got := health.HealthStatus()["cve_nvd"]; got != "error" {
		t.Fatalf("missing dataset status = %q, want error", got)
	}
	if err := os.WriteFile(dataPath, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	stale := time.Now().UTC().Add(-datasetHealthMaxAge - time.Second).Format(time.RFC3339)
	if err := os.WriteFile(stampPath, []byte(stale), 0o600); err != nil {
		t.Fatal(err)
	}
	health.RefreshFromFiles("cve_nvd", dataPath, stampPath)
	if got := health.HealthStatus()["cve_nvd"]; got != "degraded" {
		t.Fatalf("stale dataset status = %q, want degraded", got)
	}
	fresh := time.Now().UTC().Format(time.RFC3339)
	if err := os.WriteFile(stampPath, []byte(fresh), 0o600); err != nil {
		t.Fatal(err)
	}
	health.RefreshFromFiles("cve_nvd", dataPath, stampPath)
	if got := health.HealthStatus()["cve_nvd"]; got != "ok" {
		t.Fatalf("fresh dataset status = %q, want ok", got)
	}
	health.MarkFailure("cve_nvd", dataPath)
	if got := health.HealthStatus()["cve_nvd"]; got != "degraded" {
		t.Fatalf("failed update with cached data status = %q, want degraded", got)
	}
}

func TestDatasetHealthOmitsDisabledTrivy(t *testing.T) {
	health := newDatasetHealth(t.TempDir(), false)
	if _, ok := health.HealthStatus()["trivy_db"]; ok {
		t.Fatal("disabled Trivy check should be omitted")
	}
	if health.HealthStatus()["data_man"] != "ok" {
		t.Fatal("embedded man-page dataset should be registered and healthy")
	}
	if health.CriticalHealthChecks()["data_man"] {
		t.Fatal("embedded man-page dataset must not be critical")
	}
}
