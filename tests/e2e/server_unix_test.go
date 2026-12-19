//go:build e2e && !windows

package e2e

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func pauseE2EServer(t *testing.T) func() {
	t.Helper()
	if e2eServer == nil {
		t.Fatal("E2E server process is unavailable")
	}
	if err := e2eServer.Signal(syscall.SIGSTOP); err != nil {
		t.Fatalf("pause E2E server: %v", err)
	}
	return func() {
		if err := e2eServer.Signal(syscall.SIGCONT); err != nil {
			t.Errorf("resume E2E server: %v", err)
		}
	}
}

func TestFilesystemMaintenanceTransitionOverHTTP(t *testing.T) {
	type maintenanceState struct {
		Reason      string `json:"reason"`
		SelfHealing struct {
			Enabled   bool `json:"enabled"`
			Exhausted bool `json:"exhausted"`
			Attempts  int  `json:"attempts"`
		} `json:"self_healing"`
	}
	type healthState struct {
		Status      string            `json:"status"`
		Maintenance *maintenanceState `json:"maintenance"`
	}
	readHealth := func() (int, healthState, error) {
		request, err := http.NewRequest(http.MethodGet, baseURL+"/api/v1/server/healthz", nil)
		if err != nil {
			return 0, healthState{}, err
		}
		request.Header.Set("Accept", "application/json")
		response, err := (&http.Client{Timeout: 3 * time.Second}).Do(request)
		if err != nil {
			return 0, healthState{}, err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if err != nil {
			return response.StatusCode, healthState{}, err
		}
		var state healthState
		if err := json.Unmarshal(body, &state); err != nil {
			return response.StatusCode, healthState{}, err
		}
		return response.StatusCode, state, nil
	}
	status, state, err := readHealth()
	if err != nil || status != http.StatusOK || state.Status == "maintenance" {
		t.Fatalf("initial health state = (%d, %#v, %v), want healthy HTTP 200", status, state, err)
	}

	dataDir := filepath.Join(artifactDir, "data")
	heldDir := filepath.Join(artifactDir, "data-e2e-maintenance-held")
	if _, err := os.Lstat(heldDir); err == nil {
		t.Fatalf("maintenance test holding path already exists: %s", heldDir)
	} else if !os.IsNotExist(err) {
		t.Fatalf("inspect maintenance test holding path: %v", err)
	}
	resume := pauseE2EServer(t)
	resumed := false
	resumeServer := func() {
		if !resumed {
			resume()
			resumed = true
		}
	}
	restoreData := func() error {
		if _, err := os.Lstat(heldDir); err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if info, err := os.Lstat(dataDir); err == nil {
			if info.IsDir() {
				return os.ErrExist
			}
			if err := os.Remove(dataDir); err != nil {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		return os.Rename(heldDir, dataDir)
	}
	t.Cleanup(func() {
		if err := restoreData(); err != nil {
			t.Errorf("restore E2E data directory: %v", err)
		}
		resumeServer()
	})
	if err := os.Rename(dataDir, heldDir); err != nil {
		t.Fatalf("isolate E2E data directory: %v", err)
	}
	if err := os.WriteFile(dataDir, []byte("maintenance probe failure"), 0o600); err != nil {
		t.Fatalf("replace E2E data path with a file: %v", err)
	}
	resumeServer()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		status, state, err = readHealth()
		if err == nil && status == http.StatusServiceUnavailable && state.Status == "maintenance" && state.Maintenance != nil && state.Maintenance.Reason == "filesystem_write" {
			if !state.Maintenance.SelfHealing.Enabled || state.Maintenance.SelfHealing.Exhausted || state.Maintenance.SelfHealing.Attempts < 1 {
				t.Fatalf("filesystem maintenance retry state = %#v", state.Maintenance)
			}
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if state.Status != "maintenance" || state.Maintenance == nil || state.Maintenance.Reason != "filesystem_write" {
		t.Fatalf("filesystem failure did not enter maintenance: status=%d health=%#v err=%v", status, state, err)
	}
	if err := restoreData(); err != nil {
		t.Fatalf("restore E2E data directory after maintenance entry: %v", err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		status, state, err = readHealth()
		if err == nil && status == http.StatusOK && state.Status != "maintenance" && state.Maintenance == nil {
			expectedConfigReloadFailure = "configuration reload failed: lstat " + filepath.Join(dataDir, "assets") + ": not a directory"
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("filesystem recovery did not exit maintenance: status=%d health=%#v err=%v", status, state, err)
}
