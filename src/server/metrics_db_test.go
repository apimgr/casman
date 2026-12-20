package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/metrics"
)

func TestDatabaseMetricLabels(t *testing.T) {
	tests := []struct {
		query     string
		operation string
		table     string
		ok        bool
	}{
		{"SELECT id FROM api_tokens WHERE id = ?", "select", "api_tokens", true},
		{"INSERT OR IGNORE INTO owners (id) VALUES (?)", "insert", "owners", true},
		{"UPDATE OR ABORT api_tokens SET name = ?", "update", "api_tokens", true},
		{"DELETE FROM rate_limits WHERE id = ?", "delete", "rate_limits", true},
		{"PRAGMA journal_mode=WAL", "", "", false},
		{"SELECT changes()", "", "", false},
		{"SELECT * FROM api_tokens; DROP TABLE api_tokens", "", "", false},
	}
	for _, test := range tests {
		t.Run(test.query, func(t *testing.T) {
			operation, table, ok := databaseMetricLabels(test.query)
			if operation != test.operation || table != test.table || ok != test.ok {
				t.Fatalf("databaseMetricLabels(%q) = (%q, %q, %t)", test.query, operation, table, ok)
			}
		})
	}
}

func TestDatabaseMetricErrorClassification(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{errors.New("context deadline exceeded"), "timeout"},
		{errors.New("UNIQUE constraint failed: owners.id"), "duplicate"},
		{errors.New("CHECK constraint failed"), "constraint"},
		{errors.New("database connection lost"), "connection"},
		{errors.New("unexpected database error"), "other"},
	}
	for _, test := range tests {
		if got := databaseMetricErrorType(test.err); got != test.want {
			t.Errorf("databaseMetricErrorType(%q) = %q, want %q", test.err, got, test.want)
		}
	}
}

func TestDatabaseQueryObserverExportsBoundedMetrics(t *testing.T) {
	m := metrics.New(metrics.Config{Token: "metrics-secret"}, "1.0.0", "abc", "2026-01-01")
	s := &Server{cfg: &config.Config{}, metrics: m}
	s.observeDBQuery("SELECT id FROM api_tokens WHERE token_hash = ?", 5*time.Millisecond, 0, 1, nil)
	s.observeDBQuery("INSERT INTO owners (id) VALUES (?)", 2*time.Millisecond, 0, 1, errors.New("UNIQUE constraint failed"))
	s.observeDBQuery("PRAGMA journal_mode=WAL", 1*time.Millisecond, 0, 0, nil)

	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	request.Header.Set("Authorization", "Bearer metrics-secret")
	response := httptest.NewRecorder()
	m.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("metrics scrape status = %d", response.Code)
	}
	body := response.Body.String()
	for _, expected := range []string{
		`casman_db_queries_total{operation="select",table="api_tokens"} 1`,
		`casman_db_queries_total{operation="insert",table="owners"} 1`,
		`casman_db_errors_total{error_type="duplicate",operation="insert"} 1`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("metrics output missing %q", expected)
		}
	}
	if strings.Contains(body, `table="journal_mode=wal"`) {
		t.Fatal("unsupported SQL operation produced a high-cardinality metric label")
	}
}

func TestDatabaseWriteObserverSeparatesBusyRetriesFromWait(t *testing.T) {
	m := metrics.New(metrics.Config{Token: "metrics-secret"}, "1.0.0", "abc", "2026-01-01")
	observe := databaseWriteObserver(m)
	observe(2*time.Second, 0)
	observe(1500*time.Millisecond, 2)

	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	request.Header.Set("Authorization", "Bearer metrics-secret")
	response := httptest.NewRecorder()
	m.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("metrics scrape status = %d", response.Code)
	}
	body := response.Body.String()
	if !strings.Contains(body, "casman_db_busy_total 2") {
		t.Fatalf("busy retry count did not match actual retries:\n%s", body)
	}
	if !strings.Contains(body, "casman_db_write_wait_seconds_count 2") {
		t.Fatalf("write wait histogram did not include each write:\n%s", body)
	}
}
