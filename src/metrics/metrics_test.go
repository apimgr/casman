package metrics

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if !cfg.Enabled {
		t.Error("Enabled should default to true")
	}
	if cfg.Endpoint != "/metrics" {
		t.Errorf("Endpoint = %q", cfg.Endpoint)
	}
	if !cfg.IncludeSystem || !cfg.IncludeRuntime {
		t.Error("IncludeSystem and IncludeRuntime should default to true")
	}
}

func TestNew_ExposesAppInfo(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Token = "test-token"
	m := New(cfg, "1.2.3", "abcdef", "2026-01-01")
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "casman_app_info") {
		t.Error("missing app_info metric")
	}
	if !strings.Contains(body, `version="1.2.3"`) {
		t.Error("missing version label")
	}
}

func TestHandler_TokenAuth(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Token = "secret-token"
	m := New(cfg, "1.0.0", "abc", "2026-01-01")

	// No auth header
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Accept-Language", "es")
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("no auth: status = %d, want 401", w.Code)
	}
	if got := strings.TrimSpace(w.Body.String()); got != "Se requiere autenticación." {
		t.Errorf("no auth message = %q, want translated Spanish response", got)
	}

	// Wrong token
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	w = httptest.NewRecorder()
	m.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("wrong token: status = %d, want 401", w.Code)
	}

	// Correct token
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	w = httptest.NewRecorder()
	m.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("correct token: status = %d, want 200", w.Code)
	}
}

func TestServiceHandler_RequiresServiceTokenAndRendersService(t *testing.T) {
	m := New(DefaultConfig(), "1.0.0", "abc", "2026-01-01")
	for _, tc := range []struct{ service, token, contentType string }{
		{"prometheus", "prom-token", "text/plain"},
		{"grafana", "graf-token", "application/json"},
		{"loki", "loki-token", "application/json"},
	} {
		h := m.ServiceHandler(tc.service, tc.token, false)
		w := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/server/metrics/"+tc.service, nil)
		request.Header.Set("Accept-Language", "es")
		h.ServeHTTP(w, request)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s without token status = %d", tc.service, w.Code)
		}
		if got := strings.TrimSpace(w.Body.String()); got != "Se requiere autenticación." {
			t.Errorf("%s unauthorized message = %q, want translated Spanish response", tc.service, got)
		}
		req := httptest.NewRequest(http.MethodGet, "/server/metrics/"+tc.service, nil)
		req.Header.Set("Authorization", "Bearer "+tc.token)
		w = httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s with token status = %d", tc.service, w.Code)
		}
		if !strings.HasPrefix(w.Header().Get("Content-Type"), tc.contentType) {
			t.Errorf("%s content type = %q", tc.service, w.Header().Get("Content-Type"))
		}
	}
}

func TestServiceHandlerLocalizesUnknownService(t *testing.T) {
	m := New(DefaultConfig(), "1.0.0", "abc", "2026-01-01")
	request := httptest.NewRequest(http.MethodGet, "/server/metrics/unknown", nil)
	request.Header.Set("Accept-Language", "es")
	response := httptest.NewRecorder()
	m.ServiceHandler("unknown", "", true).ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "No se encontró el recurso solicitado.") {
		t.Fatalf("unknown metrics service response = (%d, %q)", response.Code, response.Body.String())
	}
}

func TestRecordAndSetMethods_DoNotPanic(t *testing.T) {
	m := New(DefaultConfig(), "1.0.0", "abc", "2026-01-01")

	m.RecordHTTPRequest("GET", "/api/v1/users/42", 200, 15*time.Millisecond, 128, 512)
	m.IncActiveRequests()
	m.DecActiveRequests()
	m.RecordDBQuery("select", "users", time.Millisecond)
	m.RecordDBError("select", "timeout")
	m.SetDBConnections(5, 2)
	m.RecordCacheHit("pages")
	m.RecordCacheMiss("pages")
	m.RecordCacheEviction("pages")
	m.SetCacheSize("pages", 10, 2048)
	m.RecordAuthAttempt("owner_token", "success")
	m.RecordAuthAttempt("token", "unbounded")
	m.SetOwnerTokensActive(3, 2)
	m.RecordDBBusyRetry()
	m.ObserveDBWriteWait(25 * time.Millisecond)
	m.RecordRateLimitRequest("per_ip", "limited")
	m.SetTorStatus(true, true, false)
	m.RecordTorRequest()
	m.SetSystemMetrics(12.5, 40.0, 1024, 4096)
	m.SetDiskMetrics("/data", 55.5, 1000, 2000)
}

func TestRequiredMetricsFamiliesAreExported(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Token = "test-token"
	m := New(cfg, "1.0.0", "abc", "2026-01-01")
	m.SetOwnerTokensActive(2, 1)
	m.RecordAuthAttempt("owner_token", "success")
	m.RecordAuthAttempt("unbounded", "success")
	m.RecordAuthAttempt("api_token", "unbounded")
	m.RecordDBBusyRetry()
	m.ObserveDBWriteWait(200 * time.Millisecond)
	m.RecordRateLimitRequest("per_ip", "limited")
	m.SetTorStatus(true, true, true)
	m.RecordTorRequest()

	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	request.Header.Set("Authorization", "Bearer test-token")
	response := httptest.NewRecorder()
	m.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	for _, metric := range []string{
		"casman_db_busy_total", "casman_db_write_wait_seconds_bucket",
		`casman_owner_tokens_active{kind="primary"} 2`, `casman_owner_tokens_active{kind="linked"} 1`,
		`casman_ratelimit_requests_total{limit="per_ip",status="limited"} 1`,
		`casman_ratelimit_blocked_total{limit="per_ip"} 1`,
		"casman_tor_enabled 1", "casman_tor_running 1",
		"casman_tor_circuit_established 1", "casman_tor_requests_total 1",
		`casman_auth_attempts_total{method="owner_token",status="success"} 1`,
	} {
		if !strings.Contains(response.Body.String(), metric) {
			t.Errorf("metrics output missing %q", metric)
		}
	}
	if strings.Contains(response.Body.String(), "casman_auth_sessions_active") {
		t.Error("metrics output must not expose an authentication-session metric")
	}
	if strings.Contains(response.Body.String(), `method="unbounded"`) || strings.Contains(response.Body.String(), `status="unbounded"`) {
		t.Error("authentication metrics must reject unbounded label values")
	}
}

func TestOwnerTokenGaugesAreExportedBeforeAnyTokenExists(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Token = "test-token"
	m := New(cfg, "1.0.0", "abc", "2026-01-01")
	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	request.Header.Set("Authorization", "Bearer test-token")
	response := httptest.NewRecorder()
	m.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("metrics scrape status = %d, want 200", response.Code)
	}
	for _, sample := range []string{
		`casman_owner_tokens_active{kind="primary"} 0`,
		`casman_owner_tokens_active{kind="linked"} 0`,
	} {
		if !strings.Contains(response.Body.String(), sample) {
			t.Errorf("metrics output missing initial zero sample %q", sample)
		}
	}
}

func TestLokiServiceReturnsDeliveryStatusOnly(t *testing.T) {
	m := New(DefaultConfig(), "1.0.0", "abc", "2026-01-01")
	m.SetRemoteLogDroppedEvents(2, 3)
	lastSuccess := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	failure := "delivery_failed"
	m.SetLokiDeliveryStatusProvider(func() LokiDeliveryStatus {
		return LokiDeliveryStatus{Enabled: true, State: "error", QueueDepth: 4, LastSuccessAt: &lastSuccess, LastFailureCode: &failure}
	})
	req := httptest.NewRequest(http.MethodGet, "/server/metrics/loki", nil)
	req.Header.Set("Authorization", "Bearer loki-token")
	w := httptest.NewRecorder()
	m.ServiceHandler("loki", "loki-token", false).ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var response map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode Loki status: %v", err)
	}
	if len(response) != 5 {
		t.Fatalf("Loki status fields = %#v, want exactly five fields", response)
	}
	for _, field := range []string{"enabled", "state", "queue_depth", "last_success_at", "last_failure_code"} {
		if _, ok := response[field]; !ok {
			t.Errorf("Loki status missing %q: %s", field, w.Body.String())
		}
	}
	for _, forbidden := range []string{"streams", "short-secret", "Authorization", "push_url", "tenant-a", "loki-token"} {
		if strings.Contains(w.Body.String(), forbidden) {
			t.Errorf("Loki status exposed forbidden content %q: %s", forbidden, w.Body.String())
		}
	}
	if got := string(response["last_failure_code"]); got != `"delivery_failed"` {
		t.Errorf("last_failure_code = %s", got)
	}
	prometheusResponse := httptest.NewRecorder()
	prometheusRequest := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	prometheusRequest.Header.Set("Authorization", "Bearer prom-token")
	m.ServiceHandler("prometheus", "prom-token", false).ServeHTTP(prometheusResponse, prometheusRequest)
	if !strings.Contains(prometheusResponse.Body.String(), `casman_remote_log_dropped_events{sink="loki"} 2`) || !strings.Contains(prometheusResponse.Body.String(), `casman_remote_log_dropped_events{sink="syslog"} 3`) {
		t.Errorf("Prometheus output missing remote drop metrics: %s", prometheusResponse.Body.String())
	}
}

func TestGrafanaDashboardCoversExportedMetricFamilies(t *testing.T) {
	dashboard := grafanaDashboard()
	if schemaVersion, ok := dashboard["schemaVersion"].(int); !ok || schemaVersion != 42 {
		t.Fatalf("Grafana schemaVersion = %v, want 42", dashboard["schemaVersion"])
	}
	panels, ok := dashboard["panels"].([]any)
	if !ok {
		t.Fatalf("panels has type %T, want []any", dashboard["panels"])
	}
	queries := make(map[string]bool, len(panels))
	panelTypes := make(map[string]bool, len(panels))
	for _, rawPanel := range panels {
		panel, ok := rawPanel.(map[string]any)
		if !ok {
			t.Fatalf("panel has type %T, want map[string]any", rawPanel)
		}
		panelType, ok := panel["type"].(string)
		if !ok || (panelType != "timeseries" && panelType != "stat" && panelType != "gauge") {
			t.Fatalf("panel %q has unsupported type %v", panel["title"], panel["type"])
		}
		panelTypes[panelType] = true
		targets, ok := panel["targets"].([]any)
		if !ok || len(targets) == 0 {
			t.Fatalf("panel %q has no query target", panel["title"])
		}
		target, ok := targets[0].(map[string]any)
		if !ok {
			t.Fatalf("panel target has type %T, want map[string]any", targets[0])
		}
		query, ok := target["expr"].(string)
		if !ok || query == "" {
			t.Fatalf("panel %q has no PromQL expression", panel["title"])
		}
		queries[query] = true
	}
	for _, panelType := range []string{"timeseries", "stat", "gauge"} {
		if !panelTypes[panelType] {
			t.Errorf("Grafana dashboard does not include a %s panel", panelType)
		}
	}
	for _, metric := range []string{
		"casman_http_requests_total", "casman_http_request_duration_seconds_bucket",
		"casman_http_request_size_bytes_bucket", "casman_http_response_size_bytes_bucket",
		"casman_http_active_requests", "casman_db_queries_total",
		"casman_db_query_duration_seconds_bucket", "casman_db_connections_open",
		"casman_db_connections_in_use", "casman_db_errors_total",
		"casman_cache_hits_total", "casman_cache_misses_total", "casman_cache_evictions_total",
		"casman_cache_size", "casman_cache_bytes", "casman_auth_attempts_total",
		"casman_owner_tokens_active", "casman_db_busy_total", "casman_db_write_wait_seconds_bucket",
		"casman_ratelimit_requests_total", "casman_ratelimit_blocked_total", "casman_tor_enabled",
		"casman_tor_running", "casman_tor_circuit_established", "casman_tor_requests_total",
		"casman_system_cpu_usage_percent",
		"casman_scheduler_tasks_total", "casman_scheduler_task_duration_seconds_bucket",
		"casman_scheduler_tasks_running", "casman_scheduler_last_run_timestamp",
		"casman_catalog_man_pages_total", "casman_man_page_api_requests_total",
		"casman_remote_log_dropped_events",
		"casman_system_memory_usage_percent", "casman_system_memory_used_bytes",
		"casman_system_memory_total_bytes", "casman_system_disk_usage_percent",
		"casman_system_disk_used_bytes", "casman_system_disk_total_bytes",
		"casman_go_goroutines", "casman_go_mem_alloc_bytes", "casman_go_mem_sys_bytes",
		"casman_go_gc_runs_total", "casman_go_gc_pause_total_seconds",
		"casman_app_uptime_seconds", "casman_app_start_timestamp", "casman_app_info",
	} {
		found := false
		for query := range queries {
			if strings.Contains(query, metric) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Grafana dashboard does not cover %s", metric)
		}
	}
}

func TestRuntimeMetricsExportAndConfiguration(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Token = "test-token"
	m := New(cfg, "1.0.0", "abc", "2026-01-01")
	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	request.Header.Set("Authorization", "Bearer test-token")
	response := httptest.NewRecorder()
	m.Handler().ServeHTTP(response, request)
	for _, metric := range []string{
		"casman_go_goroutines",
		"casman_go_mem_alloc_bytes",
		"casman_go_mem_sys_bytes",
		"casman_go_gc_runs_total",
		"casman_go_gc_pause_total_seconds",
	} {
		if !strings.Contains(response.Body.String(), metric) {
			t.Errorf("runtime metrics output missing %q", metric)
		}
	}

	cfg.IncludeRuntime = false
	disabled := New(cfg, "1.0.0", "abc", "2026-01-01")
	request = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	request.Header.Set("Authorization", "Bearer test-token")
	response = httptest.NewRecorder()
	disabled.Handler().ServeHTTP(response, request)
	for _, metric := range []string{
		"casman_go_goroutines",
		"casman_go_mem_alloc_bytes",
		"casman_go_mem_sys_bytes",
		"casman_go_gc_runs_total",
		"casman_go_gc_pause_total_seconds",
	} {
		if strings.Contains(response.Body.String(), metric) {
			t.Errorf("runtime metric %q exported when disabled", metric)
		}
	}
}

func TestRuntimeCollectorRunsWithoutSystemMetrics(t *testing.T) {
	cfg := DefaultConfig()
	cfg.IncludeSystem = false
	cfg.Token = "test-token"
	m := New(cfg, "1.0.0", "abc", "2026-01-01")
	if !m.CollectionEnabled() {
		t.Fatal("runtime metrics should enable the periodic collector")
	}
	if m.SystemMetricsEnabled() {
		t.Fatal("system metrics unexpectedly enabled")
	}
	collector := NewSystemCollector(m, t.TempDir(), time.Hour)
	collector.collect()
	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	request.Header.Set("Authorization", "Bearer test-token")
	response := httptest.NewRecorder()
	m.Handler().ServeHTTP(response, request)
	body := response.Body.String()
	if !strings.Contains(body, "casman_go_goroutines") {
		t.Fatal("runtime collector did not publish Go metrics")
	}
	if strings.Contains(body, "casman_system_cpu_usage_percent") {
		t.Fatal("system metrics were exported while disabled")
	}
}

func TestSchedulerAndBusinessMetricsExport(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Token = "test-token"
	m := New(cfg, "1.0.0", "abc", "2026-01-01")
	m.TaskStarted("backup_daily")
	m.TaskFinished("backup_daily", 250*time.Millisecond, nil)
	m.SetCatalogManPages(1234)
	m.RecordHTTPRequest(http.MethodGet, "/api/v1/man/ls", http.StatusOK, time.Millisecond, 0, 64)
	m.RecordHTTPRequest(http.MethodGet, "/api/v2/man/ls", http.StatusOK, time.Millisecond, 0, 64)
	m.RecordHTTPRequest(http.MethodGet, "/api/v2/man", http.StatusOK, time.Millisecond, 0, 64)
	for _, method := range []string{"TRACE", "CONNECT", "invalid method"} {
		m.RecordHTTPRequest(method, "/method-cardinality", http.StatusOK, time.Millisecond, 0, 0)
	}

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, req)
	for _, metric := range []string{
		"casman_scheduler_tasks_total{status=\"success\",task=\"backup_daily\"} 1",
		"casman_scheduler_tasks_running{task=\"backup_daily\"} 0",
		"casman_catalog_man_pages_total 1234",
		"casman_man_page_api_requests_total 2",
		`casman_http_requests_total{method="OTHER",path="/method-cardinality",status="200"} 3`,
	} {
		if !strings.Contains(w.Body.String(), metric) {
			t.Errorf("metrics output missing %q", metric)
		}
	}
}

func TestSystemCollectorSamplesAndStops(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Token = "test-token"
	m := New(cfg, "1.0.0", "abc", "2026-01-01")
	collector := NewSystemCollector(m, t.TempDir(), time.Hour)
	collector.collect()
	collector.Start()
	collector.Stop()
	collector.Stop()
	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	request.Header.Set("Authorization", "Bearer test-token")
	response := httptest.NewRecorder()
	m.Handler().ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), "casman_system_memory_usage_percent") {
		t.Fatal("system collector did not publish memory usage")
	}
}

func TestSetSystemMetrics_NoopWhenDisabled(t *testing.T) {
	cfg := DefaultConfig()
	cfg.IncludeSystem = false
	m := New(cfg, "1.0.0", "abc", "2026-01-01")
	// Should not panic even though the gauges were never registered.
	m.SetSystemMetrics(1, 2, 3, 4)
	m.SetDiskMetrics("/data", 1, 2, 3)
}

func TestNormalizePath(t *testing.T) {
	cases := map[string]string{
		"/api/v1/users/42": "/api/v1/users/:id",
		"/api/v1/users/550e8400-e29b-41d4-a716-446655440000": "/api/v1/users/:id",
		"/api/v1/users": "/api/v1/users",
		"/":             "/",
	}
	for in, want := range cases {
		if got := normalizePath(in); got != want {
			t.Errorf("normalizePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsUUID(t *testing.T) {
	if !isUUID("550e8400-e29b-41d4-a716-446655440000") {
		t.Error("expected valid UUID to match")
	}
	if isUUID("not-a-uuid") {
		t.Error("expected invalid UUID to not match")
	}
	if isUUID("550e8400-e29b-41d4-a716-44665544000g") {
		t.Error("expected invalid hex char to not match")
	}
	if isUUID("550e8400xe29b-41d4-a716-446655440000") {
		t.Error("expected wrong dash position to not match")
	}
}

func TestIsNumericID(t *testing.T) {
	if !isNumericID("12345") {
		t.Error("expected numeric string to match")
	}
	if isNumericID("") {
		t.Error("expected empty string to not match")
	}
	if isNumericID("12a45") {
		t.Error("expected non-numeric to not match")
	}
	if isNumericID(strings.Repeat("1", 21)) {
		t.Error("expected 21-digit string to exceed max length")
	}
}

func TestIsHexDigit(t *testing.T) {
	for _, c := range []byte("0123456789abcdefABCDEF") {
		if !isHexDigit(c) {
			t.Errorf("isHexDigit(%q) = false, want true", c)
		}
	}
	for _, c := range []byte("gGzZ-_ ") {
		if isHexDigit(c) {
			t.Errorf("isHexDigit(%q) = true, want false", c)
		}
	}
}
