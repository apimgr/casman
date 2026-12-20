package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/config"
	serverlogging "github.com/apimgr/casman/src/server/logging"
	"github.com/apimgr/casman/src/server/requestinfo"
	"github.com/go-chi/chi/v5"
)

func TestBrowserReportLogsSanitizedCSPAndAggregateReports(t *testing.T) {
	var events []serverlogging.SecurityEvent
	h := &Handlers{securityLogger: func(event serverlogging.SecurityEvent) error {
		events = append(events, event)
		return nil
	}}
	router := chi.NewRouter()
	router.Post("/api/v1/server/reports/{name}", h.BrowserReport)

	csp := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/csp", strings.NewReader(`{"csp-report":{"blocked-uri":"https://example.test/private?q=secret","violated-directive":"script-src"}}`))
	csp.Header.Set("Content-Type", "application/csp-report")
	csp.RemoteAddr = "192.0.2.9:1234"
	cspResponse := httptest.NewRecorder()
	router.ServeHTTP(cspResponse, csp)
	if cspResponse.Code != http.StatusNoContent || cspResponse.Body.Len() != 0 {
		t.Fatalf("CSP report response = %d %q, want empty 204", cspResponse.Code, cspResponse.Body.String())
	}

	modern := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/default", strings.NewReader(`[{"type":"csp-violation","url":"https://example.test/private?q=secret","body":{"blockedURL":"https://cdn.example.test/private?q=secret","effectiveDirective":"img-src"}},{"type":"deprecation","url":"https://example.test/private?q=secret","body":{"id":"old-api"}}]`))
	modern.Header.Set("Content-Type", "application/reports+json")
	modern.RemoteAddr = "192.0.2.9:1234"
	modernResponse := httptest.NewRecorder()
	router.ServeHTTP(modernResponse, modern)
	if modernResponse.Code != http.StatusNoContent || modernResponse.Body.Len() != 0 {
		t.Fatalf("modern report response = %d %q, want empty 204", modernResponse.Code, modernResponse.Body.String())
	}
	if len(events) != 3 {
		t.Fatalf("security event count = %d, want 3: %#v", len(events), events)
	}
	if events[0].Name != "security.csp_violation" || events[0].RemoteIP != "192.0.2.9" || events[0].Details["blocked_uri"] != "example.test" || events[0].Details["violated_directive"] != "script-src" {
		t.Errorf("legacy CSP event = %#v", events[0])
	}
	if events[1].Name != "security.csp_violation" || events[1].Details["blocked_uri"] != "cdn.example.test" {
		t.Errorf("modern CSP event = %#v", events[1])
	}
	if events[2].Name != "security.browser_report" || events[2].Details["route_name"] != "default" || events[2].Details["media_type"] != "application/reports+json" || events[2].Details["report_count"] != "1" {
		t.Errorf("browser report event = %#v", events[2])
	}
	for _, event := range events {
		encoded, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), "secret") || strings.Contains(string(encoded), "/private") {
			t.Errorf("security event contains a raw report URL: %s", encoded)
		}
	}
}

func TestBrowserReportErrorsAndMalformedPayloads(t *testing.T) {
	h := &Handlers{}
	router := chi.NewRouter()
	router.Post("/api/v1/server/reports/{name}", h.BrowserReport)
	for _, test := range []struct {
		name        string
		contentType string
		body        string
		status      int
		wantError   string
	}{
		{name: "default", contentType: "application/json", body: "{}", status: http.StatusUnsupportedMediaType, wantError: "UNSUPPORTED_MEDIA_TYPE"},
		{name: "other", contentType: "application/reports+json", body: "[]", status: http.StatusNotFound, wantError: "NOT_FOUND"},
	} {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/"+test.name, strings.NewReader(test.body))
		r.Header.Set("Content-Type", test.contentType)
		w := httptest.NewRecorder()
		w.Header().Set("X-Request-ID", "request-id")
		router.ServeHTTP(w, r)
		if w.Code != test.status {
			t.Fatalf("%s status = %d, want %d", test.name, w.Code, test.status)
		}
		var response map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatalf("%s error body is not JSON: %v", test.name, err)
		}
		if response["ok"] != false || response["error"] != test.wantError {
			t.Errorf("%s error envelope = %#v", test.name, response)
		}
		if _, exists := response["request_id"]; exists || len(response) != 3 {
			t.Errorf("%s error body contains fields outside the canonical envelope: %#v", test.name, response)
		}
	}

	for _, test := range []struct {
		name        string
		contentType string
		body        string
	}{
		{name: "csp", contentType: "application/reports+json", body: `[{"type":"csp-violation","body":{"effectiveDirective":"script-src"}}]`},
		{name: "deprecation", contentType: "application/reports+json", body: `[{"type":"deprecation","body":{"id":"old-api"}}]`},
		{name: "intervention", contentType: "application/reports+json", body: `[{"type":"intervention","body":{"id":"feature"}}]`},
		{name: "crash", contentType: "application/reports+json", body: `[{"type":"crash","body":{"message":"private"}}]`},
		{name: "error", contentType: "application/json", body: `{"message":"private"}`},
	} {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/"+test.name, strings.NewReader(test.body))
		r.Header.Set("Content-Type", test.contentType)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
			t.Errorf("%s report response = %d %q, want empty 204", test.name, w.Code, w.Body.String())
		}
	}

	r := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/default", strings.NewReader("not json"))
	r.Header.Set("Content-Type", "application/reports+json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
		t.Fatalf("malformed supported report response = %d %q, want empty 204", w.Code, w.Body.String())
	}
}

func TestBrowserReportUsesTorAuditIdentity(t *testing.T) {
	var event serverlogging.SecurityEvent
	h := &Handlers{securityLogger: func(value serverlogging.SecurityEvent) error {
		event = value
		return nil
	}}
	router := chi.NewRouter()
	router.Post("/api/v1/server/reports/{name}", h.BrowserReport)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/default", strings.NewReader(`[{"type":"deprecation","body":{"id":"old-api"}}]`))
	request.Header.Set("Content-Type", "application/reports+json")
	request.RemoteAddr = "127.0.0.1:9050"
	request = request.WithContext(requestinfo.WithTorRequest(request.Context()))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, request)
	if w.Code != http.StatusNoContent || event.RemoteIP != "tor" {
		t.Fatalf("Tor browser-report response = %d, logged IP = %q", w.Code, event.RemoteIP)
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/default", strings.NewReader(`[{"type":"deprecation","body":{"id":"old-api"}}]`))
	request.Header.Set("Content-Type", "application/reports+json")
	request.RemoteAddr = "127.0.0.1:9050"
	request = request.WithContext(requestinfo.WithTorCircuitID(requestinfo.WithTorRequest(request.Context()), "tor:42"))
	event = serverlogging.SecurityEvent{}
	w = httptest.NewRecorder()
	router.ServeHTTP(w, request)
	if w.Code != http.StatusNoContent || event.RemoteIP != "tor:42" {
		t.Fatalf("circuit browser-report response = %d, logged IP = %q", w.Code, event.RemoteIP)
	}
}

func TestBrowserReportHonorsCSPReportingConfig(t *testing.T) {
	for _, test := range []struct {
		name   string
		config config.WebCSPConfig
	}{
		{name: "disabled", config: config.WebCSPConfig{ReportsEnabled: false, ReportsSampleRate: 1}},
		{name: "zero sample", config: config.WebCSPConfig{ReportsEnabled: true, ReportsSampleRate: 0}},
	} {
		t.Run(test.name, func(t *testing.T) {
			logged := 0
			h := &Handlers{
				cfg:            &config.Config{Sources: map[string]string{}, Web: config.WebConfig{CSP: test.config}},
				securityLogger: func(serverlogging.SecurityEvent) error { logged++; return nil },
			}
			router := chi.NewRouter()
			router.Post("/api/v1/server/reports/{name}", h.BrowserReport)
			request := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/csp", strings.NewReader(`{"csp-report":{"blocked-uri":"https://example.test/private","violated-directive":"script-src"}}`))
			request.Header.Set("Content-Type", "application/csp-report")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
				t.Fatalf("response = %d %q, want empty 204", response.Code, response.Body.String())
			}
			if logged != 0 {
				t.Errorf("logged %d CSP events with reporting disabled or sampled at zero", logged)
			}
		})
	}
}
