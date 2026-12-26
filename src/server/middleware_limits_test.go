package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apimgr/casman/src/config"
	serverlogging "github.com/apimgr/casman/src/server/logging"
)

func TestMaxBodySizeMiddlewareProviderUsesCurrentLimit(t *testing.T) {
	var limit atomic.Int64
	limit.Store(4)
	handler := MaxBodySizeMiddlewareProvider(limit.Load)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	request := func(body string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(body)))
		return recorder
	}
	if response := request("12345"); response.Code != http.StatusRequestEntityTooLarge || !strings.Contains(response.Body.String(), `"error":"CONTENT_TOO_LARGE"`) {
		t.Fatalf("oversized API body response = %d %q, want canonical 413", response.Code, response.Body.String())
	}
	limit.Store(5)
	if response := request("12345"); response.Code != http.StatusNoContent {
		t.Fatalf("body under reloaded limit status = %d, want 204", response.Code)
	}
}

func TestMaxActiveRequestsMiddlewareRejectsWithoutQueueAndUsesReloadedLimit(t *testing.T) {
	var limit atomic.Int64
	limit.Store(1)
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	handler := MaxActiveRequestsMiddlewareProvider(func() int { return int(limit.Load()) })(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	first := httptest.NewRecorder()
	finished := make(chan struct{})
	go func() {
		handler.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/api/v1/search", nil))
		close(finished)
	}()
	<-started
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "/api/v1/search", nil))
	if second.Code != http.StatusServiceUnavailable || second.Header().Get("Retry-After") != "1" || !strings.Contains(second.Body.String(), `"SERVICE_UNAVAILABLE"`) {
		t.Fatalf("over-limit response = %d headers=%v body=%q", second.Code, second.Header(), second.Body.String())
	}
	limit.Store(2)
	third := httptest.NewRecorder()
	thirdFinished := make(chan struct{})
	go func() {
		handler.ServeHTTP(third, httptest.NewRequest(http.MethodGet, "/api/v1/search", nil))
		close(thirdFinished)
	}()
	<-started
	close(release)
	<-finished
	<-thirdFinished
	if third.Code != http.StatusNoContent || first.Code != http.StatusNoContent {
		t.Fatalf("requests under reloaded limit = first %d, third %d; want 204", first.Code, third.Code)
	}
}

func TestRequestFloodClassLimitNormalizesConfiguredWindow(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.RateLimit.Read = config.RateLimitWindow{Requests: 10, Window: 900}
	cfg.Server.RateLimit.Write = config.RateLimitWindow{Requests: 10, Window: 60}
	cfg.Server.RateLimit.Health = config.RateLimitWindow{Requests: 120, Window: 60}
	tests := []struct {
		name   string
		method string
		path   string
		class  string
		limit  int
	}{
		{name: "read rounded up per minute", method: http.MethodGet, path: "/api/v1/search", class: "read", limit: 1},
		{name: "write per minute", method: http.MethodPost, path: "/api/v1/server/contact", class: "write", limit: 10},
		{name: "health per minute", method: http.MethodGet, path: "/healthz", class: "health", limit: 120},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.path, nil)
			class, limit := requestFloodClassLimit(request, cfg)
			if class != test.class || limit != test.limit {
				t.Fatalf("requestFloodClassLimit() = (%q, %d), want (%q, %d)", class, limit, test.class, test.limit)
			}
		})
	}
}

func TestObserveAPIAbuseNormalizesConfiguredWindow(t *testing.T) {
	base := time.Date(2026, time.December, 24, 12, 0, 0, 0, time.UTC)
	limiter := &RateLimiter{
		limits: map[string]rateLimitConfig{
			"read": {limit: 10, window: 15 * time.Minute},
		},
	}
	for attempt := 1; attempt <= 10; attempt++ {
		throttleEnd, triggered, perMinute := limiter.observeAPIAbuse("token-id", "read", base)
		if triggered || !throttleEnd.IsZero() || perMinute != 1 {
			t.Fatalf("attempt %d = (throttle %v, triggered %v, limit %d); want (zero, false, 1)", attempt, throttleEnd, triggered, perMinute)
		}
	}
	throttleEnd, triggered, perMinute := limiter.observeAPIAbuse("token-id", "read", base)
	if !triggered || !throttleEnd.Equal(base.Add(time.Hour)) || perMinute != 1 {
		t.Fatalf("threshold attempt = (throttle %v, triggered %v, limit %d); want (%v, true, 1)", throttleEnd, triggered, perMinute, base.Add(time.Hour))
	}
}

func TestBrowserReportsApplyBothHMACSlidingLimitsBeforeParsing(t *testing.T) {
	var event serverlogging.SecurityEvent
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits: map[string]rateLimitConfig{
			"reports_minute": {limit: 1, window: time.Minute},
			"reports_burst":  {limit: 10, window: 10 * time.Second},
		},
		securityLogger: func(value serverlogging.SecurityEvent) error {
			event = value
			return nil
		},
	}
	endpoint := RateLimitMiddleware(rl)(BrowserReportsRateLimitMiddleware(rl, []byte("stable-test-installation-key"))(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	for attempt := 1; attempt <= 3; attempt++ {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/default", strings.NewReader("malformed"))
		r.Header.Set("Content-Type", "application/reports+json")
		r.RemoteAddr = "192.0.2.22:" + string(rune('0'+attempt))
		w := httptest.NewRecorder()
		endpoint.ServeHTTP(w, r)
		if attempt == 1 && w.Code != http.StatusNoContent {
			t.Fatalf("first attempt status = %d, want 204", w.Code)
		}
		if attempt > 1 && (w.Code != http.StatusTooManyRequests || w.Body.Len() != 0 || w.Header().Get("Retry-After") == "") {
			t.Fatalf("limited attempt %d = %d %q headers=%v", attempt, w.Code, w.Body.String(), w.Header())
		}
	}
	for _, limitType := range []string{"reports_minute", "reports_burst"} {
		var found bool
		for _, entry := range rl.counters {
			if entry.limitType == limitType {
				found = true
				if entry.count != 3 {
					t.Errorf("%s counter = %d, want all three attempts", limitType, entry.count)
				}
			}
		}
		if !found {
			t.Errorf("%s counter was not recorded", limitType)
		}
	}
	if event.Name != "security.rate_limit_exceeded" || event.RemoteIP != "192.0.2.22" || event.Details["limit_type"] != "reports_minute" {
		t.Errorf("security rate-limit event = %#v", event)
	}
}
