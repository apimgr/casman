package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	commonrequestinfo "github.com/apimgr/casman/src/common/requestinfo"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/i2p"
	"github.com/apimgr/casman/src/metrics"
	"github.com/apimgr/casman/src/server/blocklist"
	serverlogging "github.com/apimgr/casman/src/server/logging"
	"github.com/apimgr/casman/src/server/requestinfo"
	"github.com/apimgr/casman/src/swagger"
)

func TestBuildStampMiddlewareAddsPublicHeader(t *testing.T) {
	handler := BuildStampMiddleware(func() string { return "1.2.3-abc" })(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/browse", nil))
	if response.Code != http.StatusNoContent || response.Header().Get("X-Build") != "1.2.3-abc" {
		t.Fatalf("response = %d, X-Build=%q", response.Code, response.Header().Get("X-Build"))
	}
}

func middlewareTestPathParams(routePath string) map[string]swagger.Parameter {
	params := make(map[string]swagger.Parameter)
	for index := 0; index < len(routePath); index++ {
		if routePath[index] != '{' {
			continue
		}
		end := strings.IndexByte(routePath[index+1:], '}')
		if end < 0 {
			break
		}
		name := routePath[index+1 : index+1+end]
		params[name] = swagger.Parameter{Name: name, In: "path", Required: true, Schema: swagger.Schema{Type: "string"}}
		index += end + 1
	}
	return params
}

func TestServerTimingMiddlewareGatesAndReportsRequestStages(t *testing.T) {
	tests := []struct {
		name    string
		mode    string
		debug   bool
		enabled bool
		want    bool
	}{
		{name: "debug enabled", mode: "development", debug: true, enabled: true, want: true},
		{name: "config disabled", mode: "development", debug: true, enabled: false},
		{name: "debug disabled", mode: "development", debug: false, enabled: true},
		{name: "production", mode: "production", debug: true, enabled: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{Server: config.ServerConfig{Mode: test.mode}, Web: config.WebConfig{
				Headers: config.WebHeadersConfig{
					ServerTimingInDebugOnly: test.enabled,
				},
			}}
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				commonrequestinfo.RecordDatabaseDuration(r.Context(), 12*time.Millisecond)
				commonrequestinfo.RecordRenderDuration(r.Context(), 3*time.Millisecond)
				w.Header().Set("Server-Timing", "handler;dur=999")
				w.WriteHeader(http.StatusOK)
			})
			recorder := httptest.NewRecorder()
			middleware := ServerTimingMiddleware(func() *config.Config { return cfg }, func() bool { return test.debug })
			middleware(handler).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))

			got := recorder.Header().Get("Server-Timing")
			if !test.want {
				if got != "" {
					t.Fatalf("Server-Timing = %q, want no header", got)
				}
				return
			}
			for _, want := range []string{"db;dur=12.0", "render;dur=3.0", "total;dur="} {
				if !strings.Contains(got, want) {
					t.Errorf("Server-Timing = %q, want substring %q", got, want)
				}
			}
		})
	}
}

func TestMetricsMiddlewareRecordsAndExcludesProbePaths(t *testing.T) {
	cfg := metrics.DefaultConfig()
	cfg.Token = "metrics-test"
	collector := metrics.New(cfg, "v", "c", "d")
	endpoint := MetricsMiddleware(collector)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("hello"))
	}))
	for _, path := range []string{"/things/42", "/healthz", "/api/v1/server/healthz", "/server/metrics/prometheus"} {
		endpoint.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}
	torRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	torRequest = torRequest.WithContext(requestinfo.WithTorCircuitID(torRequest.Context(), "tor:42"))
	endpoint.ServeHTTP(httptest.NewRecorder(), torRequest)
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer metrics-test")
	recorder := httptest.NewRecorder()
	collector.Handler().ServeHTTP(recorder, req)
	body := recorder.Body.String()
	if !strings.Contains(body, `casman_http_requests_total{method="GET",path="/things/:id",status="418"} 1`) {
		t.Error("request count did not include the recorded request and status")
	}
	if !strings.Contains(body, `casman_http_response_size_bytes_sum{method="GET",path="/things/:id"} 5`) {
		t.Error("response size was not recorded")
	}
	if strings.Contains(body, `path="/healthz"`) || strings.Contains(body, `path="/server/metrics/prometheus"`) {
		t.Error("health or metrics scrape was counted")
	}
	if !strings.Contains(body, "casman_http_active_requests 0") {
		t.Error("active request gauge did not return to zero")
	}
	if !strings.Contains(body, "casman_tor_requests_total 1") {
		t.Error("Tor request counter did not record the hidden-service request")
	}
}

func TestAccessLogMiddlewareRedactsQueriesAndSuppressesHealthyProbes(t *testing.T) {
	dir := t.TempDir()
	manager, err := serverlogging.New(&config.Config{
		Paths: config.PathConfig{LogDir: dir},
		Server: config.ServerConfig{Logs: config.LogsConfig{
			Level: "debug", Defaults: config.LogDefaults{Rotate: "never", Keep: "none"},
			Access:   config.LogKindConfig{Format: "json", Rotate: "never", Keep: "none"},
			Server:   config.LogKindConfig{Format: "text", Rotate: "never", Keep: "none"},
			Error:    config.LogKindConfig{Format: "text", Rotate: "never", Keep: "none"},
			Security: config.LogKindConfig{Format: "text", Rotate: "never", Keep: "none"},
			DebugLog: config.LogKindConfig{Format: "text", Rotate: "never", Keep: "none"},
		}},
	})
	if err != nil {
		t.Fatalf("create log manager: %v", err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close log manager: %v", err)
		}
	})
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	wrapped := RequestIDMiddleware(AccessLogMiddleware(manager)(next))
	wrapped.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/v1/search?term=grep&token=sample-secret", nil))
	wrapped.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
	accessLog, err := os.ReadFile(filepath.Join(dir, "access.log"))
	if err != nil {
		t.Fatalf("read access log: %v", err)
	}
	if strings.Contains(string(accessLog), "sample-secret") || !strings.Contains(string(accessLog), "token=xxxxx") {
		t.Errorf("access log query credential handling failed: %s", accessLog)
	}
	if strings.Count(string(accessLog), "\n") != 1 {
		t.Errorf("successful health probe was not suppressed: %s", accessLog)
	}
}

func TestRobotsDirectiveMiddlewareFailsClosedForNonPublicRoutes(t *testing.T) {
	handler := RobotsDirectiveMiddleware(false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, test := range []struct{ path, want string }{
		{"/", "index, follow"},
		{"/man/linux/1/ls", "index, follow"},
		{"/server/docs/swagger", "index, follow"},
		{"/server/help/mcp", "index, follow"},
		{"/server/security/thanks", "index, follow"},
		{"/server/help/unknown", "noindex, nofollow"},
		{"/api/v1/search", "noindex, nofollow"},
		{"/server/preferences", "noindex, nofollow"},
		{"/server/healthz", "noindex, nofollow"},
		{"/server/unknown", "noindex, nofollow"},
	} {
		t.Run(test.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
			if got := response.Header().Get("X-Robots-Tag"); got != test.want {
				t.Fatalf("X-Robots-Tag = %q, want %q", got, test.want)
			}
		})
	}
	forced := RobotsDirectiveMiddleware(true)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	response := httptest.NewRecorder()
	forced.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if got := response.Header().Get("X-Robots-Tag"); got != "noindex, nofollow" {
		t.Fatalf("forced X-Robots-Tag = %q, want noindex, nofollow", got)
	}
}

func TestRobotsDirectiveMiddlewareProviderUsesCurrentPolicy(t *testing.T) {
	noIndex := false
	handler := RobotsDirectiveMiddlewareProvider(func() bool { return noIndex })(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	for _, want := range []string{"index, follow", "noindex, nofollow"} {
		if want == "noindex, nofollow" {
			noIndex = true
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
		if got := response.Header().Get("X-Robots-Tag"); got != want {
			t.Fatalf("X-Robots-Tag = %q, want %q", got, want)
		}
	}
}

func TestNegotiateFormat_QueryParam(t *testing.T) {
	cases := map[string]ResponseFormat{
		"json": FormatJSON,
		"text": FormatText,
		"txt":  FormatText,
		"html": FormatHTML,
	}
	for q, want := range cases {
		r := httptest.NewRequest("GET", "/?format="+q, nil)
		if got := negotiateFormat(r); got != want {
			t.Errorf("negotiateFormat(format=%s) = %q, want %q", q, got, want)
		}
	}
}

func TestNegotiateFormat_API(t *testing.T) {
	tests := []struct {
		name   string
		path   string
		accept string
		ua     string
		want   ResponseFormat
	}{
		{name: "default browser", path: "/api/v1/search", ua: "Mozilla/5.0", want: FormatJSON},
		{name: "explicit JSON beats HTTP tool", path: "/api/v1/search", accept: "application/json", ua: "curl/8.0", want: FormatJSON},
		{name: "explicit text", path: "/api/v1/search", accept: "text/plain", want: FormatText},
		{name: "unsupported Accept uses HTTP tool detection", path: "/api/v1/search", accept: "text/html", ua: "curl/8.0", want: FormatText},
		{name: "lookalike JSON media type uses HTTP tool detection", path: "/api/v1/search", accept: "application/jsonp", ua: "curl/8.0", want: FormatText},
		{name: "zero-quality JSON uses HTTP tool detection", path: "/api/v1/search", accept: "application/json;q=0", ua: "curl/8.0", want: FormatText},
		{name: "invalid-quality JSON uses HTTP tool detection", path: "/api/v1/search", accept: "application/json;q=1.1", ua: "curl/8.0", want: FormatText},
		{name: "JSON media type parameters are accepted", path: "/api/v1/search", accept: "text/plain, application/json; charset=utf-8", ua: "curl/8.0", want: FormatJSON},
		{name: "noninteractive default", path: "/api/v1/search", ua: "curl/8.0", want: FormatText},
		{name: "wildcard Accept is noninteractive default", path: "/api/v1/search", accept: "*/*", ua: "curl/8.0", want: FormatText},
		{name: "empty user agent", path: "/api/v1/search", want: FormatText},
		{name: "txt suffix beats JSON", path: "/api/v1/search.txt", accept: "application/json", ua: "Mozilla/5.0", want: FormatText},
		{name: "API ignores frontend query format", path: "/api/v1/search?format=html", ua: "Mozilla/5.0", want: FormatJSON},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, test.path, nil)
			if test.accept != "" {
				r.Header.Set("Accept", test.accept)
			}
			r.Header.Set("User-Agent", test.ua)
			if got := negotiateFormat(r); got != test.want {
				t.Errorf("negotiateFormat() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestNegotiateFormatClientTypes(t *testing.T) {
	tests := []struct {
		name   string
		path   string
		accept string
		ua     string
		want   ResponseFormat
	}{
		{name: "our client gets frontend JSON", path: "/server/about", ua: "casman-cli/1.2.3", want: FormatJSON},
		{name: "Python HTTP tool gets API text", path: "/api/v1/stats", ua: "python-requests/2.32", want: FormatText},
		{name: "empty user agent gets API text", path: "/api/v1/stats", want: FormatText},
		{name: "empty user agent gets frontend HTML", path: "/server/about", want: FormatHTML},
		{name: "text browser gets API text", path: "/api/v1/stats", accept: "text/html", ua: "Lynx/2.9", want: FormatText},
		{name: "explicit HTML beats HTTP tool", path: "/server/about", accept: "text/html", ua: "curl/8.0", want: FormatHTML},
		{name: "text browser remains HTML on frontend", path: "/server/about", accept: "text/html", ua: "Lynx/2.9", want: FormatHTML},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Header.Set("Accept", test.accept)
			request.Header.Set("User-Agent", test.ua)
			if got := negotiateFormat(request); got != test.want {
				t.Errorf("negotiateFormat() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestNegotiateFormat_AcceptHeader(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Accept", "application/json")
	if got := negotiateFormat(r); got != FormatJSON {
		t.Errorf("negotiateFormat(Accept json) = %q, want json", got)
	}

	r = httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Accept", "text/plain")
	if got := negotiateFormat(r); got != FormatText {
		t.Errorf("negotiateFormat(Accept text/plain) = %q, want text", got)
	}
}

func TestNegotiateFormat_CLIClient(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", "curl/8.0")
	if got := negotiateFormat(r); got != FormatText {
		t.Errorf("negotiateFormat(curl) = %q, want text", got)
	}
}

func TestNegotiateFormat_DefaultHTML(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", "Mozilla/5.0")
	if got := negotiateFormat(r); got != FormatHTML {
		t.Errorf("negotiateFormat(browser) = %q, want html", got)
	}
}

func TestGetResponseFormat_Default(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	if got := GetResponseFormat(r); got != FormatHTML {
		t.Errorf("GetResponseFormat(no context) = %q, want html (default)", got)
	}
}

func TestContentNegotiationMiddleware(t *testing.T) {
	var got ResponseFormat
	h := ContentNegotiationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = GetResponseFormat(r)
	}))
	r := httptest.NewRequest("GET", "/api/x", nil)
	r.Header.Set("User-Agent", "Mozilla/5.0")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if got != FormatJSON {
		t.Errorf("format in context = %q, want json", got)
	}
	if w.Header().Get("Vary") != "Accept, User-Agent" {
		t.Error("expected Vary: Accept, User-Agent header")
	}
}

func TestContentNegotiationMiddlewareKeepsMCPJSON(t *testing.T) {
	for _, path := range []string{"/api/v1/server/mcp", "/api/mcp", "/mcp", "/api/v1/server/mcp.txt", "/api/mcp.txt", "/mcp.txt"} {
		t.Run(path, func(t *testing.T) {
			var got ResponseFormat
			h := ContentNegotiationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = GetResponseFormat(r)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"ok":true}`))
			}))
			r := httptest.NewRequest(http.MethodPost, path, nil)
			r.Header.Set("Accept", "text/plain")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if got != FormatJSON || w.Header().Get("Content-Type") != "application/json" || w.Body.String() != `{"ok":true}` {
				t.Fatalf("MCP negotiation = (%q, %q, %q)", got, w.Header().Get("Content-Type"), w.Body.String())
			}
		})
	}
}

func TestContentNegotiationMiddlewareSerializesAPIJSONToText(t *testing.T) {
	handler := ContentNegotiationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/items" {
			t.Errorf("path = %q, expected stripped API path", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"name":"Ada","count":2}`))
	}))
	r := httptest.NewRequest(http.MethodGet, "/api/v1/items.txt", nil)
	r.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("response = (%d, %q)", w.Code, w.Header().Get("Content-Type"))
	}
	if want := "OK: Retrieved successfully\nname: Ada\ncount: 2\n"; w.Body.String() != want {
		t.Fatalf("body = %q, want %q", w.Body.String(), want)
	}
}

func TestEveryRegisteredAPIHandlerSupportsTextSuffix(t *testing.T) {
	registry := newRoutableServer(t).swagger.Registry()
	checked := 0
	for _, route := range registry.Routes() {
		if !strings.HasPrefix(route.Path, "/api/") {
			continue
		}
		path := concreteRoutePattern(route.Path)
		if isMCPRequestPath(path) || isBrowserReportPath(path) {
			continue
		}
		checked++
		for _, variant := range []struct {
			name   string
			path   string
			accept string
		}{
			{name: "suffix", path: path + ".txt", accept: "application/json"},
			{name: "accept", path: path, accept: "text/plain"},
		} {
			t.Run(route.Method+" "+route.Path+"/"+variant.name, func(t *testing.T) {
				called := false
				handler := ContentNegotiationMiddlewareWithRegistry(registry)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					called = true
					if r.URL.Path != path {
						t.Errorf("handler path = %q, want %q", r.URL.Path, path)
					}
					if isMetricsEndpointPath(r.URL.Path) {
						w.Header().Set("Content-Type", "text/plain; version=0.0.4")
						_, _ = w.Write([]byte("casman_test_metric 1\n"))
						return
					}
					w.Header().Set("Content-Type", "application/json; charset=utf-8")
					_, _ = w.Write([]byte(`{"ok":true,"data":{"value":"accepted"}}`))
				}))
				request := httptest.NewRequest(route.Method, variant.path, nil)
				request.Header.Set("Accept", variant.accept)
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)
				if route.Binary != "" {
					if variant.name == "suffix" {
						if called || response.Code != http.StatusNotFound || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
							t.Fatalf("binary .txt response = called:%t status:%d content-type:%q", called, response.Code, response.Header().Get("Content-Type"))
						}
					} else if !called || response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "application/json") {
						t.Fatalf("binary Accept response = called:%t status:%d content-type:%q", called, response.Code, response.Header().Get("Content-Type"))
					}
					return
				}
				if isMetricsEndpointPath(path) {
					if !called || response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; version=0.0.4" || response.Body.String() != "casman_test_metric 1\n" {
						t.Fatalf("metrics response = called:%t status:%d content-type:%q body:%q", called, response.Code, response.Header().Get("Content-Type"), response.Body.String())
					}
					return
				}
				if !called || response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
					t.Fatalf("text response = called:%t status:%d content-type:%q", called, response.Code, response.Header().Get("Content-Type"))
				}
			})
		}
	}
	if checked == 0 {
		t.Fatal("route registry had no eligible API operations")
	}
}

func TestContentNegotiationMiddlewarePreservesAPIErrorStatus(t *testing.T) {
	handler := ContentNegotiationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not_found","message":"Page not found"}`))
	}))
	r := httptest.NewRequest(http.MethodGet, "/api/v1/missing", nil)
	r.Header.Set("Accept", "text/plain")
	r.Header.Set("User-Agent", "Mozilla/5.0")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
	if want := i18n.Translate("en", "api_text.error_label") + ": NOT_FOUND: Page not found\n"; w.Body.String() != want {
		t.Fatalf("body = %q, want %q", w.Body.String(), want)
	}
}

func TestSerializeAPITextFormatsNestedValuesAndObjectLists(t *testing.T) {
	object := serializeAPIText([]byte(`{"stats":{"requests_24h":45678},"features":["tor","i2p"]}`), http.StatusOK, http.MethodGet)
	if want := "OK: Retrieved successfully\nstats.requests_24h: 45678\nfeatures: tor, i2p\n"; object != want {
		t.Fatalf("object text = %q, want %q", object, want)
	}
	list := serializeAPIText([]byte(`[{"name":"first"},{"name":"second"}]`), http.StatusOK, http.MethodGet)
	if want := "OK: 2 items found\nname: first\n\nname: second\n"; list != want {
		t.Fatalf("list text = %q, want %q", list, want)
	}
}

func TestSerializeAPITextUsesResponseModelFieldOrder(t *testing.T) {
	type item struct {
		Name  string `json:"name"`
		Count int    `json:"count"`
	}
	type response struct {
		Items []item `json:"items"`
		Total int    `json:"total"`
	}
	route := &swagger.Route{Operation: swagger.Operation{}, Response: response{}}
	got := serializeAPITextWithRoute([]byte(`{"total":2,"items":[{"count":1,"name":"first"},{"count":2,"name":"second"}]}`), http.StatusOK, http.MethodGet, route)
	want := "OK: Retrieved successfully\nitems[0].name: first\nitems[0].count: 1\n\nitems[1].name: second\nitems[1].count: 2\ntotal: 2\n"
	if got != want {
		t.Fatalf("model-ordered text = %q, want %q", got, want)
	}
}

func TestSerializeAPITextFormatsScalarAndPrimaryResponses(t *testing.T) {
	scalar := serializeAPIText([]byte(`42`), http.StatusOK, http.MethodGet)
	if want := "OK: Retrieved successfully\nvalue: 42\n"; scalar != want {
		t.Fatalf("scalar text = %q, want %q", scalar, want)
	}
	primary := serializeAPITextWithRoute([]byte(`{"data":{"content_text":"line one\nline two"}}`), http.StatusOK, http.MethodGet, &swagger.Route{Operation: swagger.Operation{Primary: "data.content_text"}})
	if want := "line one\nline two\n"; primary != want {
		t.Fatalf("primary text = %q, want %q", primary, want)
	}
	customMessage := serializeAPITextWithRoute([]byte(`{"count":0}`), http.StatusOK, http.MethodPost, &swagger.Route{Operation: swagger.Operation{Message: "Token issued"}})
	if want := "OK: Token issued\ncount: 0\n"; customMessage != want {
		t.Fatalf("custom-message text = %q, want %q", customMessage, want)
	}
}

func TestSerializeAPITextLocalizesMessagesAndHTTPFallbacks(t *testing.T) {
	route := &swagger.Route{Operation: swagger.Operation{OperationID: "getHomepage", Message: "Homepage data retrieved."}}
	localizedRoute := serializeAPITextWithRouteLanguage([]byte(`{"count":1}`), http.StatusOK, http.MethodGet, route, "es")
	if want := "OK: Datos de la página de inicio recuperados.\ncount: 1\n"; localizedRoute != want {
		t.Fatalf("localized route message = %q, want %q", localizedRoute, want)
	}
	localizedDefault := serializeAPITextWithRouteLanguage([]byte(`{"count":1}`), http.StatusOK, http.MethodGet, nil, "es")
	if want := "OK: Recuperado correctamente\ncount: 1\n"; localizedDefault != want {
		t.Fatalf("localized default message = %q, want %q", localizedDefault, want)
	}
	localizedStatus := serializeAPITextWithRouteLanguage(nil, http.StatusNotFound, http.MethodGet, nil, "es")
	errorLabel := i18n.Translate("es", "api_text.error_label")
	wantStatus := errorLabel + ": HTTP_ERROR: " + i18n.Translate("es", "errors.not_found") + "\n"
	if localizedStatus != wantStatus {
		t.Fatalf("localized HTTP status fallback = %q, want %q", localizedStatus, wantStatus)
	}
	localizedStructuredError := serializeAPITextWithRouteLanguage([]byte(`{"error":"NOT_FOUND","message":"No encontrado."}`), http.StatusNotFound, http.MethodGet, nil, "es")
	if want := errorLabel + ": NOT_FOUND: No encontrado.\n"; localizedStructuredError != want {
		t.Fatalf("localized structured error = %q, want %q", localizedStructuredError, want)
	}
	localizedMalformedError := serializeAPITextWithRouteLanguage([]byte("not-json"), http.StatusBadRequest, http.MethodGet, nil, "es")
	if want := errorLabel + ": HTTP_ERROR: not-json\n"; localizedMalformedError != want {
		t.Fatalf("localized malformed error = %q, want %q", localizedMalformedError, want)
	}
	localizedList := serializeAPITextWithRouteLanguage([]byte("["+strings.Repeat("0,", 1233)+"0]"), http.StatusOK, http.MethodGet, nil, "es")
	if !strings.HasPrefix(localizedList, "OK: Se encontraron 1.234 elementos\n") {
		t.Fatalf("localized list count = %q", localizedList[:min(len(localizedList), 80)])
	}
}

func TestContentNegotiationUsesRoutePrimaryFieldForText(t *testing.T) {
	registry := swagger.NewRouteRegistry()
	if err := registry.Add(swagger.Route{Method: http.MethodGet, Path: "/api/v1/man/{name}", Operation: swagger.Operation{Primary: "content_text"}, PathParams: middlewareTestPathParams("/api/v1/man/{name}")}); err != nil {
		t.Fatal(err)
	}
	handler := ContentNegotiationMiddlewareWithRegistry(registry)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"name":"ls","content_text":"list directory contents"}`))
	}))
	r := httptest.NewRequest(http.MethodGet, "/api/v1/man/ls.txt", nil)
	r.Header.Set("Accept", "text/plain")
	r.Header.Set("User-Agent", "Mozilla/5.0")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if got, want := w.Body.String(), "list directory contents\n"; got != want {
		t.Fatalf("primary text = %q, want %q", got, want)
	}
}

func TestContentNegotiationLocalizesAPIRouteMessage(t *testing.T) {
	registry := swagger.NewRouteRegistry()
	if err := registry.Add(swagger.Route{
		Method: http.MethodGet,
		Path:   "/api/v1/homepage",
		Operation: swagger.Operation{
			OperationID: "getHomepage",
			Message:     "Homepage data retrieved.",
		},
	}); err != nil {
		t.Fatal(err)
	}
	handler := ContentNegotiationMiddlewareWithRegistry(registry)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"count":1}`))
	}))
	r := httptest.NewRequest(http.MethodGet, "/api/v1/homepage.txt?lang=es", nil)
	r.Header.Set("Accept", "text/plain")
	r.Header.Set("User-Agent", "Mozilla/5.0")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if want := "OK: Datos de la página de inicio recuperados.\ncount: 1\n"; w.Body.String() != want {
		t.Fatalf("localized API text = %q, want %q", w.Body.String(), want)
	}
}

func TestRegistryRouteMetadataDrivesTextSerialization(t *testing.T) {
	registry := swagger.NewRouteRegistry()
	if err := registry.Add(swagger.Route{Method: http.MethodGet, Path: "/api/v1/man/{name}", PathParams: middlewareTestPathParams("/api/v1/man/{name}")}); err != nil {
		t.Fatal(err)
	}
	route, ok := registry.Lookup(http.MethodGet, "/api/v1/man/ls")
	if !ok {
		t.Fatal("registered route was not found")
	}
	route.Primary = "content_text"
	route.Message = "Canonical registry message"
	if err := registry.Update(route); err != nil {
		t.Fatalf("update route contract: %v", err)
	}
	updated, ok := registry.Lookup(http.MethodGet, "/api/v1/man/ls")
	if !ok {
		t.Fatal("updated route was not found")
	}
	got := serializeAPITextWithRoute([]byte(`{"content_text":"manual text","name":"ls"}`), http.StatusOK, http.MethodGet, &updated)
	if want := "manual text\n"; got != want {
		t.Fatalf("registry-driven text output = %q, want %q", got, want)
	}
}

func TestContentNegotiationMiddlewarePreservesBinaryAPIResponse(t *testing.T) {
	registry := swagger.New("1.0.0", "https://example.test").Registry()
	if route, ok := registry.Lookup(http.MethodGet, "/api/v1/cli/binaries/casman-cli-linux-amd64"); !ok || route.Binary != "application/octet-stream" {
		t.Fatalf("CLI binary route contract = %+v, found=%t", route, ok)
	}
	handler := ContentNegotiationMiddlewareWithRegistry(registry)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0x00, 0x01, 0x02})
	}))
	for _, userAgent := range []string{"Mozilla/5.0", "curl/8.0"} {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/casman-cli-linux-amd64", nil)
		r.Header.Set("Accept", "text/plain")
		r.Header.Set("User-Agent", userAgent)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/octet-stream" || w.Body.String() != string([]byte{0x00, 0x01, 0x02}) {
			t.Fatalf("binary response for %q = (%d, %q, %q)", userAgent, w.Code, w.Header().Get("Content-Type"), w.Body.String())
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/casman-cli-linux-amd64.txt", nil)
	r.Header.Set("Accept", "text/plain")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), i18n.Translate("en", "api_text.error_label")+": NOT_FOUND:") {
		t.Fatalf("binary .txt response = (%d, %q)", w.Code, w.Body.String())
	}
}

func TestContentNegotiationFormatsFrontendHTMLForHTTPTools(t *testing.T) {
	endpoint := ContentNegotiationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><html><body><h1>About Casman</h1><p>A man page catalog.</p><script>unsafe()</script></body></html>"))
	}))
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.Header.Set("User-Agent", "curl/8.0")
	response := httptest.NewRecorder()
	endpoint.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("response = (%d, %q), want 200 text/plain", response.Code, response.Header().Get("Content-Type"))
	}
	body := response.Body.String()
	if !strings.Contains(body, "ABOUT CASMAN") || !strings.Contains(body, "A man page catalog.") || strings.Contains(body, "<html") || strings.Contains(body, "unsafe()") {
		t.Fatalf("unexpected formatted response: %q", body)
	}
}

func TestContentNegotiationServesNoJSHTMLForTextBrowsers(t *testing.T) {
	endpoint := ContentNegotiationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<html><body><form action="/search" method="get"><input name="q"><button type="submit">Search</button></form><script src="/static/js/app.js"></script></body></html>`)
	}))
	request := httptest.NewRequest(http.MethodGet, "/server/search", nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("User-Agent", "Lynx/2.9")
	response := httptest.NewRecorder()
	endpoint.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("response = (%d, %q), want 200 text/html", response.Code, response.Header().Get("Content-Type"))
	}
	body := response.Body.String()
	for _, expected := range []string{"data-render-mode=\"no-js\"", `action="/search"`, `name="q"`} {
		if !strings.Contains(body, expected) {
			t.Errorf("no-JS HTML missing %q: %s", expected, body)
		}
	}
	if strings.Contains(body, "<script") {
		t.Errorf("no-JS HTML contains a script element: %s", body)
	}
}

func TestContentNegotiationForFrontendJSONUsesPairedAPIRoutes(t *testing.T) {
	registry := swagger.NewRouteRegistry()
	for _, routePath := range []string{"/api/v2", "/api/v2/homepage", "/api/v2/server/about", "/api/v2/server/healthz", "/api/v2/server/swagger", "/api/v2/man/{name}", "/api/v2/browse", "/api/v2/browse/{section}", "/api/v2/browse/os/{os}"} {
		if err := registry.Add(swagger.Route{Method: http.MethodGet, Path: routePath, PathParams: middlewareTestPathParams(routePath)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []struct {
		frontend string
		api      string
	}{
		{frontend: "/", api: "/api/v2/homepage"},
		{frontend: "/server/about", api: "/api/v2/server/about"},
		{frontend: "/healthz", api: "/api/v2/server/healthz"},
		{frontend: "/server/docs/swagger", api: "/api/v2/server/swagger"},
		{frontend: "/man/ls", api: "/api/v2/man/ls"},
		{frontend: "/browse", api: "/api/v2/browse"},
		{frontend: "/browse/1", api: "/api/v2/browse/1"},
		{frontend: "/browse/os/linux", api: "/api/v2/browse/os/linux"},
	} {
		request := httptest.NewRequest(http.MethodGet, test.frontend, nil)
		if got, _, ok := pairedAPIPath(registry, request.Method, request.URL.Path); !ok || got != test.api {
			t.Errorf("pairedAPIPath(%q) = (%q, %t), want %q", test.frontend, got, ok, test.api)
		}
	}

	endpoint := ContentNegotiationMiddlewareWithRegistry(registry)(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/v2/server/about" {
			t.Errorf("handler path = %q, want paired API path", request.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, `{"title":"About"}`)
	}))
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	endpoint.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json; charset=utf-8" || response.Body.String() != `{"title":"About"}` {
		t.Fatalf("paired JSON response = (%d, %q, %q)", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
}

func TestContentNegotiationKeepsManPageJSONExportOnFrontendHandler(t *testing.T) {
	registry := swagger.NewRouteRegistry()
	if err := registry.Add(swagger.Route{Method: http.MethodGet, Path: "/api/v1/man/{os}/{section}/{name}", PathParams: middlewareTestPathParams("/api/v1/man/{os}/{section}/{name}")}); err != nil {
		t.Fatal(err)
	}
	endpoint := ContentNegotiationMiddlewareWithRegistry(registry)(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/man/linux/1/ls.json" {
			t.Errorf("handler path = %q, want explicit frontend export path", request.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, `{"name":"ls","section":"1","platform":"linux","content_text":"list directory contents"}`)
	}))
	request := httptest.NewRequest(http.MethodGet, "/man/linux/1/ls.json", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	endpoint.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"name":"ls"`) {
		t.Fatalf("explicit JSON export = (%d, %q)", response.Code, response.Body.String())
	}
}

func TestContentNegotiationRejectsJSONForUnpairedPage(t *testing.T) {
	registry := swagger.NewRouteRegistry()
	endpoint := ContentNegotiationMiddlewareWithRegistry(registry)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<html><body>not a JSON representation</body></html>`)
	}))
	request := httptest.NewRequest(http.MethodGet, "/server/preferences/bookmarks", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	endpoint.ServeHTTP(response, request)
	if response.Code != http.StatusNotAcceptable || response.Header().Get("Content-Type") != "application/json; charset=utf-8" || !strings.Contains(response.Body.String(), "NOT_ACCEPTABLE") {
		t.Fatalf("unpaired JSON response = (%d, %q, %q)", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
}

func TestContentNegotiationPairsBookmarkFormActionsWithJSONAPIs(t *testing.T) {
	registry := swagger.NewRouteRegistry()
	for _, path := range []string{
		"/api/v1/server/preferences/bookmarks/import",
		"/api/v1/server/preferences/bookmarks/manage",
	} {
		if err := registry.Add(swagger.Route{Method: http.MethodPost, Path: path}); err != nil {
			t.Fatal(err)
		}
	}
	endpoint := ContentNegotiationMiddlewareWithRegistry(registry)(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if !strings.HasPrefix(request.URL.Path, "/api/v1/server/preferences/bookmarks/") {
			t.Errorf("JSON form action reached path %q", request.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	for _, path := range []string{
		"/server/preferences/bookmarks/import",
		"/server/preferences/bookmarks/manage",
	} {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, path, nil)
			request.Header.Set("Accept", "application/json")
			response := httptest.NewRecorder()
			endpoint.ServeHTTP(response, request)
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json; charset=utf-8" || response.Body.String() != `{"ok":true}` {
				t.Fatalf("paired JSON action response = (%d, %q, %q)", response.Code, response.Header().Get("Content-Type"), response.Body.String())
			}
		})
	}
}

func TestContentNegotiationRejectsJSONForOwnerTokenShell(t *testing.T) {
	endpoint := ContentNegotiationMiddlewareWithRegistry(swagger.NewRouteRegistry())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("owner-token shell must not reach an unpaired JSON handler")
	}))
	request := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	endpoint.ServeHTTP(response, request)
	if response.Code != http.StatusNotAcceptable || !strings.Contains(response.Body.String(), "NOT_ACCEPTABLE") {
		t.Fatalf("owner-token JSON response = (%d, %q)", response.Code, response.Body.String())
	}
}

func TestContentNegotiationPreservesBinarySuccessAndNegotiatesBinaryErrors(t *testing.T) {
	registry := swagger.NewRouteRegistry()
	if err := registry.Add(swagger.Route{
		Method: http.MethodGet, Path: "/api/v1/files/{name}", Operation: swagger.Operation{Binary: "application/octet-stream"}, PathParams: middlewareTestPathParams("/api/v1/files/{name}"),
	}); err != nil {
		t.Fatal(err)
	}

	t.Run("binary success remains unchanged", func(t *testing.T) {
		endpoint := ContentNegotiationMiddlewareWithRegistry(registry)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte{0x00, 0x01, 0x02})
		}))
		request := httptest.NewRequest(http.MethodGet, "/api/v1/files/archive", nil)
		request.Header.Set("Accept", "text/plain")
		request.Header.Set("User-Agent", "curl/8.0")
		response := httptest.NewRecorder()
		endpoint.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/octet-stream" {
			t.Fatalf("binary response = (%d, %q)", response.Code, response.Header().Get("Content-Type"))
		}
		if got, want := response.Body.Bytes(), []byte{0x00, 0x01, 0x02}; !bytes.Equal(got, want) {
			t.Fatalf("binary body = %v, want %v", got, want)
		}
	})

	t.Run("binary error is serialized as text", func(t *testing.T) {
		endpoint := ContentNegotiationMiddlewareWithRegistry(registry)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"not_found","message":"file not found"}`)
		}))
		request := httptest.NewRequest(http.MethodGet, "/api/v1/files/missing", nil)
		request.Header.Set("Accept", "text/plain")
		request.Header.Set("User-Agent", "curl/8.0")
		response := httptest.NewRecorder()
		endpoint.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Fatalf("error response = (%d, %q)", response.Code, response.Header().Get("Content-Type"))
		}
		if got, want := response.Body.String(), i18n.Translate("en", "api_text.error_label")+": NOT_FOUND: file not found\n"; got != want {
			t.Fatalf("text error = %q, want %q", got, want)
		}
	})

	t.Run("text suffix is not available for binary routes", func(t *testing.T) {
		endpoint := ContentNegotiationMiddlewareWithRegistry(registry)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			t.Fatal("binary route handler must not receive a .txt request")
		}))
		request := httptest.NewRequest(http.MethodGet, "/api/v1/files/archive.txt", nil)
		request.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		endpoint.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Fatalf("binary text-suffix response = (%d, %q), want 404 text/plain", response.Code, response.Header().Get("Content-Type"))
		}
		if got, want := response.Body.String(), i18n.Translate("en", "api_text.error_label")+": NOT_FOUND: The requested resource was not found.\n"; got != want {
			t.Fatalf("binary text-suffix body = %q, want %q", got, want)
		}
	})
}

func TestContentNegotiationMiddlewarePreservesMetricsServiceMediaTypes(t *testing.T) {
	for _, path := range []string{"/api/v1/server/metrics/grafana", "/api/v12/server/metrics/grafana", "/api/metrics/loki"} {
		t.Run(path, func(t *testing.T) {
			handler := ContentNegotiationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"data":[]}`))
			}))
			request := httptest.NewRequest(http.MethodGet, path, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Header().Get("Content-Type") != "application/json" || response.Body.String() != `{"data":[]}` {
				t.Fatalf("metrics response was negotiated: Content-Type=%q body=%q", response.Header().Get("Content-Type"), response.Body.String())
			}
		})
	}
}

func TestPathSecurityMiddleware_BlocksTraversal(t *testing.T) {
	h := PathSecurityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler should not run for traversal attempt")
	}))
	r := httptest.NewRequest("GET", "/../etc/passwd", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/%2e%2e/secret", nil)
	apiResponse := httptest.NewRecorder()
	h.ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusBadRequest || !strings.Contains(apiResponse.Body.String(), `"error":"BAD_REQUEST"`) {
		t.Errorf("API traversal response = %d %q, want canonical 400", apiResponse.Code, apiResponse.Body.String())
	}
}

func TestWriteRequestErrorUsesRouteProtocol(t *testing.T) {
	for _, test := range []struct {
		name      string
		path      string
		status    int
		wantField string
		wantValue string
	}{
		{name: "REST", path: "/api/v1/items", status: http.StatusRequestEntityTooLarge, wantField: "error", wantValue: "CONTENT_TOO_LARGE"},
		{name: "GraphQL", path: "/api/v1/server/graphql", status: http.StatusRequestEntityTooLarge, wantField: "errors", wantValue: "The request body exceeds the maximum allowed size."},
		{name: "MCP authentication", path: "/api/v1/server/mcp", status: http.StatusUnauthorized, wantField: "jsonrpc", wantValue: "2.0"},
		{name: "MCP unparsed request", path: "/api/v1/server/mcp", status: http.StatusRequestEntityTooLarge, wantField: "error", wantValue: "CONTENT_TOO_LARGE"},
		{name: "frontend", path: "/items", status: http.StatusRequestEntityTooLarge, wantField: "message", wantValue: "The request body exceeds the maximum allowed size."},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, test.path, nil)
			response := httptest.NewRecorder()
			message := "Request body too large"
			if test.status == http.StatusUnauthorized {
				message = "Valid Bearer token required"
			}
			code := "CONTENT_TOO_LARGE"
			if test.name == "MCP authentication" {
				code = "UNAUTHORIZED"
			}
			writeRequestError(response, request, test.status, code, message)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d", response.Code, test.status)
			}
			if test.name == "frontend" {
				if response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(response.Body.String(), test.wantValue) {
					t.Fatalf("frontend error = %q %q", response.Header().Get("Content-Type"), response.Body.String())
				}
				return
			}
			var body map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatalf("error response is not JSON: %v", err)
			}
			switch test.name {
			case "REST":
				if body["ok"] != false || body[test.wantField] != test.wantValue {
					t.Errorf("REST error = %#v", body)
				}
			case "MCP unparsed request":
				if body["ok"] != false || body[test.wantField] != test.wantValue {
					t.Errorf("unparsed MCP error = %#v", body)
				}
			case "GraphQL":
				errors, ok := body["errors"].([]any)
				if !ok || len(errors) != 1 {
					t.Errorf("GraphQL error = %#v", body)
					return
				}
				graphqlError, ok := errors[0].(map[string]any)
				if !ok || graphqlError["message"] != test.wantValue {
					t.Errorf("GraphQL error = %#v", body)
					return
				}
				extensions, ok := graphqlError["extensions"].(map[string]any)
				if !ok || extensions["code"] != "CONTENT_TOO_LARGE" {
					t.Errorf("GraphQL error extensions = %#v", graphqlError["extensions"])
				}
			case "MCP authentication":
				if body[test.wantField] != test.wantValue || body["error"] == nil || response.Header().Get("WWW-Authenticate") != "Bearer" {
					t.Errorf("MCP auth error = %#v headers=%v", body, response.Header())
				}
			}
		})
	}
}

func TestPathSecurityMiddleware_NormalizesPath(t *testing.T) {
	var gotPath string
	h := PathSecurityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
	}))
	r := httptest.NewRequest("GET", "//foo//bar", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if gotPath != "/foo/bar" {
		t.Errorf("normalized path = %q, want /foo/bar", gotPath)
	}
}

func TestURLNormalizeMiddleware_RedirectsTrailingSlash(t *testing.T) {
	h := URLNormalizeMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler should not run before redirect")
	}))
	r := httptest.NewRequest("GET", "/foo/?x=1", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301", w.Code)
	}
	loc := w.Header().Get("Location")
	if loc != "/foo?x=1" {
		t.Errorf("Location = %q, want /foo?x=1", loc)
	}
}

func TestURLNormalizeMiddleware_RootPassesThrough(t *testing.T) {
	called := false
	h := URLNormalizeMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	r := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if !called {
		t.Error("expected handler to run for root path")
	}
}

func TestBaseURLPrefixMiddlewareRoutesOnlyConfiguredPrefix(t *testing.T) {
	h := BaseURLPrefixMiddleware(func() string { return "/manuals" })(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.URL.Path)
	}))
	for input, want := range map[string]struct {
		code int
		body string
	}{"/manuals": {http.StatusOK, "/"}, "/manuals/search": {http.StatusOK, "/search"}, "/search": {http.StatusNotFound, i18n.Translate("en", "errors.not_found") + "\n"}, "/manuals-other": {http.StatusNotFound, i18n.Translate("en", "errors.not_found") + "\n"}} {
		r := httptest.NewRequest(http.MethodGet, input, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want.code || w.Body.String() != want.body {
			t.Errorf("request %q = (%d, %q), want (%d, %q)", input, w.Code, w.Body.String(), want.code, want.body)
		}
	}
	spanishRequest := httptest.NewRequest(http.MethodGet, "/search", nil)
	spanishRequest.Header.Set("Accept-Language", "es")
	spanishResponse := httptest.NewRecorder()
	h.ServeHTTP(spanishResponse, spanishRequest)
	if spanishResponse.Code != http.StatusNotFound || spanishResponse.Body.String() != i18n.Translate("es", "errors.not_found")+"\n" {
		t.Errorf("Spanish out-of-prefix response = (%d, %q)", spanishResponse.Code, spanishResponse.Body.String())
	}
	normalize := BaseURLPrefixMiddleware(func() string { return "/manuals" })(URLNormalizeMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("trailing slash request should redirect")
	})))
	r := httptest.NewRequest(http.MethodGet, "/manuals/search/", nil)
	w := httptest.NewRecorder()
	normalize.ServeHTTP(w, r)
	if w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "/manuals/search" {
		t.Fatalf("prefixed trailing slash response = (%d, %q)", w.Code, w.Header().Get("Location"))
	}
}

func TestSecurityHeadersMiddleware(t *testing.T) {
	h := SecurityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	r := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	for _, hdr := range []string{"X-Content-Type-Options", "X-Frame-Options", "X-XSS-Protection", "Referrer-Policy", "X-Permitted-Cross-Domain-Policies", "Origin-Agent-Cluster", "Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy", "Cross-Origin-Resource-Policy", "Permissions-Policy", "Content-Security-Policy"} {
		if w.Header().Get(hdr) == "" {
			t.Errorf("missing header %s", hdr)
		}
	}
	for _, hdr := range []string{"Reporting-Endpoints", "Report-To", "NEL"} {
		if w.Header().Get(hdr) == "" {
			t.Errorf("missing reporting header %s", hdr)
		}
	}
	if got := w.Header().Get("Content-Security-Policy"); !strings.Contains(got, "report-uri http://example.com/api/v1/server/reports/csp") || !strings.Contains(got, "report-to default") {
		t.Errorf("CSP reporting directives missing: %q", got)
	}
	if got := w.Header().Get("Reporting-Endpoints"); !strings.Contains(got, "/api/v1/server/reports/default") || !strings.Contains(got, "/api/v1/server/reports/nel") {
		t.Errorf("reporting endpoints do not use default API version: %q", got)
	}
	if w.Header().Get("Strict-Transport-Security") != "" {
		t.Error("HSTS should not be set for plain HTTP")
	}
}

func TestSecurityHeadersMiddlewareUsesConfiguredReportURLBuilder(t *testing.T) {
	h := SecurityHeadersMiddlewareWithReportURLBuilder(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), "v2", func(_ *http.Request, path string) string {
		return "https://canonical.example" + path
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	for _, path := range []string{"/api/v2/server/reports/default", "/api/v2/server/reports/nel", "/api/v2/server/reports/csp"} {
		if !strings.Contains(w.Header().Get("Reporting-Endpoints")+w.Header().Get("Report-To")+w.Header().Get("Content-Security-Policy"), "https://canonical.example"+path) {
			t.Errorf("report URL %q missing from reporting headers", path)
		}
	}
}

func TestSecurityHeadersMiddlewareUsesWebPolicyAndDevelopmentReportOnly(t *testing.T) {
	for _, test := range []struct {
		name       string
		explicit   bool
		wantHeader string
	}{
		{name: "development default", wantHeader: "Content-Security-Policy-Report-Only"},
		{name: "explicit enforce", explicit: true, wantHeader: "Content-Security-Policy"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{
				Sources: map[string]string{},
				Server:  config.ServerConfig{Mode: "development"},
				Web: config.WebConfig{
					HSTS: config.WebHSTSConfig{Enabled: true, MaxAgeSeconds: 123},
					CSP:  config.WebCSPConfig{Enabled: true, Mode: "enforce", ScriptSrcExtra: "https://widgets.example", ReportsEnabled: true},
					Headers: config.WebHeadersConfig{
						NEL: config.WebNELConfig{Enabled: false},
					},
				},
			}
			if test.explicit {
				cfg.Sources["web.csp.mode"] = "server.yml"
			}
			handler := SecurityHeadersMiddlewareWithConfigProvider(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}), "v3", func(_ *http.Request, path string) string {
				return "https://public.example" + path
			}, func() *config.Config { return cfg })
			request := httptest.NewRequest(http.MethodGet, "https://public.example/", nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)

			if response.Header().Get(test.wantHeader) == "" {
				t.Errorf("missing expected CSP header %s", test.wantHeader)
			}
			otherHeader := "Content-Security-Policy"
			if test.wantHeader == otherHeader {
				otherHeader = "Content-Security-Policy-Report-Only"
			}
			if response.Header().Get(otherHeader) != "" {
				t.Errorf("unexpected CSP header %s", otherHeader)
			}
			if !strings.Contains(response.Header().Get(test.wantHeader), "script-src 'self' https://widgets.example") || !strings.Contains(response.Header().Get(test.wantHeader), "upgrade-insecure-requests") {
				t.Errorf("CSP policy omitted configured source or HTTPS upgrade: %q", response.Header().Get(test.wantHeader))
			}
			if got := response.Header().Get("Strict-Transport-Security"); got != "max-age=123" {
				t.Errorf("HSTS = %q, want max-age=123", got)
			}
			if response.Header().Get("NEL") != "" || strings.Contains(response.Header().Get("Reporting-Endpoints"), "nel=") {
				t.Errorf("disabled NEL was advertised: NEL=%q Reporting-Endpoints=%q", response.Header().Get("NEL"), response.Header().Get("Reporting-Endpoints"))
			}
		})
	}
}

func TestSecurityHeadersCSPAddsOnlySelectedCaptchaProviderOutsideOverlays(t *testing.T) {
	cfg := &config.Config{
		Sources: map[string]string{},
		Server:  config.ServerConfig{Pages: config.PagesConfig{Contact: config.PageContactConfig{Captcha: "recaptcha"}}},
		Web:     config.WebConfig{CSP: config.WebCSPConfig{Enabled: true, Mode: "enforce", ScriptSrcOverride: "'self' https://custom.example"}},
	}
	handler := SecurityHeadersMiddlewareWithConfigProvider(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), "v1", func(_ *http.Request, path string) string { return "https://example.test" + path }, func() *config.Config { return cfg })
	request := httptest.NewRequest(http.MethodGet, "https://example.test/server/contact", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	policy := response.Header().Get("Content-Security-Policy")
	for _, directive := range []string{
		"script-src 'self' https://custom.example https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/",
		"frame-src 'self' https://www.google.com/recaptcha/ https://recaptcha.google.com/recaptcha/",
		"connect-src 'self' https://example.test https://www.google.com/recaptcha/",
	} {
		if !strings.Contains(policy, directive) {
			t.Errorf("provider CSP directive %q is missing from %q", directive, policy)
		}
	}
	if !strings.Contains(policy, "https://www.google.com/recaptcha/") || !strings.Contains(policy, "https://www.gstatic.com/recaptcha/") {
		t.Fatalf("reCAPTCHA hosts are missing from selected-provider CSP: %q", policy)
	}
	if strings.Contains(policy, "hcaptcha") {
		t.Fatalf("unselected hCaptcha hosts appear in CSP: %q", policy)
	}

	torRequest := httptest.NewRequest(http.MethodGet, "https://example.test/server/contact", nil)
	torRequest = torRequest.WithContext(requestinfo.WithTorCircuitID(torRequest.Context(), "tor:captcha"))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, torRequest)
	if policy = response.Header().Get("Content-Security-Policy"); strings.Contains(policy, "recaptcha") || strings.Contains(policy, "gstatic") {
		t.Fatalf("clearnet CAPTCHA hosts appear in Tor CSP: %q", policy)
	}

	i2pRequest := i2p.WithI2PRequest(httptest.NewRequest(http.MethodGet, "http://example.b32.i2p/server/contact", nil))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, i2pRequest)
	if policy = response.Header().Get("Content-Security-Policy"); strings.Contains(policy, "recaptcha") || strings.Contains(policy, "gstatic") {
		t.Fatalf("clearnet CAPTCHA hosts appear in I2P CSP: %q", policy)
	}
}

func TestSecurityHeadersCSPIncludesSampledTrustedProxyOrigins(t *testing.T) {
	cfg := &config.Config{Sources: map[string]string{}, URLDetection: config.URLDetectionConfig{Learning: true, MinSamples: 2, SampleWindow: "5m"}, Web: config.WebConfig{CSP: config.WebCSPConfig{Enabled: true, Mode: "enforce"}}}
	learner := newProxyOriginLearner()
	h := SecurityHeadersMiddlewareWithConfigProviderAndLearner(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), "v1", func(*http.Request, string) string { return "https://local.example/" }, func() *config.Config { return cfg }, learner)
	for attempt := 0; attempt < 2; attempt++ {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("X-Forwarded-Host", "public.example:8443")
		r.Header.Set("X-Forwarded-Proto", "https")
		r = r.WithContext(requestinfo.WithTrustedProxy(r.Context(), true))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if attempt == 0 && strings.Contains(w.Header().Get("Content-Security-Policy"), "public.example:8443") {
			t.Fatal("trusted proxy origin appeared before its sample threshold")
		}
		if attempt == 1 && !strings.Contains(w.Header().Get("Content-Security-Policy"), "https://public.example:8443") {
			t.Fatalf("sampled trusted proxy origin missing from CSP: %q", w.Header().Get("Content-Security-Policy"))
		}
	}
}

func TestPrivacySignalMiddlewareHonorsGPCByDefaultAndDNTByOptIn(t *testing.T) {
	for _, test := range []struct {
		name    string
		config  *config.Config
		headers map[string]string
		want    string
	}{
		{name: "GPC default", config: &config.Config{}, headers: map[string]string{"Sec-GPC": "1"}, want: "sec-gpc"},
		{name: "DNT configured", config: &config.Config{Sources: map[string]string{}, Web: config.WebConfig{Headers: config.WebHeadersConfig{HonorSecGPC: false, HonorDNT: true}}}, headers: map[string]string{"Sec-GPC": "1", "DNT": "1"}, want: "dnt"},
		{name: "DNT default ignored", config: &config.Config{}, headers: map[string]string{"DNT": "1"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var audited string
			var observed string
			endpoint := PrivacySignalMiddlewareWithConfigProvider(func() *config.Config { return test.config }, func(signal string, _ *http.Request) {
				audited = signal
			})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				observed = requestinfo.PrivacySignal(r.Context())
				w.WriteHeader(http.StatusNoContent)
			}))
			request := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
			for header, value := range test.headers {
				request.Header.Set(header, value)
			}
			response := httptest.NewRecorder()
			endpoint.ServeHTTP(response, request)
			if observed != test.want || audited != test.want {
				t.Errorf("privacy signal observed/audited = %q/%q, want %q", observed, audited, test.want)
			}
		})
	}
}

func TestWriteRequestErrorUsesConfiguredLanguageFallback(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/items", nil)
	request = request.WithContext(i18n.WithRequestLanguageFallback(request.Context(), "es", []string{"en", "es"}))
	response := httptest.NewRecorder()
	writeRequestError(response, request, http.StatusRequestEntityTooLarge, "CONTENT_TOO_LARGE", "Request body exceeds the maximum allowed size.")
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("error response is not JSON: %v", err)
	}
	if body["message"] != "El cuerpo de la solicitud supera el tamaño máximo permitido." {
		t.Fatalf("localized API error message = %#v", body["message"])
	}
}

func TestSecFetchValidationRejectsOnlyCrossSiteFrontendStateChanges(t *testing.T) {
	var event serverlogging.SecurityEvent
	called := false
	endpoint := SecFetchValidationMiddleware(func() *config.Config { return &config.Config{} }, func(value serverlogging.SecurityEvent) error {
		event = value
		return nil
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, test := range []struct {
		name, method, path, fetchSite, authorization string
		status                                       int
	}{
		{name: "absent legacy header", method: http.MethodPost, path: "/server/preferences", status: http.StatusNoContent},
		{name: "same origin", method: http.MethodPost, path: "/server/preferences", fetchSite: "same-origin", status: http.StatusNoContent},
		{name: "cross site frontend", method: http.MethodPost, path: "/server/preferences", fetchSite: "cross-site", status: http.StatusForbidden},
		{name: "cross site API", method: http.MethodPost, path: "/api/v1/server/preferences", fetchSite: "cross-site", status: http.StatusNoContent},
		{name: "cross site bearer frontend", method: http.MethodPost, path: "/server/preferences", fetchSite: "cross-site", authorization: "Bearer owner-token", status: http.StatusNoContent},
	} {
		t.Run(test.name, func(t *testing.T) {
			called = false
			request := httptest.NewRequest(test.method, test.path, nil)
			if test.fetchSite != "" {
				request.Header.Set("Sec-Fetch-Site", test.fetchSite)
			}
			if test.authorization != "" {
				request.Header.Set("Authorization", test.authorization)
			}
			response := httptest.NewRecorder()
			endpoint.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d", response.Code, test.status)
			}
			if called != (test.status == http.StatusNoContent) {
				t.Errorf("downstream called = %t for status %d", called, test.status)
			}
			if test.status == http.StatusForbidden && event.Name != "security.suspicious_activity" {
				t.Errorf("rejection event = %+v", event)
			}
		})
	}
}

func TestSecFetchValidationHonorsCSRFExemptPaths(t *testing.T) {
	cfg := &config.Config{Sources: map[string]string{}, Server: config.ServerConfig{CSRF: config.CSRFConfig{ExemptPaths: []string{"/callbacks/*"}}}, Web: config.WebConfig{Headers: config.WebHeadersConfig{SecFetchValidation: true}}}
	called := false
	endpoint := SecFetchValidationMiddleware(func() *config.Config { return cfg }, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodPost, "/callbacks/provider", nil)
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	response := httptest.NewRecorder()
	endpoint.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || !called {
		t.Fatalf("exempt route response = %d, handler called=%t", response.Code, called)
	}
}

func TestSecFetchValidationChecksFramePolicyAndTokenActionGesture(t *testing.T) {
	cfg := &config.Config{
		Sources: map[string]string{},
		Server:  config.ServerConfig{CSRF: config.CSRFConfig{Enabled: true}},
		Web: config.WebConfig{
			Headers: config.WebHeadersConfig{SecFetchValidation: true},
			CSP:     config.WebCSPConfig{Enabled: true, FrameAncestorsOverride: "'self'"},
		},
	}
	endpoint := SecFetchValidationMiddleware(func() *config.Config { return cfg }, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	for _, test := range []struct {
		name, method, path, fetchSite, fetchDest, fetchUser string
		status                                              int
	}{
		{name: "same-origin iframe allowed by self", method: http.MethodGet, path: "/server/help", fetchSite: "same-origin", fetchDest: "iframe", status: http.StatusNoContent},
		{name: "cross-site iframe blocked by self", method: http.MethodGet, path: "/server/help", fetchSite: "cross-site", fetchDest: "iframe", status: http.StatusForbidden},
		{name: "missing fetch site is legacy pass-through", method: http.MethodGet, path: "/server/help", fetchDest: "iframe", status: http.StatusNoContent},
		{name: "token action requires user gesture", method: http.MethodPost, path: "/server/preferences/token/reveal", fetchUser: "?0", status: http.StatusForbidden},
		{name: "user-initiated token action allowed", method: http.MethodPost, path: "/server/preferences/token/reveal", fetchUser: "?1", status: http.StatusNoContent},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.path, nil)
			if test.fetchSite != "" {
				request.Header.Set("Sec-Fetch-Site", test.fetchSite)
			}
			if test.fetchDest != "" {
				request.Header.Set("Sec-Fetch-Dest", test.fetchDest)
			}
			if test.fetchUser != "" {
				request.Header.Set("Sec-Fetch-User", test.fetchUser)
			}
			response := httptest.NewRecorder()
			endpoint.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Errorf("status = %d, want %d; body=%s", response.Code, test.status, response.Body.String())
			}
		})
	}

	cfg.Web.CSP.FrameAncestorsOverride = "'self' https://embed.example"
	request := httptest.NewRequest(http.MethodGet, "/server/help", nil)
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	request.Header.Set("Sec-Fetch-Dest", "iframe")
	response := httptest.NewRecorder()
	endpoint.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("allow-listed external iframe status = %d, want 204", response.Code)
	}
}

func TestSecurityHeadersMiddleware_HSTSOnForwardedHTTPS(t *testing.T) {
	h := SecurityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Strict-Transport-Security") == "" {
		t.Error("expected HSTS header when forwarded proto is https")
	}
	if got := w.Header().Get("Strict-Transport-Security"); got != "max-age=63072000; includeSubDomains; preload" {
		t.Errorf("HSTS = %q, want two-year preload policy", got)
	}
}

func TestSecurityHeadersMiddleware_IgnoresUntrustedForwardedHTTPS(t *testing.T) {
	h := SecurityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Strict-Transport-Security") != "" {
		t.Error("untrusted forwarded proto must not enable HSTS")
	}
}

func TestTorRequestUsesCircuitIDAndTorSafeHeaders(t *testing.T) {
	h := SecurityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, want := clientIP(r), "tor:456"; got != want {
			t.Errorf("clientIP = %q, want %q", got, want)
		}
	}))
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:9050"
	r.Header.Set("X-Forwarded-For", "203.0.113.99")
	r = r.WithContext(requestinfo.WithTorCircuitID(r.Context(), "tor:456"))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if got := w.Header().Get("Strict-Transport-Security"); got != "" {
		t.Errorf("Tor response HSTS = %q, want absent", got)
	}
	if got := w.Header().Get("Content-Security-Policy"); strings.Contains(got, "https:") {
		t.Errorf("Tor response CSP permits third-party HTTPS assets: %q", got)
	}
	if kind, id := getRateLimitKey(r); id != "tor:456" {
		t.Errorf("rate limit key = (%q, %q), expected Tor circuit identity", kind, id)
	}
}

func TestTorRequestWithoutExportedCircuitNeverUsesPeerIP(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/api/v1/items", nil)
	r.RemoteAddr = "127.0.0.1:9050"
	r.Header.Set("X-Forwarded-For", "203.0.113.99")
	r = r.WithContext(requestinfo.WithTorRequest(r.Context()))
	if got := clientIP(r); got != "tor" {
		t.Errorf("clientIP = %q, want generic Tor identity", got)
	}
	if _, got := getRateLimitKey(r); got != "tor" {
		t.Errorf("rate-limit identity = %q, want generic Tor identity", got)
	}
}

func TestGeoIPBlockEmitsCountrySecurityEvent(t *testing.T) {
	geo := &fakeGeoIP{available: true, blocked: map[string]bool{"203.0.113.5": true}, country: map[string]string{"203.0.113.5": "XZ"}}
	var got serverlogging.SecurityEvent
	handler := GeoIPMiddlewareWithSecurityLogger(geo, func(event serverlogging.SecurityEvent) error {
		got = event
		return nil
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	r := httptest.NewRequest(http.MethodGet, "/private", nil)
	r.RemoteAddr = "203.0.113.5:4321"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, r)
	if response.Code != http.StatusForbidden {
		t.Fatalf("GeoIP response status = %d, want 403", response.Code)
	}
	if got.Name != "security.country_blocked" || got.RemoteIP != "203.0.113.5" || got.Endpoint != "/private" || got.Details["country_code"] != "XZ" {
		t.Fatalf("GeoIP security event = %#v, want denied IP, endpoint, and country only", got)
	}
}

func TestIPAccessAllowlistPrecedesBlockedNetworks(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Security.Allowlist = []config.IPNetworkEntry{{CIDR: "192.0.2.0/24"}}
	cfg.Server.Security.IPBlock.Addresses = []config.IPNetworkEntry{{CIDR: "192.0.2.10/32"}}
	var allowed bool
	handler := IPAccessMiddleware(func() *config.Config { return cfg })(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowed = IsAllowlisted(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	r := httptest.NewRequest(http.MethodGet, "/private", nil)
	r.RemoteAddr = "192.0.2.10:4321"
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent || !allowed {
		t.Fatalf("overlapping block and allowlist response = %d, allowlisted=%t; want allowed", w.Code, allowed)
	}
}

func TestBlocklistMiddlewareRejectsIPAndAllowlistBypasses(t *testing.T) {
	directory := t.TempDir()
	manager := blocklist.NewManager(blocklist.Config{Directory: directory, Enabled: true, AutoUpdate: false})
	cacheBlocklist(t, directory, "firehol_level1", "203.0.113.9/32\n")
	if err := manager.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.Security.Blocklists = config.BlocklistsConfig{Enabled: true, Action: "reject", LogBlocked: true}
	called := false
	handler := IPAccessMiddleware(func() *config.Config { return cfg })(BlocklistMiddleware(manager, func() *config.Config { return cfg }, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	})))
	r := httptest.NewRequest(http.MethodGet, "/private", nil)
	r.RemoteAddr = "203.0.113.9:4321"
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || called {
		t.Fatalf("blocked response=%d downstream=%t", w.Code, called)
	}
	cfg.Server.Security.Allowlist = []config.IPNetworkEntry{{CIDR: "203.0.113.9/32"}}
	r = httptest.NewRequest(http.MethodGet, "/private", nil)
	r.RemoteAddr = "203.0.113.9:4321"
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("allowlisted response=%d, want 204", w.Code)
	}
}

func TestBlocklistMiddlewareMatchesSubmittedEmailAndRestoresBody(t *testing.T) {
	directory := t.TempDir()
	manager := blocklist.NewManager(blocklist.Config{Directory: directory, Enabled: true, AutoUpdate: false, Sources: []blocklist.Source{{ID: "domains", Type: blocklist.SourceDomain, URL: "https://example.com/list", Enabled: true}}})
	cacheBlocklist(t, directory, "firehol_level1", "203.0.113.9/32\n")
	cacheBlocklist(t, directory, "domains", "*.blocked.example\n")
	if err := manager.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.Security.Blocklists = config.BlocklistsConfig{Enabled: true, Action: "reject"}
	called := false
	handler := BlocklistMiddleware(manager, func() *config.Config { return cfg }, nil)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		called = true
		body, _ := io.ReadAll(r.Body)
		if string(body) != `{"email":"person@example.test"}` {
			t.Errorf("downstream body = %s", body)
		}
	}))
	r := httptest.NewRequest(http.MethodPost, "/contact", strings.NewReader(`{"email":"person@mail.blocked.example"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || called {
		t.Fatalf("domain block response=%d downstream=%t", w.Code, called)
	}
	r = httptest.NewRequest(http.MethodPost, "/contact", strings.NewReader(`{"email":"person@example.test"}`))
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if !called {
		t.Fatal("unblocked request did not reach its handler")
	}
}

func TestBlocklistDropClosesLiveHTTPConnection(t *testing.T) {
	directory := t.TempDir()
	manager := blocklist.NewManager(blocklist.Config{Directory: directory, Enabled: true, AutoUpdate: false})
	cacheBlocklist(t, directory, "firehol_level1", "203.0.113.9/32\n")
	if err := manager.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.Security.Blocklists = config.BlocklistsConfig{Enabled: true, Action: "drop"}
	handler := realIPMiddlewareWithTrustedProxies(nil, nil)(BlocklistMiddleware(manager, func() *config.Config { return cfg }, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("blocked request reached downstream handler")
	})))
	server := httptest.NewServer(handler)
	defer server.Close()
	request, err := http.NewRequest(http.MethodGet, server.URL+"/blocked", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Forwarded-For", "203.0.113.9")
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Do(request)
	if response != nil {
		_ = response.Body.Close()
	}
	if err == nil {
		t.Fatal("drop action returned an HTTP response instead of closing the connection")
	}
}

func cacheBlocklist(t *testing.T, directory, id, data string) {
	t.Helper()
	if err := os.MkdirAll(directory, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, id+".txt"), []byte(data), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, id+".last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
}

func TestIPAccessBlocksUnallowlistedIPv4AndIPv6(t *testing.T) {
	for _, test := range []struct {
		name string
		cidr string
		ip   string
	}{
		{name: "IPv4", cidr: "198.51.100.0/24", ip: "198.51.100.9:4321"},
		{name: "IPv6", cidr: "2001:db8:1::/48", ip: "[2001:db8:1::5]:4321"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Server.Security.IPBlock.Addresses = []config.IPNetworkEntry{{CIDR: test.cidr}}
			handler := IPAccessMiddleware(func() *config.Config { return cfg })(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("blocked request reached downstream handler")
			}))
			r := httptest.NewRequest(http.MethodGet, "/api/v1/private", nil)
			r.RemoteAddr = test.ip
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"error":"FORBIDDEN"`) {
				t.Errorf("blocked API response = %d %q, want canonical 403", w.Code, w.Body.String())
			}
		})
	}
}

func TestAllowlistDoesNotBypassAuthentication(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Security.Allowlist = []config.IPNetworkEntry{{CIDR: "192.0.2.10/32"}}
	var reachedAuth bool
	handler := IPAccessMiddleware(func() *config.Config { return cfg })(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reachedAuth = true
		if !IsAllowlisted(r.Context()) {
			t.Error("authentication handler lost allowlist context")
		}
		http.Error(w, "authentication required", http.StatusUnauthorized)
	}))
	r := httptest.NewRequest(http.MethodGet, "/admin", nil)
	r.RemoteAddr = "192.0.2.10:4321"
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if !reachedAuth || w.Code != http.StatusUnauthorized {
		t.Fatalf("allowlisted unauthenticated request reached=%t status=%d; want auth handler and 401", reachedAuth, w.Code)
	}
}

func TestAllowlistBypassesRateAndCountryBlocking(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Security.Allowlist = []config.IPNetworkEntry{{CIDR: "203.0.113.5/32"}}
	limiter := NewRateLimiter()
	limiter.SetLimit("global_burst", 1, time.Minute)
	for index := 0; index < 2; index++ {
		var gotCountry string
		handler := IPAccessMiddleware(func() *config.Config { return cfg })(RateLimitMiddleware(limiter)(GeoIPMiddleware(&fakeGeoIP{
			available: true, blocked: map[string]bool{"203.0.113.5": true}, country: map[string]string{"203.0.113.5": "XZ"},
		})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotCountry = GetCountry(r)
			w.WriteHeader(http.StatusNoContent)
		}))))
		r := httptest.NewRequest(http.MethodGet, "/private", nil)
		r.RemoteAddr = "203.0.113.5:4321"
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusNoContent || gotCountry != "" {
			t.Fatalf("allowlisted request %d response=%d country=%q; want rate and GeoIP bypass", index, w.Code, gotCountry)
		}
	}
}

func TestRequestIDMiddleware_GeneratesID(t *testing.T) {
	var gotID string
	h := RequestIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotID = GetRequestID(r)
	}))
	r := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if gotID == "" {
		t.Error("expected generated request ID")
	}
	if w.Header().Get("X-Request-ID") != gotID {
		t.Error("response header should match context request ID")
	}
}

func TestRequestIDMiddleware_UsesClientProvided(t *testing.T) {
	var gotID string
	h := RequestIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotID = GetRequestID(r)
	}))
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-Request-ID", "client-supplied-id")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if gotID != "client-supplied-id" {
		t.Errorf("gotID = %q, want client-supplied-id", gotID)
	}
}

func TestGetRequestID_NoContext(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	if got := GetRequestID(r); got != "" {
		t.Errorf("GetRequestID(no context) = %q, want empty", got)
	}
}

func TestCORSMiddleware_SetsHeaders(t *testing.T) {
	called := false
	h := CORSMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Origin", "https://example.com")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Error("expected default wildcard origin")
	}
	if w.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Error("wildcard origins must not allow credentials")
	}
	if !called {
		t.Error("expected downstream handler to run for non-OPTIONS request")
	}
}

func TestCORSMiddleware_Preflight(t *testing.T) {
	called := false
	h := CORSMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
	r := httptest.NewRequest("OPTIONS", "/", nil)
	r.Header.Set("Origin", "https://example.com")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Errorf("status = %d, want 204", w.Code)
	}
	if got := w.Header().Get("Access-Control-Allow-Methods"); !strings.Contains(got, "HEAD") {
		t.Errorf("Access-Control-Allow-Methods = %q, want HEAD", got)
	}
	if called {
		t.Error("downstream handler should not run for OPTIONS preflight")
	}
}

func TestCORSMiddlewareUsesMatchedRouteMethods(t *testing.T) {
	matcher := func(request *http.Request) []string {
		if request.URL.Path == "/api/items" {
			return []string{http.MethodPost, http.MethodOptions}
		}
		return nil
	}
	handler := corsMiddlewareWithRouteMethods(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("preflight must not reach the route handler")
	}), func(*http.Request) (*config.CORSConfig, []string) {
		return &config.CORSConfig{AllowedOrigins: []string{"*"}}, []string{"*"}
	}, matcher)
	request := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodOptions, path, nil)
		r.Header.Set("Origin", "https://client.example")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, r)
		return response
	}
	if response := request("/api/items"); response.Code != http.StatusNoContent || response.Header().Get("Access-Control-Allow-Methods") != "POST, OPTIONS" {
		t.Fatalf("matched route preflight = %d, methods %q", response.Code, response.Header().Get("Access-Control-Allow-Methods"))
	}
	if response := request("/missing"); response.Code != http.StatusNotFound || response.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("unmatched route preflight = %d, origin %q", response.Code, response.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestCORSMiddlewareWithConfig_AllowsConfiguredCredentials(t *testing.T) {
	cfg := &config.CORSConfig{AllowedOrigins: []string{"https://example.com"}, MaxAge: 900}
	h := CORSMiddlewareWithConfig(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), cfg)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Origin", "https://example.com")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Access-Control-Allow-Origin") != "https://example.com" || w.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatal("configured origin should be echoed with credentials")
	}
	if w.Header().Get("Access-Control-Max-Age") != "86400" {
		t.Fatalf("max-age = %q, want fixed 86400", w.Header().Get("Access-Control-Max-Age"))
	}
}

func TestCORSMiddlewareWithConfig_RejectsUnlistedOrigin(t *testing.T) {
	cfg := &config.CORSConfig{AllowedOrigins: []string{"https://allowed.example"}}
	h := CORSMiddlewareWithConfig(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), cfg)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Origin", "https://other.example")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Access-Control-Allow-Origin") != "" || w.Header().Get("Vary") != "Origin" {
		t.Fatalf("unexpected CORS response headers: %v", w.Header())
	}
}

func TestCORSMiddlewareWithConfigProviderUsesCurrentPolicy(t *testing.T) {
	cfg := &config.CORSConfig{AllowedOrigins: []string{"https://old.example"}}
	h := CORSMiddlewareWithConfigProvider(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}), func() *config.CORSConfig { return cfg })
	request := func(origin string) string {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Header().Get("Access-Control-Allow-Origin")
	}
	if got := request("https://old.example"); got != "https://old.example" {
		t.Fatalf("old config origin = %q, want allowed", got)
	}
	cfg = &config.CORSConfig{AllowedOrigins: []string{"https://new.example"}}
	if got := request("https://new.example"); got != "https://new.example" {
		t.Fatalf("reloaded config origin = %q, want allowed", got)
	}
	if got := request("https://old.example"); got != "" {
		t.Fatalf("old origin after reload = %q, want rejected", got)
	}
}

func TestCORSMiddlewareResolvesFQDNAndTrustedProxyOrigins(t *testing.T) {
	t.Setenv("DOMAIN", "public.example.com,docs.example.com")
	cfg := &config.Config{URLDetection: config.URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m"}, Server: config.ServerConfig{FQDN: "app.example", CORS: config.CORSConfig{AllowedOrigins: []string{"fqdn"}}}}
	cfg.Sources = map[string]string{}
	learner := newProxyOriginLearner()
	h := SecurityHeadersMiddlewareWithConfigProviderAndLearner(CORSMiddlewareWithRuntimeConfigProviderAndLearner(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), func() *config.Config { return cfg }, learner), "v1", func(*http.Request, string) string { return "https://app.example/" }, func() *config.Config { return cfg }, learner)
	request := func(origin, forwardedHost string, trusted bool) string {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Origin", origin)
		if forwardedHost != "" {
			r.Header.Set("X-Forwarded-Host", forwardedHost)
			r.Header.Set("X-Forwarded-Proto", "https")
		}
		if trusted {
			r = r.WithContext(requestinfo.WithTrustedProxy(r.Context(), true))
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Header().Get("Access-Control-Allow-Origin")
	}
	for _, origin := range []string{"https://app.example", "https://public.example.com", "https://docs.example.com"} {
		if got := request(origin, "", false); got != origin {
			t.Errorf("configured FQDN origin %q resolved to %q", origin, got)
		}
	}
	if got := request("https://proxy.example", "proxy.example", false); got != "" {
		t.Fatalf("untrusted forwarded host was allowed: %q", got)
	}
	if got := request("https://proxy.example", "proxy.example", true); got != "" {
		t.Fatalf("proxy origin was learned before meeting its sample threshold: %q", got)
	}
	for range 2 {
		request("https://proxy.example", "proxy.example", true)
	}
	if got := request("https://proxy.example", "proxy.example", true); got != "https://proxy.example" {
		t.Fatalf("trusted forwarded host was not allowed: %q", got)
	}
}

func TestCORSMiddlewareRemoteUsesDomainAndTrustedProxyHosts(t *testing.T) {
	t.Setenv("DOMAIN", "public.example.com")
	cfg := &config.Config{Server: config.ServerConfig{FQDN: "app.example", CORS: config.CORSConfig{AllowedOrigins: []string{"remote"}}}}
	h := CORSMiddlewareWithRuntimeConfigProvider(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), func() *config.Config { return cfg })
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Origin", "https://public.example.com")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Access-Control-Allow-Origin") != "https://public.example.com" {
		t.Fatalf("remote mode did not allow DOMAIN origin: %v", w.Header())
	}
	r = httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Origin", "https://app.example")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("remote mode allowed configured FQDN without a trusted proxy: %v", w.Header())
	}
}

func TestCORSMiddlewareListPolicyAllowsCredentialsAndEmptyDisables(t *testing.T) {
	for _, test := range []struct {
		name       string
		origins    []string
		origin     string
		wantOrigin string
		wantCreds  string
	}{
		{name: "explicit list", origins: []string{"https://app.example"}, origin: "https://app.example", wantOrigin: "https://app.example", wantCreds: "true"},
		{name: "wildcard", origins: []string{"*"}, origin: "https://app.example", wantOrigin: "*"},
		{name: "disabled", origins: []string{""}, origin: "https://app.example"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.CORSConfig{AllowedOrigins: test.origins, AllowCredentials: false, MaxAge: 1}
			h := CORSMiddlewareWithConfig(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), cfg)
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Header.Set("Origin", test.origin)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if got := w.Header().Get("Access-Control-Allow-Origin"); got != test.wantOrigin {
				t.Errorf("allow origin = %q, want %q", got, test.wantOrigin)
			}
			if got := w.Header().Get("Access-Control-Allow-Credentials"); got != test.wantCreds {
				t.Errorf("allow credentials = %q, want %q", got, test.wantCreds)
			}
			if test.wantOrigin != "" && w.Header().Get("Access-Control-Max-Age") != "86400" {
				t.Errorf("max age = %q, want fixed 86400", w.Header().Get("Access-Control-Max-Age"))
			}
		})
	}
}

func TestRecoveryMiddleware(t *testing.T) {
	h := RecoveryMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	}))
	r := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", w.Code)
	}
}

func TestCacheControlMiddleware(t *testing.T) {
	h := CacheControlMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	r := httptest.NewRequest("GET", "/static/app.css", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") == "" {
		t.Error("expected Cache-Control for /static/ path")
	}

	r2 := httptest.NewRequest("GET", "/foo", nil)
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r2)
	if w2.Header().Get("Cache-Control") != "" {
		t.Error("did not expect Cache-Control for non-static path")
	}
}

func TestRateLimiter_AllowAndDeny(t *testing.T) {
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits: map[string]rateLimitConfig{
			"login":      {limit: 2, window: time.Minute},
			"api_unauth": {limit: 20, window: time.Minute},
		},
	}

	allowed, remaining, _ := rl.Allow("login", "1.2.3.4")
	if !allowed || remaining != 1 {
		t.Fatalf("first call: allowed=%v remaining=%d, want true 1", allowed, remaining)
	}

	allowed, remaining, _ = rl.Allow("login", "1.2.3.4")
	if !allowed || remaining != 0 {
		t.Fatalf("second call: allowed=%v remaining=%d, want true 0", allowed, remaining)
	}

	allowed, _, resetTime := rl.Allow("login", "1.2.3.4")
	if allowed {
		t.Fatal("third call should be denied")
	}
	if resetTime.Before(time.Now()) {
		t.Error("resetTime should be in the future")
	}
}

func TestRateLimiterRecordsBoundedMetricOutcomes(t *testing.T) {
	collectorConfig := metrics.DefaultConfig()
	collectorConfig.Token = "metrics-test"
	collector := metrics.New(collectorConfig, "v", "c", "d")
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits: map[string]rateLimitConfig{
			"read": {limit: 1, window: time.Minute},
		},
	}
	rl.SetMetrics(collector)
	rl.Allow("read", "token:credential-hash")
	rl.Allow("read", "token:credential-hash")

	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	request.Header.Set("Authorization", "Bearer metrics-test")
	response := httptest.NewRecorder()
	collector.Handler().ServeHTTP(response, request)
	for _, metric := range []string{
		`casman_ratelimit_requests_total{limit="per_user",status="allowed"} 1`,
		`casman_ratelimit_requests_total{limit="per_user",status="limited"} 1`,
		`casman_ratelimit_blocked_total{limit="per_user"} 1`,
	} {
		if !strings.Contains(response.Body.String(), metric) {
			t.Errorf("metrics output missing %q", metric)
		}
	}
	if strings.Contains(response.Body.String(), "credential-hash") {
		t.Fatal("rate limit metrics exposed a credential identifier")
	}
}

func TestRateLimiter_UnknownTypeFallsBackToUnauth(t *testing.T) {
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits: map[string]rateLimitConfig{
			"api_unauth": {limit: 1, window: time.Minute},
		},
	}
	allowed, _, _ := rl.Allow("nonexistent_type", "id")
	if !allowed {
		t.Error("expected fallback to api_unauth limit to allow first request")
	}
}

func TestRateLimiterTracksConfiguredTypeForCleanup(t *testing.T) {
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits:   map[string]rateLimitConfig{"login": {limit: 1, window: time.Minute}},
	}
	rl.Allow("login", "192.0.2.10")
	for _, entry := range rl.counters {
		if entry.limitType != "login" {
			t.Fatalf("counter cleanup type = %q, want login", entry.limitType)
		}
	}
}

func TestGetLimitForType(t *testing.T) {
	rl := NewRateLimiter()
	if got := getLimitForType(rl, "login"); got != 5 {
		t.Errorf("getLimitForType(login) = %d, want 5", got)
	}
	if got := getLimitForType(rl, "nonexistent"); got != 20 {
		t.Errorf("getLimitForType(unknown) = %d, want fallback 20", got)
	}
}

func TestGetRateLimitKey(t *testing.T) {
	cases := []struct {
		path     string
		wantType string
	}{
		{"/auth/login", "login"},
		{"/auth/password/reset", "password_reset"},
		{"/auth/register", "registration"},
		{"/api/v1/search", "read"},
		{"/", "read"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", c.path, nil)
		gotType, _ := getRateLimitKey(r)
		if gotType != c.wantType {
			t.Errorf("getRateLimitKey(%q) type = %q, want %q", c.path, gotType, c.wantType)
		}
	}
}

func TestGetRateLimitKey_APIAuthWithSession(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/v1/x", nil)
	r.AddCookie(&http.Cookie{Name: "casman_admin_session", Value: "tok"})
	gotType, _ := getRateLimitKey(r)
	if gotType != "read" {
		t.Errorf("type = %q, want read", gotType)
	}
}

func TestGetRateLimitKey_APIAuthWithHeader(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/v1/x", nil)
	r.Header.Set("Authorization", "Bearer tok")
	gotType, _ := getRateLimitKey(r)
	if gotType != "read" {
		t.Errorf("type = %q, want read", gotType)
	}
}

func TestGetRateLimitKeyUsesResolvedRemoteAddr(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.9:1234"
	r.Header.Set("X-Forwarded-For", "198.51.100.5, 203.0.113.9")
	r.Header.Set("X-Real-IP", "198.51.100.6")
	_, identifier := getRateLimitKey(r)
	if identifier != "203.0.113.9" {
		t.Errorf("identifier = %q, want resolved RemoteAddr 203.0.113.9", identifier)
	}
}

func TestRateLimitMiddleware(t *testing.T) {
	var securityEvent serverlogging.SecurityEvent
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits: map[string]rateLimitConfig{
			"api_unauth": {limit: 1, window: time.Minute},
		},
		securityLogger: func(event serverlogging.SecurityEvent) error {
			securityEvent = event
			return nil
		},
	}
	h := RateLimitMiddleware(rl)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "5.5.5.5:1"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("first request status = %d, want 200", w.Code)
	}

	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("second request status = %d, want 429", w2.Code)
	}
	if w2.Header().Get("Retry-After") == "" {
		t.Error("expected Retry-After header when rate limited")
	}
	if securityEvent.Name != "security.rate_limit_exceeded" || securityEvent.RemoteIP != "5.5.5.5" || securityEvent.Endpoint != "/" || securityEvent.Details["limit_type"] != "global_burst" {
		t.Errorf("security rate-limit event = %#v", securityEvent)
	}
}

func TestRateLimitMiddlewareReturnsJSONForAPI(t *testing.T) {
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits: map[string]rateLimitConfig{
			"api_unauth": {limit: 1, window: time.Minute},
		},
	}
	h := RateLimitMiddleware(rl)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for i := 0; i < 2; i++ {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/search", nil)
		r.RemoteAddr = "192.0.2.10:1"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if i == 0 {
			continue
		}
		if w.Code != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429", w.Code)
		}
		if got := w.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
			t.Errorf("Content-Type = %q", got)
		}
		var body struct {
			OK      bool   `json:"ok"`
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode rate limit response: %v", err)
		}
		if body.OK || body.Error != "RATE_LIMITED" || body.Message != "Too many requests. Try again later." {
			t.Errorf("unexpected rate limit response: %+v", body)
		}
		if w.Header().Get("Retry-After") == "" {
			t.Error("expected Retry-After header")
		}
	}
}

func TestRateLimitMCPAliasesReturnJSON(t *testing.T) {
	for _, path := range []string{"/api/v1/server/mcp", "/api/mcp", "/mcp"} {
		t.Run(path, func(t *testing.T) {
			rl := &RateLimiter{
				counters: make(map[string]*rateLimitEntry),
				limits: map[string]rateLimitConfig{
					"global_burst": {limit: 10, window: time.Minute},
					"write":        {limit: 1, window: time.Minute},
				},
			}
			h := RateLimitMiddleware(rl)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			for i := 0; i < 2; i++ {
				r := httptest.NewRequest(http.MethodPost, path, nil)
				r.RemoteAddr = "192.0.2.20:1"
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if i == 0 {
					continue
				}
				if w.Code != http.StatusTooManyRequests {
					t.Fatalf("status = %d, want 429", w.Code)
				}
				if got := w.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
					t.Errorf("Content-Type = %q, want JSON", got)
				}
				var body map[string]interface{}
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
					t.Fatalf("decode rate-limit response: %v", err)
				}
				if body["error"] != "RATE_LIMITED" {
					t.Errorf("error = %v, want RATE_LIMITED", body["error"])
				}
				if w.Header().Get("Retry-After") == "" {
					t.Error("missing Retry-After")
				}
			}
		})
	}
}

func TestStrictTokenRateLimitActions(t *testing.T) {
	cases := []struct {
		method string
		path   string
		want   bool
	}{
		{http.MethodPost, "/server/preferences/token/create", true},
		{http.MethodPost, "/server/preferences/token/restore", true},
		{http.MethodPost, "/server/preferences/token/reveal", true},
		{http.MethodPost, "/server/preferences/token/rotate", true},
		{http.MethodPost, "/server/preferences/token/revoke", true},
		{http.MethodPost, "/api/v2/server/preferences/tokens/primary", true},
		{http.MethodDelete, "/api/v2/server/preferences/tokens/primary", true},
		{http.MethodPost, "/api/v2/server/preferences/tokens/primary/reveal", true},
		{http.MethodPost, "/api/v2/server/preferences/tokens/primary/rotate", true},
		{http.MethodPost, "/api/v2/server/preferences/tokens/123/reveal", true},
		{http.MethodPost, "/api/v2/server/preferences/tokens/123/rotate", true},
		{http.MethodGet, "/server/preferences/token/reveal", false},
		{http.MethodPost, "/server/preferences/token/forget", false},
		{http.MethodPost, "/api/v2/server/preferences/tokens", false},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, nil)
			if got := isStrictTokenAction(r); got != tc.want {
				t.Errorf("isStrictTokenAction() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestStrictRateLimitBucketsByOwner(t *testing.T) {
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits: map[string]rateLimitConfig{
			"strict": {limit: 1, window: time.Minute},
		},
		ownerIdentifier: func(*http.Request) string { return "owner-1" },
	}
	h := RateLimitMiddleware(rl)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for i, addr := range []string{"192.0.2.1:1", "198.51.100.1:1"} {
		r := httptest.NewRequest(http.MethodPost, "/server/preferences/token/rotate", nil)
		r.RemoteAddr = addr
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		want := http.StatusNoContent
		if i == 1 {
			want = http.StatusTooManyRequests
		}
		if w.Code != want {
			t.Fatalf("request from %s status = %d, want %d", addr, w.Code, want)
		}
	}
	key := rl.counterKey("strict", "owner:owner-1")
	if _, ok := rl.counters[key]; !ok {
		t.Fatal("strict owner bucket was not used")
	}
	if strings.Contains(key, "owner-1") || strings.Contains(key, "192.0.2.1") {
		t.Fatalf("counter key exposed identity data: %q", key)
	}
}

func TestRateLimitCounterKeyUsesInstallationHMACAndEndpointClass(t *testing.T) {
	rl := &RateLimiter{counters: make(map[string]*rateLimitEntry), limits: map[string]rateLimitConfig{}}
	rl.SetIdentityKey([]byte("installation-secret-test"))
	read := rl.counterKey("read", "192.0.2.1")
	if read == "" || strings.Contains(read, "192.0.2.1") {
		t.Fatalf("counter key exposes the client identity: %q", read)
	}
	if got := rl.counterKey("read", "192.0.2.1"); got != read {
		t.Fatal("same identity and endpoint class did not produce a stable key")
	}
	if got := rl.counterKey("write", "192.0.2.1"); got == read {
		t.Fatal("different endpoint classes shared a counter key")
	}
	other := &RateLimiter{counters: make(map[string]*rateLimitEntry), limits: map[string]rateLimitConfig{}}
	other.SetIdentityKey([]byte("different-installation-secret"))
	if got := other.counterKey("read", "192.0.2.1"); got == read {
		t.Fatal("different installation secrets produced the same counter key")
	}
}

type recordingRateLimitBackend struct {
	key string
}

func (b *recordingRateLimitBackend) AllowRateLimit(key string, limit int, window time.Duration, now time.Time) (bool, int, time.Time, error) {
	b.key = key
	return true, limit - 1, now.Add(window), nil
}

func (*recordingRateLimitBackend) RateLimitExceeded(string, int, time.Duration, time.Time) (bool, time.Time, error) {
	return false, time.Time{}, nil
}

func (*recordingRateLimitBackend) CleanupRateLimits(time.Time) error { return nil }

func TestRateLimiterHMACsBackendCounterKey(t *testing.T) {
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits:   map[string]rateLimitConfig{"read": {limit: 4, window: time.Minute}},
	}
	rl.SetIdentityKey([]byte("installation-secret-test"))
	backend := &recordingRateLimitBackend{}
	rl.SetBackend(backend)
	rl.Allow("read", "192.0.2.42")
	if backend.key != rl.counterKey("read", "192.0.2.42") {
		t.Fatalf("backend key = %q, want the HMAC counter key", backend.key)
	}
	if strings.Contains(backend.key, "192.0.2.42") {
		t.Fatalf("backend key exposed the client IP: %q", backend.key)
	}
}

func TestRateLimitKeyClassifiesHealthWritesAndTokenHashes(t *testing.T) {
	cases := []struct {
		method string
		path   string
		want   string
	}{
		{http.MethodGet, "/api/v2/server/healthz", "health"},
		{http.MethodGet, "/api/v2/man/ls", "read"},
		{http.MethodPost, "/api/v2/search", "write"},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		if got, _ := getRateLimitKey(r); got != tc.want {
			t.Errorf("getRateLimitKey(%s %s) = %q, want %q", tc.method, tc.path, got, tc.want)
		}
	}
	first := httptest.NewRequest(http.MethodGet, "/api/v1/search", nil)
	first.Header.Set("Authorization", "Bearer secret-one")
	second := httptest.NewRequest(http.MethodGet, "/api/v1/search", nil)
	second.Header.Set("Authorization", "Bearer secret-two")
	_, firstID := getRateLimitKey(first)
	_, sameTokenID := getRateLimitKey(first.Clone(first.Context()))
	_, secondID := getRateLimitKey(second)
	if firstID != sameTokenID || firstID == secondID || strings.Contains(firstID, "secret-one") {
		t.Fatalf("token rate-limit identifiers are not stable and private: %q %q %q", firstID, sameTokenID, secondID)
	}
}

func TestAPIAbuseThrottlesOnlyOffendingValidTokenAndAlerts(t *testing.T) {
	limiter := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits: map[string]rateLimitConfig{
			"global_burst": {limit: 100, window: time.Minute},
			"read":         {limit: 1, window: time.Minute},
			"write":        {limit: 10, window: time.Minute},
			"health":       {limit: 10, window: time.Minute},
		},
		credentialID: func(r *http.Request) string {
			token := bearerTokenForRateLimit(r.Header.Get("Authorization"))
			if token == "valid-one" || token == "valid-two" {
				return "token:" + token
			}
			return ""
		},
	}
	var alerts []serverlogging.SecurityEvent
	limiter.SetSecurityLogger(func(event serverlogging.SecurityEvent) error {
		alerts = append(alerts, event)
		return nil
	})
	handler := RateLimitMiddleware(limiter)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := func(token string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/search", nil)
		req.RemoteAddr = "203.0.113.28:443"
		req.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response.Code
	}
	for attempt := 1; attempt <= 10; attempt++ {
		want := http.StatusTooManyRequests
		if attempt == 1 {
			want = http.StatusNoContent
		}
		if got := request("valid-one"); got != want {
			t.Fatalf("valid token request %d status = %d, want %d", attempt, got, want)
		}
	}
	if got := request("valid-one"); got != http.StatusTooManyRequests {
		t.Fatalf("threshold request status = %d, want 429", got)
	}
	if got := request("valid-one"); got != http.StatusTooManyRequests {
		t.Fatalf("throttled token status = %d, want 429", got)
	}
	if got := request("valid-two"); got != http.StatusNoContent {
		t.Fatalf("other token behind shared IP status = %d, want 204", got)
	}
	var abuseAlerts []serverlogging.SecurityEvent
	for _, event := range alerts {
		if event.Name == "security.alert" && event.Reason == "api_abuse" {
			abuseAlerts = append(abuseAlerts, event)
		}
	}
	if len(abuseAlerts) != 1 || abuseAlerts[0].RemoteIP != "203.0.113.28" || abuseAlerts[0].Details["throttle_duration"] != "1h" {
		t.Fatalf("API abuse alerts = %#v, want one token-scoped abuse alert", abuseAlerts)
	}
}

func TestRateLimitAuthFailuresLockOutIP(t *testing.T) {
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits: map[string]rateLimitConfig{
			"global_burst":  {limit: 20, window: time.Minute},
			"read":          {limit: 20, window: time.Minute},
			"auth_failures": {limit: 2, window: time.Minute},
		},
	}
	h := RateLimitMiddleware(rl)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
		r.RemoteAddr = "203.0.113.25:443"
		r.Header.Set("Authorization", "Bearer invalid")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		want := http.StatusUnauthorized
		if i == 2 {
			want = http.StatusTooManyRequests
		}
		if w.Code != want {
			t.Fatalf("attempt %d status = %d, want %d", i+1, w.Code, want)
		}
		if i == 2 && (!strings.Contains(w.Body.String(), `"RATE_LIMITED"`) || w.Header().Get("Retry-After") == "") {
			t.Fatalf("lockout response missing code or Retry-After: %s", w.Body.String())
		}
	}
}

func TestRateLimitAuthFailurePrefixAndGlobalBudgets(t *testing.T) {
	newHandler := func(prefixLimit, globalLimit int) http.Handler {
		rl := NewRateLimiter()
		rl.SetLimit("global_burst", 100, time.Minute)
		rl.SetLimit("auth_failures", 100, time.Minute)
		rl.SetLimit("auth_failures_prefix", prefixLimit, time.Minute)
		rl.SetLimit("auth_failures_global", globalLimit, time.Minute)
		return RateLimitMiddleware(rl)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}))
	}

	t.Run("one token prefix across IPs", func(t *testing.T) {
		handler := newHandler(2, 100)
		ips := []string{"203.0.113.1:443", "203.0.113.2:443", "203.0.113.3:443"}
		for attempt, token := range []string{
			"own_12345678AAAAAAAAAAAAAAAAAAAAAAAA",
			"own_12345678BBBBBBBBBBBBBBBBBBBBBBBB",
			"own_12345678CCCCCCCCCCCCCCCCCCCCCCCC",
		} {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
			r.RemoteAddr = ips[attempt]
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			want := http.StatusUnauthorized
			if attempt == 2 {
				want = http.StatusTooManyRequests
			}
			if w.Code != want {
				t.Fatalf("prefix attempt %d status = %d, want %d", attempt+1, w.Code, want)
			}
		}
	})

	t.Run("server-wide budget across prefixes", func(t *testing.T) {
		handler := newHandler(100, 2)
		ips := []string{"203.0.113.1:443", "203.0.113.2:443", "203.0.113.3:443"}
		for attempt, token := range []string{
			"own_11111111AAAAAAAAAAAAAAAAAAAAAAAA",
			"own_22222222BBBBBBBBBBBBBBBBBBBBBBBB",
			"own_33333333CCCCCCCCCCCCCCCCCCCCCCCC",
		} {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
			r.RemoteAddr = ips[attempt]
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			want := http.StatusUnauthorized
			if attempt == 2 {
				want = http.StatusTooManyRequests
			}
			if w.Code != want {
				t.Fatalf("global attempt %d status = %d, want %d", attempt+1, w.Code, want)
			}
		}
	})
}

func TestRateLimitAuthFailureLockoutSurvivesSuccessAndBlocksValidToken(t *testing.T) {
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits: map[string]rateLimitConfig{
			"global_burst":  {limit: 10, window: time.Minute},
			"read":          {limit: 10, window: time.Minute},
			"auth_failures": {limit: 2, window: time.Minute},
		},
		credentialID: func(r *http.Request) string {
			if bearerTokenForRateLimit(r.Header.Get("Authorization")) == "valid" {
				return "token:valid-hash"
			}
			return ""
		},
	}
	h := RateLimitMiddleware(rl)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if bearerTokenForRateLimit(r.Header.Get("Authorization")) != "valid" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	request := func(token string) int {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/search", nil)
		r.RemoteAddr = "203.0.113.26:443"
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if got := request("invalid"); got != http.StatusUnauthorized {
		t.Fatalf("first invalid token status = %d, want 401", got)
	}
	if got := request("valid"); got != http.StatusNoContent {
		t.Fatalf("valid token before lockout status = %d, want 204", got)
	}
	if got := request("invalid"); got != http.StatusUnauthorized {
		t.Fatalf("second invalid token status = %d, want 401", got)
	}
	if got := request("valid"); got != http.StatusTooManyRequests {
		t.Fatalf("valid token after IP lockout status = %d, want 429", got)
	}
}

func TestRateLimitGlobalBurstAppliesAcrossPaths(t *testing.T) {
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits: map[string]rateLimitConfig{
			"global_burst": {limit: 1, window: time.Minute},
			"read":         {limit: 20, window: time.Minute},
		},
	}
	h := RateLimitMiddleware(rl)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for i, path := range []string{"/api/v1/search", "/api/v1/server/healthz"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.RemoteAddr = "203.0.113.50:1"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		want := http.StatusNoContent
		if i == 1 {
			want = http.StatusTooManyRequests
		}
		if w.Code != want {
			t.Fatalf("%s status = %d, want %d", path, w.Code, want)
		}
	}
}

func TestGlobalRateLimitBucketsBearerRequestsByToken(t *testing.T) {
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits: map[string]rateLimitConfig{
			"global_burst": {limit: 1, window: time.Minute},
			"read":         {limit: 20, window: time.Minute},
		},
		credentialID: func(*http.Request) string { return "token:validated-token-hash" },
	}
	h := RateLimitMiddleware(rl)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for i, addr := range []string{"192.0.2.60:1", "198.51.100.60:1"} {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/search", nil)
		r.RemoteAddr = addr
		r.Header.Set("Authorization", "Bearer shared-token")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		want := http.StatusNoContent
		if i == 1 {
			want = http.StatusTooManyRequests
		}
		if w.Code != want {
			t.Fatalf("request from %s status = %d, want %d", addr, w.Code, want)
		}
	}
}

type unavailableRateLimitBackend struct{}

func (unavailableRateLimitBackend) AllowRateLimit(string, int, time.Duration, time.Time) (bool, int, time.Time, error) {
	return false, 0, time.Time{}, errors.New("persistent backend unavailable")
}

func (unavailableRateLimitBackend) RateLimitExceeded(string, int, time.Duration, time.Time) (bool, time.Time, error) {
	return false, time.Time{}, errors.New("persistent backend unavailable")
}

func (unavailableRateLimitBackend) CleanupRateLimits(time.Time) error {
	return errors.New("persistent backend unavailable")
}

type remoteOfflineRateLimitBackend struct {
	calls int
}

func (backend *remoteOfflineRateLimitBackend) AllowRateLimit(string, int, time.Duration, time.Time) (bool, int, time.Time, error) {
	backend.calls++
	return false, 0, time.Time{}, nil
}

func (backend *remoteOfflineRateLimitBackend) RateLimitExceeded(string, int, time.Duration, time.Time) (bool, time.Time, error) {
	backend.calls++
	return true, time.Time{}, nil
}

func (*remoteOfflineRateLimitBackend) CleanupRateLimits(time.Time) error { return nil }

func (*remoteOfflineRateLimitBackend) RemoteOffline() bool { return true }

func TestRateLimitEndpointClassificationMatrix(t *testing.T) {
	cases := []struct {
		method string
		path   string
		want   string
	}{
		{http.MethodGet, "/healthz", "health"},
		{http.MethodHead, "/api/v1/server/healthz", "health"},
		{http.MethodOptions, "/api/v2/server/healthz", "health"},
		{http.MethodPost, "/auth/login", "login"},
		{http.MethodPost, "/auth/password/reset", "password_reset"},
		{http.MethodPost, "/auth/register", "registration"},
		{http.MethodPost, "/server/preferences/token/restore", "strict"},
		{http.MethodDelete, "/api/v2/server/preferences/tokens/primary", "strict"},
		{http.MethodPost, "/api/v1/server/preferences/tokens/linked/reveal", "strict"},
		{http.MethodGet, "/api/v1/server/metrics/prometheus", "read"},
		{http.MethodHead, "/api/v1/man/ls", "read"},
		{http.MethodOptions, "/api/v1/search", "read"},
		{http.MethodPost, "/api/v1/preferences", "write"},
		{http.MethodPatch, "/api/v1/preferences", "write"},
		{http.MethodDelete, "/api/v1/preferences/tokens/linked", "write"},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, nil)
			got, _ := getRateLimitKey(r)
			if got != tc.want {
				t.Errorf("getRateLimitKey() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRateLimitPersistentBackendFailureFallsBackToMemory(t *testing.T) {
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits: map[string]rateLimitConfig{
			"read":         {limit: 1, window: time.Minute},
			"global_burst": {limit: 10, window: time.Minute},
		},
		backend: unavailableRateLimitBackend{},
	}
	h := RateLimitMiddleware(rl)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for i := 0; i < 2; i++ {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/search", nil)
		r.RemoteAddr = "192.0.2.101:1"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		want := http.StatusNoContent
		if i == 1 {
			want = http.StatusTooManyRequests
		}
		if w.Code != want {
			t.Fatalf("request %d status = %d, want %d", i+1, w.Code, want)
		}
	}
}

func TestRateLimiterUsesMemoryWhenRemoteBackendIsOffline(t *testing.T) {
	backend := &remoteOfflineRateLimitBackend{}
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits: map[string]rateLimitConfig{
			"read": {limit: 1, window: time.Minute},
		},
		backend: backend,
	}
	if exceeded, _ := rl.Exceeded("read", "client"); exceeded {
		t.Fatal("offline backend incorrectly reported the client as rate limited")
	}
	allowed, _, _ := rl.Allow("read", "client")
	if !allowed {
		t.Fatal("first request was denied while the remote backend was offline")
	}
	allowed, _, _ = rl.Allow("read", "client")
	if allowed {
		t.Fatal("second request exceeded the in-memory limit but was allowed")
	}
	if backend.calls != 0 {
		t.Fatalf("offline backend calls = %d, want 0", backend.calls)
	}
}

func TestRateLimitValidBearerSharesClassAcrossAddresses(t *testing.T) {
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits: map[string]rateLimitConfig{
			"global_burst": {limit: 10, window: time.Minute},
			"read":         {limit: 1, window: time.Minute},
		},
		credentialID: func(r *http.Request) string {
			if bearerTokenForRateLimit(r.Header.Get("Authorization")) == "valid" {
				return "token:validated-hash"
			}
			return ""
		},
	}
	h := RateLimitMiddleware(rl)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for i, addr := range []string{"192.0.2.110:1", "198.51.100.110:1"} {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/search", nil)
		r.RemoteAddr = addr
		r.Header.Set("Authorization", "Bearer valid")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		want := http.StatusNoContent
		if i == 1 {
			want = http.StatusTooManyRequests
		}
		if w.Code != want {
			t.Fatalf("request from %s status = %d, want %d", addr, w.Code, want)
		}
	}
}

func TestRateLimitAuthFailureLockoutExpiresWithWindow(t *testing.T) {
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits: map[string]rateLimitConfig{
			"global_burst":  {limit: 20, window: time.Minute},
			"read":          {limit: 20, window: time.Minute},
			"auth_failures": {limit: 1, window: 20 * time.Millisecond},
		},
	}
	h := RateLimitMiddleware(rl)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	request := func() int {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
		r.RemoteAddr = "203.0.113.120:1"
		r.Header.Set("Authorization", "Bearer invalid")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if got := request(); got != http.StatusUnauthorized {
		t.Fatalf("first failed auth status = %d", got)
	}
	if got := request(); got != http.StatusTooManyRequests {
		t.Fatalf("locked auth status = %d, want 429", got)
	}
	time.Sleep(50 * time.Millisecond)
	if got := request(); got != http.StatusUnauthorized {
		t.Fatalf("auth status after lockout window = %d, want 401", got)
	}
}

func TestRateLimitStrictAndAuthLockoutFailClosedWhenBackendUnavailable(t *testing.T) {
	t.Run("strict token action", func(t *testing.T) {
		rl := &RateLimiter{
			counters: make(map[string]*rateLimitEntry),
			limits: map[string]rateLimitConfig{
				"global_burst": {limit: 10, window: time.Minute},
				"strict":       {limit: 1, window: time.Minute},
			},
			backend: unavailableRateLimitBackend{},
		}
		h := RateLimitMiddleware(rl)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		for attempt, want := range []int{http.StatusNoContent, http.StatusTooManyRequests} {
			r := httptest.NewRequest(http.MethodPost, "/server/preferences/token/rotate", nil)
			r.RemoteAddr = "203.0.113.31:443"
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want {
				t.Fatalf("attempt %d status = %d, want %d", attempt+1, w.Code, want)
			}
		}
	})

	t.Run("failed authentication lockout", func(t *testing.T) {
		rl := &RateLimiter{
			counters: make(map[string]*rateLimitEntry),
			limits: map[string]rateLimitConfig{
				"global_burst":  {limit: 10, window: time.Minute},
				"read":          {limit: 10, window: time.Minute},
				"auth_failures": {limit: 1, window: time.Minute},
			},
			backend: unavailableRateLimitBackend{},
		}
		h := RateLimitMiddleware(rl)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		for attempt, want := range []int{http.StatusUnauthorized, http.StatusTooManyRequests} {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
			r.RemoteAddr = "203.0.113.32:443"
			r.Header.Set("Authorization", "Bearer invalid")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want {
				t.Fatalf("attempt %d status = %d, want %d", attempt+1, w.Code, want)
			}
		}
	})
}

func TestClientIP(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.1:5555"
	if got := clientIP(r); got != "192.0.2.1" {
		t.Errorf("clientIP = %q, want 192.0.2.1", got)
	}
}

func TestIsPrivateAddr(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1":   true,
		"10.0.0.5":    true,
		"192.168.1.1": true,
		"8.8.8.8":     false,
		"not-an-ip":   false,
	}
	for ip, want := range cases {
		if got := isPrivateAddr(ip); got != want {
			t.Errorf("isPrivateAddr(%q) = %v, want %v", ip, got, want)
		}
	}
}

func TestGetCountry_NoContext(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	if got := GetCountry(r); got != "" {
		t.Errorf("GetCountry(no context) = %q, want empty", got)
	}
}

func TestDefaultCSRFConfig(t *testing.T) {
	cfg := DefaultCSRFConfig()
	if cfg.TokenLength != 32 || cfg.CookieName != "csrf_token" || !cfg.Enabled || cfg.Secure != "auto" {
		t.Errorf("unexpected default config: %+v", cfg)
	}
}

func TestNewCSRF_NilConfigUsesDefault(t *testing.T) {
	c := NewCSRF(nil)
	if c.config.CookieName != "csrf_token" {
		t.Errorf("expected default config to be used")
	}
}

func TestCSRF_GenerateToken(t *testing.T) {
	c := NewCSRF(nil)
	tok, err := c.generateToken()
	if err != nil {
		t.Fatalf("generateToken: %v", err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil || len(tok) != 86 || len(decoded) != 64 || !c.validToken(tok, "") {
		t.Fatalf("generated token has invalid signed format: length=%d decoded=%d error=%v", len(tok), len(decoded), err)
	}
}

func TestCSRFTokenBindsOwnerCookieAndRequiresCanonicalEncoding(t *testing.T) {
	c := NewCSRF(nil)
	token, err := c.generateTokenForOwner("owner-one")
	if err != nil {
		t.Fatal(err)
	}
	if !c.validToken(token, "owner-one") || c.validToken(token, "owner-two") || c.validToken(token+"=", "owner-one") {
		t.Fatal("CSRF token accepted a different owner binding or noncanonical encoding")
	}
}

func TestCSRF_IsSafeMethod(t *testing.T) {
	c := NewCSRF(nil)
	for _, m := range []string{"GET", "HEAD", "OPTIONS", "TRACE"} {
		if !c.isSafeMethod(m) {
			t.Errorf("isSafeMethod(%s) = false, want true", m)
		}
	}
	if c.isSafeMethod("POST") {
		t.Error("isSafeMethod(POST) = true, want false")
	}
}

func TestCSRFMiddleware_SkipsAPIRoutes(t *testing.T) {
	called := false
	h := CSRFMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
	r := httptest.NewRequest("POST", "/api/v1/x", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if !called {
		t.Error("expected API routes to bypass CSRF checks")
	}
}

func TestCSRFMiddlewareUsesConfiguredDisableBearerAndExemptionRules(t *testing.T) {
	configSnapshot := &config.Config{Sources: map[string]string{}, Server: config.ServerConfig{CSRF: config.CSRFConfig{
		Enabled: true, Secure: "false", ExemptPaths: []string{"/callbacks/*"},
	}}}
	endpoint := CSRFMiddlewareWithConfigProvider(func() *config.Config { return configSnapshot })(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	for _, test := range []struct {
		name, method, path, authorization string
		wantCookie                        bool
	}{
		{name: "exempt glob", method: http.MethodPost, path: "/callbacks/provider", wantCookie: false},
		{name: "bearer bypass", method: http.MethodPost, path: "/submit", authorization: "Bearer token", wantCookie: false},
		{name: "ordinary form gets token", method: http.MethodGet, path: "/preferences", wantCookie: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.path, nil)
			if test.authorization != "" {
				request.Header.Set("Authorization", test.authorization)
			}
			response := httptest.NewRecorder()
			endpoint.ServeHTTP(response, request)
			if response.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want 204", response.Code)
			}
			foundCookie := false
			for _, cookie := range response.Result().Cookies() {
				foundCookie = foundCookie || cookie.Name == "csrf_token"
				if cookie.Name == "csrf_token" && cookie.Secure {
					t.Fatal("secure=false unexpectedly set Secure")
				}
			}
			if foundCookie != test.wantCookie {
				t.Errorf("CSRF cookie present = %t, want %t", foundCookie, test.wantCookie)
			}
		})
	}

	configSnapshot.Server.CSRF.Enabled = false
	request := httptest.NewRequest(http.MethodGet, "/preferences", nil)
	response := httptest.NewRecorder()
	endpoint.ServeHTTP(response, request)
	if len(response.Result().Cookies()) != 0 || response.Code != http.StatusNoContent {
		t.Fatalf("disabled CSRF emitted cookies or rejected request: status=%d cookies=%v", response.Code, response.Result().Cookies())
	}
}

func TestCSRFMiddleware_SetsTokenCookieOnGET(t *testing.T) {
	h := CSRFMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if GetCSRFToken(r) == "" {
			t.Error("expected token in context")
		}
	}))
	r := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	found := false
	for _, c := range w.Result().Cookies() {
		if c.Name == "csrf_token" {
			found = true
		}
	}
	if !found {
		t.Error("expected csrf_token cookie to be set")
	}
}

func TestCSRFMiddlewareOmitsSecureOnI2P(t *testing.T) {
	h := CSRFMiddleware()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	r := i2p.WithI2PRequest(httptest.NewRequest(http.MethodGet, "http://example.b32.i2p/", nil))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			if cookie.Secure {
				t.Fatal("I2P CSRF cookie must omit Secure")
			}
			return
		}
	}
	t.Fatal("CSRF cookie was not set")
}

func TestCSRFMiddleware_RejectsMissingTokenOnPOST(t *testing.T) {
	h := CSRFMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler should not run without valid CSRF token")
	}))
	r := httptest.NewRequest("POST", "/submit", strings.NewReader(""))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", w.Code)
	}
	if got := strings.TrimSpace(w.Body.String()); got != `{"ok":false,"error":"CSRF_FAILED","message":"CSRF token validation failed."}` {
		t.Errorf("body = %q, want canonical CSRF error", got)
	}
	if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Errorf("Content-Type = %q, want application/json media type", got)
	}
}

func TestCSRFMiddlewareLogsSecurityFailure(t *testing.T) {
	dir := t.TempDir()
	enabled := true
	manager, err := serverlogging.New(&config.Config{
		Paths: config.PathConfig{LogDir: dir},
		Server: config.ServerConfig{Logs: config.LogsConfig{
			Level: "info", Defaults: config.LogDefaults{Rotate: "never", Keep: "none"},
			Access:   config.LogKindConfig{Format: "apache"},
			Server:   config.LogKindConfig{Format: "text"},
			Error:    config.LogKindConfig{Format: "text"},
			Security: config.LogKindConfig{Format: "json"},
			DebugLog: config.LogKindConfig{Enabled: &enabled, Format: "json"},
		}},
	})
	if err != nil {
		t.Fatalf("create logging manager: %v", err)
	}
	defer func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close logging manager: %v", err)
		}
	}()
	r := httptest.NewRequest(http.MethodPost, "/submit?private=ignored", nil)
	r.RemoteAddr = "192.0.2.18:4321"
	w := httptest.NewRecorder()
	CSRFMiddleware(manager)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("handler should not run without valid CSRF token")
	})).ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
	logBytes, err := os.ReadFile(filepath.Join(dir, "security.log"))
	if err != nil {
		t.Fatalf("read security log: %v", err)
	}
	var event map[string]any
	if err := json.Unmarshal(logBytes, &event); err != nil {
		t.Fatalf("decode security log event: %v", err)
	}
	if event["event"] != "security.csrf_failure" || event["ip"] != "192.0.2.18" || event["endpoint"] != "/submit" || event["reason"] != "missing_or_mismatched_token" {
		t.Errorf("security event = %#v", event)
	}
}

func TestCSRFMiddleware_AcceptsValidHeaderToken(t *testing.T) {
	c := NewCSRF(nil)
	tok, _ := c.generateToken()

	called := false
	forwardedToken := ""
	h := c.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		forwardedToken = r.Header.Get(c.config.HeaderName)
	}))

	r := httptest.NewRequest("POST", "/submit", nil)
	r.AddCookie(&http.Cookie{Name: c.config.CookieName, Value: tok})
	r.Header.Set(c.config.HeaderName, tok)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if !called {
		t.Error("expected handler to run with valid CSRF token")
	}
	if w.Code != http.StatusOK && w.Code != 0 {
		t.Errorf("status = %d, want 200", w.Code)
	}
	if forwardedToken != tok {
		t.Errorf("downstream CSRF token = %q, want submitted token", forwardedToken)
	}
}

func TestCSRFMiddleware_AcceptsValidFormToken(t *testing.T) {
	c := NewCSRF(nil)
	tok, _ := c.generateToken()

	called := false
	forwardedToken := ""
	h := c.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		forwardedToken = r.Header.Get(c.config.HeaderName)
	}))

	form := c.config.FormField + "=" + tok
	r := httptest.NewRequest("POST", "/submit", strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: c.config.CookieName, Value: tok})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if !called {
		t.Error("expected handler to run with valid form CSRF token")
	}
	if forwardedToken != tok {
		t.Errorf("downstream CSRF token = %q, want submitted token", forwardedToken)
	}
}

func TestGetCSRFToken_NoContext(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	if got := GetCSRFToken(r); got != "" {
		t.Errorf("GetCSRFToken(no context) = %q, want empty", got)
	}
}

func TestRateLimitRetentionHorizonUsesSharedLongestWindow(t *testing.T) {
	for _, test := range []struct {
		name   string
		limits map[string]rateLimitConfig
		want   time.Duration
	}{
		{name: "minimum", limits: map[string]rateLimitConfig{"read": {window: 12 * time.Hour}}, want: 48 * time.Hour},
		{name: "twice longest", limits: map[string]rateLimitConfig{"read": {window: 30 * time.Hour}}, want: 60 * time.Hour},
		{name: "ignores key classes", limits: map[string]rateLimitConfig{
			"read": {window: time.Hour}, "write": {window: 24 * time.Hour}, "api_unauth": {window: 2 * time.Hour},
		}, want: 48 * time.Hour},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := rateLimitRetentionHorizon(test.limits); got != test.want {
				t.Fatalf("retention horizon = %s, want %s", got, test.want)
			}
		})
	}
}

func TestDatabaseMaintenanceMiddlewareIsReadOnlyAndKeepsHealthReadable(t *testing.T) {
	degraded := true
	called := false
	handler := DatabaseMaintenanceMiddleware(func() bool { return degraded })(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
		called = false
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(method, "/healthz", nil))
		if !called || response.Code != http.StatusNoContent {
			t.Errorf("%s in maintenance: called=%v status=%d", method, called, response.Code)
		}
	}
	called = false
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v2/manpages", nil))
	var maintenanceError struct {
		OK      bool           `json:"ok"`
		Error   string         `json:"error"`
		Details map[string]any `json:"details"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &maintenanceError); err != nil {
		t.Fatalf("decode maintenance error: %v", err)
	}
	if called || response.Code != http.StatusServiceUnavailable || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Retry-After") != "30" || response.Header().Get("X-Maintenance-Mode") != "true" || response.Header().Get("X-Maintenance-Reason") != "database_connection" || maintenanceError.OK || maintenanceError.Error != "MAINTENANCE" || maintenanceError.Details["reason"] != "database_connection" || maintenanceError.Details["self_healing"] != true {
		t.Fatalf("POST during maintenance: called=%v status=%d headers=%v body=%q", called, response.Code, response.Header(), response.Body.String())
	}
	degraded = false
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v2/manpages", nil))
	if !called || response.Code != http.StatusNoContent {
		t.Fatalf("POST after recovery: called=%v status=%d", called, response.Code)
	}
}

func TestDatabaseMaintenanceMiddlewareUsesProtocolSpecificErrors(t *testing.T) {
	handler := DatabaseMaintenanceMiddleware(func() bool { return true })(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("maintenance middleware must reject writes")
	}))
	for _, test := range []struct {
		path     string
		contains []string
	}{
		{path: "/api/v1/server/graphql", contains: []string{`"errors"`, `"code":"MAINTENANCE"`, `"self_healing":true`}},
		{path: "/api/v1/server/mcp", contains: []string{`"jsonrpc":"2.0"`, `"code":-32000`, `"self_healing":true`}},
	} {
		t.Run(test.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, test.path, nil))
			if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Header().Get("Content-Type"), "application/json") {
				t.Fatalf("maintenance response = %d %q: %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
			}
			for _, value := range test.contains {
				if !strings.Contains(response.Body.String(), value) {
					t.Errorf("maintenance response omitted %q: %s", value, response.Body.String())
				}
			}
		})
	}
}

func TestDatabaseWriteMaintenanceResponseNamesStorageFailure(t *testing.T) {
	handler := DatabaseMaintenanceMiddlewareWithReason(
		func() bool { return true },
		func() string { return "database_write" },
		nil,
	)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("maintenance middleware must reject writes")
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", nil))
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("X-Maintenance-Reason") != "database_write" || !strings.Contains(response.Body.String(), `"message":"The service is unavailable."`) || !strings.Contains(response.Body.String(), `"reason":"database_write"`) {
		t.Fatalf("database write maintenance response = (%d, %v, %q)", response.Code, response.Header(), response.Body.String())
	}
}

func TestFilesystemMaintenanceResponseNamesStorageFailure(t *testing.T) {
	handler := DatabaseMaintenanceMiddlewareWithReason(
		func() bool { return true },
		func() string { return "filesystem_write" },
		nil,
	)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("maintenance middleware must reject writes")
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", nil))
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("X-Maintenance-Reason") != "filesystem_write" || !strings.Contains(response.Body.String(), `"message":"The service is unavailable."`) || !strings.Contains(response.Body.String(), `"reason":"filesystem_write"`) {
		t.Fatalf("filesystem write maintenance response = (%d, %v, %q)", response.Code, response.Header(), response.Body.String())
	}
}

func TestExhaustedMaintenanceOmitsRetryAfterAndDisablesSelfHealing(t *testing.T) {
	handler := DatabaseMaintenanceMiddlewareWithReadPolicyAndHealing(
		func() bool { return true },
		func() string { return "filesystem_write" },
		func(*http.Request) bool { return true },
		func(string) bool { return false },
		nil,
	)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("maintenance middleware must reject writes")
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", nil))
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Retry-After") != "" || !strings.Contains(response.Body.String(), `"self_healing":false`) {
		t.Fatalf("exhausted maintenance response = (%d, %v, %q)", response.Code, response.Header(), response.Body.String())
	}
}

func TestRemoteDatabaseMaintenanceRejectsReadsWithoutUsableCache(t *testing.T) {
	handler := DatabaseMaintenanceMiddlewareWithReadPolicy(
		func() bool { return true },
		func() string { return "database_connection" },
		func(*http.Request) bool { return false },
		nil,
	)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, path := range []string{"/server/manpages", "/api/v1/server/manpages"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusServiceUnavailable || response.Header().Get("X-Maintenance-Reason") != "database_connection" || !strings.Contains(response.Body.String(), `"reason":"database_connection"`) {
			t.Fatalf("GET %s without cache returned %d %v %q", path, response.Code, response.Header(), response.Body.String())
		}
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
	if response.Code != http.StatusNoContent {
		t.Fatalf("health route during database outage returned %d", response.Code)
	}
}

func TestRemoteMirrorAllowsReadsAndWritesButBlocksDuringRecoverySync(t *testing.T) {
	degraded := true
	recovering := false
	handler := DatabaseMaintenanceMiddlewareWithRequestPolicyAndHealing(
		func() bool { return degraded },
		func() string {
			if recovering {
				return "database_sync"
			}
			return "database_connection"
		},
		func(*http.Request) bool { return !recovering },
		func(string) bool { return true },
		nil,
	)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(method, "/api/v1/owner/tokens", nil))
		if response.Code != http.StatusNoContent {
			t.Errorf("%s during mirror degraded mode returned %d", method, response.Code)
		}
	}
	recovering = true
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(method, "/api/v1/owner/tokens", nil))
		if response.Code != http.StatusServiceUnavailable || response.Header().Get("Retry-After") != "5" || !strings.Contains(response.Body.String(), `"reason":"database_sync"`) {
			t.Errorf("%s during full mirror sync returned %d %v %q", method, response.Code, response.Header(), response.Body.String())
		}
	}
}

func TestDatabaseMaintenanceMiddlewareReportsStateTransitionsOnce(t *testing.T) {
	type transition struct {
		entered bool
		since   time.Time
		ended   time.Time
	}
	degraded := false
	var transitions []transition
	handler := DatabaseMaintenanceMiddlewareWithTransition(func() bool { return degraded }, func(entered bool, since, ended time.Time) {
		transitions = append(transitions, transition{entered: entered, since: since, ended: ended})
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	request := func(method string) {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, "/healthz", nil))
	}
	request(http.MethodGet)
	degraded = true
	request(http.MethodPost)
	request(http.MethodPost)
	degraded = false
	request(http.MethodGet)
	request(http.MethodGet)
	if len(transitions) != 2 {
		t.Fatalf("maintenance transitions = %#v, want one entry and one exit", transitions)
	}
	if !transitions[0].entered || transitions[0].since.IsZero() || !transitions[0].ended.IsZero() {
		t.Fatalf("maintenance entry = %#v", transitions[0])
	}
	if transitions[1].entered || !transitions[1].since.Equal(transitions[0].since) || transitions[1].ended.Before(transitions[1].since) {
		t.Fatalf("maintenance exit = %#v, want matching entry time and a later end", transitions[1])
	}
}
