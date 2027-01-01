package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	_ "modernc.org/sqlite"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/graphql"
	"github.com/apimgr/casman/src/metrics"
	"github.com/apimgr/casman/src/secret"
	"github.com/apimgr/casman/src/server/handler"
	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/store"
	servertemplate "github.com/apimgr/casman/src/server/template"
	"github.com/apimgr/casman/src/ssl"
	"github.com/apimgr/casman/src/swagger"
	"github.com/apimgr/casman/src/tor"
)

func TestRegisteredCLIBinaryRoutePassesThroughTextNegotiation(t *testing.T) {
	s := newRoutableServer(t)
	s.cfg.Paths.DataDir = t.TempDir()
	dir := filepath.Join(s.cfg.Paths.DataDir, "cli")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	filename := config.ProjectName + "-cli-linux-amd64"
	binary := []byte{0x00, 0x01, 0x02, 0xff}
	if err := os.WriteFile(filepath.Join(dir, filename), binary, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(binary)
	if err := os.WriteFile(filepath.Join(dir, "version.txt"), []byte("1.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	checksum := hex.EncodeToString(digest[:]) + "  " + filename + "\n"
	if err := os.WriteFile(filepath.Join(dir, "sha256.txt"), []byte(checksum), 0o600); err != nil {
		t.Fatal(err)
	}
	router := s.setupRouter()
	for _, test := range []struct {
		name      string
		userAgent string
	}{
		{name: "text accept", userAgent: "Mozilla/5.0"},
		{name: "HTTP tool", userAgent: "curl/8.0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/"+filename, nil)
			request.Header.Set("Accept", "text/plain")
			request.Header.Set("User-Agent", test.userAgent)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/octet-stream" || response.Body.String() != string(binary) {
				t.Fatalf("binary response = (%d, %q, %q)", response.Code, response.Header().Get("Content-Type"), response.Body.String())
			}
		})
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/"+filename+".txt", nil)
	request.Header.Set("Accept", "text/plain")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), i18n.Translate("en", "api_text.error_label")+": NOT_FOUND:") {
		t.Fatalf("binary .txt response = (%d, %q)", response.Code, response.Body.String())
	}
}

func newRoutableServer(t *testing.T) *Server {
	t.Helper()
	cfg := &config.Config{}
	cfg.Server.FQDN = "http://localhost"
	cfg.Server.Healthz.RootAlias = true
	handlers := handler.New(cfg, "v", "c", "d")
	swaggerHandler := swagger.New("v", "http://localhost")
	swaggerHandler.SetSEOResolver(handlers.PageSEO)
	graphqlHandler := graphql.New("v", nil)
	graphqlHandler.SetSEOResolver(handlers.PageSEO)
	return &Server{
		cfg:         cfg,
		handlers:    handlers,
		swagger:     swaggerHandler,
		graphql:     graphqlHandler,
		metrics:     metrics.New(metrics.DefaultConfig(), "v", "c", "d"),
		rateLimiter: NewRateLimiter(),
	}
}

func TestRootHealthzAliasIsOptIn(t *testing.T) {
	s := newRoutableServer(t)
	s.cfg.Server.Healthz.RootAlias = false
	if routeRegistered(s.setupRouter(), http.MethodGet, "/healthz") {
		t.Fatal("root health alias registered while disabled")
	}
	s.cfg.Server.Healthz.RootAlias = true
	if !routeRegistered(s.setupRouter(), http.MethodGet, "/healthz") || !routeRegistered(s.setupRouter(), http.MethodHead, "/healthz") {
		t.Fatal("enabled root health alias did not register GET and HEAD")
	}
	if !routeRegistered(s.setupRouter(), http.MethodGet, "/server/healthz") {
		t.Fatal("canonical server health route was not registered")
	}
}

func newRoutableServerWithCatalog(t *testing.T) *Server {
	t.Helper()
	s := newRoutableServer(t)
	databasePath := filepath.Join(t.TempDir(), "server.db")
	seed, err := store.New(databasePath)
	if err != nil {
		t.Fatalf("create route-test database: %v", err)
	}
	page := &model.ManPage{
		Name: "fixture", Section: "1", Title: "Fixture page", Platform: "linux",
		SourceFormat: "groff", SourceRaw: ".TH fixture", ContentHTML: "<p>Fixture</p>",
		ContentText: "Fixture", ContentMarkdown: "Fixture", Synopsis: "fixture",
		Description: "Fixture page", SearchText: "fixture",
	}
	if err := seed.InsertManPage(page); err != nil {
		_ = seed.Close()
		t.Fatalf("seed route-test database: %v", err)
	}
	if err := seed.Close(); err != nil {
		t.Fatalf("close route-test seed database: %v", err)
	}
	if err := s.handlers.InitWithDatabase(config.DatabaseConfig{Driver: "sqlite", Path: databasePath}); err != nil {
		t.Fatalf("initialize route-test handlers: %v", err)
	}
	s.graphql = graphql.New("v", s.handlers.Database())
	s.graphql.SetSEOResolver(s.handlers.PageSEO)
	t.Cleanup(func() { _ = s.handlers.Close() })
	return s
}

func TestUnavailableDatabaseRecoversAfterCorrectedConfiguration(t *testing.T) {
	root := t.TempDir()
	cfg := &config.Config{}
	cfg.Paths.ConfigDir = filepath.Join(root, "config")
	cfg.Paths.DataDir = filepath.Join(root, "data")
	cfg.Paths.CacheDir = filepath.Join(root, "cache")
	cfg.Server.FQDN = "http://localhost"
	cfg.Server.Maintenance.SelfHealing.RetryInterval = "5s"
	if err := os.MkdirAll(cfg.Paths.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	handlers := handler.New(cfg, "v", "c", "d")
	handlers.SetConfigSnapshot(cfg)
	if err := handlers.InitWithDatabase(config.DatabaseConfig{Driver: "libsql", URL: "libsql://"}); err == nil {
		t.Fatal("invalid initial database URL unexpectedly initialized")
	}
	if !handlers.DatabaseUnavailable() || handlers.Database() != nil {
		t.Fatal("failed initial connection did not enter database maintenance")
	}
	t.Cleanup(func() { _ = handlers.Close() })

	server := &Server{
		cfg: cfg, handlers: handlers, rateLimiter: NewRateLimiter(), version: "v",
	}
	databasePath := filepath.Join(cfg.Paths.DataDir, "server.db")
	corrected := *cfg
	corrected.Server.Database = config.DatabaseConfig{Driver: "sqlite", URL: databasePath, Path: databasePath}
	server.recoverUnavailableDatabase(&corrected)
	if handlers.DatabaseUnavailable() || handlers.Database() == nil {
		t.Fatal("corrected database configuration did not recover the server")
	}
	if server.securityDB == nil {
		t.Fatal("security-report storage was not rebound after recovery")
	}
	if got := handlers.Database().Path(); got != databasePath {
		t.Fatalf("recovered database path = %q, want %q", got, databasePath)
	}
}

func TestUnavailableDatabaseSelfHealingHonorsMaxAttempts(t *testing.T) {
	root := t.TempDir()
	cfg := &config.Config{}
	cfg.Paths.ConfigDir = filepath.Join(root, "config")
	cfg.Paths.DataDir = filepath.Join(root, "data")
	cfg.Paths.CacheDir = filepath.Join(root, "cache")
	cfg.Paths.LogDir = filepath.Join(root, "log")
	cfg.Server.FQDN = "http://localhost"
	cfg.Server.Maintenance.SelfHealing.RetryInterval = "1s"
	cfg.Server.Maintenance.SelfHealing.MaxAttempts = 1
	cfg.Server.Database = config.DatabaseConfig{Driver: "libsql", URL: "libsql://"}
	if err := os.MkdirAll(cfg.Paths.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	handlers := handler.New(cfg, "v", "c", "d")
	handlers.SetConfigSnapshot(cfg)
	if err := handlers.InitWithDatabase(cfg.Server.Database); err == nil {
		t.Fatal("invalid initial database URL unexpectedly initialized")
	}
	t.Cleanup(func() { _ = handlers.Close() })
	server := &Server{cfg: cfg, handlers: handlers, version: "v"}
	handlers.SetDatabaseSelfHealingHealth(server.databaseSelfHealingHealthInfo)

	server.recoverUnavailableDatabase(cfg)
	state := server.databaseSelfHealingHealthInfo()
	if !state.Exhausted || state.Enabled || state.Attempts != 1 || state.NextAttempt != nil || state.LastAttempt == nil {
		t.Fatalf("exhausted recovery state = %+v", state)
	}
	auditBytes, err := os.ReadFile(cfg.AuditLogPath())
	if err != nil {
		t.Fatalf("read standalone audit log: %v", err)
	}
	if !strings.Contains(string(auditBytes), `"event":"server.self_healing_exhausted"`) {
		t.Fatalf("standalone audit log omitted exhaustion event: %s", auditBytes)
	}
	corrected := *cfg
	corrected.Server.Database = config.DatabaseConfig{
		Driver: "sqlite", URL: filepath.Join(cfg.Paths.DataDir, "server.db"), Path: filepath.Join(cfg.Paths.DataDir, "server.db"),
	}
	server.recoverUnavailableDatabase(&corrected)
	if !handlers.DatabaseUnavailable() || handlers.Database() != nil {
		t.Fatal("exhausted self-healing retried without an operator restart")
	}

	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	handlers.Healthz(response, request)
	var health model.HealthResponse
	if err := json.Unmarshal(response.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode health response: %v", err)
	}
	if health.Maintenance == nil || health.Maintenance.SelfHealing.Enabled != state.Enabled ||
		health.Maintenance.SelfHealing.Exhausted != state.Exhausted ||
		health.Maintenance.SelfHealing.Attempts != state.Attempts ||
		health.Maintenance.SelfHealing.LastAttempt == nil ||
		*health.Maintenance.SelfHealing.LastAttempt != *state.LastAttempt ||
		health.Maintenance.SelfHealing.NextAttempt != nil {
		t.Fatalf("health self-healing state = %+v, want %+v", health.Maintenance, state)
	}
}

func TestUnavailableDatabaseRetryIntervalUsesConfiguredPolicy(t *testing.T) {
	for _, test := range []struct {
		name string
		cfg  *config.Config
		want time.Duration
	}{
		{name: "default", cfg: &config.Config{}, want: 30 * time.Second},
		{name: "custom", cfg: &config.Config{}, want: 17 * time.Second},
		{name: "invalid falls back", cfg: &config.Config{}, want: 30 * time.Second},
		{name: "nil falls back", want: 30 * time.Second},
	} {
		if test.name == "custom" {
			test.cfg.Server.Maintenance.SelfHealing.RetryInterval = "17s"
		}
		if test.name == "invalid falls back" {
			test.cfg.Server.Maintenance.SelfHealing.RetryInterval = "invalid"
		}
		t.Run(test.name, func(t *testing.T) {
			if got := selfHealingRetryInterval(test.cfg); got != test.want {
				t.Fatalf("retry interval = %s, want %s", got, test.want)
			}
		})
	}
}

func TestUnavailableDatabaseHotReloadedCapPreventsExtraAttempt(t *testing.T) {
	root := t.TempDir()
	cfg := &config.Config{}
	cfg.Paths.ConfigDir = filepath.Join(root, "config")
	cfg.Paths.DataDir = filepath.Join(root, "data")
	cfg.Paths.CacheDir = filepath.Join(root, "cache")
	cfg.Server.FQDN = "http://localhost"
	cfg.Server.Maintenance.SelfHealing.RetryInterval = "1s"
	cfg.Server.Database = config.DatabaseConfig{Driver: "libsql", URL: "libsql://"}
	if err := os.MkdirAll(cfg.Paths.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	handlers := handler.New(cfg, "v", "c", "d")
	handlers.SetConfigSnapshot(cfg)
	if err := handlers.InitWithDatabase(cfg.Server.Database); err == nil {
		t.Fatal("invalid initial database URL unexpectedly initialized")
	}
	t.Cleanup(func() { _ = handlers.Close() })
	server := &Server{cfg: cfg, handlers: handlers, version: "v", databaseRecoveryAttempts: 1}
	corrected := *cfg
	corrected.Server.Maintenance.SelfHealing.MaxAttempts = 1
	corrected.Server.Database = config.DatabaseConfig{
		Driver: "sqlite", URL: filepath.Join(cfg.Paths.DataDir, "server.db"), Path: filepath.Join(cfg.Paths.DataDir, "server.db"),
	}
	server.recoverUnavailableDatabase(&corrected)
	state := server.databaseSelfHealingHealthInfo()
	if !state.Exhausted || state.Enabled || state.Attempts != 1 || handlers.Database() != nil {
		t.Fatalf("hot-reloaded cap state = %+v, database = %v", state, handlers.Database())
	}
}

func TestSwaggerAndGraphQLPagesUseConfiguredSEO(t *testing.T) {
	s := newRoutableServer(t)
	s.cfg.Server.Branding.Title = "Configured project"
	s.cfg.Server.Branding.Description = config.LocalizedText{Text: "Operator configured description"}
	s.cfg.Server.SEO.TitleSeparator = " :: "
	s.cfg.Server.SEO.Canonical = "https://canonical.example/base"
	router := s.setupRouter()

	for _, route := range []struct {
		path, pageTitle, canonical string
	}{
		{"/server/docs/swagger", "API Documentation", "https://canonical.example/base/server/docs/swagger"},
		{"/server/docs/graphql", "GraphQL API", "https://canonical.example/base/server/docs/graphql"},
	} {
		t.Run(route.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, route.path, nil)
			request.Header.Set("Accept", "text/html")
			router.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", response.Code)
			}
			for _, want := range []string{
				"<title>" + route.pageTitle + " :: Configured project</title>",
				`name="description" content="Operator configured description"`,
				`name="robots" content="index,follow"`,
				`href="` + route.canonical + `"`,
			} {
				if !strings.Contains(response.Body.String(), want) {
					t.Errorf("page is missing configured SEO %q", want)
				}
			}
			if got := response.Header().Get("X-Robots-Tag"); got != "index, follow" {
				t.Errorf("X-Robots-Tag = %q, want index, follow", got)
			}
		})
	}
}

func TestFrontendJSONUsesPairedBookmarkAPI(t *testing.T) {
	s := newRoutableServer(t)
	router := s.setupRouter()
	request := httptest.NewRequest(http.MethodGet, "/server/preferences/bookmarks", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("status/content type = (%d, %q): %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			Storage string `json:"storage"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode paired API response: %v", err)
	}
	if !body.OK || body.Data.Storage != "browser-local" {
		t.Fatalf("paired API response = %#v", body)
	}
}

func TestResearcherStatusPageRejectsJSONWithoutExposingOneShotStatus(t *testing.T) {
	registry := newRoutableServer(t).swagger.Registry()
	path := "/server/security/report/sec_0123456789abcdef"
	if apiPath, _, paired := pairedAPIPath(registry, http.MethodGet, path); paired {
		t.Fatalf("researcher status page unexpectedly has API pair %q", apiPath)
	}
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html>Received: private status one-use-secret</html>"))
	})
	handler := ContentNegotiationMiddlewareWithRegistry(registry)(next)
	request := httptest.NewRequest(http.MethodGet, path+"?token=one-use-secret", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !called {
		t.Fatal("unpaired researcher status page handler was not called")
	}
	if response.Code != http.StatusNotAcceptable || !strings.Contains(response.Body.String(), "NOT_ACCEPTABLE") {
		t.Fatalf("researcher status JSON response = (%d, %q), want 406 without a JSON mirror", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "one-use-secret") || strings.Contains(response.Body.String(), "Received") {
		t.Fatalf("researcher status JSON response exposed token or private status: %q", response.Body.String())
	}
}

func TestEveryRegisteredHTMLPageHasItsRequiredJSONPair(t *testing.T) {
	s := newRoutableServerWithCatalog(t)
	router := s.setupRouter()
	registry := s.swagger.Registry()
	checked := 0
	err := chi.Walk(router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method != http.MethodGet || !isHTMLFrontendRoutePattern(route) {
			return nil
		}
		pagePath := concreteRoutePattern(route)
		_, _, paired := pairedAPIPath(registry, method, pagePath)
		internalRoute, isInternalRoute := registry.Lookup(method, pagePath)
		if isInternalRoute && internalRoute.Internal || pagePath == "/server/tor/status" {
			if _, documented := s.swagger.DocumentAt("https://example.test").Paths[pagePath]; documented {
				return fmt.Errorf("internal HTML route %q unexpectedly appears in OpenAPI", route)
			}
			checked++
			return nil
		}
		if strings.HasPrefix(route, "/server/security/report/") {
			if paired {
				return fmt.Errorf("documented no-JSON page %q unexpectedly has an API pair", route)
			}
			request := httptest.NewRequest(method, pagePath, nil)
			request.Header.Set("Accept", "application/json")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusNotAcceptable || !strings.Contains(response.Body.String(), "NOT_ACCEPTABLE") {
				return fmt.Errorf("one-shot status page %q JSON response = (%d, %q), want safe 406", route, response.Code, response.Body.String())
			}
			checked++
			return nil
		}
		if !paired {
			return fmt.Errorf("HTML page %q has no paired API route", route)
		}
		request := httptest.NewRequest(method, pagePath, nil)
		request.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code == http.StatusMovedPermanently {
			location := response.Header().Get("Location")
			if !strings.HasPrefix(location, "/") || strings.HasPrefix(location, "//") {
				return fmt.Errorf("HTML page %q returned unsafe canonical redirect %q", route, location)
			}
			request = httptest.NewRequest(method, location, nil)
			request.Header.Set("Accept", "application/json")
			response = httptest.NewRecorder()
			router.ServeHTTP(response, request)
		}
		if !strings.Contains(strings.ToLower(response.Header().Get("Content-Type")), "json") {
			return fmt.Errorf("HTML page %q paired JSON response = (%d, %q): %s", route, response.Code, response.Header().Get("Content-Type"), response.Body.String())
		}
		if response.Code >= http.StatusInternalServerError {
			return fmt.Errorf("HTML page %q paired JSON response returned server error %d: %s", route, response.Code, response.Body.String())
		}
		if !json.Valid(response.Body.Bytes()) {
			return fmt.Errorf("HTML page %q paired JSON response is not valid JSON: %s", route, response.Body.String())
		}
		htmlRequest := httptest.NewRequest(method, pagePath, nil)
		htmlResponse := httptest.NewRecorder()
		router.ServeHTTP(htmlResponse, htmlRequest)
		htmlPath := pagePath
		for redirects := 0; htmlResponse.Code >= http.StatusMultipleChoices && htmlResponse.Code < http.StatusBadRequest && redirects < 5; redirects++ {
			location := htmlResponse.Header().Get("Location")
			if !strings.HasPrefix(location, "/") || strings.HasPrefix(location, "//") {
				return fmt.Errorf("HTML page %q returned unsafe redirect %q", route, location)
			}
			htmlPath = location
			htmlRequest = httptest.NewRequest(method, htmlPath, nil)
			htmlResponse = httptest.NewRecorder()
			router.ServeHTTP(htmlResponse, htmlRequest)
		}
		if htmlResponse.Code >= http.StatusMultipleChoices && htmlResponse.Code < http.StatusBadRequest {
			return fmt.Errorf("HTML page %q exceeded the redirect limit", route)
		}
		wantRobots := "noindex,nofollow"
		if htmlResponse.Code >= http.StatusOK && htmlResponse.Code < http.StatusMultipleChoices && servertemplate.IsPublicIndexablePath(htmlPath, s.cfg) {
			wantRobots = "index,follow"
		}
		if got := htmlResponse.Header().Get("X-Robots-Tag"); got != strings.ReplaceAll(wantRobots, ",", ", ") {
			return fmt.Errorf("HTML page %q robots header = %q, want %q (status %d)", route, got, strings.ReplaceAll(wantRobots, ",", ", "), htmlResponse.Code)
		}
		if !strings.Contains(htmlResponse.Body.String(), `name="robots" content="`+wantRobots+`"`) {
			return fmt.Errorf("HTML page %q robots metadata does not match %q (status %d)", route, wantRobots, htmlResponse.Code)
		}
		checked++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 20 {
		t.Fatalf("checked only %d registered HTML page routes; expected the route inventory", checked)
	}
}

func TestHomepageNegotiatesToVersionedLocalizedJSON(t *testing.T) {
	router := newRoutableServer(t).setupRouter()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("homepage JSON response = (%d, %q): %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
	var payload struct {
		OK   bool `json:"ok"`
		Data struct {
			Title       string `json:"title"`
			Description string `json:"description"`
			Sections    []any  `json:"sections"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode homepage JSON: %v", err)
	}
	if !payload.OK || payload.Data.Title != i18n.Translate("fr", "homepage.title") || payload.Data.Description == "" || payload.Data.Sections == nil {
		t.Fatalf("unexpected homepage JSON payload: %#v", payload)
	}
}

func isHTMLFrontendRoutePattern(route string) bool {
	if route == "/server/metrics" || strings.HasPrefix(route, "/server/metrics/") {
		return false
	}
	if strings.HasPrefix(route, "/server/") {
		for _, extension := range []string{".json", ".xml", ".txt", ".js", ".ico", ".asc", ".{ext}"} {
			if strings.HasSuffix(route, extension) || strings.Contains(route, extension+"/") {
				return false
			}
		}
		return true
	}
	return route == "/" || route == "/healthz" || route == "/search" || route == "/apropos" ||
		route == "/browse" || strings.HasPrefix(route, "/browse/") ||
		route == "/compare" || strings.HasPrefix(route, "/compare/") ||
		strings.HasPrefix(route, "/man/") && !strings.Contains(route, ".{ext}") ||
		strings.HasPrefix(route, "/whatis/")
}

func concreteRoutePattern(route string) string {
	for start := strings.Index(route, "{"); start >= 0; start = strings.Index(route, "{") {
		end := strings.Index(route[start:], "}")
		if end < 0 {
			break
		}
		route = route[:start] + "example" + route[start+end+1:]
	}
	return route
}

func TestFrontendJSONUsesPairedBrowseAPIs(t *testing.T) {
	router := newRoutableServer(t).setupRouter()
	for _, test := range []struct {
		path     string
		section  string
		platform string
	}{
		{path: "/browse"},
		{path: "/browse/1", section: "1"},
		{path: "/browse/os/linux", platform: "linux"},
	} {
		t.Run(test.path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path+"?page=2", nil)
			request.Header.Set("Accept", "application/json")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json; charset=utf-8" {
				t.Fatalf("response = (%d, %q): %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
			}
			var body struct {
				Page     int    `json:"page"`
				Section  string `json:"section"`
				Platform string `json:"platform"`
				Pages    []any  `json:"pages"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode browse response: %v", err)
			}
			if body.Page != 2 || body.Section != test.section || body.Platform != test.platform || body.Pages == nil {
				t.Fatalf("browse response = %#v", body)
			}
		})
	}
}

func TestApplyConfigReloadUpdatesRateLimitsAndHandlerSnapshot(t *testing.T) {
	initial := &config.Config{}
	updated := &config.Config{}
	updated.Server.RateLimit.Read = config.RateLimitWindow{Requests: 17, Window: 23}
	updated.Server.RateLimit.GlobalBurst = 31
	s := &Server{
		cfg:         initial,
		handlers:    handler.New(initial, "v", "c", "d"),
		rateLimiter: NewRateLimiter(),
	}

	s.applyConfigReload(config.ConfigChange{
		Config:        updated,
		HotReload:     []string{"limit.read", "limit.global_burst"},
		AssetsChanged: true,
		AssetRevision: "a1b2c3d4",
	})

	if got := s.handlers.ConfigSnapshot(); got != updated {
		t.Fatal("handler did not receive the reloaded config snapshot")
	}
	s.rateLimiter.mu.Lock()
	defer s.rateLimiter.mu.Unlock()
	if got := s.rateLimiter.limits["read"]; got.limit != 17 || got.window != 23*time.Second {
		t.Errorf("read limit = %+v, want 17 requests per 23 seconds", got)
	}
	if got := s.rateLimiter.limits["global_burst"]; got.limit != 31 || got.window != time.Minute {
		t.Errorf("global burst = %+v, want 31 requests per minute", got)
	}
	manifest := httptest.NewRecorder()
	s.handlers.Manifest(manifest, httptest.NewRequest(http.MethodGet, "/manifest.json", nil))
	if !strings.Contains(manifest.Body.String(), "-a1b2c3d4") {
		t.Errorf("manifest did not use reloaded asset revision: %s", manifest.Body.String())
	}
}

func TestApplyConfigReloadRestartsTorForChangedSettings(t *testing.T) {
	dir := t.TempDir()
	initial := &config.Config{}
	initial.Paths.ConfigDir = filepath.Join(dir, "config")
	initial.Paths.DataDir = filepath.Join(dir, "data")
	oldTor := tor.New(tor.DefaultConfig())
	updated := *initial
	updated.Server.Tor = &config.TorConfig{Enabled: true, Binary: filepath.Join(dir, "missing-tor")}
	s := &Server{cfg: initial, tor: oldTor}

	s.applyConfigReload(config.ConfigChange{Config: &updated, GracefulReload: []string{"tor.binary"}})

	if s.tor == oldTor {
		t.Fatal("Tor manager was not replaced after a Tor configuration change")
	}
	if got := s.tor.Status(); got != "unavailable" {
		t.Errorf("restarted Tor status = %q, want unavailable for missing configured binary", got)
	}
}

func TestGracefulTimeoutReloadKeepsHTTPListenerAvailable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root listener startup requires a prepared startup plan")
	}
	cfg := &config.Config{}
	cfg.Limit = config.RequestLimitConfig{Timeout: config.RequestTimeoutConfig{Read: "30s", Write: "30s"}}
	s := &Server{cfg: cfg, router: chi.NewRouter()}
	s.router.Get("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.RunContextReady(ctx, listener, ready) }()
	<-ready
	client := &http.Client{Timeout: time.Second}
	checkAvailable := func() {
		t.Helper()
		response, requestErr := client.Get("http://" + listener.Addr().String() + "/")
		if requestErr != nil {
			t.Fatalf("request through existing listener: %v", requestErr)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusNoContent {
			t.Fatalf("request status = %d, want 204", response.StatusCode)
		}
	}
	checkAvailable()
	updated := *cfg
	updated.Limit = config.RequestLimitConfig{Timeout: config.RequestTimeoutConfig{Read: "41s", Write: "42s"}}
	s.applyConfigReload(config.ConfigChange{Config: &updated, GracefulReload: []string{"limit.timeout.read"}})
	checkAvailable()
	s.httpMu.Lock()
	readTimeout, writeTimeout, idleTimeout, readHeaderTimeout := s.httpServer.ReadTimeout, s.httpServer.WriteTimeout, s.httpServer.IdleTimeout, s.httpServer.ReadHeaderTimeout
	s.httpMu.Unlock()
	if readTimeout != 0 || writeTimeout != 0 || idleTimeout != 120*time.Second || readHeaderTimeout != 10*time.Second {
		t.Errorf("active HTTP timeouts = %s/%s/%s/%s, want no global read/write timeout, 120s idle, and 10s headers", readTimeout, writeTimeout, idleTimeout, readHeaderTimeout)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("server shutdown: %v", err)
	}
}

func TestServerLifecycleAuditEventsUseAuthoritativeLog(t *testing.T) {
	cfg := &config.Config{}
	handlers := handler.New(cfg, "1.0.0", "commit", "date")
	if err := handlers.Init(filepath.Join(t.TempDir(), "server.db")); err != nil {
		t.Fatalf("initialize handlers: %v", err)
	}
	t.Cleanup(func() { _ = handlers.Close() })
	logPath := filepath.Join(t.TempDir(), "logs", "audit.log")
	if err := handlers.Database().SetAuditLog(logPath); err != nil {
		t.Fatalf("initialize audit log: %v", err)
	}
	s := &Server{cfg: cfg, handlers: handlers, version: "1.0.0", runStartedAt: time.Now().Add(-time.Minute)}
	s.logAudit(store.AuditEvent{Level: "info", Category: "system", Action: "server.started", ActorType: "system", Details: `{"version":"1.0.0","mode":"production"}`, Success: true})
	s.recordServerStopped("shutdown")
	contents, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(contents)), "\n")
	if len(lines) != 2 {
		t.Fatalf("audit entries = %d, want started and stopped", len(lines))
	}
	var started, stopped store.AuditEntry
	if err := json.Unmarshal([]byte(lines[0]), &started); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &stopped); err != nil {
		t.Fatal(err)
	}
	if started.Event != "server.started" || started.Actor.Type != "system" || stopped.Event != "server.stopped" || stopped.Actor.Type != "system" {
		t.Fatalf("lifecycle audit events = %#v / %#v", started, stopped)
	}
	if stopped.Details["reason"] != "shutdown" || stopped.Details["uptime_seconds"] == nil {
		t.Fatalf("stopped event details = %#v", stopped.Details)
	}
}

func TestAuditLogRotationDueUsesUTCDateBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte("entry\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.November, 28, 0, 0, 0, 0, time.UTC)
	previousDay := now.Add(-time.Second)
	if err := os.Chtimes(path, previousDay, previousDay); err != nil {
		t.Fatal(err)
	}
	due, err := auditLogRotationDue(path, now)
	if err != nil || !due {
		t.Fatalf("previous UTC day rotation due = (%t, %v), want true", due, err)
	}
	if err := os.Chtimes(path, now, now); err != nil {
		t.Fatal(err)
	}
	due, err = auditLogRotationDue(path, now)
	if err != nil || due {
		t.Fatalf("current UTC day rotation due = (%t, %v), want false", due, err)
	}
}

func TestAuditLogWeeklyRotationUsesMondayBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte("entry\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sunday := time.Date(2026, time.January, 4, 23, 59, 0, 0, time.UTC)
	monday := time.Date(2026, time.January, 5, 0, 1, 0, 0, time.UTC)
	if err := os.Chtimes(path, sunday, sunday); err != nil {
		t.Fatal(err)
	}
	due, err := auditLogRotationDuePolicy(path, monday, "weekly")
	if err != nil || !due {
		t.Fatalf("Sunday to Monday rotation due = (%t, %v), want true", due, err)
	}
	if err := os.Chtimes(path, monday, monday); err != nil {
		t.Fatal(err)
	}
	due, err = auditLogRotationDuePolicy(path, monday, "weekly")
	if err != nil || due {
		t.Fatalf("current week rotation due = (%t, %v), want false", due, err)
	}
}

func TestAuditMirrorKeepPolicyUsesAuditAndComplianceRetention(t *testing.T) {
	cfg := &config.Config{}
	if got := auditMirrorKeepPolicy(cfg); got != "none" {
		t.Fatalf("empty audit keep policy = %q, want none", got)
	}
	cfg.Server.Logs.Defaults.Keep = "7d"
	if got := auditMirrorKeepPolicy(cfg); got != "7d" {
		t.Fatalf("default audit keep policy = %q, want 7d", got)
	}
	cfg.Server.Logs.Audit.Keep = "5"
	if got := auditMirrorKeepPolicy(cfg); got != "5" {
		t.Fatalf("count audit keep policy = %q, want 5", got)
	}
	cfg.Server.Compliance.HIPAA = true
	if got := auditMirrorKeepPolicy(cfg); got != "2190d" {
		t.Fatalf("compliance audit keep policy = %q, want 2190d", got)
	}
	cfg.Server.Logs.Audit.Keep = "forever"
	if got := auditMirrorKeepPolicy(cfg); got != "forever" {
		t.Fatalf("forever audit keep policy = %q, want forever", got)
	}
}

func TestListenerBrokerRetriesConnectionAfterSwitch(t *testing.T) {
	broker := &listenerBroker{closed: make(chan struct{})}
	old := &brokerListener{broker: broker, conns: make(chan net.Conn), closed: make(chan struct{})}
	next := &brokerListener{broker: broker, conns: make(chan net.Conn), closed: make(chan struct{})}
	broker.active = old
	client, serverSide := net.Pipe()
	dispatched := make(chan struct{})
	go func() {
		broker.dispatch(serverSide, old)
		close(dispatched)
	}()
	broker.Switch(next)
	if err := old.Close(); err != nil {
		t.Fatalf("close old listener: %v", err)
	}
	select {
	case got := <-next.conns:
		if got != serverSide {
			t.Fatal("connection was delivered with a different net.Conn")
		}
	case <-time.After(time.Second):
		t.Fatal("connection was not retried on the new listener")
	}
	_ = client.Close()
	_ = serverSide.Close()
	select {
	case <-dispatched:
	case <-time.After(time.Second):
		t.Fatal("connection dispatch did not finish")
	}
	broker.once.Do(func() { close(broker.closed) })
}

func routeRegistered(r *chi.Mux, method, path string) bool {
	rctx := chi.NewRouteContext()
	return r.Match(rctx, method, path)
}

func TestSetupRouter_KnownRoutesRegistered(t *testing.T) {
	s := newRoutableServer(t)
	r := s.setupRouter()
	if r == nil {
		t.Fatal("setupRouter returned nil")
	}

	wantRoutes := map[string]string{
		"/healthz":                             "GET",
		"/":                                    "GET",
		"/search":                              "GET",
		"/browse":                              "GET",
		"/api/v1/browse":                       "GET",
		"/api/v1/browse/1":                     "GET",
		"/api/v1/browse/os/linux":              "GET",
		"/api/v1":                              "GET",
		"/metrics":                             "GET",
		"/metrics/prometheus":                  "GET",
		"/metrics/grafana":                     "GET",
		"/metrics/loki":                        "GET",
		"/server/metrics":                      "GET",
		"/server/metrics/prometheus":           "GET",
		"/server/metrics/grafana":              "GET",
		"/server/metrics/loki":                 "GET",
		"/api/v1/server/metrics":               "GET",
		"/api/metrics":                         "GET",
		"/server/docs/swagger":                 "GET",
		"/server/docs/graphql":                 "GET",
		"/server/healthz":                      "GET",
		"/api/v1/server/swagger":               "GET",
		"/api/v1/server/graphql":               "GET",
		"/api/v1/server/healthz":               "GET",
		"/api/healthz":                         "GET",
		"/api/swagger":                         "GET",
		"/api/graphql":                         "GET",
		"/api/v1/server/mcp":                   "POST",
		"/api/v1/server/auth/check":            "GET",
		"/api/mcp":                             "POST",
		"/mcp":                                 "POST",
		"/server/preferences":                  "GET",
		"/server/preferences/sync":             "GET",
		"/server/preferences/bookmarks/import": "POST",
		"/api/v1/server/about":                 "GET",
		"/api/v1/server/privacy":               "GET",
		"/api/v1/server/contact":               "GET",
		"/server/dpo":                          "GET",
		"/api/v1/server/dpo":                   "GET",
		"/api/v1/server/help":                  "GET",
		"/api/v1/server/help/mcp":              "GET",
		"/api/v1/server/terms":                 "GET",
		"/api/v1/server/security":              "GET",
		"/sitemap.xml":                         "GET",
		"/sitemap-1.xml":                       "GET",
		"/robots.txt":                          "GET",
		"/manifest.json":                       "GET",
		"/man/ls":                              "GET",
		"/whatis/ls":                           "GET",
	}
	for path, method := range wantRoutes {
		if !routeRegistered(r, method, path) {
			t.Errorf("expected route %s %s to be registered", method, path)
		}
	}
	if !routeRegistered(r, http.MethodHead, "/sitemap-1.xml") {
		t.Error("expected sitemap chunk route to register HEAD")
	}
	searchTool, preferencesTool := false, false
	for _, tool := range s.swagger.MCPTools() {
		if tool.Path == "/api/v1/search" && tool.Method == http.MethodGet && tool.Name != "" {
			searchTool = true
		}
		if strings.Contains(tool.Path, "/server/preferences") {
			preferencesTool = true
		}
	}
	if !searchTool {
		t.Error("live API route was not synchronized into MCP tools with an operationId")
	}
	if preferencesTool {
		t.Error("browser preferences leaked into MCP tools")
	}
	for _, path := range []string{"/mcp", "/api/mcp"} {
		if !routeRegistered(r, http.MethodPost, path) {
			t.Errorf("MCP alias %s is missing its POST handler", path)
		}
		if routeRegistered(r, http.MethodGet, path) || routeRegistered(r, http.MethodDelete, path) {
			t.Errorf("MCP alias %s registered a method other than POST", path)
		}
	}
	for _, path := range []string{"/openapi", "/openapi.json", "/swagger", "/swagger.json", "/graphql", "/graphiql"} {
		if routeRegistered(r, "GET", path) || routeRegistered(r, "POST", path) {
			t.Errorf("legacy route %s is still registered", path)
		}
	}
}

func TestMCPRoutesRejectDELETEWithJSONWithoutCreatingSessions(t *testing.T) {
	s := newRoutableServer(t)
	s.handlers.ConfigureOperatorToken("operator-secret")
	router := s.setupRouter()
	for _, path := range []string{"/api/v1/server/mcp", "/api/mcp", "/mcp"} {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodDelete, path, nil)
			request.Header.Set("Authorization", "Bearer operator-secret")
			request.Header.Set("Mcp-Session-Id", "legacy-session")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusMethodNotAllowed || !strings.Contains(response.Header().Get("Content-Type"), "application/json") {
				t.Fatalf("DELETE %s response = %d %q: %s", path, response.Code, response.Header().Get("Content-Type"), response.Body.String())
			}
			if response.Header().Get("Mcp-Session-Id") != "" {
				t.Fatalf("DELETE %s minted a session ID: %q", path, response.Header().Get("Mcp-Session-Id"))
			}
		})
	}
}

func TestMCPRouterAliasesEnforceBearerAndServeTools(t *testing.T) {
	s := newRoutableServer(t)
	s.handlers.ConfigureOperatorToken("operator-secret")
	router := s.setupRouter()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`

	for _, path := range []string{"/api/v1/server/mcp", "/api/mcp", "/mcp"} {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			request.Header.Set("MCP-Protocol-Version", "2026-07-28")
			request.Header.Set("Mcp-Method", "tools/list")
			unauthorized := httptest.NewRecorder()
			router.ServeHTTP(unauthorized, request)
			if unauthorized.Code != http.StatusUnauthorized || unauthorized.Header().Get("WWW-Authenticate") == "" || !strings.Contains(unauthorized.Header().Get("Content-Type"), "application/json") {
				t.Fatalf("missing-token response = %d %q: %s", unauthorized.Code, unauthorized.Header().Get("WWW-Authenticate"), unauthorized.Body.String())
			}

			request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			request.Header.Set("Authorization", "Bearer operator-secret")
			request.Header.Set("MCP-Protocol-Version", "2026-07-28")
			request.Header.Set("Mcp-Method", "tools/list")
			request.Header.Set("Mcp-Session-Id", "legacy-session")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "application/json") || !strings.Contains(response.Body.String(), `"tools"`) {
				t.Fatalf("authenticated tools/list response = %d %q: %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
			}
			if response.Header().Get("Mcp-Session-Id") != "" {
				t.Fatalf("server echoed a legacy session ID: %q", response.Header().Get("Mcp-Session-Id"))
			}
		})
	}
}

func TestSchedulerScheduleSettingsLoadsHealthNotificationCadence(t *testing.T) {
	configDir := t.TempDir()
	maintenanceDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(maintenanceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	data := []byte("scheduler:\n  database_check:\n    schedule: '@every 2m'\n  disk_check:\n    schedule: '@every 7m'\n")
	if err := os.WriteFile(filepath.Join(maintenanceDir, "maintenance.yml"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	values, err := config.Load(configDir, filepath.Join(configDir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	got := schedulerScheduleSettings(values.Scheduler)
	if got["database_check"] != "@every 2m" || got["disk_check"] != "@every 7m" {
		t.Fatalf("health notification schedules = %#v", got)
	}
}

func TestSetupRouterUsesConfiguredAPIVersion(t *testing.T) {
	s := newRoutableServer(t)
	s.cfg.Server.APIVersion = "v2"
	s.swagger = swagger.NewWithAPIVersion("v", "http://localhost", "v2")
	r := s.setupRouter()
	if !routeRegistered(r, http.MethodGet, "/api/v2/server/healthz") || !routeRegistered(r, http.MethodGet, "/api/v2") {
		t.Fatal("configured v2 API routes were not registered")
	}
	if routeRegistered(r, http.MethodGet, "/api/v1/server/healthz") {
		t.Fatal("default v1 API route remained registered")
	}
	static := httptest.NewRecorder()
	r.ServeHTTP(static, httptest.NewRequest(http.MethodGet, "/static/js/components/search.js", nil))
	if static.Code != http.StatusOK || !strings.Contains(static.Body.String(), "apiPath('/popular')") || strings.Contains(static.Body.String(), "/api/v1/popular") {
		t.Fatalf("frontend API URLs did not use configured version: status=%d", static.Code)
	}
	for _, tool := range s.swagger.MCPTools() {
		if tool.Path == "/api/v2/server/healthz" {
			return
		}
	}
	t.Fatal("configured API version was not reflected in the OpenAPI-backed tool inventory")
}

func TestSetupRouter_UnknownRouteNotRegistered(t *testing.T) {
	s := newRoutableServer(t)
	r := s.setupRouter()
	if routeRegistered(r, "GET", "/totally/not/a/route") {
		t.Error("unexpected route matched")
	}
}

func TestDebugRoutesRequireOperatorTokenAndExposeDiagnostics(t *testing.T) {
	s := newRoutableServer(t)
	s.cfg.RuntimeOverrides = map[string]interface{}{"debug.enabled": true}
	s.cfg.Server.Debug = config.DebugConfig{PProf: true, RuntimeEndpoints: true}
	s.handlers.ConfigureOperatorToken("operator-secret")
	router := s.setupRouter()

	paths := []string{
		"/debug/pprof", "/debug/pprof/heap", "/debug/pprof/goroutine", "/debug/pprof/allocs",
		"/debug/pprof/block", "/debug/pprof/mutex", "/debug/pprof/threadcreate", "/debug/pprof/cmdline",
		"/debug/pprof/profile", "/debug/pprof/symbol", "/debug/pprof/trace",
		"/debug/vars", "/debug/config", "/debug/routes", "/debug/cache", "/debug/db",
		"/debug/scheduler", "/debug/memory", "/debug/goroutines", "/debug/error500", "/debug/components",
	}
	if routeRegistered(router, http.MethodGet, "/debug/pprof/") {
		t.Error("trailing-slash pprof route should be handled by URL normalization")
	}
	for _, path := range paths {
		if !routeRegistered(router, http.MethodGet, path) {
			t.Errorf("debug route %s is not registered", path)
		}
		unauthorized := httptest.NewRecorder()
		router.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, path, nil))
		if unauthorized.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without operator token = %d, want 401", path, unauthorized.Code)
		}
		if unauthorized.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("GET %s without operator token lacks Bearer challenge", path)
		}
	}

	for _, path := range []string{"/debug/pprof", "/debug/pprof/heap", "/debug/pprof/cmdline", "/debug/vars", "/debug/config", "/debug/routes", "/debug/cache", "/debug/db", "/debug/scheduler", "/debug/memory", "/debug/goroutines", "/debug/components"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Authorization", "Bearer operator-secret")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code == http.StatusUnauthorized {
			t.Errorf("GET %s with operator token was rejected", path)
		}
		if strings.Contains(response.Body.String(), "operator-secret") {
			t.Errorf("GET %s exposed the operator token", path)
		}
	}

	wrong := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/debug/memory", nil)
	request.Header.Set("Authorization", "Bearer wrong-token")
	router.ServeHTTP(wrong, request)
	if wrong.Code != http.StatusUnauthorized {
		t.Fatalf("wrong operator token status = %d, want 401", wrong.Code)
	}
}

func TestDebugComponentsLocalizesGalleryText(t *testing.T) {
	s := newRoutableServer(t)
	s.cfg.RuntimeOverrides = map[string]interface{}{"debug.enabled": true}
	s.cfg.Server.Debug.RuntimeEndpoints = true
	s.handlers.ConfigureOperatorToken("operator-secret")
	router := s.setupRouter()
	for _, test := range []struct {
		language string
		want     []string
		unwanted []string
	}{
		{
			language: "es",
			want:     []string{"Galería de componentes", "Botones", "Interruptor Mediano encendido", "Buscar páginas del manual"},
			unwanted: []string{"Component gallery", "Buttons", "Search man pages", "Medium interaction states"},
		},
		{
			language: "ar",
			want:     []string{"معرض المكونات", "الأزرار", "مفتاح متوسط يعمل", "ابحث في صفحات الدليل"},
			unwanted: []string{"Component gallery", "Buttons", "Search man pages", "Medium interaction states"},
		},
	} {
		request := httptest.NewRequest(http.MethodGet, "/debug/components?lang="+test.language, nil)
		request.Header.Set("Authorization", "Bearer operator-secret")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("GET /debug/components?lang=%s status = %d, want 200", test.language, response.Code)
		}
		body := response.Body.String()
		for _, phrase := range test.want {
			if !strings.Contains(body, phrase) {
				t.Errorf("%s gallery is missing translated phrase %q", test.language, phrase)
			}
		}
		for _, phrase := range test.unwanted {
			if strings.Contains(body, phrase) {
				t.Errorf("%s gallery contains untranslated phrase %q", test.language, phrase)
			}
		}
		for source, key := range debugGalleryLabels {
			translated := i18n.Translate(test.language, "debug_gallery."+key)
			bodyWithoutTranslated := strings.ReplaceAll(body, translated, "")
			if translated != source && strings.Contains(bodyWithoutTranslated, source) {
				t.Errorf("%s gallery contains untranslated label %q", test.language, source)
			}
		}
		generated := []string{"Page 1", "Linux · section 1", "1,234", "56,789", "40%", "Select Medium read-only"}
		for _, size := range []string{"Medium", "Small", "Large", "Extra large"} {
			for _, state := range []string{"interaction states", "disabled", "pressed", "unpressed", "off and focus", "on", "off and disabled", "on and disabled", "default tile", "selected"} {
				generated = append(generated, size+" "+state)
			}
		}
		for _, control := range []string{"Text input", "Select", "Textarea"} {
			for _, size := range []string{"md", "sm", "lg"} {
				for _, state := range []string{"default", "invalid", "disabled", "read-only"} {
					generated = append(generated, control+" "+size+" "+state)
				}
				generated = append(generated, control+" "+size+" focus and hover")
			}
		}
		for _, source := range generated {
			if strings.Contains(body, source) {
				t.Errorf("%s gallery contains untranslated generated label %q", test.language, source)
			}
		}
	}
}

func TestDebugRoutesAreAbsentWhenDisabled(t *testing.T) {
	s := newRoutableServer(t)
	if err := s.handlers.Init(""); err != nil {
		t.Fatalf("initialize handlers: %v", err)
	}
	defer func() { _ = s.handlers.Close() }()
	router := s.setupRouter()
	for _, path := range []string{"/debug/pprof", "/debug/vars", "/debug/error500", "/debug/components"} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusNotFound {
			t.Errorf("GET %s status = %d, want 404", path, response.Code)
		}
	}
}

func TestLocaleCatalogueRouteIsAbsent(t *testing.T) {
	s := newRoutableServer(t)
	if err := s.handlers.Init(""); err != nil {
		t.Fatalf("initialize handlers: %v", err)
	}
	defer func() { _ = s.handlers.Close() }()
	router := s.setupRouter()
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(method, "/locales/fr.json", nil))
		if response.Code != http.StatusNotFound {
			t.Errorf("%s /locales/fr.json status = %d, want 404", method, response.Code)
		}
	}
}

func TestDebugConfigRedactsSensitiveValues(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.URL = "postgres://db-user:db-secret@db.example.test/app" // trufflehog:ignore
	cfg.Database.CacheServer.Password = "cache-secret"
	cfg.Server.Metrics = &config.MetricsConfig{Auth: config.MetricsAuthConfig{Tokens: config.MetricsTokensConfig{Prometheus: "metrics-secret"}}}
	cfg.Server.Contact.Security.Webhooks = map[string]string{
		"generic": "https://hooks.example/private-webhook-url", "generic_secret": "webhook-signing-secret",
	}
	encoded, err := json.Marshal(redactDebugValue(cfg, "Configuration unavailable"))
	if err != nil {
		t.Fatalf("marshal sanitized config: %v", err)
	}
	for _, secret := range []string{"db-secret", "cache-secret", "metrics-secret", "db-user", "private-webhook-url", "webhook-signing-secret"} {
		if strings.Contains(string(encoded), secret) {
			t.Errorf("sanitized debug config contains sensitive value %q", secret)
		}
	}
}

func TestAPIServerHealthAliases(t *testing.T) {
	router := newRoutableServer(t).setupRouter()
	for _, path := range []string{"/api/v1/server/healthz", "/api/healthz"} {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.Header.Set("Accept", "application/json")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			var health struct {
				Status string `json:"status"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &health); err != nil {
				t.Fatalf("GET %s returned invalid JSON: %v", path, err)
			}
			if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "application/json") || health.Status == "" {
				t.Fatalf("GET %s = (%d, %q, %q), want a JSON health result", path, response.Code, response.Header().Get("Content-Type"), response.Body.String())
			}
		})
	}
}

func TestAPIMethodNotAllowedUsesProtocolErrorShape(t *testing.T) {
	router := newRoutableServer(t).setupRouter()
	for _, test := range []struct {
		path      string
		wantAllow string
		wantGraph bool
	}{
		{path: "/api/v1/search", wantAllow: "GET, HEAD"},
		{path: "/api/v1/server/graphql", wantAllow: "GET, HEAD, POST", wantGraph: true},
	} {
		t.Run(test.path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPut, test.path, nil)
			request.Header.Set("Accept", "application/json")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusMethodNotAllowed || !strings.Contains(response.Header().Get("Content-Type"), "application/json") {
				t.Fatalf("unsupported method response = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
			}
			if got := response.Header().Get("Allow"); got != test.wantAllow {
				t.Errorf("Allow = %q, want %q", got, test.wantAllow)
			}
			var body map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatalf("error response is not JSON: %v", err)
			}
			if test.wantGraph {
				errors, ok := body["errors"].([]any)
				if !ok || len(errors) != 1 || body["ok"] != nil {
					t.Errorf("GraphQL method error did not preserve its protocol shape: %#v", body)
					return
				}
				graphqlError, ok := errors[0].(map[string]any)
				if !ok || graphqlError["message"] != "Method not allowed." {
					t.Errorf("GraphQL method error message = %#v", graphqlError)
				}
				extensions, ok := graphqlError["extensions"].(map[string]any)
				if !ok || extensions["code"] != "METHOD_NOT_ALLOWED" {
					t.Errorf("GraphQL method error extensions = %#v", graphqlError["extensions"])
				}
				if !ok || extensions["status"] != float64(http.StatusMethodNotAllowed) {
					t.Errorf("GraphQL method error status extension = %#v", graphqlError["extensions"])
				}
				return
			}
			if body["ok"] != false || body["error"] != "METHOD_NOT_ALLOWED" || len(body) != 3 {
				t.Errorf("REST method error is not canonical: %#v", body)
			}
		})
	}
}

func TestGraphQLPublicRESTFieldOmitsAPIEnvelope(t *testing.T) {
	server := newRoutableServer(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ homepage { title } }"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	server.setupRouter().ServeHTTP(response, request)
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode GraphQL response: %v: %s", err, response.Body.String())
	}
	data, ok := body["data"].(map[string]any)
	if response.Code != http.StatusOK || !ok || body["errors"] != nil {
		t.Fatalf("GraphQL homepage response = (%d, %s)", response.Code, response.Body.String())
	}
	homepage, ok := data["homepage"].(map[string]any)
	if !ok || homepage["ok"] != nil || homepage["data"] != nil {
		t.Fatalf("GraphQL homepage retained REST envelope: %#v", data["homepage"])
	}
}

func TestGraphQLPublicRESTFieldForwardsPathArguments(t *testing.T) {
	server := newRoutableServerWithCatalog(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ manName(name: \"fixture\") { name } }"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	server.setupRouter().ServeHTTP(response, request)
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode GraphQL response: %v: %s", err, response.Body.String())
	}
	data, ok := body["data"].(map[string]any)
	if !ok {
		t.Fatalf("GraphQL response has no data object: (%d, %s)", response.Code, response.Body.String())
	}
	manPage, hasPage := data["manName"].(map[string]any)
	if response.Code != http.StatusOK || !hasPage || manPage["name"] != "fixture" || body["errors"] != nil {
		t.Fatalf("GraphQL path argument was not forwarded: (%d, %s)", response.Code, response.Body.String())
	}
}

func TestGraphQLPublicRESTFieldMissingPathArgumentUsesRequestLanguage(t *testing.T) {
	server := newRoutableServerWithCatalog(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ manName(name: \"\") { name } }"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept-Language", "es")
	response := httptest.NewRecorder()
	server.setupRouter().ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), "Falta un argumento de ruta obligatorio") {
		t.Fatalf("GraphQL missing path argument was not localized: (%d, %s)", response.Code, response.Body.String())
	}
}

func TestBrowserReportRouteContractAndHeaders(t *testing.T) {
	router := newRoutableServer(t).setupRouter()

	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/nel", strings.NewReader("not json"))
	request.Header.Set("Content-Type", "application/reports+json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("POST report status/body = %d %q, want empty 204", response.Code, response.Body.String())
	}

	for _, test := range []struct {
		method, path, contentType string
		status                    int
		errorCode                 string
	}{
		{method: http.MethodGet, path: "/api/v1/server/reports/default", status: http.StatusMethodNotAllowed, errorCode: "METHOD_NOT_ALLOWED"},
		{method: http.MethodPost, path: "/api/v1/server/reports/unknown", contentType: "application/reports+json", status: http.StatusNotFound, errorCode: "NOT_FOUND"},
		{method: http.MethodPost, path: "/api/v1/server/reports/default", contentType: "application/json", status: http.StatusUnsupportedMediaType, errorCode: "UNSUPPORTED_MEDIA_TYPE"},
	} {
		t.Run(test.method+test.path, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.path, strings.NewReader("[]"))
			if test.contentType != "" {
				request.Header.Set("Content-Type", test.contentType)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d: %s", response.Code, test.status, response.Body.String())
			}
			var body map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatalf("error response is not JSON: %v", err)
			}
			if body["error"] != test.errorCode || body["ok"] != false {
				t.Errorf("error body = %#v, want %s envelope", body, test.errorCode)
			}
			if _, exists := body["request_id"]; exists || response.Header().Get("X-Request-ID") == "" {
				t.Errorf("request ID must stay in the response header: body=%#v header=%q", body, response.Header().Get("X-Request-ID"))
			}
		})
	}

	request = httptest.NewRequest(http.MethodGet, "http://backend.internal/", nil)
	request.RemoteAddr = "127.0.0.1:1234"
	request.Header.Set("X-Forwarded-Host", "public.example.com")
	request.Header.Set("X-Forwarded-Proto", "https")
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	for _, header := range []string{"Reporting-Endpoints", "Report-To", "NEL"} {
		if response.Header().Get(header) == "" {
			t.Errorf("homepage response is missing %s", header)
		}
	}
	if got := response.Header().Get("Content-Security-Policy"); !strings.Contains(got, "/api/v1/server/reports/csp") {
		t.Errorf("CSP report URI does not use the mounted API version: %q", got)
	}
	if got := response.Header().Get("Reporting-Endpoints"); !strings.Contains(got, `https://public.example.com/api/v1/server/reports/default`) {
		t.Errorf("report URL did not use the trusted proxy origin: %q", got)
	}
	if got := response.Header().Get("Strict-Transport-Security"); got == "" {
		t.Error("trusted HTTPS proxy response is missing HSTS")
	}
}

func TestMetricsRoutesRequireBearerCredentials(t *testing.T) {
	router := newRoutableServer(t).setupRouter()
	for _, path := range []string{
		"/server/metrics", "/server/metrics/prometheus", "/server/metrics/grafana", "/server/metrics/loki",
		"/api/v1/server/metrics", "/api/v1/server/metrics/prometheus", "/api/v1/server/metrics/grafana", "/api/v1/server/metrics/loki",
		"/api/metrics", "/api/metrics/prometheus", "/api/metrics/grafana", "/api/metrics/loki",
		"/metrics", "/metrics/prometheus", "/metrics/grafana", "/metrics/loki",
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusUnauthorized {
			t.Errorf("GET %s status = %d, want 401", path, response.Code)
		}
		if response.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("GET %s did not return a Bearer challenge", path)
		}
	}
}

func TestMetricsServiceAliasesAcceptOnlyTheirOwnBearerToken(t *testing.T) {
	s := newRoutableServer(t)
	s.metricsTokens = config.MetricsTokensConfig{Prometheus: "prom-token", Grafana: "grafana-token", Loki: "loki-token"}
	router := s.setupRouter()
	invalidIP := 1
	services := []struct {
		name, token, contentType string
		paths                    []string
	}{
		{"prometheus", "prom-token", "text/plain", []string{"/server/metrics", "/server/metrics/prometheus", "/api/v1/server/metrics", "/api/v1/server/metrics/prometheus", "/api/metrics", "/api/metrics/prometheus", "/metrics", "/metrics/prometheus"}},
		{"grafana", "grafana-token", "application/json", []string{"/server/metrics/grafana", "/api/v1/server/metrics/grafana", "/api/metrics/grafana", "/metrics/grafana"}},
		{"loki", "loki-token", "application/json", []string{"/server/metrics/loki", "/api/v1/server/metrics/loki", "/api/metrics/loki", "/metrics/loki"}},
	}
	for _, service := range services {
		for _, path := range service.paths {
			t.Run(service.name+path, func(t *testing.T) {
				request := httptest.NewRequest(http.MethodGet, path, nil)
				request.Header.Set("Authorization", "Bearer "+service.token)
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				if response.Code != http.StatusOK {
					t.Fatalf("GET %s status = %d, want 200", path, response.Code)
				}
				if contentType := response.Header().Get("Content-Type"); !strings.Contains(contentType, service.contentType) {
					t.Errorf("GET %s Content-Type = %q, want %q", path, contentType, service.contentType)
				}
				for _, other := range services {
					if other.name == service.name {
						continue
					}
					request = httptest.NewRequest(http.MethodGet, path, nil)
					request.RemoteAddr = "198.51.100." + strconv.Itoa(invalidIP) + ":1234"
					invalidIP++
					request.Header.Set("Authorization", "Bearer "+other.token)
					response = httptest.NewRecorder()
					router.ServeHTTP(response, request)
					if response.Code != http.StatusUnauthorized {
						t.Errorf("GET %s with %s token status = %d, want 401", path, other.name, response.Code)
					}
				}
			})
		}
	}
}

func TestMetricsAuthenticationAndMountConfiguration(t *testing.T) {
	t.Run("explicit unauthenticated access applies to every service", func(t *testing.T) {
		s := newRoutableServer(t)
		s.cfg.Server.Metrics = &config.MetricsConfig{Enabled: true, Auth: config.MetricsAuthConfig{AllowUnauthenticated: true}}
		s.metricsAllowUnauth = true
		router := s.setupRouter()
		for _, path := range []string{"/server/metrics", "/server/metrics/grafana", "/server/metrics/loki"} {
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
			if response.Code != http.StatusOK {
				t.Errorf("GET %s status = %d, want 200", path, response.Code)
			}
		}
	})

	t.Run("disabled root alias leaves canonical routes mounted", func(t *testing.T) {
		s := newRoutableServer(t)
		disabled := false
		s.cfg.Server.Metrics = &config.MetricsConfig{Enabled: true, Root: config.MetricsRootConfig{Enabled: &disabled}}
		s.metricsTokens.Prometheus = "prom-token"
		router := s.setupRouter()
		for _, path := range []string{"/metrics", "/metrics/grafana", "/metrics/loki"} {
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.Header.Set("Accept", "application/json")
			router.ServeHTTP(response, request)
			if response.Code != http.StatusNotFound {
				t.Errorf("GET %s status = %d, want 404", path, response.Code)
			}
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/metrics", nil))
		if response.Code != http.StatusUnauthorized {
			t.Errorf("GET /server/metrics status = %d, want 401", response.Code)
		}
	})

	t.Run("disabled metrics omit all aliases", func(t *testing.T) {
		s := newRoutableServer(t)
		s.cfg.Server.Metrics = &config.MetricsConfig{Enabled: false}
		router := s.setupRouter()
		for _, path := range []string{"/server/metrics", "/server/metrics/grafana", "/server/metrics/loki", "/api/v1/server/metrics", "/api/metrics", "/metrics"} {
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.Header.Set("Accept", "application/json")
			router.ServeHTTP(response, request)
			if response.Code != http.StatusNotFound {
				t.Errorf("GET %s status = %d, want 404", path, response.Code)
			}
		}
	})
}

func TestAPIRootTrailingSlashRedirects(t *testing.T) {
	router := newRoutableServer(t).setupRouter()
	request := httptest.NewRequest("GET", "/api/v1/?source=test", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301", response.Code)
	}
	if location := response.Header().Get("Location"); location != "/api/v1?source=test" {
		t.Fatalf("Location = %q, want canonical API root with query", location)
	}
}

func TestServerRootRedirectsToAbout(t *testing.T) {
	s := newRoutableServer(t)
	s.cfg.Server.BaseURL = "/manuals"
	router := s.setupRouter()
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		request := httptest.NewRequest(method, "/manuals/server", nil)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusMovedPermanently {
			t.Errorf("%s /server status = %d, want 301", method, response.Code)
		}
		if location := response.Header().Get("Location"); location != "/manuals/server/about" {
			t.Errorf("%s /server Location = %q, want prefixed about page", method, location)
		}
	}
}

func TestClose_AllNilComponents(t *testing.T) {
	s := &Server{}
	if err := s.Close(); err != nil {
		t.Errorf("Close on empty server should be nil, got %v", err)
	}
}

func TestSSLDNSProvider_PrefersNonManual(t *testing.T) {
	db, err := store.OpenSQLiteFile(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer func() { _ = db.Close() }()

	sealer, err := secret.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("sealer: %v", err)
	}
	v, err := ssl.NewVault(db, sealer)
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	if err := v.Save(ssl.Manual, map[string]string{}); err != nil {
		t.Fatalf("save manual: %v", err)
	}
	if err := v.Save("cloudflare", map[string]string{}); err != nil {
		t.Fatalf("save cloudflare: %v", err)
	}

	s := &Server{sslVault: v}
	if got := s.sslDNSProvider(); got != "cloudflare" {
		t.Errorf("sslDNSProvider = %q, want cloudflare", got)
	}
}

func TestSSLDNSProvider_FallsBackToManual(t *testing.T) {
	db, err := store.OpenSQLiteFile(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer func() { _ = db.Close() }()

	sealer, err := secret.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("sealer: %v", err)
	}
	v, err := ssl.NewVault(db, sealer)
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	if err := v.Save(ssl.Manual, map[string]string{}); err != nil {
		t.Fatalf("save manual: %v", err)
	}

	s := &Server{sslVault: v}
	if got := s.sslDNSProvider(); got != ssl.Manual {
		t.Errorf("sslDNSProvider = %q, want manual", got)
	}
}

func TestInitTor_AppliesConfigOverrides(t *testing.T) {
	cfg := &config.Config{}
	cfg.Paths.DataDir = t.TempDir()
	cfg.Paths.ConfigDir = t.TempDir()
	safeLogging := false
	cfg.Server.Tor = &config.TorConfig{
		Binary:           "/usr/bin/tor",
		VirtualPort:      8080,
		BootstrapTimeout: "5s",
		SafeLogging:      &safeLogging,
	}
	s := &Server{cfg: cfg}
	s.initTor()
	if s.tor == nil {
		t.Fatal("initTor did not set s.tor")
	}
}

func TestInitTor_DefaultsWhenNoConfig(t *testing.T) {
	cfg := &config.Config{}
	cfg.Paths.DataDir = t.TempDir()
	cfg.Paths.ConfigDir = t.TempDir()
	s := &Server{cfg: cfg}
	s.initTor()
	if s.tor == nil {
		t.Fatal("initTor did not set s.tor")
	}
	if s.tor.OnionAddress() != "" {
		t.Error("expected no onion address before Start")
	}
}

func TestInitTor_InvalidBootstrapTimeoutIgnored(t *testing.T) {
	cfg := &config.Config{}
	cfg.Paths.DataDir = t.TempDir()
	cfg.Paths.ConfigDir = t.TempDir()
	cfg.Server.Tor = &config.TorConfig{BootstrapTimeout: "not-a-duration"}
	s := &Server{cfg: cfg}
	s.initTor()
	if s.tor == nil {
		t.Fatal("initTor did not set s.tor")
	}
}

func TestInitSSL_DisabledSetsUpVaultOnly(t *testing.T) {
	db, err := store.OpenSQLiteFile(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer func() { _ = db.Close() }()

	cfg := &config.Config{}
	cfg.Paths.ConfigDir = t.TempDir()
	cfg.Paths.DataDir = t.TempDir()
	cfg.Server.SSL.Enabled = false

	s := &Server{cfg: cfg, usersDB: db}
	if err := s.initSSL(); err != nil {
		t.Fatalf("initSSL: %v", err)
	}
	if s.secret == nil {
		t.Error("expected secret sealer to be set")
	}
	if s.sslVault == nil {
		t.Error("expected sslVault to be set when usersDB present")
	}
	if s.provisioner != nil {
		t.Error("expected no provisioner when SSL disabled")
	}
}

func TestInitSSL_NoUsersDB_SkipsVault(t *testing.T) {
	cfg := &config.Config{}
	cfg.Paths.ConfigDir = t.TempDir()
	cfg.Paths.DataDir = t.TempDir()
	cfg.Server.SSL.Enabled = false

	s := &Server{cfg: cfg}
	if err := s.initSSL(); err != nil {
		t.Fatalf("initSSL: %v", err)
	}
	if s.sslVault != nil {
		t.Error("expected nil sslVault without usersDB")
	}
}
