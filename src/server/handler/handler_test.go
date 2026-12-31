package handler

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/requestinfo"
	"github.com/apimgr/casman/src/server/store"
	"github.com/apimgr/casman/src/server/template"
)

func newTestHandlers(t *testing.T) *Handlers {
	t.Helper()
	tmpl, err := template.New()
	if err != nil {
		t.Fatalf("template.New: %v", err)
	}
	cfg := &config.Config{}
	cfg.Server.FQDN = "example.com"
	cfg.Server.Mode = "production"
	cfg.Server.Branding.Title = "casman"
	cfg.Server.Branding.Description = config.LocalizedText{Text: "Universal man pages"}
	cfg.Server.Privacy.Cookies.PreferencesEnabled = true
	cfg.Server.Privacy.Cookies.AnalyticsEnabled = true

	return &Handlers{
		cfg:       cfg,
		version:   "1.0.0",
		commitID:  "abc123",
		buildDate: "2024-01-01",
		startTime: time.Now().Add(-90 * time.Minute),
		tmpl:      tmpl,
		ownerTokenViewKeys: func() ([]byte, []byte, error) {
			return bytes.Repeat([]byte{0x5a}, 32), nil, nil
		},
	}
}

type testI2PHealthBackend struct{ info model.I2PInfo }

func (backend testI2PHealthBackend) I2PHealthInfo() model.I2PInfo { return backend.info }

type testGeoIPHealthBackend map[string]string

func (backend testGeoIPHealthBackend) HealthStatus() map[string]string { return backend }

type testCriticalDatasetHealthBackend struct {
	statuses map[string]string
	critical map[string]bool
}

func (backend testCriticalDatasetHealthBackend) HealthStatus() map[string]string {
	return backend.statuses
}

func (backend testCriticalDatasetHealthBackend) CriticalHealthChecks() map[string]bool {
	return backend.critical
}

func TestAssetStampChangesWithRuntimeAssetRevision(t *testing.T) {
	h := newTestHandlersWithDB(t)
	initial := h.assetStamp()
	h.SetAssetRevision("a1b2c3d4")
	if updated := h.assetStamp(); updated == initial || !strings.HasSuffix(updated, "-a1b2c3d4") {
		t.Fatalf("asset stamp = %q, want revision suffix and change from %q", updated, initial)
	}
}

func TestInitLoadsTemplatesAndEmbeddedDatabase(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	h := New(&config.Config{}, "1.0.0", "commit", "date")
	if err := h.Init(""); err != nil {
		t.Fatalf("Init embedded database: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	if h.tmpl == nil {
		t.Fatal("Init did not load templates")
	}
	if h.Database() == nil {
		t.Fatal("Init did not open the embedded database")
	}
	if err := h.Database().VerifyCatalog(); err != nil {
		t.Fatalf("embedded catalog verification: %v", err)
	}
}

func TestInitSeedsConfiguredDatabaseWithEmbeddedCatalog(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "data", "db", "server.db")
	h := New(&config.Config{}, "1.0.0", "commit", "date")
	if err := h.Init(dbPath); err != nil {
		t.Fatalf("Init configured database: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("configured database was not created: %v", err)
	}
	if err := h.Database().VerifyCatalog(); err != nil {
		t.Fatalf("configured catalog verification: %v", err)
	}
}

func TestEmbeddedCatalogUsesConfiguredCacheDirectory(t *testing.T) {
	cacheDir := filepath.Join(t.TempDir(), "configured-cache")
	t.Setenv("XDG_CACHE_HOME", filepath.Join(t.TempDir(), "xdg-cache"))
	h := New(&config.Config{Paths: config.PathConfig{CacheDir: cacheDir}}, "1.0.0", "commit", "date")
	path, err := h.writeEmbeddedCatalogToCache()
	if err != nil {
		t.Fatalf("write embedded catalog cache: %v", err)
	}
	if want := filepath.Join(cacheDir, "manpages.db"); path != want {
		t.Fatalf("embedded catalog cache path = %q, want %q", path, want)
	}
	dirInfo, err := os.Stat(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("cache directory mode = %v, want 0700", dirInfo.Mode().Perm())
	}
	fileInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("catalog cache mode = %v, want 0600", fileInfo.Mode().Perm())
	}
}

func TestSiteBaseURLUsesRequestAndDomainAllowlist(t *testing.T) {
	h := newTestHandlers(t)
	t.Setenv("DOMAIN", "public.example.com,docs.public.example.com")
	r := httptest.NewRequest(http.MethodGet, "http://attacker.example.com/path", nil)
	r.Header.Set("X-Forwarded-Host", "spoof.example.com")
	if got := h.siteBaseURL(r); got != "http://public.example.com" {
		t.Fatalf("untrusted host with DOMAIN = %q", got)
	}
	if got := h.BuildURL(r, "/man/linux/1/ls"); got != "http://public.example.com/man/linux/1/ls" {
		t.Fatalf("BuildURL() = %q", got)
	}
	if got := h.BuildURL(r, "/man/linux/1/a b"); got != "http://public.example.com/man/linux/1/a%20b" {
		t.Fatalf("BuildURL() did not escape the path: %q", got)
	}
	if got := h.BuildURL(r, "https://untrusted.example.com/path"); got != "http://public.example.com" {
		t.Fatalf("BuildURL() accepted an absolute external URL: %q", got)
	}
	r.Host = "docs.public.example.com:8443"
	if got := h.siteBaseURL(r); got != "http://docs.public.example.com:8443" {
		t.Fatalf("allowlisted request host = %q", got)
	}
	r = r.WithContext(requestinfo.WithOriginalPeer(r.Context(), "10.0.0.2:443"))
	r.Header.Set("X-Forwarded-Host", "api.public.example.com:443")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Port", "443")
	if got := h.siteBaseURL(r); got != "https://api.public.example.com" {
		t.Fatalf("trusted forwarded origin = %q", got)
	}
	if got := h.BuildURL(r, "/server/docs/swagger"); got != "https://api.public.example.com/server/docs/swagger" {
		t.Fatalf("BuildURL() ignored the trusted forwarded origin: %q", got)
	}
}

func TestBuildURLUsesConfiguredBaseURLPrefix(t *testing.T) {
	h := newTestHandlers(t)
	cfg := *h.ConfigSnapshot()
	cfg.Server.BaseURL = "/manuals"
	h.SetConfigSnapshot(&cfg)
	r := httptest.NewRequest(http.MethodGet, "https://public.example.com/current", nil)
	if got := h.BuildURL(r, "/server/contact"); got != "https://public.example.com/manuals/server/contact" {
		t.Fatalf("BuildURL() = %q", got)
	}
	if got := h.BuildURL(r, "/manuals/server/contact"); got != "https://public.example.com/manuals/server/contact" {
		t.Fatalf("BuildURL() duplicated configured prefix: %q", got)
	}
}

func TestPrefixRequestPathScopesRedirects(t *testing.T) {
	h := newTestHandlers(t)
	cfg := *h.ConfigSnapshot()
	cfg.Server.BaseURL = "/manuals"
	r := httptest.NewRequest(http.MethodPost, "http://public.example/server/preferences", nil)
	for input, want := range map[string]string{
		"/server/preferences?theme=dark": "/manuals/server/preferences?theme=dark",
		"/server/preferences#language":   "/manuals/server/preferences#language",
		"/manuals/server/preferences":    "/manuals/server/preferences",
		"https://external.example/path":  "https://external.example/path",
	} {
		if got := prefixRequestPath(r, &cfg, input); got != want {
			t.Errorf("prefixRequestPath(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestSiteBaseURLIgnoresConfiguredFQDN(t *testing.T) {
	h := newTestHandlers(t)
	t.Setenv("DOMAIN", "")
	r := httptest.NewRequest(http.MethodGet, "http://request.example.com/path", nil)
	if got := h.siteBaseURL(r); got != "http://request.example.com" {
		t.Fatalf("request origin = %q; server.fqdn must be reference-only", got)
	}
}

func TestSiteBaseURLNeverFallsBackToLocalhost(t *testing.T) {
	h := newTestHandlers(t)
	t.Setenv("DOMAIN", "")
	r := httptest.NewRequest(http.MethodGet, "http://localhost/path", nil)
	r.Host = ""
	base := h.siteBaseURL(r)
	if strings.Contains(strings.ToLower(base), "localhost") {
		t.Fatalf("site base URL = %q; unresolved requests must not use localhost", base)
	}
	if base == "" && h.BuildURL(r, "/server/contact") != "" {
		t.Fatal("BuildURL created a URL without a resolved origin")
	}
}

func TestServerPageAndAPIShareConfiguredPageContent(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.Branding.Content.About = config.PageContentConfig{
		Format: "md",
		Body:   map[string]interface{}{"en": "Run by {project_org}; build {project_version}."},
	}

	pageRequest := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	pageResponse := httptest.NewRecorder()
	h.ServerPage(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "Run by apimgr; build 1.0.0.") {
		t.Fatalf("configured about page = %d %s", pageResponse.Code, pageResponse.Body.String())
	}

	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/about", nil)
	apiResponse := httptest.NewRecorder()
	h.APIServerPage(apiResponse, apiRequest)
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			Content string `json:"content"`
			Format  string `json:"format"`
		} `json:"data"`
	}
	if err := json.Unmarshal(apiResponse.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode about API response: %v", err)
	}
	if apiResponse.Code != http.StatusOK || !response.OK || response.Data.Content != "Run by apimgr; build 1.0.0." || response.Data.Format != "markdown" {
		t.Fatalf("about API response = %d %+v", apiResponse.Code, response)
	}
}

func TestAboutPageAndAPIIncludeBundledSourceLicenseText(t *testing.T) {
	h := newTestHandlers(t)
	db, err := store.New(filepath.Join(t.TempDir(), "about.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h.db.Store(db)
	page := &model.ManPage{
		Name:                "intro",
		Section:             "1",
		Platform:            "linux",
		SourceID:            "linux_manpages",
		SourceNoticeID:      "linux_manpages:BSD-2-Clause",
		SourcePublisher:     "Linux man-pages project",
		SourceVersion:       "6.20",
		SourceRevision:      "6.20",
		SourceURL:           "https://example.org/man/intro.1",
		SourceLicense:       "BSD-2-Clause",
		SourceLicenseURL:    "https://spdx.org/licenses/BSD-2-Clause.html",
		SourceLicenseBasis:  "SPDX-License-Identifier",
		SourceRetrievedAt:   "2026-11-29T19:04:57Z",
		SourceModifications: "Rendered for display; original source retained.",
	}
	if err := db.InsertManPage(page); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	pageResponse := httptest.NewRecorder()
	h.ServerPage(pageResponse, httptest.NewRequest(http.MethodGet, "/server/about", nil))
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "Redistribution and use in source and binary forms") {
		t.Fatalf("about page = %d %s", pageResponse.Code, pageResponse.Body.String())
	}

	apiResponse := httptest.NewRecorder()
	h.APIServerPage(apiResponse, httptest.NewRequest(http.MethodGet, "/api/v1/server/about", nil))
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			SourceNotices []model.SourceNotice `json:"source_notices"`
		} `json:"data"`
	}
	if err := json.Unmarshal(apiResponse.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode about API response: %v", err)
	}
	if apiResponse.Code != http.StatusOK || !response.OK || len(response.Data.SourceNotices) != 1 || !strings.Contains(response.Data.SourceNotices[0].LicenseText, "Redistribution and use in source and binary forms") {
		t.Fatalf("about API source license = %d %+v", apiResponse.Code, response.Data.SourceNotices)
	}
}

func TestPageSEOUsesValidatedBrandingMetadataAndFailsClosed(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.Branding.Title = "Manual Atlas"
	h.cfg.Server.Branding.Tagline = config.LocalizedText{Entries: []config.LocalizedTextEntry{{Language: "en", Text: "Pages for every platform"}, {Language: "es", Text: "Páginas para todas las plataformas"}}}
	h.cfg.Server.Branding.Description = config.LocalizedText{Entries: []config.LocalizedTextEntry{{Language: "en", Text: "Search and read manual pages."}, {Language: "es", Text: "Busca y consulta páginas de manual."}}}
	h.cfg.Server.Branding.Logo = "https://cdn.example.com/logo.png"
	h.cfg.Server.Branding.Favicon = "https://cdn.example.com/favicon.png"
	h.cfg.Server.Branding.Content.Header = config.PageContentConfig{Format: "html", Body: `<p class="brand-note" onclick="evil()">{project_name} {project_version}<script>alert(1)</script></p>`}
	h.cfg.Server.SEO.TitleSeparator = " | "
	h.cfg.Server.SEO.Author = "apimgr"
	h.cfg.Server.SEO.Keywords = []string{"manuals", "unix"}
	h.cfg.Server.SEO.OGImage = "https://cdn.example.com/social.png"
	h.cfg.Server.SEO.OpenGraph = config.SEOOpenGraph{Enabled: true, Type: "website", SiteName: "Manual Atlas"}
	h.cfg.Server.SEO.Twitter = config.SEOTwitter{Enabled: true, Card: "summary_large_image"}
	h.cfg.Server.SEO.Verification.Google = "verification-code"
	h.cfg.Server.SEO.Verification.Custom = []config.SEOCustomMetaTag{{Property: "fb:app_id", Content: "123456"}}
	h.cfg.Server.SEO.MetaTags = map[string]string{"theme-color": "#123456"}

	publicRequest := httptest.NewRequest(http.MethodGet, "https://example.com/?lang=es", nil)
	publicResponse := httptest.NewRecorder()
	h.renderTemplate(publicResponse, publicRequest, "home.html", template.HomeData{Title: "Home"}, http.StatusOK)
	body := publicResponse.Body.String()
	for _, expected := range []string{
		`<title>Home | Manual Atlas</title>`,
		`<meta name="description" content="Busca y consulta páginas de manual.">`,
		`<meta name="google-site-verification" content="verification-code">`,
		`<meta property="fb:app_id" content="123456">`,
		`<meta property="og:image" content="https://example.com/branding/og?v=`,
		`<img class="site-brand-mark" src="/branding/logo?width=200&amp;v=`,
		`srcset="/branding/logo?width=50&amp;v=`,
		`<link rel="icon" href="/branding/favicon?size=32&amp;v=`,
		`<meta name="twitter:card" content="summary_large_image">`,
		`<p class="brand-note">casman 1.0.0</p>`,
		`<meta name="robots" content="index,follow">`,
		`<script type="application/ld+json">{"@context":"https://schema.org"`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("homepage SEO output is missing %q: %s", expected, body)
		}
	}
	if strings.Contains(body, "onclick") || strings.Contains(body, "alert(1)") {
		t.Fatalf("operator header content was not sanitized: %s", body)
	}
	if got := publicResponse.Header().Get("X-Robots-Tag"); got != "index, follow" {
		t.Errorf("public X-Robots-Tag = %q", got)
	}

	privateRequest := httptest.NewRequest(http.MethodGet, "https://example.com/server/preferences", nil)
	privateResponse := httptest.NewRecorder()
	h.renderTemplate(privateResponse, privateRequest, "preferences.html", template.PreferencesData{Title: "Preferences"}, http.StatusOK)
	if !strings.Contains(privateResponse.Body.String(), `<meta name="robots" content="noindex,nofollow">`) || privateResponse.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
		t.Fatalf("private page was not marked noindex: headers=%v body=%s", privateResponse.Header(), privateResponse.Body.String())
	}
}

func TestServerPageVariantsAndNotFound(t *testing.T) {
	h := newTestHandlers(t)
	for _, path := range []string{"about", "privacy", "help", "terms", "security/policy", "help/mcp"} {
		t.Run(path, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/server/"+path, nil)
			w := httptest.NewRecorder()
			h.ServerPage(w, r)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "<h1") {
				t.Fatalf("page response = %d %s", w.Code, w.Body.String())
			}
		})
	}
	textRequest := httptest.NewRequest(http.MethodGet, "/server/help", nil)
	textRequest.Header.Set("Accept", "text/plain")
	textResponse := httptest.NewRecorder()
	h.ServerPage(textResponse, textRequest)
	if textResponse.Code != http.StatusOK || !strings.Contains(textResponse.Body.String(), "Getting started") {
		t.Fatalf("text page response = %d %s", textResponse.Code, textResponse.Body.String())
	}

	notFound := httptest.NewRecorder()
	h.ServerPage(notFound, httptest.NewRequest(http.MethodGet, "/server/unknown", nil))
	if notFound.Code != http.StatusNotFound {
		t.Fatalf("unknown server page status = %d, want 404", notFound.Code)
	}
	jsonNotFoundRequest := httptest.NewRequest(http.MethodGet, "/api/v1/unknown", nil)
	jsonNotFoundRequest.Header.Set("Accept", "application/json")
	jsonNotFoundRequest.Header.Set("Accept-Language", "es")
	jsonNotFound := httptest.NewRecorder()
	h.NotFound(jsonNotFound, jsonNotFoundRequest)
	var errorBody map[string]any
	if err := json.Unmarshal(jsonNotFound.Body.Bytes(), &errorBody); err != nil {
		t.Fatalf("unknown API route error is not JSON: %v", err)
	}
	if jsonNotFound.Code != http.StatusNotFound || errorBody["ok"] != false || errorBody["error"] != "NOT_FOUND" || errorBody["message"] != "No se encontró el recurso solicitado." || len(errorBody) != 3 {
		t.Fatalf("unknown API route error = %d %#v", jsonNotFound.Code, errorBody)
	}
}

func TestHelpPageIncludesOnlyPublishedOverlayAddresses(t *testing.T) {
	previous := torBackend
	SetTorBackend(staticTorBackend{status: "healthy", onion: strings.Repeat("a", 56) + ".onion", active: true})
	t.Cleanup(func() { SetTorBackend(previous) })
	h := newTestHandlers(t)
	h.cfg.Server.Tor = &config.TorConfig{Expose: true}
	h.cfg.Server.I2P = &config.I2PConfig{Expose: true}
	h.SetI2PHealthBackend(testI2PHealthBackend{info: model.I2PInfo{
		Enabled: true, Running: true, Status: "healthy", Hostname: strings.Repeat("b", 52) + ".b32.i2p", Provider: "i2pd",
	}})

	page := httptest.NewRecorder()
	h.ServerPage(page, httptest.NewRequest(http.MethodGet, "/server/help", nil))
	for _, expected := range []string{"id=\"tor-access\"", "id=\"i2p-access\"", strings.Repeat("a", 56) + ".onion", "http://" + strings.Repeat("b", 52) + ".b32.i2p"} {
		if !strings.Contains(page.Body.String(), expected) {
			t.Errorf("help HTML omitted overlay detail %q", expected)
		}
	}

	api := httptest.NewRecorder()
	h.APIServerPage(api, httptest.NewRequest(http.MethodGet, "/api/v1/server/help", nil))
	var response struct {
		Data struct {
			Sections []template.ServerPageSection `json:"sections"`
		} `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if api.Code != http.StatusOK || len(response.Data.Sections) < 2 || response.Data.Sections[len(response.Data.Sections)-2].ID != "tor-access" || response.Data.Sections[len(response.Data.Sections)-1].ID != "i2p-access" {
		t.Fatalf("help API sections did not include published overlay access: status=%d sections=%+v", api.Code, response.Data.Sections)
	}
}

func TestHelpPageOmitsOverlayAddressesWhenUnavailable(t *testing.T) {
	previous := torBackend
	SetTorBackend(staticTorBackend{status: "starting", onion: strings.Repeat("a", 56) + ".onion", active: true})
	t.Cleanup(func() { SetTorBackend(previous) })
	h := newTestHandlers(t)
	h.SetI2PHealthBackend(testI2PHealthBackend{info: model.I2PInfo{
		Enabled: true, Running: false, Status: "starting", Hostname: strings.Repeat("b", 52) + ".b32.i2p", Provider: "i2pd",
	}})
	page := httptest.NewRecorder()
	h.ServerPage(page, httptest.NewRequest(http.MethodGet, "/server/help", nil))
	if strings.Contains(page.Body.String(), "tor-access") || strings.Contains(page.Body.String(), "i2p-access") {
		t.Fatalf("help page exposed an unpublished overlay address: %s", page.Body.String())
	}
}

func TestSecurityPolicyPageUsesConfiguredContentInHTMLAndAPI(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Web.Security.Policy = "# Coordinated disclosure\n\nContact the operator privately."

	page := httptest.NewRecorder()
	h.ServerPage(page, httptest.NewRequest(http.MethodGet, "/server/security/policy", nil))
	for _, expected := range []string{"Security", "Contact the operator privately."} {
		if !strings.Contains(page.Body.String(), expected) {
			t.Errorf("security policy page is missing %q: %s", expected, page.Body.String())
		}
	}
	if strings.Contains(page.Body.String(), `class="breadcrumb"`) {
		t.Errorf("security policy page has a breadcrumb: %s", page.Body.String())
	}
	if strings.Contains(page.Body.String(), "Good-faith research") {
		t.Error("configured disclosure policy must replace the built-in policy")
	}

	api := httptest.NewRecorder()
	h.APIServerPage(api, httptest.NewRequest(http.MethodGet, "/api/v1/server/security/policy", nil))
	var response struct {
		Data struct {
			Policy string `json:"policy"`
		} `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if api.Code != http.StatusOK || response.Data.Policy != h.cfg.Web.Security.Policy {
		t.Fatalf("configured security policy API = %d %q", api.Code, response.Data.Policy)
	}
}

type staticTorBackend struct {
	status string
	onion  string
	active bool
}

func (b staticTorBackend) TorAvailable() bool      { return b.active }
func (b staticTorBackend) TorStatus() string       { return b.status }
func (b staticTorBackend) TorOnionAddress() string { return b.onion }

func TestSiteBaseURLUsesOnionOriginForTorCircuit(t *testing.T) {
	previous := torBackend
	SetTorBackend(staticTorBackend{status: "healthy", onion: "exampleexampleexampleexampleexampleexampleexampleexample.onion", active: true})
	t.Cleanup(func() { SetTorBackend(previous) })
	h := newTestHandlers(t)
	r := httptest.NewRequest(http.MethodGet, "http://exampleexampleexampleexampleexampleexampleexampleexample.onion/path", nil)
	r = r.WithContext(requestinfo.WithTorCircuitID(r.Context(), "tor:123"))
	r.Header.Set("X-Forwarded-Host", "clearnet.example")
	r.Header.Set("X-Forwarded-Proto", "https")
	if got := h.siteBaseURL(r); got != "http://exampleexampleexampleexampleexampleexampleexampleexample.onion" {
		t.Fatalf("Tor request origin = %q", got)
	}
	if got := h.BuildURL(r, "/sitemap.xml"); got != "http://exampleexampleexampleexampleexampleexampleexampleexample.onion/sitemap.xml" {
		t.Fatalf("Tor BuildURL() origin = %q", got)
	}
}

func TestTorHealthContract(t *testing.T) {
	previous := torBackend
	t.Cleanup(func() { SetTorBackend(previous) })
	for _, test := range []struct {
		name    string
		active  bool
		status  string
		running bool
		check   string
	}{
		{name: "disabled", status: "disabled"},
		{name: "starting", active: true, status: "starting", check: "ok"},
		{name: "healthy", active: true, status: "healthy", running: true, check: "ok"},
		{name: "unavailable", active: true, status: "unavailable", check: "degraded"},
	} {
		t.Run(test.name, func(t *testing.T) {
			SetTorBackend(staticTorBackend{active: test.active, status: test.status, onion: "example.onion"})
			info := torInfoFor(false)
			if info.Status != test.status || info.Enabled != test.active || info.Running != test.running {
				t.Fatalf("Tor info = %+v", info)
			}
			if got := torCheckStatus(); got != test.check {
				t.Errorf("Tor check = %q, want %q", got, test.check)
			}
			if !test.running && info.Hostname != "" {
				t.Errorf("non-running Tor hostname = %q", info.Hostname)
			}
		})
	}
}

func TestI2PHealthContract(t *testing.T) {
	for _, test := range []struct {
		name     string
		enabled  bool
		running  bool
		status   string
		state    string
		provider string
		expose   bool
		hostname string
		check    string
		overall  string
	}{
		{name: "disabled", status: "disabled", state: "disabled", provider: "none", overall: "healthy"},
		{name: "starting", enabled: true, status: "starting", state: "starting", provider: "i2pd", check: "ok", overall: "healthy"},
		{name: "healthy_unexposed", enabled: true, running: true, status: "healthy", state: "running", provider: "i2pd", hostname: "example.b32.i2p", check: "ok", overall: "healthy"},
		{name: "healthy_exposed", enabled: true, running: true, status: "healthy", state: "running", provider: "i2pd", expose: true, hostname: "example.b32.i2p", check: "ok", overall: "healthy"},
		{name: "unavailable", enabled: true, status: "unavailable", state: "error", provider: "i2pd", expose: true, hostname: "permission denied: /private/data/i2p", check: "degraded", overall: "degraded"},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newTestHandlersWithDB(t)
			h.SetGeoIPHealthBackend(testGeoIPHealthBackend{
				"geoip_asn": "ok", "geoip_country": "ok",
				"geoip_city_ipv4": "ok", "geoip_city_ipv6": "ok",
			})
			h.cfg.Server.I2P = &config.I2PConfig{Expose: test.expose}
			h.SetI2PHealthBackend(testI2PHealthBackend{info: model.I2PInfo{
				Enabled: test.enabled, Running: test.running, Status: test.status,
				State: test.state, Provider: test.provider, Hostname: test.hostname,
			}})
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
			request.Header.Set("Accept", "application/json")
			h.Healthz(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("health HTTP status = %d, want 200", response.Code)
			}
			var health model.HealthResponse
			if err := json.Unmarshal(response.Body.Bytes(), &health); err != nil {
				t.Fatalf("decode health response: %v", err)
			}
			if health.Status != test.overall {
				t.Errorf("overall status = %q, want %q", health.Status, test.overall)
			}
			info := health.Features.I2P
			if info.Enabled != test.enabled || info.Running != test.running || info.Status != test.status || info.State != test.state || info.Provider != test.provider {
				t.Errorf("I2P feature = %+v", info)
			}
			wantHostname := ""
			if test.running && test.expose {
				wantHostname = test.hostname
			}
			if info.Hostname != wantHostname {
				t.Errorf("I2P hostname = %q, want %q", info.Hostname, wantHostname)
			}
			if health.Checks.I2P != test.check {
				t.Errorf("I2P check = %q, want %q", health.Checks.I2P, test.check)
			}
			var responseShape struct {
				Checks map[string]json.RawMessage `json:"checks"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &responseShape); err != nil {
				t.Fatalf("decode health check shape: %v", err)
			}
			_, hasI2PCheck := responseShape.Checks["i2p"]
			if hasI2PCheck != (test.check != "") {
				t.Errorf("checks.i2p presence = %t, want %t", hasI2PCheck, test.check != "")
			}
			if strings.Contains(response.Body.String(), "permission denied: /private/data/i2p") {
				t.Error("I2P provider error details leaked into health response")
			}
		})
	}
}

func TestTorHealthAddressRequiresExposure(t *testing.T) {
	previous := torBackend
	SetTorBackend(staticTorBackend{status: "healthy", onion: strings.Repeat("a", 56) + ".onion", active: true})
	t.Cleanup(func() { SetTorBackend(previous) })
	h := newTestHandlers(t)
	if got := torInfoFor(h.cfg.Server.Tor != nil && h.cfg.Server.Tor.Expose).Hostname; got != "" {
		t.Fatalf("unexposed Tor hostname = %q", got)
	}
	h.cfg.Server.Tor = &config.TorConfig{Expose: true}
	if got, want := torInfoFor(h.cfg.Server.Tor.Expose).Hostname, strings.Repeat("a", 56)+".onion"; got != want {
		t.Fatalf("exposed Tor hostname = %q, want %q", got, want)
	}
}

func TestHelpPageOmitsOverlayAddressesWhenExposureDisabled(t *testing.T) {
	previous := torBackend
	SetTorBackend(staticTorBackend{status: "healthy", onion: strings.Repeat("a", 56) + ".onion", active: true})
	t.Cleanup(func() { SetTorBackend(previous) })
	h := newTestHandlers(t)
	h.SetI2PHealthBackend(testI2PHealthBackend{info: model.I2PInfo{
		Enabled: true, Running: true, Status: "healthy", Hostname: strings.Repeat("b", 52) + ".b32.i2p", Provider: "i2pd",
	}})
	page := httptest.NewRecorder()
	h.ServerPage(page, httptest.NewRequest(http.MethodGet, "/server/help", nil))
	for _, address := range []string{strings.Repeat("a", 56) + ".onion", strings.Repeat("b", 52) + ".b32.i2p"} {
		if strings.Contains(page.Body.String(), address) {
			t.Errorf("help page exposed disabled overlay address %q", address)
		}
	}
}

func TestHealthAddressesFollowOverlayExposureSettings(t *testing.T) {
	previous := torBackend
	SetTorBackend(staticTorBackend{status: "healthy", onion: strings.Repeat("a", 56) + ".onion", active: true})
	t.Cleanup(func() { SetTorBackend(previous) })
	h := newTestHandlers(t)
	h.SetI2PHealthBackend(testI2PHealthBackend{info: model.I2PInfo{
		Enabled: true, Running: true, Status: "healthy", Hostname: strings.Repeat("b", 52) + ".b32.i2p",
	}})
	health := h.buildHealthResponse()
	if health.Features.Tor.Hostname != "" || health.Features.I2P.Hostname != "" {
		t.Fatalf("health exposed disabled overlay addresses: Tor=%q I2P=%q", health.Features.Tor.Hostname, health.Features.I2P.Hostname)
	}
	h.cfg.Server.Tor = &config.TorConfig{Expose: true}
	h.cfg.Server.I2P = &config.I2PConfig{Expose: true}
	health = h.buildHealthResponse()
	if health.Features.Tor.Hostname == "" || health.Features.I2P.Hostname == "" {
		t.Fatalf("health omitted enabled overlay exposure: Tor=%q I2P=%q", health.Features.Tor.Hostname, health.Features.I2P.Hostname)
	}
}

func newTestHandlersWithDB(t *testing.T) *Handlers {
	t.Helper()
	h := newTestHandlers(t)
	dir := t.TempDir()
	db, err := store.New(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	page := &model.ManPage{
		Name:            "ls",
		Section:         "1",
		Title:           "ls - list directory contents",
		Platform:        "linux",
		SourceFormat:    "groff",
		SourceRaw:       ".TH ls",
		ContentHTML:     "<p>ls content</p>",
		ContentText:     "ls content",
		ContentMarkdown: "# ls",
		ContentRaw:      ".TH ls",
		Synopsis:        "ls [OPTIONS]",
		Description:     "Lists directory contents",
		SearchText:      "ls list directory contents",
		SeeAlso: []model.SeeAlsoEntry{
			{Name: "cd", Section: "1"},
		},
	}
	if err := db.InsertManPage(page); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}

	h.db.Store(db)
	return h
}

func TestFormatUptime(t *testing.T) {
	cases := []struct {
		delta time.Duration
		want  string
	}{
		{time.Minute * 5, "5m"},
		{time.Hour*2 + time.Minute*3, "2h 3m"},
		{time.Hour*25 + time.Minute*1, "1d 1h 1m"},
	}
	for _, c := range cases {
		got := formatUptime(time.Now().Add(-c.delta))
		if got != c.want {
			t.Errorf("formatUptime(-%v) = %q, want %q", c.delta, got, c.want)
		}
	}
}

func TestFormatFrontendHealthTextIncludesMaintenanceGuidance(t *testing.T) {
	next := "2026-11-29T18:30:00Z"
	health := model.HealthResponse{
		Project: model.ProjectInfo{Name: "casman", Tagline: "Universal Man Pages"},
		Status:  "maintenance", Version: "1.2.3", GoVersion: "go1.25.0", Uptime: "2h 3m",
		Mode: "production", Timestamp: time.Date(2026, 11, 29, 18, 0, 0, 0, time.UTC),
		Maintenance: &model.MaintenanceInfo{
			Reason: "database_schema_migration", Message: "Retrying automatically.", Since: "2026-11-29T17:00:00Z",
			SelfHealing: model.SelfHealingInfo{Enabled: true, NextAttempt: &next},
		},
	}
	t.Setenv("TZ", "America/New_York")
	got := formatFrontendHealthText(nil, health, "en")
	for _, want := range []string{
		"casman - Universal Man Pages", "Status:    Maintenance", "Uptime:    2 hours 3 minutes",
		"Checked:   11/29/2026 1:00 PM", "Maintenance", "Reason: database_schema_migration",
		"Since: 11/29/2026 12:00 PM", "Recovery: Retrying automatically.", "Next attempt: 11/29/2026 1:30 PM",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("frontend health text missing %q", want)
		}
	}
	if gotStatus := healthHTTPStatus(health.Status); gotStatus != http.StatusServiceUnavailable {
		t.Errorf("maintenance health HTTP status = %d, want %d", gotStatus, http.StatusServiceUnavailable)
	}
}

func TestFormatFrontendHealthTextUsesRequestedLanguage(t *testing.T) {
	health := model.HealthResponse{
		Project: model.ProjectInfo{Name: "casman", Tagline: "Universal Man Pages"},
		Status:  "maintenance", Version: "1.2.3", GoVersion: "go1.25.0", Uptime: "1h 2m",
		Mode: "production", Timestamp: time.Date(2026, 11, 29, 18, 0, 0, 0, time.UTC),
		Features: model.FeaturesInfo{Tor: model.TorInfo{Status: "disabled"}, I2P: model.I2PInfo{Status: "disabled"}},
		Checks:   model.ChecksInfo{Database: "error"},
		Stats:    model.HealthStats{ManPagesTotal: 1234, PlatformCount: 5, SectionCount: 8},
	}
	got := formatFrontendHealthText(nil, health, "es")
	for _, want := range []string{
		"Estado:    Mantenimiento", "Versión:   1.2.3", "Tiempo activo:    1 hora 2 minutos",
		"Modo:      Producción", "Funciones", "Comprobaciones", "Base de datos: Error",
		"Estadísticas", "Páginas man: 1.234", "Plataformas:    5", "Secciones:     8",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("Spanish health text is missing %q: %s", want, got)
		}
	}
}

func TestBuildHealthResponse_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	h.SetCacheStatus(func() string { return "degraded" })
	health := h.buildHealthResponse()
	if health.Status != "degraded" {
		t.Errorf("Status = %q, want degraded (nil db)", health.Status)
	}
	if health.Checks.Database != "error" {
		t.Errorf("Checks.Database = %q, want error", health.Checks.Database)
	}
	if health.Checks.Cache != "degraded" {
		t.Errorf("Checks.Cache = %q, want degraded", health.Checks.Cache)
	}
	if health.Version != "1.0.0" {
		t.Errorf("Version = %q, want 1.0.0", health.Version)
	}
}

func TestInvalidRemoteDatabaseStartsInConnectionMaintenance(t *testing.T) {
	h := newTestHandlers(t)
	err := h.InitWithDatabase(config.DatabaseConfig{
		Driver: "libsql",
		URL:    "libsql://db.example.test?tls=true",
	})
	if err == nil {
		t.Fatal("invalid libSQL URL unexpectedly initialized")
	}
	if !h.DatabaseUnavailable() {
		t.Fatal("remote database initialization failure was not retained as unavailable state")
	}
	health := h.buildHealthResponse()
	if health.Checks.Database != "error" || health.Maintenance == nil || health.Maintenance.Reason != "database_connection" {
		t.Fatalf("health response did not expose database connection maintenance: %#v", health)
	}
	if health.Status != "maintenance" {
		t.Fatalf("health status = %q, want maintenance", health.Status)
	}
	if status := healthHTTPStatus(health.Status); status != http.StatusServiceUnavailable {
		t.Fatalf("health HTTP status = %d, want %d", status, http.StatusServiceUnavailable)
	}

	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	h.APIHealthz(response, request)
	var body model.HealthResponse
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode health response: %v", err)
	}
	if response.Code != http.StatusServiceUnavailable || body.Maintenance == nil || body.Maintenance.Reason != "database_connection" {
		t.Fatalf("health endpoint status/body = %d/%s, want 503 with database_connection", response.Code, response.Body.String())
	}
}

func TestDatabaseMaintenanceMessageUsesRequestLanguage(t *testing.T) {
	h := newTestHandlers(t)
	_ = h.InitWithDatabase(config.DatabaseConfig{Driver: "libsql", URL: "libsql://db.example.test?tls=true"})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request = request.WithContext(i18n.WithRequestLanguage(request.Context(), "es"))
	response := httptest.NewRecorder()
	h.APIHealthz(response, request)
	var health model.HealthResponse
	if err := json.NewDecoder(response.Body).Decode(&health); err != nil {
		t.Fatalf("decode health response: %v", err)
	}
	if health.Maintenance == nil || health.Maintenance.Message != "La URL configurada de la base de datos no está disponible." {
		t.Fatalf("localized database maintenance message = %#v", health.Maintenance)
	}
}

func TestBuildHealthResponseReportsCriticalDatabaseWriteMaintenance(t *testing.T) {
	h := newTestHandlersWithDB(t)
	if _, err := h.Database().ExecContext(context.Background(), "PRAGMA query_only=ON"); err != nil {
		t.Fatalf("simulate read-only storage: %v", err)
	}
	err := h.Database().Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec("CREATE TABLE health_critical_write_probe (value TEXT)")
		return err
	})
	if err == nil {
		t.Fatal("read-only write unexpectedly succeeded")
	}
	health := h.buildHealthResponse()
	if health.Status != "maintenance" || health.Checks.Database != "error" || health.Maintenance == nil {
		t.Fatalf("health response did not expose database maintenance: %#v", health)
	}
	if health.Maintenance.Reason != "database_write" || !health.Maintenance.SelfHealing.Enabled || health.Maintenance.SelfHealing.Exhausted {
		t.Fatalf("database write maintenance details = %#v", health.Maintenance)
	}
}

func TestBuildHealthResponseReportsCriticalFilesystemWriteMaintenance(t *testing.T) {
	h := newTestHandlersWithDB(t)
	started := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	h.SetMaintenanceHealth(func(string) *model.MaintenanceInfo {
		return &model.MaintenanceInfo{
			Reason: "filesystem_write", Message: "Check permissions and available disk space.", Since: started.Format(time.RFC3339),
			SelfHealing: model.SelfHealingInfo{Enabled: true, Attempts: 1},
		}
	})
	health := h.buildHealthResponse()
	if health.Status != "maintenance" || health.Checks.Database != "ok" || health.Checks.Disk != "error" {
		t.Fatalf("filesystem maintenance health state = status %q, checks %#v", health.Status, health.Checks)
	}
	if health.Maintenance == nil || health.Maintenance.Reason != "filesystem_write" || !health.Maintenance.SelfHealing.Enabled {
		t.Fatalf("filesystem maintenance details = %#v", health.Maintenance)
	}
	if status := healthHTTPStatus(health.Status); status != http.StatusServiceUnavailable {
		t.Fatalf("filesystem maintenance HTTP status = %d", status)
	}
}

func TestBuildHealthResponseKeepsDatabaseBackedCacheFallbackHealthy(t *testing.T) {
	h := newTestHandlersWithDB(t)
	h.SetCacheStatus(func() string { return "degraded" })
	h.SetCacheFallback(func() bool { return true })
	health := h.buildHealthResponse()
	if health.Status != "degraded" {
		t.Errorf("Status = %q, want degraded while required GeoIP databases are unavailable", health.Status)
	}
	if health.Checks.Cache != "ok" {
		t.Errorf("Checks.Cache = %q, want ok while persistent fallback is active", health.Checks.Cache)
	}
	if !health.Features.Cache.Fallback {
		t.Error("Features.Cache.Fallback = false, want true")
	}
}

func TestBuildHealthResponseI2PUnavailableDegradesHealth(t *testing.T) {
	h := newTestHandlers(t)
	h.SetI2PHealthBackend(testI2PHealthBackend{info: model.I2PInfo{
		Enabled: true, Status: "unavailable", State: "error", Provider: "i2pd",
	}})
	health := h.buildHealthResponse()
	if health.Status != "degraded" || health.Checks.I2P != "degraded" {
		t.Fatalf("I2P unavailable status/check = %q/%q, want degraded/degraded", health.Status, health.Checks.I2P)
	}
	if !health.Features.I2P.Enabled || health.Features.I2P.Status != "unavailable" || health.Features.I2P.State != "error" {
		t.Fatalf("I2P health feature = %+v", health.Features.I2P)
	}
}

func TestBuildHealthResponseGeoIPChecksAlwaysReportAndDegrade(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.GeoIP = &config.GeoIPConfig{}
	h.SetGeoIPHealthBackend(testGeoIPHealthBackend{
		"geoip_asn": "ok", "geoip_country": "degraded",
		"geoip_city_ipv4": "ok", "geoip_city_ipv6": "ok",
	})
	health := h.buildHealthResponse()
	if health.Features.GeoIP != "active" || health.Checks.GeoIPCountry != "degraded" || health.Status != "degraded" {
		t.Fatalf("enabled GeoIP health = feature:%q country:%q status:%q", health.Features.GeoIP, health.Checks.GeoIPCountry, health.Status)
	}
	h.cfg.Server.GeoIP = nil
	health = h.buildHealthResponse()
	if health.Features.GeoIP != "active" || health.Checks.GeoIPASN != "ok" || health.Checks.GeoIPCountry != "degraded" {
		t.Fatalf("GeoIP checks should remain present without explicit config: %+v", health.Checks)
	}
}

func TestBuildHealthResponseIncludesDynamicBlocklistChecks(t *testing.T) {
	h := newTestHandlers(t)
	h.SetBlocklistHealthBackend(testGeoIPHealthBackend{"blocklist_firehol_level1": "degraded"})
	health := h.buildHealthResponse()
	if health.Status != "degraded" || health.Checks.Additional["blocklist_firehol_level1"] != "degraded" {
		t.Fatalf("blocklist health = status %q checks %#v", health.Status, health.Checks.Additional)
	}
	encoded, err := json.Marshal(health)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	checks, ok := decoded["checks"].(map[string]any)
	if !ok || checks["blocklist_firehol_level1"] != "degraded" {
		t.Fatalf("serialized health checks = %#v", decoded["checks"])
	}
}

func TestBuildHealthResponseIncludesVulnerabilityDatasetChecks(t *testing.T) {
	h := newTestHandlers(t)
	h.SetDatasetHealthBackend(testGeoIPHealthBackend{
		"cve_nvd":  "error",
		"trivy_db": "degraded",
	})
	health := h.buildHealthResponse()
	if health.Status != "degraded" || health.Checks.Additional["cve_nvd"] != "error" || health.Checks.Additional["trivy_db"] != "degraded" {
		t.Fatalf("vulnerability data health = status %q checks %#v", health.Status, health.Checks.Additional)
	}
	encoded, err := json.Marshal(health)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	checks, ok := decoded["checks"].(map[string]any)
	if !ok || checks["cve_nvd"] != "error" || checks["trivy_db"] != "degraded" {
		t.Fatalf("serialized vulnerability checks = %#v", decoded["checks"])
	}
}

func TestBuildHealthResponseUsesDatasetRegistryCriticality(t *testing.T) {
	h := newTestHandlers(t)
	h.SetDatasetHealthBackend(testCriticalDatasetHealthBackend{
		statuses: map[string]string{"data_custom": "error", "cve_nvd": "error"},
		critical: map[string]bool{"data_custom": true},
	})
	health := h.buildHealthResponse()
	if health.Status != "unhealthy" || health.Checks.Additional["data_custom"] != "error" || health.Checks.Additional["cve_nvd"] != "error" {
		t.Fatalf("critical registry result = status %q checks %#v", health.Status, health.Checks.Additional)
	}

	h.SetDatasetHealthBackend(testCriticalDatasetHealthBackend{
		statuses: map[string]string{"data_custom": "error"},
		critical: map[string]bool{"data_custom": false},
	})
	health = h.buildHealthResponse()
	if health.Status != "degraded" {
		t.Fatalf("non-critical dataset error status = %q, want degraded", health.Status)
	}
}

func TestAPIHealthz(t *testing.T) {
	h := newTestHandlers(t)
	cfg := *h.ConfigSnapshot()
	cfg.Server.Branding.Title = "Manual Catalog"
	cfg.Server.I18N.DefaultLanguage = "de"
	cfg.Server.Branding.Tagline = config.LocalizedText{Entries: []config.LocalizedTextEntry{{Language: "en", Text: "Reference pages for operators"}, {Language: "es", Text: "Páginas de referencia para operadores"}}}
	cfg.Server.Branding.Description = config.LocalizedText{Entries: []config.LocalizedTextEntry{{Language: "en", Text: "English catalog description"}, {Language: "de", Text: "Deutsche Katalogbeschreibung"}}}
	h.SetConfigSnapshot(&cfg)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/server/healthz?lang=es", nil)
	h.APIHealthz(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if body["status"] != "degraded" {
		t.Errorf("status field = %v, want degraded", body["status"])
	}
	project, ok := body["project"].(map[string]any)
	if !ok || project["name"] != "Manual Catalog" || project["tagline"] != "Páginas de referencia para operadores" || project["description"] != "Deutsche Katalogbeschreibung" {
		t.Errorf("project branding = %#v, want configured branding", body["project"])
	}
	features, ok := body["features"].(map[string]any)
	if !ok || features["geoip"] != "active" {
		t.Errorf("features.geoip = %v, want the string active", features["geoip"])
	}
}

func TestHealthErrorKeepsBareHealthResponse(t *testing.T) {
	h := newTestHandlers(t)
	health := model.HealthResponse{Status: "maintenance"}
	w := httptest.NewRecorder()
	h.jsonResponse(w, health, http.StatusServiceUnavailable)
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("health response is not JSON: %v", err)
	}
	if w.Code != http.StatusServiceUnavailable || body["status"] != "maintenance" || body["ok"] != nil || body["error"] != nil {
		t.Fatalf("health exception was wrapped as an API error: status=%d body=%#v", w.Code, body)
	}
}

func TestCanonicalAPIErrorFallbackUsesRequestLanguage(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	h.jsonResponse(w, model.APIErrorResponse{Error: "NOT_FOUND"}, http.StatusNotFound, "es")
	if !strings.Contains(w.Body.String(), "No se encontró el recurso solicitado.") {
		t.Fatalf("localized API error fallback = %q", w.Body.String())
	}
}

func TestHealthz_JSONAccept(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/healthz", nil)
	r.Header.Set("Accept", "application/json")
	h.Healthz(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Header().Get("Content-Type"), "application/json") {
		t.Errorf("Content-Type = %q, want application/json", w.Header().Get("Content-Type"))
	}
}

func TestHealthz_TextAccept(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/healthz", nil)
	r.Header.Set("Accept", "text/plain")
	h.Healthz(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), "casman") {
		t.Errorf("body = %q, want to contain casman", w.Body.String())
	}
}

func TestHealthz_HTMLDefault(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/healthz", nil)
	h.Healthz(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Header().Get("Content-Type"), "text/html") {
		t.Errorf("Content-Type = %q, want text/html", w.Header().Get("Content-Type"))
	}
}

func TestHealthz_HTMLUsesRequestedLanguageForTitle(t *testing.T) {
	h := newTestHandlers(t)
	h.startTime = time.Now().Add(-time.Hour)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/healthz?lang=es", nil)
	h.Healthz(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Estado del sistema - casman") || !strings.Contains(w.Body.String(), "1 hora") || strings.Contains(w.Body.String(), "1h</dd>") {
		t.Fatalf("Spanish health page title or localized uptime missing: status=%d body=%q", w.Code, w.Body.String())
	}
}

func TestHome_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	h.Home(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	textRequest := httptest.NewRequest("GET", "/", nil)
	textRequest.Header.Set("Accept", "text/plain")
	textRequest.Header.Set("Accept-Language", "es")
	textResponse := httptest.NewRecorder()
	h.Home(textResponse, textRequest)
	if textResponse.Code != http.StatusOK || !strings.Contains(textResponse.Body.String(), i18n.Translate("es", "homepage.title")) || strings.Contains(textResponse.Body.String(), "Páginas:") || strings.Contains(textResponse.Body.String(), "Pages:") {
		t.Fatalf("Spanish plain-text homepage = %d %q", textResponse.Code, textResponse.Body.String())
	}
}

func TestRobots(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/robots.txt", nil)
	h.Robots(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Sitemap: http://example.com/sitemap.xml") {
		t.Errorf("body = %q, missing expected sitemap line", w.Body.String())
	}
}

func TestRobotsConfigMatchesSitemapFiltering(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Web.Robots.Allow = []string{"/server"}
	h.cfg.Web.Robots.Deny = []string{"/server/security/policy"}

	robots := httptest.NewRecorder()
	h.Robots(robots, httptest.NewRequest(http.MethodGet, "/robots.txt", nil))
	if !strings.Contains(robots.Body.String(), "Disallow: /server/security/policy") {
		t.Fatalf("robots.txt does not contain configured deny rule: %q", robots.Body.String())
	}

	sitemap := httptest.NewRecorder()
	h.Sitemap(sitemap, httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil))
	if strings.Contains(sitemap.Body.String(), "/server/security/policy") {
		t.Fatal("sitemap contains a path denied by robots.txt")
	}
	if strings.Contains(sitemap.Body.String(), "/search") {
		t.Fatal("sitemap contains a path outside configured allow rules")
	}
}

func TestSecurityTxt(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/.well-known/security.txt", nil)
	r.Host = "public.example.com"
	h.SecurityTxt(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Contact: mailto:security@public.example.com") {
		t.Errorf("body = %q, missing expected contact line", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Policy: http://public.example.com/server/security") || !strings.Contains(w.Body.String(), "Canonical: http://public.example.com/.well-known/security.txt") {
		t.Errorf("security.txt URLs were not resolved from the request host: %q", w.Body.String())
	}
}

func TestSecurityPreferredLanguagesUsesConfiguredLocales(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.I18N.DefaultLanguage = "es"
	h.cfg.Server.I18N.AvailableLanguages = []string{"en", "es", "fr"}
	request := httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil)
	if got, want := securityPreferredLanguages(h, request), "Preferred-Languages: es, en, fr"; got != want {
		t.Fatalf("securityPreferredLanguages() = %q, want %q", got, want)
	}
	h.cfg.Server.I18N.AvailableLanguages = []string{"es"}
	if got := securityPreferredLanguages(h, request); got != "" {
		t.Fatalf("single-language security preference = %q, want omitted", got)
	}
}

func TestSecurityPolicyPage(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/server/security/policy", nil)
	h.ServerPage(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "90 days") || !strings.Contains(w.Body.String(), "Safe harbor") {
		t.Fatalf("security policy page status=%d body=%q", w.Code, w.Body.String())
	}
}

func TestAPISecurityPolicy(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/server/security/policy", nil)
	h.APISecurityPolicy(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"policy"`) || !strings.Contains(w.Body.String(), "90 days") {
		t.Fatalf("security policy API status=%d body=%q", w.Code, w.Body.String())
	}
}

func TestServerPageAPIPairsReturnMatchingContent(t *testing.T) {
	h := newTestHandlers(t)
	paths := []string{"about", "privacy", "contact", "help", "help/mcp", "terms", "security", "security/policy"}
	for _, pagePath := range paths {
		pagePath := pagePath
		t.Run(pagePath, func(t *testing.T) {
			pageRequest := httptest.NewRequest(http.MethodGet, "/server/"+pagePath, nil)
			pageRequest.Header.Set("Accept", "application/json")
			pageResponse := httptest.NewRecorder()
			h.ServerPage(pageResponse, pageRequest)

			apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/"+pagePath, nil)
			apiResponse := httptest.NewRecorder()
			h.APIServerPage(apiResponse, apiRequest)

			if pageResponse.Code != http.StatusOK || apiResponse.Code != http.StatusOK {
				t.Fatalf("paired page statuses = %d and %d, want 200", pageResponse.Code, apiResponse.Code)
			}
			var pageBody, apiBody struct {
				Data map[string]interface{} `json:"data"`
			}
			if err := json.Unmarshal(pageResponse.Body.Bytes(), &pageBody); err != nil {
				t.Fatalf("decode page JSON: %v", err)
			}
			if err := json.Unmarshal(apiResponse.Body.Bytes(), &apiBody); err != nil {
				t.Fatalf("decode API JSON: %v", err)
			}
			if !reflect.DeepEqual(pageBody.Data, apiBody.Data) {
				t.Fatalf("page JSON data differs from paired API: page=%#v api=%#v", pageBody.Data, apiBody.Data)
			}
		})
	}
}

func TestManifest(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.Branding.Description = config.LocalizedText{Entries: []config.LocalizedTextEntry{{Language: "en", Text: "English description"}, {Language: "es", Text: "Descripción del catálogo"}}}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/manifest.json?lang=es", nil)
	h.Manifest(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if body["name"] != "casman" {
		t.Errorf("name = %v, want casman", body["name"])
	}
	if body["description"] != "Descripción del catálogo" {
		t.Errorf("manifest description = %v, want Spanish branding text", body["description"])
	}
}

func TestManifestUsesConfiguredBaseURLPrefix(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.BaseURL = "/manuals"
	w := httptest.NewRecorder()
	h.Manifest(w, httptest.NewRequest(http.MethodGet, "/manifest.json", nil))
	var manifest map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest["start_url"] != "/manuals/" || manifest["scope"] != "/manuals/" {
		t.Fatalf("manifest base paths = (%v, %v)", manifest["start_url"], manifest["scope"])
	}
}

func TestManifestIncludesConfiguredFaviconSizes(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.Branding.Favicon = "favicon.png"
	w := httptest.NewRecorder()
	h.Manifest(w, httptest.NewRequest(http.MethodGet, "/manifest.json", nil))
	var manifest struct {
		Icons []struct {
			Src   string `json:"src"`
			Sizes string `json:"sizes"`
			Type  string `json:"type"`
		} `json:"icons"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &manifest); err != nil {
		t.Fatal(err)
	}
	want := []string{"16x16", "32x32", "48x48", "180x180", "192x192", "512x512"}
	if len(manifest.Icons) != len(want)+1 {
		t.Fatalf("manifest icons = %d, want original plus %d generated sizes", len(manifest.Icons), len(want))
	}
	if manifest.Icons[0].Sizes != "any" || manifest.Icons[0].Type != "image/png" {
		t.Fatalf("original manifest icon = %+v", manifest.Icons[0])
	}
	for index, size := range want {
		if manifest.Icons[index+1].Sizes != size || manifest.Icons[index+1].Type != "image/png" {
			t.Errorf("manifest icon %d = %+v, want size %q and PNG", index, manifest.Icons[index+1], size)
		}
	}
}

func TestFavicon(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/favicon.ico", nil)
	h.Favicon(w, r)

	if w.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/static/favicon.svg" {
		t.Errorf("Location = %q, want /static/favicon.svg", loc)
	}
}

func TestServiceWorker(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/service-worker.js", nil)
	h.ServiceWorker(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), "CACHE_NAME") {
		t.Errorf("body missing expected service worker content")
	}
	for _, required := range []string{"NAV_TIMEOUT_MS = 8000", "fetchNavigation(request)", "const deadline = Date.now() + NAV_TIMEOUT_MS", "error.name === 'TimeoutError'", "deadline - Date.now()", "MAX_CACHE_BYTES = 50 * 1024 * 1024", "STATIC_CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000", "navigator.storage.estimate()", "boundedCachePut", "offlineFallbackResponse(url)", "self.navigator.onLine === false", "clientOnline === false", "http-equiv=\"refresh\" content=\"10\"", "color-scheme\" content=\"dark light\"", "offline-strings.json", "NETWORK_STATE", "SKIP_WAITING", "request.mode === 'navigate'", "url.pathname.startsWith(appPath('/api/'))", "response.redirected", "appPath('/static/css/common.css?v=' + BUILD)", "appPath('/static/css/public.css?v=' + BUILD)", "appPath('/static/css/components.css?v=' + BUILD)", "appPath('/static/js/app.js?v=' + BUILD)"} {
		if !strings.Contains(w.Body.String(), required) {
			t.Errorf("service worker missing required behavior %q", required)
		}
	}
	if strings.Contains(w.Body.String(), "offline.html") {
		t.Error("service worker must synthesize the offline page from translated strings")
	}
	h.cfg.Server.BaseURL = "/manuals"
	w = httptest.NewRecorder()
	h.ServiceWorker(w, httptest.NewRequest(http.MethodGet, "/service-worker.js", nil))
	if !strings.Contains(w.Body.String(), `const BASE_URL = "/manuals";`) || !strings.Contains(w.Body.String(), `appPath('/api/')`) || strings.Contains(w.Body.String(), `url.pathname.startsWith('/api/')`) {
		t.Fatal("service worker did not scope its route checks to the configured base URL")
	}
}

func TestOfflineCacheEligibility(t *testing.T) {
	for _, test := range []struct {
		name       string
		method     string
		path       string
		cookieName string
		auth       bool
		eligible   bool
	}{
		{"previously viewed man page with export form", http.MethodGet, "/man/linux/1/ls", "", false, false},
		{"best-match man page with export form", http.MethodGet, "/man/ls", "", false, false},
		{"section man page with export form", http.MethodGet, "/man/1/ls", "", false, false},
		{"language man page with export form", http.MethodGet, "/man/fr/linux/1/ls", "", false, false},
		{"PDF export", http.MethodGet, "/man/ls.pdf", "", false, false},
		{"text export", http.MethodGet, "/man/1/ls.txt", "", false, false},
		{"public help page", http.MethodGet, "/server/help/mcp", "", false, true},
		{"browse section", http.MethodGet, "/browse/1", "", false, true},
		{"browse platform", http.MethodGet, "/browse/os/linux", "", false, true},
		{"compare page", http.MethodGet, "/compare/ls", "", false, true},
		{"whatis page", http.MethodGet, "/whatis/ls", "", false, true},
		{"security acknowledgments", http.MethodGet, "/server/security/thanks", "", false, true},
		{"search form", http.MethodGet, "/search", "", false, false},
		{"apropos form", http.MethodGet, "/apropos", "", false, false},
		{"home search form", http.MethodGet, "/", "", false, false},
		{"contact form", http.MethodGet, "/server/contact", "", false, false},
		{"man page", http.MethodGet, "/man/linux/1/ls", "", false, false},
		{"theme preference cookie", http.MethodGet, "/server/help/mcp", "theme", false, true},
		{"language preference cookie", http.MethodGet, "/server/help/mcp", "lang", false, true},
		{"consent preference cookie", http.MethodGet, "/server/help/mcp", "cookie_consent", false, true},
		{"build-stamp cookie", http.MethodGet, "/server/help/mcp", config.ProjectName + "_build", false, true},
		{"visitor cookie", http.MethodGet, "/man/linux/1/ls", "visitor_id", false, false},
		{"owner token cookie", http.MethodGet, "/man/linux/1/ls", "casman_owner_token", false, false},
		{"shared CSRF cookie", http.MethodGet, "/server/help/mcp", "csrf_token", false, true},
		{"authorization", http.MethodGet, "/man/linux/1/ls", "", true, false},
		{"head request", http.MethodHead, "/man/linux/1/ls", "", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(test.method, test.path, nil)
			if test.cookieName != "" {
				r.AddCookie(&http.Cookie{Name: test.cookieName, Value: "online-only"})
			}
			if test.auth {
				r.Header.Set("Authorization", "Bearer token")
			}
			if got := offlineCacheEligible(r); got != test.eligible {
				t.Fatalf("offlineCacheEligible() = %t, want %t", got, test.eligible)
			}
		})
	}
}

func TestOfflineVariantUsesOnlyRenderedPreferenceValues(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/server/help/mcp", nil)
	r.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	r.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	if got := offlineVariantKey("light", "fr", r); got != "light.fr.p0a0" {
		t.Fatalf("offlineVariantKey() = %q, want rendered theme/language and default consent", got)
	}
	r.AddCookie(&http.Cookie{Name: "casman_owner_token", Value: "private-token"})
	if got := offlineVariantKey("light", "fr", r); got != "light.fr.p0a0" || strings.Contains(got, "private-token") {
		t.Fatalf("offlineVariantKey() included a credential: %q", got)
	}
}

func TestAPIRoot(t *testing.T) {
	h := newTestHandlers(t)
	t.Setenv("DOMAIN", "public.example")
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "http://attacker.example/api/v1/", nil)
	h.APIRoot(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var root model.APIAutodiscoverResponse
	if err := json.Unmarshal(w.Body.Bytes(), &root); err != nil {
		t.Fatalf("decode API root: %v", err)
	}
	if !root.OK || root.Data.Name != "casman" || root.Data.API.CurrentVersion != "v1" {
		t.Fatalf("API root discovery response = %#v", root)
	}
	discoveryResponse := httptest.NewRecorder()
	h.APIAutodiscover(discoveryResponse, r)
	var discovery model.APIAutodiscoverResponse
	if err := json.Unmarshal(discoveryResponse.Body.Bytes(), &discovery); err != nil {
		t.Fatalf("decode autodiscovery response: %v", err)
	}
	if !reflect.DeepEqual(root, discovery) {
		t.Fatalf("API root response differs from autodiscovery: root=%#v autodiscover=%#v", root, discovery)
	}
}

func TestAPIRootUsesConfiguredVersion(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.APIVersion = "v2"
	if !strings.HasSuffix(h.assetStamp(), "-v2") {
		t.Fatalf("asset stamp %q does not change with API version", h.assetStamp())
	}
	w := httptest.NewRecorder()
	h.APIRoot(w, httptest.NewRequest(http.MethodGet, "http://public.example/api/v2", nil))
	var body model.APIAutodiscoverResponse
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode API root: %v", err)
	}
	if body.Data.API.CurrentVersion != "v2" {
		t.Fatalf("current API version = %q, want v2", body.Data.API.CurrentVersion)
	}
}

func TestAPIStats_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/stats", nil)
	h.APIStats(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestAPISections_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/sections", nil)
	h.APISections(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(body) == 0 {
		t.Errorf("expected non-empty default sections")
	}
}

func TestAPIPlatforms_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/platforms", nil)
	h.APIPlatforms(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestCatalogMetadataAndSearchPageUseRequestLanguage(t *testing.T) {
	h := newTestHandlers(t)
	sectionsResponse := httptest.NewRecorder()
	sectionsRequest := httptest.NewRequest(http.MethodGet, "/api/v1/sections", nil)
	sectionsRequest.Header.Set("Accept-Language", "es")
	h.APISections(sectionsResponse, sectionsRequest)
	var sections []model.Section
	if err := json.Unmarshal(sectionsResponse.Body.Bytes(), &sections); err != nil {
		t.Fatalf("decode localized sections: %v", err)
	}
	if len(sections) == 0 || sections[0].Name != "Comandos de usuario" || sections[0].Description != "Programas ejecutables y comandos de shell" {
		t.Fatalf("Spanish API sections = %#v", sections)
	}

	platformsResponse := httptest.NewRecorder()
	platformsRequest := httptest.NewRequest(http.MethodGet, "/api/v1/platforms", nil)
	platformsRequest.Header.Set("Accept-Language", "es")
	h.APIPlatforms(platformsResponse, platformsRequest)
	var platforms []model.Platform
	if err := json.Unmarshal(platformsResponse.Body.Bytes(), &platforms); err != nil {
		t.Fatalf("decode localized platforms: %v", err)
	}
	if len(platforms) == 0 || platforms[0].Name != "Linux" || platforms[0].Description != "Distribuciones de Linux" {
		t.Fatalf("Spanish API platforms = %#v", platforms)
	}

	searchResponse := httptest.NewRecorder()
	h.Search(searchResponse, httptest.NewRequest(http.MethodGet, "/search?lang=es", nil))
	if !strings.Contains(searchResponse.Body.String(), "Comandos de usuario") {
		t.Error("Spanish search page is missing its translated section name")
	}
}

func TestAPILanguages(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/languages", nil)
	h.APILanguages(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if strings.TrimSpace(w.Body.String()) != "[]" {
		t.Errorf("languages with no database = %s, want empty list", w.Body.String())
	}
}

func TestAPIPopular_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/popular", nil)
	h.APIPopular(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func withChiParams(r *http.Request, params map[string]string) *http.Request {
	rctx := chi.NewRouteContext()
	for k, v := range params {
		rctx.URLParams.Add(k, v)
	}
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
}

func TestAPIManPage_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	w.Header().Set("X-Request-ID", "request-id")
	r := httptest.NewRequest("GET", "/api/v1/man/ls", nil)
	r = withChiParams(r, map[string]string{"name": "ls"})
	h.APIManPage(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("error response is not JSON: %v", err)
	}
	if body["ok"] != false || body["error"] != "SERVICE_UNAVAILABLE" || body["message"] != "The service is unavailable." {
		t.Fatalf("error response is not canonical: %#v", body)
	}
	if len(body) != 3 || w.Header().Get("X-Request-ID") != "request-id" {
		t.Fatalf("request ID must stay in the header and the body must contain only canonical fields: body=%#v headers=%v", body, w.Header())
	}
}

func TestAPIManPageSection_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/man/1/ls", nil)
	r = withChiParams(r, map[string]string{"section": "1", "name": "ls"})
	h.APIManPageSection(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
}

func TestAPIManPageOSSection_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/man/linux/1/ls", nil)
	r = withChiParams(r, map[string]string{"os": "linux", "section": "1", "name": "ls"})
	h.APIManPageOSSection(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
}

func TestAPISearch_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/search?q=ls&limit=7", nil)
	h.APISearch(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if body["query"] != "ls" {
		t.Errorf("query = %v, want ls", body["query"])
	}
	if body["limit"] != float64(7) {
		t.Errorf("limit = %v, want 7", body["limit"])
	}
}

func TestAPISearchRejectsInvalidLimit(t *testing.T) {
	h := newTestHandlers(t)
	for _, limit := range []string{"0", "-1", "many"} {
		t.Run(limit, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest("GET", "/api/v1/search?q=ls&limit="+limit, nil)
			h.APISearch(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", w.Code, http.StatusBadRequest)
			}
			if !strings.Contains(w.Body.String(), `"error": "VALIDATION_FAILED"`) {
				t.Fatalf("response has no validation error: %s", w.Body.String())
			}
			var body map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatalf("validation response is not JSON: %v", err)
			}
			details, ok := body["details"].(map[string]any)
			if !ok || details["field"] != "limit" || details["rule"] != "positive_integer" {
				t.Fatalf("validation details were not preserved: %#v", body["details"])
			}
		})
	}
}

func TestAPISearchHonorsLimit(t *testing.T) {
	h := newTestHandlersWithDB(t)
	page := &model.ManPage{
		Name: "ls-extra", Section: "1", Title: "ls extra", Platform: "linux",
		ContentText: "ls extra content", SearchText: "ls extra content",
	}
	if err := h.Database().InsertManPage(page); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.APISearch(w, httptest.NewRequest(http.MethodGet, "/api/v1/search?q=ls&limit=1", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
	}
	var response model.SearchResponse
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Limit != 1 || len(response.Results) != 1 {
		t.Fatalf("search response limit/results = %d/%d, want 1/1", response.Limit, len(response.Results))
	}
}

func TestAPISearch_EmptyQuery(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/search", nil)
	h.APISearch(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestAPIAutocomplete_ShortQuery(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/autocomplete?q=l", nil)
	h.APIAutocomplete(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"suggestions": []`) {
		t.Errorf("expected empty suggestions, got %q", w.Body.String())
	}
}

func TestAPISuggest_DelegatesToAutocomplete(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/suggest?q=l", nil)
	h.APISuggest(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestAPICompare_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/compare/ls", nil)
	r = withChiParams(r, map[string]string{"name": "ls"})
	h.APICompare(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
}

func TestAPIWhatis_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/whatis/ls", nil)
	r = withChiParams(r, map[string]string{"name": "ls"})
	h.APIWhatis(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
}

func TestAPIApropos_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/apropos?q=list", nil)
	h.APIApropos(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestAPIApropos_EmptyQuery(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/apropos", nil)
	h.APIApropos(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestAPITLDR_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/tldr/ls", nil)
	r = withChiParams(r, map[string]string{"name": "ls"})
	h.APITLDR(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
}

func TestAPITLDRUsesRequestLanguageForGeneratedDescriptions(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/tldr/ls", nil)
	r.Header.Set("Accept-Language", "es")
	r = withChiParams(r, map[string]string{"name": "ls"})
	h.APITLDR(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	var response model.TLDR
	if err := json.NewDecoder(w.Body).Decode(&response); err != nil {
		t.Fatalf("decode TLDR response: %v", err)
	}
	if len(response.CommonExamples) == 0 || response.CommonExamples[0].Description != "Listar todos los archivos con detalles" {
		t.Errorf("Spanish API example description = %#v", response.CommonExamples)
	}
}

func TestFeed_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/feed.xml", nil)
	h.Feed(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), "<feed") {
		t.Errorf("body missing <feed> element")
	}
	if strings.Contains(w.Body.String(), "1970-01-01") {
		t.Errorf("empty feed contains an invented epoch timestamp: %q", w.Body.String())
	}
}

func TestFeedsAndSitemapUseCatalogTimestamps(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	h := newTestHandlersWithDB(t)

	feed := httptest.NewRecorder()
	h.Feed(feed, httptest.NewRequest(http.MethodGet, "/feed.xml", nil))
	if !strings.Contains(feed.Body.String(), "<published>2023-11-14T22:13:20Z</published>") || !strings.Contains(feed.Body.String(), "<updated>2023-11-14T22:13:20Z</updated>") {
		t.Fatalf("Atom feed did not use catalog creation/update dates: %s", feed.Body.String())
	}

	jsonFeed := httptest.NewRecorder()
	h.FeedJSON(jsonFeed, httptest.NewRequest(http.MethodGet, "/feed.json", nil))
	if !strings.Contains(jsonFeed.Body.String(), `"date_published": "2023-11-14T22:13:20Z"`) {
		t.Fatalf("JSON Feed did not use catalog creation date: %s", jsonFeed.Body.String())
	}

	sitemap := httptest.NewRecorder()
	h.Sitemap(sitemap, httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil))
	if !strings.Contains(sitemap.Body.String(), "<lastmod>2023-11-14</lastmod>") {
		t.Fatalf("sitemap did not include a trusted catalog timestamp: %s", sitemap.Body.String())
	}
}

func TestFeedMetadataUsesRequestLanguageAndVariesCache(t *testing.T) {
	h := newTestHandlers(t)
	request := httptest.NewRequest(http.MethodGet, "/feed.xml?lang=es", nil)
	w := httptest.NewRecorder()
	h.Feed(w, request)
	if !strings.Contains(w.Body.String(), "casman - Actualizaciones de páginas de manual") {
		t.Fatalf("Atom feed did not use the requested language: %s", w.Body.String())
	}
	if !strings.Contains(strings.Join(w.Result().Header.Values("Vary"), ","), "Cookie, Accept-Language") {
		t.Fatalf("Atom feed is missing language cache variation: %v", w.Result().Header.Values("Vary"))
	}

	jsonResponse := httptest.NewRecorder()
	h.FeedJSON(jsonResponse, httptest.NewRequest(http.MethodGet, "/feed.json?lang=es", nil))
	if !strings.Contains(jsonResponse.Body.String(), `"title": "casman - Actualizaciones de páginas de manual"`) {
		t.Fatalf("JSON feed did not use the requested language: %s", jsonResponse.Body.String())
	}
}

func TestFeedPlatform_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/feed/linux.xml", nil)
	r = withChiParams(r, map[string]string{"platform": "linux"})
	h.FeedPlatform(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestFeedSection_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/feed/section/1.xml", nil)
	r = withChiParams(r, map[string]string{"section": "1"})
	h.FeedSection(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestFeedJSON_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/feed.json", nil)
	h.FeedJSON(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if body["version"] != "https://jsonfeed.org/version/1.1" {
		t.Errorf("version = %v, want jsonfeed version", body["version"])
	}
}

func TestSitemap(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/sitemap.xml", nil)
	h.Sitemap(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), "<urlset") {
		t.Errorf("body missing urlset element")
	}
	if strings.Contains(w.Body.String(), "/server/contact") {
		t.Errorf("sitemap must not expose the contact form")
	}
	if !strings.Contains(w.Body.String(), "/server/docs/swagger") || !strings.Contains(w.Body.String(), "/server/docs/graphql") {
		t.Errorf("sitemap is missing public API documentation routes")
	}
	if !strings.Contains(w.Body.String(), "/browse/1") || !strings.Contains(w.Body.String(), "/browse/os/linux") {
		t.Errorf("sitemap is missing section and platform browse routes")
	}
}

func TestSitemapCacheHeadersAndConditionalResponse(t *testing.T) {
	h := newTestHandlers(t)
	initial := httptest.NewRecorder()
	h.Sitemap(initial, httptest.NewRequest(http.MethodGet, "https://example.com/sitemap.xml", nil))
	if initial.Code != http.StatusOK {
		t.Fatalf("initial sitemap status = %d, want 200", initial.Code)
	}
	if initial.Header().Get("Cache-Control") != "public, max-age=300" || initial.Header().Get("ETag") == "" {
		t.Fatalf("sitemap cache headers = %v", initial.Header())
	}
	if _, err := http.ParseTime(initial.Header().Get("Last-Modified")); err != nil {
		t.Fatalf("sitemap Last-Modified = %q: %v", initial.Header().Get("Last-Modified"), err)
	}

	conditionalRequest := httptest.NewRequest(http.MethodGet, "https://example.com/sitemap.xml", nil)
	conditionalRequest.Header.Set("If-None-Match", initial.Header().Get("ETag"))
	conditional := httptest.NewRecorder()
	h.Sitemap(conditional, conditionalRequest)
	if conditional.Code != http.StatusNotModified || conditional.Body.Len() != 0 {
		t.Fatalf("conditional sitemap = status %d, body %q; want empty 304", conditional.Code, conditional.Body.String())
	}
}

func TestLargeSitemapIndexChunksAndHeadRequests(t *testing.T) {
	h := newTestHandlersWithDB(t)
	if err := h.Database().Write(context.Background(), func(tx *sql.Tx) error {
		statement, err := tx.Prepare(`INSERT INTO manpages (name, section, title, platform) VALUES (?, '1', ?, 'linux')`)
		if err != nil {
			return err
		}
		defer func() { _ = statement.Close() }()
		for index := 0; index < sitemapURLLimit; index++ {
			name := fmt.Sprintf("sitemap-page-%05d", index)
			if _, err := statement.Exec(name, name); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed large sitemap catalog: %v", err)
	}
	withChunk := func(request *http.Request, chunk string) *http.Request {
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("n", chunk)
		return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	}

	index := httptest.NewRecorder()
	h.Sitemap(index, httptest.NewRequest(http.MethodGet, "https://example.com/sitemap.xml", nil))
	if index.Code != http.StatusOK || !strings.Contains(index.Body.String(), "<sitemapindex") || !strings.Contains(index.Body.String(), "https://example.com/sitemap-1.xml") || !strings.Contains(index.Body.String(), "https://example.com/sitemap-2.xml") {
		t.Fatalf("large sitemap index = status %d, body %s", index.Code, index.Body.String())
	}

	for _, test := range []struct {
		chunk string
		min   int
		max   int
	}{{chunk: "1", min: sitemapURLLimit, max: sitemapURLLimit}, {chunk: "2", min: 1, max: sitemapURLLimit}} {
		response := httptest.NewRecorder()
		request := withChunk(httptest.NewRequest(http.MethodGet, "https://example.com/sitemap-"+test.chunk+".xml", nil), test.chunk)
		h.SitemapChunk(response, request)
		count := strings.Count(response.Body.String(), "<url>")
		if response.Code != http.StatusOK || count < test.min || count > test.max {
			t.Errorf("sitemap chunk %s = status %d with %d URLs, want %d..%d", test.chunk, response.Code, count, test.min, test.max)
		}
	}

	invalid := httptest.NewRecorder()
	h.SitemapChunk(invalid, withChunk(httptest.NewRequest(http.MethodGet, "https://example.com/sitemap-3.xml", nil), "3"))
	if invalid.Code != http.StatusNotFound || !strings.Contains(strings.ToLower(invalid.Body.String()), "not found") {
		t.Errorf("invalid sitemap chunk = status %d, body %q", invalid.Code, invalid.Body.String())
	}

	for _, test := range []struct {
		name    string
		request *http.Request
		handler http.HandlerFunc
	}{
		{name: "index", request: httptest.NewRequest(http.MethodHead, "https://example.com/sitemap.xml", nil), handler: h.Sitemap},
		{name: "valid chunk", request: withChunk(httptest.NewRequest(http.MethodHead, "https://example.com/sitemap-1.xml", nil), "1"), handler: h.SitemapChunk},
		{name: "invalid chunk", request: withChunk(httptest.NewRequest(http.MethodHead, "https://example.com/sitemap-3.xml", nil), "3"), handler: h.SitemapChunk},
	} {
		response := httptest.NewRecorder()
		test.handler(response, test.request)
		if response.Body.Len() != 0 {
			t.Errorf("HEAD %s returned a body: %q", test.name, response.Body.String())
		}
		if test.name == "invalid chunk" && response.Code != http.StatusNotFound {
			t.Errorf("HEAD invalid chunk status = %d, want 404", response.Code)
		}
	}
}

func TestSitemapPrioritiesFollowPageType(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	h.Sitemap(w, httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil))
	body := w.Body.String()
	for _, test := range []struct {
		path, priority, frequency string
	}{
		{"/", "1.0", "daily"},
		{"/server/docs/swagger", "0.7", "weekly"},
		{"/server/docs/graphql", "0.7", "weekly"},
		{"/browse/1", "0.8", "weekly"},
	} {
		loc := "<loc>" + h.BuildURL(httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil), test.path) + "</loc>"
		start := strings.Index(body, loc)
		if start < 0 {
			t.Fatalf("sitemap does not include %q", test.path)
		}
		end := strings.Index(body[start:], "</url>")
		if end < 0 {
			t.Fatalf("sitemap entry for %q is not closed", test.path)
		}
		entry := body[start : start+end]
		if !strings.Contains(entry, "<priority>"+test.priority+"</priority>") || !strings.Contains(entry, "<changefreq>"+test.frequency+"</changefreq>") {
			t.Errorf("sitemap entry for %q has wrong priority/frequency: %s", test.path, entry)
		}
	}
}

func TestSitemapPages_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/sitemap-pages.xml", nil)
	h.SitemapPages(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestSitemapSections(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/sitemap-sections.xml", nil)
	h.SitemapSections(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), "/browse/") {
		t.Errorf("body missing browse links")
	}
}

func TestSearch_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/search?q=ls", nil)
	h.Search(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestBrowse_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/browse", nil)
	h.Browse(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestBrowseSection_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/browse/1", nil)
	r = withChiParams(r, map[string]string{"section": "1"})
	h.BrowseSection(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestBrowseOS_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/browse/os/linux", nil)
	r = withChiParams(r, map[string]string{"os": "linux"})
	h.BrowseOS(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestCompare_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/compare/ls", nil)
	r = withChiParams(r, map[string]string{"name": "ls"})
	h.Compare(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
}

func TestCompareSection_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/compare/1/ls", nil)
	r = withChiParams(r, map[string]string{"section": "1", "name": "ls"})
	h.CompareSection(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
}

func TestWhatis_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/whatis/ls", nil)
	r = withChiParams(r, map[string]string{"name": "ls"})
	h.Whatis(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
	if !strings.Contains(w.Body.String(), "The service is unavailable.") {
		t.Errorf("body = %q, want safe database-unavailable message", w.Body.String())
	}
}

func TestApropos_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/apropos", nil)
	h.Apropos(w, r)

	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Search descriptions") {
		t.Fatalf("empty apropos status = %d, body = %q, want rendered search form", w.Code, w.Body.String())
	}
}

func TestAproposPlainTextLocalizesRequiredQuery(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/apropos", nil)
	r.Header.Set("Accept", "text/plain")
	r.Header.Set("Accept-Language", "es")
	h.Apropos(w, r)
	if w.Code != http.StatusBadRequest || w.Body.String() != "Introduce un término de búsqueda.\n" {
		t.Fatalf("Spanish empty apropos response = (%d, %q)", w.Code, w.Body.String())
	}
}

func TestManPage_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/man/ls", nil)
	r = withChiParams(r, map[string]string{"name": "ls"})
	h.ManPage(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
}

func TestManPageUsesRequestLanguageForGeneratedTLDRDescriptions(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/man/ls", nil)
	r.Header.Set("Accept-Language", "es")
	r = withChiParams(r, map[string]string{"name": "ls"})
	h.ManPage(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Listar todos los archivos con detalles") {
		t.Errorf("Spanish man page did not localize its generated TLDR example: %s", w.Body.String())
	}
}

func TestStaticFiles(t *testing.T) {
	h := newTestHandlers(t)
	handler := h.StaticFiles()
	if handler == nil {
		t.Fatal("StaticFiles() returned nil")
	}
}

func TestStaticFilesLocalizesNotFoundResponse(t *testing.T) {
	h := newTestHandlers(t)
	request := httptest.NewRequest(http.MethodGet, "/static/missing.css", nil)
	request.Header.Set("Accept-Language", "es")
	response := httptest.NewRecorder()
	h.StaticFiles().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "No se encontró el recurso solicitado.") {
		t.Fatalf("missing static asset response = (%d, %q)", response.Code, response.Body.String())
	}
}

func TestStaticFilesCachePolicy(t *testing.T) {
	h := newTestHandlers(t)
	h.commitID = "abc123"
	assetHandler := h.StaticFiles()

	stamped := httptest.NewRecorder()
	assetHandler.ServeHTTP(stamped, httptest.NewRequest("GET", "/static/css/common.css?v="+h.assetStamp(), nil))
	if got := stamped.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Errorf("stamped Cache-Control = %q", got)
	}
	if stamped.Header().Get("ETag") == "" {
		t.Error("stamped asset missing ETag")
	}

	unversioned := httptest.NewRecorder()
	assetHandler.ServeHTTP(unversioned, httptest.NewRequest("GET", "/static/css/common.css", nil))
	if got := unversioned.Header().Get("Cache-Control"); got != "no-cache" {
		t.Errorf("unversioned Cache-Control = %q", got)
	}
}

func TestRuntimeToastStylesFollowValidatedConfig(t *testing.T) {
	h := newTestHandlers(t)
	cfg := *h.ConfigSnapshot()
	cfg.Server.Notifications.WebUI = config.ToastWebUIConfig{Position: "bottom-left", Duration: 0, WarningDuration: 12}
	cfg.Web.UI.Accent = "#336699"
	h.runtimeConfig.Store(&cfg)
	response := httptest.NewRecorder()
	h.StaticFiles().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/static/css/runtime.css?v="+h.assetStamp(), nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "--toast-duration: 0s") || !strings.Contains(response.Body.String(), "--toast-duration-warning: 12s") || !strings.Contains(response.Body.String(), `data-toast-position="bottom-left"`) || !strings.Contains(response.Body.String(), "html.theme-light") {
		t.Fatalf("runtime toast CSS = %d %q", response.Code, response.Body.String())
	}
	if got := response.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("runtime stylesheet cache policy = %q", got)
	}
}

func TestRuntimeStylesheetIsAlwaysGeneratedAndLinked(t *testing.T) {
	h := newTestHandlers(t)
	response := httptest.NewRecorder()
	h.StaticFiles().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "--toast-duration: 3s") {
		t.Fatalf("default runtime stylesheet = %d %q", response.Code, response.Body.String())
	}
	page := httptest.NewRecorder()
	h.Home(page, httptest.NewRequest(http.MethodGet, "/", nil))
	if !strings.Contains(page.Body.String(), "/static/css/runtime.css?v=") {
		t.Fatal("runtime stylesheet was not linked on a default page")
	}
}

func TestStaticFilesServeCanonicalStylesheetsAndApplicationScript(t *testing.T) {
	h := newTestHandlers(t)
	assetHandler := h.StaticFiles()
	for _, path := range []string{"/static/css/common.css", "/static/css/public.css", "/static/css/components.css", "/static/js/app.js"} {
		t.Run(path, func(t *testing.T) {
			w := httptest.NewRecorder()
			assetHandler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusOK || w.Body.Len() == 0 {
				t.Fatalf("asset response = %d, %d bytes", w.Code, w.Body.Len())
			}
			if got := w.Header().Get("Content-Type"); got == "" {
				t.Fatal("asset response has no content type")
			}
		})
	}
}

func TestServerRenderedThemeAndHTMLCachePolicy(t *testing.T) {
	h := newTestHandlers(t)
	cfg := *h.ConfigSnapshot()
	cfg.Server.Notifications.WebUI = config.ToastWebUIConfig{Position: "bottom-left", Duration: 0, WarningDuration: 12}
	h.runtimeConfig.Store(&cfg)
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	w := httptest.NewRecorder()
	h.Home(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), "/static/css/runtime.css?v=") || !strings.Contains(w.Body.String(), `data-toast-position="bottom-left" data-toast-duration="0" data-toast-warning-duration="12"`) {
		t.Fatal("server-rendered toast configuration is missing from CSS link or container")
	}
	if !strings.Contains(w.Body.String(), `class="theme-light"`) {
		t.Error("page did not render the cookie-selected theme")
	}
	if !strings.Contains(w.Body.String(), "/static/css/common.css?v=1.0.0-abc123") {
		t.Error("page did not use the build-stamped stylesheet URL")
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("HTML Cache-Control = %q, want no-store", got)
	}
	conditional := httptest.NewRequest("GET", "/", nil)
	conditional.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	conditional.Header.Set("If-None-Match", w.Header().Get("ETag"))
	conditionalResponse := httptest.NewRecorder()
	h.Home(conditionalResponse, conditional)
	if conditionalResponse.Code != http.StatusOK {
		t.Errorf("conditional HTML status = %d, want 200 for a no-store page", conditionalResponse.Code)
	}
	if conditionalResponse.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("conditional HTML Cache-Control = %q, want no-store", conditionalResponse.Header().Get("Cache-Control"))
	}
}

func TestManPage_WithDB_HTML(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/man/ls", nil)
	r = withChiParams(r, map[string]string{"name": "ls"})
	h.ManPage(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "ls content") {
		t.Errorf("body missing content: %s", w.Body.String())
	}
	if disposition := w.Header().Get("Content-Disposition"); strings.Contains(strings.ToLower(disposition), "attachment") {
		t.Errorf("ordinary man page unexpectedly forces a download: Content-Disposition=%q", disposition)
	}
}

func TestManPage_WithDB_NotFound(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/man/nonexistent", nil)
	r = withChiParams(r, map[string]string{"name": "nonexistent"})
	h.ManPage(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
}

func TestManPageWithFormat_Text(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/man/ls.txt", nil)
	r = withChiParams(r, map[string]string{"name": "ls", "ext": "txt"})
	h.ManPageWithFormat(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), "ls content") {
		t.Errorf("body = %q, want ls content", w.Body.String())
	}
}

func TestManPageWithFormat_Markdown(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/man/ls.md", nil)
	r = withChiParams(r, map[string]string{"name": "ls", "ext": "md"})
	h.ManPageWithFormat(w, r)

	if !strings.Contains(w.Body.String(), "# ls") {
		t.Errorf("body = %q, want markdown content", w.Body.String())
	}
	if contentType := w.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "text/markdown") {
		t.Errorf("Content-Type = %q, want text/markdown", contentType)
	}
}

func TestManPageWithFormat_Raw(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/man/ls.raw", nil)
	r = withChiParams(r, map[string]string{"name": "ls", "ext": "raw"})
	h.ManPageWithFormat(w, r)

	if !strings.Contains(w.Body.String(), ".TH ls") {
		t.Errorf("body = %q, want raw source", w.Body.String())
	}
}

func TestManPageWithFormat_JSON(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/man/ls.json", nil)
	r = withChiParams(r, map[string]string{"name": "ls", "ext": "json"})
	h.ManPageWithFormat(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var page model.ManPage
	if err := json.NewDecoder(w.Body).Decode(&page); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if page.Name != "ls" {
		t.Errorf("Name = %q, want ls", page.Name)
	}
}

func TestManPageSection_WithDB(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/man/1/ls", nil)
	r = withChiParams(r, map[string]string{"section": "1", "name": "ls"})
	h.ManPageSection(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", w.Code, w.Body.String())
	}
}

func TestManPageSectionWithFormat_WithDB(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/man/1/ls.txt", nil)
	r = withChiParams(r, map[string]string{"section": "1", "name": "ls", "ext": "txt"})
	h.ManPageSectionWithFormat(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestManPageOSSection_WithDB(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/man/linux/1/ls", nil)
	r = withChiParams(r, map[string]string{"os": "linux", "section": "1", "name": "ls"})
	h.ManPageOSSection(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", w.Code, w.Body.String())
	}
}

func TestManPageOSSectionWithFormat_WithDB(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/man/linux/1/ls.txt", nil)
	r = withChiParams(r, map[string]string{"os": "linux", "section": "1", "name": "ls", "ext": "txt"})
	h.ManPageOSSectionWithFormat(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestAPIManPage_WithDB(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/man/ls", nil)
	r = withChiParams(r, map[string]string{"name": "ls"})
	h.APIManPage(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", w.Code, w.Body.String())
	}
	var page model.ManPage
	if err := json.NewDecoder(w.Body).Decode(&page); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if page.Name != "ls" {
		t.Errorf("Name = %q, want ls", page.Name)
	}
}

func TestAPIManPage_WithDB_NotFound(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/man/nonexistent", nil)
	r = withChiParams(r, map[string]string{"name": "nonexistent"})
	h.APIManPage(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
}

func TestManPageLookupDatabaseErrorsReturnServerError(t *testing.T) {
	h := newTestHandlersWithDB(t)
	if err := h.Database().Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE manpages SET updated_at='invalid timestamp' WHERE name='ls'`)
		return err
	}); err != nil {
		t.Fatalf("write malformed timestamp fixture: %v", err)
	}
	tests := []struct {
		name    string
		request *http.Request
		handler http.HandlerFunc
	}{
		{
			name:    "HTML man page",
			request: withChiParams(httptest.NewRequest(http.MethodGet, "/man/linux/1/ls", nil), map[string]string{"os": "linux", "section": "1", "name": "ls"}),
			handler: h.ManPageOSSection,
		},
		{
			name:    "API man page",
			request: withChiParams(httptest.NewRequest(http.MethodGet, "/api/v1/man/linux/1/ls", nil), map[string]string{"os": "linux", "section": "1", "name": "ls"}),
			handler: h.APIManPageOSSection,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			test.handler(response, test.request)
			if response.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500: %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestAPIManPageSection_WithDB(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/man/1/ls", nil)
	r = withChiParams(r, map[string]string{"section": "1", "name": "ls"})
	h.APIManPageSection(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestAPIManPageOSSection_WithDB(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/man/linux/1/ls", nil)
	r = withChiParams(r, map[string]string{"os": "linux", "section": "1", "name": "ls"})
	h.APIManPageOSSection(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestSearch_WithDB(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/search?q=ls", nil)
	h.Search(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", w.Code, w.Body.String())
	}
}

func TestBrowse_WithDB(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/browse", nil)
	h.Browse(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", w.Code, w.Body.String())
	}
}

func TestWhatis_WithDB(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/whatis/ls", nil)
	r = withChiParams(r, map[string]string{"name": "ls"})
	h.Whatis(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", w.Code, w.Body.String())
	}
}

func TestApropos_WithDB(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/apropos?q=ls", nil)
	h.Apropos(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", w.Code, w.Body.String())
	}
}

func TestAPIExportFormats(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/export/formats", nil)
	h.APIExportFormats(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestPageExportHonorsNoScriptOptions(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/man/linux/1/ls.pdf?format=html&lang=en&toc=1&tldr=1", nil)
	r = withChiParams(r, map[string]string{"os": "linux", "section": "1", "name": "ls", "ext": "pdf"})
	h.ManPageOSSectionWithFormat(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want standalone HTML", got)
	}
	for _, expected := range []string{`<html lang="en">`, `aria-label="Table of contents"`, "<h3>TLDR</h3>"} {
		if !strings.Contains(w.Body.String(), expected) {
			t.Errorf("export response missing %q", expected)
		}
	}
}

func TestPageExportBundlesRelatedAndCrossPlatformPages(t *testing.T) {
	h := newTestHandlersWithDB(t)
	page, err := h.Database().GetManPage("linux", "1", "ls")
	if err != nil {
		t.Fatalf("load base page: %v", err)
	}
	page.SeeAlso = []model.SeeAlsoEntry{{Name: "extra", Section: "1"}}
	if err := h.Database().InsertManPage(page); err != nil {
		t.Fatalf("update SEE ALSO: %v", err)
	}
	for _, related := range []*model.ManPage{
		{Name: "extra", Section: "1", Platform: "linux", Language: "en", Title: "Related page", ContentHTML: "<p>related content</p>", ContentText: "related content"},
		{Name: "ls", Section: "1", Platform: "openbsd", Language: "en", Title: "OpenBSD ls", ContentHTML: "<p>platform content</p>", ContentText: "platform content"},
	} {
		if err := h.Database().InsertManPage(related); err != nil {
			t.Fatalf("insert export bundle page %s/%s: %v", related.Platform, related.Name, err)
		}
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/man/linux/1/ls.pdf?format=html&lang=en&see_also=on&all_platforms=on", nil)
	r = withChiParams(r, map[string]string{"os": "linux", "section": "1", "name": "ls", "ext": "pdf"})
	h.ManPageOSSectionWithFormat(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", w.Code, w.Body.String())
	}
	content := w.Body.String()
	for _, expected := range []string{"ls(1)", "extra(1)", "openbsd"} {
		if !strings.Contains(content, expected) {
			t.Errorf("combined export bundle missing %q", expected)
		}
	}
}

func TestExportSection_WithDB(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/export/section/1.html", nil)
	r = withChiParams(r, map[string]string{"section": "1.html"})
	h.ExportSection(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
}

func TestExportSectionLocalizesDocumentLabels(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/export/section/1.html", nil)
	r = r.WithContext(i18n.WithRequestLanguage(r.Context(), "es"))
	r = withChiParams(r, map[string]string{"section": "1.html"})
	h.ExportSection(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", w.Code, w.Body.String())
	}
	for _, want := range []string{"Sección 1", "páginas de manual de la sección 1"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("Spanish section export is missing %q", want)
		}
	}
}

func TestExportSection_NotFound(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/export/section/9.html", nil)
	r = withChiParams(r, map[string]string{"section": "9.html"})
	h.ExportSection(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
}

func TestExportSection_BadFormat(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/export/section/1.bogus", nil)
	r = withChiParams(r, map[string]string{"section": "1.bogus"})
	h.ExportSection(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
}

func TestExportSection_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/export/section/1.html", nil)
	r.Header.Set("Accept-Language", "es")
	r = withChiParams(r, map[string]string{"section": "1.html"})
	h.ExportSection(w, r)

	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "El servicio no está disponible.") {
		t.Fatalf("localized unavailable export response = (%d, %q)", w.Code, w.Body.String())
	}
}

func TestExportPlatform_WithDB(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/export/platform/linux.epub", nil)
	r = withChiParams(r, map[string]string{"platform": "linux.epub"})
	h.ExportPlatform(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", w.Code, w.Body.String())
	}
}

func TestExportPlatform_NotFound(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/export/platform/plan9.pdf", nil)
	r = withChiParams(r, map[string]string{"platform": "plan9.pdf"})
	h.ExportPlatform(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
}

func TestSplitExt(t *testing.T) {
	cases := map[string][2]string{
		"section.html": {"section", "html"},
		"noext":        {"noext", ""},
		".hidden":      {".hidden", ""},
	}
	for in, want := range cases {
		name, ext := splitExt(in)
		if name != want[0] || ext != want[1] {
			t.Errorf("splitExt(%q) = (%q, %q), want (%q, %q)", in, name, ext, want[0], want[1])
		}
	}
}

func TestAPIManPageLang_WithDB(t *testing.T) {
	h := newTestHandlersWithDB(t)
	page, err := h.Database().GetManPage("linux", "1", "ls")
	if err != nil {
		t.Fatal(err)
	}
	page.Language = "de"
	page.Title = "ls - übersetze Beschreibung"
	if err := h.Database().InsertManPage(page); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/man/de/linux/1/ls", nil)
	r = withChiParams(r, map[string]string{"lang": "de", "os": "linux", "section": "1", "name": "ls"})
	h.APIManPageLang(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("X-Content-Language"); got != "de" {
		t.Errorf("X-Content-Language = %q, want de", got)
	}
	if !strings.Contains(w.Body.String(), "übersetze Beschreibung") {
		t.Errorf("response did not contain the stored German page: %s", w.Body.String())
	}
}

func TestAPIManPageLang_MissingTranslation(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/man/de/linux/1/ls", nil)
	r = withChiParams(r, map[string]string{"lang": "de", "os": "linux", "section": "1", "name": "ls"})
	h.APIManPageLang(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
	if got := w.Header().Get("X-Content-Language"); got != "" {
		t.Errorf("X-Content-Language = %q, want no language claim", got)
	}
}

func TestManPageLang_RendersStoredTranslation(t *testing.T) {
	h := newTestHandlersWithDB(t)
	page, err := h.Database().GetManPage("linux", "1", "ls")
	if err != nil {
		t.Fatal(err)
	}
	page.Language = "de"
	page.Title = "übersetzte Beschreibung"
	page.ContentHTML = "<p>Deutscher Inhalt</p>"
	if err := h.Database().InsertManPage(page); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/man/de/linux/1/ls", nil)
	r = withChiParams(r, map[string]string{"lang": "de", "os": "linux", "section": "1", "name": "ls"})
	h.ManPageLang(w, r)
	if w.Code != http.StatusOK || w.Header().Get("X-Content-Language") != "de" || !strings.Contains(w.Body.String(), `lang="en"`) || !strings.Contains(w.Body.String(), "Deutscher Inhalt") {
		t.Fatalf("translated page status=%d language=%q body=%q", w.Code, w.Header().Get("X-Content-Language"), w.Body.String())
	}
}

func TestAPICompareSection_NilDB(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/compare/1/ls", nil)
	r = withChiParams(r, map[string]string{"section": "1", "name": "ls"})
	h.APICompareSection(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
}

func TestAPICompareSection_NotFound(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/compare/1/missing", nil)
	r = withChiParams(r, map[string]string{"section": "1", "name": "missing"})
	h.APICompareSection(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
}

func TestFeedCombined_WithDB(t *testing.T) {
	h := newTestHandlersWithDB(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/feed/linux/1.xml", nil)
	r = withChiParams(r, map[string]string{"platform": "linux", "section": "1.xml"})
	h.FeedCombined(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", w.Code, w.Body.String())
	}
}

func TestSitemapPlatforms(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/sitemap-platforms.xml", nil)
	h.SitemapPlatforms(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/xml; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	if !strings.Contains(w.Body.String(), "<urlset") {
		t.Error("expected urlset in body")
	}
}

func TestSharedHeaderHasAccessibleNoJavaScriptControls(t *testing.T) {
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	r.Header.Set("Accept-Language", "fr-CA,fr;q=0.9")
	r.Header.Set("X-CSRF-Token", "csrf-test")
	h.ServerPage(w, r)
	body := w.Body.String()
	firstSkip := strings.Index(body, `class="skip-link"`)
	secondSkip := strings.Index(body[firstSkip+1:], `class="skip-link"`)
	secondSkipPosition := firstSkip + 1 + secondSkip
	checkbox := strings.Index(body, `id="nav-toggle"`)
	if w.Code != http.StatusOK || !strings.Contains(body, `<html lang="fr" dir="ltr"`) || firstSkip < 0 || secondSkip < 0 || checkbox < 0 || firstSkip > checkbox || secondSkipPosition > checkbox {
		t.Fatalf("shared accessibility shell status=%d", w.Code)
	}
	if strings.Contains(body, `action="/search"`) || strings.Contains(body, `id="bookmarksBtn"`) || strings.Contains(body, `id="historyBtn"`) {
		t.Fatal("search, bookmark, or history controls remain in the header")
	}
	for _, expected := range []string{`class="nav-checkbox visually-hidden"`, `class="nav-panel"`, `class="nav-overlay"`, `class="theme-toggle-form"`, `name="csrf_token" value="csrf-test"`, `name="theme" value="light"`, "Parcourir", "Passer au contenu principal"} {
		if !strings.Contains(body, expected) {
			t.Errorf("shared header missing %q", expected)
		}
	}
}

func TestServerPageRendersActiveAnnouncementAfterSkipLinks(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Web.Announcements.Enabled = true
	h.cfg.Web.Announcements.Messages = []config.WebAnnouncementConfig{{
		ID: "maintenance", Type: "warning", Title: "Maintenance", Message: "Scheduled work", Dismissible: true,
	}}
	r := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	r.Header.Set("X-CSRF-Token", "csrf-token")
	w := httptest.NewRecorder()
	h.ServerPage(w, r)
	body := w.Body.String()
	firstSkip := strings.Index(body, `class="skip-link"`)
	secondSkip := strings.Index(body[firstSkip+1:], `class="skip-link"`)
	banner := strings.Index(body, `data-announcement-id="maintenance"`)
	header := strings.Index(body, `<header class="site-header">`)
	for _, expected := range []string{`role="alert"`, `action="/server/announcements/dismiss"`, `name="csrf_token" value="csrf-token"`, `aria-label="Dismiss"`} {
		if !strings.Contains(body, expected) {
			t.Errorf("rendered announcement missing %q", expected)
		}
	}
	if w.Code != http.StatusOK || firstSkip < 0 || secondSkip < 0 || banner < secondSkip || header < banner {
		t.Fatalf("announcement placement status=%d indexes skip=(%d,%d) banner=%d header=%d body=%q", w.Code, firstSkip, secondSkip, banner, header, w.Body.String())
	}
}

func TestRemoteDatabaseFailureUsesCanonicalUnavailableResponse(t *testing.T) {
	h := newTestHandlers(t)
	for _, test := range []struct {
		path       string
		wantType   string
		wantMarker string
	}{
		{path: "/api/v1/man/ls", wantType: "application/json; charset=utf-8", wantMarker: `"error": "SERVICE_UNAVAILABLE"`},
		{path: "/man/ls", wantType: "text/html; charset=utf-8", wantMarker: "The service is unavailable."},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, test.path, nil)
		if !h.handleRemoteDatabaseError(w, r, store.ErrRemoteUnavailable) {
			t.Fatalf("%s was not handled", test.path)
		}
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Content-Type") != test.wantType || !strings.Contains(w.Body.String(), test.wantMarker) {
			t.Errorf("%s response = %d, %q, %q", test.path, w.Code, w.Header().Get("Content-Type"), w.Body.String())
		}
	}
}
