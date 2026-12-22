package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/template"
	"github.com/apimgr/casman/src/swagger"
)

func TestRegisteredHubPagesAreReachableAndListed(t *testing.T) {
	h := &Handlers{cfg: &config.Config{}, version: "1.0.0"}
	var err error
	h.tmpl, err = template.New()
	if err != nil {
		t.Fatal(err)
	}
	for _, page := range template.RegisteredHubPages("/server/preferences", "en", h.ConfigSnapshot()) {
		request := httptest.NewRequest(http.MethodGet, page.Path, nil)
		response := httptest.NewRecorder()
		switch page.Path {
		case "/server/preferences/sync":
			h.PreferencesSync(response, request)
		case "/server/preferences/tokens":
			h.OwnerTokens(response, request)
		case "/server/preferences/bookmarks":
			h.Bookmarks(response, request)
		default:
			t.Fatalf("unmapped registered preferences page %q", page.Path)
		}
		if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "text/html") {
			t.Errorf("registered page %q response = %d %q", page.Path, response.Code, response.Header().Get("Content-Type"))
		}
	}
	prefs := httptest.NewRecorder()
	h.Preferences(prefs, httptest.NewRequest(http.MethodGet, "/server/preferences", nil))
	for _, page := range template.RegisteredHubPages("/server/preferences", "en", h.ConfigSnapshot()) {
		want := 1
		if got := strings.Count(prefs.Body.String(), `href="`+page.Path+`"`); got != want {
			t.Errorf("preferences page contains %q %d times, want %d in the hub", page.Path, got, want)
		}
	}
	help := httptest.NewRecorder()
	h.ServerPage(help, httptest.NewRequest(http.MethodGet, "/server/help", nil))
	for _, page := range template.RegisteredHubPages("/server/help", "en", h.ConfigSnapshot()) {
		if got := strings.Count(help.Body.String(), `href="`+page.Path+`"`); got != 1 {
			t.Errorf("help hub lists %q %d times, want once", page.Path, got)
		}
	}
	api := httptest.NewRecorder()
	h.APIServerPage(api, httptest.NewRequest(http.MethodGet, "/api/v1/server/help?format=json", nil))
	var response struct {
		Data struct {
			Pages []template.HubPage `json:"pages"`
		} `json:"data"`
	}
	if api.Code != http.StatusOK || json.Unmarshal(api.Body.Bytes(), &response) != nil {
		t.Fatalf("help API response = %d %s", api.Code, api.Body.String())
	}
	if want := template.RegisteredHubPages("/server/help", "en", h.ConfigSnapshot()); len(response.Data.Pages) != len(want) {
		t.Fatalf("help API lists %d registered pages, want %d", len(response.Data.Pages), len(want))
	}
}

func TestMCPHelpHTMLAndAPIShareRegisteredToolModel(t *testing.T) {
	h := &Handlers{cfg: &config.Config{}, version: "1.0.0"}
	h.cfg.Server.Pages.Help.MCP = "Use **getSearch** for `ls(1)`."
	h.SetMCPHelpTools([]swagger.MCPTool{
		{Name: "getSearch", Description: "Search man pages"},
		{Name: "reindexCatalog", Description: "Reindex the catalog", OperatorOnly: true},
	})
	var err error
	h.tmpl, err = template.New()
	if err != nil {
		t.Fatal(err)
	}
	page := httptest.NewRecorder()
	h.ServerPage(page, httptest.NewRequest(http.MethodGet, "https://example.com/server/help/mcp", nil))
	for _, id := range []string{"overview", "endpoint", "authentication", "connect", "tools", "limits", "troubleshooting", "project"} {
		if !strings.Contains(page.Body.String(), `id="`+id+`"`) {
			t.Errorf("MCP help HTML omitted #%s section", id)
		}
	}
	for _, value := range []string{"https://example.com/api/v1/server/mcp", "/api/mcp", "/mcp", "MCP-Protocol-Version: 2026-07-28", "getSearch", "Use <strong>getSearch</strong> for <code>ls(1)</code>.", "WWW-Authenticate: Bearer"} {
		if !strings.Contains(page.Body.String(), value) {
			t.Errorf("MCP help HTML omitted %q", value)
		}
	}
	if strings.Contains(page.Body.String(), "reindexCatalog") {
		t.Fatal("public MCP help exposed an operator-only tool")
	}

	api := httptest.NewRecorder()
	h.APIServerPage(api, httptest.NewRequest(http.MethodGet, "https://example.com/api/v1/server/help/mcp", nil))
	var result struct {
		Data struct {
			Enabled bool                   `json:"enabled"`
			URL     string                 `json:"url"`
			Aliases []string               `json:"aliases"`
			Auth    map[string]string      `json:"auth"`
			Tools   []template.MCPHelpTool `json:"tools"`
			Project string                 `json:"project"`
		} `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode MCP help API: %v", err)
	}
	if api.Code != http.StatusOK || !result.Data.Enabled || result.Data.URL != "https://example.com/api/v1/server/mcp" || len(result.Data.Aliases) != 2 || result.Data.Auth["scheme"] != "Bearer" || len(result.Data.Tools) != 1 || result.Data.Tools[0].Name != "getSearch" || result.Data.Project != h.cfg.Server.Pages.Help.MCP {
		t.Fatalf("MCP help API did not match the shared model: status=%d data=%+v", api.Code, result.Data)
	}
}

func TestMCPHelpLocalizesToolDescriptionsForSpanish(t *testing.T) {
	h := &Handlers{cfg: &config.Config{}, version: "1.0.0"}
	h.SetMCPHelpTools(swagger.New("v1", "https://example.com").MCPTools())
	var err error
	h.tmpl, err = template.New()
	if err != nil {
		t.Fatal(err)
	}

	html := httptest.NewRecorder()
	h.ServerPage(html, httptest.NewRequest(http.MethodGet, "https://example.com/server/help/mcp?lang=es", nil))
	htmlBody := html.Body.String()
	if html.Code != http.StatusOK || !strings.Contains(htmlBody, `lang="es"`) || !strings.Contains(htmlBody, "Consulta de búsqueda") {
		t.Fatalf("Spanish MCP help HTML did not localize the page language and search tool description: %d", html.Code)
	}

	api := httptest.NewRecorder()
	h.APIServerPage(api, httptest.NewRequest(http.MethodGet, "https://example.com/api/v1/server/help/mcp?lang=es", nil))
	var response struct {
		Data struct {
			Tools []template.MCPHelpTool `json:"tools"`
		} `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode Spanish MCP help API: %v", err)
	}
	if api.Code != http.StatusOK {
		t.Fatalf("Spanish MCP help API status = %d", api.Code)
	}
	for _, tool := range response.Data.Tools {
		if tool.Name == "getSearch" {
			if tool.Description != "Consulta de búsqueda" {
				t.Fatalf("Spanish MCP help API description = %q", tool.Description)
			}
			return
		}
	}
	t.Fatal("Spanish MCP help API omitted getSearch")
}

func TestOperatorPageContentUsesSharedRequestRenderer(t *testing.T) {
	h := &Handlers{cfg: &config.Config{}, version: "1.2.3"}
	h.cfg.Server.Branding.Content.Header = config.PageContentConfig{Format: "html", Body: `<p class="operator-header" onclick="evil()">Header {project_version}</p>`}
	h.cfg.Server.Branding.Content.Footer = config.PageContentConfig{Format: "html", Body: `<p class="operator-footer">Footer {project_name}</p>`}
	h.cfg.Server.Branding.Content.About = config.PageContentConfig{Format: "md", Body: map[string]interface{}{"fr": "Texte français personnalisé", "default": "Default about content"}}
	h.cfg.Server.Branding.Content.Privacy = config.PageContentConfig{Format: "html", Body: `<p>Deployment-specific privacy details.</p>`}
	h.cfg.Server.Branding.Content.Terms = config.PageContentConfig{Format: "html", Body: `<p>Custom terms for the United States.</p>`}
	h.cfg.Server.Privacy.Data.Sold = true
	var err error
	h.tmpl, err = template.New()
	if err != nil {
		t.Fatal(err)
	}

	for _, page := range []struct {
		path string
		want []string
		omit []string
	}{
		{path: "/server/about?lang=fr", want: []string{"Texte français personnalisé", "Attribution des tiers", `class="operator-header"`, "Header 1.2.3", `class="operator-footer"`, "Footer casman"}, omit: []string{"onclick", "Default about content"}},
		{path: "/server/privacy", want: []string{"Your Rights", "Deployment-specific privacy details.", "Contact", `class="operator-header"`, `class="operator-footer"`}},
		{path: "/server/terms", want: []string{"Custom terms for the United States.", `class="operator-header"`, `class="operator-footer"`}, omit: []string{"Using casman means accepting these terms", "Acceptable Use"}},
	} {
		response := httptest.NewRecorder()
		h.ServerPage(response, httptest.NewRequest(http.MethodGet, page.path, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d: %s", page.path, response.Code, response.Body.String())
		}
		body := response.Body.String()
		for _, value := range page.want {
			if !strings.Contains(body, value) {
				t.Errorf("GET %s omitted %q", page.path, value)
			}
		}
		for _, value := range page.omit {
			if strings.Contains(body, value) {
				t.Errorf("GET %s unexpectedly included %q", page.path, value)
			}
		}
		if strings.Count(body, `class="operator-header"`) != 1 || strings.Count(body, `class="operator-footer"`) != 1 {
			t.Errorf("GET %s did not render shared header/footer content exactly once", page.path)
		}
	}
	privacy := httptest.NewRecorder()
	h.ServerPage(privacy, httptest.NewRequest(http.MethodGet, "/server/privacy", nil))
	privacyBody := privacy.Body.String()
	rightsIndex := strings.Index(privacyBody, ">Your Rights</h2>")
	optOutIndex := strings.Index(privacyBody, `id="ccpa-opt-out"`)
	extensionIndex := strings.Index(privacyBody, "Deployment-specific privacy details.")
	contactIndex := strings.Index(privacyBody, ">Contact</h2>")
	if rightsIndex < 0 || optOutIndex < 0 || extensionIndex < 0 || contactIndex < 0 || rightsIndex >= optOutIndex || optOutIndex >= extensionIndex || extensionIndex >= contactIndex {
		t.Fatal("privacy extension must follow built-in rights and opt-out controls and precede Contact")
	}
}

func TestHelpAPIUsesResolvedOperatorLanguage(t *testing.T) {
	h := &Handlers{cfg: &config.Config{}, version: "1.0.0"}
	h.cfg.Server.Pages.Help.Content = map[string]interface{}{
		"es":      "Ayuda en español",
		"default": "Default help content",
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/help?lang=es", nil)
	response := httptest.NewRecorder()
	h.APIServerPage(response, request)
	var result struct {
		Data struct {
			Content string `json:"content"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode help API response: %v", err)
	}
	if response.Code != http.StatusOK || result.Data.Content != "Ayuda en español" {
		t.Fatalf("help API response = %d, content %q", response.Code, result.Data.Content)
	}
}

func TestCCPAOptOutPagePreferencesAndPrivacyAPI(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.Privacy.Data.Sold = true
	request := httptest.NewRequest(http.MethodGet, "/server/privacy", nil)
	request.Header.Set("X-CSRF-Token", "csrf-test")
	page := httptest.NewRecorder()
	h.ServerPage(page, request)
	for _, expected := range []string{`id="ccpa-opt-out"`, `action="/server/ccpa"`, `name="csrf_token" value="csrf-test"`, "Do not sell or share my personal information"} {
		if !strings.Contains(page.Body.String(), expected) {
			t.Errorf("privacy page missing CCPA control fragment %q", expected)
		}
	}
	preferences := httptest.NewRecorder()
	h.Preferences(preferences, httptest.NewRequest(http.MethodGet, "/server/preferences", nil))
	if !strings.Contains(preferences.Body.String(), `name="ccpa_opt_out"`) {
		t.Fatal("preferences page omitted the applicable CCPA control")
	}

	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/privacy?format=json&lang=es", nil)
	apiRequest.AddCookie(&http.Cookie{Name: "ccpa_opt_out", Value: "true"})
	api := httptest.NewRecorder()
	h.APIServerPage(api, apiRequest)
	var response struct {
		Data struct {
			Summary map[string]bool   `json:"summary"`
			CCPA    map[string]any    `json:"ccpa"`
			Content map[string]string `json:"content"`
		} `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode privacy API: %v", err)
	}
	if api.Code != http.StatusOK || !response.Data.Summary["data_sold"] || response.Data.CCPA["applicable"] != true || response.Data.CCPA["user_opted_out"] != true {
		t.Fatalf("privacy API status=%d data=%+v", api.Code, response.Data)
	}
	if !strings.Contains(response.Data.Content["consent_message"], "La implementación indica") || !strings.Contains(response.Data.Content["data_usage"], "Los datos sirven") {
		t.Fatalf("privacy API content was not localized: %+v", response.Data.Content)
	}
}

func TestServerPageTextLocalizesSourceNoticeLabels(t *testing.T) {
	text := serverPageText(template.ServerPageData{
		Heading: "Acerca de",
		Intro:   "Información pública.",
		SourceNotices: []model.SourceNotice{{
			ID: "notice", Publisher: "Publisher", Version: "1", Revision: "rev1",
			License: "MIT", LicenseBasis: "SPDX", RetrievedAt: "2026-12-01",
			Modifications: "None", URL: "https://example.test/source", LicenseText: "Permission is hereby granted.",
		}},
	}, "es")
	for _, expected := range []string{"Avisos de páginas man de terceros", "versión 1", "revisión rev1", "licencia MIT", "obtenido 2026-12-01", "Texto de la licencia"} {
		if !strings.Contains(text, expected) {
			t.Errorf("localized source notice text is missing %q: %s", expected, text)
		}
	}
}

func TestCCPAOptOutHandlerSetsAndClearsBrowserCookie(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.Privacy.Data.Sold = true
	for _, test := range []struct {
		choice string
		want   string
		maxAge int
	}{{"opt-out", "true", 365 * 24 * 60 * 60}, {"opt-in", "", -1}} {
		request := httptest.NewRequest(http.MethodPost, "/server/ccpa", strings.NewReader("choice="+test.choice))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		h.CCPA(response, request)
		cookie := response.Result().Cookies()
		if response.Code != http.StatusSeeOther || len(cookie) != 1 || cookie[0].Name != "ccpa_opt_out" || cookie[0].Value != test.want || cookie[0].MaxAge != test.maxAge {
			t.Errorf("CCPA %s response=%d cookies=%+v", test.choice, response.Code, cookie)
		}
	}
}

func TestCCPAStateIsNotReportedWhenPolicyIsNotApplicable(t *testing.T) {
	h := newTestHandlers(t)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/privacy?format=json", nil)
	request.AddCookie(&http.Cookie{Name: "ccpa_opt_out", Value: "true"})
	response := httptest.NewRecorder()
	h.APIServerPage(response, request)
	var result struct {
		Data struct {
			CCPA map[string]any `json:"ccpa"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Data.CCPA["applicable"] != false || result.Data.CCPA["user_opted_out"] != false {
		t.Fatalf("non-applicable CCPA state = %#v", result.Data.CCPA)
	}
}

func TestPageRegistryControlsSitemapChildren(t *testing.T) {
	h := &Handlers{cfg: &config.Config{}}
	found := map[string]bool{}
	for _, page := range h.sitemapPaths() {
		found[page.Path] = true
	}
	if !found["/server/help/mcp"] {
		t.Error("registered public help page is absent from the sitemap")
	}
	if !found["/server/security/thanks"] {
		t.Error("public security acknowledgments page is absent from the sitemap")
	}
	if !found["/server/dpo"] {
		t.Error("public DPO page is absent from the sitemap")
	}
	for _, page := range template.RegisteredHubPages("/server/preferences", "en", h.ConfigSnapshot()) {
		if found[page.Path] {
			t.Errorf("private preferences page %q is present in the sitemap", page.Path)
		}
	}
}

func TestServerPageSEOFailsClosedForUnknownPagesAndErrors(t *testing.T) {
	h := &Handlers{cfg: &config.Config{}, version: "1.0.0"}
	var err error
	h.tmpl, err = template.New()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		path, wantRobots string
		status           int
	}{
		{"/server/dpo", "index,follow", http.StatusOK},
		{"/server/help/mcp", "index,follow", http.StatusOK},
		{"/server/help/unknown", "noindex,nofollow", http.StatusNotFound},
	} {
		t.Run(test.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			h.ServerPage(response, httptest.NewRequest(http.MethodGet, test.path, nil))
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d", response.Code, test.status)
			}
			if got := response.Header().Get("X-Robots-Tag"); got != strings.ReplaceAll(test.wantRobots, ",", ", ") {
				t.Errorf("X-Robots-Tag = %q, want %q", got, strings.ReplaceAll(test.wantRobots, ",", ", "))
			}
			if !strings.Contains(response.Body.String(), `name="robots" content="`+test.wantRobots+`"`) {
				t.Errorf("page robots meta is not %q", test.wantRobots)
			}
		})
	}
}

func TestSEOIndexingPolicyCoversEveryServerPageRoute(t *testing.T) {
	h := &Handlers{cfg: &config.Config{}}
	cases := []struct {
		path      string
		indexable bool
	}{
		{path: "/server/about", indexable: true},
		{path: "/server/privacy", indexable: true},
		{path: "/server/terms", indexable: true},
		{path: "/server/dpo", indexable: true},
		{path: "/server/help", indexable: true},
		{path: "/server/help/mcp", indexable: true},
		{path: "/server/security", indexable: true},
		{path: "/server/security/policy", indexable: true},
		{path: "/server/security/thanks", indexable: true},
		{path: "/server/docs/swagger", indexable: true},
		{path: "/server/docs/graphql", indexable: true},
		{path: "/server/contact"},
		{path: "/server/security/report/ABC123"},
		{path: "/server/preferences"},
		{path: "/server/preferences/sync"},
		{path: "/server/preferences/sync/import"},
		{path: "/server/preferences/tokens"},
		{path: "/server/preferences/bookmarks"},
		{path: "/server/healthz"},
		{path: "/server/metrics"},
		{path: "/debug/vars"},
		{path: "/debug/config"},
		{path: "/debug/routes"},
		{path: "/debug/cache"},
		{path: "/debug/db"},
		{path: "/debug/scheduler"},
		{path: "/debug/memory"},
		{path: "/debug/goroutines"},
		{path: "/debug/pprof"},
		{path: "/debug/components"},
		{path: "/debug/error500"},
	}
	for _, test := range cases {
		t.Run(test.path, func(t *testing.T) {
			metadata := h.pageSEOWithStatus(httptest.NewRequest(http.MethodGet, test.path, nil), "Page", http.StatusOK)
			if gotIndexable := !metadata.NoIndex; gotIndexable != test.indexable {
				t.Errorf("SEO indexable = %t, want %t (robots=%q)", gotIndexable, test.indexable, metadata.Robots)
			}
		})
	}
	for _, path := range []string{"/server/about", "/server/help/mcp", "/server/docs/swagger", "/server/docs/graphql"} {
		t.Run(path+"/not-found", func(t *testing.T) {
			metadata := h.pageSEOWithStatus(httptest.NewRequest(http.MethodGet, path, nil), "Page", http.StatusNotFound)
			if !metadata.NoIndex {
				t.Errorf("error response for %q is indexable", path)
			}
		})
	}
}

func TestSitemapDoesNotInventStaticPageModificationDates(t *testing.T) {
	h := &Handlers{cfg: &config.Config{}}
	for _, page := range h.sitemapPaths() {
		if page.Path == "/" || strings.HasPrefix(page.Path, "/server/") || page.Path == "/browse" || page.Path == "/search" || strings.HasPrefix(page.Path, "/browse/") {
			if !page.LastModified.IsZero() {
				t.Errorf("static page %q has an untrusted lastmod timestamp %s", page.Path, page.LastModified)
			}
		}
	}
}
