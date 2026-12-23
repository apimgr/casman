package template

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/model"
)

func TestNew(t *testing.T) {
	tmpl, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if tmpl == nil || tmpl.templates == nil {
		t.Fatal("New returned nil templates")
	}
}

func TestFrontendMessagesIncludesLocalizedBookmarkBundleErrors(t *testing.T) {
	keys := []string{"bookmarks_bundle_page_not_cached", "bookmarks_bundle_page_unavailable", "translation_unavailable"}
	for _, locale := range i18n.Languages() {
		var messages map[string]string
		if err := json.Unmarshal([]byte(FrontendMessages(locale.Code)), &messages); err != nil {
			t.Fatalf("decode %s frontend messages: %v", locale.Code, err)
		}
		for _, key := range keys {
			got := messages[key]
			if got == "" || got == key {
				t.Errorf("%s frontend message %q is empty or leaked its key: %q", locale.Code, key, got)
			}
			if want := i18n.Translate(locale.Code, "frontend."+key); got != want {
				t.Errorf("%s frontend message %q = %q, want %q", locale.Code, key, got, want)
			}
		}
	}
}

func TestComparePageLoadsScopedScriptAfterGlobalScript(t *testing.T) {
	tmpl, err := New()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	data := CompareData{Lang: "es", Result: &model.CompareResult{}}
	if err := tmpl.Render(&output, "compare.html", data); err != nil {
		t.Fatalf("render compare page: %v", err)
	}
	page := output.String()
	app := strings.Index(page, `/static/js/app.js`)
	comparison := strings.Index(page, `/static/js/components/comparison.js`)
	if app < 0 || comparison < 0 || comparison < app {
		t.Fatal("compare page does not load its scoped script after app.js")
	}
	if !strings.Contains(page, "Copiar código") {
		t.Fatal("page does not include resolved locale messages for progressive enhancements")
	}
}

func TestPageScopedScriptsLoadOnlyForTheirPage(t *testing.T) {
	tmpl, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name     string
		data     any
		want     []string
		unwanted []string
	}{
		{
			name:     "manpage.html",
			data:     ManPageData{Name: "ls", Section: "1", Platform: "linux"},
			want:     []string{"js/components/bookmarks.js", "js/pages/manpage.js", "js/components/code-clipboard.js", "js/components/manual-page.js"},
			unwanted: []string{"js/components/search.js", "js/components/comparison.js", "js/pages/bookmarks.js"},
		},
		{
			name:     "bookmarks.html",
			data:     BookmarkData{},
			want:     []string{"js/components/bookmarks.js", "js/pages/bookmarks.js"},
			unwanted: []string{"js/pages/manpage.js", "js/components/search.js", "js/components/comparison.js"},
		},
		{
			name:     "contact.html",
			data:     ContactData{Fields: []ContactField{{Name: "email", Label: "Email", Type: "email"}}},
			want:     []string{"js/components/contact-form.js"},
			unwanted: []string{"js/components/search.js", "js/components/comparison.js", "js/pages/bookmarks.js"},
		},
		{
			name:     "contact.html",
			data:     ContactData{Step: "review"},
			unwanted: []string{"js/components/contact-form.js"},
		},
		{
			name:     "contact.html",
			data:     ContactData{ChooseType: true},
			unwanted: []string{"js/components/contact-form.js"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			if err := tmpl.Render(&output, test.name, test.data); err != nil {
				t.Fatalf("render page: %v", err)
			}
			for _, path := range test.want {
				if !strings.Contains(output.String(), path) {
					t.Errorf("page did not request scoped script %q", path)
				}
			}
			for _, path := range test.unwanted {
				if strings.Contains(output.String(), path) {
					t.Errorf("page loaded unrelated scoped script %q", path)
				}
			}
		})
	}
}

func TestOwnerTokenStatusesUseResolvedLocale(t *testing.T) {
	tmpl, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var output bytes.Buffer
	data := OwnerTokensData{
		Lang: "es", Title: "Tokens", HasOwner: true,
		Linked: []OwnerTokenItem{
			{Name: "Active token", Status: "active", Scope: "read"},
			{Name: "Revoked token", Status: "revoked", Scope: "read"},
			{Name: "Expired token", Status: "expired", Scope: "read"},
		},
	}
	if err := tmpl.Render(&output, "owner_tokens.html", data); err != nil {
		t.Fatalf("Render(owner_tokens.html): %v", err)
	}
	for _, expected := range []string{"Activo", "Revocado", "Caducado"} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("localized token status %q missing from output", expected)
		}
	}
	for _, untranslated := range []string{">active</span>", ">revoked</span>", ">expired</span>"} {
		if strings.Contains(output.String(), untranslated) {
			t.Errorf("token status leaked internal value %q", untranslated)
		}
	}
}

func TestRender_Home(t *testing.T) {
	tmpl, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var buf bytes.Buffer
	data := HomeData{
		Title:    "Search manual pages",
		Homepage: model.HomepageData{Title: "Search manual pages", Description: "Browse manuals"},
	}
	if err := tmpl.Render(&buf, "home.html", data); err != nil {
		t.Fatalf("Render(home.html): %v", err)
	}
	if !strings.Contains(buf.String(), "Search manual pages") {
		t.Errorf("rendered output missing title: %q", buf.String())
	}
	if strings.Contains(buf.String(), `name="submit_id"`) {
		t.Fatal("rendered POST forms include a submit ID")
	}
	if !strings.Contains(buf.String(), `data-loading-text="Loading..."`) {
		t.Fatal("rendered submit controls do not include localized loading text")
	}
	appScript := strings.Index(buf.String(), `/static/js/app.js`)
	searchScript := strings.Index(buf.String(), `/static/js/components/search.js`)
	if appScript < 0 || searchScript < appScript {
		t.Fatal("home page does not load the scoped search script after app.js")
	}
}

func TestAddSubmitLoadingLabelsLeavesFormFieldsAlone(t *testing.T) {
	document := []byte(`<form method="post" action="/save"><button type="submit">Save</button></form><form method="get" action="/search"><button type="submit">Search</button></form><form method="dialog"><button type="submit">Close</button></form>`)
	got := AddSubmitLoadingLabels(document)
	if strings.Contains(string(got), `name="submit_id"`) {
		t.Fatalf("form contains a submit ID: %s", got)
	}
	if count := strings.Count(string(got), `data-loading-text="Loading..."`); count != 3 {
		t.Fatalf("submit loading label count = %d, want 3: %s", count, got)
	}
}

func TestRenderWithBaseURLPrefixesInternalLinks(t *testing.T) {
	tmpl, err := New()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := tmpl.RenderWithBaseURL(&output, "home.html", HomeData{Title: "Home"}, "/manuals"); err != nil {
		t.Fatalf("RenderWithBaseURL() error = %v", err)
	}
	for _, expected := range []string{`data-baseurl="/manuals/"`, `href="/manuals/"`, `href="/manuals/browse"`, `href="/manuals/static/css/common.css`} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("rendered page missing %q", expected)
		}
	}
	if strings.Contains(output.String(), `href="/browse"`) || strings.Contains(output.String(), `href="/static/css/`) {
		t.Fatal("rendered page contains an unprefixed internal link")
	}
}

func TestRender_HomepageSectionsUseValidatedContentModel(t *testing.T) {
	tmpl, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var buf bytes.Buffer
	data := HomeData{Homepage: model.HomepageData{
		Title: "Search manual pages", Description: "Browse manuals",
		Sections: []model.HomepageSection{{
			ID: "getting-started", Title: "Getting started", Description: "Find a page",
			Items: []model.HomepageItem{{ID: "search", Label: "Search", URL: "/search", Description: "Search the catalog"}},
		}},
	}}
	if err := tmpl.Render(&buf, "home.html", data); err != nil {
		t.Fatalf("Render(home.html): %v", err)
	}
	for _, expected := range []string{
		`<main id="main-content" class="site-main page-home">`, `<h1 class="page-title">Search manual pages</h1>`, `id="homepage-section-getting-started"`, `aria-labelledby="homepage-section-title-getting-started"`,
		`id="homepage-item-getting-started-search"`, `<a class="hub-link" id="homepage-item-getting-started-search" href="/search">`, `<span class="hub-title">Search</span>`, "Search the catalog",
	} {
		if !strings.Contains(buf.String(), expected) {
			t.Errorf("rendered homepage is missing %q", expected)
		}
	}
	if strings.Contains(buf.String(), `class="stats-grid"`) || strings.Contains(buf.String(), `Popular Pages`) {
		t.Fatal("homepage rendered content outside the validated homepage model")
	}
}

func TestRender_EmptyStatesIncludeNextActions(t *testing.T) {
	tmpl, err := New()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		template string
		data     any
		want     []string
	}{
		{
			name:     "bookmarks",
			template: "bookmarks.html",
			data:     BookmarkData{Lang: "en", Title: "Bookmarks"},
			want:     []string{`class="empty-state"`, `href="/browse"`, "Browse"},
		},
		{
			name:     "linked tokens",
			template: "owner_tokens.html",
			data:     OwnerTokensData{Lang: "en", Title: "Tokens", HasOwner: true},
			want:     []string{`class="empty-state"`, `href="#create-linked-heading"`, "Create token"},
		},
		{
			name:     "token action flash",
			template: "owner_tokens.html",
			data:     OwnerTokensData{Lang: "en", Title: "Tokens", NoticeKey: "server_ui.token_rotated"},
			want:     []string{`class="alert alert-success"`, `data-js-toast-flash="success"`, "Token rotated successfully."},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			if err := tmpl.Render(&output, test.template, test.data); err != nil {
				t.Fatal(err)
			}
			for _, expected := range test.want {
				if !strings.Contains(output.String(), expected) {
					t.Errorf("empty state is missing next-action contract %q", expected)
				}
			}
		})
	}
}

func TestRender_Error(t *testing.T) {
	tmpl, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var buf bytes.Buffer
	data := ErrorData{Code: 404, Message: "not found"}
	if err := tmpl.Render(&buf, "error.html", data); err != nil {
		t.Fatalf("Render(error.html): %v", err)
	}
	if !strings.Contains(buf.String(), "not found") {
		t.Errorf("rendered output missing message: %q", buf.String())
	}
}

func TestRender_UnknownTemplate(t *testing.T) {
	tmpl, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var buf bytes.Buffer
	if err := tmpl.Render(&buf, "does-not-exist.html", nil); err == nil {
		t.Error("expected error for unknown template, got nil")
	}
}
