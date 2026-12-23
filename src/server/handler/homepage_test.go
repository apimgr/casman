package handler

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/model"
)

func TestAPIHomepageReturnsLocalizedSharedData(t *testing.T) {
	h := newTestHandlers(t)
	request := httptest.NewRequest("GET", "/api/v1/homepage", nil)
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	h.APIHomepage(response, request)
	if response.Code != 200 {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	var result model.APIHomepageResponse
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode homepage response: %v", err)
	}
	if !result.OK || result.Data.Title != i18n.Translate("fr", "homepage.title") || result.Data.Description == "" || len(result.Data.Actions) != 0 || len(result.Data.Sections) != 1 || result.Data.Sections[0].ID != "search" || result.Data.Sections[0].Component != "search-form" {
		t.Fatalf("homepage response = %#v", result)
	}
	if response.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q", response.Header().Get("Content-Type"))
	}
	htmlRequest := httptest.NewRequest("GET", "/?lang=fr", nil)
	htmlResponse := httptest.NewRecorder()
	h.Home(htmlResponse, htmlRequest)
	if htmlResponse.Code != 200 || !strings.Contains(htmlResponse.Body.String(), `<main id="main-content" class="site-main page-home">`) || !strings.Contains(htmlResponse.Body.String(), `<h1 class="page-title">`+i18n.Translate("fr", "homepage.title")+`</h1>`) || !strings.Contains(htmlResponse.Body.String(), `name="q"`) || strings.Contains(htmlResponse.Body.String(), `class="stats-grid"`) {
		t.Fatalf("HTML homepage does not render the shared localized data: status=%d", htmlResponse.Code)
	}
	if result.Data.Sections[0].Title != "" || result.Data.Sections[0].Description != "" || result.Data.Sections[0].Component != "search-form" || !strings.Contains(htmlResponse.Body.String(), `class="search-form search-form--lead"`) {
		t.Fatalf("homepage search component is not rendered directly in the lead: %#v", result.Data.Sections[0])
	}
}

func TestHomepageTranslationsExistForEveryLocale(t *testing.T) {
	for _, locale := range i18n.Languages() {
		data, err := homepageData(locale.Code)
		if err != nil {
			t.Fatalf("homepageData(%q): %v", locale.Code, err)
		}
		if data.Title == "" || data.Title == "casman" || data.Title != i18n.Translate(locale.Code, "homepage.title") || data.Description == "" || data.Description == "homepage.description" || len(data.Sections) != 1 || data.Sections[0].Title != "" || data.Sections[0].Component != "search-form" || i18n.Translate(locale.Code, "homepage.components.man_page_search.submit") == "homepage.components.man_page_search.submit" {
			t.Errorf("homepage data for %q = %#v", locale.Code, data)
		}
	}
}

func TestSearchPageLinksStayWithinSevenAndPreserveFilters(t *testing.T) {
	query := url.Values{"q": {"ls shell"}, "section": {"1"}, "platform": {"linux"}}
	links := searchPageLinks(query, 15, 30)
	if len(links) != 7 {
		t.Fatalf("page link count = %d, want 7", len(links))
	}
	current := 0
	gap := false
	for _, link := range links {
		parsed, err := url.Parse(link.URL)
		if err != nil {
			t.Fatalf("parse page link %q: %v", link.URL, err)
		}
		values := parsed.Query()
		if values.Get("q") != "ls shell" || values.Get("section") != "1" || values.Get("platform") != "linux" || values.Get("page") != strconv.Itoa(link.Page) {
			t.Errorf("page link %q lost search state", link.URL)
		}
		if link.Current {
			current++
		}
		gap = gap || link.GapAfter
	}
	if current != 1 || !gap {
		t.Fatalf("current-page count/gap = %d/%t, want one current page and an ellipsis gap", current, gap)
	}
}

func TestRenderErrorUsesRequestLanguageAndStatusMessage(t *testing.T) {
	h := newTestHandlers(t)
	request := httptest.NewRequest("GET", "/missing?lang=es", nil)
	response := httptest.NewRecorder()
	h.renderError(response, request, 404, "obsolete English text")
	if response.Code != 404 || !strings.Contains(response.Body.String(), i18n.Translate("es", "errors.not_found")) {
		t.Fatalf("localized error page = %d %q", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "obsolete English text") {
		t.Fatal("error page rendered the unlocalized caller message")
	}
}

func TestValidateHomepageSections(t *testing.T) {
	valid := []model.HomepageSection{{
		ID: "getting-started", Title: "Getting started", Items: []model.HomepageItem{{
			ID: "browse", Label: "Browse", URL: "/browse", Description: "Browse pages",
		}},
	}}
	if err := validateHomepageSections(valid); err != nil {
		t.Fatalf("valid homepage section rejected: %v", err)
	}
	if err := validateHomepageSections([]model.HomepageSection{{ID: "search", Component: "search-form"}}); err != nil {
		t.Fatalf("valid functional homepage section rejected: %v", err)
	}
	for name, sections := range map[string][]model.HomepageSection{
		"invalid section ID":     {{ID: "Bad", Items: []model.HomepageItem{}}},
		"duplicate section ID":   {{ID: "start"}, {ID: "start"}},
		"invalid item ID":        {{ID: "start", Items: []model.HomepageItem{{ID: "bad id", URL: "/browse"}}}},
		"duplicate item ID":      {{ID: "start", Items: []model.HomepageItem{{ID: "browse", URL: "/browse"}, {ID: "browse", URL: "/search"}}}},
		"unsafe URL":             {{ID: "start", Items: []model.HomepageItem{{ID: "browse", URL: "//evil.example/path"}}}},
		"non-HTTPS external URL": {{ID: "start", Items: []model.HomepageItem{{ID: "browse", URL: "http://example.com/path"}}}},
		"unknown component":      {{ID: "search", Component: "unknown"}},
		"component and items":    {{ID: "search", Component: "search-form", Items: []model.HomepageItem{{ID: "browse", Label: "Browse", URL: "/browse"}}}},
		"missing item label":     {{ID: "start", Items: []model.HomepageItem{{ID: "browse", URL: "/browse"}}}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateHomepageSections(sections); err == nil {
				t.Fatal("invalid homepage section accepted")
			}
		})
	}
}

func TestValidateHomepageActions(t *testing.T) {
	valid := model.HomepageData{Actions: []model.HomepageAction{{ID: "search", Label: "Search", URL: "/search", Primary: true}, {ID: "browse", Label: "Browse", URL: "https://example.com/browse"}}}
	if err := validateHomepageData(valid); err != nil {
		t.Fatalf("valid homepage actions rejected: %v", err)
	}
	for name, actions := range map[string][]model.HomepageAction{
		"too many":                 {{ID: "one", Label: "One", URL: "/one"}, {ID: "two", Label: "Two", URL: "/two"}, {ID: "three", Label: "Three", URL: "/three"}},
		"secondary marked primary": {{ID: "one", Label: "One", URL: "/one"}, {ID: "two", Label: "Two", URL: "/two", Primary: true}},
		"unsafe URL":               {{ID: "one", Label: "One", URL: "//example.com"}},
		"duplicate IDs":            {{ID: "same", Label: "One", URL: "/one"}, {ID: "same", Label: "Two", URL: "/two"}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateHomepageData(model.HomepageData{Actions: actions}); err == nil {
				t.Fatal("invalid homepage actions accepted")
			}
		})
	}
}
