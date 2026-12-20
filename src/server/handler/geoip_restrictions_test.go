package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/common/requestinfo"
	"github.com/apimgr/casman/src/server/model"
)

func TestGeoIPContentRestrictionFiltersCatalogResults(t *testing.T) {
	deniedID := model.ManPageContentID("ls", "1", "linux", "en")
	allowedID := model.ManPageContentID("ls", "1", "freebsd", "en")
	req := httptest.NewRequest("GET", "/browse", nil)
	req = req.WithContext(requestinfo.WithGeoIPContentRestrictions(req.Context(), map[string]struct{}{deniedID: {}}))
	pages := filterManPageSummaries(req, []model.ManPageSummary{
		{Name: "ls", Section: "1", Platform: "linux", ContentID: deniedID},
		{Name: "ls", Section: "1", Platform: "freebsd", ContentID: allowedID},
	})
	if len(pages) != 1 || pages[0].Platform != "freebsd" {
		t.Fatalf("filtered pages = %#v", pages)
	}
	results := filterSearchResults(req, []model.SearchResult{
		{Name: "ls", Section: "1", Platform: "linux", ContentID: deniedID},
		{Name: "ls", Section: "1", Platform: "freebsd", ContentID: allowedID},
	})
	if len(results) != 1 || results[0].Platform != "freebsd" {
		t.Fatalf("filtered search results = %#v", results)
	}
}

func TestManPageContentIDIsStableFromDeclaredIdentity(t *testing.T) {
	first := model.ManPageContentID("ls", "1", "linux", "en")
	second := model.ManPageContentID("ls", "1", "linux", "en")
	if first != second || first[:len("manpage:")] != "manpage:" {
		t.Fatalf("content IDs = %q and %q", first, second)
	}
	if first == model.ManPageContentID("ls", "1", "linux", "fr") {
		t.Fatal("language must be part of the public catalog identity")
	}
}

func TestVisibleFeedEntriesFiltersBeforeLimit(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/feed.xml", nil)
	request = request.WithContext(requestinfo.WithGeoIPContentRestrictions(context.Background(), map[string]struct{}{"manpage:hidden": {}}))
	entries := []model.FeedEntry{
		{Name: "hidden", ContentID: "manpage:hidden"},
		{Name: "visible", ContentID: "manpage:visible"},
		{Name: "also-visible", ContentID: "manpage:also-visible"},
	}
	got := visibleFeedEntries(request, entries, 2)
	if len(got) != 2 || got[0].Name != "visible" || got[1].Name != "also-visible" {
		t.Fatalf("visibleFeedEntries = %#v, want two visible entries after filtering", got)
	}
}

func TestGeoIPContentRestrictionFiltersHTTPCatalogSurfaces(t *testing.T) {
	handlers := newTestHandlersWithDB(t)
	contentID := model.ManPageContentID("ls", "1", "linux", "en")
	withRestriction := func(path string) *http.Request {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		return request.WithContext(requestinfo.WithGeoIPContentRestrictions(request.Context(), map[string]struct{}{contentID: {}}))
	}

	apiBrowse := httptest.NewRecorder()
	handlers.APIBrowse(apiBrowse, withRestriction("/api/v1/browse"))
	var browseResponse model.APIBrowseResponse
	if err := json.Unmarshal(apiBrowse.Body.Bytes(), &browseResponse); err != nil {
		t.Fatal(err)
	}
	if browseResponse.Total != 0 || len(browseResponse.Pages) != 0 {
		t.Fatalf("restricted browse response leaks or counts the page: %#v", browseResponse)
	}
	for _, section := range browseResponse.Sections {
		if section.ID == "1" && section.Count != 0 {
			t.Fatalf("restricted browse exposes section count %d", section.Count)
		}
	}
	for _, platform := range browseResponse.Platforms {
		if platform.ID == "linux" && platform.Count != 0 {
			t.Fatalf("restricted browse exposes platform count %d", platform.Count)
		}
	}
	apiSearch := httptest.NewRecorder()
	searchRequest := withRestriction("/api/v1/search?q=ls")
	handlers.APISearch(apiSearch, searchRequest)
	var searchResponse model.SearchResponse
	if err := json.Unmarshal(apiSearch.Body.Bytes(), &searchResponse); err != nil {
		t.Fatal(err)
	}
	if searchResponse.Total != 0 || len(searchResponse.Results) != 0 {
		t.Fatalf("restricted search response leaks or counts the page: %s", apiSearch.Body.String())
	}

	feed := httptest.NewRecorder()
	handlers.FeedJSON(feed, withRestriction("/feed.json"))
	if strings.Contains(feed.Body.String(), `"title": "ls(1) - `) {
		t.Fatalf("restricted feed exposes the page: %s", feed.Body.String())
	}
	sitemap := httptest.NewRecorder()
	handlers.Sitemap(sitemap, withRestriction("/sitemap.xml"))
	if strings.Contains(sitemap.Body.String(), "/man/linux/1/ls") {
		t.Fatalf("restricted sitemap exposes the page: %s", sitemap.Body.String())
	}
}
