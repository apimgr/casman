package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/paths"
)

func TestNew_EmptyServerURL(t *testing.T) {
	c := New("", "tok")
	if c.ServerURL != "" {
		t.Errorf("ServerURL = %q, want empty", c.ServerURL)
	}
	if c.Token != "tok" {
		t.Errorf("Token = %q, want tok", c.Token)
	}
}

func TestDoRequestSendsVersionedClientUserAgent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("User-Agent"); !strings.HasPrefix(got, "casman-cli/") {
			t.Errorf("User-Agent = %q, want casman-cli/<version>", got)
		}
		_ = json.NewEncoder(w).Encode(Stats{})
	}))
	defer srv.Close()

	if _, err := New(srv.URL, "").GetStats(); err != nil {
		t.Fatalf("GetStats: %v", err)
	}
}

func TestNew_CustomServerURL(t *testing.T) {
	c := New("http://example.com", "")
	if c.ServerURL != "http://example.com" {
		t.Errorf("ServerURL = %q, want http://example.com", c.ServerURL)
	}
}

func newTestServer(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return New(srv.URL, "test-token")
}

func TestGetManPage(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("missing/incorrect Authorization header: %q", r.Header.Get("Authorization"))
		}
		if r.URL.Path != "/api/v1/man/ls" {
			t.Errorf("path = %q, want /api/v1/man/ls", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(ManPage{
			Name: "ls", Section: "1", Version: "9.11",
			SourceID: "gnu_coreutils", SourceNoticeID: "gnu_coreutils:GPL-3.0-or-later",
			SourcePublisher: "GNU Project", SourceURL: "https://example.org/coreutils/ls.1",
			SourceVersion: "9.11", SourceRevision: "v9.11", SourceLicense: "GPL-3.0-or-later",
			SourceLicenseURL:   "https://spdx.org/licenses/GPL-3.0-or-later.html",
			SourceLicenseBasis: "SPDX-License-Identifier", SourceRetrievedAt: "2026-11-29T00:00:00Z",
			SourceModifications: "Rendered source for display",
		})
	})

	page, err := c.GetManPage("ls")
	if err != nil {
		t.Fatalf("GetManPage: %v", err)
	}
	if page.Name != "ls" {
		t.Errorf("Name = %q, want ls", page.Name)
	}
	if page.Version != "9.11" || page.SourceRevision != "v9.11" || page.SourceURL == "" || page.SourceLicense != "GPL-3.0-or-later" || page.SourceNoticeID == "" || page.SourceModifications == "" {
		t.Errorf("source metadata = (%q, %q, %q, %q, %q)", page.Version, page.SourceURL, page.SourceRevision, page.SourceLicense, page.SourceNoticeID)
	}
}

func TestBrowseUsesVersionedPaginatedEndpoint(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/browse" || r.URL.Query().Get("page") != "3" {
			t.Errorf("browse request = %s?%s, want /api/v1/browse?page=3", r.URL.Path, r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(BrowseResponse{
			Pages: []ManPageSummary{{Name: "ls", Section: "1", Title: "list files", Platform: "linux"}},
			Total: 101, Page: 3, Limit: 50, HasMore: false,
		})
	})
	response, err := c.Browse(3)
	if err != nil {
		t.Fatalf("Browse(3): %v", err)
	}
	if response.Page != 3 || response.Total != 101 || response.Limit != 50 || response.HasMore || len(response.Pages) != 1 || response.Pages[0].Name != "ls" {
		t.Fatalf("Browse(3) response = %#v", response)
	}
}

func TestAuthCheckUsesVersionedAuthenticatedEndpoint(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/auth/check" {
			t.Errorf("path = %q, want /api/v1/server/auth/check", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	if err := c.AuthCheck(); err != nil {
		t.Fatalf("AuthCheck(): %v", err)
	}
}

func TestAutodiscoverCheckRequiresProjectIdentity(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("path = %q, want /api/autodiscover", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"casman"}}`))
	})
	if err := c.AutodiscoverCheck(); err != nil {
		t.Fatalf("AutodiscoverCheck(): %v", err)
	}
	wrong := newTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"other"}}`))
	})
	if err := wrong.AutodiscoverCheck(); err == nil {
		t.Fatal("AutodiscoverCheck() accepted a different project")
	}
}

func TestAutodiscoverErrorsAreLocalized(t *testing.T) {
	for _, language := range []string{"en", "es", "fr", "de", "it", "ar"} {
		t.Run(language, func(t *testing.T) {
			invalidURL := New("not a URL", "")
			invalidURL.Language = language
			if err := invalidURL.AutodiscoverCheck(); err == nil || err.Error() != i18n.Translate(language, "cli.setup.invalid_url") {
				t.Errorf("invalid URL error = %v", err)
			}

			malformed := newTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("{"))
			})
			malformed.Language = language
			err := malformed.AutodiscoverCheck()
			var syntaxErr *json.SyntaxError
			if err == nil || err.Error() != i18n.Translate(language, "cli.client_config.invalid_autodiscovery_response") || !errors.As(err, &syntaxErr) {
				t.Errorf("malformed response error = %v, want localized message wrapping a JSON syntax error", err)
			}

			wrongIdentity := newTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"other"}}`))
			})
			wrongIdentity.Language = language
			want := i18n.TranslateFormat(language, "cli.client_config.autodiscovery_identity_failed", map[string]string{"project": paths.ProjectName})
			if err := wrongIdentity.AutodiscoverCheck(); err == nil || err.Error() != want {
				t.Errorf("project identity error = %v, want %q", err, want)
			}
		})
	}
}

func TestClientSendsConfiguredLanguage(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept-Language"); got != "es" {
			t.Errorf("Accept-Language = %q, want es", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "healthy"})
	})
	c.Language = "es"
	if _, err := c.HealthCheck(); err != nil {
		t.Fatalf("HealthCheck(): %v", err)
	}
}

func TestResponseErrorPreservesServerCodeAndMessage(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false,"error":"UNAUTHORIZED","message":"authentication failed"}`))
	})
	err := c.AuthCheck()
	var response *ResponseError
	if !errors.As(err, &response) {
		t.Fatalf("AuthCheck() error = %T %v, want ResponseError", err, err)
	}
	if response.StatusCode != http.StatusUnauthorized || response.Code != "UNAUTHORIZED" || response.Message != "authentication failed" {
		t.Fatalf("ResponseError = %+v", response)
	}
}

func TestConfiguredAPIVersionAndRetries(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path != "/api/v2/man/ls" {
			t.Errorf("path = %q, want /api/v2/man/ls", r.URL.Path)
		}
		if requests == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(ManPage{Name: "ls", Section: "1"})
	}))
	defer srv.Close()

	client := NewConfigured(srv.URL, "", "v2", 2*time.Second, 1, time.Millisecond)
	page, err := client.GetManPage("ls")
	if err != nil {
		t.Fatalf("GetManPage() error = %v", err)
	}
	if page.Name != "ls" || requests != 2 {
		t.Fatalf("page=%#v requests=%d", page, requests)
	}
}

func TestClientRetriesOnlySpecifiedStatuses(t *testing.T) {
	for _, test := range []struct {
		status       int
		wantRequests int
	}{
		{http.StatusRequestTimeout, 2},
		{http.StatusBadGateway, 2},
		{http.StatusInternalServerError, 1},
		{http.StatusNotImplemented, 1},
	} {
		t.Run(http.StatusText(test.status), func(t *testing.T) {
			requests := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests++
				if requests == 1 || test.wantRequests == 1 {
					w.WriteHeader(test.status)
					return
				}
				_, _ = w.Write([]byte(`{"ok":true}`))
			}))
			defer srv.Close()
			client := NewConfigured(srv.URL, "", "v1", time.Second, 1, time.Nanosecond)
			_, _ = client.doRequest(http.MethodGet, srv.URL)
			if requests != test.wantRequests {
				t.Fatalf("requests = %d, want %d", requests, test.wantRequests)
			}
		})
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, time.December, 21, 12, 0, 0, 0, time.UTC)
	if got, ok := parseRetryAfter("5", now); !ok || got != 5*time.Second {
		t.Fatalf("seconds Retry-After = %s, want 5s", got)
	}
	if got, ok := parseRetryAfter(now.Add(7*time.Second).Format(http.TimeFormat), now); !ok || got != 7*time.Second {
		t.Fatalf("date Retry-After = %s, want 7s", got)
	}
	if got, ok := parseRetryAfter("0", now); !ok || got != 0 {
		t.Fatalf("zero Retry-After = %s, valid=%t", got, ok)
	}
	if got, ok := parseRetryAfter("9223372037", now); !ok || got <= 0 {
		t.Fatalf("large Retry-After = %s, valid=%t", got, ok)
	}
}

func TestGetManPageSection(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/man/1/ls" {
			t.Errorf("path = %q, want /api/v1/man/1/ls", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(ManPage{Name: "ls", Section: "1"})
	})

	page, err := c.GetManPageSection("1", "ls")
	if err != nil {
		t.Fatalf("GetManPageSection: %v", err)
	}
	if page.Section != "1" {
		t.Errorf("Section = %q, want 1", page.Section)
	}
}

func TestGetManPagePlatform(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/man/linux/1/ls" {
			t.Errorf("path = %q, want /api/v1/man/linux/1/ls", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(ManPage{Name: "ls", Platform: "linux"})
	})

	page, err := c.GetManPagePlatform("linux", "1", "ls")
	if err != nil {
		t.Fatalf("GetManPagePlatform: %v", err)
	}
	if page.Platform != "linux" {
		t.Errorf("Platform = %q, want linux", page.Platform)
	}
}

func TestGetManPage_NotFound(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "not found"})
	})

	_, err := c.GetManPage("nonexistent")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestSearch(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") != "ls" {
			t.Errorf("q = %q, want ls", r.URL.Query().Get("q"))
		}
		if r.URL.Query().Get("limit") != "20" {
			t.Errorf("limit = %q, want default 20", r.URL.Query().Get("limit"))
		}
		_ = json.NewEncoder(w).Encode(SearchResponse{Query: "ls", Total: 1})
	})

	resp, err := c.Search("ls", "", "", 1)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if resp.Total != 1 {
		t.Errorf("Total = %d, want 1", resp.Total)
	}
}

func TestSearchUsesConfiguredLimit(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("limit"); got != "7" {
			t.Errorf("limit = %q, want 7", got)
		}
		_ = json.NewEncoder(w).Encode(SearchResponse{Query: "ls", Limit: 7})
	})
	c.SearchLimit = 7
	response, err := c.Search("ls", "", "", 1)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if response.Limit != 7 {
		t.Fatalf("response limit = %d, want 7", response.Limit)
	}
}

func TestSearch_WithFilters(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("section") != "1" || q.Get("platform") != "linux" || q.Get("page") != "2" {
			t.Errorf("unexpected query: %v", q)
		}
		_ = json.NewEncoder(w).Encode(SearchResponse{})
	})

	if _, err := c.Search("ls", "1", "linux", 2); err != nil {
		t.Fatalf("Search: %v", err)
	}
}

func TestWhatis(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]SearchResult{{Name: "ls", Section: "1"}})
	})

	results, err := c.Whatis("ls")
	if err != nil {
		t.Fatalf("Whatis: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1 entry", results)
	}
}

func TestApropos(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"query":   "list",
			"results": []SearchResult{{Name: "ls"}},
		})
	})

	results, err := c.Apropos("list")
	if err != nil {
		t.Fatalf("Apropos: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1 entry", results)
	}
}

func TestGetStats(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(Stats{})
	})

	if _, err := c.GetStats(); err != nil {
		t.Fatalf("GetStats: %v", err)
	}
}

func TestGetSections(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]Section{{ID: "1"}})
	})

	sections, err := c.GetSections()
	if err != nil {
		t.Fatalf("GetSections: %v", err)
	}
	if len(sections) != 1 {
		t.Fatalf("sections = %+v, want 1 entry", sections)
	}
}

func TestGetPlatforms(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]Platform{{ID: "linux"}})
	})

	platforms, err := c.GetPlatforms()
	if err != nil {
		t.Fatalf("GetPlatforms: %v", err)
	}
	if len(platforms) != 1 {
		t.Fatalf("platforms = %+v, want 1 entry", platforms)
	}
}

func TestHealthCheck_Healthy(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "healthy"})
	})

	ok, err := c.HealthCheck()
	if err != nil {
		t.Fatalf("HealthCheck: %v", err)
	}
	if !ok {
		t.Error("HealthCheck = false, want true")
	}
}

func TestHealthCheck_Unhealthy(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "degraded"})
	})

	ok, err := c.HealthCheck()
	if err != nil {
		t.Fatalf("HealthCheck: %v", err)
	}
	if ok {
		t.Error("HealthCheck = true, want false")
	}
}

func TestDoRequest_ServerErrorWithMessage(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "boom"})
	})

	_, err := c.GetStats()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestDoRequest_ServerErrorNoBody(t *testing.T) {
	c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})

	_, err := c.GetStats()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestDoRequest_NoToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("Authorization header set without token: %q", r.Header.Get("Authorization"))
		}
		_ = json.NewEncoder(w).Encode(Stats{})
	}))
	defer srv.Close()

	c := New(srv.URL, "")
	if _, err := c.GetStats(); err != nil {
		t.Fatalf("GetStats: %v", err)
	}
}
