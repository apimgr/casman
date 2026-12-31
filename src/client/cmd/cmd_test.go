package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/client/api"
	"github.com/apimgr/casman/src/common/i18n"
)

func TestNew(t *testing.T) {
	cfg := &Config{ServerURL: "http://example.com", Token: "tok"}
	r := New(cfg)
	if r.client == nil {
		t.Fatal("client is nil")
	}
	if r.config != cfg {
		t.Error("config not stored")
	}
}

func TestNewLocalizesResponseCacheConfigurationError(t *testing.T) {
	runner := New(&Config{
		CacheEnabled:  true,
		CacheDir:      t.TempDir(),
		CacheTTL:      0,
		CacheMaxBytes: 1 << 20,
		Language:      "fr",
	})
	want := i18n.Translate("fr", "cli.client_config.response_cache_ttl_invalid")
	if runner.initErr == nil || runner.initErr.Error() != want {
		t.Fatalf("cache configuration error = %v, want %q", runner.initErr, want)
	}
}

func TestFormatOutput(t *testing.T) {
	value := []api.Section{{ID: "1", Name: "Commands", Count: 4}}
	cases := []struct {
		format string
		want   string
	}{
		{"json", `"id": "1"`},
		{"plain", "table text"},
		{"table", "table text"},
	}
	for _, tc := range cases {
		t.Run(tc.format, func(t *testing.T) {
			output, err := formatOutput(value, "table text", tc.format)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(output), tc.want) {
				t.Fatalf("formatOutput(%s) = %q, missing %q", tc.format, output, tc.want)
			}
		})
	}
	if _, err := formatOutput(value, "table text", "yaml"); err == nil {
		t.Fatal("unsupported YAML output was accepted")
	}
	if _, err := formatOutput(value, "table text", "yaml", "es"); err == nil || !strings.Contains(err.Error(), "Formato de salida no compatible: yaml") {
		t.Fatalf("unsupported format error did not use Spanish: %v", err)
	}
}

func TestColorizeFirstLine(t *testing.T) {
	got := colorizeFirstLine("title\nbody\n")
	want := "\033[38;5;13mtitle\033[0m\nbody\n"
	if got != want {
		t.Fatalf("colorizeFirstLine() = %q, want %q", got, want)
	}
}

func newTestRunner(t *testing.T, handler http.HandlerFunc) *Runner {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &Runner{
		client: api.New(srv.URL, ""),
		config: &Config{},
	}
}

func TestMan_ByNameOnly(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/api/v1/man/ls" {
			t.Errorf("path = %q", req.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(api.ManPage{Name: "ls", Section: "1", Title: "list files", ContentText: "usage: ls"})
	})

	if err := r.Man("ls", ""); err != nil {
		t.Fatalf("Man: %v", err)
	}
}

func TestMan_WithSection(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/api/v1/man/1/ls" {
			t.Errorf("path = %q", req.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(api.ManPage{Name: "ls", Section: "1", ContentText: "usage: ls"})
	})

	if err := r.Man("ls", "1"); err != nil {
		t.Fatalf("Man: %v", err)
	}
}

func TestMan_FallsBackToHTML(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode(api.ManPage{Name: "ls", Section: "1", ContentHTML: "<p>usage</p>"})
	})

	if err := r.Man("ls", ""); err != nil {
		t.Fatalf("Man: %v", err)
	}
}

func TestMan_FallsBackToMarkdown(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode(api.ManPage{Name: "ls", Section: "1", ContentMarkdown: "# usage"})
	})

	if err := r.Man("ls", ""); err != nil {
		t.Fatalf("Man: %v", err)
	}
}

func TestMan_NoContent(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode(api.ManPage{Name: "ls", Section: "1"})
	})

	if err := r.Man("ls", ""); err == nil {
		t.Fatal("expected error for missing content, got nil")
	}
}

func TestMan_FetchError(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "not found"})
	})

	if err := r.Man("nonexistent", ""); err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestSearch_WithResults(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode(api.SearchResponse{
			Query: "ls",
			Total: 2,
			Results: []api.SearchResult{
				{Name: "ls", Section: "1", Title: "list", Snippet: "<mark>ls</mark> lists files"},
			},
		})
	})

	if err := r.Search("ls", "", ""); err != nil {
		t.Fatalf("Search: %v", err)
	}
}

func TestSearchResultCountsUseConfiguredLocaleFormatting(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(api.SearchResponse{
			Query:   "ls",
			Total:   1234,
			Results: []api.SearchResult{{Name: "ls", Section: "1", Title: "list"}},
		})
	})
	r.config.Language = "es"
	output := captureCommandStdout(t, func() error { return r.Search("ls", "", "") })
	if !strings.Contains(output, "Se encontraron 1.234 resultados") || !strings.Contains(output, "y 1.233 resultados más") {
		t.Fatalf("search counts were not formatted for Spanish: %q", output)
	}
}

func TestSearch_NoResults(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode(api.SearchResponse{Query: "zzz", Total: 0})
	})

	if err := r.Search("zzz", "", ""); err != nil {
		t.Fatalf("Search: %v", err)
	}
}

func TestSearchNoResultsUsesConfiguredLanguage(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(api.SearchResponse{Query: "zz", Total: 0})
	})
	r.config.Language = "es"
	output := captureCommandStdout(t, func() error { return r.Search("zz", "", "") })
	if !strings.Contains(output, "No se encontraron resultados para 'zz'") || strings.Contains(output, "No results found") {
		t.Fatalf("search output was not localized: %q", output)
	}
}

func captureCommandStdout(t *testing.T, action func() error) string {
	t.Helper()
	original := os.Stdout
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = write
	actionErr := action()
	if err := write.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = original
	content, err := io.ReadAll(read)
	if err != nil {
		t.Fatal(err)
	}
	if err := read.Close(); err != nil {
		t.Fatal(err)
	}
	if actionErr != nil {
		t.Fatal(actionErr)
	}
	return string(content)
}

func TestSearch_Error(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})

	if err := r.Search("ls", "", ""); err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestListUsesRequestedPageAndRendersCatalogEntries(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/api/v1/browse" || req.URL.Query().Get("page") != "2" {
			t.Errorf("browse request = %s?%s, want /api/v1/browse?page=2", req.URL.Path, req.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(api.BrowseResponse{
			Pages: []api.ManPageSummary{{Name: "ls", Section: "1", Title: "list files", Platform: "linux"}},
			Total: 51, Page: 2, Limit: 50,
		})
	})
	output := captureCommandStdout(t, func() error { return r.List(2) })
	if !strings.Contains(output, "Available manual pages:") || !strings.Contains(output, "ls(1) [linux] — list files") || !strings.Contains(output, "Page 2 of 2") {
		t.Fatalf("list output omitted entries or pagination: %q", output)
	}
}

func TestListUsesSelectedLanguage(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(api.BrowseResponse{Page: 1, Limit: 50})
	})
	r.config.Language = "es"
	output := captureCommandStdout(t, func() error { return r.List(1) })
	if !strings.Contains(output, "Páginas de manual disponibles:") || !strings.Contains(output, "No hay páginas de manual disponibles.") || strings.Contains(output, "Available manual pages:") {
		t.Fatalf("list output was not localized: %q", output)
	}
}

func TestWhatis_WithResults(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode([]api.SearchResult{{Name: "ls", Section: "1", Title: "list files"}})
	})

	if err := r.Whatis("ls"); err != nil {
		t.Fatalf("Whatis: %v", err)
	}
}

func TestWhatis_NoResults(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode([]api.SearchResult{})
	})

	if err := r.Whatis("nonexistent"); err != nil {
		t.Fatalf("Whatis: %v", err)
	}
}

func TestWhatis_Error(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})

	if err := r.Whatis("ls"); err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestApropos_WithResults(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"query":   "list",
			"results": []api.SearchResult{{Name: "ls", Section: "1", Title: "list files"}},
		})
	})

	if err := r.Apropos("list"); err != nil {
		t.Fatalf("Apropos: %v", err)
	}
}

func TestApropos_NoResults(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"query": "zzz", "results": []api.SearchResult{}})
	})

	if err := r.Apropos("zzz"); err != nil {
		t.Fatalf("Apropos: %v", err)
	}
}

func TestStats(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode(api.Stats{
			TotalPages:     10,
			TotalSections:  3,
			TotalPlatforms: 2,
			TotalLanguages: 1,
			BySection:      map[string]int{"1": 5},
			ByPlatform:     map[string]int{"linux": 8},
		})
	})

	if err := r.Stats(); err != nil {
		t.Fatalf("Stats: %v", err)
	}
}

func TestStatsPlatformOutputUsesConfiguredLanguage(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(api.Stats{
			TotalPages: 1234,
			ByPlatform: map[string]int{"linux": 1234},
		})
	})
	r.config.Language = "es"
	output := captureCommandStdout(t, r.Stats)
	if !strings.Contains(output, "Por plataforma:") || !strings.Contains(output, "linux: 1.234 páginas") || !strings.Contains(output, "Total de páginas: 1.234") {
		t.Fatalf("platform statistics were not localized: %q", output)
	}
}

func TestStats_Error(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})

	if err := r.Stats(); err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestSections(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode([]api.Section{
			{ID: "1", Name: "General Commands", Count: 1234},
			{ID: "5", Name: "File Formats"},
		})
	})
	r.config.Language = "es"
	output := captureCommandStdout(t, r.Sections)
	if !strings.Contains(output, "1.234 páginas") {
		t.Fatalf("section count was not localized: %q", output)
	}
}

func TestSections_Error(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})

	if err := r.Sections(); err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestPlatforms(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode([]api.Platform{
			{ID: "linux", Name: "Linux", Count: 1234},
			{ID: "macos", Name: "macOS"},
		})
	})
	r.config.Language = "es"
	output := captureCommandStdout(t, r.Platforms)
	if !strings.Contains(output, "1.234 páginas") {
		t.Fatalf("platform count was not localized: %q", output)
	}
}

func TestPlatforms_Error(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})

	if err := r.Platforms(); err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestHealthCheck_Healthy(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "healthy"})
	})

	if err := r.HealthCheck(); err != nil {
		t.Fatalf("HealthCheck: %v", err)
	}
}

func TestHealthCheck_Unhealthy(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "degraded"})
	})

	if err := r.HealthCheck(); err == nil {
		t.Fatal("HealthCheck() expected unhealthy status error")
	}
}

func TestHealthCheck_Error(t *testing.T) {
	r := newTestRunner(t, func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})

	if err := r.HealthCheck(); err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestDisplayWithPager_NoPagerFallsBackToPrint(t *testing.T) {
	r := &Runner{config: &Config{PagerMode: "always"}}
	if err := r.displayWithPager("hello world"); err != nil {
		t.Fatalf("displayWithPager: %v", err)
	}
}

func TestShouldPageOutput(t *testing.T) {
	tests := []struct {
		name           string
		mode           string
		content        string
		stdinTerminal  bool
		stdoutTerminal bool
		dumb           bool
		height         int
		format         string
		want           bool
	}{
		{name: "always pages short terminal output", mode: "always", content: "short", stdoutTerminal: true, want: true},
		{name: "always does not page redirected output", mode: "always", content: "short"},
		{name: "never does not page long output", mode: "never", content: "one\ntwo\nthree", stdinTerminal: true, stdoutTerminal: true, height: 2},
		{name: "auto does not page short output", mode: "auto", content: "one\ntwo", stdinTerminal: true, stdoutTerminal: true, height: 2},
		{name: "auto pages tall table output", mode: "auto", content: "one\ntwo\nthree", stdinTerminal: true, stdoutTerminal: true, height: 2, format: "table", want: true},
		{name: "auto pages tall plain output", mode: "auto", content: "one\ntwo\nthree", stdinTerminal: true, stdoutTerminal: true, height: 2, format: "plain", want: true},
		{name: "auto does not page redirected output", mode: "auto", content: "one\ntwo\nthree", stdinTerminal: true, height: 2, format: "table"},
		{name: "auto does not page without terminal stdin", mode: "auto", content: "one\ntwo\nthree", stdoutTerminal: true, height: 2, format: "table"},
		{name: "auto does not page dumb terminal", mode: "auto", content: "one\ntwo\nthree", stdinTerminal: true, stdoutTerminal: true, dumb: true, height: 2, format: "table"},
		{name: "auto does not page json output", mode: "auto", content: "one\ntwo\nthree", stdinTerminal: true, stdoutTerminal: true, height: 2, format: "json"},
		{name: "auto does not page without terminal height", mode: "auto", content: "one\ntwo\nthree", stdinTerminal: true, stdoutTerminal: true, format: "table"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := shouldPageOutput(test.mode, test.content, test.stdinTerminal, test.stdoutTerminal, test.dumb, test.height, test.format); got != test.want {
				t.Fatalf("shouldPageOutput() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestStripHTML(t *testing.T) {
	cases := map[string]string{
		"<p>Hello <b>world</b></p>":                              "Hello world",
		"<script>alert(1)</script>Visible text":                  "Visible text",
		"<style>.a{color:red}</style>Visible":                    "Visible",
		"A&nbsp;B &amp; C &lt;tag&gt; &quot;q&quot; &#39;s&#39;": "A B & C <tag> \"q\" 's'",
		"  multiple   spaces  ":                                  "multiple spaces",
		"":                                                       "",
	}
	for in, want := range cases {
		if got := stripHTML(in); got != want {
			t.Errorf("stripHTML(%q) = %q, want %q", in, got, want)
		}
	}
}
