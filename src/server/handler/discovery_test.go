package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/model"
	"github.com/go-chi/chi/v5"
)

func TestPublicDiscoveryRoutes(t *testing.T) {
	routes := []string{
		"GET /api/v1/server/healthz",
		"HEAD /api/v1/server/healthz",
		"POST /api/v1/server/contact",
		"GET /server/docs/swagger",
		"GET /server/metrics",
		"GET /api/v1/server/metrics/prometheus",
		"GET /api/v1/server/mcp",
		"GET /api/v1/server/preferences/tokens",
		"DELETE /api/v1/server/preferences/tokens/{id}",
		"GET /search",
	}
	want := []string{"GET /api/v1/server/healthz", "GET /server/docs/swagger", "GET /search"}
	if got := publicDiscoveryRoutes(routes); !reflect.DeepEqual(got, want) {
		t.Fatalf("publicDiscoveryRoutes() = %#v, want %#v", got, want)
	}
}

func TestCLIVersionsRequireChecksumMatch(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Paths.DataDir = t.TempDir()
	dir := filepath.Join(h.cfg.Paths.DataDir, "cli")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	filename := config.ProjectName + "-cli-linux-amd64"
	binaryPath := filepath.Join(dir, filename)
	binary := []byte("verified cli binary")
	if err := os.WriteFile(binaryPath, binary, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "version.txt"), []byte("1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(binary)
	checksum := hex.EncodeToString(digest[:]) + "  " + filename + "\n"
	if err := os.WriteFile(filepath.Join(dir, "sha256.txt"), []byte(checksum), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := h.cliVersions()["linux-amd64"]; got.Version != "1.2.3" || got.SHA256 != hex.EncodeToString(digest[:]) {
		t.Fatalf("verified CLI version = %+v", got)
	}
	router := chi.NewRouter()
	router.Get("/api/v1/cli/binaries/{filename}", h.APIClientBinary)
	download := httptest.NewRecorder()
	router.ServeHTTP(download, httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/"+filename, nil))
	if download.Code != http.StatusOK || download.Body.String() != string(binary) || download.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("verified CLI download = %d %q %v", download.Code, download.Body.String(), download.Header())
	}
	h.cfg.CLI = &config.CLIConfig{BinaryDownload: config.CLIBinaryDownloadConfig{RequireAuth: true}}
	unauthorized := httptest.NewRecorder()
	router.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/"+filename, nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("protected CLI download = %d, want 401", unauthorized.Code)
	}
	h.cfg.CLI = &config.CLIConfig{}
	if err := os.WriteFile(binaryPath, []byte("tampered binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := h.cliVersions(); len(got) != 0 {
		t.Fatalf("tampered CLI release was published: %+v", got)
	}
	tampered := httptest.NewRecorder()
	router.ServeHTTP(tampered, httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/"+filename, nil))
	if tampered.Code != http.StatusNotFound {
		t.Fatalf("tampered CLI download = %d, want 404", tampered.Code)
	}
}

func TestAPIAutodiscoverReturnsRequestOriginAndEmptyCLIInventory(t *testing.T) {
	t.Setenv("DOMAIN", "")
	h := newTestHandlers(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "https://public.example.com/api/autodiscover", nil)
	h.APIAutodiscover(w, r)
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			API     struct {
				CurrentVersion string `json:"current_version"`
			} `json:"api"`
			URLs []string `json:"urls"`
			CLI  map[string]struct {
				Version string `json:"version"`
				SHA256  string `json:"sha256"`
			} `json:"cli_versions"`
			Onion string `json:"onion"`
			I2P   string `json:"i2p"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || !response.OK {
		t.Fatalf("autodiscover response = %d %s", w.Code, w.Body.String())
	}
	if response.Data.Name != config.ProjectName || response.Data.Version != h.version || response.Data.API.CurrentVersion != "v1" {
		t.Fatalf("autodiscover identity = %+v", response.Data)
	}
	if !reflect.DeepEqual(response.Data.URLs, []string{"https://public.example.com"}) {
		t.Fatalf("autodiscover URLs = %#v", response.Data.URLs)
	}
	if response.Data.CLI == nil || len(response.Data.CLI) != 0 || response.Data.Onion != "" || response.Data.I2P != "" {
		t.Fatalf("autodiscover exposed disabled/unavailable data: %+v", response.Data)
	}
}

func TestAPIAutodiscoverPublishesRunningOptedInOverlayAddresses(t *testing.T) {
	previous := torBackend
	SetTorBackend(staticTorBackend{status: "healthy", onion: strings.Repeat("a", 56) + ".onion", active: true})
	t.Cleanup(func() { SetTorBackend(previous) })
	h := newTestHandlers(t)
	h.cfg.Server.Tor = &config.TorConfig{Expose: true}
	h.cfg.Server.I2P = &config.I2PConfig{Expose: true}
	i2pHost := strings.Repeat("b", 52) + ".b32.i2p"
	h.SetI2PHealthBackend(testI2PHealthBackend{info: model.I2PInfo{Enabled: true, Running: true, Hostname: i2pHost}})
	w := httptest.NewRecorder()
	h.APIAutodiscover(w, httptest.NewRequest(http.MethodGet, "https://public.example.com/api/autodiscover", nil))
	var response struct {
		Data struct {
			Onion string `json:"onion"`
			I2P   string `json:"i2p"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Data.Onion != strings.Repeat("a", 56)+".onion" || response.Data.I2P != i2pHost {
		t.Fatalf("autodiscover overlay addresses = %+v", response.Data)
	}
}

func TestSanitizeLLMSMarkdown(t *testing.T) {
	got := sanitizeLLMSMarkdown(`<script>alert(1)</script> [bad](javascript:alert) [local](/server/help) [secure](https://example.test/docs)`)
	if strings.Contains(got, "<script>") || strings.Contains(got, "javascript:") {
		t.Fatalf("unsafe markup or link remained: %q", got)
	}
	if !strings.Contains(got, "&lt;script&gt;") || !strings.Contains(got, "[local](/server/help)") || !strings.Contains(got, "[secure](https://example.test/docs)") {
		t.Fatalf("safe content was not preserved: %q", got)
	}
}

func TestLLMsTxtUsesRequestOriginAndRouteSummaries(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.Contact.General.Email = "api@example.test"
	h.cfg.Server.Contact.Security.Email = "security@example.test"
	h.cfg.Web.LLMs.IncludeSchemas = true
	h.cfg.Web.LLMs.CustomSections = []config.LLMsCustomSection{{Title: "More", Content: "[safe](/server/help) [bad](javascript:alert)"}}
	h.cfg.Server.RateLimit = config.RateLimitConfig{
		Read:        config.RateLimitWindow{Requests: 75, Window: 30},
		Write:       config.RateLimitWindow{Requests: 8, Window: 60},
		Health:      config.RateLimitWindow{Requests: 100, Window: 60},
		GlobalBurst: 180,
	}
	h.SetListedEndpoints([]DiscoveryEndpoint{{
		Method: "GET", Path: "/api/v1/search", Summary: "Search manual pages", Auth: "none",
		RequestDetails: []string{"q (query, string)"}, ResponseDetails: []string{"200: Search results"},
		ResponseModel: "SearchResults", PrimaryFields: []string{"results", "total"},
	}})
	r := httptest.NewRequest(http.MethodGet, "http://public.example.com/.well-known/llms.txt", nil)
	w := httptest.NewRecorder()
	h.LLMsTxt(w, r)
	body := w.Body.String()
	for _, want := range []string{
		"Base URL: http://public.example.com/api/v1",
		"Authentication: REST reads are public; an owner Bearer token links created resources to you. Get one from POST http://public.example.com/api/v1/server/preferences/tokens/primary or the New token button on http://public.example.com/server/preferences/tokens, then create one linked token per MCP client there.",
		"MCP: http://public.example.com/mcp",
		"Rate limit: 180 requests/minute",
		"Detailed limits: read 75/30s, write 8/60s, health 100/60s, global burst 180/minute.",
		"GET /api/v1/search - Search manual pages (none)",
		"Parameters: q (query, string)",
		"Responses: 200: Search results",
		"Response model: SearchResults",
		"Primary fields: results, total",
		"API issues: api@example.test",
		"Security: security@example.test",
		"[safe](/server/help)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("llms.txt missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, "javascript:") {
		t.Fatalf("llms.txt retained unsafe custom link: %s", body)
	}
}

func TestLLMsTxtUsesLocalizedBrandingDescription(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.Branding.Description = config.LocalizedText{Entries: []config.LocalizedTextEntry{{Language: "en", Text: "English catalog description"}, {Language: "es", Text: "Descripción del catálogo en español"}}}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "http://public.example.com/.well-known/llms.txt?lang=es", nil)
	h.LLMsTxt(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "> Descripción del catálogo en español") {
		t.Fatalf("localized llms.txt branding description missing: status=%d body=%q", w.Code, w.Body.String())
	}
}

func TestLLMsTxtLocalizesStaticDiscoveryText(t *testing.T) {
	h := newTestHandlers(t)
	r := httptest.NewRequest(http.MethodGet, "http://public.example.com/.well-known/llms.txt?lang=es", nil)
	w := httptest.NewRecorder()
	h.LLMsTxt(w, r)
	body := w.Body.String()
	for _, want := range []string{"URL base:", "Autenticación:", "Límite de solicitudes:", "## Capacidades", "Comprobación del estado"} {
		if !strings.Contains(body, want) {
			t.Errorf("Spanish llms.txt is missing %q: %s", want, body)
		}
	}
}

func TestLLMsTxtOmitsUnconfiguredContacts(t *testing.T) {
	h := newTestHandlers(t)
	r := httptest.NewRequest(http.MethodGet, "http://public.example.com/.well-known/llms.txt", nil)
	w := httptest.NewRecorder()
	h.LLMsTxt(w, r)

	if body := w.Body.String(); strings.Contains(body, "## Contact") || strings.Contains(body, "Not configured") {
		t.Fatalf("llms.txt contains contact placeholders without configured addresses: %s", body)
	}
}
