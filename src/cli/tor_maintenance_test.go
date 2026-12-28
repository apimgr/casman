package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/config"
)

func TestTorControlURLUsesLoopbackForWildcardBind(t *testing.T) {
	for _, bind := range []string{"", "0.0.0.0", "[::]", "::"} {
		appConfig := &config.Config{Server: config.ServerConfig{Address: bind, Port: "64580", BaseURL: "/man"}}
		got, err := torControlBaseURL(&CLIConfig{}, appConfig)
		if err != nil {
			t.Fatalf("torControlBaseURL(%q): %v", bind, err)
		}
		if got.Host != "127.0.0.1:64580" || got.Path != "/man" {
			t.Errorf("torControlBaseURL(%q) = %s, want http://127.0.0.1:64580/man", bind, got)
		}
	}
}

func TestTorControlURLUsesHTTPSListenerInHTTPSOnlyMode(t *testing.T) {
	appConfig := &config.Config{Server: config.ServerConfig{Address: "192.0.2.10", Port: "none:8443", BaseURL: "/man"}}
	got, err := torControlBaseURL(&CLIConfig{}, appConfig)
	if err != nil {
		t.Fatalf("torControlBaseURL(): %v", err)
	}
	if got.String() != "https://127.0.0.1:8443/man" {
		t.Fatalf("torControlBaseURL() = %s, want https://127.0.0.1:8443/man", got)
	}
}

func TestTorControlRequestUsesEndpointWhenHealthIsDegraded(t *testing.T) {
	called := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/server/healthz":
			http.Error(w, "database degraded", http.StatusServiceUnavailable)
		case "/server/tor/status":
			called = true
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": map[string]any{"running": false}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	appConfig := &config.Config{Server: config.ServerConfig{Address: parsed.Hostname(), Port: parsed.Port(), SSL: config.SSLConfig{Enabled: true}}}
	data, status, err := requestTorEndpoint(&CLIConfig{}, appConfig, http.MethodGet, "/server/tor/status", nil)
	if err != nil {
		t.Fatalf("requestTorEndpoint() error = %v", err)
	}
	if !called || status != http.StatusOK || !strings.Contains(string(data), `"running":false`) {
		t.Fatalf("endpoint result called=%v status=%d data=%s", called, status, data)
	}
}

func TestTorMaintenanceUsageIsLocalized(t *testing.T) {
	output := captureCLIStderr(t, func() {
		if got := handleMaintenanceTor(&CLIConfig{Language: "es"}, &config.Config{}); got != 2 {
			t.Fatalf("handleMaintenanceTor() = %d, want 2", got)
		}
	})
	if !strings.Contains(output, "Uso: casman --maintenance tor") || strings.Contains(output, "Usage:") {
		t.Fatalf("Tor usage was not localized: %q", output)
	}
}

func TestTorMutationWithoutRunningServerUsesUnavailableExitCode(t *testing.T) {
	var exitCode int
	output := captureCLIStderr(t, func() {
		exitCode = handleMaintenanceTor(&CLIConfig{
			Language:        "en",
			Address:         "127.0.0.1",
			Port:            "1",
			MaintenanceArgs: []string{"restart"},
		}, &config.Config{})
	})
	if exitCode != 69 {
		t.Fatalf("handleMaintenanceTor() = %d, want 69 (EX_UNAVAILABLE)", exitCode)
	}
	if output != "Error: no running server detected — start the server first\n" {
		t.Fatalf("no-server error = %q", output)
	}
}

func TestTorMaintenanceLocalesHaveMatchingKeys(t *testing.T) {
	var expected map[string]any
	if err := json.Unmarshal(readTorLocale(t, "en"), &expected); err != nil {
		t.Fatal(err)
	}
	want := expected["cli"].(map[string]any)["tor_maintenance"].(map[string]any)
	for _, language := range []string{"de", "es", "fr", "it", "ar"} {
		var locale map[string]any
		if err := json.Unmarshal(readTorLocale(t, language), &locale); err != nil {
			t.Fatal(err)
		}
		got := locale["cli"].(map[string]any)["tor_maintenance"].(map[string]any)
		if len(got) != len(want) {
			t.Errorf("%s Tor translation has %d keys, want %d", language, len(got), len(want))
		}
		for key := range want {
			if _, ok := got[key]; !ok {
				t.Errorf("%s Tor translation is missing %q", language, key)
			}
		}
	}
}

func readTorLocale(t *testing.T, language string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "common", "i18n", "locales", language+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}
