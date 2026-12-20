package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/client/cmd"
	"github.com/apimgr/casman/src/paths"
)

func testClientConfigProfile(t *testing.T, name string) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	defaultPath, err := defaultClientConfigPath()
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Dir(defaultPath)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(directory, name+".yml")
}

func testFileOwnership(info os.FileInfo) []any {
	stat := reflect.ValueOf(info.Sys()).Elem()
	ownership := make([]any, 0, 2)
	for _, field := range []string{"Uid", "Gid"} {
		value := stat.FieldByName(field)
		if value.IsValid() {
			ownership = append(ownership, value.Interface())
		}
	}
	return ownership
}

func TestResolveServerAddressAcceptsMissingInitialConfig(t *testing.T) {
	configPath := testClientConfigProfile(t, "selected")
	t.Setenv("CASMAN_SERVER_PRIMARY", "")
	t.Setenv("DOMAIN", "")
	t.Setenv("PORT", "")
	previous := OfficialSite
	OfficialSite = ""
	t.Cleanup(func() { OfficialSite = previous })
	cfg := &cmd.Config{ConfigPath: configPath, Timeout: time.Second}
	tried, err := resolveServerAddress(cfg, clientFlags{})
	if err != nil || cfg.ServerURL != "" || len(tried) != 0 {
		t.Fatalf("resolve missing config = (%q, %#v, %v), want no candidate and no error", cfg.ServerURL, tried, err)
	}
	if _, err := os.Stat(configPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing config stat error = %v, want no file", err)
	}
}

func TestResolveServerAddressSkipsUnverifiedConfiguredServer(t *testing.T) {
	configured := newAutodiscoverServer(t, `{"ok":true,"data":{"name":"somewhere-else"}}`, http.StatusOK)
	official := newAutodiscoverServer(t, fmt.Sprintf(`{"ok":true,"data":{"name":%q}}`, paths.ProjectName), http.StatusOK)
	configPath := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  primary: "+configured.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_SERVER_PRIMARY", "")
	t.Setenv("DOMAIN", "")
	t.Setenv("PORT", "")
	previous := OfficialSite
	OfficialSite = official.URL
	t.Cleanup(func() { OfficialSite = previous })
	cfg := &cmd.Config{ConfigPath: configPath, Timeout: time.Second}

	tried, err := resolveServerAddress(cfg, clientFlags{})
	if err != nil {
		t.Fatalf("resolve server: %v", err)
	}
	if cfg.ServerURL != official.URL {
		t.Fatalf("resolved server = %q, want verified OfficialSite %q", cfg.ServerURL, official.URL)
	}
	if len(tried) != 2 || tried[0] != configured.URL || tried[1] != official.URL {
		t.Fatalf("tried candidates = %#v", tried)
	}
	stored, err := loadClientConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := configValue(stored, "server", "primary"); got != configured.URL {
		t.Fatalf("configured server was changed after a skipped candidate: %q", got)
	}
}

func TestResolveServerAddressExplicitEnvironmentFailureStopsFallback(t *testing.T) {
	explicit := newAutodiscoverServer(t, `{"ok":true,"data":{"name":"other"}}`, http.StatusOK)
	validFallback := newAutodiscoverServer(t, fmt.Sprintf(`{"ok":true,"data":{"name":%q}}`, paths.ProjectName), http.StatusOK)
	configPath := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  primary: "+validFallback.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_SERVER_PRIMARY", explicit.URL)
	t.Setenv("DOMAIN", "")
	previous := OfficialSite
	OfficialSite = validFallback.URL
	t.Cleanup(func() { OfficialSite = previous })
	cfg := &cmd.Config{ConfigPath: configPath, Timeout: time.Second, Language: "es"}

	_, err := resolveServerAddress(cfg, clientFlags{})
	if err == nil || !strings.Contains(err.Error(), "CASMAN_SERVER_PRIMARY") || !strings.Contains(err.Error(), "no identificó") || strings.Contains(err.Error(), "did not identify") {
		t.Fatalf("explicit environment failure = %v, want a Spanish error naming CASMAN_SERVER_PRIMARY", err)
	}
	if cfg.ServerURL != "" {
		t.Fatalf("failed explicit server was retained: %q", cfg.ServerURL)
	}
}

func TestResolveServerAddressInvalidExplicitURLUsesResolvedLanguage(t *testing.T) {
	t.Setenv("CASMAN_SERVER_PRIMARY", "")
	t.Setenv("DOMAIN", "")
	previous := OfficialSite
	OfficialSite = ""
	t.Cleanup(func() { OfficialSite = previous })
	cfg := &cmd.Config{ConfigPath: filepath.Join(t.TempDir(), "cli.yml"), Timeout: time.Second, Language: "fr"}
	_, err := resolveServerAddress(cfg, clientFlags{serverURL: "not a URL", serverSet: true})
	if err == nil || !strings.Contains(err.Error(), "--server") || !strings.Contains(err.Error(), "doit être une URL HTTP ou HTTPS valide") || strings.Contains(err.Error(), "is not a valid") {
		t.Fatalf("invalid explicit URL error = %v, want a French validation error naming --server", err)
	}
}

func TestResolveServerAddressValidatesThenPersistsServerFlag(t *testing.T) {
	server := newAutodiscoverServer(t, fmt.Sprintf(`{"ok":true,"data":{"name":%q}}`, paths.ProjectName), http.StatusOK)
	configPath := testClientConfigProfile(t, "selected")
	if err := os.WriteFile(configPath, []byte("server:\n  primary: \"\"\noutput:\n  format: json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_SERVER_PRIMARY", "")
	t.Setenv("DOMAIN", "")
	t.Setenv("PORT", "")
	cfg := &cmd.Config{ConfigPath: configPath, Timeout: time.Second}
	flags := clientFlags{serverURL: server.URL, serverSet: true}

	if _, err := resolveServerAddress(cfg, flags); err != nil {
		t.Fatalf("resolve validated flag: %v", err)
	}
	if cfg.ServerURL != server.URL {
		t.Fatalf("resolved server = %q, want %q", cfg.ServerURL, server.URL)
	}
	stored, err := loadClientConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := configValue(stored, "server", "primary"); got != server.URL {
		t.Fatalf("validated server flag was not saved: %q", got)
	}
	if got := configValue(stored, "output", "format"); got != "json" {
		t.Fatalf("unrelated config changed: output.format=%q", got)
	}
}

func TestResolveServerAddressDoesNotOverwriteValidSavedServer(t *testing.T) {
	flagServer := newAutodiscoverServer(t, fmt.Sprintf(`{"ok":true,"data":{"name":%q}}`, paths.ProjectName), http.StatusOK)
	savedServer := "https://saved.example"
	configPath := testClientConfigProfile(t, "selected")
	if err := os.WriteFile(configPath, []byte("server:\n  primary: "+savedServer+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_SERVER_PRIMARY", "")
	t.Setenv("DOMAIN", "")
	cfg := &cmd.Config{ConfigPath: configPath, Timeout: time.Second}
	if _, err := resolveServerAddress(cfg, clientFlags{serverURL: flagServer.URL, serverSet: true}); err != nil {
		t.Fatalf("resolve validated flag: %v", err)
	}
	stored, err := loadClientConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := configValue(stored, "server", "primary"); got != savedServer {
		t.Fatalf("valid saved server was replaced: %q", got)
	}
}

func TestResolveServerAddressDoesNotPersistToExternalConfig(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix mode bits are unavailable on Windows")
	}
	server := newAutodiscoverServer(t, fmt.Sprintf(`{"ok":true,"data":{"name":%q}}`, paths.ProjectName), http.StatusOK)
	path := filepath.Join(t.TempDir(), "external.yml")
	contents := []byte("server:\n  primary: \"\"\n")
	if err := os.WriteFile(path, contents, 0o640); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_SERVER_PRIMARY", "")
	t.Setenv("DOMAIN", "")
	t.Setenv("PORT", "")
	cfg := &cmd.Config{ConfigPath: path, Timeout: time.Second}
	if _, err := resolveServerAddress(cfg, clientFlags{serverURL: server.URL, serverSet: true}); err != nil {
		t.Fatalf("resolve external --server: %v", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, contents) || before.Mode() != after.Mode() || !reflect.DeepEqual(testFileOwnership(before), testFileOwnership(after)) {
		t.Fatalf("external config changed: bytesSame=%t modeSame=%t ownerSame=%t", reflect.DeepEqual(got, contents), before.Mode() == after.Mode(), reflect.DeepEqual(testFileOwnership(before), testFileOwnership(after)))
	}
}

func TestDomainServerURL(t *testing.T) {
	for _, test := range []struct {
		domain string
		port   string
		want   string
		ok     bool
	}{
		{domain: "example.test", want: "https://example.test", ok: true},
		{domain: "example.test", port: "80", want: "http://example.test:80", ok: true},
		{domain: "example.test", port: "8443", want: "https://example.test:8443", ok: true},
		{domain: "http://example.test/path", port: "8080", want: "https://example.test:8080", ok: true},
		{domain: "https://Example.test.:443/path", want: "https://example.test", ok: true},
		{domain: "[::1]", port: "80", want: "http://[::1]:80", ok: true},
		{domain: "example.test", port: "bad", ok: false},
		{domain: "", ok: false},
	} {
		got, ok := domainServerURL(test.domain, test.port)
		if got != test.want || ok != test.ok {
			t.Errorf("domainServerURL(%q, %q) = %q, %t; want %q, %t", test.domain, test.port, got, ok, test.want, test.ok)
		}
	}
}

func TestServerAutodiscoverRequiresProjectIdentity(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
		code int
		want bool
	}{
		{name: "matching project", body: fmt.Sprintf(`{"ok":true,"data":{"name":%q}}`, paths.ProjectName), code: http.StatusOK, want: true},
		{name: "wrong project", body: `{"ok":true,"data":{"name":"other"}}`, code: http.StatusOK},
		{name: "not ok", body: fmt.Sprintf(`{"ok":false,"data":{"name":%q}}`, paths.ProjectName), code: http.StatusOK},
		{name: "html", body: "<html>not this service</html>", code: http.StatusOK},
		{name: "not found", body: "{}", code: http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := newAutodiscoverServer(t, test.body, test.code)
			got, err := serverAutodiscoverMatches(server.URL, time.Second)
			if test.code == http.StatusOK && test.name == "html" {
				if err == nil {
					t.Fatal("HTML discovery body unexpectedly decoded")
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("serverAutodiscoverMatches = %t, %v; want %t, nil", got, err, test.want)
			}
		})
	}
}

func newAutodiscoverServer(t *testing.T, body string, status int) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/autodiscover" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return server
}
