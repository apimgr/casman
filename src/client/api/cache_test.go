package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
)

func TestResponseCacheReusesPrivateSuccessfulGETResponses(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	}))
	defer server.Close()
	directory := t.TempDir()
	client := NewConfigured(server.URL, "owner-a", "v1", time.Second, 0, 0)
	if err := client.ConfigureResponseCache(directory, true, time.Minute, 1<<20); err != nil {
		t.Fatal(err)
	}
	first, err := client.doRequest(http.MethodGet, server.URL+"/health")
	if err != nil {
		t.Fatal(err)
	}
	second, err := client.doRequest(http.MethodGet, server.URL+"/health")
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) || requests.Load() != 1 {
		t.Fatalf("cache response/count = %q/%q and %d; want same response and one request", first, second, requests.Load())
	}
	httpDirectory := filepath.Join(directory, "http")
	info, err := os.Stat(httpDirectory)
	if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatalf("cache directory permissions = %v, %v; want 0700", info, err)
	}
	entries, err := os.ReadDir(httpDirectory)
	if err != nil || len(entries) != 1 {
		t.Fatalf("cache entries = %d, %v; want one entry", len(entries), err)
	}
	fileInfo, err := entries[0].Info()
	if err != nil || runtime.GOOS != "windows" && fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("cache file permissions = %v, %v; want 0600", fileInfo, err)
	}

	client.Token = "owner-b"
	if _, err := client.doRequest(http.MethodGet, server.URL+"/health"); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 2 {
		t.Fatalf("token-scoped cache reused another owner's entry; request count = %d", requests.Load())
	}
}

func TestResponseCacheExpiresEntries(t *testing.T) {
	cache, err := newResponseCache(t.TempDir(), "en", time.Minute, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	requestURL := "https://example.test/api/v1/health"
	key := cacheKey{Method: http.MethodGet, URL: requestURL, Accept: "application/json", AcceptLanguage: "en", TokenHash: tokenDigest("")}
	cache.Put(cachedResponse{Key: key, ExpiresAt: time.Now().Add(-time.Second), Body: []byte(`{"status":"healthy"}`)})
	path := cache.path(key)
	data, err := json.Marshal(cachedResponse{Key: key, ExpiresAt: time.Now().Add(-time.Second), Body: []byte("stale")})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if response, ok := cache.Get(key); !ok || time.Now().Before(response.ExpiresAt) {
		t.Fatal("expired response metadata was unavailable for revalidation")
	}
	if _, err := os.Stat(filepath.Clean(path)); err != nil {
		t.Fatalf("expired response was removed before revalidation: %v", err)
	}
}

func TestResponseCacheConfigurationErrorsAreLocalized(t *testing.T) {
	for _, language := range []string{"en", "es", "fr", "de", "it", "ar"} {
		t.Run(language, func(t *testing.T) {
			cases := []struct {
				name      string
				directory string
				ttl       time.Duration
				maxBytes  int64
				key       string
			}{
				{"empty directory", "", time.Minute, 1 << 20, "response_cache_directory_empty"},
				{"invalid lifetime", t.TempDir(), 0, 1 << 20, "response_cache_ttl_invalid"},
				{"invalid size", t.TempDir(), time.Minute, 0, "response_cache_size_invalid"},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					_, err := newResponseCache(tc.directory, language, tc.ttl, tc.maxBytes)
					if err == nil || err.Error() != i18n.Translate(language, "cli.client_config."+tc.key) {
						t.Errorf("cache configuration error = %v", err)
					}
				})
			}

			file := filepath.Join(t.TempDir(), "not-a-directory")
			if err := os.WriteFile(file, []byte("file"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := newResponseCache(filepath.Join(file, "cache"), language, time.Minute, 1<<20)
			if err == nil || err.Error() != i18n.Translate(language, "cli.client_config.response_cache_directory_create_failed") {
				t.Fatalf("cache creation error = %v", err)
			}
			if errors.Unwrap(err) == nil {
				t.Fatalf("cache creation error does not preserve its cause: %v", err)
			}
		})
	}
}

func TestResponseCacheReusesSuccessfulGetResponses(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	}))
	defer server.Close()
	client := New(server.URL, "token")
	if err := client.ConfigureResponseCache(t.TempDir(), true, time.Minute, 1<<20); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/autodiscover", "/api/v1/server/healthz", "/api/v1/server/auth/check"} {
		for range 2 {
			if _, err := client.doRequest(http.MethodGet, server.URL+path); err != nil {
				t.Fatal(err)
			}
		}
	}
	if requests.Load() != 3 {
		t.Fatalf("successful GET response request count = %d, want 3", requests.Load())
	}
}

func TestResponseCacheRevalidatesExpiredEntries(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			w.Header().Set("ETag", `"v1"`)
			w.Header().Set("Cache-Control", "max-age=0")
			_, _ = w.Write([]byte("cached body"))
			return
		}
		if r.Header.Get("If-None-Match") != `"v1"` {
			t.Errorf("If-None-Match = %q, want v1", r.Header.Get("If-None-Match"))
		}
		w.Header().Set("Cache-Control", "max-age=60")
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()
	client := NewConfigured(server.URL, "token", "v1", time.Second, 0, 0)
	if err := client.ConfigureResponseCache(t.TempDir(), true, time.Minute, 1<<20); err != nil {
		t.Fatal(err)
	}
	first, err := client.doRequest(http.MethodGet, server.URL+"/resource")
	if err != nil {
		t.Fatal(err)
	}
	second, err := client.doRequest(http.MethodGet, server.URL+"/resource")
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != "cached body" || string(second) != string(first) || requests.Load() != 2 {
		t.Fatalf("revalidated response/count = %q/%q and %d", first, second, requests.Load())
	}
}

func TestResponseCacheDoesNotStoreNoStoreResponses(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Cache-Control", "private, no-store")
		_, _ = w.Write([]byte("private"))
	}))
	defer server.Close()
	client := NewConfigured(server.URL, "token", "v1", time.Second, 0, 0)
	if err := client.ConfigureResponseCache(t.TempDir(), true, time.Minute, 1<<20); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := client.doRequest(http.MethodGet, server.URL+"/resource"); err != nil {
			t.Fatal(err)
		}
	}
	if requests.Load() != 2 {
		t.Fatalf("no-store response request count = %d, want 2", requests.Load())
	}
}

func TestSuccessfulMutationInvalidatesServerAndTokenEntries(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(r.Method))
	}))
	defer server.Close()
	client := NewConfigured(server.URL, "token", "v1", time.Second, 0, 0)
	if err := client.ConfigureResponseCache(t.TempDir(), true, time.Minute, 1<<20); err != nil {
		t.Fatal(err)
	}
	resource := server.URL + "/resource"
	if _, err := client.doRequest(http.MethodGet, resource); err != nil {
		t.Fatal(err)
	}
	if _, err := client.doRequest(http.MethodPost, server.URL+"/mutate"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.doRequest(http.MethodGet, resource); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 3 {
		t.Fatalf("request count after mutation = %d, want 3", requests.Load())
	}
}
