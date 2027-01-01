package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/paths"
)

func TestCompareClientVersions(t *testing.T) {
	cases := []struct {
		name      string
		current   string
		published string
		want      int
		valid     bool
	}{
		{"stable older", "1.2.3", "1.3.0", -1, true},
		{"stable newer", "2.0.0", "1.9.9", 1, true},
		{"stable equal", "1.2.3", "1.2.3", 0, true},
		{"beta older", "20261130120000-beta", "20261130120001-beta", -1, true},
		{"beta newer", "20261130120002-beta", "20261130120001-beta", 1, true},
		{"devel exact", "a1b2c3d", "a1b2c3d", 0, true},
		{"devel mismatch", "a1b2c3d", "e4f5a6b", -1, false},
		{"format mismatch", "1.2.3", "20261130120000-beta", -1, false},
		{"invalid beta", "2026113012000x-beta", "20261130120001-beta", -1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, valid := compareClientVersions(tc.current, tc.published)
			if got != tc.want || valid != tc.valid {
				t.Fatalf("compareClientVersions(%q, %q) = (%d, %t), want (%d, %t)", tc.current, tc.published, got, valid, tc.want, tc.valid)
			}
		})
	}
}

func TestStalledResponseBodyClosesAfterStallInterval(t *testing.T) {
	reader, writer := io.Pipe()
	t.Cleanup(func() {
		if err := writer.Close(); err != nil {
			t.Errorf("close pipe writer: %v", err)
		}
	})
	body := &stalledResponseBody{body: reader, stall: 10 * time.Millisecond}
	result := make(chan error, 1)
	go func() {
		_, err := body.Read(make([]byte, 1))
		result <- err
	}()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("stalled response read succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("stalled response body was not closed")
	}
}

func TestClientUpdateRequestCarriesOnlyConfiguredBearerToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer owner-token" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("User-Agent") != "casman-cli/"+Version {
			t.Errorf("User-Agent = %q", r.Header.Get("User-Agent"))
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	response, err := clientUpdateRequest(server.Client(), http.MethodGet, server.URL, "owner-token")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
}

func TestRunClientUpdateAllowsLoopbackHTTPDiscoveryWithoutBinaryDownload(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("request path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"ok":true,"data":{"api":{"current_version":"v1"},"cli_versions":{}}}`)
	}))
	defer server.Close()

	done, err := runClientUpdate(server.URL, "v1", Version, "", "false", "", time.Second, "en")
	if err != nil || done {
		t.Fatalf("runClientUpdate() = (%t, %v), want (false, nil)", done, err)
	}
}

func TestInstallClientUpdateRejectsHTTPBinaryDownloads(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	err = installClientUpdate(server.Client(), base, "v1", "linux-amd64", "", cliRelease{})
	if err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("installClientUpdate() error = %v, want HTTPS rejection", err)
	}
}

func TestInstallClientUpdateDownloadsVerifiesAndReplaces(t *testing.T) {
	newBinary := []byte("verified client release")
	digest := fmt.Sprintf("%x", sha256.Sum256(newBinary))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantPath := "/api/v1/cli/binaries/" + paths.ProjectName + "-cli-linux-amd64"
		if runtime.GOOS == "windows" {
			wantPath += ".exe"
		}
		if r.URL.Path != wantPath {
			t.Errorf("download path = %q, want %q", r.URL.Path, wantPath)
		}
		if r.Header.Get("Authorization") != "Bearer owner-token" {
			t.Errorf("download Authorization = %q", r.Header.Get("Authorization"))
		}
		_, _ = w.Write(newBinary)
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	tempRoot := t.TempDir()
	currentPath := filepath.Join(t.TempDir(), paths.ProjectName+"-cli")
	if err := os.WriteFile(currentPath, []byte("old client release"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CASMAN_CLI_UPDATE_COMPLETED", "")
	t.Cleanup(func() { _ = os.Unsetenv("CASMAN_CLI_UPDATE_COMPLETED") })
	restarted := false
	err = installClientUpdateAt(server.Client(), base, "v1", "linux-amd64", "owner-token", cliRelease{Version: "1.2.4", SHA256: digest}, tempRoot, currentPath, func(current, staged string) error {
		return os.Rename(staged, current)
	}, func() error {
		restarted = true
		return nil
	})
	if err != nil {
		t.Fatalf("installClientUpdateAt() error = %v", err)
	}
	if !restarted {
		t.Fatal("successful client update did not restart")
	}
	installed, err := os.ReadFile(currentPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(installed) != string(newBinary) {
		t.Fatalf("installed bytes = %q, want %q", installed, newBinary)
	}
}

func TestInstallClientUpdateReportsInstallPermissionFailure(t *testing.T) {
	newBinary := []byte("verified client release")
	digest := fmt.Sprintf("%x", sha256.Sum256(newBinary))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(newBinary)
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	currentPath := filepath.Join(t.TempDir(), paths.ProjectName+"-cli")
	if err := os.WriteFile(currentPath, []byte("old client release"), 0o700); err != nil {
		t.Fatal(err)
	}
	err = installClientUpdateAt(server.Client(), base, "v1", "linux-amd64", "", cliRelease{Version: "1.2.4", SHA256: digest}, t.TempDir(), currentPath, func(string, string) error {
		return os.ErrPermission
	}, func() error {
		t.Fatal("restart ran after install permission failure")
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "you do not have permission to update "+currentPath) {
		t.Fatalf("install permission error = %v", err)
	}
	installed, err := os.ReadFile(currentPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(installed) != "old client release" {
		t.Fatalf("installed binary changed after permission failure: %q", installed)
	}
}

func TestInstallClientUpdateRejectsChecksumMismatch(t *testing.T) {
	newBinary := []byte("unverified client release")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(newBinary)
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", t.TempDir())
	currentPath := filepath.Join(t.TempDir(), paths.ProjectName+"-cli")
	if err := os.WriteFile(currentPath, []byte("old client release"), 0o700); err != nil {
		t.Fatal(err)
	}
	replaced := false
	err = installClientUpdateAt(server.Client(), base, "v1", "linux-amd64", "", cliRelease{Version: "1.2.4", SHA256: strings.Repeat("0", 64)}, t.TempDir(), currentPath, func(string, string) error {
		replaced = true
		return nil
	}, func() error { return nil })
	if err == nil || !strings.Contains(err.Error(), "checksum does not match") {
		t.Fatalf("checksum mismatch error = %v", err)
	}
	if replaced {
		t.Fatal("binary replacement ran after a checksum mismatch")
	}
	installed, err := os.ReadFile(currentPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(installed) != "old client release" {
		t.Fatalf("installed binary changed after checksum mismatch: %q", installed)
	}
}

func TestLoopbackHTTPServerValidation(t *testing.T) {
	for _, test := range []struct {
		server string
		want   bool
	}{
		{"http://127.0.0.1:64580", true},
		{"http://[::1]:64580", true},
		{"http://localhost:64580", true},
		{"http://example.com", false},
		{"https://example.com", false},
	} {
		t.Run(test.server, func(t *testing.T) {
			parsed, err := url.Parse(test.server)
			if err != nil {
				t.Fatal(err)
			}
			if got := isLoopbackHTTP(parsed); got != test.want {
				t.Fatalf("isLoopbackHTTP(%q) = %t, want %t", test.server, got, test.want)
			}
		})
	}
}
