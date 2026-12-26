package blocklist

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/common/urlutil"
)

func TestInitializeLoadsSourcesAndPublishesFreshHealth(t *testing.T) {
	directory := t.TempDir()
	manager := NewManager(Config{
		Directory: directory, Enabled: true, AutoUpdate: true,
		Trusted: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		Sources: []Source{{ID: "abuse", Type: SourceDomain, URL: "https://lists.example.test/domains", Format: FormatPlain, Enabled: true}},
	})
	manager.clock = func() time.Time { return time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC) }
	manager.fetch = func(_ context.Context, rawURL string) ([]byte, error) {
		if rawURL == FireholURL {
			return []byte("203.0.113.9\n198.51.100.10\n10.0.0.0/8\n"), nil
		}
		return []byte("bad.example.test\n*.malware.example\n"), nil
	}
	if err := manager.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	if source, matched := manager.MatchIP(netip.MustParseAddr("203.0.113.9")); !matched || source != FireholID {
		t.Fatalf("public blocked IP match = %q/%t", source, matched)
	}
	if _, matched := manager.MatchIP(netip.MustParseAddr("10.1.2.3")); matched {
		t.Fatal("private range was retained from the downloaded list")
	}
	if source, matched := manager.MatchDomain("api.malware.example"); !matched || source != "abuse" {
		t.Fatalf("domain match = %q/%t", source, matched)
	}
	if _, matched := manager.MatchDomain("malware.example"); matched {
		t.Fatal("wildcard matched its base domain")
	}
	for key, status := range manager.HealthStatus() {
		if status != "ok" {
			t.Errorf("health %s = %q, want ok", key, status)
		}
	}
	if _, err := os.Stat(filepath.Join(directory, FireholID+".last_updated")); err != nil {
		t.Fatalf("built-in freshness marker missing: %v", err)
	}
}

func TestFailedRefreshKeepsLastGoodSourceAndDegradesHealth(t *testing.T) {
	directory := t.TempDir()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	manager := NewManager(Config{Directory: directory, Enabled: true, Sources: []Source{{ID: "custom", Type: SourceIP, URL: "https://lists.example.test/ips", Enabled: true}}})
	manager.clock = func() time.Time { return now }
	manager.fetch = func(_ context.Context, rawURL string) ([]byte, error) {
		if rawURL == FireholURL {
			return []byte("203.0.113.7\n"), nil
		}
		return []byte("203.0.113.8\n"), nil
	}
	if err := manager.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	manager.fetch = func(context.Context, string) ([]byte, error) { return []byte("invalid\n"), nil }
	if err := manager.Update(context.Background(), true); err == nil {
		t.Fatal("invalid refresh succeeded")
	}
	if source, matched := manager.MatchIP(netip.MustParseAddr("203.0.113.8")); !matched || source != "custom" {
		t.Fatalf("last good rule was lost after failed refresh: %q/%t", source, matched)
	}
	if got := manager.HealthStatus()["blocklist_custom"]; got != "degraded" {
		t.Fatalf("health = %q, want degraded", got)
	}
	data, err := os.ReadFile(filepath.Join(directory, "custom.txt"))
	if err != nil || string(data) != "203.0.113.8\n" {
		t.Fatalf("cached last good source = %q, %v", data, err)
	}
}

func TestUpdateAttemptIsThrottledPerSource(t *testing.T) {
	manager := NewManager(Config{Directory: t.TempDir(), Enabled: true, Sources: []Source{{ID: "custom", Type: SourceIP, URL: "https://lists.example.test/ips", Enabled: true}}})
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	manager.clock = func() time.Time { return now }
	requests := 0
	manager.fetch = func(context.Context, string) ([]byte, error) {
		requests++
		return nil, errors.New("offline")
	}
	if err := manager.Update(context.Background(), false); err == nil {
		t.Fatal("first update should report the download error")
	}
	if err := manager.Update(context.Background(), false); err != nil {
		t.Fatalf("throttled update = %v, want no new attempt", err)
	}
	if requests != 2 {
		t.Fatalf("requests = %d, want one per built-in and custom source", requests)
	}
}

func TestOversizedDownloadHasStableFailureReason(t *testing.T) {
	manager := NewManager(Config{Directory: t.TempDir(), Enabled: true, Sources: []Source{{ID: "custom", Type: SourceIP, URL: "https://lists.example.test/ips", Enabled: true}}})
	manager.fetch = func(context.Context, string) ([]byte, error) {
		return nil, errors.New("remote file exceeds transfer limit")
	}
	if err := manager.Update(context.Background(), true); err == nil {
		t.Fatal("oversized download unexpectedly succeeded")
	}
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	if got := manager.sources["custom"].lastError; got != "too_large" {
		t.Fatalf("last_error=%q, want too_large", got)
	}
}

func TestGoneSourceWarnsOncePerDayAndKeepsBlocklistDegraded(t *testing.T) {
	manager := NewManager(Config{Directory: t.TempDir(), Enabled: true, Sources: []Source{{ID: "custom", Type: SourceIP, URL: "https://lists.example.test/ips", Enabled: true}}})
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	manager.clock = func() time.Time { return now }
	manager.fetch = func(context.Context, string) ([]byte, error) {
		return nil, &urlutil.HTTPStatusError{URL: "https://lists.example.test/ips", StatusCode: http.StatusGone}
	}
	previousOutput := log.Writer()
	var output bytes.Buffer
	log.SetOutput(&output)
	defer log.SetOutput(previousOutput)
	for range 2 {
		if err := manager.Update(context.Background(), true); err == nil {
			t.Fatal("HTTP 410 update unexpectedly succeeded")
		}
	}
	if got := strings.Count(output.String(), "Data source custom is gone: HTTP 410"); got != 1 {
		t.Fatalf("gone warning count = %d, want one: %s", got, output.String())
	}
	if got := manager.HealthStatus()["blocklist_custom"]; got != "degraded" {
		t.Fatalf("health = %q, want fail-open degraded state", got)
	}
}
