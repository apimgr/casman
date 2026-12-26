package geoip

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if len(cfg.DenyCountries) != 0 || len(cfg.AllowCountries) != 0 {
		t.Error("country policy should default to unrestricted")
	}
	if ASNURL != "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn.mmdb" ||
		CountryURL != "https://github.com/sapics/ip-location-db/releases/download/latest/user-country.mmdb" ||
		CityIPv4URL != "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv4.mmdb" ||
		CityIPv6URL != "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv6.mmdb" {
		t.Fatal("database URLs must use the canonical ip-location-db release assets")
	}
	want := []struct{ filename, databaseType string }{
		{"origin-asn.mmdb", "ASN (compat=GeoLite2-ASN)"},
		{"user-country.mmdb", "Country (compat=GeoLite2-Country)"},
		{"dbip-city-ipv4.mmdb", "DBIP-Location (compat=City)"},
		{"dbip-city-ipv6.mmdb", "DBIP-Location (compat=City)"},
	}
	for i, spec := range databases {
		if spec.filename != want[i].filename || spec.databaseType != want[i].databaseType {
			t.Errorf("database %d = %q / %q, want %q / %q", i, spec.filename, spec.databaseType, want[i].filename, want[i].databaseType)
		}
	}
}

func TestNew_BuildsDenyList(t *testing.T) {
	g := New(Config{DenyCountries: []string{"CN", "RU"}})
	if !g.denyCountries["CN"] || !g.denyCountries["RU"] {
		t.Error("deny countries not populated")
	}
	if g.denyCountries["US"] {
		t.Error("unexpected country in deny list")
	}
}

func TestInit_MissingDirFailsOpen(t *testing.T) {
	g := New(Config{Dir: ""})
	if err := g.Init(context.Background()); err != nil {
		t.Fatalf("missing GeoIP directory must not stop startup: %v", err)
	}
	if g.IsAvailable() {
		t.Error("GeoIP without a configured directory must remain unavailable")
	}
}

func TestInit_CanceledDownloadsFailOpen(t *testing.T) {
	g := New(Config{Dir: t.TempDir()})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := g.Init(ctx); err != nil {
		t.Fatalf("database download failure must not stop startup: %v", err)
	}
	if g.IsAvailable() {
		t.Fatal("GeoIP should be unavailable without valid databases")
	}
}

func TestIsAvailable_InitiallyFalse(t *testing.T) {
	g := New(DefaultConfig())
	if g.IsAvailable() {
		t.Error("new GeoIP should not be available before Init")
	}
}

func TestLookup_NotAvailable(t *testing.T) {
	g := New(DefaultConfig())
	if _, err := g.Lookup("1.2.3.4"); err == nil {
		t.Error("expected error when not available")
	}
}

func TestLookup_InvalidIP(t *testing.T) {
	g := New(DefaultConfig())
	g.available = true
	if _, err := g.Lookup("not-an-ip"); err == nil {
		t.Error("expected error for invalid IP")
	}
}

func TestLookup_NoDatabasesLoaded(t *testing.T) {
	g := New(DefaultConfig())
	g.available = true
	res, err := g.Lookup("8.8.8.8")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.IP != "8.8.8.8" {
		t.Errorf("IP = %q", res.IP)
	}
	if res.CountryCode != "" || res.ASN != 0 {
		t.Error("expected empty lookup result with no databases loaded")
	}
}

func TestLookup_SkipsInternalIPs(t *testing.T) {
	g := New(DefaultConfig())
	for _, address := range []string{"10.0.0.1", "172.16.0.1", "192.168.1.1", "::1", "fe80::1"} {
		result, err := g.Lookup(address)
		if err != nil {
			t.Errorf("Lookup(%q): %v", address, err)
			continue
		}
		if result.IP != address || result.CountryCode != "" || result.Blocked {
			t.Errorf("Lookup(%q) = %#v, want unclassified internal address", address, result)
		}
	}
}

func TestIsBlocked_NotAvailable(t *testing.T) {
	g := New(DefaultConfig())
	if g.IsBlocked("1.2.3.4") {
		t.Error("should not be blocked when not available")
	}
}

func TestGetCountry_NotAvailable(t *testing.T) {
	g := New(DefaultConfig())
	if g.GetCountry("1.2.3.4") != "" {
		t.Error("expected empty country when not available")
	}
}

func TestSetDenyCountries(t *testing.T) {
	g := New(Config{DenyCountries: []string{"CN"}})
	g.SetDenyCountries([]string{"US", "GB"})
	if g.denyCountries["CN"] {
		t.Error("old deny country should be cleared")
	}
	if !g.denyCountries["US"] || !g.denyCountries["GB"] {
		t.Error("new deny countries not applied")
	}
}

func TestSetDenyCountries_NormalizesCodes(t *testing.T) {
	g := New(Config{DenyCountries: []string{" cn "}})
	if !g.denyCountries["CN"] {
		t.Fatal("country codes should be trimmed and uppercased")
	}
}

func TestCountryPolicyAllowListTakesPrecedenceAndFailsOpenOnUnknown(t *testing.T) {
	deny := countrySet([]string{"CN"})
	allow := countrySet([]string{"us", "CA"})
	for _, test := range []struct {
		code string
		want bool
	}{
		{code: "US", want: false},
		{code: "CN", want: true},
		{code: "RU", want: true},
		{code: "", want: false},
		{code: "??", want: false},
	} {
		if got := countryBlocked(test.code, deny, allow); got != test.want {
			t.Errorf("countryBlocked(%q) = %t, want %t", test.code, got, test.want)
		}
	}
}

func TestClose_NoDatabases(t *testing.T) {
	g := New(DefaultConfig())
	if err := g.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if g.IsAvailable() {
		t.Error("should not be available after Close")
	}
}

func TestLoadDatabases_NoFilesPresent(t *testing.T) {
	dir := t.TempDir()
	g := New(Config{Dir: dir})
	g.loadDatabases()
	if g.asnDB != nil || g.countryDB != nil || g.cityIPv4DB != nil || g.cityIPv6DB != nil {
		t.Error("expected no databases loaded when files are absent")
	}
}

func TestUpdate_MissingDir(t *testing.T) {
	g := New(Config{Dir: ""})
	if err := g.Update(context.Background()); err == nil {
		t.Error("expected error when Dir is empty")
	}
}

func TestDownloadDatabase_RejectsInvalidMMDBWithoutReplacingLiveFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not an MMDB"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "live.mmdb")
	if err := os.WriteFile(dst, []byte("existing database"), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := databaseSpec{name: "test", id: "test", filename: "test.mmdb", url: srv.URL, databaseType: "ASN (compat=GeoLite2-ASN)"}
	if err := downloadDatabaseFrom(context.Background(), &http.Client{}, spec, dst); err == nil {
		t.Fatal("invalid MMDB content must be rejected")
	}
	data, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("reading existing database: %v", err)
	}
	if string(data) != "existing database" {
		t.Errorf("existing database changed to %q", data)
	}
}

func TestDownloadDatabase_HTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer srv.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "out.mmdb")
	spec := databaseSpec{name: "test", url: srv.URL}
	if err := downloadDatabaseFrom(context.Background(), &http.Client{}, spec, dst); err == nil {
		t.Error("expected error on non-200 response")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Error("destination file should not exist after failed download")
	}
}

func TestReadLastUpdatesPerDatabase(t *testing.T) {
	dir := t.TempDir()
	stamp := time.Now().UTC().Truncate(time.Second)
	spec := databases[0]
	if err := os.WriteFile(markerPath(dir, spec), []byte(stamp.Format(time.RFC3339)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := New(Config{Dir: dir})
	g.readLastUpdates()
	if got := g.lastUpdated[spec.id]; !got.Equal(stamp) {
		t.Fatalf("last update for %s = %s, want %s", spec.id, got, stamp)
	}
	if _, err := os.Stat(markerPath(dir, databases[1])); !os.IsNotExist(err) {
		t.Fatal("a marker for one database must not stand in for another")
	}
}

func TestHealthStatus(t *testing.T) {
	allOK := map[string]string{
		"geoip_asn":       "ok",
		"geoip_country":   "ok",
		"geoip_city_ipv4": "ok",
		"geoip_city_ipv6": "ok",
	}
	allDegraded := map[string]string{
		"geoip_asn":       "degraded",
		"geoip_country":   "degraded",
		"geoip_city_ipv4": "degraded",
		"geoip_city_ipv6": "degraded",
	}
	check := func(t *testing.T, got, want map[string]string) {
		t.Helper()
		for name, expected := range want {
			if got[name] != expected {
				t.Errorf("%s = %q, want %q", name, got[name], expected)
			}
		}
	}

	t.Run("missing databases", func(t *testing.T) {
		g := New(DefaultConfig())
		check(t, g.HealthStatus(), allDegraded)
	})

	t.Run("stale databases", func(t *testing.T) {
		g := New(DefaultConfig())
		g.asnDB = &maxminddb.Reader{}
		g.countryDB = &maxminddb.Reader{}
		g.cityIPv4DB = &maxminddb.Reader{}
		g.cityIPv6DB = &maxminddb.Reader{}
		g.lastUpdated = map[string]time.Time{
			"asn":       time.Now().Add(-staleAfter - time.Minute),
			"country":   time.Now().Add(-staleAfter - time.Minute),
			"city_ipv4": time.Now().Add(-staleAfter - time.Minute),
			"city_ipv6": time.Now().Add(-staleAfter - time.Minute),
		}
		check(t, g.HealthStatus(), allDegraded)
	})

	t.Run("fresh databases", func(t *testing.T) {
		g := New(DefaultConfig())
		g.asnDB = &maxminddb.Reader{}
		g.countryDB = &maxminddb.Reader{}
		g.cityIPv4DB = &maxminddb.Reader{}
		g.cityIPv6DB = &maxminddb.Reader{}
		stamp := time.Now()
		g.lastUpdated = map[string]time.Time{"asn": stamp, "country": stamp, "city_ipv4": stamp, "city_ipv6": stamp}
		check(t, g.HealthStatus(), allOK)
	})

	t.Run("one stale database degrades only its own check", func(t *testing.T) {
		g := New(DefaultConfig())
		g.asnDB = &maxminddb.Reader{}
		g.countryDB = &maxminddb.Reader{}
		g.cityIPv4DB = &maxminddb.Reader{}
		g.cityIPv6DB = &maxminddb.Reader{}
		stamp := time.Now()
		g.lastUpdated = map[string]time.Time{"asn": stamp, "country": stamp, "city_ipv4": stamp, "city_ipv6": stamp}
		g.lastUpdated["city_ipv6"] = stamp.Add(-staleAfter - time.Minute)
		want := map[string]string{
			"geoip_asn":       "ok",
			"geoip_country":   "ok",
			"geoip_city_ipv4": "ok",
			"geoip_city_ipv6": "degraded",
		}
		check(t, g.HealthStatus(), want)
	})
}

func TestPermanentRemoteSourceFailureSetsHealthAndWarnsOncePerDay(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "gone", http.StatusGone)
	}))
	defer server.Close()
	g := New(DefaultConfig())
	g.asnDB = &maxminddb.Reader{}
	g.lastUpdated["asn"] = time.Now().UTC()
	spec := databaseSpec{id: "asn", url: server.URL}
	previousOutput := log.Writer()
	var output bytes.Buffer
	log.SetOutput(&output)
	defer log.SetOutput(previousOutput)
	for range 2 {
		err := downloadDatabaseFrom(context.Background(), server.Client(), spec, filepath.Join(t.TempDir(), "asn.mmdb"))
		if err == nil {
			t.Fatal("HTTP 410 should be a permanent source error")
		}
		g.recordSourceResult(spec, err)
	}
	if got := strings.Count(output.String(), "Data source asn is gone: HTTP 410"); got != 1 {
		t.Fatalf("permanent source warning count = %d, want 1: %s", got, output.String())
	}
	if got := g.HealthStatus()["geoip_asn"]; got != "error" {
		t.Fatalf("health for permanently missing source = %q, want error", got)
	}
	g.recordSourceResult(spec, nil)
	if got := g.HealthStatus()["geoip_asn"]; got != "ok" {
		t.Fatalf("health after a successful refresh = %q, want ok", got)
	}
}

func TestConfigurationSourceHTTPFailuresSetErrorHealth(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusMethodNotAllowed, http.StatusNotImplemented} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "configuration rejected", status)
			}))
			defer server.Close()
			g := New(DefaultConfig())
			g.asnDB = &maxminddb.Reader{}
			spec := databaseSpec{id: "asn", url: server.URL}
			err := downloadDatabaseFrom(context.Background(), server.Client(), spec, filepath.Join(t.TempDir(), "asn.mmdb"))
			var configuration configurationSourceError
			if !errors.As(err, &configuration) || configuration.statusCode != status {
				t.Fatalf("download error = %v; want configuration status %d", err, status)
			}
			g.recordSourceResult(spec, err)
			if got := g.HealthStatus()["geoip_asn"]; got != "error" {
				t.Fatalf("health = %q, want error", got)
			}
		})
	}
}

func TestDefaultRemoteSourcesDoNotReturnPermanentMissingStatus(t *testing.T) {
	client := &http.Client{Timeout: 12 * time.Second}
	for _, spec := range databases {
		request, err := http.NewRequestWithContext(context.Background(), http.MethodHead, spec.url, nil)
		if err != nil {
			t.Fatalf("create HEAD request for %s: %v", spec.id, err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Skipf("SKIP: remote source verification skipped because network is unavailable: %v", err)
		}
		status := response.StatusCode
		_ = response.Body.Close()
		if status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented {
			request, err = http.NewRequestWithContext(context.Background(), http.MethodGet, spec.url, nil)
			if err != nil {
				t.Fatalf("create ranged GET request for %s: %v", spec.id, err)
			}
			request.Header.Set("Range", "bytes=0-0")
			response, err = client.Do(request)
			if err != nil {
				t.Skipf("SKIP: remote source verification skipped because network is unavailable: %v", err)
			}
			status = response.StatusCode
			_ = response.Body.Close()
		}
		if status == http.StatusNotFound || status == http.StatusGone {
			t.Errorf("source %s URL %s returned permanent HTTP %d", spec.id, spec.url, status)
		}
	}
}
