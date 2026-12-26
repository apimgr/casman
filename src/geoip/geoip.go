// Package geoip provides fail-open GeoIP lookups using ip-location-db MMDBs.
package geoip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

const (
	ASNURL      = "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn.mmdb"
	CountryURL  = "https://github.com/sapics/ip-location-db/releases/download/latest/user-country.mmdb"
	CityIPv4URL = "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv4.mmdb"
	CityIPv6URL = "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv6.mmdb"
	maxDatabase = 1 << 30
	staleAfter  = 21 * 24 * time.Hour
)

type databaseSpec struct {
	name         string
	id           string
	filename     string
	url          string
	databaseType string
	probeIP      net.IP
}

type permanentSourceError struct {
	statusCode int
}

func (e permanentSourceError) Error() string {
	return fmt.Sprintf("HTTP %d", e.statusCode)
}

type configurationSourceError struct {
	statusCode int
}

func (e configurationSourceError) Error() string {
	return fmt.Sprintf("source configuration rejected: HTTP %d", e.statusCode)
}

var databases = []databaseSpec{
	{name: "ASN", id: "asn", filename: "origin-asn.mmdb", url: ASNURL, databaseType: "ASN (compat=GeoLite2-ASN)", probeIP: net.ParseIP("8.8.8.8")},
	{name: "Country", id: "country", filename: "user-country.mmdb", url: CountryURL, databaseType: "Country (compat=GeoLite2-Country)", probeIP: net.ParseIP("8.8.8.8")},
	{name: "City IPv4", id: "city_ipv4", filename: "dbip-city-ipv4.mmdb", url: CityIPv4URL, databaseType: "DBIP-Location (compat=City)", probeIP: net.ParseIP("8.8.8.8")},
	{name: "City IPv6", id: "city_ipv6", filename: "dbip-city-ipv6.mmdb", url: CityIPv6URL, databaseType: "DBIP-Location (compat=City)", probeIP: net.ParseIP("2001:4860:4860::8888")},
}

// Config holds the fixed GeoIP data directory and request-country policy.
type Config struct {
	Dir            string
	DenyCountries  []string
	AllowCountries []string
	HTTPClient     *http.Client
}

// DefaultConfig returns the always-active GeoIP defaults with no country blocking.
func DefaultConfig() Config {
	return Config{}
}

// ASNResult holds ASN lookup results.
type ASNResult struct {
	Number       uint   `maxminddb:"autonomous_system_number"`
	Organization string `maxminddb:"autonomous_system_organization"`
}

// CountryResult holds the upstream country record layout.
type CountryResult struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

// CityResult holds the flat DB-IP record layout.
type CityResult struct {
	City        string  `maxminddb:"city"`
	CountryCode string  `maxminddb:"country_code"`
	State1      string  `maxminddb:"state1"`
	State2      string  `maxminddb:"state2"`
	Postcode    string  `maxminddb:"postcode"`
	Latitude    float64 `maxminddb:"latitude"`
	Longitude   float64 `maxminddb:"longitude"`
	Timezone    string  `maxminddb:"timezone"`
}

// LookupResult holds combined lookup results.
type LookupResult struct {
	IP          string  `json:"ip"`
	CountryCode string  `json:"country_code,omitempty"`
	City        string  `json:"city,omitempty"`
	Region      string  `json:"region,omitempty"`
	PostalCode  string  `json:"postal_code,omitempty"`
	Latitude    float64 `json:"latitude,omitempty"`
	Longitude   float64 `json:"longitude,omitempty"`
	TimeZone    string  `json:"timezone,omitempty"`
	ASN         uint    `json:"asn,omitempty"`
	ASNOrg      string  `json:"asn_org,omitempty"`
	Blocked     bool    `json:"blocked,omitempty"`
}

// GeoIP manages the local GeoIP databases and lookup readers.
type GeoIP struct {
	config         Config
	mu             sync.RWMutex
	asnDB          *maxminddb.Reader
	countryDB      *maxminddb.Reader
	cityIPv4DB     *maxminddb.Reader
	cityIPv6DB     *maxminddb.Reader
	denyCountries  map[string]bool
	allowCountries map[string]bool
	lastUpdated    map[string]time.Time
	sourceErrors   map[string]string
	goneWarnings   map[string]string
	available      bool
}

// New creates a GeoIP instance.
func New(cfg Config) *GeoIP {
	g := &GeoIP{config: cfg, denyCountries: make(map[string]bool), allowCountries: make(map[string]bool), lastUpdated: make(map[string]time.Time), sourceErrors: make(map[string]string), goneWarnings: make(map[string]string)}
	g.SetCountryPolicy(cfg.DenyCountries, cfg.AllowCountries)
	return g
}

// Init loads existing data and tries to fetch missing databases. Download and
// storage failures leave GeoIP unavailable but never prevent application startup.
func (g *GeoIP) Init(ctx context.Context) error {
	if g.config.Dir == "" {
		log.Printf("GeoIP: data directory is not configured; lookups are unavailable")
		return nil
	}
	if err := os.MkdirAll(g.config.Dir, 0o755); err != nil {
		log.Printf("GeoIP: cannot create data directory: %v", err)
		return nil
	}
	g.readLastUpdates()
	g.loadDatabases()
	if !g.hasRequiredDatabases() || g.hasStaleDatabase() {
		if err := g.Update(ctx); err != nil {
			log.Printf("GeoIP: initial update degraded: %v", err)
		}
	}
	g.loadDatabases()
	g.readLastUpdates()
	return nil
}

func (g *GeoIP) specs() []databaseSpec {
	return databases
}

func (g *GeoIP) hasRequiredDatabases() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.asnDB != nil && g.countryDB != nil && g.cityIPv4DB != nil && g.cityIPv6DB != nil
}

func (g *GeoIP) hasStaleDatabase() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, spec := range databases {
		stamp := g.lastUpdated[spec.id]
		if stamp.IsZero() || time.Since(stamp) > staleAfter {
			return true
		}
	}
	return false
}

func (g *GeoIP) loadDatabases() {
	g.mu.Lock()
	defer g.mu.Unlock()
	closeReader := func(reader **maxminddb.Reader) {
		if *reader != nil {
			if err := (*reader).Close(); err != nil {
				log.Printf("GeoIP: closing database reader: %v", err)
			}
			*reader = nil
		}
	}
	closeReader(&g.asnDB)
	closeReader(&g.countryDB)
	closeReader(&g.cityIPv4DB)
	closeReader(&g.cityIPv6DB)
	for _, spec := range g.specs() {
		reader, err := openValidated(filepath.Join(g.config.Dir, spec.filename), spec)
		if err != nil {
			if !os.IsNotExist(err) {
				log.Printf("GeoIP: %s database unavailable: %v", spec.name, err)
			}
			continue
		}
		switch spec.name {
		case "ASN":
			g.asnDB = reader
		case "Country":
			g.countryDB = reader
		case "City IPv4":
			g.cityIPv4DB = reader
		case "City IPv6":
			g.cityIPv6DB = reader
		}
	}
	g.available = g.asnDB != nil || g.countryDB != nil || g.cityIPv4DB != nil || g.cityIPv6DB != nil
}

// Update downloads and validates each configured database independently.
// A failed source keeps the current valid database and marks the update degraded.
func (g *GeoIP) Update(ctx context.Context) error {
	if g.config.Dir == "" {
		return fmt.Errorf("GeoIP directory not configured")
	}
	if err := os.MkdirAll(g.config.Dir, 0o755); err != nil {
		return fmt.Errorf("creating GeoIP directory: %w", err)
	}
	var updateErrors []error
	for _, spec := range g.specs() {
		var err error
		destination := filepath.Join(g.config.Dir, spec.filename)
		if g.config.HTTPClient == nil {
			err = downloadDatabase(ctx, spec, destination)
		} else {
			err = downloadDatabaseFrom(ctx, g.config.HTTPClient, spec, destination)
		}
		if err != nil {
			g.recordSourceResult(spec, err)
			var permanent permanentSourceError
			if !errors.As(err, &permanent) {
				updateErrors = append(updateErrors, fmt.Errorf("%s: %w", spec.name, err))
			}
			continue
		}
		g.recordSourceResult(spec, nil)
		stamp := time.Now().UTC()
		if err := writeUpdateMarker(g.config.Dir, spec, stamp); err != nil {
			updateErrors = append(updateErrors, fmt.Errorf("%s update marker: %w", spec.name, err))
			continue
		}
		g.mu.Lock()
		g.lastUpdated[spec.id] = stamp
		g.mu.Unlock()
	}
	g.loadDatabases()
	return errors.Join(updateErrors...)
}

func writeUpdateMarker(dir string, spec databaseSpec, stamp time.Time) error {
	tmp, err := os.CreateTemp(dir, ".geoip-marker-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := io.WriteString(tmp, stamp.UTC().Format(time.RFC3339)+"\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, markerPath(dir, spec))
}

func markerPath(dir string, spec databaseSpec) string {
	return filepath.Join(dir, spec.id+".last_updated")
}

func downloadDatabase(ctx context.Context, spec databaseSpec, destination string) error {
	return downloadDatabaseFrom(ctx, &http.Client{Timeout: 30 * time.Second}, spec, destination)
}

func downloadDatabaseFrom(ctx context.Context, client *http.Client, spec databaseSpec, destination string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			log.Printf("GeoIP: closing download response: %v", err)
		}
	}()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
			return permanentSourceError{statusCode: resp.StatusCode}
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented {
			return configurationSourceError{statusCode: resp.StatusCode}
		}
		return fmt.Errorf("HTTP %s", resp.Status)
	}
	tmp, err := os.CreateTemp(filepath.Dir(destination), ".geoip-*.mmdb")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	written, copyErr := io.Copy(tmp, io.LimitReader(resp.Body, maxDatabase+1))
	closeErr := tmp.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if written == 0 || written > maxDatabase {
		return fmt.Errorf("download size %d is outside the allowed range", written)
	}
	reader, err := openValidated(tmpPath, spec)
	if err != nil {
		return fmt.Errorf("validating download: %w", err)
	}
	if err := reader.Close(); err != nil {
		return fmt.Errorf("closing validated database: %w", err)
	}
	if err := os.Rename(tmpPath, destination); err != nil {
		return err
	}
	return nil
}

func openValidated(path string, spec databaseSpec) (*maxminddb.Reader, error) {
	reader, err := maxminddb.Open(path)
	if err != nil {
		return nil, err
	}
	metadata := reader.Metadata
	buildTime := time.Unix(int64(metadata.BuildEpoch), 0)
	if metadata.DatabaseType != spec.databaseType || metadata.NodeCount == 0 || metadata.NodeCount > 1_000_000_000 ||
		(metadata.RecordSize != 24 && metadata.RecordSize != 28 && metadata.RecordSize != 32) ||
		metadata.BuildEpoch == 0 || buildTime.After(time.Now().Add(24*time.Hour)) || buildTime.Before(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)) {
		_ = reader.Close()
		return nil, fmt.Errorf("unexpected or invalid MMDB metadata")
	}
	var record map[string]interface{}
	if err := reader.Lookup(spec.probeIP, &record); err != nil {
		_ = reader.Close()
		return nil, fmt.Errorf("known-address lookup failed: %w", err)
	}
	return reader, nil
}

// Lookup returns available geographic and ASN data for an IP address.
func (g *GeoIP) Lookup(ipStr string) (*LookupResult, error) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP address: %s", ipStr)
	}
	result := &LookupResult{IP: ipStr}
	if isInternalIP(ip) {
		return result, nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if !g.available {
		return nil, fmt.Errorf("GeoIP not available")
	}
	countryPolicyAvailable := false
	if g.asnDB != nil && ip.To4() != nil {
		var asn ASNResult
		if err := g.asnDB.Lookup(ip, &asn); err == nil {
			result.ASN, result.ASNOrg = asn.Number, asn.Organization
		}
	}
	if g.countryDB != nil {
		var country CountryResult
		if err := g.countryDB.Lookup(ip, &country); err == nil {
			countryPolicyAvailable = true
			result.CountryCode = country.Country.ISOCode
		}
	}
	cityDB := g.cityIPv4DB
	if ip.To4() == nil {
		cityDB = g.cityIPv6DB
	}
	if cityDB != nil {
		var city CityResult
		if err := cityDB.Lookup(ip, &city); err == nil {
			result.City, result.Region, result.PostalCode = city.City, city.State1, city.Postcode
			if result.CountryCode == "" {
				result.CountryCode = city.CountryCode
			}
			result.Latitude, result.Longitude, result.TimeZone = city.Latitude, city.Longitude, city.Timezone
		}
	}
	result.Blocked = countryPolicyAvailable && countryBlocked(result.CountryCode, g.denyCountries, g.allowCountries)
	return result, nil
}

func isInternalIP(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

// IsBlocked reports whether an available country lookup matches the deny list.
func (g *GeoIP) IsBlocked(ipStr string) bool {
	result, err := g.Lookup(ipStr)
	return err == nil && result.Blocked
}

// GetCountry returns the country code, or an empty string when unavailable.
func (g *GeoIP) GetCountry(ipStr string) string {
	result, err := g.Lookup(ipStr)
	if err != nil {
		return ""
	}
	return result.CountryCode
}

// CountryLookup reports the country result and whether the country database
// successfully answered the request. An empty code can be a successful unknown.
func (g *GeoIP) CountryLookup(ipStr string) (string, bool) {
	ip := net.ParseIP(ipStr)
	if ip == nil || isInternalIP(ip) {
		return "", false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.countryDB == nil {
		return "", false
	}
	var result CountryResult
	if err := g.countryDB.Lookup(ip, &result); err != nil {
		return "", false
	}
	return strings.ToUpper(strings.TrimSpace(result.Country.ISOCode)), true
}

// CountryDatabaseAvailable reports whether the country database is loaded.
func (g *GeoIP) CountryDatabaseAvailable() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.countryDB != nil
}

// IsAvailable reports whether at least one configured database is loaded.
func (g *GeoIP) IsAvailable() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.available
}

// HealthStatus reports each GeoIP database as ok or degraded.
func (g *GeoIP) HealthStatus() map[string]string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	status := map[string]string{
		"geoip_asn":       databaseStatus(g.asnDB != nil, g.lastUpdated["asn"]),
		"geoip_country":   databaseStatus(g.countryDB != nil, g.lastUpdated["country"]),
		"geoip_city_ipv4": databaseStatus(g.cityIPv4DB != nil, g.lastUpdated["city_ipv4"]),
		"geoip_city_ipv6": databaseStatus(g.cityIPv6DB != nil, g.lastUpdated["city_ipv6"]),
	}
	for id := range g.sourceErrors {
		if _, exists := status["geoip_"+id]; exists {
			status["geoip_"+id] = "error"
		}
	}
	return status
}

func (g *GeoIP) recordSourceResult(spec databaseSpec, err error) {
	var permanent permanentSourceError
	if err == nil {
		g.mu.Lock()
		delete(g.sourceErrors, spec.id)
		g.mu.Unlock()
		return
	}
	var configuration configurationSourceError
	if errors.As(err, &configuration) {
		g.mu.Lock()
		g.sourceErrors[spec.id] = configuration.Error()
		g.mu.Unlock()
		return
	}
	if !errors.As(err, &permanent) {
		return
	}
	day := time.Now().UTC().Format("2006-01-02")
	g.mu.Lock()
	g.sourceErrors[spec.id] = err.Error()
	shouldLog := g.goneWarnings[spec.id] != day
	if shouldLog {
		g.goneWarnings[spec.id] = day
	}
	g.mu.Unlock()
	if shouldLog {
		log.Printf("WARN: Data source %s is gone: HTTP %d for %s", spec.id, permanent.statusCode, spec.url)
	}
}

func databaseStatus(loaded bool, lastUpdated time.Time) string {
	if !loaded || lastUpdated.IsZero() || time.Since(lastUpdated) > staleAfter {
		return "degraded"
	}
	return "ok"
}

// SetDenyCountries replaces the country deny list.
func (g *GeoIP) SetDenyCountries(countries []string) {
	g.SetCountryPolicy(countries, g.config.AllowCountries)
}

// SetCountryPolicy replaces both country lists. A non-empty allow list takes
// precedence over the deny list, and unknown country codes always fail open.
func (g *GeoIP) SetCountryPolicy(deny, allow []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.denyCountries = countrySet(deny)
	g.allowCountries = countrySet(allow)
	g.config.DenyCountries = append([]string(nil), deny...)
	g.config.AllowCountries = append([]string(nil), allow...)
}

func countrySet(countries []string) map[string]bool {
	set := make(map[string]bool, len(countries))
	for _, country := range countries {
		code := strings.ToUpper(strings.TrimSpace(country))
		if validCountryCode(code) {
			set[code] = true
		}
	}
	return set
}

func countryBlocked(code string, deny, allow map[string]bool) bool {
	code = strings.ToUpper(strings.TrimSpace(code))
	if !validCountryCode(code) {
		return false
	}
	if len(allow) > 0 {
		return !allow[code]
	}
	return deny[code]
}

func validCountryCode(code string) bool {
	return len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z'
}

// Close closes all active database readers.
func (g *GeoIP) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	var closeErrors []error
	for _, reader := range []*maxminddb.Reader{g.asnDB, g.countryDB, g.cityIPv4DB, g.cityIPv6DB} {
		if reader != nil {
			closeErrors = append(closeErrors, reader.Close())
		}
	}
	g.asnDB, g.countryDB, g.cityIPv4DB, g.cityIPv6DB = nil, nil, nil, nil
	g.available = false
	return errors.Join(closeErrors...)
}

func (g *GeoIP) readLastUpdates() {
	updates := make(map[string]time.Time, len(databases))
	for _, spec := range databases {
		contents, err := os.ReadFile(markerPath(g.config.Dir, spec))
		if err != nil {
			continue
		}
		stamp, err := time.Parse(time.RFC3339, strings.TrimSpace(string(contents)))
		if err != nil {
			log.Printf("GeoIP: invalid %s update marker: %v", spec.id, err)
			continue
		}
		updates[spec.id] = stamp
	}
	g.mu.Lock()
	g.lastUpdated = updates
	g.mu.Unlock()
}
