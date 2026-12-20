package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/apimgr/casman/src/config"
)

type fakeGeoIP struct {
	available bool
	blocked   map[string]bool
	country   map[string]string
}

func (f *fakeGeoIP) IsAvailable() bool           { return f.available }
func (f *fakeGeoIP) IsBlocked(ip string) bool    { return f.blocked[ip] }
func (f *fakeGeoIP) GetCountry(ip string) string { return f.country[ip] }
func (f *fakeGeoIP) CountryLookup(ip string) (string, bool) {
	return f.country[ip], f.available
}
func (f *fakeGeoIP) CountryDatabaseAvailable() bool { return f.available }

func handlerThatChecksCountry(t *testing.T, want string) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := GetCountry(r); got != want {
			t.Errorf("GetCountry = %q, want %q", got, want)
		}
		w.WriteHeader(http.StatusOK)
	})
}

func TestGeoIPMiddleware_BlocksDeniedCountry(t *testing.T) {
	g := &fakeGeoIP{
		available: true,
		blocked:   map[string]bool{"203.0.113.5": true},
		country:   map[string]string{"203.0.113.5": "CN"},
	}
	mw := GeoIPMiddleware(g)
	called := false
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "203.0.113.5:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", w.Code)
	}
	if called {
		t.Error("downstream handler should not run for blocked IP")
	}
}

func TestGeoIPMiddleware_AllowsAndStashesCountry(t *testing.T) {
	g := &fakeGeoIP{
		available: true,
		country:   map[string]string{"198.51.100.10": "US"},
	}
	mw := GeoIPMiddleware(g)
	h := mw(handlerThatChecksCountry(t, "US"))

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "198.51.100.10:443"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}
}

func TestGeoIPMiddleware_PassesThroughWhenUnavailable(t *testing.T) {
	g := &fakeGeoIP{available: false, blocked: map[string]bool{"1.2.3.4": true}}
	mw := GeoIPMiddleware(g)
	called := false
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "1.2.3.4:80"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if !called {
		t.Error("downstream handler must run when geoip is unavailable")
	}
}

func TestGeoIPMiddleware_SkipsHealthAndStatic(t *testing.T) {
	g := &fakeGeoIP{available: true, blocked: map[string]bool{"1.2.3.4": true}}
	mw := GeoIPMiddleware(g)
	for _, p := range []string{"/healthz", "/metrics", "/static/css/common.css", "/.well-known/acme-challenge/abc"} {
		called := false
		h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
		req := httptest.NewRequest("GET", p, nil)
		req.RemoteAddr = "1.2.3.4:1"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if !called {
			t.Errorf("%s should bypass geoip middleware", p)
		}
	}
}

func TestGeoIPMiddleware_PrivateIPSkipped(t *testing.T) {
	g := &fakeGeoIP{available: true, blocked: map[string]bool{"127.0.0.1": true}}
	mw := GeoIPMiddleware(g)
	called := false
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:80"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if !called {
		t.Error("private IPs should bypass enforcement")
	}
}

func TestGeoIPPolicyMiddlewareDeniesUnknownOnlyAfterSuccessfulLookup(t *testing.T) {
	g := &fakeGeoIP{available: true, country: map[string]string{}}
	cfg := &config.Config{Server: config.ServerConfig{GeoIP: &config.GeoIPConfig{UnknownBehavior: "deny"}}}
	called := false
	h := GeoIPPolicyMiddleware(g, func() *config.Config { return cfg }, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "8.8.8.8:443"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || called {
		t.Fatalf("unknown lookup response = %d, downstream called=%v", w.Code, called)
	}

	g.available = false
	called = false
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !called {
		t.Fatalf("unavailable lookup response = %d, downstream called=%v", w.Code, called)
	}
}

func TestGeoIPPolicyMiddlewareTorBehaviorUsesRuntimeOnionHost(t *testing.T) {
	g := &fakeGeoIP{available: false}
	cfg := &config.Config{Server: config.ServerConfig{GeoIP: &config.GeoIPConfig{TorBehavior: "deny"}}}
	h := GeoIPPolicyMiddleware(g, func() *config.Config { return cfg }, func() string { return "exampleonion.onion" }, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("denied Tor request reached downstream")
	}))
	req := httptest.NewRequest(http.MethodGet, "http://exampleonion.onion/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("Tor behavior response = %d, want 403", w.Code)
	}
}

func TestGeoIPPolicyMiddlewareAttachesMatchingContentRestrictions(t *testing.T) {
	const contentID = "manpage:abc_DEF-1"
	g := &fakeGeoIP{available: true, country: map[string]string{"8.8.8.8": "US"}}
	cfg := &config.Config{Server: config.ServerConfig{GeoIP: &config.GeoIPConfig{
		ContentRestrictions: map[string][]string{"US": {contentID}},
	}}}
	h := GeoIPPolicyMiddleware(g, func() *config.Config { return cfg }, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := GeoIPContentRestrictions(r)[contentID]; !ok {
			t.Error("matching country restriction was not attached to the request")
		}
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "8.8.8.8:443"
	h.ServeHTTP(httptest.NewRecorder(), req)
}

func TestSkipGeoIPPath(t *testing.T) {
	cases := map[string]bool{
		"/":                         false,
		"/healthz":                  true,
		"/server/healthz":           true,
		"/metrics":                  true,
		"/robots.txt":               true,
		"/static/x":                 true,
		"/.well-known/security.txt": true,
		"/admin/server/ssl":         false,
	}
	for path, want := range cases {
		if got := skipGeoIPPath(path); got != want {
			t.Errorf("skipGeoIPPath(%q) = %v, want %v", path, got, want)
		}
	}
}
