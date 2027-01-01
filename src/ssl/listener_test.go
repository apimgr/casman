package ssl

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRedirectHandler_308Https(t *testing.T) {
	h := redirectHandler("example.com")
	req := httptest.NewRequest(http.MethodGet, "http://example.com/foo?bar=1", nil)
	req.Host = "example.com"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusPermanentRedirect {
		t.Errorf("status = %d, want 308", w.Code)
	}
	loc := w.Header().Get("Location")
	if !strings.HasPrefix(loc, "https://example.com/foo") {
		t.Errorf("Location = %q, want https://example.com/foo...", loc)
	}
}

func TestRedirectHandlerUsesResolvedHostAndHTTPSPort(t *testing.T) {
	h := redirectHandlerWithOptions("0.0.0.0", http.NotFoundHandler(), http.NotFoundHandler(), HTTPRedirectOptions{
		HTTPSPort:   "8443",
		ResolveHost: func(*http.Request) string { return "service.example" },
	})
	req := httptest.NewRequest(http.MethodPost, "http://attacker.example/submit?a=1", strings.NewReader("body"))
	req.Host = "attacker.example"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusPermanentRedirect || w.Header().Get("Location") != "https://service.example:8443/submit?a=1" {
		t.Fatalf("redirect = (%d, %q), want 308 to configured origin", w.Code, w.Header().Get("Location"))
	}
}

func TestRedirectHandlerRejectsUnusableBindAddress(t *testing.T) {
	h := redirectHandlerWithOptions("0.0.0.0", http.NotFoundHandler(), http.NotFoundHandler(), HTTPRedirectOptions{
		UnavailableHostMessage: func(*http.Request) string { return "Hôte HTTPS indisponible" },
	})
	req := httptest.NewRequest(http.MethodGet, "http://service.example/path", nil)
	req.RemoteAddr = "192.0.2.1:5000"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("redirect status = %d, want 503 for an unspecified bind address", w.Code)
	}
}

func TestRedirectHandlerLocalizesUnavailableHttpsHost(t *testing.T) {
	h := redirectHandlerWithOptions("0.0.0.0", http.NotFoundHandler(), http.NotFoundHandler(), HTTPRedirectOptions{
		UnavailableHostMessage: func(*http.Request) string { return "Hôte HTTPS indisponible" },
	})
	req := httptest.NewRequest(http.MethodGet, "http://service.example/path?lang=fr", nil)
	req.RemoteAddr = "192.0.2.1:5000"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != "Hôte HTTPS indisponible" {
		t.Fatalf("response = (%d, %q), want localized 503", w.Code, w.Body.String())
	}
}

func TestRedirectHandlerServesLoopbackAndChallengeRequests(t *testing.T) {
	var served string
	plain := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served = r.URL.Path
		w.WriteHeader(http.StatusOK)
	})
	challenge := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served = "challenge:" + r.URL.Path
		w.WriteHeader(http.StatusOK)
	})
	h := redirectHandlerWithOptions("service.example", challenge, plain, HTTPRedirectOptions{HTTPSPort: "443"})
	for _, test := range []struct {
		path       string
		remoteAddr string
		want       string
	}{
		{path: "/api/v1/server/healthz", remoteAddr: "127.0.0.1:5000", want: "/api/v1/server/healthz"},
		{path: challengePathPrefix + "token", remoteAddr: "192.0.2.1:5000", want: "challenge:" + challengePathPrefix + "token"},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://service.example"+test.path, nil)
		req.RemoteAddr = test.remoteAddr
		served = ""
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK || served != test.want {
			t.Errorf("path %q = (%d, %q), want plain handler %q", test.path, w.Code, served, test.want)
		}
	}
}

func TestRedirectHandler_StripsPort(t *testing.T) {
	h := redirectHandler("example.com")
	req := httptest.NewRequest(http.MethodGet, "http://example.com:8080/x", nil)
	req.Host = "example.com:8080"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	loc := w.Header().Get("Location")
	if loc != "https://example.com/x" {
		t.Errorf("Location = %q, want https://example.com/x", loc)
	}
}

func TestHostFromAddr(t *testing.T) {
	if got := hostFromAddr("0.0.0.0:443"); got != "0.0.0.0" {
		t.Errorf("hostFromAddr = %q, want 0.0.0.0", got)
	}
	if got := hostFromAddr("[::1]:443"); got != "::1" {
		t.Errorf("hostFromAddr = %q, want ::1", got)
	}
	if got := hostFromAddr("malformed"); got != "" {
		t.Errorf("hostFromAddr should be empty for bad input, got %q", got)
	}
}
