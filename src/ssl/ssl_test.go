package ssl

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestGetHostFromRequest_ForwardedHost(t *testing.T) {
	headers := map[string]string{"X-Forwarded-Host": "example.com:8443"}
	if got := GetHostFromRequest(headers, "casman"); got != "example.com" {
		t.Errorf("got %q, want example.com", got)
	}
}

func TestGetHostFromRequest_NoPort(t *testing.T) {
	headers := map[string]string{"X-Real-Host": "example.com"}
	if got := GetHostFromRequest(headers, "casman"); got != "example.com" {
		t.Errorf("got %q, want example.com", got)
	}
}

func TestGetHostFromRequest_FallsBackToFQDN(t *testing.T) {
	t.Setenv("DOMAIN", "fallback.example.com")
	got := GetHostFromRequest(map[string]string{}, "casman")
	if got != "fallback.example.com" {
		t.Errorf("got %q, want fallback.example.com", got)
	}
}

func TestGetFQDN_DomainEnv(t *testing.T) {
	t.Setenv("DOMAIN", "a.example.com,b.example.com")
	if got := GetFQDN("casman"); got != "a.example.com" {
		t.Errorf("got %q, want a.example.com", got)
	}
}

func TestGetFQDN_DomainEnvSingle(t *testing.T) {
	t.Setenv("DOMAIN", "single.example.com")
	if got := GetFQDN("casman"); got != "single.example.com" {
		t.Errorf("got %q, want single.example.com", got)
	}
}

func TestGetFQDN_NoDomainNeverReturnsLocalhost(t *testing.T) {
	_ = os.Unsetenv("DOMAIN")
	got := GetFQDN("casman")
	if got == "localhost" {
		t.Error("GetFQDN must leave an unresolved host empty, not return localhost")
	}
}

func TestResolveFQDN_UnresolvedStaysEmpty(t *testing.T) {
	if got := resolveFQDN("", "localhost", "127.0.0.1", "", "", false, "casman"); got != "" {
		t.Fatalf("resolveFQDN() = %q, want empty", got)
	}
}

func TestResolveFQDN_RejectsLoopbackDomain(t *testing.T) {
	if got := resolveFQDN("localhost", "", "", "", "", false, "casman"); got != "" {
		t.Fatalf("resolveFQDN(localhost) = %q, want empty", got)
	}
}

func TestResolveFQDN_SkipsLocalhostDomainAndContinues(t *testing.T) {
	if got := resolveFQDN("localhost,example.test", "host.example", "", "", "", true, "casman"); got != "example.test" {
		t.Fatalf("resolveFQDN(localhost,example.test) = %q, want example.test", got)
	}
}

func TestResolveFQDNNormalizesHostnameCandidates(t *testing.T) {
	for _, test := range []struct {
		name      string
		hostname  string
		envHost   string
		want      string
	}{
		{name: "system hostname", hostname: "HTTPS://MyApp.com:8443/path", want: "myapp.com"},
		{name: "environment hostname", envHost: "https://MyApp.com:8443/path", want: "myapp.com"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := resolveFQDN("", test.hostname, test.envHost, "", "", false, "casman"); got != test.want {
				t.Fatalf("resolveFQDN() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestIsValidHostByMode(t *testing.T) {
	for _, test := range []struct {
		host string
		dev  bool
		want bool
	}{
		{"api.example.com", false, true},
		{"localhost", false, false},
		{"localhost", true, true},
		{"app.test", false, false},
		{"app.test", true, true},
		{"app.casman", true, true},
		{"192.168.1.1", true, false},
		{"myhost", true, false},
		{"co.uk", false, false},
		{"hidden.onion", true, true},
		{"casman", true, true},
		{"api.example.com ", false, false},
		{" https://api.example.com", false, false},
		{"api.example.com:443", false, false},
		{"api.example.com/path", false, false},
		{"api.example.com?x=1", false, false},
		{"user@api.example.com", false, false},
	} {
		if got := IsValidHost(test.host, test.dev, "casman"); got != test.want {
			t.Errorf("IsValidHost(%q, %v) = %v, want %v", test.host, test.dev, got, test.want)
		}
	}
	if IsValidEnvironmentHost("hidden.onion", true, "casman") {
		t.Fatal("environment host accepted an app-managed overlay name")
	}
	if !IsValidEnvironmentHost("https://api.example.com:8443/path", false, "casman") {
		t.Fatal("environment host was not normalized before validation")
	}
}

func TestGetAllDomainsValidatesEnvironmentHostsByMode(t *testing.T) {
	t.Setenv("DOMAIN", "localhost,app.test,api.example.com,192.168.1.1,hidden.onion")
	production := GetAllDomains("casman")
	if len(production) != 1 || production[0] != "api.example.com" {
		t.Fatalf("production domains = %#v, want only api.example.com", production)
	}
	development := GetAllDomains("casman", true)
	want := []string{"localhost", "app.test", "api.example.com"}
	if len(development) != len(want) {
		t.Fatalf("development domains = %#v, want %#v", development, want)
	}
	for index := range want {
		if development[index] != want[index] {
			t.Fatalf("development domains = %#v, want %#v", development, want)
		}
	}
}

func TestIsValidSSLHost(t *testing.T) {
	for host, want := range map[string]bool{
		"api.example.com":         true,
		"localhost":               false,
		"hidden.onion":            false,
		"hidden.i2p":              false,
		"service.exit":            false,
		"app.test":                false,
		"192.0.2.1":               false,
		" api.example.com":        false,
		"api.example.com ":        false,
		"https://api.example.com": false,
		"api.example.com:443":     false,
		"api.example.com/path":    false,
		"user@api.example.com":    false,
	} {
		if got := IsValidSSLHost(host); got != want {
			t.Errorf("IsValidSSLHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestIsLoopback(t *testing.T) {
	cases := map[string]bool{
		"localhost":   true,
		"127.0.0.1":   true,
		"::1":         true,
		"example.com": false,
		"8.8.8.8":     false,
	}
	for host, want := range cases {
		if got := isLoopback(host); got != want {
			t.Errorf("isLoopback(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestIsPublicIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"8.8.8.8", true},
		{"127.0.0.1", false},
		{"10.0.0.1", false},
		{"192.168.1.1", false},
		{"169.254.1.1", false},
		{"::1", false},
	}
	for _, c := range cases {
		ip := net.ParseIP(c.ip)
		if got := IsPublicIP(ip); got != c.want {
			t.Errorf("IsPublicIP(%q) = %v, want %v", c.ip, got, c.want)
		}
	}
}

func TestGetAllDomains_Empty(t *testing.T) {
	_ = os.Unsetenv("DOMAIN")
	if got := GetAllDomains("casman"); got != nil {
		t.Errorf("got %v, want nil", got)
	}
}

func TestGetAllDomains_Multiple(t *testing.T) {
	t.Setenv("DOMAIN", "https://A.example.com/path, b.example.com:8443,c.example.com.")
	got := GetAllDomains("casman")
	want := []string{"a.example.com", "b.example.com", "c.example.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestNormalizeDomainEntry(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"https://MyApp.com/", "myapp.com"},
		{"http://myapp.com:8080/path?x=1#top", "myapp.com"},
		{"MyApp.com.", "myapp.com"},
		{"myapp.com:8080/path", "myapp.com"},
		{"[2001:db8::1]:443", "2001:db8::1"},
		{"ftp://myapp.com", ""},
		{"https://user@myapp.com", ""},
	} {
		if got := NormalizeDomainEntry(test.input); got != test.want {
			t.Errorf("NormalizeDomainEntry(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestGetAllDomainsCollapsesNormalizedDuplicates(t *testing.T) {
	t.Setenv("DOMAIN", "https://Example.com/path,example.com.,EXAMPLE.COM:443")
	got := GetAllDomains("casman")
	if len(got) != 1 || got[0] != "example.com" {
		t.Fatalf("GetAllDomains() = %#v, want one normalized host", got)
	}
}

func TestDefaultTLSConfig(t *testing.T) {
	cfg := DefaultTLSConfig()
	if cfg == nil {
		t.Fatal("DefaultTLSConfig returned nil")
	}
	if len(cfg.CipherSuites) == 0 {
		t.Error("expected non-empty CipherSuites")
	}
	if len(cfg.CurvePreferences) != 0 {
		t.Error("production TLS config must leave curve preferences to crypto/tls defaults")
	}
}

func TestDefaultTLSConfigNegotiatesHybridAndClassicalGroups(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = DefaultTLSConfig()
	server.StartTLS()
	defer server.Close()

	checkGroup := func(groups []tls.CurveID, want tls.CurveID) {
		t.Helper()
		transport := server.Client().Transport.(*http.Transport).Clone()
		transport.TLSClientConfig = transport.TLSClientConfig.Clone()
		transport.TLSClientConfig.CurvePreferences = groups
		client := &http.Client{Transport: transport}
		defer transport.CloseIdleConnections()
		response, err := client.Get(server.URL)
		if err != nil {
			t.Fatalf("TLS request for curve group %v: %v", groups, err)
		}
		defer func() { _ = response.Body.Close() }()
		if response.TLS == nil {
			t.Fatal("TLS client state is missing")
		}
		if response.TLS.CurveID != want {
			t.Fatalf("negotiated curve group = %v, want %v", response.TLS.CurveID, want)
		}
	}
	checkGroup([]tls.CurveID{tls.X25519MLKEM768}, tls.X25519MLKEM768)
	checkGroup([]tls.CurveID{tls.X25519}, tls.X25519)
}

func TestServeBothTimeoutReloadKeepsListenersAvailable(t *testing.T) {
	listen := func() net.Listener {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		return listener
	}
	httpListener, httpsListener := listen(), listen()
	httpAddr, httpsAddr := httpListener.Addr().String(), httpsListener.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	updates := make(chan HTTPTimeouts, 1)
	done := make(chan error, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	go func() {
		done <- ServeBothOnListenersWithTimeoutUpdates(ctx, httpAddr, httpsAddr, httpListener, httpsListener, handler, &Provisioner{}, HTTPTimeouts{
			Read: time.Second, Write: time.Second, Idle: time.Second,
		}, updates, ready)
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("ServeBothWithTimeoutUpdates: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("listeners did not become ready")
	}
	updates <- HTTPTimeouts{Read: 2 * time.Second, Write: 3 * time.Second, Idle: 4 * time.Second}
	client := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return errors.New("stop redirect") }}
	var response *http.Response
	var err error
	deadline := time.Now().Add(5 * time.Second)
	for {
		response, err = client.Get("http://" + httpAddr + "/reload-check")
		if err == nil && response != nil && response.StatusCode == http.StatusNoContent {
			break
		}
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		if time.Now().After(deadline) {
			t.Fatalf("loopback HTTP request after timeout update = response %v, error %v", response, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	connection, err := net.DialTimeout("tcp", httpsAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("HTTPS listener unavailable after timeout update: %v", err)
	}
	_ = connection.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeBothWithTimeoutUpdates shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("listeners did not shut down")
	}
}

func TestServeTLSOnListenerStartsAndShutsDown(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- ServeTLSOnListenerWithTimeoutUpdates(ctx, listener.Addr().String(), listener, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), &Provisioner{}, HTTPTimeouts{
			Read: time.Second, Write: time.Second, Idle: time.Second,
		}, nil, ready)
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("single HTTPS listener: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("single HTTPS listener did not become ready")
	}
	connection, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("single HTTPS listener unavailable: %v", err)
	}
	_ = connection.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("single HTTPS listener shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("single HTTPS listener did not shut down")
	}
}

func TestGetGlobalIPv6_NoPanic(t *testing.T) {
	// These depend on the host's network interfaces; just ensure they
	// run without panicking and return a valid (possibly empty) string.
	_ = getGlobalIPv6()
}
