package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/apimgr/casman/src/config"
)

func TestTrustedProxyManagerIncludesAlwaysListenAndResolvedRanges(t *testing.T) {
	manager := NewTrustedProxyManager(config.TrustedProxiesConfig{Additional: []string{"198.51.100.0/24", "edge.example.test"}}, "192.0.2.7")
	manager.resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "edge.example.test" {
			t.Fatalf("unexpected DNS host %q", host)
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}
	if err := manager.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, peer := range []string{"127.0.0.1:80", "10.4.0.2:80", "192.0.2.222:80", "198.51.100.3:80", "203.0.113.10:80"} {
		if !manager.IsTrustedPeer(peer) {
			t.Errorf("peer %q should be trusted", peer)
		}
	}
	if manager.IsTrustedPeer("8.8.8.8:443") {
		t.Fatal("unlisted public peer was trusted")
	}
	if manager.IsTrustedAddress(netip.MustParseAddr("0.0.0.0")) {
		t.Fatal("unspecified address was trusted")
	}
}

func TestTrustedProxyManagerKeepsLastDNSResultOnRefreshFailure(t *testing.T) {
	manager := NewTrustedProxyManager(config.TrustedProxiesConfig{Additional: []string{"edge.example.test"}}, "[::]")
	manager.resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.8")}, nil
	}
	if err := manager.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	manager.resolve = func(context.Context, string) ([]netip.Addr, error) { return nil, context.DeadlineExceeded }
	if err := manager.Refresh(context.Background()); err == nil {
		t.Fatal("failed DNS refresh was not reported")
	}
	if !manager.IsTrustedPeer("203.0.113.8:443") {
		t.Fatal("last successful DNS address was discarded")
	}
}

func TestRealIPMiddlewareFollowsTrustedProxyChain(t *testing.T) {
	manager := NewTrustedProxyManager(config.TrustedProxiesConfig{Additional: []string{"198.51.100.0/24"}, ClientIPHeader: "auto"}, "[::]")
	if err := manager.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ name, peer, header, value, want string }{
		{"single", "10.0.0.1:443", "X-Forwarded-For", "203.0.113.9", "203.0.113.9"},
		{"appended-real-hop", "10.0.0.1:443", "X-Forwarded-For", "1.2.3.4, 203.0.113.9", "203.0.113.9"},
		{"configured-proxy-hop", "10.0.0.1:443", "X-Forwarded-For", "203.0.113.9, 198.51.100.7", "203.0.113.9"},
		{"all-trusted", "10.0.0.1:443", "X-Forwarded-For", "10.1.1.1, 10.0.0.2", "10.1.1.1"},
		{"invalid-hop", "10.0.0.1:443", "X-Forwarded-For", "203.0.113.9, unknown", "10.0.0.1"},
		{"untrusted-peer", "8.8.8.8:443", "X-Forwarded-For", "203.0.113.9", "8.8.8.8"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			handler := realIPMiddlewareWithTrustedProxies(manager, nil)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = clientIP(r) }))
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tc.peer
			r.Header.Set(tc.header, tc.value)
			handler.ServeHTTP(httptest.NewRecorder(), r)
			if got != tc.want {
				t.Fatalf("client IP = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestClientIPNormalizationVectors(t *testing.T) {
	cases := map[string]string{
		"192.0.2.1": "192.0.2.1", "192.0.2.1:8080": "192.0.2.1",
		"::ffff:192.0.2.1": "192.0.2.1", "[2001:DB8::1]:443": "2001:db8::1",
		"2001:0db8:0000:0000:0000:0000:0000:0001": "2001:db8::1", "fe80::1%eth0": "fe80::1",
	}
	for input, want := range cases {
		address, ok := normalizeProxyIP(input)
		if !ok || address.String() != want {
			t.Errorf("normalizeProxyIP(%q) = %v/%t, want %q", input, address, ok, want)
		}
	}
	if _, ok := normalizeProxyIP("not-an-ip"); ok {
		t.Fatal("invalid client IP was accepted")
	}
}

func TestForwardedHeaderParsesQuotedIPv6AndPinnedHeader(t *testing.T) {
	manager := NewTrustedProxyManager(config.TrustedProxiesConfig{ClientIPHeader: "Forwarded"}, "[::]")
	if err := manager.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "10.0.0.1:443"
	r.Header.Set("X-Forwarded-For", "192.0.2.99")
	r.Header.Set("Forwarded", `for="[2001:DB8::1]:4711", for=10.0.0.2`)
	var got string
	realIPMiddlewareWithTrustedProxies(manager, nil)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = clientIP(r) })).ServeHTTP(httptest.NewRecorder(), r)
	if got != "2001:db8::1" {
		t.Fatalf("pinned Forwarded IP = %q", got)
	}
}
