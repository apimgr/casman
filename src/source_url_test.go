package main_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/geoip"
	"github.com/apimgr/casman/src/server/blocklist"
	"github.com/apimgr/casman/src/ssl"
	"github.com/apimgr/casman/src/updater"
)

type remoteSource struct {
	id             string
	url            string
	method         string
	credentialEnv  string
	credentialName string
}

type sourceProbeResult struct {
	status  int
	skipped string
}

func TestRemoteSourceURLs(t *testing.T) {
	endpoints := []remoteSource{
		{id: "geoip_asn", url: geoip.ASNURL, method: http.MethodGet},
		{id: "geoip_country", url: geoip.CountryURL, method: http.MethodGet},
		{id: "geoip_city_ipv4", url: geoip.CityIPv4URL, method: http.MethodGet},
		{id: "geoip_city_ipv6", url: geoip.CityIPv6URL, method: http.MethodGet},
		{id: "blocklist_firehol_level1", url: blocklist.FireholURL, method: http.MethodGet},
		{id: "server_release_list", url: "https://api.github.com/repos/" + updater.GitHubOwner + "/" + updater.GitHubRepo + "/releases", method: http.MethodGet},
		{id: "captcha_recaptcha", url: "https://www.google.com/recaptcha/api/siteverify", method: http.MethodPost, credentialEnv: "CASMAN_TEST_RECAPTCHA_SECRET", credentialName: "secret"},
		{id: "captcha_hcaptcha", url: "https://api.hcaptcha.com/siteverify", method: http.MethodPost, credentialEnv: "CASMAN_TEST_HCAPTCHA_SECRET", credentialName: "secret"},
	}
	for _, endpoint := range ssl.PublicIPServiceURLs() {
		endpoints = append(endpoints, remoteSource{id: "public_ip_" + urlHost(endpoint), url: endpoint, method: http.MethodGet})
	}

	for _, endpoint := range endpoints {
		endpoint := endpoint
		t.Run(endpoint.id, func(t *testing.T) {
			client := &http.Client{Timeout: 10 * time.Second}
			result, err := probeRemoteSource(t.Context(), client, endpoint)
			if isProbeNetworkUnavailable(err) {
				t.Skipf("SKIP: network unavailable for source %s (%s): %v", endpoint.id, endpoint.url, err)
			}
			if err != nil {
				t.Fatalf("source %s probe failed for %s: %v", endpoint.id, endpoint.url, err)
			}
			if result.skipped != "" {
				t.Skipf("SKIP: source %s (%s): %s", endpoint.id, endpoint.url, result.skipped)
			}
		})
	}
}

func TestProbeRemoteSourceUsesDeclaredMethodAndCredential(t *testing.T) {
	var method, body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		data, _ := io.ReadAll(r.Body)
		body = string(data)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	t.Setenv("CASMAN_TEST_SOURCE_SECRET", "probe-secret")
	result, err := probeRemoteSource(context.Background(), server.Client(), remoteSource{
		id: "captcha", url: server.URL, method: http.MethodPost,
		credentialEnv: "CASMAN_TEST_SOURCE_SECRET", credentialName: "secret",
	})
	if err != nil || result.skipped != "" {
		t.Fatalf("probe result = %#v, %v", result, err)
	}
	if method != http.MethodPost || !strings.Contains(body, "secret=probe-secret") || !strings.Contains(body, "response=source-url-probe") {
		t.Fatalf("probe request = %s %q; want POST with declared credential and query value", method, body)
	}
}

func TestProbeRemoteSourceFallbackAndGoneStatuses(t *testing.T) {
	tests := []struct {
		name     string
		head     int
		get      int
		wantGone bool
		wantSkip bool
	}{
		{name: "head fallback accepts ranged get", head: http.StatusMethodNotAllowed, get: http.StatusPartialContent},
		{name: "get 404 is gone", head: http.StatusInternalServerError, get: http.StatusNotFound, wantGone: true},
		{name: "get 410 is gone", head: http.StatusMethodNotAllowed, get: http.StatusGone, wantGone: true},
		{name: "unauthorized is not gone", head: http.StatusUnauthorized, get: http.StatusUnauthorized, wantSkip: true},
		{name: "forbidden is not gone", head: http.StatusForbidden, get: http.StatusForbidden, wantSkip: true},
		{name: "unsupported get is not gone", head: http.StatusMethodNotAllowed, get: http.StatusNotImplemented, wantSkip: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodHead {
					w.WriteHeader(test.head)
					return
				}
				if r.Header.Get("Range") != "bytes=0-0" {
					t.Errorf("GET Range = %q, want bytes=0-0", r.Header.Get("Range"))
				}
				w.WriteHeader(test.get)
			}))
			defer server.Close()
			result, err := probeRemoteSource(context.Background(), server.Client(), remoteSource{id: "test", url: server.URL, method: http.MethodGet})
			if (err != nil) != test.wantGone || (result.skipped != "") != test.wantSkip {
				t.Fatalf("probe = %#v, %v; want gone=%t skip=%t", result, err, test.wantGone, test.wantSkip)
			}
		})
	}
}

func TestProbeRemoteSourceSkipsWithoutCredential(t *testing.T) {
	result, err := probeRemoteSource(context.Background(), http.DefaultClient, remoteSource{
		id: "captcha", url: "https://example.invalid/verify", method: http.MethodPost,
		credentialEnv: "CASMAN_TEST_MISSING_SECRET", credentialName: "secret",
	})
	if err != nil || !strings.Contains(result.skipped, "credential CASMAN_TEST_MISSING_SECRET is unavailable") {
		t.Fatalf("probe = %#v, %v; want explicit missing-credential skip", result, err)
	}
}

func probeRemoteSource(ctx context.Context, client *http.Client, source remoteSource) (sourceProbeResult, error) {
	if client == nil {
		return sourceProbeResult{}, fmt.Errorf("HTTP client is required")
	}
	if source.credentialEnv != "" {
		credential := os.Getenv(source.credentialEnv)
		if credential == "" {
			return sourceProbeResult{skipped: "credential " + source.credentialEnv + " is unavailable"}, nil
		}
		form := url.Values{source.credentialName: {credential}, "response": {"source-url-probe"}}
		request, err := http.NewRequestWithContext(ctx, source.method, source.url, strings.NewReader(form.Encode()))
		if err != nil {
			return sourceProbeResult{}, err
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return sendSourceProbe(client, request)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, source.url, nil)
	if err != nil {
		return sourceProbeResult{}, err
	}
	result, err := sendSourceProbe(client, request)
	if err != nil || result.skipped == "" && result.status >= http.StatusOK && result.status < http.StatusMultipleChoices {
		return result, err
	}
	request, err = http.NewRequestWithContext(ctx, http.MethodGet, source.url, nil)
	if err != nil {
		return sourceProbeResult{}, err
	}
	request.Header.Set("Range", "bytes=0-0")
	return sendSourceProbe(client, request)
}

func sendSourceProbe(client *http.Client, request *http.Request) (sourceProbeResult, error) {
	response, err := client.Do(request)
	if err != nil {
		return sourceProbeResult{}, err
	}
	defer func() { _ = response.Body.Close() }()
	result := sourceProbeResult{status: response.StatusCode}
	switch response.StatusCode {
	case http.StatusNotFound, http.StatusGone:
		return result, fmt.Errorf("source URL is gone: HTTP %d", response.StatusCode)
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		result.skipped = fmt.Sprintf("HTTP %d indicates missing credentials or unsupported method, not a retired source", response.StatusCode)
	case http.StatusTooManyRequests:
		result.skipped = "HTTP 429 is a temporary rate limit"
	default:
		if response.StatusCode >= http.StatusInternalServerError {
			result.skipped = fmt.Sprintf("HTTP %d is a temporary source failure", response.StatusCode)
		} else if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
			return result, fmt.Errorf("source URL probe returned HTTP %d", response.StatusCode)
		}
	}
	return result, nil
}

func isProbeNetworkUnavailable(err error) bool {
	if err == nil {
		return false
	}
	var dnsError *net.DNSError
	var operationError *net.OpError
	var networkError net.Error
	return errors.As(err, &dnsError) || errors.As(err, &operationError) || errors.As(err, &networkError) && networkError.Timeout()
}

func urlHost(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "invalid"
	}
	return strings.NewReplacer(".", "_", ":", "_").Replace(parsed.Hostname())
}
