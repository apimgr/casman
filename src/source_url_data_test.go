package main_test

import (
	"net/http"
	"testing"
	"time"
)

func TestNVDDataFeedSourceURL(t *testing.T) {
	client := &http.Client{Timeout: 10 * time.Second}
	result, err := probeRemoteSource(t.Context(), client, remoteSource{
		id: "nvd_cve_feed", url: "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.meta", method: http.MethodGet,
	})
	if isProbeNetworkUnavailable(err) {
		t.Skipf("SKIP: network unavailable for NVD source URL: %v", err)
	}
	if err != nil {
		t.Fatalf("NVD source URL probe failed: %v", err)
	}
	if result.skipped != "" {
		t.Skipf("SKIP: NVD source URL: %s", result.skipped)
	}
}
