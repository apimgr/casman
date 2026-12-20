package handler

import (
	"net/http/httptest"
	"testing"

	"github.com/apimgr/casman/src/config"
)

func TestClearSiteDataUsesConfiguredDirectives(t *testing.T) {
	h := &Handlers{cfg: &config.Config{
		Sources: map[string]string{},
		Web: config.WebConfig{Headers: config.WebHeadersConfig{ClearSiteData: config.ClearSiteDataConfig{
			OnTokenRevocation: true, OnConsentWithdrawal: true, ExecutionContexts: true,
		}}},
	}}
	response := httptest.NewRecorder()
	clearSiteDataForTokenRevocation(h, response)
	if got, want := response.Header().Get("Clear-Site-Data"), `"cache", "storage", "executionContexts"`; got != want {
		t.Fatalf("configured Clear-Site-Data = %q, want %q", got, want)
	}

	h.cfg.Web.Headers.ClearSiteData.OnTokenRevocation = false
	response = httptest.NewRecorder()
	clearSiteDataForTokenRevocation(h, response)
	if got := response.Header().Get("Clear-Site-Data"); got != "" {
		t.Errorf("disabled revocation Clear-Site-Data = %q, want absent", got)
	}
}
