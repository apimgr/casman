package handler

import (
	"net/http/httptest"
	"testing"

	"github.com/apimgr/casman/src/config"
)

func TestContactAPIDescriptorsExposeConditionalRules(t *testing.T) {
	fields := contactAPIDescriptors(false)
	var reportedURL *int
	var reportedRule string
	for _, field := range fields {
		switch field.Name {
		case "reported_url":
			if field.RequiredWhen != nil {
				reportedURL = field.MaxLength
				reportedRule = field.RequiredWhen.Field
				if field.RequiredWhen.In == nil || len(field.RequiredWhen.In) != 2 || field.RequiredWhen.In[0] != "abuse" || field.RequiredWhen.In[1] != "dmca" {
					t.Fatalf("reported_url required_when = %#v", field.RequiredWhen)
				}
			}
		}
	}
	if reportedURL == nil || *reportedURL != 2048 || reportedRule != "type" {
		t.Fatalf("reported_url descriptor is incomplete: max=%v rule=%q", reportedURL, reportedRule)
	}
	securityFields := contactAPIDescriptors(true)
	var creditHandle *int
	var creditRuleField, creditRuleValue string
	var researcherGPGFound bool
	for _, field := range securityFields {
		if field.Name == "credit_handle" {
			creditHandle = field.MaxLength
			if field.RequiredWhen != nil {
				creditRuleField, creditRuleValue = field.RequiredWhen.Field, field.RequiredWhen.Equals
			}
		}
		if field.Name == "researcher_gpg" {
			researcherGPGFound = true
			if field.MaxLength == nil || *field.MaxLength != 16384 || field.MaxLengthWhen == nil || len(*field.MaxLengthWhen) != 1 || (*field.MaxLengthWhen)[0].Prefix != "https://" || (*field.MaxLengthWhen)[0].MaxLength != 2048 {
				t.Fatalf("researcher_gpg descriptor is incomplete: %#v", field)
			}
		}
	}
	if creditHandle == nil || *creditHandle != 100 || creditRuleField != "credit_preference" || creditRuleValue != "handle" {
		t.Fatalf("credit_handle descriptor is incomplete: max=%v field=%q value=%q", creditHandle, creditRuleField, creditRuleValue)
	}
	if !researcherGPGFound {
		t.Fatal("researcher_gpg descriptor missing")
	}
}

func TestSameSiteFormPostRequiresTrustedOriginEvidence(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Mode = "development"
	h := New(cfg, "test", "", "")
	tests := []struct {
		name    string
		origin  string
		referer string
		fetch   string
		want    bool
	}{
		{name: "same origin", origin: "https://example.test", fetch: "same-origin", want: true},
		{name: "same site fetch metadata", fetch: "same-origin", want: true},
		{name: "missing evidence", want: false},
		{name: "cross origin", origin: "https://attacker.test", fetch: "same-origin", want: false},
		{name: "cross site metadata", origin: "https://example.test", fetch: "cross-site", want: false},
		{name: "same origin referer", referer: "https://example.test/path", want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "https://example.test/server/contact", nil)
			r.Header.Set("Origin", test.origin)
			r.Header.Set("Referer", test.referer)
			r.Header.Set("Sec-Fetch-Site", test.fetch)
			if got := sameSiteFormPost(h, r); got != test.want {
				t.Fatalf("sameSiteFormPost() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestContactRouteMatcher(t *testing.T) {
	if !routeMatchesPath("/man/{os}/{section}/{name}", "/man/linux/1/ls") {
		t.Fatal("route pattern did not match a concrete resource path")
	}
	if routeMatchesPath("/man/{os}/{section}/{name}", "/man/linux/ls") {
		t.Fatal("route pattern matched a path with a different segment count")
	}
}
