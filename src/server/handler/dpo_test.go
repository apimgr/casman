package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/apimgr/casman/src/config"
)

func TestAPIDPOContactFallbackAndRequestResolvedPrivacyURL(t *testing.T) {
	for _, test := range []struct {
		name, dpoEmail, generalEmail, adminEmail, wantName, wantEmail string
	}{
		{name: "DPO contact", dpoEmail: "dpo@example.test", generalEmail: "general@example.test", adminEmail: "admin@example.test", wantName: "Privacy Officer", wantEmail: "dpo@example.test"},
		{name: "general fallback", generalEmail: "general@example.test", adminEmail: "admin@example.test", wantEmail: "general@example.test"},
		{name: "empty public contacts", adminEmail: "admin@example.test"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Server.Contact.DPO.Name = test.wantName
			cfg.Server.Contact.DPO.Email = test.dpoEmail
			cfg.Server.Contact.General.Email = test.generalEmail
			cfg.Server.Contact.Admin.Email = test.adminEmail
			h := &Handlers{cfg: cfg}
			request := httptest.NewRequest(http.MethodGet, "https://privacy.example.test/api/v1/server/dpo", nil)
			response := httptest.NewRecorder()
			h.APIDPO(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("status = %d, body=%s", response.Code, response.Body.String())
			}
			var body struct {
				Name       string  `json:"name"`
				Email      string  `json:"email"`
				PrivacyURL *string `json:"privacy_url"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if body.Name != test.wantName || body.Email != test.wantEmail {
				t.Fatalf("DPO response = %+v", body)
			}
			if body.PrivacyURL == nil || *body.PrivacyURL != "https://privacy.example.test/server/privacy" {
				t.Errorf("privacy_url = %v", body.PrivacyURL)
			}
			if test.adminEmail != "" && body.Email == test.adminEmail {
				t.Fatal("DPO response exposed admin email")
			}
		})
	}
}
