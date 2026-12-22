package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/common/i18n"
)

func TestTorControlStatusIsLoopbackOnlyAndCanonical(t *testing.T) {
	server := newRoutableServer(t)
	router := server.setupRouter()
	request := httptest.NewRequest(http.MethodGet, "/server/tor/status", nil)
	request.RemoteAddr = "127.0.0.1:34567"
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("loopback status response = (%d, %q): %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Running            bool   `json:"running"`
			Version            string `json:"version"`
			BootstrapPercent   int    `json:"bootstrap_percent"`
			CircuitEstablished bool   `json:"circuit_established"`
			Vanity             struct {
				State string `json:"state"`
			} `json:"vanity"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.OK || envelope.Data.Running || envelope.Data.Version == "" || envelope.Data.Vanity.State != "idle" {
		t.Fatalf("Tor status envelope = %#v", envelope)
	}

	request = httptest.NewRequest(http.MethodGet, "/server/tor/status", nil)
	request.Header.Set("Accept-Language", "es")
	request.RemoteAddr = "192.0.2.10:34567"
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), i18n.Translate("es", "errors.not_found")) {
		t.Fatalf("non-loopback status = (%d, %q), want localized 404", response.Code, response.Body.String())
	}
}

func TestTorControlRejectsMethodMismatchAndUnknownJSONFields(t *testing.T) {
	server := newRoutableServer(t)
	router := server.setupRouter()
	request := httptest.NewRequest(http.MethodPost, "/server/tor/status", strings.NewReader(`{}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept-Language", "es")
	request.RemoteAddr = "127.0.0.1:34567"
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), i18n.Translate("es", "errors.not_found")) {
		t.Fatalf("method mismatch = (%d, %q), want localized 404", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/server/tor/validate", strings.NewReader(`{"confirm":true}`))
	request.Header.Set("Content-Type", "application/json")
	request.RemoteAddr = "127.0.0.1:34567"
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"error":"BAD_REQUEST"`) {
		t.Fatalf("unknown field response = (%d, %s)", response.Code, response.Body.String())
	}
}

func TestTorControlValidationLocalizesIssueMessages(t *testing.T) {
	server := newRoutableServer(t)
	server.tor = nil
	router := server.setupRouter()
	request := httptest.NewRequest(http.MethodPost, "/server/tor/validate", strings.NewReader(`{}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept-Language", "es")
	request.RemoteAddr = "127.0.0.1:34567"
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "El servicio Tor no está disponible.") || strings.Contains(response.Body.String(), "MessageKey") {
		t.Fatalf("localized validation response = (%d, %q)", response.Code, response.Body.String())
	}
}

func TestTorControlErrorsUseRequestLanguage(t *testing.T) {
	server := newRoutableServer(t)
	router := server.setupRouter()
	request := httptest.NewRequest(http.MethodPost, "/server/tor/regenerate", strings.NewReader(`{"confirm":false}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept-Language", "es")
	request.RemoteAddr = "127.0.0.1:34567"
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "La solicitud de control de Tor no superó la validación.") {
		t.Fatalf("localized Tor control error = (%d, %q)", response.Code, response.Body.String())
	}
}
