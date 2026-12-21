package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/common/i18n"
	"golang.org/x/net/html"
)

func TestDebugAppScriptEmbedsResolvedLocaleMessages(t *testing.T) {
	document, err := html.Parse(strings.NewReader(`<!doctype html><html lang="es"><body>` + debugAppScript("es") + `</body></html>`))
	if err != nil {
		t.Fatalf("parse debug page script: %v", err)
	}
	var messagesJSON string
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "script" {
			for _, attribute := range node.Attr {
				if attribute.Key == "data-messages" {
					messagesJSON = attribute.Val
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(document)
	var messages map[string]string
	if err := json.Unmarshal([]byte(messagesJSON), &messages); err != nil {
		t.Fatalf("decode debug script messages: %v", err)
	}
	if messages["copy_code"] != "Copiar código" {
		t.Errorf("debug app script copy label = %q, want the Spanish translation", messages["copy_code"])
	}
}

func TestDebugUnavailableResponsesUseResolvedLanguage(t *testing.T) {
	s := newRoutableServer(t)
	tests := []struct {
		name    string
		key     string
		status  int
		handler func(http.ResponseWriter, *http.Request)
	}{
		{name: "configuration", key: "server_ui.http_errors.configuration_unavailable", status: http.StatusServiceUnavailable, handler: s.debugConfig},
		{name: "cache", key: "server_ui.http_errors.cache_unavailable", status: http.StatusServiceUnavailable, handler: s.debugCache},
		{name: "database", key: "server_ui.http_errors.database_unavailable", status: http.StatusServiceUnavailable, handler: s.debugDB},
		{name: "scheduler", key: "server_ui.http_errors.scheduler_unavailable", status: http.StatusServiceUnavailable, handler: s.debugScheduler},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/debug/"+test.name+"?lang=es", nil)
			request.Header.Set("Accept-Language", "en")
			request.AddCookie(&http.Cookie{Name: "lang", Value: "de"})
			response := httptest.NewRecorder()
			test.handler(response, request)
			var body map[string]string
			if response.Code != test.status || json.Unmarshal(response.Body.Bytes(), &body) != nil {
				t.Fatalf("debug error response = %d %q", response.Code, response.Body.String())
			}
			if got, want := body["error"], i18n.Translate("es", test.key); got != want {
				t.Fatalf("debug error = %q, want translated error %q", got, want)
			}
		})
	}
}

func TestDebugRouteInventoryErrorUsesResolvedLanguage(t *testing.T) {
	s := newRoutableServer(t)
	request := httptest.NewRequest(http.MethodGet, "/debug/routes?lang=es", nil)
	request.Header.Set("Accept-Language", "en")
	request.AddCookie(&http.Cookie{Name: "lang", Value: "de"})
	message := debugErrorMessage(s, request, "server_ui.http_errors.route_inventory_unavailable")
	if want := i18n.Translate("es", "server_ui.http_errors.route_inventory_unavailable"); message != want {
		t.Fatalf("route inventory error = %q, want translated error %q", message, want)
	}
}

func TestRedactDebugValueUsesTranslatedUnavailableMessage(t *testing.T) {
	message := i18n.Translate("es", "server_ui.http_errors.configuration_unavailable")
	value := redactDebugValue(make(chan int), message)
	body, ok := value.(map[string]string)
	if !ok || body["error"] != message {
		t.Fatalf("redaction error = %#v, want translated message %q", value, message)
	}
}
