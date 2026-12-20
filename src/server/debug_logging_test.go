package server

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/config"
)

func TestDebugMiddlewareRedactsSensitiveRequestDataAndRestoresBody(t *testing.T) {
	var logs bytes.Buffer
	s := &Server{
		cfg:         &config.Config{},
		debugLogger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	s.cfg.Server.Debug.LogBodies = true
	s.cfg.Server.Debug.MaxBodyLogSize = "1KB"
	next := s.debugMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		if got, want := string(body), `{"password":"body-secret","message":"visible"}`; got != want {
			t.Errorf("handler body = %q, want %q", got, want)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"token":"response-secret","status":"ok"}`)
	}))

	request := httptest.NewRequest(http.MethodPost, "/submit/own_abcdefghijklmnopqrstuvwxyz?token=query-secret&term=visible&note=adm_abcdefghijklmnopqrstuvwxyz", strings.NewReader(`{"password":"body-secret","message":"visible"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer header-secret")
	request.Header.Set("User-Agent", "test-agent")
	request.Header.Set("X-Request-ID", "mtr_abcdefghijklmnopqrstuvwxyz")
	response := httptest.NewRecorder()
	next.ServeHTTP(response, request)

	if response.Code != http.StatusCreated || response.Body.String() != `{"token":"response-secret","status":"ok"}` {
		t.Fatalf("response = %d %q", response.Code, response.Body.String())
	}
	output := logs.String()
	for _, secret := range []string{"query-secret", "body-secret", "response-secret", "header-secret", "own_abcdefghijklmnopqrstuvwxyz", "adm_abcdefghijklmnopqrstuvwxyz", "mtr_abcdefghijklmnopqrstuvwxyz"} {
		if strings.Contains(output, secret) {
			t.Errorf("debug log contains sensitive value %q: %s", secret, output)
		}
	}
	for _, safe := range []string{"visible", "test-agent", "[redacted]"} {
		if !strings.Contains(output, safe) {
			t.Errorf("debug log does not contain expected sanitized value %q: %s", safe, output)
		}
	}
}

func TestDebugMiddlewareDoesNotReadBodiesWhenDisabled(t *testing.T) {
	var logs bytes.Buffer
	s := &Server{
		cfg:         &config.Config{},
		debugLogger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	request := httptest.NewRequest(http.MethodPost, "/submit", strings.NewReader("payload"))
	var received string
	s.debugMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		received = string(body)
	})).ServeHTTP(httptest.NewRecorder(), request)
	if received != "payload" {
		t.Fatalf("handler received %q, want original body", received)
	}
	if strings.Contains(logs.String(), "payload") {
		t.Fatalf("debug log captured a body while body logging was disabled: %s", logs.String())
	}
}
