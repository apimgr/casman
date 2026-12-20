package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apimgr/casman/src/server/handler"
)

func TestSubmitRegistryWaitsAndReplaysAnInFlightResponse(t *testing.T) {
	registry := newSubmitRegistry()
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	middleware := registry.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Location", "/done")
		w.WriteHeader(http.StatusSeeOther)
	}))
	serve := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/save", strings.NewReader("value=one"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.RemoteAddr = "192.0.2.10:1234"
		response := httptest.NewRecorder()
		middleware.ServeHTTP(response, request)
		return response
	}

	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { firstDone <- serve() }()
	<-started
	secondDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { secondDone <- serve() }()
	time.Sleep(10 * time.Millisecond)
	close(release)
	first, second := <-firstDone, <-secondDone
	for _, response := range []*httptest.ResponseRecorder{first, second} {
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/done" || response.Header().Get("Content-Type") != "text/plain" {
			t.Fatalf("response = %d, headers %v, want matching redirect", response.Code, response.Header())
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("action calls = %d, want 1", calls.Load())
	}
}

func TestSubmitRegistryKeysByCallerMethodPathAndBody(t *testing.T) {
	registry := newSubmitRegistry()
	var calls atomic.Int32
	middleware := registry.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	serve := func(path, body, address, csrf string) {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.RemoteAddr = address
		if csrf != "" {
			request = request.WithContext(context.WithValue(request.Context(), csrfTokenKey, csrf))
		}
		middleware.ServeHTTP(httptest.NewRecorder(), request)
	}
	serve("/save", "value=one", "192.0.2.10:1", "")
	serve("/save", "value=one", "192.0.2.10:2", "")
	serve("/save", "value=two", "192.0.2.10:2", "")
	serve("/other", "value=one", "192.0.2.10:2", "")
	serve("/save", "value=one", "192.0.2.11:2", "")
	serve("/save", "value=one", "192.0.2.12:2", "another-session")
	if got := calls.Load(); got != 5 {
		t.Fatalf("action calls = %d, want 5 distinct submissions", got)
	}
}

func TestSubmitRegistryDropsCompletedKeyAfterFiveSeconds(t *testing.T) {
	registry := newSubmitRegistry()
	entry, owner, full := registry.reserve("key", time.Now())
	if !owner || full {
		t.Fatalf("reserve = owner %t, full %t", owner, full)
	}
	registry.complete("key", entry, submitResult{body: []byte("saved")}, time.Now())
	_, owner, full = registry.reserve("key", time.Now().Add(submitRetention))
	if !owner || full {
		t.Fatalf("reserve after retention = owner %t, full %t", owner, full)
	}
}

func TestSubmitRegistryAcceptsFormsWithoutReplayFields(t *testing.T) {
	var called atomic.Bool
	middleware := newSubmitRegistry().Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called.Store(true)
		if r.FormValue("value") != "accepted" {
			t.Errorf("value = %q, want accepted", r.FormValue("value"))
		}
	}))
	request := httptest.NewRequest(http.MethodPost, "/save", strings.NewReader("value=accepted"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !called.Load() {
		t.Fatalf("response/called = %d/%t, want 200/true", response.Code, called.Load())
	}
}

func TestSubmitRegistryAppliesBookmarkImportLimitBeforeParsing(t *testing.T) {
	var called atomic.Bool
	middleware := newSubmitRegistry().Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called.Store(true)
	}))
	request := httptest.NewRequest(http.MethodPost, "/manuals/server/preferences/bookmarks/import", strings.NewReader(strings.Repeat("x", handler.MaxBookmarkTransferBytes+1)))
	request.Header.Set("Content-Type", "multipart/form-data; boundary=test")
	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge || called.Load() {
		t.Fatalf("response/called = %d/%t, want 413/false", response.Code, called.Load())
	}
}
