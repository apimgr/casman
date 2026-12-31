package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/swagger"
)

func TestRequestClassTimeoutMiddlewareUsesStandardDeadline(t *testing.T) {
	registry := swagger.NewRouteRegistry()
	if err := registry.Add(swagger.Route{Method: http.MethodGet, Path: "/standard"}); err != nil {
		t.Fatal(err)
	}
	handler := RequestClassTimeoutMiddlewareProvider(registry, func() config.RequestLimitConfig {
		return config.RequestLimitConfig{Timeout: config.RequestTimeoutConfig{Read: "5ms", Write: "5ms"}}
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		time.Sleep(30 * time.Millisecond)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/standard", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("standard timeout status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
}

func TestTransferLimitMiddlewareRejectsConcurrentClientTransfer(t *testing.T) {
	registry := swagger.NewRouteRegistry()
	if err := registry.Add(swagger.Route{Method: http.MethodGet, Path: "/download", Class: "download"}); err != nil {
		t.Fatal(err)
	}
	var entered sync.WaitGroup
	entered.Add(8)
	release := make(chan struct{})
	transfer := TransferLimitMiddlewareProvider(registry, func() config.RequestLimitConfig {
		return config.RequestLimitConfig{}
	}, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		entered.Done()
		<-release
	}))
	for range 8 {
		request := httptest.NewRequest(http.MethodGet, "/download", nil)
		request.RemoteAddr = "192.0.2.5:1234"
		go transfer.ServeHTTP(httptest.NewRecorder(), request)
	}
	entered.Wait()
	second := httptest.NewRequest(http.MethodGet, "/download", nil)
	second.RemoteAddr = "192.0.2.5:5678"
	response := httptest.NewRecorder()
	transfer.ServeHTTP(response, second)
	close(release)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") != "1" {
		t.Fatalf("second transfer response = %d, Retry-After=%q; want 429 and 1", response.Code, response.Header().Get("Retry-After"))
	}
}

func TestTransferLimitMiddlewareAllowsAllowlistedClient(t *testing.T) {
	registry := swagger.NewRouteRegistry()
	if err := registry.Add(swagger.Route{Method: http.MethodGet, Path: "/download", Class: "download"}); err != nil {
		t.Fatal(err)
	}
	var entered sync.WaitGroup
	entered.Add(8)
	release := make(chan struct{})
	transfer := TransferLimitMiddlewareProvider(registry, func() config.RequestLimitConfig {
		return config.RequestLimitConfig{}
	}, nil)
	wrapped := transfer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Context().Value(allowlistedContextKey{}) == true {
			writer.WriteHeader(http.StatusNoContent)
			return
		}
		entered.Done()
		<-release
		writer.WriteHeader(http.StatusNoContent)
	}))
	for range 8 {
		active := httptest.NewRequest(http.MethodGet, "/download", nil)
		active.RemoteAddr = "192.0.2.5:1234"
		go wrapped.ServeHTTP(httptest.NewRecorder(), active)
	}
	entered.Wait()
	request := httptest.NewRequest(http.MethodGet, "/download", nil)
	request = request.WithContext(context.WithValue(request.Context(), allowlistedContextKey{}, true))
	request.RemoteAddr = "192.0.2.5:5678"
	response := httptest.NewRecorder()
	wrapped.ServeHTTP(response, request)
	close(release)
	if response.Code != http.StatusNoContent {
		t.Fatalf("allowlisted transfer status = %d, want 204", response.Code)
	}
}

func TestRequestClassTimeoutMiddlewareLeavesStreamOpen(t *testing.T) {
	registry := swagger.NewRouteRegistry()
	if err := registry.Add(swagger.Route{Method: http.MethodGet, Path: "/events", Class: "stream"}); err != nil {
		t.Fatal(err)
	}
	handler := RequestClassTimeoutMiddlewareProvider(registry, func() config.RequestLimitConfig {
		return config.RequestLimitConfig{Timeout: config.RequestTimeoutConfig{Read: "5ms", Write: "5ms"}}
	})(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		time.Sleep(30 * time.Millisecond)
		writer.WriteHeader(http.StatusNoContent)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/events", nil))
	if response.Code != http.StatusNoContent {
		t.Fatalf("stream status = %d, want %d", response.Code, http.StatusNoContent)
	}
}
