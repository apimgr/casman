package server

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/swagger"
)

type requestDeadlineBody struct {
	body       io.ReadCloser
	controller *http.ResponseController
	stall      time.Duration
}

func (body *requestDeadlineBody) Read(buffer []byte) (int, error) {
	if err := body.controller.SetReadDeadline(time.Now().Add(body.stall)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return 0, err
	}
	return body.body.Read(buffer)
}

func (body *requestDeadlineBody) Close() error {
	return body.body.Close()
}

type requestStallWriter struct {
	http.ResponseWriter
	controller *http.ResponseController
	stall      time.Duration
}

func (writer *requestStallWriter) Write(data []byte) (int, error) {
	if err := writer.controller.SetWriteDeadline(time.Now().Add(writer.stall)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return 0, err
	}
	return writer.ResponseWriter.Write(data)
}

func (writer *requestStallWriter) Flush() {
	_ = writer.controller.SetWriteDeadline(time.Now().Add(writer.stall))
	_ = writer.controller.Flush()
}

func (writer *requestStallWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return writer.controller.Hijack()
}

func (writer *requestStallWriter) Unwrap() http.ResponseWriter {
	return writer.ResponseWriter
}

func RequestClassTimeoutMiddlewareProvider(registry *swagger.RouteRegistry, limits func() config.RequestLimitConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			requestClass := "standard"
			if route, ok := registry.Lookup(request.Method, request.URL.Path); ok && route.Class != "" {
				requestClass = route.Class
			}
			if limits == nil {
				next.ServeHTTP(writer, request)
				return
			}
			current := limits()
			readTimeout := configuredTimeout(current.Timeout.Read, 30*time.Second)
			writeTimeout := configuredTimeout(current.Timeout.Write, 30*time.Second)
			stallTimeout := 60 * time.Second
			controller := http.NewResponseController(writer)
			if request.Body != nil {
				bodyStall := stallTimeout
				if requestClass == "standard" || requestClass == "job" {
					bodyStall = readTimeout
				}
				request.Body = &requestDeadlineBody{body: request.Body, controller: controller, stall: bodyStall}
			}
			if requestClass == "standard" || requestClass == "job" {
				timeout := readTimeout + writeTimeout
				if timeout <= 0 {
					next.ServeHTTP(writer, request)
					return
				}
				http.TimeoutHandler(next, timeout, "request timed out").ServeHTTP(writer, request)
				return
			}
			stallWriter := &requestStallWriter{ResponseWriter: writer, controller: controller, stall: stallTimeout}
			next.ServeHTTP(stallWriter, request)
		})
	}
}

type transferCounter struct {
	mu     sync.Mutex
	active map[string]int
}

func TransferLimitMiddlewareProvider(registry *swagger.RouteRegistry, limits func() config.RequestLimitConfig, owner func(*http.Request) string) func(http.Handler) http.Handler {
	counter := &transferCounter{active: make(map[string]int)}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			route, ok := registry.Lookup(request.Method, request.URL.Path)
			if !ok || route.Class != "upload" && route.Class != "download" && route.Class != "stream" || IsAllowlisted(request.Context()) {
				next.ServeHTTP(writer, request)
				return
			}
			key := "ip:" + clientIP(request)
			if owner != nil {
				if ownerID := owner(request); ownerID != "" {
					key = "owner:" + ownerID
				}
			}
			if key == "ip:" {
				key = "ip:unknown"
			}
			limit := 8
			if limits != nil {
				limit = limits().TransferLimit()
			}
			counter.mu.Lock()
			if counter.active[key] >= limit {
				counter.mu.Unlock()
				writer.Header().Set("Retry-After", "1")
				writeRequestError(writer, request, http.StatusTooManyRequests, "TRANSFER_LIMIT", "Too many concurrent transfers.")
				return
			}
			counter.active[key]++
			counter.mu.Unlock()
			defer func() {
				counter.mu.Lock()
				counter.active[key]--
				if counter.active[key] == 0 {
					delete(counter.active, key)
				}
				counter.mu.Unlock()
			}()
			next.ServeHTTP(writer, request)
		})
	}
}

func configuredTimeout(value string, fallback time.Duration) time.Duration {
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}
