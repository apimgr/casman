// Package server provides the HTTP server for casman.
package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apimgr/casman/src/common/httputil"
	"github.com/apimgr/casman/src/common/i18n"
	commonrequestinfo "github.com/apimgr/casman/src/common/requestinfo"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/i2p"
	"github.com/apimgr/casman/src/metrics"
	"github.com/apimgr/casman/src/server/blocklist"
	"github.com/apimgr/casman/src/server/handler"
	serverlogging "github.com/apimgr/casman/src/server/logging"
	"github.com/apimgr/casman/src/server/requestinfo"
	servertemplate "github.com/apimgr/casman/src/server/template"
	"github.com/apimgr/casman/src/ssl"
	"github.com/apimgr/casman/src/swagger"
	chiMiddleware "github.com/go-chi/chi/v5/middleware"
)

type allowlistedContextKey struct{}
type baseURLPrefixContextKey struct{}

// BuildStampMiddleware adds the public asset build stamp to every response.
func BuildStampMiddleware(stamp func() string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if stamp != nil {
				if value := strings.TrimSpace(stamp()); value != "" {
					w.Header().Set("X-Build", value)
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

type serverTimingWriter struct {
	http.ResponseWriter
	commit func()
}

func (w *serverTimingWriter) WriteHeader(status int) {
	w.commit()
	w.ResponseWriter.WriteHeader(status)
}

func (w *serverTimingWriter) Write(body []byte) (int, error) {
	w.commit()
	return w.ResponseWriter.Write(body)
}

func (w *serverTimingWriter) Flush() {
	w.commit()
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *serverTimingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.commit()
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

func (w *serverTimingWriter) Push(target string, options *http.PushOptions) error {
	pusher, ok := w.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(target, options)
}

func (w *serverTimingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func ServerTimingMiddleware(configProvider func() *config.Config, debugEnabled func() bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			started := time.Now()
			cfg := (*config.Config)(nil)
			if configProvider != nil {
				cfg = configProvider()
			}
			emit := cfg != nil && !strings.EqualFold(cfg.Server.Mode, "production") && cfg.Web.Headers.ServerTimingInDebugOnly && debugEnabled != nil && debugEnabled()
			if emit {
				r = r.WithContext(commonrequestinfo.WithRequestTimings(r.Context()))
			}
			committed := false
			commit := func() {
				if committed {
					return
				}
				committed = true
				w.Header().Del("Server-Timing")
				if !emit {
					return
				}
				dbDuration, renderDuration := commonrequestinfo.RequestDurations(r.Context())
				totalDuration := time.Since(started)
				w.Header().Set("Server-Timing", fmt.Sprintf("db;dur=%.1f, render;dur=%.1f, total;dur=%.1f", float64(dbDuration)/float64(time.Millisecond), float64(renderDuration)/float64(time.Millisecond), float64(totalDuration)/float64(time.Millisecond)))
			}
			next.ServeHTTP(&serverTimingWriter{ResponseWriter: w, commit: commit}, r)
			commit()
		})
	}
}

// IsAllowlisted reports whether the request IP matched security.allowlist.
func IsAllowlisted(ctx context.Context) bool {
	value, _ := ctx.Value(allowlistedContextKey{}).(bool)
	return value
}

// IPAccessMiddleware marks allowlisted requests and rejects permanent IP
// blocks. The allowlist takes precedence when the configured networks overlap.
func IPAccessMiddleware(configProvider func() *config.Config) func(http.Handler) http.Handler {
	return IPAccessMiddlewareWithBlockManager(configProvider, nil, nil)
}

func IPAccessMiddlewareWithBlockManager(configProvider func() *config.Config, blocks *IPBlockManager, securityLogger func(serverlogging.SecurityEvent) error) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var security config.ServerSecurityConfig
			if configProvider != nil {
				if cfg := configProvider(); cfg != nil {
					security = cfg.Server.Security
				}
			}
			ip, ok := clientIPAddr(r)
			if !ok {
				next.ServeHTTP(w, r)
				return
			}
			allowlisted := ipMatchesConfiguredNetworks(ip, security.Allowlist)
			if allowlisted {
				r = r.WithContext(context.WithValue(r.Context(), allowlistedContextKey{}, true))
			}
			if !allowlisted && ipMatchesConfiguredNetworks(ip, security.IPBlock.Addresses) {
				writeRequestError(w, r, http.StatusForbidden, "FORBIDDEN", "Access denied")
				return
			}
			if !allowlisted && blocks != nil {
				if _, blocked := blocks.IsBlocked(ip.String(), time.Now()); blocked {
					writeRequestError(w, r, http.StatusForbidden, "FORBIDDEN", "Access denied")
					return
				}
				cfg := securityConfig(configProvider)
				class, classLimit := requestFloodClassLimit(r, cfg)
				abuse := cfg.Server.Security.AbuseDetection
				window, _ := time.ParseDuration(abuse.RequestFlood.Window)
				blockDuration, _ := time.ParseDuration(abuse.RequestFlood.BlockDuration)
				autoBlock := abuse.AutoBlockIP == nil || *abuse.AutoBlockIP
				blocked, triggered, err := blocks.ObserveRequest(ip.String(), class, classLimit, cfg.Server.RateLimit.GlobalBurst, abuse.RequestFlood.Multiplier, window, blockDuration, autoBlock, time.Now())
				if err != nil {
					log.Printf("WARN: request flood block could not be persisted: %v", err)
				}
				if triggered && securityLogger != nil {
					details := map[string]string{"request_class": class, "multiplier": fmt.Sprint(abuse.RequestFlood.Multiplier), "window": abuse.RequestFlood.Window}
					if blocked.ExpiresAt != nil {
						details["block_duration"] = time.Until(*blocked.ExpiresAt).Round(time.Second).String()
					}
					event := serverlogging.SecurityEvent{Name: "abuse.request_flood", RemoteIP: ip.String(), Endpoint: r.URL.Path, Reason: "request_flood", Details: details}
					if err := securityLogger(event); err != nil {
						log.Printf("WARN: request flood audit could not be recorded: %v", err)
					}
					if blocked.IP != "" {
						blockDetails := map[string]string{"reason": blocked.Reason, "duration": abuse.RequestFlood.BlockDuration}
						if err := securityLogger(serverlogging.SecurityEvent{Name: "security.ip_blocked", RemoteIP: ip.String(), Endpoint: r.URL.Path, Reason: "request_flood", Details: blockDetails}); err != nil {
							log.Printf("WARN: IP block audit could not be recorded: %v", err)
						}
					}
				}
				if blocked.IP != "" {
					writeRequestError(w, r, http.StatusForbidden, "FORBIDDEN", "Access denied")
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// BlocklistMiddleware rejects requests matching configured IP or domain lists.
func BlocklistMiddleware(manager *blocklist.Manager, configProvider func() *config.Config, securityLogger func(serverlogging.SecurityEvent) error) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if manager == nil || IsAllowlisted(r.Context()) {
				next.ServeHTTP(w, r)
				return
			}
			cfg := securityConfig(configProvider)
			policy := cfg.Server.Security.Blocklists
			if !policy.Enabled {
				next.ServeHTTP(w, r)
				return
			}
			matched := ""
			if ip, ok := clientIPAddr(r); ok {
				matched, _ = manager.MatchIP(ip)
			}
			if matched == "" {
				for _, value := range requestDomainTargets(r, cfg.Limit.MaxBodySizeBytes()) {
					if matched, _ = manager.MatchDomain(value); matched != "" {
						break
					}
				}
			}
			if matched == "" {
				next.ServeHTTP(w, r)
				return
			}
			if policy.LogBlocked && securityLogger != nil {
				event := serverlogging.SecurityEvent{Name: "security.blocklist_blocked", RemoteIP: clientIP(r), Endpoint: r.URL.Path, Reason: "blocklist", Details: map[string]string{"source": matched}}
				if err := securityLogger(event); err != nil {
					log.Printf("WARN: blocklist security event could not be recorded: %v", err)
				}
			}
			if policy.Action == "drop" {
				if hijacker, ok := w.(http.Hijacker); ok {
					if conn, _, err := hijacker.Hijack(); err == nil {
						_ = conn.Close()
					}
				}
				return
			}
			message := policy.RejectMessage
			if message == "" {
				message = i18n.Translate(i18n.LangFromRequest(r), "errors.forbidden")
			}
			writeRequestError(w, r, http.StatusForbidden, "FORBIDDEN", message)
		})
	}
}

func requestDomainTargets(r *http.Request, maxBody int64) []string {
	var targets []string
	for key, values := range r.URL.Query() {
		lower := strings.ToLower(key)
		if strings.Contains(lower, "email") || strings.Contains(lower, "url") {
			targets = append(targets, values...)
		}
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		targets = append(targets, origin)
	} else if referer := r.Header.Get("Referer"); referer != "" {
		targets = append(targets, referer)
	}
	if r.Body == nil || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return targets
	}
	if maxBody <= 0 {
		maxBody = 2 << 20
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), r.Body))
	if err != nil || int64(len(body)) > maxBody {
		return targets
	}
	contentType, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if strings.EqualFold(contentType, "application/json") || strings.HasSuffix(strings.ToLower(contentType), "+json") {
		var value any
		if json.Unmarshal(body, &value) == nil {
			var walk func(any)
			walk = func(node any) {
				switch typed := node.(type) {
				case map[string]any:
					for key, child := range typed {
						if text, ok := child.(string); ok && (strings.Contains(strings.ToLower(key), "email") || strings.Contains(strings.ToLower(key), "url")) {
							targets = append(targets, text)
						} else {
							walk(child)
						}
					}
				case []any:
					for _, child := range typed {
						walk(child)
					}
				}
			}
			walk(value)
		}
	} else if strings.EqualFold(contentType, "application/x-www-form-urlencoded") {
		if values, err := url.ParseQuery(string(body)); err == nil {
			for key, entries := range values {
				if strings.Contains(strings.ToLower(key), "email") || strings.Contains(strings.ToLower(key), "url") {
					targets = append(targets, entries...)
				}
			}
		}
	} else if strings.EqualFold(contentType, "multipart/form-data") && params["boundary"] != "" {
		reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		for {
			part, err := reader.NextPart()
			if err != nil {
				break
			}
			name := strings.ToLower(part.FormName())
			if strings.Contains(name, "email") || strings.Contains(name, "url") {
				value, _ := io.ReadAll(io.LimitReader(part, maxBody+1))
				targets = append(targets, string(value))
			}
			_ = part.Close()
		}
	}
	return targets
}

func securityConfig(configProvider func() *config.Config) *config.Config {
	if configProvider != nil {
		if cfg := configProvider(); cfg != nil {
			return cfg
		}
	}
	return &config.Config{}
}

func requestFloodClassLimit(r *http.Request, cfg *config.Config) (string, int) {
	if strings.HasSuffix(r.URL.Path, "/healthz") || r.URL.Path == "/healthz" {
		return "health", requestLimitPerMinute(cfg.Server.RateLimit.Health)
	}
	if isSafeMethod(r.Method) {
		return "read", requestLimitPerMinute(cfg.Server.RateLimit.Read)
	}
	return "write", requestLimitPerMinute(cfg.Server.RateLimit.Write)
}

func requestLimitPerMinute(limit config.RateLimitWindow) int {
	if limit.Requests < 1 || limit.Window < 1 {
		return 0
	}
	return (limit.Requests*60 + limit.Window - 1) / limit.Window
}

func ipMatchesConfiguredNetworks(ip netip.Addr, entries []config.IPNetworkEntry) bool {
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	for _, entry := range entries {
		prefix, err := netip.ParsePrefix(entry.CIDR)
		if err == nil && prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// MetricsMiddleware records completed HTTP traffic without counting liveness
// probes or metrics scrapes, which otherwise distort both measurements.
func MetricsMiddleware(m *metrics.Metrics) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if m == nil {
				next.ServeHTTP(w, r)
				return
			}
			if requestinfo.TorCircuitID(r.Context()) != "" {
				m.RecordTorRequest()
			}
			if isMetricsExcludedPath(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			started := time.Now()
			m.IncActiveRequests()
			defer m.DecActiveRequests()
			wrapped := chiMiddleware.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(wrapped, r)
			status := wrapped.Status()
			if status == 0 {
				status = http.StatusOK
			}
			m.RecordHTTPRequest(r.Method, r.URL.Path, status, time.Since(started), r.ContentLength, int64(wrapped.BytesWritten()))
		})
	}
}

// AccessLogMiddleware records completed HTTP requests after sanitization and
// suppresses successful health probes in the shared log manager.
func AccessLogMiddleware(manager *serverlogging.Manager) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if manager == nil {
				next.ServeHTTP(w, r)
				return
			}
			started := time.Now()
			wrapped := chiMiddleware.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(wrapped, r)
			status := wrapped.Status()
			if status == 0 {
				status = http.StatusOK
			}
			latency := time.Since(started)
			tlsVersion := ""
			if r.TLS != nil {
				tlsVersion = fmt.Sprintf("0x%04x", r.TLS.Version)
			}
			event := serverlogging.AccessEvent{
				Time: time.Now(), RemoteIP: clientIP(r), Method: r.Method,
				Path: r.URL.Path, Query: redactDebugQuery(r.URL.RawQuery),
				Protocol: r.Proto, Status: status, Bytes: wrapped.BytesWritten(),
				Latency: latency, UserAgent: r.UserAgent(), Referer: redactDebugURL(r.Referer()),
				RequestID: GetRequestID(r), Host: r.Host, TLSVersion: tlsVersion,
				Country: GetCountry(r),
			}
			if err := manager.LogAccess(event); err != nil {
				log.Printf("WARNING: access log write failed: %v", err)
			}
		})
	}
}

// MaxBodySizeMiddlewareProvider applies the current configured request-body
// limit so a hot reload affects new requests without restarting the server.
func MaxBodySizeMiddlewareProvider(maxBytes func() int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			limit := int64(10 * 1024 * 1024)
			if maxBytes != nil {
				if configured := maxBytes(); configured > 0 {
					limit = configured
				}
			}
			if r.ContentLength > limit {
				writeRequestError(w, r, http.StatusRequestEntityTooLarge, "CONTENT_TOO_LARGE", "Request body exceeds the maximum allowed size.")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			next.ServeHTTP(w, r)
		})
	}
}

// MaxActiveRequestsMiddlewareProvider rejects work immediately at the current
// configured concurrency ceiling, without adding a waiting queue.
func MaxActiveRequestsMiddlewareProvider(maxRequests func() int) func(http.Handler) http.Handler {
	var active atomic.Int64
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			limit := 32
			if maxRequests != nil {
				if configured := maxRequests(); configured > 0 {
					limit = configured
				}
			}
			if active.Add(1) > int64(limit) {
				active.Add(-1)
				w.Header().Set("Retry-After", "1")
				writeRequestError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "The server is handling its maximum number of active requests.")
				return
			}
			defer active.Add(-1)
			next.ServeHTTP(w, r)
		})
	}
}

// DatabaseMaintenanceMiddleware keeps the read surface available while the
// database is degraded and rejects state-changing requests.
func DatabaseMaintenanceMiddleware(degraded func() bool) func(http.Handler) http.Handler {
	return DatabaseMaintenanceMiddlewareWithTransition(degraded, nil)
}

func DatabaseMaintenanceMiddlewareWithTransition(degraded func() bool, transition func(entered bool, since, ended time.Time)) func(http.Handler) http.Handler {
	return DatabaseMaintenanceMiddlewareWithReason(degraded, nil, transition)
}

func DatabaseMaintenanceMiddlewareWithReason(degraded func() bool, reasonProvider func() string, transition func(entered bool, since, ended time.Time)) func(http.Handler) http.Handler {
	return DatabaseMaintenanceMiddlewareWithReadPolicy(degraded, reasonProvider, nil, transition)
}

func DatabaseMaintenanceMiddlewareWithReadPolicy(degraded func() bool, reasonProvider func() string, allowRead func(*http.Request) bool, transition func(entered bool, since, ended time.Time)) func(http.Handler) http.Handler {
	return DatabaseMaintenanceMiddlewareWithReadPolicyAndHealing(degraded, reasonProvider, allowRead, nil, transition)
}

func DatabaseMaintenanceMiddlewareWithReadPolicyAndHealing(degraded func() bool, reasonProvider func() string, allowRead func(*http.Request) bool, selfHealing func(reason string) bool, transition func(entered bool, since, ended time.Time)) func(http.Handler) http.Handler {
	return databaseMaintenanceMiddleware(degraded, reasonProvider, allowRead, nil, selfHealing, transition)
}

func DatabaseMaintenanceMiddlewareWithRequestPolicyAndHealing(degraded func() bool, reasonProvider func() string, allowRequest func(*http.Request) bool, selfHealing func(reason string) bool, transition func(entered bool, since, ended time.Time)) func(http.Handler) http.Handler {
	return databaseMaintenanceMiddleware(degraded, reasonProvider, func(*http.Request) bool { return false }, allowRequest, selfHealing, transition)
}

func databaseMaintenanceMiddleware(degraded func() bool, reasonProvider func() string, allowRead, allowRequest func(*http.Request) bool, selfHealing func(reason string) bool, transition func(entered bool, since, ended time.Time)) func(http.Handler) http.Handler {
	var stateMu sync.Mutex
	initialized := false
	wasDegraded := false
	var since time.Time
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			isDegraded := degraded != nil && degraded()
			reason := "database_connection"
			if reasonProvider != nil {
				if configuredReason := strings.TrimSpace(reasonProvider()); configuredReason != "" {
					reason = configuredReason
				}
			}
			var entered bool
			var transitionSince time.Time
			var transitionEnded time.Time
			stateMu.Lock()
			if !initialized {
				initialized = true
				wasDegraded = isDegraded
				if isDegraded {
					since = time.Now().UTC()
					entered = true
					transitionSince = since
				}
			} else if isDegraded != wasDegraded {
				wasDegraded = isDegraded
				if isDegraded {
					since = time.Now().UTC()
					entered = true
					transitionSince = since
				} else {
					transitionSince = since
					transitionEnded = time.Now().UTC()
					since = time.Time{}
				}
			}
			stateMu.Unlock()
			if entered && transition != nil {
				transition(true, transitionSince, time.Time{})
			} else if !transitionSince.IsZero() && !transitionEnded.IsZero() && transition != nil {
				transition(false, transitionSince, transitionEnded)
			}
			readRequest := r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
			healthRequest := isMaintenanceHealthPath(r.URL.Path)
			readAllowed := allowRead == nil || allowRead(r)
			requestAllowed := allowRequest != nil && allowRequest(r)
			if !isDegraded || healthRequest || requestAllowed || readRequest && readAllowed {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			selfHealingEnabled := selfHealing == nil || selfHealing(reason)
			if reason == "database_sync" {
				w.Header().Set("Retry-After", "5")
			} else if selfHealingEnabled {
				w.Header().Set("Retry-After", "30")
			} else {
				w.Header().Del("Retry-After")
			}
			w.Header().Set("X-Maintenance-Mode", "true")
			w.Header().Set("X-Maintenance-Reason", reason)
			writeMaintenanceErrorWithReason(w, r, reason, selfHealingEnabled)
		})
	}
}

func isMaintenanceHealthPath(path string) bool {
	return path == "/healthz" || path == "/server/healthz" || path == "/api/healthz" || strings.HasSuffix(path, "/server/healthz")
}

func writeMaintenanceErrorWithReason(w http.ResponseWriter, r *http.Request, reason string, selfHealingState ...bool) {
	message := i18n.Translate(i18n.LangFromRequest(r), "errors.service_unavailable")
	selfHealing := true
	if len(selfHealingState) > 0 {
		selfHealing = selfHealingState[0]
	}
	details := map[string]any{"reason": reason, "self_healing": selfHealing}
	path := ""
	if r != nil && r.URL != nil {
		path = r.URL.Path
	}
	if isMCPRequestPath(path) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": nil,
			"error": map[string]any{"code": -32000, "message": message, "data": details},
		})
		return
	}
	if isGraphQLRoutePath(path) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"errors": []map[string]any{{"message": message, "extensions": map[string]any{"code": "MAINTENANCE", "details": details}}},
		})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok": false, "error": "MAINTENANCE", "message": message, "details": details,
	})
}

func isMetricsExcludedPath(path string) bool {
	if path == "/healthz" || path == "/server/healthz" || path == "/api/healthz" || (strings.HasPrefix(path, "/api/") && strings.HasSuffix(path, "/healthz")) {
		return true
	}
	return isMetricsEndpointPath(path)
}

// RobotsDirectiveMiddleware fails closed for routes that are not public HTML.
func RobotsDirectiveMiddleware(forceNoIndex bool) func(http.Handler) http.Handler {
	return RobotsDirectiveMiddlewareProvider(func() bool { return forceNoIndex })
}

// RobotsDirectiveMiddlewareProvider reads the current noindex policy per request.
func RobotsDirectiveMiddlewareProvider(forceNoIndex func() bool) func(http.Handler) http.Handler {
	return RobotsDirectiveMiddlewareWithConfigProvider(forceNoIndex, nil)
}

// RobotsDirectiveMiddlewareWithConfigProvider evaluates registered pages against current config.
func RobotsDirectiveMiddlewareWithConfigProvider(forceNoIndex func() bool, configProvider func() *config.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var cfg *config.Config
			if configProvider != nil {
				cfg = configProvider()
			}
			if forceNoIndex != nil && forceNoIndex() || !servertemplate.IsPublicIndexablePath(r.URL.Path, cfg) {
				w.Header().Set("X-Robots-Tag", "noindex, nofollow")
			} else {
				w.Header().Set("X-Robots-Tag", "index, follow")
			}
			next.ServeHTTP(w, r)
		})
	}
}

// ResponseFormat indicates the preferred response format.
type ResponseFormat string

const (
	FormatHTML ResponseFormat = "html"
	FormatJSON ResponseFormat = "json"
	FormatText ResponseFormat = "text"
)

// contextKey is a private type for context keys.
type contextKey string

const responseFormatKey contextKey = "responseFormat"

const secureRequestHeader = "X-Internal-Request-Secure"

// GetResponseFormat retrieves the preferred response format from context.
func GetResponseFormat(r *http.Request) ResponseFormat {
	if format, ok := r.Context().Value(responseFormatKey).(ResponseFormat); ok {
		return format
	}
	return FormatHTML
}

// ContentNegotiationMiddleware determines response format from Accept header.
// Per PART 14: HTML for browsers, text for CLI, JSON for API clients.
func ContentNegotiationMiddleware(next http.Handler) http.Handler {
	return ContentNegotiationMiddlewareWithRegistry(nil)(next)
}

// ContentNegotiationMiddlewareWithRegistry carries route contracts through to
// the text serializer so primary fields and binary responses follow the same
// operation metadata as OpenAPI, discovery, and MCP.
func ContentNegotiationMiddlewareWithRegistry(registry *swagger.RouteRegistry) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			isMCP := isMCPContentNegotiationPath(r.URL.Path)
			isMetrics := isMetricsEndpointPath(r.URL.Path)
			isBrowserReport := isBrowserReportPath(r.URL.Path)
			if !isMCP {
				// Set Vary header for content negotiation caching per AI.md PART 14.
				w.Header().Set("Vary", "Accept, User-Agent")
			}
			format := FormatJSON
			if !isMCP && !isBrowserReport {
				format = negotiateFormat(r)
			}
			isAPI := strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/mcp"
			textSuffix := isAPI && !isMCP && !isMetrics && strings.HasSuffix(r.URL.Path, ".txt")
			if textSuffix {
				requestURL := *r.URL
				requestURL.Path = strings.TrimSuffix(requestURL.Path, ".txt")
				requestURL.RawPath = strings.TrimSuffix(requestURL.RawPath, ".txt")
				r = r.Clone(r.Context())
				r.URL = &requestURL
			}
			var route *swagger.Route
			if isAPI && !isMCP && !isMetrics {
				if matched, ok := registry.Lookup(r.Method, r.URL.Path); ok {
					route = &matched
				}
			}
			if textSuffix && route != nil && route.Binary != "" {
				buffer := &apiTextResponseWriter{underlying: w, request: r, route: route}
				writeCanonicalAPIError(buffer, r, http.StatusNotFound, "NOT_FOUND", "Binary routes do not have a text representation")
				buffer.finish()
				return
			}
			ctx := context.WithValue(r.Context(), responseFormatKey, format)
			r = r.WithContext(ctx)
			if !isAPI && !isMCP && !isBrowserReport && format == FormatJSON {
				if r.URL.Path == "/server/preferences/tokens" {
					writeFrontendJSONNotAcceptable(w, r, r.Method)
					return
				}
				if apiPath, matched, ok := pairedAPIPath(registry, r.Method, r.URL.Path); ok && !isManPageJSONExport(r.URL.Path) && matched.Binary == "" && !matched.Internal {
					requestURL := *r.URL
					requestURL.Path = apiPath
					requestURL.RawPath = ""
					request := r.Clone(r.Context())
					request.URL = &requestURL
					next.ServeHTTP(w, request)
					return
				}
				if r.Method != http.MethodGet && r.Method != http.MethodHead {
					writeFrontendJSONNotAcceptable(w, r, r.Method)
					return
				}
				buffer := &frontendJSONResponseWriter{underlying: w, request: r}
				next.ServeHTTP(buffer, r)
				buffer.finish()
				return
			}
			if isAPI && !isMCP && !isMetrics && !isBrowserReport && format == FormatText {
				buffer := &apiTextResponseWriter{underlying: w, request: r, route: route}
				next.ServeHTTP(buffer, r)
				buffer.finish()
				return
			}
			if !isAPI && !isMCP && !isBrowserReport && format == FormatText {
				buffer := &frontendTextResponseWriter{underlying: w, request: r}
				next.ServeHTTP(buffer, r)
				buffer.finish()
				return
			}
			if !isAPI && !isMCP && !isBrowserReport && format == FormatHTML && httputil.IsTextBrowser(r) {
				buffer := &frontendNoJSResponseWriter{underlying: w, request: r}
				next.ServeHTTP(buffer, r)
				buffer.finish()
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func isManPageJSONExport(path string) bool {
	return strings.HasPrefix(path, "/man/") && strings.HasSuffix(path, ".json")
}

func pairedAPIPath(registry *swagger.RouteRegistry, method, frontendPath string) (string, swagger.Route, bool) {
	pairedPath := frontendPath
	switch frontendPath {
	case "/":
		pairedPath = "/homepage"
	case "/healthz":
		pairedPath = "/server/healthz"
	case "/server/docs/swagger":
		pairedPath = "/server/swagger"
	case "/server/docs/graphql":
		pairedPath = "/server/graphql"
	}
	for _, route := range registry.Routes() {
		prefix := versionedAPIPrefix(route.Path)
		if prefix == "" {
			continue
		}
		candidate := prefix + pairedPath
		if matched, ok := registry.Lookup(method, candidate); ok {
			return candidate, matched, true
		}
	}
	return "", swagger.Route{}, false
}

func versionedAPIPrefix(path string) string {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) < 2 || parts[0] != "api" || !isAPIVersionSegment(parts[1]) {
		return ""
	}
	return "/" + parts[0] + "/" + parts[1]
}

func writeFrontendJSONNotAcceptable(w http.ResponseWriter, r *http.Request, method string) {
	w.Header().Del("Content-Length")
	w.Header().Del("Content-Encoding")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNotAcceptable)
	if method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": false, "error": "NOT_ACCEPTABLE",
			"message": i18n.Translate(i18n.LangFromRequest(r), "errors.not_acceptable"),
		})
	}
}

func isMetricsEndpointPath(path string) bool {
	for _, prefix := range []string{"/metrics", "/server/metrics", "/api/metrics"} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	parts := strings.Split(path, "/")
	return len(parts) >= 5 && parts[1] == "api" && isAPIVersionSegment(parts[2]) && parts[3] == "server" && parts[4] == "metrics"
}

func isAPIVersionSegment(value string) bool {
	if len(value) < 2 || value[0] != 'v' {
		return false
	}
	for _, char := range value[1:] {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

// negotiateFormat determines the preferred response format.
func negotiateFormat(r *http.Request) ResponseFormat {
	isAPI := strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/mcp"
	if isMCPContentNegotiationPath(r.URL.Path) {
		return FormatJSON
	}

	// An API .txt suffix is an explicit format request and takes precedence.
	if isAPI && strings.HasSuffix(r.URL.Path, ".txt") {
		return FormatText
	}

	// Keep the legacy format query on frontend routes only; API routes use the
	// documented suffix, Accept, client-detection, and default priority.
	if !isAPI {
		if q := r.URL.Query().Get("format"); q != "" {
			switch strings.ToLower(q) {
			case "json":
				return FormatJSON
			case "text", "txt", "plain":
				return FormatText
			case "html":
				return FormatHTML
			}
		}
	}

	// Check Accept header
	if isAPI {
		if httputil.RequestAcceptsMediaType(r, "application/json") {
			return FormatJSON
		}
		if httputil.RequestAcceptsMediaType(r, "text/plain") {
			return FormatText
		}
		// Unsupported media types are not explicit choices for API routes.
		// Client detection or the browser default decides their representation.
		if httputil.IsNonInteractiveClient(r) || httputil.IsTextBrowser(r) || r.UserAgent() == "" {
			return FormatText
		}
		return FormatJSON
	}

	// Explicit JSON request
	if httputil.RequestAcceptsMediaType(r, "application/json") {
		return FormatJSON
	}

	// Explicit text request
	if httputil.RequestAcceptsMediaType(r, "text/plain") {
		return FormatText
	}
	if httputil.IsOurCLIClient(r) {
		return FormatJSON
	}
	if httputil.IsTextBrowser(r) {
		return FormatHTML
	}

	// CLI tools (curl, wget, httpie) without browser user-agent
	if httputil.IsNonInteractiveClient(r) && !httputil.RequestAcceptsMediaType(r, "text/html") {
		return FormatText
	}

	// Default to HTML for browsers
	return FormatHTML
}

// isCLIClient checks if the User-Agent indicates a CLI tool.
// PathSecurityMiddleware normalizes paths and blocks traversal attempts.
// This middleware MUST be first in the chain - before auth, before routing.
// See AI.md PART 5 for details.
func PathSecurityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		original := r.URL.Path

		// Check both raw path and URL-decoded for traversal
		rawPath := r.URL.RawPath
		if rawPath == "" {
			rawPath = r.URL.Path
		}

		// Block path traversal attempts (encoded and decoded)
		if strings.Contains(original, "..") ||
			strings.Contains(rawPath, "..") ||
			strings.Contains(strings.ToLower(rawPath), "%2e") {
			writeRequestError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Invalid request path")
			return
		}

		// Normalize the path
		cleaned := path.Clean(original)

		// Ensure leading slash
		if !strings.HasPrefix(cleaned, "/") {
			cleaned = "/" + cleaned
		}

		// Update request
		r.URL.Path = cleaned

		next.ServeHTTP(w, r)
	})
}

// URLNormalizeMiddleware redirects trailing slashes to canonical URLs.
// Per PART 14: Routes MUST NOT end with `/` (except root).
// Redirect with 301 to canonical URL without trailing slash.
func URLNormalizeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path

		// Skip root path
		if p == "/" {
			next.ServeHTTP(w, r)
			return
		}

		// Redirect trailing slashes with 301
		if len(p) > 1 && strings.HasSuffix(p, "/") {
			// Build canonical URL without trailing slash
			canonical := strings.TrimSuffix(p, "/")
			if prefix, ok := r.Context().Value(baseURLPrefixContextKey{}).(string); ok && prefix != "" && prefix != "/" {
				canonical = prefix + canonical
			}
			if r.URL.RawQuery != "" {
				canonical += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, canonical, http.StatusMovedPermanently)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// BaseURLPrefixMiddleware routes requests mounted below the configured public
// URL prefix while keeping internal route registrations origin-relative.
func BaseURLPrefixMiddleware(prefix func() string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			configured := "/"
			if prefix != nil {
				if value, err := config.NormalizeBaseURL(prefix()); err == nil {
					configured = value
				}
			}
			if configured == "/" {
				next.ServeHTTP(w, r)
				return
			}
			if r.URL.Path != configured && !strings.HasPrefix(r.URL.Path, configured+"/") {
				http.Error(w, i18n.Translate(i18n.LangFromRequest(r), "errors.not_found"), http.StatusNotFound)
				return
			}
			clone := r.Clone(context.WithValue(r.Context(), baseURLPrefixContextKey{}, configured))
			urlCopy := *r.URL
			urlCopy.Path = strings.TrimPrefix(r.URL.Path, configured)
			if urlCopy.Path == "" {
				urlCopy.Path = "/"
			}
			urlCopy.RawPath = ""
			clone.URL = &urlCopy
			next.ServeHTTP(w, clone)
		})
	}
}

// SecurityHeadersMiddleware adds security headers to all responses.
// See AI.md PART 11 for details.
func SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return SecurityHeadersMiddlewareWithReportURLBuilder(next, "v1", func(r *http.Request, path string) string {
		scheme := "http"
		if r.TLS != nil || isForwardedHTTPS(r) {
			scheme = "https"
		}
		return (&url.URL{Scheme: scheme, Host: r.Host, Path: path}).String()
	})
}

// SecurityHeadersMiddlewareWithReportURLBuilder uses the server's trusted
// origin resolver for Reporting API endpoints.
func SecurityHeadersMiddlewareWithReportURLBuilder(next http.Handler, apiVersion string, buildURL func(*http.Request, string) string) http.Handler {
	return SecurityHeadersMiddlewareWithConfigProvider(next, apiVersion, buildURL, nil)
}

// SecurityHeadersMiddlewareWithConfigProvider applies the current web header
// policy and resolves public report URLs through the configured origin policy.
func SecurityHeadersMiddlewareWithConfigProvider(next http.Handler, apiVersion string, buildURL func(*http.Request, string) string, configProvider func() *config.Config) http.Handler {
	return SecurityHeadersMiddlewareWithConfigProviderAndLearner(next, apiVersion, buildURL, configProvider, nil)
}

func SecurityHeadersMiddlewareWithConfigProviderAndLearner(next http.Handler, apiVersion string, buildURL func(*http.Request, string) string, configProvider func() *config.Config, learner *proxyOriginLearner) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		settings := defaultSecurityHeaderConfig()
		var current *config.Config
		if configProvider != nil {
			current = configProvider()
			if current != nil && current.Sources != nil {
				settings = current.Web
			}
		}
		if current != nil {
			learner.observe(r, current.URLDetection)
			learned := make([]string, 0, len(learner.origins())+2)
			for _, host := range ssl.GetAllDomains(config.ProjectName, current.Server.Mode == "development" || current.Server.Mode == "debug") {
				learned = append(learned, "https://"+host)
			}
			learned = append(learned, learner.origins()...)
			if len(learned) > 0 {
				settings.CSP.ConnectSrcExtra, settings.CSP.ConnectSrcOverride = appendCSPHosts(settings.CSP.ConnectSrcExtra, settings.CSP.ConnectSrcOverride, strings.Join(learned, " "))
			}
		}
		if current != nil && requestinfo.TorCircuitID(r.Context()) == "" && !i2p.IsI2PRequest(r) {
			contactCaptcha := current.Server.Pages.Contact
			switch contactCaptcha.Captcha {
			case "recaptcha":
				settings.CSP.ScriptSrcExtra, settings.CSP.ScriptSrcOverride = appendCSPHosts(settings.CSP.ScriptSrcExtra, settings.CSP.ScriptSrcOverride, "https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/")
				settings.CSP.FrameSrcExtra, settings.CSP.FrameSrcOverride = appendCSPHosts(settings.CSP.FrameSrcExtra, settings.CSP.FrameSrcOverride, "https://www.google.com/recaptcha/ https://recaptcha.google.com/recaptcha/")
				settings.CSP.ConnectSrcExtra, settings.CSP.ConnectSrcOverride = appendCSPHosts(settings.CSP.ConnectSrcExtra, settings.CSP.ConnectSrcOverride, "https://www.google.com/recaptcha/")
			case "hcaptcha":
				settings.CSP.ScriptSrcExtra, settings.CSP.ScriptSrcOverride = appendCSPHosts(settings.CSP.ScriptSrcExtra, settings.CSP.ScriptSrcOverride, "https://js.hcaptcha.com https://hcaptcha.com https://*.hcaptcha.com")
				settings.CSP.FrameSrcExtra, settings.CSP.FrameSrcOverride = appendCSPHosts(settings.CSP.FrameSrcExtra, settings.CSP.FrameSrcOverride, "https://hcaptcha.com https://*.hcaptcha.com")
				settings.CSP.ConnectSrcExtra, settings.CSP.ConnectSrcOverride = appendCSPHosts(settings.CSP.ConnectSrcExtra, settings.CSP.ConnectSrcOverride, "https://hcaptcha.com https://*.hcaptcha.com")
			}
		}
		// Security headers per AI.md PART 11.
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("X-Permitted-Cross-Domain-Policies", settings.Headers.CrossDomainPolicies)
		if settings.Headers.OriginAgentCluster {
			w.Header().Set("Origin-Agent-Cluster", "?1")
		}
		w.Header().Set("Cross-Origin-Opener-Policy", settings.Headers.COOP)
		w.Header().Set("Cross-Origin-Embedder-Policy", settings.Headers.COEP)
		w.Header().Set("Cross-Origin-Resource-Policy", settings.Headers.CORP)
		w.Header().Set("Permissions-Policy", "accelerometer=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), hid=(), idle-detection=(), magnetometer=(), microphone=(), midi=(), screen-wake-lock=(), serial=(), usb=(), xr-spatial-tracking=(), autoplay=(self), encrypted-media=(self), fullscreen=(self), payment=(self), picture-in-picture=(self), publickey-credentials-get=(self), storage-access=(self)")
		if settings.Headers.DNSPrefetchControl == "off" || settings.Headers.DNSPrefetchControl == "on" {
			w.Header().Set("X-DNS-Prefetch-Control", settings.Headers.DNSPrefetchControl)
		}

		if strings.TrimSpace(apiVersion) == "" {
			apiVersion = "v1"
		}
		defaultPath := "/api/" + apiVersion + "/server/reports/default"
		nelPath := "/api/" + apiVersion + "/server/reports/nel"
		if buildURL == nil {
			buildURL = func(r *http.Request, path string) string {
				scheme := "http"
				if r.TLS != nil || isForwardedHTTPS(r) {
					scheme = "https"
				}
				return (&url.URL{Scheme: scheme, Host: r.Host, Path: path}).String()
			}
		}
		defaultURL := buildURL(r, defaultPath)
		nelURL := buildURL(r, nelPath)
		cspURL := buildURL(r, "/api/"+apiVersion+"/server/reports/csp")
		endpoints := []string{"default=" + strconv.Quote(defaultURL)}
		reportTo := []json.RawMessage{}
		defaultGroup, _ := json.Marshal(map[string]any{"group": "default", "max_age": 10886400, "endpoints": []map[string]string{{"url": defaultURL}}})
		reportTo = append(reportTo, defaultGroup)
		if settings.Headers.NEL.Enabled && settings.Headers.NEL.MaxAgeSeconds > 0 {
			endpoints = append(endpoints, "nel="+strconv.Quote(nelURL))
			nelGroup, _ := json.Marshal(map[string]any{"group": "nel", "max_age": 10886400, "endpoints": []map[string]string{{"url": nelURL}}})
			reportTo = append(reportTo, nelGroup)
			nel := map[string]any{"report_to": "nel", "max_age": settings.Headers.NEL.MaxAgeSeconds, "failure_fraction": settings.Headers.NEL.SampleRate}
			if settings.Headers.NEL.IncludeSubdomains {
				nel["include_subdomains"] = true
			}
			nelJSON, _ := json.Marshal(nel)
			w.Header().Set("NEL", string(nelJSON))
		}
		w.Header().Set("Reporting-Endpoints", strings.Join(endpoints, ", "))
		w.Header().Set("Report-To", strings.Join(rawMessagesToStrings(reportTo), ", "))

		secure := !i2p.IsI2PRequest(r) && r.TLS != nil || (!i2p.IsI2PRequest(r) && requestinfo.TorCircuitID(r.Context()) == "" && isForwardedHTTPS(r))
		if settings.CSP.Enabled {
			policy := buildContentSecurityPolicy(settings.CSP, r, buildURL, secure, cspURL)
			if policy != "" {
				name := "Content-Security-Policy"
				mode := settings.CSP.Mode
				if current != nil && current.Server.Mode == "development" && current.Sources["web.csp.mode"] == "" {
					mode = "report-only"
				}
				if mode == "report-only" {
					name = "Content-Security-Policy-Report-Only"
				}
				w.Header().Set(name, policy)
			}
		}

		// Forwarded protocol headers are honored only from trusted original peers.
		secure = secure && requestinfo.TorCircuitID(r.Context()) == ""
		if secure {
			r.Header.Set(secureRequestHeader, "true")
			if settings.HSTS.Enabled && settings.HSTS.MaxAgeSeconds > 0 {
				value := "max-age=" + strconv.FormatInt(settings.HSTS.MaxAgeSeconds, 10)
				if settings.HSTS.IncludeSubdomains {
					value += "; includeSubDomains"
				}
				if settings.HSTS.Preload {
					value += "; preload"
				}
				w.Header().Set("Strict-Transport-Security", value)
			}
		} else {
			r.Header.Set(secureRequestHeader, "false")
		}

		next.ServeHTTP(w, r)
	})
}

func appendCSPHosts(extra, override, hosts string) (string, string) {
	updatedOverride := strings.TrimSpace(override)
	if updatedOverride != "" {
		updatedOverride = strings.TrimSpace(updatedOverride + " " + hosts)
	}
	return strings.TrimSpace(extra + " " + hosts), updatedOverride
}

func defaultSecurityHeaderConfig() config.WebConfig {
	return config.WebConfig{
		HSTS: config.WebHSTSConfig{Enabled: true, MaxAgeSeconds: 63072000, IncludeSubdomains: true, Preload: true},
		CSP:  config.WebCSPConfig{Enabled: true, Mode: "enforce", ReportsEnabled: true, ReportsSampleRate: 1},
		Headers: config.WebHeadersConfig{
			COOP: "unsafe-none", COEP: "unsafe-none", CORP: "cross-origin", OriginAgentCluster: true,
			CrossDomainPolicies: "none", HonorSecGPC: true, SecFetchValidation: true, ServerTimingInDebugOnly: true,
			ClearSiteData: config.ClearSiteDataConfig{OnTokenRevocation: true, OnConsentWithdrawal: true},
			NEL:           config.WebNELConfig{Enabled: true, MaxAgeSeconds: 2592000, IncludeSubdomains: true, SampleRate: 1},
		},
	}
}

func rawMessagesToStrings(values []json.RawMessage) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		result = append(result, string(value))
	}
	return result
}

func buildContentSecurityPolicy(cfg config.WebCSPConfig, r *http.Request, buildURL func(*http.Request, string) string, secure bool, cspURL string) string {
	torRequest := requestinfo.TorCircuitID(r.Context()) != ""
	i2pRequest := i2p.IsI2PRequest(r)
	connectOrigins := []string{}
	if buildURL != nil {
		if origin, err := url.Parse(buildURL(r, "/")); err == nil && origin.IsAbs() && origin.Host != "" {
			connectOrigins = append(connectOrigins, origin.Scheme+"://"+origin.Host)
		}
	}
	definitions := []struct {
		name, base, extra, override string
	}{
		{"default-src", "'self'", cfg.DefaultSrcExtra, cfg.DefaultSrcOverride},
		{"script-src", "'self'", cfg.ScriptSrcExtra, cfg.ScriptSrcOverride},
		{"style-src", "'self' 'unsafe-inline'", cfg.StyleSrcExtra, cfg.StyleSrcOverride},
		{"img-src", "'self' data: blob:", cfg.ImgSrcExtra, cfg.ImgSrcOverride},
		{"font-src", "'self' data:", cfg.FontSrcExtra, cfg.FontSrcOverride},
		{"connect-src", "'self' " + strings.Join(connectOrigins, " "), cfg.ConnectSrcExtra, cfg.ConnectSrcOverride},
		{"media-src", "'self' blob:", cfg.MediaSrcExtra, cfg.MediaSrcOverride},
		{"worker-src", "'self' blob:", cfg.WorkerSrcExtra, cfg.WorkerSrcOverride},
		{"manifest-src", "'self'", cfg.ManifestSrcExtra, cfg.ManifestSrcOverride},
		{"frame-src", "'self'", cfg.FrameSrcExtra, cfg.FrameSrcOverride},
		{"frame-ancestors", "'self'", cfg.FrameAncestorsExtra, cfg.FrameAncestorsOverride},
		{"base-uri", "'self'", cfg.BaseURISrcExtra, cfg.BaseURIOverride},
		{"form-action", "'self'", cfg.FormActionExtra, cfg.FormActionOverride},
		{"object-src", "'none'", cfg.ObjectSrcExtra, cfg.ObjectSrcOverride},
	}
	if !torRequest && !i2pRequest {
		definitions[3].base += " https:"
		definitions[4].base += " https:"
	}
	policy := make([]string, 0, len(definitions)+4)
	for _, definition := range definitions {
		base := safeCSPValue(definition.base)
		extra := safeCSPValue(definition.extra)
		override := safeCSPValue(definition.override)
		value := base
		if override != "" {
			value = override
		} else if extra != "" {
			value += " " + extra
		}
		policy = append(policy, definition.name+" "+strings.Join(strings.Fields(value), " "))
	}
	if cfg.ReportsEnabled {
		policy = append(policy, "report-to default", "report-uri "+cspURL)
	}
	if secure && !torRequest && !i2pRequest {
		policy = append(policy, "upgrade-insecure-requests")
	}
	return strings.Join(policy, "; ")
}

func safeCSPValue(value string) string {
	if strings.ContainsAny(value, ";\r\n\x00") {
		return ""
	}
	return strings.TrimSpace(value)
}

func isForwardedHTTPS(r *http.Request) bool {
	peer := requestinfo.OriginalPeer(r.Context())
	if peer == "" {
		peer = r.RemoteAddr
	}
	trusted := requestinfo.IsTrustedProxy(r.Context())
	if !requestinfo.HasTrustedProxyDecision(r.Context()) {
		peerAddress, valid := normalizeProxyIP(peer)
		trusted = valid && isDefaultTrustedAddress(peerAddress)
	}
	if !trusted {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]), "https") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Ssl")), "on") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Front-End-Https")), "on") {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Url-Scheme")), "https")
}

// RequestIDMiddleware handles X-Request-ID headers per AI.md PART 11.
// Accepts client-provided request ID or generates one.
func RequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Check for existing request ID (priority order per AI.md)
		requestID := r.Header.Get("X-Request-ID")
		if requestID == "" {
			requestID = r.Header.Get("X-Correlation-ID")
		}
		if requestID == "" {
			requestID = r.Header.Get("X-Trace-ID")
		}

		// Generate if not provided
		if requestID == "" {
			// Generate a simple request ID
			b := make([]byte, 16)
			rand.Read(b)
			requestID = fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
		}

		// Set in response header
		w.Header().Set("X-Request-ID", requestID)

		// Store in context for logging
		ctx := context.WithValue(r.Context(), requestIDKey, requestID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// requestIDKey is the context key for request ID.
const requestIDKey contextKey = "requestID"

// GetRequestID retrieves the request ID from context.
func GetRequestID(r *http.Request) string {
	if id, ok := r.Context().Value(requestIDKey).(string); ok {
		return id
	}
	return ""
}

// CORSMiddleware handles CORS for API requests.
// See AI.md PART 14 for details.
func CORSMiddleware(next http.Handler) http.Handler {
	return CORSMiddlewareWithConfig(next, nil)
}

// CORSMiddlewareWithConfig applies the configured cross-origin allow-list.
func CORSMiddlewareWithConfig(next http.Handler, cfg *config.CORSConfig) http.Handler {
	return CORSMiddlewareWithConfigProvider(next, func() *config.CORSConfig { return cfg })
}

// CORSMiddlewareWithConfigProvider reads the current CORS policy per request.
func CORSMiddlewareWithConfigProvider(next http.Handler, configProvider func() *config.CORSConfig) http.Handler {
	return corsMiddleware(next, func(r *http.Request) (*config.CORSConfig, []string) {
		if configProvider == nil {
			return nil, nil
		}
		return configProvider(), nil
	})
}

func CORSMiddlewareWithRuntimeConfigProvider(next http.Handler, configProvider func() *config.Config) http.Handler {
	return CORSMiddlewareWithRuntimeConfigProviderAndLearner(next, configProvider, nil)
}

func CORSMiddlewareWithRuntimeConfigProviderAndLearner(next http.Handler, configProvider func() *config.Config, learner *proxyOriginLearner) http.Handler {
	return CORSMiddlewareWithRuntimeConfigProviderAndRouteMethods(next, configProvider, learner, nil)
}

func CORSMiddlewareWithRuntimeConfigProviderAndRouteMethods(next http.Handler, configProvider func() *config.Config, learner *proxyOriginLearner, routeMethods func(*http.Request) []string) http.Handler {
	return corsMiddlewareWithRouteMethods(next, func(r *http.Request) (*config.CORSConfig, []string) {
		if configProvider == nil {
			return nil, nil
		}
		cfg := configProvider()
		if cfg == nil {
			return nil, nil
		}
		return &cfg.Server.CORS, corsRuntimeOrigins(cfg, learner)
	}, routeMethods)
}

func corsMiddleware(next http.Handler, configProvider func(*http.Request) (*config.CORSConfig, []string)) http.Handler {
	return corsMiddlewareWithRouteMethods(next, configProvider, nil)
}

func corsMiddlewareWithRouteMethods(next http.Handler, configProvider func(*http.Request) (*config.CORSConfig, []string), routeMethods func(*http.Request) []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" && r.Method != http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		origins := []string{"*"}
		allowCredentials := false
		maxAge := 86400
		var cfg *config.CORSConfig
		var resolvedOrigins []string
		if configProvider != nil {
			cfg, resolvedOrigins = configProvider(r)
		}
		if cfg != nil {
			if resolvedOrigins != nil {
				origins = resolvedOrigins
			} else if len(cfg.AllowedOrigins) > 0 {
				origins = cfg.AllowedOrigins
			}
			allowCredentials = false
		}
		methods := []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
		if routeMethods != nil {
			methods = routeMethods(r)
			if len(methods) == 0 {
				if r.Method == http.MethodOptions {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				next.ServeHTTP(w, r)
				return
			}
		}
		allowed, wildcard := false, false
		allowListConfigured := false
		for _, candidate := range origins {
			if candidate == "" {
				continue
			}
			allowListConfigured = true
			if candidate == "*" {
				allowed, wildcard = true, true
			}
			if candidate == origin && origin != "" {
				allowed = true
			}
		}
		if allowListConfigured && !wildcard {
			w.Header().Add("Vary", "Origin")
		}
		if allowed {
			if wildcard {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			} else {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				if allowCredentials || (cfg != nil && !wildcard) {
					w.Header().Set("Access-Control-Allow-Credentials", "true")
				}
			}
			w.Header().Set("Access-Control-Allow-Methods", strings.Join(methods, ", "))
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, X-Requested-With, Authorization, X-CSRF-Token, X-XSRF-Token, MCP-Protocol-Version, Mcp-Method, Mcp-Name")
			w.Header().Set("Access-Control-Max-Age", strconv.Itoa(maxAge))
		}

		// Handle preflight
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func corsRuntimeOrigins(cfg *config.Config, learner *proxyOriginLearner) []string {
	origins := make([]string, 0, len(cfg.Server.CORS.AllowedOrigins)+8)
	usesFQDN := false
	for _, candidate := range cfg.Server.CORS.AllowedOrigins {
		switch strings.ToLower(strings.TrimSpace(candidate)) {
		case "fqdn":
			usesFQDN = true
		case "remote":
			continue
		default:
			origins = append(origins, candidate)
		}
	}
	if len(cfg.Server.CORS.AllowedOrigins) == 1 && (strings.TrimSpace(cfg.Server.CORS.AllowedOrigins[0]) == "" || strings.TrimSpace(cfg.Server.CORS.AllowedOrigins[0]) == "*") {
		return cfg.Server.CORS.AllowedOrigins
	}
	for _, host := range ssl.GetAllDomains(config.ProjectName, cfg.Server.Mode == "development" || cfg.Server.Mode == "debug") {
		appendCORSHostOrigins(&origins, host)
	}
	if usesFQDN {
		appendCORSHostOrigins(&origins, cfg.Server.FQDN)
	}
	origins = append(origins, learner.origins()...)
	return origins
}

func appendCORSHostOrigins(origins *[]string, raw string) {
	host := strings.TrimSpace(raw)
	if host == "" || strings.ContainsAny(host, "/\\?#@ \t\r\n") {
		return
	}
	if parsed, err := url.Parse("https://" + host); err == nil && parsed.Hostname() != "" && parsed.User == nil && parsed.Path == "" && parsed.RawQuery == "" && parsed.Fragment == "" {
		host = strings.ToLower(strings.TrimSuffix(parsed.Host, "."))
	} else {
		return
	}
	*origins = append(*origins, "https://"+host)
}

// RecoveryMiddleware recovers from panics and returns 500.
// See AI.md PART 6 for details.
func RecoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := recover(); err != nil {
				writeRequestError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal Server Error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// CacheControlMiddleware sets cache headers for static assets.
func CacheControlMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Set cache headers for static assets
		if strings.HasPrefix(r.URL.Path, "/static/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// RateLimiter implements in-memory rate limiting per AI.md PART 11.
type RateLimiter struct {
	mu              sync.RWMutex
	counters        map[string]*rateLimitEntry
	limits          map[string]rateLimitConfig
	identityKey     []byte
	ownerIdentifier func(*http.Request) string
	credentialID    func(*http.Request) string
	backend         rateLimitBackend
	backendWarn     sync.Once
	metrics         *metrics.Metrics
	securityLogger  func(serverlogging.SecurityEvent) error
	apiAbuse        map[string]*apiAbuseWindow
}

type apiAbuseWindow struct {
	times       []time.Time
	throttleEnd time.Time
	reportedAt  time.Time
}

// SetSecurityLogger routes rate-limit events to the configured security log.
func (rl *RateLimiter) SetSecurityLogger(logger func(serverlogging.SecurityEvent) error) {
	if rl != nil {
		rl.securityLogger = logger
	}
}

func (rl *RateLimiter) observeAPIAbuse(tokenID, class string, now time.Time) (time.Time, bool, int) {
	if tokenID == "" || now.IsZero() {
		return time.Time{}, false, 0
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	limit, ok := rl.limits[class]
	if !ok || limit.limit < 1 || limit.window <= 0 {
		return time.Time{}, false, 0
	}
	perMinute := (limit.limit*int(time.Minute) + int(limit.window) - 1) / int(limit.window)
	if perMinute < 1 {
		perMinute = 1
	}
	if rl.apiAbuse == nil {
		rl.apiAbuse = make(map[string]*apiAbuseWindow)
	}
	key := tokenID + ":" + class
	state := rl.apiAbuse[key]
	if state == nil {
		state = &apiAbuseWindow{}
		rl.apiAbuse[key] = state
	}
	state.times = pruneRequestTimes(state.times, now.Add(-time.Minute))
	state.times = append(state.times, now)
	triggered := len(state.times) > perMinute*10 && state.reportedAt.Before(now.Add(-time.Minute))
	if triggered {
		state.throttleEnd = now.Add(time.Hour)
		state.reportedAt = now
	}
	return state.throttleEnd, triggered, perMinute
}

type rateLimitBackend interface {
	AllowRateLimit(key string, limit int, window time.Duration, now time.Time) (bool, int, time.Time, error)
	RateLimitExceeded(key string, limit int, window time.Duration, now time.Time) (bool, time.Time, error)
	CleanupRateLimits(before time.Time) error
}

type rateLimitEntry struct {
	limitType   string
	count       int
	windowStart time.Time
}

type rateLimitConfig struct {
	limit  int
	window time.Duration
}

// NewRateLimiter creates a new rate limiter with default limits per AI.md.
func NewRateLimiter() *RateLimiter {
	rl := &RateLimiter{
		counters: make(map[string]*rateLimitEntry),
		limits: map[string]rateLimitConfig{
			// Per AI.md PART 11 defaults
			"login":                {limit: 5, window: 15 * time.Minute},
			"password_reset":       {limit: 3, window: time.Hour},
			"api_auth":             {limit: 120, window: time.Minute},
			"api_unauth":           {limit: 120, window: time.Minute},
			"registration":         {limit: 5, window: time.Hour},
			"upload":               {limit: 10, window: time.Hour},
			"strict":               {limit: 10, window: 15 * time.Minute},
			"read":                 {limit: 120, window: time.Minute},
			"write":                {limit: 10, window: time.Minute},
			"health":               {limit: 120, window: time.Minute},
			"auth_failures":        {limit: 5, window: 15 * time.Minute},
			"auth_failures_prefix": {limit: 20, window: 15 * time.Minute},
			"auth_failures_global": {limit: 1000, window: 15 * time.Minute},
			"global_burst":         {limit: 240, window: time.Minute},
		},
	}

	// Start cleanup goroutine
	go rl.cleanup()

	return rl
}

func (rl *RateLimiter) SetLimit(limitType string, limit int, window time.Duration) {
	if limit < 1 || window <= 0 {
		return
	}
	rl.mu.Lock()
	rl.limits[limitType] = rateLimitConfig{limit: limit, window: window}
	rl.mu.Unlock()
}

func (rl *RateLimiter) SetOwnerIdentifier(resolve func(*http.Request) string) {
	rl.ownerIdentifier = resolve
}

func (rl *RateLimiter) SetCredentialIdentifier(resolve func(*http.Request) string) {
	rl.credentialID = resolve
}

func (rl *RateLimiter) SetBackend(backend rateLimitBackend) {
	rl.mu.Lock()
	rl.backend = backend
	rl.mu.Unlock()
}

type remoteOfflineRateLimitState interface {
	RemoteOffline() bool
}

func rateLimitBackendAvailable(backend rateLimitBackend) bool {
	if backend == nil {
		return false
	}
	remote, ok := backend.(remoteOfflineRateLimitState)
	return !ok || !remote.RemoteOffline()
}

// SetIdentityKey supplies the installation secret used to pseudonymize
// identities before storing rate-limit counters.
func (rl *RateLimiter) SetIdentityKey(key []byte) {
	rl.mu.Lock()
	rl.identityKey = append(rl.identityKey[:0], key...)
	rl.mu.Unlock()
}

func (rl *RateLimiter) counterKey(limitType, identifier string) string {
	rl.mu.RLock()
	key := append([]byte(nil), rl.identityKey...)
	rl.mu.RUnlock()
	mac := hmac.New(sha256.New, key)
	_, _ = fmt.Fprintf(mac, "%s:%s", limitType, identifier)
	return hex.EncodeToString(mac.Sum(nil))
}

// SetMetrics connects bounded request outcomes to the metrics registry.
func (rl *RateLimiter) SetMetrics(collector *metrics.Metrics) {
	rl.mu.Lock()
	rl.metrics = collector
	rl.mu.Unlock()
}

func (rl *RateLimiter) recordMetric(limitType, identifier string, allowed bool) {
	rl.mu.RLock()
	collector := rl.metrics
	rl.mu.RUnlock()
	if collector == nil {
		return
	}
	limit := "per_ip"
	switch {
	case limitType == "global_burst":
		limit = "global"
	case strings.HasPrefix(identifier, "owner:") || strings.HasPrefix(identifier, "token:"):
		limit = "per_user"
	}
	status := "allowed"
	if !allowed {
		status = "limited"
	}
	collector.RecordRateLimitRequest(limit, status)
}

// Exceeded reports whether a key has reached its configured limit without
// consuming another request.
func (rl *RateLimiter) Exceeded(limitType, identifier string) (bool, time.Time) {
	key := rl.counterKey(limitType, identifier)
	rl.mu.RLock()
	cfg, ok := rl.limits[limitType]
	backend := rl.backend
	entry := rl.counters[key]
	rl.mu.RUnlock()
	if !ok {
		return false, time.Time{}
	}
	if rateLimitBackendAvailable(backend) {
		exceeded, resetTime, err := backend.RateLimitExceeded(key, cfg.limit, cfg.window, time.Now())
		if err == nil {
			if exceeded {
				rl.recordMetric(limitType, identifier, false)
			}
			return exceeded, resetTime
		}
		rl.backendWarn.Do(func() { log.Printf("WARNING: rate limit database unavailable; using in-memory counters: %v", err) })
	}
	if entry == nil || time.Since(entry.windowStart) > cfg.window {
		return false, time.Time{}
	}
	exceeded := entry.count >= cfg.limit
	if exceeded {
		rl.recordMetric(limitType, identifier, false)
	}
	return exceeded, entry.windowStart.Add(cfg.window)
}

// cleanup periodically removes expired rate limit entries.
func (rl *RateLimiter) cleanup() {
	ticker := time.NewTicker(5 * time.Minute)
	for range ticker.C {
		rl.mu.Lock()
		now := time.Now()
		for key, entry := range rl.counters {
			cfg, ok := rl.limits[entry.limitType]
			if !ok {
				cfg = rl.limits["api_unauth"]
			}
			if now.Sub(entry.windowStart) > cfg.window {
				delete(rl.counters, key)
			}
		}
		for key, state := range rl.apiAbuse {
			if len(state.times) == 0 || now.Sub(state.times[len(state.times)-1]) > time.Minute && !now.Before(state.throttleEnd) {
				delete(rl.apiAbuse, key)
			}
		}
		backend := rl.backend
		retention := rateLimitRetentionHorizon(rl.limits)
		rl.mu.Unlock()
		if backend != nil {
			if err := backend.CleanupRateLimits(now.Add(-retention)); err != nil {
				rl.backendWarn.Do(func() { log.Printf("WARNING: rate limit database cleanup failed: %v", err) })
			}
		}
	}
}

func rateLimitRetentionHorizon(limits map[string]rateLimitConfig) time.Duration {
	longest := time.Duration(0)
	for _, limit := range limits {
		if limit.window > longest {
			longest = limit.window
		}
	}
	horizon := 48 * time.Hour
	if twiceLongest := 2 * longest; twiceLongest > horizon {
		horizon = twiceLongest
	}
	return horizon
}

// Allow checks if a request should be allowed.
// Returns (allowed, remaining, resetTime).
func (rl *RateLimiter) Allow(limitType, identifier string) (allowed bool, remaining int, resetTime time.Time) {
	key := rl.counterKey(limitType, identifier)
	defer func() {
		rl.recordMetric(limitType, identifier, allowed)
	}()

	rl.mu.RLock()
	cfg, ok := rl.limits[limitType]
	backend := rl.backend
	rl.mu.RUnlock()
	if !ok {
		rl.mu.RLock()
		cfg, ok = rl.limits["api_unauth"]
		rl.mu.RUnlock()
		if !ok {
			cfg = rateLimitConfig{limit: 20, window: time.Minute}
		}
	}
	if rateLimitBackendAvailable(backend) {
		backendAllowed, backendRemaining, backendReset, err := backend.AllowRateLimit(key, cfg.limit, cfg.window, time.Now())
		if err == nil {
			rl.mu.Lock()
			rl.counters[key] = &rateLimitEntry{limitType: limitType, count: cfg.limit - backendRemaining, windowStart: time.Now()}
			rl.mu.Unlock()
			return backendAllowed, backendRemaining, backendReset
		}
		rl.backendWarn.Do(func() { log.Printf("WARNING: rate limit database unavailable; using in-memory counters: %v", err) })
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	entry, exists := rl.counters[key]

	if !exists || now.Sub(entry.windowStart) > cfg.window {
		// New window
		rl.counters[key] = &rateLimitEntry{
			limitType:   limitType,
			count:       1,
			windowStart: now,
		}
		return true, cfg.limit - 1, now.Add(cfg.window)
	}

	if entry.count >= cfg.limit {
		resetTime := entry.windowStart.Add(cfg.window)
		entry.count++
		return false, 0, resetTime
	}

	entry.count++
	remaining = cfg.limit - entry.count
	return true, remaining, entry.windowStart.Add(cfg.window)
}

// geoCountryKey carries the resolved ISO 3166-1 alpha-2 country code through
// the request context so downstream handlers (audit log, admin views) can
// read it without re-running the lookup.
const geoCountryKey contextKey = "geoCountry"

// GetCountry returns the country code resolved by GeoIPMiddleware, or "" when
// the path is excluded, the address is private, or a country is unavailable.
func GetCountry(r *http.Request) string {
	if v, ok := r.Context().Value(geoCountryKey).(string); ok {
		return v
	}
	return ""
}

// GeoIPContentRestrictions returns the content IDs denied for this request.
func GeoIPContentRestrictions(r *http.Request) map[string]struct{} {
	if r == nil {
		return nil
	}
	return requestinfo.GeoIPContentRestrictions(r.Context())
}

// geoIPSource is the subset of *geoip.GeoIP the middleware needs. Defined
// as an interface so tests can stub it without importing the geoip package.
type geoIPSource interface {
	IsAvailable() bool
	GetCountry(ip string) string
	CountryLookup(ip string) (string, bool)
	CountryDatabaseAvailable() bool
	IsBlocked(ip string) bool
}

// GeoIPMiddleware enforces request-country policy (AI.md PART 19) and stashes the
// resolved country code in the request context for audit logging. The
// lookup is skipped for the /healthz, /metrics, /static, and well-known
// paths so monitoring and ACME challenges are never blocked, and for
// private/loopback addresses where geoip cannot return a country anyway.
func GeoIPMiddleware(g geoIPSource) func(http.Handler) http.Handler {
	return GeoIPMiddlewareWithSecurityLogger(g, nil)
}

func GeoIPMiddlewareWithSecurityLogger(g geoIPSource, securityLogger func(serverlogging.SecurityEvent) error) func(http.Handler) http.Handler {
	return GeoIPPolicyMiddleware(g, nil, nil, securityLogger)
}

// GeoIPPolicyMiddleware applies request-country policy and stores the resolved
// country for logs and downstream content filtering.
func GeoIPPolicyMiddleware(g geoIPSource, configProvider func() *config.Config, torAddress func() string, securityLogger func(serverlogging.SecurityEvent) error) func(http.Handler) http.Handler {
	var countryUnavailableWarning sync.Once
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			allowlisted := IsAllowlisted(r.Context())
			if skipGeoIPPath(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			geoConfig := &config.GeoIPConfig{UnknownBehavior: "allow", TorBehavior: "allow"}
			if configProvider != nil {
				if current := configProvider(); current != nil && current.Server.GeoIP != nil {
					geoConfig = current.Server.GeoIP
				}
			}
			if (len(geoConfig.DenyCountries) != 0 || len(geoConfig.AllowCountries) != 0 || len(geoConfig.ContentRestrictions) != 0) && (g == nil || !g.CountryDatabaseAvailable()) {
				countryUnavailableWarning.Do(func() {
					log.Printf("WARNING: GeoIP country policy is configured but the country database is unavailable; country blocking and content restrictions are temporarily skipped")
				})
			}
			torRequest := torAddress != nil && hostMatchesOnion(r.Host, torAddress())
			if torRequest {
				r = r.WithContext(requestinfo.WithTorRequest(r.Context()))
				if geoConfig.TorBehavior == "deny" {
					logGeoIPBlock(securityLogger, r, "tor", "geoip_tor_denied")
					writeRequestError(w, r, http.StatusForbidden, "FORBIDDEN", "Access denied for this request network")
					return
				}
				if g != nil && g.IsAvailable() && g.CountryDatabaseAvailable() {
					r = withGeoContentRestrictions(r, geoConfig.ContentRestrictions, "TOR")
				}
				next.ServeHTTP(w, r)
				return
			}
			if allowlisted && len(geoConfig.ContentRestrictions) == 0 {
				next.ServeHTTP(w, r)
				return
			}
			if g == nil || !g.IsAvailable() {
				next.ServeHTTP(w, r)
				return
			}
			ip := clientIP(r)
			if ip == "" || isPrivateAddr(ip) {
				next.ServeHTTP(w, r)
				return
			}
			country, lookupSucceeded := g.CountryLookup(ip)
			if !lookupSucceeded {
				next.ServeHTTP(w, r)
				return
			}
			blocked := !allowlisted && (country == "" && geoConfig.UnknownBehavior == "deny" || country != "" && g.IsBlocked(ip))
			if blocked {
				logGeoIPBlock(securityLogger, r, country, "geoip_country_denied")
				writeRequestError(w, r, http.StatusForbidden, "FORBIDDEN", "Access denied for your country")
				return
			}
			if country != "" {
				ctx := context.WithValue(r.Context(), geoCountryKey, country)
				r = r.WithContext(ctx)
			}
			selector := country
			if selector == "" {
				selector = "UNKNOWN"
			}
			r = withGeoContentRestrictions(r, geoConfig.ContentRestrictions, selector)
			next.ServeHTTP(w, r)
		})
	}
}

// TorHostDetectionMiddleware marks requests whose Host matches the active
// hidden-service hostname before access logging and other request middleware.
func TorHostDetectionMiddleware(torAddress func() string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if torAddress != nil && hostMatchesOnion(r.Host, torAddress()) {
				r = r.WithContext(requestinfo.WithTorRequest(r.Context()))
			}
			next.ServeHTTP(w, r)
		})
	}
}

func withGeoContentRestrictions(r *http.Request, restrictions map[string][]string, selector string) *http.Request {
	if r == nil || len(restrictions) == 0 {
		return r
	}
	ids := make(map[string]struct{})
	for _, id := range restrictions[selector] {
		ids[id] = struct{}{}
	}
	if existing := GeoIPContentRestrictions(r); existing != nil {
		for id := range existing {
			ids[id] = struct{}{}
		}
	}
	if len(ids) == 0 {
		return r
	}
	return r.WithContext(requestinfo.WithGeoIPContentRestrictions(r.Context(), ids))
}

func logGeoIPBlock(logger func(serverlogging.SecurityEvent) error, r *http.Request, country, reason string) {
	if logger == nil {
		return
	}
	if err := logger(serverlogging.SecurityEvent{
		Name: "security.country_blocked", RemoteIP: clientIP(r), Endpoint: r.URL.Path,
		Reason: reason, Details: map[string]string{"country_code": country},
	}); err != nil {
		log.Printf("security log: could not record GeoIP block: %v", err)
	}
}

func hostMatchesOnion(requestHost, onion string) bool {
	onion = strings.TrimSuffix(strings.TrimSpace(onion), ".")
	if onion == "" {
		return false
	}
	if host, _, err := net.SplitHostPort(requestHost); err == nil {
		requestHost = host
	}
	return strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(requestHost), "."), onion)
}

func skipGeoIPPath(p string) bool {
	if p == "/healthz" || p == "/server/healthz" || p == "/metrics" || p == "/robots.txt" {
		return true
	}
	if strings.HasPrefix(p, "/static/") {
		return true
	}
	if strings.HasPrefix(p, "/.well-known/") {
		return true
	}
	return false
}

func clientIP(r *http.Request) string {
	if requestinfo.IsTorRequest(r.Context()) {
		if circuitID := requestinfo.TorCircuitID(r.Context()); circuitID != "" {
			return circuitID
		}
		return "tor"
	}
	if circuitID := requestinfo.TorCircuitID(r.Context()); circuitID != "" {
		return circuitID
	}
	if address, ok := requestinfo.ClientIP(r.Context()); ok {
		return address.String()
	}
	if address, ok := normalizeProxyIP(r.RemoteAddr); ok {
		return address.String()
	}
	return ""
}

func clientIPAddr(r *http.Request) (netip.Addr, bool) {
	if r == nil {
		return netip.Addr{}, false
	}
	if address, ok := requestinfo.ClientIP(r.Context()); ok {
		return address, true
	}
	return normalizeProxyIP(r.RemoteAddr)
}

func realIPMiddlewareWithTrustedProxies(proxies *TrustedProxyManager, configProvider func() *config.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			peer := r.RemoteAddr
			r = r.WithContext(requestinfo.WithOriginalPeer(r.Context(), peer))
			if requestinfo.IsTorRequest(r.Context()) || requestinfo.TorCircuitID(r.Context()) != "" || i2p.IsI2PRequest(r) {
				r = r.WithContext(requestinfo.WithTrustedProxy(r.Context(), false))
				next.ServeHTTP(w, r)
				return
			}
			peerAddress, peerValid := normalizeProxyIP(peer)
			trusted := peerValid && isDefaultTrustedAddress(peerAddress)
			if proxies != nil {
				trusted = peerValid && proxies.IsTrustedAddress(peerAddress)
			}
			r = r.WithContext(requestinfo.WithTrustedProxy(r.Context(), trusted))
			clientAddress := peerAddress
			clientValid := peerValid
			if trusted {
				header := "auto"
				if proxies != nil {
					header = proxies.ClientIPHeader()
				}
				if cfg := configProviderSnapshot(configProvider); cfg != nil && proxies == nil {
					header = cfg.Server.TrustedProxies.ClientIPHeader
				}
				if ip, ok := clientIPFromHeaders(r, trustedPrefixes(proxies), header, peerAddress); ok {
					clientAddress = ip
					clientValid = true
					r.RemoteAddr = ip.String()
				}
			}
			if clientValid {
				r = r.WithContext(requestinfo.WithClientIP(r.Context(), clientAddress))
			}
			next.ServeHTTP(w, r)
		})
	}
}

func configProviderSnapshot(provider func() *config.Config) *config.Config {
	if provider == nil {
		return nil
	}
	return provider()
}

func trustedPrefixes(manager *TrustedProxyManager) []netip.Prefix {
	if manager == nil {
		return nil
	}
	return manager.TrustedPrefixes()
}

func clientIPFromHeaders(r *http.Request, trusted []netip.Prefix, selected string, peerAddress netip.Addr) (netip.Addr, bool) {
	if !peerAddress.IsValid() {
		return netip.Addr{}, false
	}
	known := map[netip.Prefix]struct{}{}
	for _, prefix := range trusted {
		known[prefix] = struct{}{}
	}
	isTrusted := func(address netip.Addr) bool {
		for prefix := range known {
			if prefix.Contains(address) {
				return true
			}
		}
		if len(trusted) == 0 {
			return isDefaultTrustedAddress(address)
		}
		return false
	}
	resolveChain := func(values []string) (netip.Addr, bool) {
		if len(values) == 0 {
			return netip.Addr{}, false
		}
		if len(values) > 32 {
			values = values[len(values)-32:]
		}
		nearest := peerAddress
		for index := len(values) - 1; index >= 0; index-- {
			address, valid := normalizeProxyIP(values[index])
			if !valid {
				return nearest, true
			}
			if isTrusted(address) {
				nearest = address
				continue
			}
			return address, true
		}
		return nearest, true
	}
	getValues := func(header string) []string {
		values := r.Header.Values(header)
		if strings.EqualFold(header, "X-Forwarded-For") {
			var hops []string
			for _, value := range values {
				hops = append(hops, strings.Split(value, ",")...)
			}
			return hops
		}
		if strings.EqualFold(header, "Forwarded") {
			var hops []string
			for _, value := range values {
				for _, element := range splitHeaderDelimited(value, ',') {
					for _, parameter := range splitHeaderDelimited(element, ';') {
						name, raw, ok := strings.Cut(strings.TrimSpace(parameter), "=")
						if ok && strings.EqualFold(strings.TrimSpace(name), "for") {
							hops = append(hops, strings.TrimSpace(raw))
							break
						}
					}
				}
			}
			return hops
		}
		if len(values) > 1 {
			return nil
		}
		if len(values) == 1 {
			return []string{values[0]}
		}
		return nil
	}
	if strings.EqualFold(selected, "") {
		selected = "auto"
	}
	order := []string{"X-Forwarded-For", "Forwarded", "CF-Connecting-IP", "True-Client-IP", "X-Real-IP", "X-Client-IP"}
	if !strings.EqualFold(selected, "auto") {
		order = []string{selected}
	}
	for _, header := range order {
		values := getValues(header)
		if len(values) == 0 {
			continue
		}
		if strings.EqualFold(header, "X-Forwarded-For") || strings.EqualFold(header, "Forwarded") {
			if address, ok := resolveChain(values); ok {
				return address, true
			}
			continue
		}
		if address, ok := normalizeProxyIP(values[0]); ok {
			return address, true
		}
	}
	return netip.Addr{}, false
}

func splitHeaderDelimited(value string, delimiter rune) []string {
	var parts []string
	start := 0
	quoted, escaped := false, false
	for index, char := range value {
		if escaped {
			escaped = false
			continue
		}
		if char == '\\' && quoted {
			escaped = true
			continue
		}
		if char == '"' {
			quoted = !quoted
			continue
		}
		if char == delimiter && !quoted {
			parts = append(parts, value[start:index])
			start = index + 1
		}
	}
	return append(parts, value[start:])
}

// PrivacySignalMiddlewareWithConfigProvider records honored browser opt-out
// signals and marks the request so preference handling can suppress optional
// personalization and cookies.
func PrivacySignalMiddlewareWithConfigProvider(configProvider func() *config.Config, audit func(string, *http.Request)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			honorGPC, honorDNT := true, false
			if configProvider != nil {
				if cfg := configProvider(); cfg != nil && cfg.Sources != nil {
					honorGPC = cfg.Web.Headers.HonorSecGPC
					honorDNT = cfg.Web.Headers.HonorDNT
				}
			}
			signal := ""
			if honorGPC && strings.TrimSpace(r.Header.Get("Sec-GPC")) == "1" {
				signal = "sec-gpc"
			} else if honorDNT && strings.TrimSpace(r.Header.Get("DNT")) == "1" {
				signal = "dnt"
			}
			if signal != "" {
				r = r.WithContext(requestinfo.WithPrivacySignal(r.Context(), signal))
				if audit != nil {
					audit(signal, r)
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// SecFetchValidationMiddleware rejects cross-site browser state changes on
// frontend routes while preserving legacy clients that omit Sec-Fetch-Site.
func SecFetchValidationMiddleware(configProvider func() *config.Config, securityLogger func(serverlogging.SecurityEvent) error) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			enabled := true
			var exemptPaths []string
			csp := config.WebCSPConfig{Enabled: true}
			if configProvider != nil {
				if cfg := configProvider(); cfg != nil && cfg.Sources != nil {
					enabled = cfg.Web.Headers.SecFetchValidation
					exemptPaths = cfg.Server.CSRF.ExemptPaths
					csp = cfg.Web.CSP
				}
			}
			if !enabled || isAPIOrCompatibilityPath(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			fetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
			fetchDest := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")))
			fetchUser := strings.TrimSpace(r.Header.Get("Sec-Fetch-User"))
			reason := ""
			if !isSafeMethod(r.Method) && fetchSite == "cross-site" && bearerTokenForRateLimit(r.Header.Get("Authorization")) == "" && !csrfPathExempt(r.URL.Path, exemptPaths) {
				reason = "cross_site_state_change"
			} else if fetchDest == "iframe" && frameRequestDenied(fetchSite, csp) {
				reason = "disallowed_frame_destination"
			} else if fetchUser == "?0" && isStrictTokenAction(r) {
				reason = "non_user_initiated_token_action"
			}
			if reason == "" {
				next.ServeHTTP(w, r)
				return
			}
			if securityLogger != nil {
				if err := securityLogger(serverlogging.SecurityEvent{
					Name: "security.suspicious_activity", RemoteIP: clientIP(r), Endpoint: r.URL.Path,
					Reason:  reason,
					Details: map[string]string{"method": r.Method, "fetch_site": fetchSite, "fetch_dest": fetchDest, "fetch_user": fetchUser},
				}); err != nil {
					log.Printf("security log: could not record Sec-Fetch rejection: %v", err)
				}
			}
			code, message := "FETCH_METADATA_REJECTED", "Request fetch metadata is not allowed"
			if reason == "cross_site_state_change" {
				code, message = "CROSS_SITE_REQUEST", "Cross-site state changes are not allowed"
			}
			writeCanonicalAPIError(w, r, http.StatusForbidden, code, message)
		})
	}
}

func frameRequestDenied(fetchSite string, csp config.WebCSPConfig) bool {
	if !csp.Enabled || fetchSite == "" || fetchSite == "none" {
		return false
	}
	directive := strings.TrimSpace(csp.FrameAncestorsOverride)
	if directive == "" {
		directive = strings.TrimSpace("'self' " + csp.FrameAncestorsExtra)
	}
	sources := strings.Fields(safeCSPValue(directive))
	if len(sources) == 0 || len(sources) == 1 && sources[0] == "'none'" {
		return true
	}
	selfAllowed := false
	externalAllowed := false
	for _, source := range sources {
		switch source {
		case "'self'":
			selfAllowed = true
		case "'none'":
		default:
			externalAllowed = true
		}
	}
	if externalAllowed {
		return false
	}
	return selfAllowed && fetchSite != "same-origin"
}

func isAPIOrCompatibilityPath(path string) bool {
	return strings.HasPrefix(path, "/api/") || path == "/graphql" || strings.HasPrefix(path, "/mcp") || isTorControlRoutePath(path)
}

func isTorControlRoutePath(path string) bool {
	return strings.HasPrefix(path, "/server/tor/")
}

func isSafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	default:
		return false
	}
}

// hostOnly strips an optional ":port" suffix from addr.
func hostOnly(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

func isPrivateAddr(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}

func isDefaultTrustedAddress(address netip.Addr) bool {
	return address.IsValid() && (address.IsLoopback() || address.IsPrivate() || address.IsLinkLocalUnicast())
}

// RateLimitMiddleware applies rate limiting to requests.
// Per AI.md PART 11: Rate limiting on sensitive endpoints.
func RateLimitMiddleware(rl *RateLimiter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if IsAllowlisted(r.Context()) {
				next.ServeHTTP(w, r)
				return
			}
			if isBrowserReportPath(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			ip := rateLimitClientKey(r)
			credentialID := ""
			if rl.credentialID != nil && bearerTokenForRateLimit(r.Header.Get("Authorization")) != "" {
				credentialID = rl.credentialID(r)
			}
			bearerToken := bearerTokenForRateLimit(r.Header.Get("Authorization"))
			if credentialID != "" {
				class := "write"
				if r.URL.Path == "/healthz" || strings.HasSuffix(r.URL.Path, "/healthz") {
					class = "health"
				} else if isSafeMethod(r.Method) {
					class = "read"
				}
				throttleEnd, triggered, classLimit := rl.observeAPIAbuse(credentialID, class, time.Now())
				if triggered && rl.securityLogger != nil {
					if err := rl.securityLogger(serverlogging.SecurityEvent{
						Name: "security.alert", RemoteIP: ip, Endpoint: r.URL.Path,
						Reason:  "api_abuse",
						Details: map[string]string{"request_class": class, "class_limit_per_minute": strconv.Itoa(classLimit), "multiplier": "10", "window": "60s", "throttle_duration": "1h"},
					}); err != nil {
						log.Printf("WARN: API abuse alert could not be recorded: %v", err)
					}
				}
				if throttleEnd.After(time.Now()) {
					retryAfter := rateLimitRetryAfter(throttleEnd)
					writeRateLimitError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "Too many requests", retryAfter)
					return
				}
			}
			if locked, resetTime := rl.Exceeded("auth_failures", ip); locked {
				retryAfter := rateLimitRetryAfter(resetTime)
				logRateLimitHit(r, ip, rl, "auth_failures")
				writeRateLimitError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "Too many requests", retryAfter)
				return
			}
			if bearerToken != "" && credentialID == "" {
				prefix := rateLimitTokenPrefix(bearerToken)
				if locked, resetTime := rl.Exceeded("auth_failures_prefix", prefix); locked {
					retryAfter := rateLimitRetryAfter(resetTime)
					logRateLimitHit(r, ip, rl, "auth_failures_prefix")
					writeRateLimitError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "Too many requests", retryAfter)
					return
				}
				if locked, resetTime := rl.Exceeded("auth_failures_global", "global"); locked {
					retryAfter := rateLimitRetryAfter(resetTime)
					logRateLimitHit(r, ip, rl, "auth_failures_global")
					writeRateLimitError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "Too many requests", retryAfter)
					return
				}
			}
			globalIdentifier := ip
			if credentialID != "" {
				globalIdentifier = credentialID
			}
			globalAllowed, globalRemaining, globalReset := rl.Allow("global_burst", globalIdentifier)
			if !globalAllowed {
				retryAfter := rateLimitRetryAfter(globalReset)
				logRateLimitHit(r, ip, rl, "global_burst")
				w.Header().Set("X-RateLimit-Limit", fmt.Sprintf("%d", getLimitForType(rl, "global_burst")))
				w.Header().Set("X-RateLimit-Remaining", fmt.Sprintf("%d", globalRemaining))
				w.Header().Set("X-RateLimit-Reset", fmt.Sprintf("%d", globalReset.Unix()))
				writeRateLimitError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "Too many requests", retryAfter)
				return
			}

			// Determine limit type and identifier
			limitType, identifier := getRateLimitKey(r)
			if limitType == "strict" && rl.ownerIdentifier != nil {
				if ownerID := rl.ownerIdentifier(r); ownerID != "" {
					identifier = "owner:" + ownerID
				}
			} else if bearerTokenForRateLimit(r.Header.Get("Authorization")) != "" {
				if credentialID != "" {
					identifier = credentialID
				} else {
					identifier = ip
				}
			}

			// Check rate limit
			allowed, remaining, resetTime := rl.Allow(limitType, identifier)

			// Add rate limit headers
			w.Header().Set("X-RateLimit-Limit", fmt.Sprintf("%d", getLimitForType(rl, limitType)))
			w.Header().Set("X-RateLimit-Remaining", fmt.Sprintf("%d", remaining))
			w.Header().Set("X-RateLimit-Reset", fmt.Sprintf("%d", resetTime.Unix()))

			if !allowed {
				retryAfter := rateLimitRetryAfter(resetTime)
				logRateLimitHit(r, ip, rl, limitType)
				writeRateLimitError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "Too many requests", retryAfter)
				return
			}

			wrapped := chiMiddleware.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(wrapped, r)
			if bearerToken != "" && wrapped.Status() == http.StatusUnauthorized {
				rl.Allow("auth_failures", ip)
				rl.Allow("auth_failures_prefix", rateLimitTokenPrefix(bearerToken))
				rl.Allow("auth_failures_global", "global")
			}
		})
	}
}

func rateLimitTokenPrefix(token string) string {
	if len(token) > 12 {
		return token[:12]
	}
	return token
}

// BrowserReportsRateLimitMiddleware applies both configured shared sliding
// windows before the report handler inspects content type or request data.
func BrowserReportsRateLimitMiddleware(rl *RateLimiter, identityKey []byte) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if IsAllowlisted(r.Context()) {
				next.ServeHTTP(w, r)
				return
			}
			ip := rateLimitClientKey(r)
			mac := hmac.New(sha256.New, identityKey)
			_, _ = mac.Write([]byte(ip))
			identifier := hex.EncodeToString(mac.Sum(nil))
			minuteAllowed, _, minuteReset := rl.Allow("reports_minute", identifier)
			burstAllowed, _, burstReset := rl.Allow("reports_burst", identifier)
			if !minuteAllowed || !burstAllowed {
				reset := time.Time{}
				limitType := "reports_minute"
				if !minuteAllowed {
					reset = minuteReset
				}
				if !burstAllowed && burstReset.After(reset) {
					reset = burstReset
					limitType = "reports_burst"
				}
				logRateLimitHit(r, ip, rl, limitType)
				retryAfter := rateLimitRetryAfter(reset)
				w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func writeCanonicalAPIError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	message = localizedAPIErrorMessage(r, code, message)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}{false, code, message})
}

func writeRequestError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	message = localizedAPIErrorMessage(r, code, message)
	path := ""
	if r != nil && r.URL != nil {
		path = r.URL.Path
	}
	if isMCPRequestPath(path) && status == http.StatusUnauthorized {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", "Bearer")
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": nil,
			"error": map[string]any{"code": -32000, "message": message},
		})
		return
	}
	if isGraphQLRoutePath(path) && status != http.StatusUnauthorized && status != http.StatusTooManyRequests {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"errors": []map[string]any{{"message": message, "extensions": map[string]any{"code": code, "status": status}}},
		})
		return
	}
	if isAPIClassRoute(path) && !isMetricsEndpointPath(path) {
		writeCanonicalAPIError(w, r, status, code, message)
		return
	}
	http.Error(w, message, status)
}

func localizedAPIErrorMessage(r *http.Request, code, fallback string) string {
	keys := map[string]string{
		"BAD_REQUEST":             "errors.bad_request",
		"PAYLOAD_TOO_LARGE":       "errors.payload_too_large",
		"CONTENT_TOO_LARGE":       "errors.payload_too_large",
		"VALIDATION_FAILED":       "errors.validation_failed",
		"UNAUTHORIZED":            "errors.unauthorized",
		"TOKEN_EXPIRED":           "errors.token_expired",
		"TOKEN_INVALID":           "errors.token_invalid",
		"FORBIDDEN":               "errors.forbidden",
		"ACCOUNT_LOCKED":          "errors.account_locked",
		"CSRF_FAILED":             "errors.csrf_failed",
		"NOT_FOUND":               "errors.not_found",
		"METHOD_NOT_ALLOWED":      "errors.method_not_allowed",
		"UNSUPPORTED_MEDIA_TYPE":  "errors.unsupported_media_type",
		"CONFLICT":                "errors.conflict",
		"RATE_LIMITED":            "errors.rate_limited",
		"SERVER_ERROR":            "errors.server_error",
		"INTERNAL_ERROR":          "errors.server_error",
		"SERVICE_UNAVAILABLE":     "errors.service_unavailable",
		"MAINTENANCE":             "errors.service_unavailable",
		"FETCH_METADATA_REJECTED": "errors.fetch_metadata_rejected",
		"CROSS_SITE_REQUEST":      "errors.cross_site_request",
	}
	key, ok := keys[code]
	if !ok {
		return fallback
	}
	return i18n.Translate(i18n.LangFromRequest(r), key)
}

func isMCPRequestPath(path string) bool {
	return path == "/mcp" || path == "/api/mcp" || strings.HasPrefix(path, "/api/") && strings.HasSuffix(path, "/server/mcp")
}

func isMCPContentNegotiationPath(path string) bool {
	return isMCPRequestPath(path) || strings.HasSuffix(path, ".txt") && isMCPRequestPath(strings.TrimSuffix(path, ".txt"))
}

func isBrowserReportPath(path string) bool {
	return strings.HasPrefix(path, "/api/") && strings.Contains(path, "/server/reports/")
}

func logRateLimitHit(r *http.Request, ip string, rl *RateLimiter, limitType string) {
	rl.mu.RLock()
	cfg := rl.limits[limitType]
	rl.mu.RUnlock()
	window := cfg.window / time.Second
	unit := "sec"
	if window%60 == 0 {
		window /= 60
		unit = "min"
	}
	log.Printf("rate_limit: endpoint=%s, ip=%s, limit=%d/%d%s", r.URL.Path, ip, cfg.limit, window, unit)
	if rl.securityLogger != nil {
		if err := rl.securityLogger(serverlogging.SecurityEvent{
			Name: "security.rate_limit_exceeded", RemoteIP: ip, Endpoint: r.URL.Path,
			Reason: "rate_limit_exceeded",
			Details: map[string]string{
				"limit_type": limitType, "limit": strconv.Itoa(cfg.limit),
				"window_seconds": strconv.FormatInt(int64(cfg.window/time.Second), 10),
			},
		}); err != nil {
			log.Printf("security log: could not record rate-limit event: %v", err)
		}
	}
}

func writeRateLimitError(w http.ResponseWriter, r *http.Request, status int, code, message string, retryAfter int) {
	w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
	writeRequestError(w, r, status, code, message)
}

func isAPIClassRoute(path string) bool {
	return strings.HasPrefix(path, "/api/") || path == "/mcp"
}

func rateLimitRetryAfter(resetTime time.Time) int {
	seconds := int(time.Until(resetTime).Seconds())
	if seconds < 1 {
		return 1
	}
	return seconds
}

func rateLimitClientKey(r *http.Request) string {
	if requestinfo.IsTorRequest(r.Context()) || requestinfo.TorCircuitID(r.Context()) != "" {
		return clientIP(r)
	}
	ip := hostOnly(r.RemoteAddr)
	if parsed := net.ParseIP(ip); parsed != nil {
		ip = parsed.String()
	}
	return ip
}

func bearerTokenForRateLimit(header string) string {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return parts[1]
}

func getLimitForType(rl *RateLimiter, limitType string) int {
	rl.mu.RLock()
	defer rl.mu.RUnlock()
	if cfg, ok := rl.limits[limitType]; ok {
		return cfg.limit
	}
	return 20
}

// getRateLimitKey determines the rate limit type and identifier for a request.
func getRateLimitKey(r *http.Request) (limitType, identifier string) {
	path := r.URL.Path
	ip := rateLimitClientKey(r)
	if isStrictTokenAction(r) {
		return "strict", ip
	}

	// Determine limit type based on path
	switch {
	case strings.HasPrefix(path, "/auth/login"):
		return "login", ip
	case strings.HasPrefix(path, "/auth/password"):
		return "password_reset", ip
	case strings.HasPrefix(path, "/auth/register"):
		return "registration", ip
	case strings.HasSuffix(path, "/healthz") || path == "/healthz":
		return "health", ip
	}
	identifier = ip
	if bearer := bearerTokenForRateLimit(r.Header.Get("Authorization")); bearer != "" {
		digest := sha256.Sum256([]byte(bearer))
		identifier = "token:" + hex.EncodeToString(digest[:])
	} else if _, err := r.Cookie("casman_admin_session"); err == nil {
		identifier = "session:" + ip
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return "read", identifier
	}
	return "write", identifier
}

func isStrictTokenAction(r *http.Request) bool {
	if r == nil {
		return false
	}
	path, method := r.URL.Path, r.Method
	if method != http.MethodPost && method != http.MethodDelete {
		return false
	}
	if strings.HasPrefix(path, "/api/") {
		return strings.HasSuffix(path, "/server/preferences/tokens/primary") ||
			strings.HasSuffix(path, "/server/preferences/tokens/primary/reveal") ||
			strings.HasSuffix(path, "/server/preferences/tokens/primary/rotate") ||
			strings.HasSuffix(path, "/server/preferences/tokens/reveal") ||
			strings.HasSuffix(path, "/server/preferences/tokens/rotate") ||
			strings.Contains(path, "/server/preferences/tokens/") && (strings.HasSuffix(path, "/reveal") || strings.HasSuffix(path, "/rotate"))
	}
	switch path {
	case "/server/preferences/token/create", "/server/preferences/token/restore", "/server/preferences/token/reveal", "/server/preferences/token/rotate", "/server/preferences/token/revoke":
		return true
	}
	return strings.HasPrefix(path, "/server/preferences/tokens/") && (strings.HasSuffix(path, "/reveal") || strings.HasSuffix(path, "/rotate"))
}

// CSRF protection per AI.md PART 11

// CSRFConfig holds CSRF configuration.
type CSRFConfig struct {
	TokenLength     int
	CookieName      string
	HeaderName      string
	FormField       string
	Enabled         bool
	Secure          string
	ExemptPaths     []string
	OwnerCookieName string
}

// DefaultCSRFConfig returns the default CSRF configuration.
func DefaultCSRFConfig() *CSRFConfig {
	return &CSRFConfig{
		TokenLength:     32,
		CookieName:      "csrf_token",
		OwnerCookieName: handler.OwnerTokenCookieName,
		HeaderName:      "X-CSRF-Token",
		FormField:       "csrf_token",
		Enabled:         true,
		Secure:          "auto",
		ExemptPaths:     []string{},
	}
}

// CSRF provides CSRF protection middleware.
type CSRF struct {
	config          *CSRFConfig
	logging         *serverlogging.Manager
	secret          []byte
	ownerCookieName string
}

// NewCSRF creates a new CSRF protection instance.
func NewCSRF(cfg *CSRFConfig) *CSRF {
	if cfg == nil {
		cfg = DefaultCSRFConfig()
	}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	return newCSRFWithSecret(cfg, secret)
}

func newCSRFWithSecret(cfg *CSRFConfig, secret []byte) *CSRF {
	ownerCookieName := cfg.OwnerCookieName
	if ownerCookieName == "" {
		ownerCookieName = handler.OwnerTokenCookieName
	}
	return &CSRF{config: cfg, secret: append([]byte(nil), secret...), ownerCookieName: ownerCookieName}
}

// generateCSRFToken creates a new CSRF token.
func (c *CSRF) generateToken() (string, error) {
	return c.generateTokenForOwner("")
}

func (c *CSRF) generateTokenForOwner(owner string) (string, error) {
	if len(c.secret) != 32 {
		return "", errors.New("CSRF signing secret must be 32 bytes")
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	mac := csrfTokenMAC(c.secret, owner, nonce)
	return base64.RawURLEncoding.EncodeToString(append(nonce, mac...)), nil
}

func csrfTokenMAC(secret []byte, owner string, nonce []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("csrf-v1\x00"))
	for _, value := range [][]byte{[]byte(owner), nonce} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		_, _ = mac.Write(length[:])
		_, _ = mac.Write(value)
	}
	return mac.Sum(nil)
}

func (c *CSRF) ownerCookieValue(r *http.Request) string {
	if r == nil || c.ownerCookieName == "" {
		return ""
	}
	cookie, err := r.Cookie(c.ownerCookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func (c *CSRF) validToken(token, owner string) bool {
	if len(c.secret) != 32 || len(token) != 86 {
		return false
	}
	value, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(value) != 64 || base64.RawURLEncoding.EncodeToString(value) != token {
		return false
	}
	expected := csrfTokenMAC(c.secret, owner, value[:32])
	return subtle.ConstantTimeCompare(value[32:], expected) == 1
}

// Middleware returns the CSRF middleware handler.
// Per AI.md: All forms must have CSRF tokens, all non-GET requests validate.
func (c *CSRF) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !c.config.Enabled || isAPIOrCompatibilityPath(r.URL.Path) || bearerTokenForRateLimit(r.Header.Get("Authorization")) != "" || csrfPathExempt(r.URL.Path, c.config.ExemptPaths) || isWebSocketUpgrade(r) {
			next.ServeHTTP(w, r)
			return
		}

		// Get or create CSRF token
		token := c.getTokenFromCookie(r)
		owner := c.ownerCookieValue(r)
		if !c.validToken(token, owner) {
			var err error
			token, err = c.generateTokenForOwner(owner)
			if err != nil {
				writeRequestError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal Server Error")
				return
			}
			if r.Method != http.MethodHead {
				c.setTokenCookie(w, r, token)
			}
		}

		// Store token in context for templates
		ctx := context.WithValue(r.Context(), csrfTokenKey, token)
		// For non-safe methods, validate CSRF token
		if !c.isSafeMethod(r.Method) {
			if !c.validateToken(r, token, owner) {
				if c.logging != nil {
					if err := c.logging.LogSecurity(serverlogging.SecurityEvent{
						Name: "security.csrf_failure", RemoteIP: clientIP(r),
						Endpoint: r.URL.Path, Reason: "missing_or_mismatched_token",
					}); err != nil {
						log.Printf("security log: could not record CSRF failure: %v", err)
					}
				}
				writeCanonicalAPIError(w, r, http.StatusForbidden, "CSRF_FAILED", "CSRF token validation failed")
				return
			}
		}

		r.Header.Set(c.config.HeaderName, token)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (c *CSRF) isSafeMethod(method string) bool {
	return method == "GET" || method == "HEAD" || method == "OPTIONS" || method == "TRACE"
}

func (c *CSRF) getTokenFromCookie(r *http.Request) string {
	cookie, err := r.Cookie(c.config.CookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func (c *CSRF) setTokenCookie(w http.ResponseWriter, r *http.Request, token string) {
	secure := false
	if !i2p.IsI2PRequest(r) {
		switch strings.ToLower(strings.TrimSpace(c.config.Secure)) {
		case "true":
			secure = true
		case "auto":
			secure = r.TLS != nil || isForwardedHTTPS(r)
		}
	}

	http.SetCookie(w, &http.Cookie{
		Name:     c.config.CookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: false, // Accessible from JavaScript for AJAX
		SameSite: http.SameSiteStrictMode,
		Secure:   secure,
		MaxAge:   86400, // 24 hours
	})
}

func csrfPathExempt(requestPath string, exemptPaths []string) bool {
	for _, pattern := range exemptPaths {
		if matched, err := path.Match(pattern, requestPath); err == nil && matched {
			return true
		}
	}
	return false
}

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") && strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade")
}

func (c *CSRF) validateToken(r *http.Request, expectedToken, owner string) bool {
	if !c.validToken(expectedToken, owner) {
		return false
	}
	// Check header first
	headerToken := r.Header.Get(c.config.HeaderName)
	if headerToken != "" && subtle.ConstantTimeCompare([]byte(headerToken), []byte(expectedToken)) == 1 {
		return true
	}

	// Check form field
	if r.Method == "POST" {
		if err := r.ParseForm(); err == nil {
			formToken := r.FormValue(c.config.FormField)
			if formToken != "" && subtle.ConstantTimeCompare([]byte(formToken), []byte(expectedToken)) == 1 {
				return true
			}
		}
	}

	return false
}

// Context key for CSRF token
const csrfTokenKey contextKey = "csrfToken"

// GetCSRFToken retrieves the CSRF token from the request context.
func GetCSRFToken(r *http.Request) string {
	if token, ok := r.Context().Value(csrfTokenKey).(string); ok {
		return token
	}
	return ""
}

// CSRFMiddleware creates a CSRF middleware with default config.
func CSRFMiddleware(managers ...*serverlogging.Manager) func(http.Handler) http.Handler {
	csrf := NewCSRF(nil)
	if len(managers) > 0 {
		csrf.logging = managers[0]
	}
	return csrf.Middleware
}

// CSRFMiddlewareWithConfigProvider applies the current frontend CSRF policy so
// enablement, cookie posture, and explicit exemptions follow hot reloads.
func CSRFMiddlewareWithConfigProvider(configProvider func() *config.Config, managers ...*serverlogging.Manager) func(http.Handler) http.Handler {
	return CSRFMiddlewareWithConfigProviderAndSecret(configProvider, nil, managers...)
}

// CSRFMiddlewareWithConfigProviderAndSecret applies the current CSRF policy
// using the persistent application signing key.
func CSRFMiddlewareWithConfigProviderAndSecret(configProvider func() *config.Config, secretProvider func() []byte, managers ...*serverlogging.Manager) func(http.Handler) http.Handler {
	var manager *serverlogging.Manager
	if len(managers) > 0 {
		manager = managers[0]
	}
	fallbackSecret := NewCSRF(nil).secret
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cfg := DefaultCSRFConfig()
			if configProvider != nil {
				if current := configProvider(); current != nil && current.Sources != nil {
					configured := current.Server.CSRF
					cfg = &CSRFConfig{
						TokenLength: 32, CookieName: "csrf_token", HeaderName: "X-CSRF-Token", FormField: "csrf_token",
						Enabled: configured.Enabled, Secure: string(configured.Secure), ExemptPaths: append([]string(nil), configured.ExemptPaths...),
						OwnerCookieName: handler.OwnerTokenCookieName,
					}
				}
			}
			secret := fallbackSecret
			if secretProvider != nil {
				if configuredSecret := secretProvider(); len(configuredSecret) == 32 {
					secret = configuredSecret
				}
			}
			csrf := newCSRFWithSecret(cfg, secret)
			csrf.logging = manager
			csrf.Middleware(next).ServeHTTP(w, r)
		})
	}
}
