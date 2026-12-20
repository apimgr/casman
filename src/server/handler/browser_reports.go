package handler

import (
	"encoding/json"
	"io"
	"log"
	"math/rand/v2"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/apimgr/casman/src/common/i18n"
	serverlogging "github.com/apimgr/casman/src/server/logging"
	"github.com/go-chi/chi/v5"
)

const browserReportBodyLimit = 1 << 20

type browserReport struct {
	Type string         `json:"type"`
	Body map[string]any `json:"body"`
}

// BrowserReport accepts the Reporting API formats without reflecting any
// browser-supplied report data to the response.
func (h *Handlers) BrowserReport(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if !supportedBrowserReportName(name) {
		writeBrowserReportError(w, http.StatusNotFound, "NOT_FOUND", i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !browserReportMediaTypeAllowed(name, mediaType) {
		writeBrowserReportError(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", i18n.Translate(h.LanguageForRequest(r), "errors.unsupported_media_type"))
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, browserReportBodyLimit+1))
	if err != nil || len(body) > browserReportBodyLimit {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	switch {
	case name == "csp" && mediaType == "application/csp-report":
		var envelope struct {
			Report map[string]any `json:"csp-report"`
		}
		if json.Unmarshal(body, &envelope) == nil && envelope.Report != nil {
			h.logCSPViolation(r, name, envelope.Report)
		}
	case mediaType == "application/reports+json":
		var reports []browserReport
		if json.Unmarshal(body, &reports) == nil && len(reports) > 0 {
			browserCount := 0
			for _, report := range reports {
				if name == "csp" || name == "default" && strings.Contains(strings.ToLower(report.Type), "csp") {
					h.logCSPViolation(r, name, report.Body)
					continue
				}
				browserCount++
			}
			if browserCount > 0 {
				h.logBrowserReport(r, name, mediaType, browserCount)
			}
		}
	case name == "error" && mediaType == "application/json":
		var report map[string]any
		if json.Unmarshal(body, &report) == nil && report != nil {
			h.logBrowserReport(r, name, mediaType, 1)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func supportedBrowserReportName(name string) bool {
	switch name {
	case "csp", "nel", "default", "deprecation", "intervention", "crash", "error":
		return true
	default:
		return false
	}
}

func browserReportMediaTypeAllowed(name, mediaType string) bool {
	switch name {
	case "csp":
		return mediaType == "application/csp-report" || mediaType == "application/reports+json"
	case "nel", "default", "deprecation", "intervention", "crash":
		return mediaType == "application/reports+json"
	case "error":
		return mediaType == "application/json"
	default:
		return true
	}
}

func (h *Handlers) logBrowserReport(r *http.Request, name, mediaType string, count int) {
	h.logBrowserSecurityEvent(serverlogging.SecurityEvent{
		Name: "security.browser_report", RemoteIP: auditRequestIP(r), Endpoint: r.URL.Path,
		Reason: "browser_report_received",
		Details: map[string]string{
			"route_name": name, "media_type": mediaType,
			"report_count": strconv.Itoa(count),
		},
	})
}

func (h *Handlers) logCSPViolation(r *http.Request, route string, body map[string]any) {
	if body == nil || !h.shouldLogCSPViolation() {
		return
	}
	blocked := firstBrowserReportString(body, "blocked-uri", "blockedURL", "blocked-url")
	directive := firstBrowserReportString(body, "violated-directive", "effective-directive", "effectiveDirective")
	h.logBrowserSecurityEvent(serverlogging.SecurityEvent{
		Name: "security.csp_violation", RemoteIP: auditRequestIP(r), Endpoint: r.URL.Path,
		Reason: "csp_violation",
		Details: map[string]string{
			"route_name": route, "blocked_uri": safeBrowserReportURI(blocked),
			"violated_directive": boundedReportValue(directive, 120),
		},
	})
}

func (h *Handlers) shouldLogCSPViolation() bool {
	if h == nil {
		return false
	}
	cfg := h.ConfigSnapshot()
	if cfg == nil || cfg.Sources == nil {
		return true
	}
	if !cfg.Web.CSP.ReportsEnabled {
		return false
	}
	rate := cfg.Web.CSP.ReportsSampleRate
	if rate >= 1 {
		return true
	}
	return rate > 0 && rand.Float64() < rate
}

func (h *Handlers) logBrowserSecurityEvent(event serverlogging.SecurityEvent) {
	if h.securityLogger == nil {
		return
	}
	if err := h.securityLogger(event); err != nil {
		log.Printf("WARN: write browser security event %s: %v", event.Name, err)
	}
}

func firstBrowserReportString(values map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := values[key].(string); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func safeBrowserReportURI(value string) string {
	value = boundedReportValue(value, 1024)
	switch strings.ToLower(value) {
	case "", "inline", "eval", "wasm-eval", "self":
		return value
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return "redacted"
	}
	if parsed.Hostname() == "" {
		return "same-origin"
	}
	return strings.ToLower(parsed.Hostname())
}

func boundedReportValue(value string, limit int) string {
	value = strings.Map(func(char rune) rune {
		if char < 32 || char == 127 {
			return -1
		}
		return char
	}, value)
	if len(value) > limit {
		return value[:limit]
	}
	return value
}

func writeBrowserReportError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}{false, code, message})
}
