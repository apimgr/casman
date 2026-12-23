package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/apimgr/casman/src/i2p"
)

var (
	contactLinkPattern   = regexp.MustCompile(`(?i)(https?://[^\s<>"']+|www\.[^\s<>"']+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>"']*)?)`)
	contactMarkupPattern = regexp.MustCompile(`(?is)(</?[a-z][^>]*|<!|\[[/]?(url|img|b)(?:[=\s\]])|&(?:lt|gt|#0*60|#0*62);)`)
	contactEmailPattern  = regexp.MustCompile(`(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}`)
)

func isAnonymousRequest(r *http.Request) bool {
	return isTorRequest(r) || i2p.IsI2PRequest(r)
}

func checkContactShape(s contactSubmission, security bool) string {
	fields := []string{s.Name, s.Email, s.Type, s.Subject, s.Message, s.ReportedURL, s.DMCAReason, s.CopyrightedWork, s.Signature, s.RequestKind, s.SecurityID, s.FormToken, s.ReviewToken, s.CaptchaID, s.Captcha, s.Website}
	if security {
		fields = append(fields, s.ResearcherGPG, s.Component, s.ComponentOther, s.Severity, s.Summary, s.StepsToReproduce, s.Impact, s.SuggestedFix, s.CreditPreference, s.CreditHandle)
	}
	for _, value := range fields {
		if !utf8.ValidString(value) {
			return "shape"
		}
		for _, char := range value {
			if isDisallowedInvisible(char) {
				return "shape"
			}
		}
	}
	for _, value := range []string{s.Name, s.Email, s.Subject} {
		for _, char := range value {
			if unicode.IsControl(char) {
				return "shape"
			}
		}
	}
	if len(strings.Split(strings.TrimSpace(s.Email), "@")) != 2 || strings.ContainsAny(s.Email, ",;<>") {
		return "shape"
	}
	return ""
}

func (e *contactEngine) checkContactContent(h *Handlers, r *http.Request, s contactSubmission, security bool) string {
	values := []struct {
		name string
		text string
	}{{"name", s.Name}, {"email", s.Email}, {"type", s.Type}, {"subject", s.Subject}, {"message", s.Message}, {"reported_url", s.ReportedURL}, {"reason", s.DMCAReason}, {"copyrighted_work", s.CopyrightedWork}, {"signature", s.Signature}, {"request_kind", s.RequestKind}}
	if security {
		values = append(values,
			struct{ name, text string }{"researcher_gpg", s.ResearcherGPG},
			struct{ name, text string }{"component", s.Component},
			struct{ name, text string }{"component_other", s.ComponentOther},
			struct{ name, text string }{"severity", s.Severity},
			struct{ name, text string }{"summary", s.Summary},
			struct{ name, text string }{"steps_to_reproduce", s.StepsToReproduce},
			struct{ name, text string }{"impact", s.Impact},
			struct{ name, text string }{"suggested_fix", s.SuggestedFix},
		)
	}
	texts := make([]string, 0, len(values))
	for _, field := range values {
		value := field.text
		texts = append(texts, value)
		if !utf8.ValidString(value) {
			return "shape"
		}
		for _, char := range value {
			if isDisallowedInvisible(char) || unicode.IsControl(char) && ((field.name == "name" || field.name == "email" || field.name == "subject") || char != '\r' && char != '\n' && char != '\t') {
				return "shape"
			}
		}
	}
	if len(strings.Split(strings.TrimSpace(s.Email), "@")) != 2 || strings.ContainsAny(s.Email, ",;<>") {
		return "shape"
	}
	if security {
		return ""
	}
	if e.config.Antispam.RejectMarkup {
		for _, value := range texts {
			decoded := html.UnescapeString(value)
			if contactMarkupPattern.MatchString(value) || contactMarkupPattern.MatchString(decoded) {
				return "markup"
			}
		}
	}
	if e.blockedEmailDomain(s.Email) {
		return "content"
	}
	lower := strings.ToLower(strings.Join(texts, "\n"))
	for _, word := range e.config.Antispam.BlockedWords {
		if word = strings.TrimSpace(strings.ToLower(word)); word != "" && strings.Contains(lower, word) {
			return "content"
		}
	}
	for _, field := range []string{s.Name, s.Subject} {
		field = contactEmailPattern.ReplaceAllString(field, "")
		if contactLinkPattern.MatchString(field) {
			return "content"
		}
	}
	allText := strings.Join([]string{s.Message, s.ReportedURL, s.DMCAReason, s.CopyrightedWork, strconv.FormatBool(s.GoodFaith), strconv.FormatBool(s.Accuracy), s.Signature, s.RequestKind}, "\n")
	masked := contactEmailPattern.ReplaceAllString(allText, "")
	links := contactLinkPattern.FindAllString(masked, -1)
	if e.config.Antispam.MaxLinks > 0 && len(links) > e.config.Antispam.MaxLinks {
		return "content"
	}
	for _, link := range links {
		if !e.contactLinkAllowed(h, r, link) {
			return "content"
		}
	}
	if s.Type == "abuse" || s.Type == "dmca" {
		if !e.reportedRouteExists(h, r, s.ReportedURL) {
			return "content"
		}
	}
	return ""
}

func isDisallowedInvisible(value rune) bool {
	return value == '\u200b' || value == '\u200c' || value == '\u200d' || value == '\u2060' || value >= '\u202a' && value <= '\u202e' || value >= '\u2066' && value <= '\u2069'
}

func (e *contactEngine) blockedEmailDomain(address string) bool {
	parsed, err := url.Parse("mailto:" + strings.TrimSpace(address))
	if err != nil {
		return false
	}
	_, domain, found := strings.Cut(parsed.Opaque, "@")
	if !found {
		return false
	}
	domain = strings.ToLower(domain)
	for _, blocked := range e.config.Antispam.BlockedEmailDomains {
		blocked = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(blocked)), "@")
		if blocked != "" && (domain == blocked || strings.HasSuffix(domain, "."+blocked)) {
			return true
		}
	}
	return false
}

func (e *contactEngine) contactLinkAllowed(h *Handlers, r *http.Request, raw string) bool {
	value := raw
	if strings.HasPrefix(strings.ToLower(value), "www.") || !strings.Contains(value, "://") {
		value = "https://" + value
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Hostname() == "" {
		return false
	}
	allowed := []string{}
	if base, err := url.Parse(h.siteBaseURL(r)); err == nil {
		allowed = append(allowed, strings.ToLower(base.Hostname()))
	}
	allowed = append(allowed, h.configuredDomains()...)
	for _, host := range allowed {
		if strings.EqualFold(parsed.Hostname(), host) {
			return true
		}
	}
	if isTorRequest(r) {
		if onion := torBackend.TorOnionAddress(); onion != "" && strings.EqualFold(parsed.Hostname(), onion) {
			return true
		}
	}
	return false
}

func (e *contactEngine) reportedRouteExists(h *Handlers, r *http.Request, raw string) bool {
	raw = strings.TrimSpace(raw)
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	path := parsed.EscapedPath()
	if parsed.Hostname() != "" {
		if !e.contactLinkAllowed(h, r, raw) {
			return false
		}
	} else if !strings.HasPrefix(path, "/") {
		return false
	}
	if path == "" || path == "/" || path == "/server/contact" || strings.HasPrefix(path, "/api/") {
		return false
	}
	for _, route := range h.routes {
		if routeMatchesPath(route, path) {
			return true
		}
	}
	return false
}

func routeMatchesPath(route, path string) bool {
	if route == path {
		return true
	}
	routeParts, pathParts := strings.Split(strings.Trim(route, "/"), "/"), strings.Split(strings.Trim(path, "/"), "/")
	if len(routeParts) != len(pathParts) {
		return false
	}
	for index, part := range routeParts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			continue
		}
		if part != pathParts[index] {
			return false
		}
	}
	return len(pathParts) > 0
}

func (e *contactEngine) duplicateSeen(s contactSubmission, now time.Time) bool {
	key := contactDuplicateKey(s)
	if key == "" {
		return false
	}
	window := time.Duration(e.config.Antispam.DuplicateWindowHours) * time.Hour
	if window <= 0 {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.duplicates == nil {
		e.duplicates = make(map[string]time.Time)
	}
	e.pruneDuplicates(now, window)
	seen, ok := e.duplicates[key]
	return ok && now.Sub(seen) <= window
}

func (e *contactEngine) rememberDuplicate(s contactSubmission, now time.Time) {
	key := contactDuplicateKey(s)
	if key == "" {
		return
	}
	window := time.Duration(e.config.Antispam.DuplicateWindowHours) * time.Hour
	if window <= 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.duplicates == nil {
		e.duplicates = make(map[string]time.Time)
	}
	e.pruneDuplicates(now, window)
	if len(e.duplicates) >= 10000 {
		var oldestKey string
		var oldest time.Time
		for candidate, at := range e.duplicates {
			if oldest.IsZero() || at.Before(oldest) {
				oldestKey, oldest = candidate, at
			}
		}
		delete(e.duplicates, oldestKey)
	}
	e.duplicates[key] = now
}

func (e *contactEngine) pruneDuplicates(now time.Time, window time.Duration) {
	for key, at := range e.duplicates {
		if now.Sub(at) > window {
			delete(e.duplicates, key)
		}
	}
}

func contactDuplicateKey(s contactSubmission) string {
	normalize := func(value string) string {
		return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(value)), " "))
	}
	value := normalize(s.Email) + "\x00" + normalize(subjectFor(s, false)) + "\x00" + normalize(s.Message)
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func (e *contactEngine) isBanned(r *http.Request, now time.Time) bool {
	if isAnonymousRequest(r) || r == nil {
		return false
	}
	ip := clientAddress(r)
	e.mu.Lock()
	defer e.mu.Unlock()
	until, ok := e.bans[ip]
	if !ok {
		return false
	}
	if !until.After(now) {
		delete(e.bans, ip)
		delete(e.strikes, ip)
		return false
	}
	return true
}

func (e *contactEngine) addStrike(r *http.Request, now time.Time) {
	if isAnonymousRequest(r) || r == nil || e.config.Antispam.Strikes <= 0 || e.config.Antispam.BanHours <= 0 {
		return
	}
	ip := clientAddress(r)
	window, err := time.ParseDuration(e.config.Antispam.Window)
	if err != nil || window <= 0 {
		window = time.Hour
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.strikes == nil {
		e.strikes = make(map[string][]time.Time)
	}
	if e.bans == nil {
		e.bans = make(map[string]time.Time)
	}
	cutoff := now.Add(-window)
	retained := e.strikes[ip][:0]
	for _, at := range e.strikes[ip] {
		if at.After(cutoff) {
			retained = append(retained, at)
		}
	}
	retained = append(retained, now)
	e.strikes[ip] = retained
	if len(retained) >= e.config.Antispam.Strikes {
		e.bans[ip] = now.Add(time.Duration(e.config.Antispam.BanHours) * time.Hour)
		delete(e.strikes, ip)
	}
}
