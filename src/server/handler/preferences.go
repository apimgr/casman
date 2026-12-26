package handler

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/language"

	"github.com/apimgr/casman/src/common/httputil"
	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/i2p"
	"github.com/apimgr/casman/src/server/ownertoken"
	"github.com/apimgr/casman/src/server/requestinfo"
	"github.com/apimgr/casman/src/server/store"
	"github.com/apimgr/casman/src/server/template"
)

const preferenceCookieAge = 365 * 24 * 60 * 60

type preferenceResult struct {
	Theme           string            `json:"theme"`
	Lang            string            `json:"lang"`
	Prefs           map[string]string `json:"prefs"`
	Applied         []string          `json:"applied,omitempty"`
	Ignored         []string          `json:"ignored,omitempty"`
	ConsentRequired bool              `json:"consent_required,omitempty"`
	URL             string            `json:"url,omitempty"`
	Code            string            `json:"code,omitempty"`
}

func (h *Handlers) servePreferences(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			h.redirect(w, r, "/server/preferences", http.StatusSeeOther)
			return
		}
		if r.Form.Get("action") == "reset" {
			h.resetPreferences(w, r)
			return
		}
		values := map[string][]string{}
		for _, key := range []string{"theme", "lang"} {
			if _, exists := r.Form[key]; exists {
				values[key] = r.Form[key]
			}
		}
		preferencesAllowed := h.preferenceConsentAllowed(r)
		if r.Form.Get("consent_form") == "1" {
			preferencesAllowed = cookieCategoryOffered(h, true) && r.Form.Get("consent_preferences") == "on" && !requestinfo.PrivacyOptOut(r.Context())
		}
		if r.Form.Has("lang") && r.Form.Get("lang") == "" {
			values["lang"] = []string{""}
		}
		result := h.applyPreferenceValues(w, r, values, preferencesAllowed)
		if r.Form.Get("consent_form") == "1" {
			previousPreferences, previousAnalytics := currentConsent(r)
			newPreferences := cookieCategoryOffered(h, true) && r.Form.Get("consent_preferences") == "on" && !requestinfo.PrivacyOptOut(r.Context())
			newAnalytics := cookieCategoryOffered(h, false) && r.Form.Get("consent_analytics") == "on" && !requestinfo.PrivacyOptOut(r.Context())
			if (!newPreferences && !newAnalytics) || (previousPreferences && !newPreferences) || (previousAnalytics && !newAnalytics) {
				clearSiteDataForConsentWithdrawal(h, w)
			}
			if previousPreferences && !newPreferences {
				clearPreferenceCategoryCookies(w, r)
			}
			consent := consentState{Essential: true, Preferences: newPreferences, Analytics: newAnalytics, Timestamp: time.Now().Unix()}
			if encoded, err := json.Marshal(consent); err == nil {
				http.SetCookie(w, preferenceCookie(r, "cookie_consent", url.PathEscape(string(encoded))))
			}
			if cfg := h.ConfigSnapshot(); cfg != nil && cfg.Server.Privacy.Data.Sold {
				setCCPAOptOut(w, r, r.Form.Get("ccpa_opt_out") == "on")
			}
		}
		redirect := preferenceRedirect(r, "/")
		if result.ConsentRequired {
			redirect = appendPreferenceNotice(redirect)
		}
		h.redirect(w, r, redirect, http.StatusSeeOther)
		return
	}
	theme, lang := h.currentPreferences(r)
	preferences, analytics := currentConsent(r)
	cfg := h.ConfigSnapshot()
	preferencesOffered := cookieCategoryOffered(h, true)
	analyticsOffered := cookieCategoryOffered(h, false)
	preferences = preferences && preferencesOffered
	analytics = analytics && analyticsOffered
	ccpaApplicable := cfg != nil && cfg.Server.Privacy.Data.Sold
	languageExplicit := false
	if !requestinfo.PrivacyOptOut(r.Context()) {
		if cookie, err := r.Cookie("lang"); err == nil {
			_, languageExplicit = h.canonicalLanguage(cookie.Value)
		}
	}
	var availableLanguages []string
	if current := h.ConfigSnapshot(); current != nil {
		availableLanguages = current.Server.I18N.AvailableLanguages
	}
	languages := i18n.LanguagesFor(availableLanguages)
	privacySignal := ""
	switch requestinfo.PrivacySignal(r.Context()) {
	case "sec-gpc":
		privacySignal = "preferences.gpc_received"
	case "dnt":
		privacySignal = "preferences.dnt_received"
	}
	h.renderTemplate(w, r, "preferences.html", template.PreferencesData{
		Title: i18n.Translate(lang, "server_ui.preferences_title"), Theme: theme, Lang: lang,
		CSRFToken: r.Header.Get("X-CSRF-Token"), Languages: languages, LanguageExplicit: languageExplicit,
		ConsentPreferences: preferences, ConsentAnalytics: analytics,
		PreferencesOffered: preferencesOffered, AnalyticsOffered: analyticsOffered,
		CCPAApplicable: ccpaApplicable, CCPAOptedOut: ccpaApplicable && ccpaOptedOut(r), PrivacySignal: privacySignal,
		CancelURL: preferenceRedirect(r, "/"),
		HubPages:  template.RegisteredHubPages("/server/preferences", lang, h.ConfigSnapshot()),
	}, http.StatusOK)
}

// CCPA updates the browser-local opt-out cookie when the deployment reports data sales.
func (h *Handlers) CCPA(w http.ResponseWriter, r *http.Request) {
	cfg := h.ConfigSnapshot()
	if cfg == nil || !cfg.Server.Privacy.Data.Sold {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	if err := r.ParseForm(); err != nil {
		h.redirect(w, r, "/server/privacy#ccpa-opt-out", http.StatusSeeOther)
		return
	}
	switch r.Form.Get("choice") {
	case "opt-out":
		setCCPAOptOut(w, r, true)
	case "opt-in":
		setCCPAOptOut(w, r, false)
	default:
		http.Error(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.invalid_ccpa_choice"), http.StatusBadRequest)
		return
	}
	h.redirect(w, r, "/server/privacy#ccpa-opt-out", http.StatusSeeOther)
}

// Consent records the visitor's explicit cookie-category choice.
func (h *Handlers) Consent(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.invalid_consent_choice"), http.StatusBadRequest)
		return
	}
	cfg := h.ConfigSnapshot()
	if cfg == nil {
		http.Error(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.configuration_unavailable"), http.StatusServiceUnavailable)
		return
	}
	choice := r.Form.Get("choice")
	accepted := false
	switch choice {
	case "accept":
		accepted = true
	case "decline", "save":
	default:
		http.Error(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.invalid_consent_choice"), http.StatusBadRequest)
		return
	}
	previous, _ := readConsent(r)
	privacyOptOut := requestinfo.PrivacyOptOut(r.Context())
	preferences := accepted && cookieCategoryOffered(h, true) && !privacyOptOut
	analytics := accepted && cookieCategoryOffered(h, false) && !privacyOptOut
	if choice == "save" {
		preferences = r.Form.Get("consent_preferences") == "on" && cookieCategoryOffered(h, true) && !privacyOptOut
		analytics = r.Form.Get("consent_analytics") == "on" && cookieCategoryOffered(h, false) && !privacyOptOut
	}
	if (!preferences && !analytics) || (previous.Preferences && !preferences) || (previous.Analytics && !analytics) {
		clearSiteDataForConsentWithdrawal(h, w)
	}
	if previous.Preferences && !preferences {
		clearPreferenceCategoryCookies(w, r)
	}
	state := consentState{Essential: true, Preferences: preferences, Analytics: analytics, Timestamp: time.Now().Unix()}
	if encoded, err := json.Marshal(state); err == nil {
		http.SetCookie(w, preferenceCookie(r, "cookie_consent", url.PathEscape(string(encoded))))
	}
	if h.Database() != nil {
		encoded, _ := json.Marshal(map[string]interface{}{
			"preferences": preferences, "analytics": analytics,
			"policy_version": cfg.Server.Privacy.Consent.Policy.Version,
		})
		actorType, actorID := h.consentAuditActor(r)
		recordAuditBestEffort(h.Database(), store.AuditEvent{
			Level: "info", Category: "compliance", Action: "compliance.consent_updated", Source: auditRequestSource(r),
			ActorType: actorType, ActorID: actorID, ActorIP: consentAuditIP(r), UserAgent: r.UserAgent(), TargetType: "cookie_consent", Details: string(encoded), Success: true,
		})
	}
	h.redirect(w, r, preferenceRedirect(r, "/"), http.StatusSeeOther)
}

func (h *Handlers) consentAuditActor(r *http.Request) (string, string) {
	if h != nil && h.Database() != nil && h.ownerTokenCookie != "" {
		if cookie, err := r.Cookie(h.ownerTokenCookie); err == nil {
			if token, lookupErr := h.Database().TokenByHash(ownertoken.Hash(cookie.Value), time.Now().UTC()); lookupErr == nil && token.Kind == "primary" {
				return "owner", token.OwnerID
			}
		}
	}
	return "anonymous", ""
}

func ccpaOptedOut(r *http.Request) bool {
	cookie, err := r.Cookie("ccpa_opt_out")
	return err == nil && cookie.Value == "true"
}

func (h *Handlers) ccpaOptedOut(r *http.Request) bool {
	cfg := h.ConfigSnapshot()
	return cfg != nil && cfg.Server.Privacy.Data.Sold && ccpaOptedOut(r)
}

func setCCPAOptOut(w http.ResponseWriter, r *http.Request, optedOut bool) {
	if optedOut {
		http.SetCookie(w, preferenceCookie(r, "ccpa_opt_out", "true"))
		return
	}
	cookie := preferenceCookie(r, "ccpa_opt_out", "")
	cookie.MaxAge = -1
	http.SetCookie(w, cookie)
}

func (h *Handlers) PreferencesSync(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			h.redirect(w, r, "/server/preferences/sync", http.StatusSeeOther)
			return
		}
		params := url.Values{}
		for key, values := range r.Form {
			if !preferenceControlField(key) {
				params[key] = values
			}
		}
		if r.Form.Get("code") != "" {
			for key, values := range parsePreferenceCode(r.Form.Get("code")) {
				if _, exists := params[key]; !exists {
					params[key] = values
				}
			}
		}
		result := h.applyPreferenceValues(w, r, params, h.preferenceConsentAllowed(r))
		redirect := preferenceRedirect(r, "/server/preferences/sync")
		if result.ConsentRequired {
			redirect = appendPreferenceNotice(redirect)
		}
		h.redirect(w, r, redirect, http.StatusSeeOther)
		return
	}
	result := h.preferenceExport(r)
	if httputil.RequestAcceptsMediaType(r, "application/json") {
		h.jsonResponse(w, map[string]interface{}{"ok": true, "data": result}, http.StatusOK)
		return
	}
	if httputil.RequestAcceptsMediaType(r, "text/plain") {
		h.textResponse(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.sync_url_label")+": "+result.URL+"\n"+i18n.Translate(h.LanguageForRequest(r), "server_ui.sync_code_label")+": "+result.Code, http.StatusOK)
		return
	}
	h.renderTemplate(w, r, "preferences_sync.html", template.PreferencesSyncData{
		Title: i18n.Translate(result.Lang, "server_ui.sync_title"), Theme: result.Theme, Lang: result.Lang,
		CSRFToken: r.Header.Get("X-CSRF-Token"), URL: result.URL, Code: result.Code,
	}, http.StatusOK)
}

type preferenceHeadWriter struct {
	http.ResponseWriter
	localHeader http.Header
}

func (w preferenceHeadWriter) Header() http.Header {
	if w.localHeader == nil {
		return make(http.Header)
	}
	return w.localHeader
}

func (w preferenceHeadWriter) Write(body []byte) (int, error) {
	return 0, nil
}

func (w preferenceHeadWriter) WriteHeader(status int) {
	// The wrapped handler's status and representation headers belong to the real response.
	w.ResponseWriter.WriteHeader(status)
}

func (h *Handlers) PreferencesSyncImport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	values := url.Values{}
	for key, items := range r.URL.Query() {
		if !preferenceControlField(key) {
			values[key] = items
		}
	}
	if code := r.URL.Query().Get("code"); code != "" {
		for key, items := range parsePreferenceCode(code) {
			if _, exists := values[key]; !exists {
				values[key] = items
			}
		}
	}
	resultWriter := w
	if r.Method == http.MethodHead {
		resultWriter = preferenceHeadWriter{ResponseWriter: w}
	}
	result := h.applyPreferenceValues(resultWriter, r, values, h.preferenceConsentAllowed(r))
	if strings.HasPrefix(r.URL.Path, "/api/") {
		h.jsonResponse(w, map[string]interface{}{"ok": true, "data": result}, http.StatusOK)
		return
	}
	if httputil.RequestAcceptsMediaType(r, "application/json") {
		h.jsonResponse(w, map[string]interface{}{"ok": true, "data": result}, http.StatusOK)
		return
	}
	redirect := preferenceRedirect(r, "/")
	if result.ConsentRequired {
		redirect = appendPreferenceNotice(redirect)
	}
	h.redirect(w, r, redirect, http.StatusSeeOther)
}

func (h *Handlers) APIPreferences(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		theme, lang := h.currentPreferences(r)
		h.jsonResponse(w, map[string]interface{}{"ok": true, "data": preferenceResult{Theme: theme, Lang: lang, Prefs: preferenceValuesFromRequest(r)}}, http.StatusOK)
		return
	}
	var values url.Values
	var invalidJSONFields []string
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var body map[string]interface{}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			h.apiError(w, r, http.StatusBadRequest, "VALIDATION_FAILED")
			return
		}
		values = url.Values{}
		for key, item := range body {
			if value, ok := item.(string); ok {
				values.Set(key, value)
			} else if !preferenceControlField(key) {
				invalidJSONFields = append(invalidJSONFields, key)
			}
		}
	} else if err := r.ParseForm(); err != nil {
		h.apiError(w, r, http.StatusBadRequest, "VALIDATION_FAILED")
		return
	} else {
		values = url.Values(r.Form)
	}
	result := h.applyPreferenceValues(w, r, values, h.preferenceConsentAllowed(r))
	result.Ignored = append(result.Ignored, invalidJSONFields...)
	sort.Strings(result.Ignored)
	if len(result.Applied) == 0 && !result.ConsentRequired {
		h.apiError(w, r, http.StatusBadRequest, "VALIDATION_FAILED")
		return
	}
	h.jsonResponse(w, map[string]interface{}{"ok": true, "data": result}, http.StatusOK)
}

func (h *Handlers) APIPreferencesSync(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	result := h.preferenceExport(r)
	h.jsonResponse(w, map[string]interface{}{"ok": true, "data": result}, http.StatusOK)
}

func (h *Handlers) applyPreferenceValues(w http.ResponseWriter, r *http.Request, values url.Values, consentAllowed bool) preferenceResult {
	if requestinfo.PrivacyOptOut(r.Context()) {
		consentAllowed = false
	}
	theme, lang := h.currentPreferences(r)
	result := preferenceResult{Prefs: preferenceValuesFromRequest(r), Applied: []string{}, Ignored: []string{}}
	keys := make([]string, 0, len(values))
	for key := range values {
		if !preferenceControlField(key) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	if len(keys) > 32 {
		keys = keys[:32]
	}
	for _, key := range keys {
		items := values[key]
		if len(items) == 0 || utf8.RuneCountInString(items[0]) > 64 {
			result.Ignored = append(result.Ignored, key)
			continue
		}
		value := items[0]
		switch key {
		case "theme":
			if value != "dark" && value != "light" && value != "auto" {
				result.Ignored = append(result.Ignored, key)
				continue
			}
			if !consentAllowed {
				result.Ignored = append(result.Ignored, key)
				result.ConsentRequired = true
				continue
			}
			theme = value
			http.SetCookie(w, preferenceCookie(r, key, value))
			result.Applied = append(result.Applied, key)
		case "lang":
			if value == "" {
				if consentAllowed {
					cookie := preferenceCookie(r, "lang", "")
					cookie.MaxAge = -1
					http.SetCookie(w, cookie)
					lang = h.detectedLanguage(r)
					result.Applied = append(result.Applied, key)
				} else {
					result.Ignored = append(result.Ignored, key)
					result.ConsentRequired = true
				}
				continue
			}
			canonical, ok := h.canonicalLanguage(value)
			if !ok {
				result.Ignored = append(result.Ignored, key)
				continue
			}
			if !consentAllowed {
				result.Ignored = append(result.Ignored, key)
				result.ConsentRequired = true
				continue
			}
			lang = canonical
			http.SetCookie(w, preferenceCookie(r, key, canonical))
			result.Applied = append(result.Applied, key)
		default:
			preferenceKey, ok := preferenceKeyFromCookieName(key)
			if !ok || !validPreferenceValue(items[0]) {
				result.Ignored = append(result.Ignored, key)
				continue
			}
			if !consentAllowed {
				result.Ignored = append(result.Ignored, key)
				result.ConsentRequired = true
				continue
			}
			http.SetCookie(w, preferenceCookie(r, key, items[0]))
			result.Prefs[preferenceKey] = items[0]
			result.Applied = append(result.Applied, key)
		}
	}
	result.Theme, result.Lang = theme, lang
	return result
}

func (h *Handlers) preferenceConsentAllowed(r *http.Request) bool {
	preferences, _ := currentConsent(r)
	return preferences && cookieCategoryOffered(h, true)
}

func cookieCategoryOffered(h *Handlers, preferences bool) bool {
	if h == nil || h.ConfigSnapshot() == nil {
		return true
	}
	cfg := h.ConfigSnapshot()
	if cfg.Sources == nil {
		return true
	}
	if preferences {
		return cfg.Server.Privacy.Cookies.PreferencesEnabled
	}
	return cfg.Server.Privacy.Cookies.AnalyticsEnabled
}

func (h *Handlers) detectedLanguage(r *http.Request) string {
	request := r.Clone(r.Context())
	request.URL = &url.URL{Path: r.URL.Path}
	request.Header = r.Header.Clone()
	request.Header.Del("Cookie")
	return h.LanguageForRequest(request)
}

func appendPreferenceNotice(target string) string {
	parsed, err := url.Parse(target)
	if err != nil {
		return target
	}
	query := parsed.Query()
	query.Set("consent_required", "1")
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func (h *Handlers) currentPreferences(r *http.Request) (string, string) {
	theme := "dark"
	if cfg := h.ConfigSnapshot(); cfg != nil && (cfg.Web.UI.Theme == "dark" || cfg.Web.UI.Theme == "light" || cfg.Web.UI.Theme == "auto") {
		theme = cfg.Web.UI.Theme
	}
	request := requestinfo.WithoutOptionalPreferenceCookies(r)
	if !requestinfo.PrivacyOptOut(r.Context()) {
		if cookie, err := r.Cookie("theme"); err == nil && (cookie.Value == "dark" || cookie.Value == "light" || cookie.Value == "auto") {
			theme = cookie.Value
		}
	}
	return theme, h.LanguageForRequest(request)
}

func (h *Handlers) canonicalLanguage(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", false
	}
	tag, err := language.Parse(value)
	if err != nil {
		return "", false
	}
	if i18n.IsSupported(value) {
		if containsLanguage(h.availableLanguages(), strings.ToLower(value)) {
			return strings.ToLower(value), true
		}
		return "", false
	}
	base, _ := tag.Base()
	if i18n.IsSupported(base.String()) && containsLanguage(h.availableLanguages(), base.String()) {
		return base.String(), true
	}
	return "", false
}

func (h *Handlers) availableLanguages() []string {
	if cfg := h.ConfigSnapshot(); cfg != nil {
		return cfg.Server.I18N.AvailableLanguages
	}
	return nil
}

func containsLanguage(available []string, language string) bool {
	if len(available) == 0 {
		return i18n.IsSupported(language)
	}
	for _, code := range available {
		if strings.EqualFold(code, language) {
			return true
		}
	}
	return false
}

func (h *Handlers) preferenceExport(r *http.Request) preferenceResult {
	theme, lang := h.currentPreferences(r)
	query := url.Values{"lang": {lang}, "theme": {theme}}
	prefs := preferenceValuesFromRequest(r)
	for key, value := range prefs {
		query.Set(config.ProjectName+"_pref_"+key, value)
	}
	canonical := query.Encode()
	path := "/server/preferences/sync/import?" + canonical
	fullURL := h.BuildURL(r, path)
	code := base64.RawURLEncoding.EncodeToString([]byte(canonical))
	return preferenceResult{Theme: theme, Lang: lang, Prefs: prefs, URL: fullURL, Code: code}
}

func preferenceValuesFromRequest(r *http.Request) map[string]string {
	prefs := map[string]string{}
	if r == nil {
		return prefs
	}
	r = requestinfo.WithoutOptionalPreferenceCookies(r)
	for _, cookie := range r.Cookies() {
		key, ok := preferenceKeyFromCookieName(cookie.Name)
		if ok && validPreferenceValue(cookie.Value) {
			prefs[key] = cookie.Value
		}
	}
	return prefs
}

func preferenceKeyFromCookieName(name string) (string, bool) {
	prefix := config.ProjectName + "_pref_"
	if !strings.HasPrefix(name, prefix) {
		return "", false
	}
	key := strings.TrimPrefix(name, prefix)
	if len(key) == 0 || len(key) > 64 || key[0] < 'a' || key[0] > 'z' {
		return "", false
	}
	for _, char := range key[1:] {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '_' {
			return "", false
		}
	}
	return key, true
}

func validPreferenceValue(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, char := range value {
		if (char < 'A' || char > 'Z') && (char < 'a' || char > 'z') &&
			(char < '0' || char > '9') && char != '_' && char != '.' && char != '-' {
			return false
		}
	}
	return true
}

func parsePreferenceCode(input string) url.Values {
	input = strings.TrimSpace(input)
	if utf8.RuneCountInString(input) > 2048 {
		return url.Values{}
	}
	if index := strings.IndexByte(input, '?'); index >= 0 {
		input = input[index+1:]
	}
	trimmed := strings.TrimRight(input, "=")
	if strings.Contains(trimmed, "=") {
		parsed, err := url.ParseQuery(input)
		if err != nil {
			return url.Values{}
		}
		return parsed
	}
	decoded, err := base64.URLEncoding.DecodeString(input)
	if err != nil {
		decoded, err = base64.RawURLEncoding.DecodeString(input)
	}
	if err != nil {
		return url.Values{}
	}
	parsed, err := url.ParseQuery(string(decoded))
	if err != nil {
		return url.Values{}
	}
	return parsed
}

func preferenceCookie(r *http.Request, name, value string) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: preferenceCookieAge, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secureCookieRequest(r)}
}

func secureCookieRequest(r *http.Request) bool {
	if r == nil || i2p.IsI2PRequest(r) {
		return false
	}
	if r.TLS != nil || r.Header.Get("X-Internal-Request-Secure") == "true" || isTorRequest(r) {
		return true
	}
	if !requestUsesTrustedProxy(r) {
		return false
	}
	for _, candidate := range []string{r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Url-Scheme")} {
		candidate = strings.ToLower(strings.TrimSpace(strings.Split(candidate, ",")[0]))
		if candidate == "http" || candidate == "https" {
			return candidate == "https"
		}
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Ssl")), "on") ||
		strings.EqualFold(strings.TrimSpace(r.Header.Get("Front-End-Https")), "on")
}

func (h *Handlers) resetPreferences(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Clear-Site-Data", `"storage"`)
	clear := map[string]bool{
		"theme": true, "lang": true, "cookie_consent": true, "ccpa_opt_out": true,
		config.ProjectName + "_build": true, announcementCookie: true,
	}
	for _, cookie := range r.Cookies() {
		if strings.HasPrefix(cookie.Name, config.ProjectName+"_pref_") {
			clear[cookie.Name] = true
		}
	}
	for name := range clear {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secureCookieRequest(r)})
	}
	h.redirect(w, r, preferenceRedirect(r, "/"), http.StatusSeeOther)
}

func currentConsent(r *http.Request) (bool, bool) {
	state, _ := readConsent(r)
	if requestinfo.PrivacyOptOut(r.Context()) {
		return false, false
	}
	return state.Preferences, state.Analytics
}

type consentState struct {
	Essential   bool  `json:"essential"`
	Preferences bool  `json:"preferences"`
	Analytics   bool  `json:"analytics"`
	Timestamp   int64 `json:"timestamp"`
}

func readConsent(r *http.Request) (consentState, bool) {
	var state consentState
	if cookie, err := r.Cookie("cookie_consent"); err == nil {
		value, decodeErr := url.PathUnescape(cookie.Value)
		if decodeErr == nil && json.Unmarshal([]byte(value), &state) == nil && state.Essential && state.Timestamp > 0 {
			return state, true
		}
	}
	return consentState{}, false
}

func consentAuditIP(r *http.Request) string {
	if requestinfo.IsTorRequest(r.Context()) {
		return auditRequestIP(r)
	}
	address := clientAddress(r)
	ip := net.ParseIP(address)
	if ip == nil {
		return ""
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		ipv4[3] = 0
		return ipv4.String()
	}
	ip = ip.To16()
	for index := 6; index < len(ip); index++ {
		ip[index] = 0
	}
	return ip.String()
}

func clearPreferenceCategoryCookies(w http.ResponseWriter, r *http.Request) {
	clear := map[string]bool{"theme": true, "lang": true}
	prefix := config.ProjectName + "_pref_"
	for _, cookie := range r.Cookies() {
		if strings.HasPrefix(cookie.Name, prefix) {
			clear[cookie.Name] = true
		}
	}
	for name := range clear {
		cookie := preferenceCookie(r, name, "")
		cookie.MaxAge = -1
		http.SetCookie(w, cookie)
	}
}

func preferenceRedirect(r *http.Request, fallback string) string {
	valid := func(value string) bool {
		if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.HasPrefix(value, "/\\") || strings.ContainsAny(value, "\r\n") {
			return false
		}
		parsed, err := url.ParseRequestURI(value)
		return err == nil && parsed.Host == "" && parsed.Scheme == ""
	}
	redirect := r.Form.Get("redirect")
	if redirect == "" && r.URL != nil {
		redirect = r.URL.Query().Get("redirect")
	}
	if valid(redirect) && !preferenceRedirectLoop(redirect) {
		return redirect
	}
	if referrer := r.Referer(); referrer != "" {
		parsed, err := url.Parse(referrer)
		if err == nil && parsed.IsAbs() && strings.EqualFold(parsed.Host, r.Host) {
			candidate := parsed.EscapedPath()
			if parsed.RawQuery != "" {
				candidate += "?" + parsed.RawQuery
			}
			if valid(candidate) && !preferenceRedirectLoop(candidate) {
				return candidate
			}
		}
	}
	return fallback
}

func preferenceRedirectLoop(value string) bool {
	parsed, err := url.ParseRequestURI(value)
	if err != nil {
		return true
	}
	path := parsed.Path
	return path == "/server/preferences" || path == "/server/preferences/sync" || path == "/server/preferences/sync/import" || strings.HasPrefix(path, "/server/preferences/sync/import/")
}

func preferenceControlField(key string) bool {
	switch key {
	case "csrf_token", "code", "redirect", "action", "consent_form", "consent_preferences", "consent_analytics", "ccpa_opt_out":
		return true
	default:
		return false
	}
}
