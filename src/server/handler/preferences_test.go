package handler

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casman/src/config"
	"github.com/casapps/casman/src/server/requestinfo"
	servertemplate "github.com/casapps/casman/src/server/template"
)

func TestParsePreferenceCode(t *testing.T) {
	query := "lang=en&theme=dark"
	encoded := base64.RawURLEncoding.EncodeToString([]byte(query))
	padded := base64.URLEncoding.EncodeToString([]byte("theme=dark"))
	for name, input := range map[string]string{
		"plain query": query,
		"short code":  encoded,
		"full URL":    "https://example.test/server/preferences/sync/import?" + query,
	} {
		t.Run(name, func(t *testing.T) {
			got := parsePreferenceCode(input)
			if got.Get("lang") != "en" || got.Get("theme") != "dark" {
				t.Fatalf("parsePreferenceCode(%q) = %v", input, got)
			}
		})
	}
	if got := parsePreferenceCode(padded); got.Get("theme") != "dark" {
		t.Fatalf("padded short code = %v", got)
	}
	if got := parsePreferenceCode(strings.Repeat("a", 2049)); len(got) != 0 {
		t.Fatalf("oversized code was parsed: %v", got)
	}
}

func TestCurrentPreferencesUsesConfiguredLanguageFallback(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.I18N = config.I18NConfig{DefaultLanguage: "fr", AvailableLanguages: []string{"en", "fr"}}
	request := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	request.Header.Set("Accept-Language", "de")
	if _, got := h.currentPreferences(request); got != "fr" {
		t.Fatalf("automatic language = %q, want configured default fr", got)
	}
	request = httptest.NewRequest(http.MethodGet, "/server/preferences?lang=fr-CA", nil)
	if _, got := h.currentPreferences(request); got != "fr" {
		t.Fatalf("regional explicit language = %q, want fr", got)
	}
	request = httptest.NewRequest(http.MethodGet, "/server/preferences?lang=de", nil)
	if _, got := h.currentPreferences(request); got != "en" {
		t.Fatalf("unavailable explicit language = %q, want en", got)
	}
}

func TestLanguageQueryPersistsOnlyConfiguredConsentedLanguage(t *testing.T) {
	for _, test := range []struct {
		name          string
		available     []string
		preferences   bool
		privacySignal string
		query         string
		consent       bool
		wantCookie    string
	}{
		{name: "regional language persists canonical code", available: []string{"en", "fr"}, preferences: true, query: "fr-CA", consent: true, wantCookie: "fr"},
		{name: "disabled language is not persisted", available: []string{"en"}, preferences: true, query: "fr", consent: true},
		{name: "missing consent is not persisted", available: []string{"en", "fr"}, preferences: true, query: "fr"},
		{name: "disabled category is not persisted", available: []string{"en", "fr"}, query: "fr", consent: true},
		{name: "privacy signal withdraws permission", available: []string{"en", "fr"}, preferences: true, privacySignal: "sec-gpc", query: "fr", consent: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newTestHandlers(t)
			h.cfg.Server.I18N = config.I18NConfig{DefaultLanguage: "en", AvailableLanguages: test.available}
			h.cfg.Server.Privacy.Cookies.Preferences.Enabled = test.preferences
			h.cfg.Sources = map[string]string{}
			request := httptest.NewRequest(http.MethodGet, "/?lang="+test.query, nil)
			if test.consent {
				request.AddCookie(preferencesConsentCookie(true))
			}
			if test.privacySignal != "" {
				request = request.WithContext(requestinfo.WithPrivacySignal(request.Context(), test.privacySignal))
			}
			response := httptest.NewRecorder()
			h.renderTemplate(response, request, "home.html", servertemplate.HomeData{Title: "Home"}, http.StatusOK)
			got := ""
			for _, cookie := range response.Result().Cookies() {
				if cookie.Name == "lang" {
					got = cookie.Value
				}
			}
			if got != test.wantCookie {
				t.Fatalf("persisted language = %q, want %q", got, test.wantCookie)
			}
		})
	}
}

func TestPreferenceRedirectRejectsExternalTargets(t *testing.T) {
	for _, target := range []string{"//evil.example", "/\\evil.example", "https://evil.example", "/safe\r\nLocation: https://evil.example"} {
		r := httptest.NewRequest("POST", "/server/preferences", nil)
		r.Form = url.Values{"redirect": {target}}
		if got := preferenceRedirect(r, "/"); got != "/" {
			t.Errorf("preferenceRedirect accepted %q as %q", target, got)
		}
	}
}

func TestAnnouncementBannersHonorWindowCookieAndPreferencesPage(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Web.Announcements.Enabled = true
	h.cfg.Web.Announcements.Messages = []config.WebAnnouncementConfig{
		{ID: "active", Type: "warning", Title: "Notice", Message: "Maintenance", Dismissible: true},
		{ID: "expired", Type: "info", Message: "Old", End: time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)},
	}
	r := httptest.NewRequest(http.MethodGet, "/browse?query=sh", nil)
	r.Header.Set("X-CSRF-Token", "csrf")
	banners := activeAnnouncementBanners(r, h.ConfigSnapshot())
	if len(banners) != 1 || banners[0].Role != "alert" || banners[0].ReturnTo != "/browse?query=sh" || !banners[0].ShowDismiss || banners[0].CSRFToken != "csrf" {
		t.Fatalf("active banners = %#v", banners)
	}
	r = httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	if got := activeAnnouncementBanners(r, h.ConfigSnapshot()); len(got) != 1 || got[0].ShowDismiss {
		t.Fatalf("preferences banners = %#v", got)
	}
	r = httptest.NewRequest(http.MethodGet, "/browse", nil)
	r.AddCookie(&http.Cookie{Name: announcementCookie, Value: "active"})
	if got := activeAnnouncementBanners(r, h.ConfigSnapshot()); len(got) != 0 {
		t.Fatalf("dismissed banners = %#v", got)
	}
}

func TestDismissAnnouncementAppendsCookieAndRejectsUnsafeReturn(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Web.Announcements.Messages = []config.WebAnnouncementConfig{{ID: "notice"}}
	form := url.Values{"id": {"notice"}, "return_to": {"//evil.example"}}
	r := httptest.NewRequest(http.MethodPost, "/server/announcements/dismiss", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: announcementCookie, Value: "old,notice"})
	w := httptest.NewRecorder()
	h.DismissAnnouncement(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("dismiss response = (%d, %q)", w.Code, w.Header().Get("Location"))
	}
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == announcementCookie && cookie.Value == "old,notice" && !cookie.HttpOnly && cookie.SameSite == http.SameSiteLaxMode {
			return
		}
	}
	t.Fatalf("dismissal cookie missing or malformed: %#v", w.Result().Cookies())
}

func TestDismissAnnouncementErrorsUseRequestLanguage(t *testing.T) {
	h := newTestHandlers(t)
	for _, test := range []struct {
		name string
		body string
		want string
	}{
		{name: "invalid form", body: "id=%zz", want: "Formulario de anuncio no válido."},
		{name: "unknown id", body: "id=missing", want: "Anuncio desconocido."},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/server/announcements/dismiss", strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.Header.Set("Accept-Language", "es")
			response := httptest.NewRecorder()
			h.DismissAnnouncement(response, request)
			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), test.want) {
				t.Fatalf("announcement error = (%d, %q), want %q", response.Code, response.Body.String(), test.want)
			}
		})
	}
}

func TestConsentAuditIPUsesTorCircuitOrSentinel(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/server/preferences/consent", nil)
	request.RemoteAddr = "127.0.0.1:9050"
	request = request.WithContext(requestinfo.WithTorRequest(request.Context()))
	if got := consentAuditIP(request); got != "tor" {
		t.Fatalf("Tor consent audit IP without circuit export = %q, want tor", got)
	}
	request = request.WithContext(requestinfo.WithTorCircuitID(request.Context(), "tor:42"))
	if got := consentAuditIP(request); got != "tor:42" {
		t.Fatalf("Tor consent audit IP with circuit export = %q, want tor:42", got)
	}
}

func TestInvalidConsentChoiceUsesResolvedLanguage(t *testing.T) {
	h := newTestHandlers(t)
	request := httptest.NewRequest(http.MethodPost, "/server/preferences/consent", strings.NewReader("choice=invalid"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept-Language", "es")
	response := httptest.NewRecorder()
	h.Consent(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "Opción de consentimiento no válida") {
		t.Fatalf("invalid consent response = (%d, %q)", response.Code, response.Body.String())
	}
}

func TestPreferenceRedirectFallsBackFromPreferenceRoutes(t *testing.T) {
	r := httptest.NewRequest("POST", "/server/preferences/sync", nil)
	r.Form = url.Values{"redirect": {"/server/preferences/sync"}}
	if got := preferenceRedirect(r, "/server/preferences/sync"); got != "/server/preferences/sync" {
		t.Fatalf("redirect loop fallback = %q", got)
	}
	r.Form.Set("redirect", "/server/preferences/tokens")
	if got := preferenceRedirect(r, "/server/preferences/sync"); got != "/server/preferences/tokens" {
		t.Fatalf("token page redirect = %q", got)
	}
}

func TestApplyPreferenceValues(t *testing.T) {
	h := &Handlers{}
	r := httptest.NewRequest("POST", "/api/v1/server/preferences", nil)
	r.AddCookie(preferencesConsentCookie(true))
	w := httptest.NewRecorder()
	values := url.Values{"theme": {"light"}, "lang": {"en"}, "cookie_consent": {"forged"}, "csrf_token": {"ignored-control"}}
	result := h.applyPreferenceValues(w, r, values, true)
	if result.Theme != "light" || result.Lang != "en" {
		t.Fatalf("effective preferences = theme %q lang %q", result.Theme, result.Lang)
	}
	if len(result.Applied) != 2 || result.Applied[0] != "lang" || result.Applied[1] != "theme" {
		t.Fatalf("applied = %v", result.Applied)
	}
	if len(result.Ignored) != 1 || result.Ignored[0] != "cookie_consent" {
		t.Fatalf("ignored = %v", result.Ignored)
	}
}

func TestPreferenceMutationsRequireConsent(t *testing.T) {
	h := &Handlers{}
	apiRequest := httptest.NewRequest("POST", "/api/v1/server/preferences", strings.NewReader(`{"theme":"light"}`))
	apiRequest.Header.Set("Content-Type", "application/json")
	apiResponse := httptest.NewRecorder()
	h.APIPreferences(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || len(apiResponse.Result().Cookies()) != 0 || !strings.Contains(apiResponse.Body.String(), `"consent_required": true`) {
		t.Fatalf("unconsented API mutation = %d, cookies=%v, body=%s", apiResponse.Code, apiResponse.Result().Cookies(), apiResponse.Body.String())
	}

	form := url.Values{"theme": {"light"}, "consent_form": {"1"}, "consent_preferences": {"off"}}
	webRequest := httptest.NewRequest("POST", "/server/preferences", strings.NewReader(form.Encode()))
	webRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	webResponse := httptest.NewRecorder()
	h.Preferences(webResponse, webRequest)
	if webResponse.Code != http.StatusSeeOther || !strings.Contains(webResponse.Header().Get("Location"), "consent_required=1") {
		t.Fatalf("unconsented web mutation redirect = %d %q", webResponse.Code, webResponse.Header().Get("Location"))
	}
	if got := webResponse.Header().Get("Clear-Site-Data"); got != `"cache", "storage"` {
		t.Errorf("consent decline Clear-Site-Data = %q", got)
	}
	for _, cookie := range webResponse.Result().Cookies() {
		if cookie.Name == "theme" {
			t.Fatal("unconsented web mutation wrote a theme cookie")
		}
	}

	accepted := url.Values{"theme": {"light"}, "consent_form": {"1"}, "consent_preferences": {"on"}}
	acceptedRequest := httptest.NewRequest("POST", "/server/preferences", strings.NewReader(accepted.Encode()))
	acceptedRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	acceptedResponse := httptest.NewRecorder()
	h.Preferences(acceptedResponse, acceptedRequest)
	var themeWritten bool
	for _, cookie := range acceptedResponse.Result().Cookies() {
		if cookie.Name == "theme" && cookie.Value == "light" {
			themeWritten = true
		}
	}
	if !themeWritten {
		t.Fatal("explicit preference consent did not allow the selected theme")
	}
}

func TestConsentWithdrawalClearsSiteDataWithoutCookies(t *testing.T) {
	h := &Handlers{}
	form := url.Values{"consent_form": {"1"}, "consent_preferences": {"off"}, "consent_analytics": {"off"}}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	value, _ := json.Marshal(map[string]interface{}{"essential": true, "preferences": true, "analytics": true, "timestamp": time.Now().Unix()})
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(value))})
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	request.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	request.AddCookie(&http.Cookie{Name: "casman_pref_density", Value: "compact"})
	request.AddCookie(&http.Cookie{Name: OwnerTokenCookieName, Value: "owner-credential"})
	response := httptest.NewRecorder()
	h.Preferences(response, request)
	if got := response.Header().Get("Clear-Site-Data"); got != `"cache", "storage"` {
		t.Fatalf("consent withdrawal Clear-Site-Data = %q", got)
	}
	if strings.Contains(response.Header().Get("Clear-Site-Data"), `"cookies"`) {
		t.Errorf("Clear-Site-Data must preserve cookies: %q", response.Header().Get("Clear-Site-Data"))
	}
	cleared := map[string]bool{}
	for _, cookie := range response.Result().Cookies() {
		if cookie.MaxAge < 0 {
			cleared[cookie.Name] = true
		}
	}
	for _, name := range []string{"theme", "lang", "casman_pref_density"} {
		if !cleared[name] {
			t.Errorf("withdrawal did not expire preference cookie %q: %v", name, cleared)
		}
	}
	if cleared[OwnerTokenCookieName] {
		t.Fatal("consent withdrawal expired owner credential cookie")
	}
}

func TestConsentBannerAndServerChoiceFlow(t *testing.T) {
	h := newTestHandlers(t)
	firstVisit := httptest.NewRecorder()
	h.Home(firstVisit, httptest.NewRequest(http.MethodGet, "/", nil))
	for _, expected := range []string{`id="cookie-consent"`, `action="/server/consent"`, `value="decline"`, `value="accept"`} {
		if !strings.Contains(firstVisit.Body.String(), expected) {
			t.Errorf("first visit banner missing %q", expected)
		}
	}
	preferences := httptest.NewRecorder()
	h.Preferences(preferences, httptest.NewRequest(http.MethodGet, "/server/preferences", nil))
	if strings.Contains(preferences.Body.String(), `id="cookie-consent"`) {
		t.Fatal("preferences page rendered a duplicate consent banner")
	}

	form := url.Values{"choice": {"accept"}}
	request := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Referer", "https://example.com/browse")
	response := httptest.NewRecorder()
	h.Consent(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/browse" {
		t.Fatalf("consent response = %d location %q", response.Code, response.Header().Get("Location"))
	}
	var found bool
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name != "cookie_consent" {
			continue
		}
		found = true
		value, err := url.PathUnescape(cookie.Value)
		var state consentState
		if err != nil || json.Unmarshal([]byte(value), &state) != nil || !state.Essential || !state.Preferences || !state.Analytics || state.Timestamp <= 0 {
			t.Fatalf("invalid accepted consent cookie %q (%v)", cookie.Value, err)
		}
	}
	if !found {
		t.Fatal("server did not set cookie_consent")
	}

	declined := httptest.NewRecorder()
	returningVisitor := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, cookie := range response.Result().Cookies() {
		returningVisitor.AddCookie(cookie)
	}
	h.Home(declined, returningVisitor)
	if strings.Contains(declined.Body.String(), `id="cookie-consent"`) {
		t.Fatal("valid server-written consent did not suppress the banner")
	}
}

func TestPageSEOExposesConfiguredConsentDialogState(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.Privacy.Consent.ShowPreferences = true
	h.cfg.Server.Privacy.Cookies.Essential.Description = "Required for security."
	h.cfg.Server.Privacy.Cookies.Preferences.Description = "Remember display choices."
	h.cfg.Server.Privacy.Cookies.Analytics.Description = "Measure service use."
	request := httptest.NewRequest(http.MethodGet, "/browse", nil)
	request.Header.Set("X-CSRF-Token", "csrf-token")
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1}`)})
	data := h.pageSEO(request, "Browse")
	if !data.ConsentPreferencesOffered || !data.ConsentPreferences || !data.ConsentAnalyticsOffered || data.ConsentAnalytics {
		t.Fatalf("consent offered/current values = (%t, %t, %t, %t)", data.ConsentPreferencesOffered, data.ConsentPreferences, data.ConsentAnalyticsOffered, data.ConsentAnalytics)
	}
	if data.ConsentCSRFToken != "csrf-token" || data.ConsentEssentialDescription != "Required for security." || data.ConsentPreferencesDescription != "Remember display choices." || data.ConsentAnalyticsDescription != "Measure service use." {
		t.Fatalf("consent dialog metadata = %#v", data)
	}
}

func TestConsentSaveAppliesGranularPrivacyPageChoices(t *testing.T) {
	h := newTestHandlers(t)
	form := url.Values{"choice": {"save"}, "consent_preferences": {"on"}}
	request := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.Consent(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("save response = %d, want %d: %s", response.Code, http.StatusSeeOther, response.Body.String())
	}
	var state consentState
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name != "cookie_consent" {
			continue
		}
		value, err := url.PathUnescape(cookie.Value)
		if err != nil || json.Unmarshal([]byte(value), &state) != nil {
			t.Fatalf("invalid saved consent cookie %q (%v)", cookie.Value, err)
		}
	}
	if !state.Essential || !state.Preferences || state.Analytics || state.Timestamp <= 0 {
		t.Fatalf("saved consent = %+v, want essential+preferences only", state)
	}

	withdrawal := url.Values{"choice": {"save"}}
	withdrawRequest := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(withdrawal.Encode()))
	withdrawRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range response.Result().Cookies() {
		withdrawRequest.AddCookie(cookie)
	}
	withdrawResponse := httptest.NewRecorder()
	h.Consent(withdrawResponse, withdrawRequest)
	if withdrawResponse.Code != http.StatusSeeOther || withdrawResponse.Header().Get("Clear-Site-Data") == "" {
		t.Fatalf("withdrawal response = %d, Clear-Site-Data=%q", withdrawResponse.Code, withdrawResponse.Header().Get("Clear-Site-Data"))
	}
	for _, cookie := range withdrawResponse.Result().Cookies() {
		if cookie.Name != "cookie_consent" {
			continue
		}
		value, err := url.PathUnescape(cookie.Value)
		if err != nil || json.Unmarshal([]byte(value), &state) != nil {
			t.Fatalf("invalid withdrawn consent cookie %q (%v)", cookie.Value, err)
		}
	}
	if !state.Essential || state.Preferences || state.Analytics {
		t.Fatalf("withdrawn consent = %+v, want essential only", state)
	}
}

func TestInvalidConsentCookieDoesNotSuppressBanner(t *testing.T) {
	h := newTestHandlers(t)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: "not-json"})
	response := httptest.NewRecorder()
	h.Home(response, request)
	if !strings.Contains(response.Body.String(), `id="cookie-consent"`) {
		t.Fatal("invalid consent cookie suppressed the banner")
	}
}

func TestPrivacySignalSuppressesOptionalPreferenceCookiesAndShowsNotice(t *testing.T) {
	h := &Handlers{cfg: &config.Config{Server: config.ServerConfig{FQDN: "man.example.test"}}}
	var err error
	h.tmpl, err = servertemplate.New()
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"theme": {"light"}, "consent_form": {"1"}, "consent_preferences": {"on"}, "consent_analytics": {"on"}}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = request.WithContext(requestinfo.WithPrivacySignal(request.Context(), "sec-gpc"))
	response := httptest.NewRecorder()
	h.Preferences(response, request)
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "theme" {
			t.Fatal("GPC request stored a non-essential theme cookie")
		}
		if cookie.Name == "cookie_consent" {
			value, _ := url.PathUnescape(cookie.Value)
			var consent struct {
				Preferences bool `json:"preferences"`
				Analytics   bool `json:"analytics"`
			}
			if err := json.Unmarshal([]byte(value), &consent); err != nil || consent.Preferences || consent.Analytics {
				t.Fatalf("GPC request stored optional consent: %q (%v)", value, err)
			}
		}
	}

	pageRequest := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	pageRequest.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	pageRequest = pageRequest.WithContext(requestinfo.WithPrivacySignal(pageRequest.Context(), "sec-gpc"))
	if theme, _ := h.currentPreferences(pageRequest); theme != "dark" {
		t.Errorf("GPC current theme = %q, want default dark theme", theme)
	}
	page := httptest.NewRecorder()
	h.Preferences(page, pageRequest)
	if !strings.Contains(page.Body.String(), "Global Privacy Control was received") {
		t.Errorf("preferences page omitted the GPC notice: %s", page.Body.String())
	}
}

func preferencesConsentCookie(allowed bool) *http.Cookie {
	value, _ := json.Marshal(map[string]interface{}{"essential": true, "preferences": allowed, "analytics": false, "timestamp": time.Now().Unix()})
	return &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(value))}
}

func TestPreferencesResetPreservesCredentials(t *testing.T) {
	h := &Handlers{}
	r := httptest.NewRequest("POST", "/server/preferences", strings.NewReader("action=reset"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "session", Value: "credential"})
	r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "credential"})
	r.AddCookie(&http.Cookie{Name: OwnerTokenCookieName, Value: "credential"})
	r.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	r.AddCookie(preferencesConsentCookie(true))
	r.AddCookie(&http.Cookie{Name: "ccpa_opt_out", Value: "true"})
	r.AddCookie(&http.Cookie{Name: "casman_build", Value: "old"})
	r.AddCookie(&http.Cookie{Name: announcementCookie, Value: "dismissed"})
	r.AddCookie(&http.Cookie{Name: "casman_pref_density", Value: "compact"})
	w := httptest.NewRecorder()
	h.Preferences(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("reset status/header = %d/%q", w.Code, w.Header().Get("Clear-Site-Data"))
	}
	cleared := map[string]bool{}
	for _, cookie := range w.Result().Cookies() {
		if cookie.MaxAge < 0 {
			cleared[cookie.Name] = true
		}
	}
	if !cleared["theme"] || !cleared["cookie_consent"] || !cleared["ccpa_opt_out"] || !cleared["casman_build"] || !cleared[announcementCookie] || !cleared["casman_pref_density"] {
		t.Fatalf("reset did not clear preferences: %v", cleared)
	}
	for _, cookie := range w.Result().Cookies() {
		if cleared[cookie.Name] && (!cookie.HttpOnly || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode) {
			t.Errorf("reset cookie %q attributes = %#v, want rule 8 path, HttpOnly and SameSite", cookie.Name, cookie)
		}
	}
	if cleared["session"] || cleared["csrf_token"] || cleared[OwnerTokenCookieName] {
		t.Fatalf("reset cleared credentials: %v", cleared)
	}
}

func TestPreferenceCookieAttributesUseResolvedRequestScheme(t *testing.T) {
	proxied := httptest.NewRequest(http.MethodPost, "http://example.test/server/preferences", nil)
	proxied = proxied.WithContext(requestinfo.WithTrustedProxy(proxied.Context(), true))
	proxied.Header.Set("X-Forwarded-Proto", "https")
	secure := preferenceCookie(proxied, "theme", "dark")
	if !secure.HttpOnly || !secure.Secure || secure.Path != "/" || secure.MaxAge != preferenceCookieAge || secure.SameSite != http.SameSiteLaxMode {
		t.Fatalf("secure preference cookie attributes = %#v", secure)
	}

	untrusted := httptest.NewRequest(http.MethodPost, "http://example.test/server/preferences", nil)
	untrusted = untrusted.WithContext(requestinfo.WithTrustedProxy(untrusted.Context(), false))
	untrusted.Header.Set("X-Forwarded-Proto", "https")
	if cookie := preferenceCookie(untrusted, "theme", "dark"); cookie.Secure {
		t.Fatalf("untrusted forwarded scheme made cookie Secure: %#v", cookie)
	}
}

func TestPreferencesSaveWritesConsentAndTheme(t *testing.T) {
	h := &Handlers{}
	form := url.Values{"theme": {"light"}, "consent_form": {"1"}, "consent_preferences": {"on"}}
	r := httptest.NewRequest("POST", "/server/preferences", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Preferences(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("save status = %d, want 303", w.Code)
	}
	cookies := map[string]*http.Cookie{}
	for _, cookie := range w.Result().Cookies() {
		cookies[cookie.Name] = cookie
	}
	if cookies["theme"] == nil || cookies["theme"].Value != "light" {
		t.Fatalf("theme cookie = %#v", cookies["theme"])
	}
	var consent struct {
		Essential   bool  `json:"essential"`
		Preferences bool  `json:"preferences"`
		Analytics   bool  `json:"analytics"`
		Timestamp   int64 `json:"timestamp"`
	}
	consentValue := ""
	if cookies["cookie_consent"] != nil {
		consentValue, _ = url.PathUnescape(cookies["cookie_consent"].Value)
	}
	if cookies["cookie_consent"] == nil || json.Unmarshal([]byte(consentValue), &consent) != nil {
		t.Fatalf("consent cookie = %#v", cookies["cookie_consent"])
	}
	if !consent.Essential || !consent.Preferences || consent.Analytics || consent.Timestamp <= 0 {
		t.Fatalf("consent state = %+v", consent)
	}
}

func TestPreferencesSyncPageRendersExportAndImport(t *testing.T) {
	h := &Handlers{cfg: &config.Config{Server: config.ServerConfig{FQDN: "man.example.test"}}, version: "1.0.0"}
	var err error
	h.tmpl, err = servertemplate.New()
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/server/preferences/sync", nil)
	w := httptest.NewRecorder()
	h.PreferencesSync(w, r)
	body := w.Body.String()
	for _, expected := range []string{"Export link", "Export code", "name=\"code\"", "name=\"csrf_token\"", ">Import</button>"} {
		if !strings.Contains(body, expected) {
			t.Errorf("sync page missing %q", expected)
		}
	}
	formStart := strings.Index(body, `<form method="POST" action="/server/preferences/sync">`)
	if formStart < 0 {
		t.Fatal("sync import form not found")
	}
	formEnd := strings.Index(body[formStart:], "</form>")
	if formEnd < 0 {
		t.Fatal("sync import form is not closed")
	}
	if count := strings.Count(body[formStart:formStart+formEnd], "<button"); count != 1 {
		t.Errorf("sync import form has %d buttons, want only Import", count)
	}
	textRequest := httptest.NewRequest("GET", "/server/preferences/sync", nil)
	textRequest.Header.Set("Accept", "text/plain")
	textRequest.Header.Set("Accept-Language", "es")
	textResponse := httptest.NewRecorder()
	h.PreferencesSync(textResponse, textRequest)
	if !strings.Contains(textResponse.Body.String(), "URL: ") || !strings.Contains(textResponse.Body.String(), "Código: ") || strings.Contains(textResponse.Body.String(), "Code: ") {
		t.Fatalf("localized preference export = %q", textResponse.Body.String())
	}
}

func TestAPIPreferencesAcceptsJSON(t *testing.T) {
	h := &Handlers{}
	r := httptest.NewRequest("POST", "/api/v1/server/preferences", strings.NewReader(`{"theme":"light","lang":"en"}`))
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(preferencesConsentCookie(true))
	w := httptest.NewRecorder()
	h.APIPreferences(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("API save status = %d, body=%s", w.Code, w.Body.String())
	}
	cookies := map[string]string{}
	for _, cookie := range w.Result().Cookies() {
		cookies[cookie.Name] = cookie.Value
	}
	if cookies["theme"] != "light" || cookies["lang"] != "en" {
		t.Fatalf("API save cookies = %v", cookies)
	}
}

func TestAPIPreferencesReportsNonStringJSONValueAsIgnored(t *testing.T) {
	h := &Handlers{}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(`{"theme":"light","lang":true}`))
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(preferencesConsentCookie(true))
	w := httptest.NewRecorder()
	h.APIPreferences(w, r)
	var response struct {
		Data preferenceResult `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || len(response.Data.Applied) != 1 || response.Data.Applied[0] != "theme" || len(response.Data.Ignored) != 1 || response.Data.Ignored[0] != "lang" {
		t.Fatalf("non-string JSON preference result = status %d, %+v", w.Code, response.Data)
	}
}

func TestAPIImportDirectParametersOverrideCode(t *testing.T) {
	h := &Handlers{}
	code := base64.RawURLEncoding.EncodeToString([]byte("lang=en&theme=dark&casman_pref_sort=relevance"))
	r := httptest.NewRequest("GET", "/api/v1/server/preferences/sync/import?code="+url.QueryEscape(code)+"&theme=light&casman_pref_sort=name&unknown=ignored", nil)
	r.AddCookie(preferencesConsentCookie(true))
	w := httptest.NewRecorder()
	h.PreferencesSyncImport(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("API import status = %d, body=%s", w.Code, w.Body.String())
	}
	var body struct {
		Data preferenceResult `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Data.Theme != "light" || body.Data.Lang != "en" {
		t.Fatalf("imported state = theme %q lang %q", body.Data.Theme, body.Data.Lang)
	}
	if body.Data.Prefs["sort"] != "name" {
		t.Fatalf("imported preferences = %v, want direct sort value", body.Data.Prefs)
	}
	if len(body.Data.Applied) != 3 || body.Data.Applied[0] != "casman_pref_sort" || body.Data.Applied[1] != "lang" || body.Data.Applied[2] != "theme" {
		t.Fatalf("applied fields = %v", body.Data.Applied)
	}
	if len(body.Data.Ignored) != 1 || body.Data.Ignored[0] != "unknown" {
		t.Fatalf("ignored fields = %v, want unknown", body.Data.Ignored)
	}
}

func TestPreferenceImportRoundTripsDynamicCookies(t *testing.T) {
	h := &Handlers{}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?casman_pref_density=compact", nil)
	r.AddCookie(preferencesConsentCookie(true))
	r.AddCookie(&http.Cookie{Name: "casman_pref_sort", Value: "name"})
	w := httptest.NewRecorder()
	h.PreferencesSyncImport(w, r)
	var imported struct {
		Data preferenceResult `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &imported); err != nil {
		t.Fatal(err)
	}
	if imported.Data.Prefs["sort"] != "name" || imported.Data.Prefs["density"] != "compact" {
		t.Fatalf("imported preferences = %v", imported.Data.Prefs)
	}
	if len(imported.Data.Applied) != 1 || imported.Data.Applied[0] != "casman_pref_density" {
		t.Fatalf("applied = %v, want only imported density cookie", imported.Data.Applied)
	}
	if len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].Name != "casman_pref_density" {
		t.Fatalf("import cookies = %v, want one additive preference cookie", w.Result().Cookies())
	}

	r.AddCookie(&http.Cookie{Name: "casman_pref_density", Value: "compact"})
	exported := h.preferenceExport(r)
	parsed, err := url.Parse(exported.URL)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	if query.Get("casman_pref_sort") != "name" || query.Get("casman_pref_density") != "compact" {
		t.Fatalf("export query = %v", query)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(exported.Code)
	if err != nil {
		t.Fatal(err)
	}
	if string(decoded) != query.Encode() {
		t.Fatalf("export code query = %q, want canonical URL query %q", decoded, query.Encode())
	}
}

func TestPreferenceImportRejectsInvalidDynamicKeysAndValues(t *testing.T) {
	h := &Handlers{}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?casman_pref_bad.key=unsafe&casman_pref_sort=has+space", nil)
	r.AddCookie(preferencesConsentCookie(true))
	w := httptest.NewRecorder()
	h.PreferencesSyncImport(w, r)
	var response struct {
		Data preferenceResult `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Data.Applied) != 0 || len(w.Result().Cookies()) != 0 {
		t.Fatalf("invalid values were applied: applied=%v cookies=%v", response.Data.Applied, w.Result().Cookies())
	}
	if len(response.Data.Ignored) != 2 || response.Data.Ignored[0] != "casman_pref_bad.key" || response.Data.Ignored[1] != "casman_pref_sort" {
		t.Fatalf("ignored = %v, want invalid key and value", response.Data.Ignored)
	}
}

func TestAPIPreferencesReturnsDynamicCookies(t *testing.T) {
	h := &Handlers{}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences", nil)
	r.AddCookie(&http.Cookie{Name: "casman_pref_sort", Value: "section"})
	r.AddCookie(&http.Cookie{Name: "casman_pref_invalid", Value: "two words"})
	w := httptest.NewRecorder()
	h.APIPreferences(w, r)
	var response struct {
		Data preferenceResult `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Data.Prefs["sort"] != "section" || len(response.Data.Prefs) != 1 {
		t.Fatalf("API preferences = %v, want only valid preference cookies", response.Data.Prefs)
	}

	optedOut := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences", nil)
	optedOut.AddCookie(&http.Cookie{Name: "casman_pref_sort", Value: "section"})
	optedOut = optedOut.WithContext(requestinfo.WithPrivacySignal(optedOut.Context(), "sec-gpc"))
	optedOutResponse := httptest.NewRecorder()
	h.APIPreferences(optedOutResponse, optedOut)
	response = struct {
		Data preferenceResult `json:"data"`
	}{}
	if err := json.Unmarshal(optedOutResponse.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Data.Prefs) != 0 {
		t.Fatalf("privacy opt-out API preferences = %v, want no optional cookies", response.Data.Prefs)
	}
}
