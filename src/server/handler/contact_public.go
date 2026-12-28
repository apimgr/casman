package handler

import (
	"crypto/sha1"
	"encoding/base32"
	"io"
	"log"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/requestinfo"
	"github.com/apimgr/casman/src/server/securityreport"
	"github.com/apimgr/casman/src/server/template"
	"github.com/go-chi/chi/v5"
)

func (h *Handlers) ContactAPI(w http.ResponseWriter, r *http.Request) {
	if h.contact == nil || !h.contact.config.Enabled {
		h.apiError(w, r, http.StatusNotFound, "NOT_FOUND")
		return
	}
	h.Contact(w, r)
}

// APIDPO returns the public Data Protection Officer contact and request-specific privacy URL.
func (h *Handlers) APIDPO(w http.ResponseWriter, r *http.Request) {
	var name, email string
	if cfg := h.ConfigSnapshot(); cfg != nil {
		name, email = cfg.Server.Contact.PublicDPOContact()
	}
	var privacyURL *string
	if resolved := h.BuildURL(r, "/server/privacy"); resolved != "" {
		privacyURL = &resolved
	}
	h.jsonResponse(w, model.DPOContactResponse{Name: name, Email: email, PrivacyURL: privacyURL}, http.StatusOK)
}

// SecurityOverview renders request-specific security disclosure contacts.
func (h *Handlers) SecurityOverview(w http.ResponseWriter, r *http.Request) {
	if h.contact == nil {
		h.ServerPage(w, r)
		return
	}
	e := h.contact
	if err := e.refreshProjectPGP(); err != nil {
		log.Printf("WARN: refresh project OpenPGP key for security page: %v", err)
	}
	projectPGP, _ := e.projectPGPSnapshot()
	base := strings.TrimSuffix(h.BuildURL(r, "/"), "/")
	language := h.LanguageForRequest(r)
	data, _ := template.ServerPageContentForRequest(r, "security", h.version, base, h.BuildURL(r, "/api/v1"), language, h.ConfigSnapshot())
	links := make([]template.ServerPageLink, 0, 5)
	if e.webSecurity.ReportURL != "" {
		links = append(links, template.ServerPageLink{Label: i18n.Translate(language, "pages.security.github_reporting"), URL: e.webSecurity.ReportURL})
	}
	if e.config.Enabled {
		links = append(links, template.ServerPageLink{Label: i18n.Translate(language, "pages.security.instance_reporting"), URL: e.securityURL(h, r)})
	}
	links = append(links, template.ServerPageLink{Label: i18n.Translate(language, "pages.security.policy_link"), URL: h.BuildURL(r, "/server/security/policy")}, template.ServerPageLink{Label: i18n.Translate(language, "server_ui.security_ack_title"), URL: h.BuildURL(r, "/server/security/thanks")})
	if projectPGP != nil {
		links = append(links, template.ServerPageLink{Label: i18n.Translate(language, "pages.security.pgp_key_link"), URL: h.BuildURL(r, "/.well-known/pgp-key.asc")})
	}
	data.Sections = []template.ServerPageSection{{Heading: i18n.Translate(language, "pages.security.overview_heading"), Body: i18n.TranslateFormat(language, "pages.security.overview_body", map[string]string{"expires": securityExpiry(e, time.Now())}), Links: links}}
	if e.contacts.Security.Email != "" && !isAnonymousRequest(r) {
		data.Sections[0].Links = append(data.Sections[0].Links, template.ServerPageLink{Label: i18n.Translate(language, "pages.security.email_link"), URL: "mailto:" + e.contacts.Security.Email})
	}
	if e.config.Enabled {
		data.Sections = append(data.Sections, template.ServerPageSection{Heading: i18n.Translate(language, "pages.security.other_reports_heading"), Body: i18n.Translate(language, "pages.security.other_reports_body"), Links: []template.ServerPageLink{{Label: i18n.Translate(language, "pages.security.other_reports_link"), URL: h.BuildURL(r, "/server/contact")}}})
	}
	if wantsResponseFormat(r, "json") {
		channels := make([]map[string]string, 0, 3)
		if e.webSecurity.ReportURL != "" {
			channels = append(channels, map[string]string{"type": "github", "value": e.webSecurity.ReportURL})
		}
		if e.config.Enabled {
			channels = append(channels, map[string]string{"type": "contact_form", "value": e.securityURL(h, r)})
		}
		securityEmail := e.contacts.Security.Email
		if isAnonymousRequest(r) {
			securityEmail = ""
			if isTorRequest(r) && h.ConfigSnapshot().Server.Tor != nil {
				securityEmail = h.ConfigSnapshot().Server.Tor.ContactEmail
			}
		}
		if securityEmail != "" {
			channels = append(channels, map[string]string{"type": "email", "value": "mailto:" + securityEmail})
		}
		var reportURL interface{}
		if e.config.Enabled {
			reportURL = h.BuildURL(r, "/server/contact")
		}
		data := map[string]interface{}{
			"contacts": channels, "expires": securityExpiry(e, time.Now()),
			"pgp":        pgpOverview(h, r, e),
			"policy_url": h.BuildURL(r, "/server/security/policy"), "thanks_url": h.BuildURL(r, "/server/security/thanks"),
		}
		if reportURL != nil {
			data["report_url"] = reportURL
		}
		h.jsonResponse(w, map[string]interface{}{"ok": true, "data": data}, http.StatusOK)
		return
	}
	if wantsResponseFormat(r, "text") {
		h.textResponse(w, serverPageText(data, language), http.StatusOK)
		return
	}
	h.renderTemplate(w, r, "server_page.html", data, http.StatusOK)
}

// APISecurityOverview returns the same live disclosure contacts as JSON.
func (h *Handlers) APISecurityOverview(w http.ResponseWriter, r *http.Request) {
	if h.contact == nil {
		h.APIServerPage(w, r)
		return
	}
	r.Header.Set("Accept", "application/json")
	h.SecurityOverview(w, r)
}

func (h *Handlers) SecurityText(w http.ResponseWriter, r *http.Request) {
	if h.contact == nil {
		h.SecurityTxt(w, r)
		return
	}
	e := h.contact
	if err := e.refreshProjectPGP(); err != nil {
		log.Printf("WARN: refresh project OpenPGP key for security.txt: %v", err)
	}
	projectPGP, _ := e.projectPGPSnapshot()
	lines := make([]string, 0, 6)
	if e.webSecurity.ReportURL != "" {
		lines = append(lines, "Contact: "+e.webSecurity.ReportURL)
	}
	if e.config.Enabled {
		lines = append(lines, "Contact: "+e.securityURL(h, r))
	}
	securityEmail := e.contacts.Security.Email
	if isAnonymousRequest(r) {
		securityEmail = ""
		if isTorRequest(r) && h.ConfigSnapshot().Server.Tor != nil {
			securityEmail = h.ConfigSnapshot().Server.Tor.ContactEmail
		}
	}
	if securityEmail != "" {
		lines = append(lines, "Contact: mailto:"+securityEmail)
	}
	expires := securityExpiry(e, time.Now())
	lines = append(lines, "Expires: "+expires, "Policy: "+h.BuildURL(r, "/server/security/policy"), "Canonical: "+h.BuildURL(r, "/.well-known/security.txt"))
	if projectPGP != nil {
		lines = append(lines, "Encryption: "+h.BuildURL(r, "/.well-known/pgp-key.asc"))
	}
	if preferredLanguages := securityPreferredLanguages(h, r); preferredLanguages != "" {
		lines = append(lines, preferredLanguages)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if isAnonymousRequest(r) {
		w.Header().Set("Cache-Control", "no-store")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=300")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, strings.Join(lines, "\n")+"\n")
}

func securityPreferredLanguages(h *Handlers, r *http.Request) string {
	if isAnonymousRequest(r) {
		return ""
	}
	cfg := h.ConfigSnapshot()
	if cfg == nil {
		return ""
	}
	locales := i18n.LanguagesFor(cfg.Server.I18N.AvailableLanguages)
	if len(locales) < 2 {
		return ""
	}
	available := make(map[string]bool, len(locales))
	for _, locale := range locales {
		available[locale.Code] = true
	}
	preferred := make([]string, 0, len(locales))
	defaultLanguage := strings.ToLower(strings.TrimSpace(cfg.Server.I18N.DefaultLanguage))
	if available[defaultLanguage] {
		preferred = append(preferred, defaultLanguage)
	}
	for _, locale := range locales {
		if locale.Code != defaultLanguage {
			preferred = append(preferred, locale.Code)
		}
	}
	if len(preferred) < 2 {
		return ""
	}
	return "Preferred-Languages: " + strings.Join(preferred, ", ")
}

func pgpOverview(h *Handlers, r *http.Request, e *contactEngine) map[string]interface{} {
	projectPGP, fingerprint := e.projectPGPSnapshot()
	if projectPGP == nil {
		return map[string]interface{}{"available": false, "url": nil, "fingerprint": nil}
	}
	return map[string]interface{}{"available": true, "url": h.BuildURL(r, "/.well-known/pgp-key.asc"), "fingerprint": fingerprint}
}

// ProjectPGPKey serves the configured project public key in ASCII-armored form.
func (h *Handlers) ProjectPGPKey(w http.ResponseWriter, r *http.Request) {
	if h.contact == nil {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	if err := h.contact.refreshProjectPGP(); err != nil {
		log.Printf("WARN: refresh project OpenPGP key endpoint: %v", err)
	}
	publicKey, available := h.contact.projectPGPPublicSnapshot()
	if !available {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	w.Header().Set("Content-Type", "application/pgp-keys; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = io.WriteString(w, publicKey)
}

// ProjectPGPWebKey serves the direct-method Web Key Directory key for the
// configured security contact on the request's public host.
func (h *Handlers) ProjectPGPWebKey(w http.ResponseWriter, r *http.Request) {
	publicKey, expectedHash, ok := h.projectPGPWebKey(r)
	if !ok || chi.URLParam(r, "hash") != expectedHash {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(publicKey)
}

// ProjectPGPWebKeyPolicy serves the empty direct-method WKD policy response.
func (h *Handlers) ProjectPGPWebKeyPolicy(w http.ResponseWriter, r *http.Request) {
	_, _, ok := h.projectPGPWebKey(r)
	if !ok {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
}

func (h *Handlers) projectPGPWebKey(r *http.Request) ([]byte, string, bool) {
	if h.contact == nil {
		return nil, "", false
	}
	if err := h.contact.refreshProjectPGP(); err != nil {
		log.Printf("WARN: refresh project OpenPGP key for Web Key Directory: %v", err)
	}
	publicKey, available := h.contact.projectPGPPublicSnapshot()
	if !available {
		return nil, "", false
	}
	address, err := mail.ParseAddress(strings.TrimSpace(h.contact.contacts.Security.Email))
	if err != nil {
		return nil, "", false
	}
	local, domain, found := strings.Cut(address.Address, "@")
	if !found || local == "" || domain == "" {
		return nil, "", false
	}
	base, err := url.Parse(h.siteBaseURL(r))
	if err != nil || base.Hostname() == "" || !strings.EqualFold(strings.TrimSuffix(domain, "."), strings.TrimSuffix(base.Hostname(), ".")) {
		return nil, "", false
	}
	binaryKey, err := securityreport.PublicKeyBinary(publicKey)
	if err != nil {
		log.Printf("WARN: decode project OpenPGP key for Web Key Directory: %v", err)
		return nil, "", false
	}
	sum := sha1.Sum([]byte(strings.ToLower(local)))
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:])
	const standard = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	const zbase32 = "ybndrfg8ejkmcpqxot1uwisza345h769"
	var hash strings.Builder
	hash.Grow(len(encoded))
	for _, char := range encoded {
		index := strings.IndexRune(standard, char)
		if index < 0 {
			return nil, "", false
		}
		hash.WriteByte(zbase32[index])
	}
	return binaryKey, hash.String(), true
}

func securityExpiry(e *contactEngine, now time.Time) string {
	if configured := strings.TrimSpace(e.webSecurity.Expires); configured != "" && configured != "{1year}" {
		if parsed, err := time.Parse(time.RFC3339, configured); err == nil && parsed.After(now) {
			return parsed.UTC().Format(time.RFC3339)
		}
	}
	return now.UTC().AddDate(1, 0, 0).Format(time.RFC3339)
}

func (h *Handlers) SecurityThanks(w http.ResponseWriter, r *http.Request) {
	if h.contact == nil || h.contact.store == nil {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	rows, err := h.contact.store.Thanks()
	if err != nil {
		h.renderError(w, r, http.StatusInternalServerError, i18n.Translate(h.LanguageForRequest(r), "errors.server_error"))
		return
	}
	entries := make([]template.SecurityThanksEntry, 0, len(rows))
	apiEntries := make([]map[string]string, 0, len(rows))
	for _, row := range rows {
		entries = append(entries, template.SecurityThanksEntry{Credit: row.Credit, Severity: row.Severity, Date: row.Date})
		apiEntries = append(apiEntries, map[string]string{"credit": row.Credit, "severity": row.Severity, "date": row.Date})
	}
	if wantsResponseFormat(r, "json") {
		h.jsonResponse(w, map[string]interface{}{"ok": true, "data": map[string]interface{}{"entries": apiEntries}}, http.StatusOK)
		return
	}
	if wantsResponseFormat(r, "text") {
		var body strings.Builder
		language := h.LanguageForRequest(r)
		body.WriteString(i18n.Translate(language, "server_ui.security_ack_title"))
		for _, entry := range entries {
			body.WriteString("\n" + i18n.TranslateFormat(language, "server_ui.disclosure_line", map[string]string{"credit": entry.Credit, "severity": i18n.Translate(language, "server_ui.contact_options.severity_"+entry.Severity), "date": entry.Date}))
		}
		h.textResponse(w, body.String(), http.StatusOK)
		return
	}
	h.renderTemplate(w, r, "security_thanks.html", template.SecurityThanksData{Title: i18n.Translate(h.LanguageForRequest(r), "server_ui.security_ack_title"), Entries: entries}, http.StatusOK)
}

func (h *Handlers) APISecurityThanks(w http.ResponseWriter, r *http.Request) {
	if h.contact == nil || h.contact.store == nil {
		h.apiError(w, r, http.StatusNotFound, "NOT_FOUND")
		return
	}
	rows, err := h.contact.store.Thanks()
	if err != nil {
		h.apiError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR")
		return
	}
	entries := make([]map[string]string, 0, len(rows))
	for _, row := range rows {
		entries = append(entries, map[string]string{"credit": row.Credit, "severity": row.Severity, "date": row.Date})
	}
	h.jsonResponse(w, map[string]interface{}{"ok": true, "data": map[string]interface{}{"entries": entries}}, http.StatusOK)
}

// SecurityReportStatus consumes the one-use-per-day token from the researcher acknowledgment.
func (h *Handlers) SecurityReportStatus(w http.ResponseWriter, r *http.Request) {
	// The query token grants access to private triage metadata. Keep every
	// response for this one-shot link out of caches and referrer headers.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if h.contact == nil || h.contact.store == nil {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	trackingID, err := url.PathUnescape(strings.TrimPrefix(r.URL.Path, "/server/security/report/"))
	if err != nil || !strings.HasPrefix(trackingID, "sec_") || len(trackingID) != 20 {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	token := r.URL.Query().Get("token")
	if token == "" {
		token = requestinfo.SecurityStatusToken(r.Context())
	}
	var status securityreport.PublicStatus
	if r.Method == http.MethodHead {
		status, err = h.contact.store.CheckStatus(trackingID, token, time.Now().UTC())
	} else {
		status, err = h.contact.store.ReadStatus(trackingID, token, time.Now().UTC())
	}
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	h.renderTemplate(w, r, "security_report_status.html", template.SecurityReportStatusData{
		Title: i18n.Translate(h.LanguageForRequest(r), "server_ui.report_status_title"), TrackingID: status.TrackingID, Status: status.Status,
		Comment: status.Comment, Disclosure: status.Disclosure, UpdatedAt: status.UpdatedAt,
	}, http.StatusOK)
}

func (e *contactEngine) writeFormAPI(h *Handlers, w http.ResponseWriter, r *http.Request, securityID string) {
	security := false
	if securityID != "" {
		_, security = e.validSecurityID(securityID, time.Now())
	}
	data := map[string]interface{}{"fields": localizeContactFields(contactAPIDescriptors(security), h.LanguageForRequest(r)), "captcha": e.captchaDescriptor(r, time.Now()), "form_token": e.formToken(time.Now()), "types": []string{"abuse", "dmca", "privacy"}, "security_url": h.BuildURL(r, "/server/security"), "abuse_email": e.publicAbuseEmail()}
	if security {
		data["security_id"] = securityID
		data["types"] = []string{}
	}
	h.jsonResponse(w, map[string]interface{}{"ok": true, "data": data}, http.StatusOK)
}
