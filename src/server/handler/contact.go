package handler

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	serverlogging "github.com/apimgr/casman/src/server/logging"
	"github.com/apimgr/casman/src/server/requestinfo"
	"github.com/apimgr/casman/src/server/securityreport"
	"github.com/apimgr/casman/src/server/store"
	"github.com/apimgr/casman/src/server/template"
)

const securityWindowSeconds = int64(172800)

type contactMailer interface {
	Send(to, subject, body string) error
	SendWithReplyTo(to, replyTo, subject, body string) error
	SendAttachment(to, subject, body, filename, contentType string, attachment []byte) error
}

type contactSealer interface {
	Encrypt([]byte) ([]byte, error)
}

type contactEngine struct {
	config                    config.PageContactConfig
	contacts                  config.ContactConfig
	webSecurity               config.WebSecurityConfig
	store                     *securityreport.Store
	audit                     func(store.AuditEvent) error
	securityLog               func(serverlogging.SecurityEvent) error
	installation              []byte
	previousInstallation      []byte
	previousInstallationUntil time.Time
	sealer                    contactSealer
	mailer                    contactMailer
	captchaClient             *http.Client
	projectPGP                *openpgp.Entity
	projectPGPPublic          string
	pgpFingerprint            string
	configDir                 string
	defaultLanguage           string
	availableLanguages        []string
	mu                        sync.Mutex
	usedNonces                map[string]time.Time
	counts                    map[string][]time.Time
	duplicates                map[string]time.Time
	strikes                   map[string][]time.Time
	bans                      map[string]time.Time
}

// ConfigureProjectPGP installs the public project key used for stored reports and maintainer notices.
func (h *Handlers) ConfigureProjectPGP(armoredPublicKey string) error {
	if h.contact == nil {
		return fmt.Errorf("contact service is not configured")
	}
	key, err := securityreport.ParsePublicKey(armoredPublicKey)
	if err != nil {
		return err
	}
	h.contact.mu.Lock()
	defer h.contact.mu.Unlock()
	h.contact.projectPGP = key
	h.contact.projectPGPPublic = strings.TrimSpace(armoredPublicKey) + "\n"
	h.contact.pgpFingerprint = strings.ToUpper(hex.EncodeToString(key.PrimaryKey.Fingerprint[:]))
	return nil
}

type contactSubmission struct {
	Name              string `json:"name"`
	Email             string `json:"email"`
	Type              string `json:"type"`
	Subject           string `json:"subject"`
	Message           string `json:"message"`
	ReportedURL       string `json:"reported_url"`
	CopyrightedWork   string `json:"copyrighted_work"`
	RequestKind       string `json:"request_kind"`
	DMCAReason        string `json:"reason"`
	GoodFaith         bool   `json:"good_faith"`
	Accuracy          bool   `json:"accuracy"`
	Signature         string `json:"signature"`
	SecurityID        string `json:"security_id"`
	FormToken         string `json:"form_token"`
	ReviewToken       string `json:"review_token"`
	CaptchaID         string `json:"captcha_id"`
	Captcha           string `json:"captcha"`
	CaptchaAnswer     string `json:"captcha_answer"`
	CaptchaResponse   string `json:"captcha_response"`
	RecaptchaResponse string `json:"g-recaptcha-response"`
	HCaptchaResponse  string `json:"h-captcha-response"`
	Website           string `json:"website"`
	Step              string `json:"step"`
	Confirmed         bool   `json:"confirmed"`
	ResearcherGPG     string `json:"researcher_gpg"`
	Component         string `json:"component"`
	ComponentOther    string `json:"component_other"`
	Severity          string `json:"severity"`
	Summary           string `json:"summary"`
	StepsToReproduce  string `json:"steps_to_reproduce"`
	Impact            string `json:"impact"`
	SuggestedFix      string `json:"suggested_fix"`
	CVERequested      bool   `json:"cve_requested"`
	DisclosureDays    int    `json:"disclosure_days"`
	CreditPreference  string `json:"credit_preference"`
	CreditHandle      string `json:"credit_handle"`
	CoordinatedAgree  bool   `json:"coordinated_agreement"`
}

// ConfigureContact attaches the persisted secret and private report services to the public handlers.
func (h *Handlers) ConfigureContact(cfg config.PageContactConfig, contacts config.ContactConfig, security config.WebSecurityConfig, reports *securityreport.Store, installationSecret []byte, sealer contactSealer, mailer contactMailer, configDir string) {
	h.contact = &contactEngine{
		config: cfg, contacts: contacts, webSecurity: security, store: reports,
		captchaClient: &http.Client{Timeout: captchaVerifyTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		configDir:     configDir,
		audit: func(event store.AuditEvent) error {
			if h.Database() == nil {
				return fmt.Errorf("authoritative audit log is unavailable")
			}
			return h.Database().LogAudit(event)
		},
		securityLog:  h.securityLogger,
		installation: append([]byte(nil), installationSecret...), sealer: sealer, mailer: mailer,
		defaultLanguage: "en",
		usedNonces:      make(map[string]time.Time), counts: make(map[string][]time.Time), duplicates: make(map[string]time.Time), strikes: make(map[string][]time.Time), bans: make(map[string]time.Time),
	}
}

// ConfigureContactLanguages sets the supported locale policy for stored researcher notices.
func (h *Handlers) ConfigureContactLanguages(defaultLanguage string, available []string) {
	if h.contact == nil {
		return
	}
	h.contact.defaultLanguage = defaultLanguage
	h.contact.availableLanguages = append([]string(nil), available...)
}

func (e *contactEngine) researcherLanguage(r *http.Request) string {
	if r == nil {
		return i18n.LangFromRequestWithFallback(nil, e.defaultLanguage, e.availableLanguages)
	}
	request := r.Clone(r.Context())
	request.URL = new(url.URL)
	*request.URL = *r.URL
	query := request.URL.Query()
	query.Del("lang")
	request.URL.RawQuery = query.Encode()
	return i18n.LangFromRequestWithFallback(request, e.defaultLanguage, e.availableLanguages)
}

// SetPreviousInstallationSecret enables validation of in-flight contact tokens
// issued before a secret rotation, until the stored grace deadline.
func (h *Handlers) SetPreviousInstallationSecret(value []byte, until time.Time) {
	if h.contact != nil {
		h.contact.SetPreviousInstallationSecret(value, until)
	}
}

func (e *contactEngine) reloadProjectPGP() error {
	if e.configDir == "" {
		return nil
	}
	path := filepath.Join(e.configDir, "security", "pgp.pub.asc")
	armored, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		e.mu.Lock()
		e.projectPGP = nil
		e.projectPGPPublic = ""
		e.pgpFingerprint = ""
		e.mu.Unlock()
		return nil
	}
	if err != nil {
		e.clearProjectPGP()
		return fmt.Errorf("read current project OpenPGP key: %w", err)
	}
	key, err := securityreport.ParsePublicKey(string(armored))
	if err != nil {
		e.clearProjectPGP()
		return err
	}
	e.mu.Lock()
	e.projectPGP = key
	e.projectPGPPublic = strings.TrimSpace(string(armored)) + "\n"
	e.pgpFingerprint = strings.ToUpper(hex.EncodeToString(key.PrimaryKey.Fingerprint[:]))
	e.mu.Unlock()
	return nil
}

func (e *contactEngine) clearProjectPGP() {
	e.mu.Lock()
	e.projectPGP = nil
	e.projectPGPPublic = ""
	e.pgpFingerprint = ""
	e.mu.Unlock()
}

func (e *contactEngine) refreshProjectPGP() error {
	if e.configDir == "" {
		return nil
	}
	release, err := securityreport.AcquirePGPOperationLock(e.configDir)
	if err != nil {
		e.clearProjectPGP()
		return err
	}
	defer func() { _ = release() }()
	return e.reloadProjectPGP()
}

func (e *contactEngine) projectPGPSnapshot() (*openpgp.Entity, string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.projectPGP, e.pgpFingerprint
}

func (e *contactEngine) projectPGPPublicSnapshot() (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.projectPGPPublic, e.projectPGP != nil
}

func (e *contactEngine) securityID(window int64) string {
	mac := hmac.New(sha256.New, e.installation)
	_, _ = mac.Write([]byte(strconv.FormatInt(window, 10)))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

func (e *contactEngine) installationKeys(now time.Time) [][]byte {
	keys := [][]byte{e.installation}
	if len(e.previousInstallation) == 32 && now.Before(e.previousInstallationUntil) {
		keys = append(keys, e.previousInstallation)
	}
	return keys
}

func (e *contactEngine) SetPreviousInstallationSecret(value []byte, until time.Time) {
	e.previousInstallation = append(e.previousInstallation[:0], value...)
	e.previousInstallationUntil = until
}

func (e *contactEngine) validSecurityID(value string, now time.Time) (int64, bool) {
	if len(value) != 16 {
		return 0, false
	}
	window := now.Unix() / securityWindowSeconds
	for _, candidate := range []int64{window, window - 1} {
		for _, key := range e.installationKeys(now) {
			mac := hmac.New(sha256.New, key)
			_, _ = mac.Write([]byte(strconv.FormatInt(candidate, 10)))
			if hmac.Equal([]byte(value), []byte(hex.EncodeToString(mac.Sum(nil))[:16])) {
				return candidate, true
			}
		}
	}
	return 0, false
}

func (e *contactEngine) formToken(now time.Time) string {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ""
	}
	stamp := strconv.FormatInt(now.Unix(), 10)
	key := hex.EncodeToString(nonce[:])
	mac := hmac.New(sha256.New, e.installation)
	_, _ = mac.Write([]byte("contact-form|" + stamp + "|" + key))
	return stamp + "." + key + "." + hex.EncodeToString(mac.Sum(nil))
}

func (e *contactEngine) verifyFormToken(token string, now time.Time) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || now.Unix()-issued < contactMinFillSeconds || now.Sub(time.Unix(issued, 0)) > contactFormTokenMaxAge {
		return false
	}
	valid := false
	for _, key := range e.installationKeys(now) {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte("contact-form|" + parts[0] + "|" + parts[1]))
		valid = valid || hmac.Equal([]byte(parts[2]), []byte(hex.EncodeToString(mac.Sum(nil))))
	}
	if !valid {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.prune(now)
	if _, exists := e.usedNonces[parts[1]]; exists {
		return false
	}
	e.usedNonces[parts[1]] = now.Add(contactFormTokenMaxAge)
	return true
}

func (e *contactEngine) nonceUsed(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 && len(parts) != 4 {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	until, ok := e.usedNonces[parts[1]]
	return ok && until.After(time.Now())
}

func (e *contactEngine) newCaptcha(now time.Time) (string, string) {
	var random [12]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", ""
	}
	id := hex.EncodeToString(random[:])
	a, b := int(random[0]%20)+1, int(random[1]%20)+1
	operator, answerValue := "+", a+b
	if random[2]&1 == 1 {
		operator, answerValue = "-", a-b
		if answerValue < 0 {
			a, b = b, a
			answerValue = a - b
		}
	}
	answer := strconv.Itoa(answerValue)
	expires := now.Add(10 * time.Minute)
	answerHash := sha256.Sum256([]byte(answer))
	if e.store != nil {
		if err := e.store.AddCaptcha(id, hex.EncodeToString(answerHash[:]), expires); err != nil {
			return "", ""
		}
		return id, fmt.Sprintf("%d %s %d", a, operator, b)
	}
	return "", ""
}

func (e *contactEngine) checkCaptcha(id, answer string, now time.Time) bool {
	if e.store != nil {
		return e.store.ConsumeCaptcha(id, strings.TrimSpace(answer), now)
	}
	return false
}

func (e *contactEngine) prune(now time.Time) {
	for key, until := range e.usedNonces {
		if now.After(until) {
			delete(e.usedNonces, key)
		}
	}
	if len(e.usedNonces) > 50000 {
		var oldestKey string
		var oldest time.Time
		for key, until := range e.usedNonces {
			if oldest.IsZero() || until.Before(oldest) {
				oldestKey, oldest = key, until
			}
		}
		delete(e.usedNonces, oldestKey)
	}
}

func (e *contactEngine) formData(h *Handlers, r *http.Request, securityID string, submission contactSubmission, step, reviewToken, message string) template.ContactData {
	now := time.Now().UTC()
	_, securityMode := e.validSecurityID(securityID, now)
	if securityMode {
		submission.SecurityID = securityID
		if submission.DisclosureDays == 0 {
			submission.DisclosureDays = 90
		}
	}
	captcha := e.captchaDescriptor(r, now)
	fallback, _ := captcha["fallback"].(map[string]string)
	captchaID, challenge := "", ""
	if e.effectiveCaptchaProvider(r) == "simple" {
		captchaID, challenge = fallbackCaptchaValues(captcha)
	} else if fallback != nil {
		captchaID, challenge = fallback["captcha_id"], fallback["question"]
	}
	data := template.ContactData{
		Title: i18n.Translate(h.LanguageForRequest(r), "server_ui.contact_titles.generic"), CSRFToken: r.Header.Get("X-CSRF-Token"), FormToken: e.formToken(now),
		CaptchaID: captchaID, Challenge: challenge, CaptchaProvider: e.effectiveCaptchaProvider(r), CaptchaSiteKey: e.config.CaptchaSiteKey, SecurityID: submission.SecurityID,
		SecurityMode: securityMode, Step: step, ReviewToken: reviewToken, Error: message,
		SecurityURL: "/server/security", AbuseEmail: e.publicAbuseEmail(), Values: contactValues(submission),
		Fields:     localizeContactFields(contactFields(securityMode, submission.Type), h.LanguageForRequest(r)),
		ChooseType: !securityMode && step == "form" && submission.Type == "",
	}
	if securityMode {
		data.Title = i18n.Translate(h.LanguageForRequest(r), "server_ui.contact_titles.security")
	} else {
		switch submission.Type {
		case "abuse":
			data.Title = i18n.Translate(h.LanguageForRequest(r), "server_ui.contact_titles.abuse")
		case "dmca":
			data.Title = i18n.Translate(h.LanguageForRequest(r), "server_ui.contact_titles.dmca")
		case "privacy":
			data.Title = i18n.Translate(h.LanguageForRequest(r), "server_ui.contact_titles.privacy")
		}
	}
	return data
}

func contactValues(s contactSubmission) map[string]string {
	return map[string]string{
		"name": s.Name, "email": s.Email, "type": s.Type, "subject": s.Subject, "message": s.Message,
		"reported_url": s.ReportedURL, "reason": s.DMCAReason, "good_faith": strconv.FormatBool(s.GoodFaith),
		"copyrighted_work": s.CopyrightedWork, "request_kind": s.RequestKind,
		"accuracy": strconv.FormatBool(s.Accuracy), "signature": s.Signature, "researcher_gpg": s.ResearcherGPG,
		"component": s.Component, "component_other": s.ComponentOther, "severity": s.Severity, "summary": s.Summary,
		"steps_to_reproduce": s.StepsToReproduce, "impact": s.Impact, "suggested_fix": s.SuggestedFix,
		"credit_preference": s.CreditPreference, "credit_handle": s.CreditHandle,
		"cve_requested":         strconv.FormatBool(s.CVERequested),
		"coordinated_agreement": strconv.FormatBool(s.CoordinatedAgree),
		"disclosure_days":       strconv.Itoa(s.DisclosureDays),
	}
}

func contactFields(security bool, formType string) []template.ContactField {
	max := func(n int) *int { return &n }
	fields := []template.ContactField{
		{Name: "name", Label: "Name", Type: "text", Required: true, MaxLength: max(100)},
		{Name: "email", Label: "Email", Type: "email", Required: true, MaxLength: max(254)},
	}
	if security {
		gpgLengths := []template.ContactLengthWhen{{Prefix: "https://", MaxLength: 2048}}
		creditHandleRequired := &template.ContactRequiredWhen{Field: "credit_preference", Equals: "handle"}
		return append(fields,
			template.ContactField{Name: "researcher_gpg", Label: "Researcher GPG key or HTTPS URL", Type: "textarea", MaxLength: max(16384), MaxLengthWhen: &gpgLengths},
			template.ContactField{Name: "component", Label: "Affected component", Type: "select", Required: true, Options: []string{"Man page catalog", "Web interface", "Search", "API", "CLI", "Tor", "I2P", "Other"}},
			template.ContactField{Name: "component_other", Label: "Other affected component", Type: "text", MaxLength: max(255), RequiredWhen: &template.ContactRequiredWhen{Field: "component", Equals: "Other"}},
			template.ContactField{Name: "reported_url", Label: "Affected endpoint or URL", Type: "url", MaxLength: max(2048)},
			template.ContactField{Name: "severity", Label: "Severity", Type: "select", Required: true, Options: []string{"critical", "high", "medium", "low", "informational"}},
			template.ContactField{Name: "summary", Label: "Vulnerability summary", Type: "text", Required: true, MaxLength: max(200)},
			template.ContactField{Name: "steps_to_reproduce", Label: "Steps to reproduce", Type: "textarea", Required: true, MaxLength: max(10000)},
			template.ContactField{Name: "impact", Label: "Impact", Type: "textarea", Required: true, MaxLength: max(5000)},
			template.ContactField{Name: "suggested_fix", Label: "Suggested fix", Type: "textarea", MaxLength: max(5000)},
			template.ContactField{Name: "cve_requested", Label: "Request a CVE", Type: "checkbox"},
			template.ContactField{Name: "disclosure_days", Label: "Preferred disclosure window in days", Type: "number"},
			template.ContactField{Name: "credit_preference", Label: "Credit preference", Type: "select", Required: true, Options: []string{"name", "handle", "no", "anonymous"}},
			template.ContactField{Name: "credit_handle", Label: "Credit handle", Type: "text", MaxLength: max(100), RequiredWhen: creditHandleRequired},
			template.ContactField{Name: "coordinated_agreement", Label: "I agree to coordinated disclosure", Type: "checkbox", Required: true},
		)
	}
	if formType == "abuse" {
		fields = append(fields,
			template.ContactField{Name: "reported_url", Label: "Reported URL on this site", Type: "url", Required: true, MaxLength: max(2048)},
			template.ContactField{Name: "reason", Label: "Reason", Type: "select", Required: true, Options: []string{"illegal_content", "terms_violation", "harassment", "malware_phishing", "other"}},
		)
	}
	if formType == "dmca" {
		fields = append(fields,
			template.ContactField{Name: "reported_url", Label: "Reported URL on this site", Type: "url", Required: true, MaxLength: max(2048)},
			template.ContactField{Name: "copyrighted_work", Label: "Copyrighted work", Type: "textarea", Required: true, MaxLength: max(2000)},
			template.ContactField{Name: "good_faith", Label: "Good-faith statement", Type: "checkbox", Required: true},
			template.ContactField{Name: "accuracy", Label: "Accuracy statement", Type: "checkbox", Required: true},
			template.ContactField{Name: "signature", Label: "Electronic signature", Type: "text", Required: true, MaxLength: max(100)},
		)
	}
	if formType == "privacy" {
		fields = append(fields, template.ContactField{Name: "request_kind", Label: "Request kind", Type: "select", Required: true, Options: []string{"access", "export", "deletion", "correction", "opt_out", "other"}})
	}
	fields = append(fields,
		template.ContactField{Name: "subject", Label: "Subject", Type: "text", Required: true, MaxLength: max(200)},
		template.ContactField{Name: "message", Label: "Message", Type: "textarea", Required: true, MaxLength: max(5000)},
	)
	return fields
}

func contactAPIDescriptors(security bool) []template.ContactField {
	if security {
		return contactFields(true, "")
	}
	max := func(value int) *int { return &value }
	requiredFor := func(field, value string) *template.ContactRequiredWhen {
		return &template.ContactRequiredWhen{Field: field, Equals: value}
	}
	return []template.ContactField{
		{Name: "name", Label: "Name", Type: "text", Required: true, MaxLength: max(100)},
		{Name: "email", Label: "Email", Type: "email", Required: true, MaxLength: max(254)},
		{Name: "type", Label: "Report type", Type: "select", Required: true, Options: []string{"abuse", "dmca", "privacy"}},
		{Name: "reported_url", Label: "Reported URL on this site", Type: "url", MaxLength: max(2048), RequiredWhen: &template.ContactRequiredWhen{Field: "type", In: []string{"abuse", "dmca"}}},
		{Name: "reason", Label: "Reason", Type: "select", Options: []string{"illegal_content", "terms_violation", "harassment", "malware_phishing", "other"}, RequiredWhen: requiredFor("type", "abuse")},
		{Name: "copyrighted_work", Label: "Copyrighted work", Type: "textarea", MaxLength: max(2000), RequiredWhen: requiredFor("type", "dmca")},
		{Name: "good_faith", Label: "Good-faith statement", Type: "checkbox", RequiredWhen: requiredFor("type", "dmca")},
		{Name: "accuracy", Label: "Accuracy statement", Type: "checkbox", RequiredWhen: requiredFor("type", "dmca")},
		{Name: "signature", Label: "Signature", Type: "text", MaxLength: max(100), RequiredWhen: requiredFor("type", "dmca")},
		{Name: "request_kind", Label: "Request kind", Type: "select", Options: []string{"access", "export", "deletion", "correction", "opt_out", "other"}, RequiredWhen: requiredFor("type", "privacy")},
		{Name: "subject", Label: "Subject", Type: "text", Required: true, MaxLength: max(200)},
		{Name: "message", Label: "Message", Type: "textarea", Required: true, MaxLength: max(5000)},
	}
}

func localizeContactFields(fields []template.ContactField, language string) []template.ContactField {
	fieldKeys := map[string]string{
		"name": "name", "email": "email", "type": "type", "reported_url": "reported_url", "reason": "reason",
		"copyrighted_work": "copyrighted_work", "good_faith": "good_faith", "accuracy": "accuracy", "signature": "signature",
		"request_kind": "request_kind", "subject": "subject", "message": "message", "researcher_gpg": "researcher_gpg",
		"component": "component", "component_other": "component_other", "severity": "severity", "summary": "summary",
		"steps_to_reproduce": "steps_to_reproduce", "impact": "impact", "suggested_fix": "suggested_fix", "cve_requested": "cve_requested",
		"disclosure_days": "disclosure_days", "credit_preference": "credit_preference", "credit_handle": "credit_handle",
		"coordinated_agreement": "coordinated_agreement",
	}
	for i := range fields {
		if key, ok := fieldKeys[fields[i].Name]; ok {
			fields[i].Label = i18n.Translate(language, "server_ui.contact_fields."+key)
		}
		fields[i].OptionLabels = make([]string, len(fields[i].Options))
		for j, option := range fields[i].Options {
			key := contactOptionKey(fields[i].Name, option)
			if key == "" {
				fields[i].OptionLabels[j] = option
				continue
			}
			fields[i].OptionLabels[j] = i18n.Translate(language, "server_ui.contact_options."+key)
		}
	}
	return fields
}

func contactOptionKey(field, value string) string {
	key := strings.NewReplacer(" ", "_", "-", "_").Replace(strings.ToLower(value))
	switch field {
	case "component":
		return "component_" + key
	case "severity", "credit_preference", "reason", "request_kind", "type":
		return field + "_" + key
	default:
		return ""
	}
}

func (e *contactEngine) publicAbuseEmail() string {
	if e.contacts.Abuse.Email != "" {
		return e.contacts.Abuse.Email
	}
	return e.contacts.General.Email
}

func (e *contactEngine) securityURL(h *Handlers, r *http.Request) string {
	return h.BuildURL(r, "/server/contact") + "?security_id=" + url.QueryEscape(e.securityID(time.Now().Unix()/securityWindowSeconds))
}

func (h *Handlers) Contact(w http.ResponseWriter, r *http.Request) {
	e := h.contact
	if e == nil || !e.config.Enabled {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		securityID := r.URL.Query().Get("security_id")
		if securityID == "" {
			securityID = requestinfo.SecurityID(r.Context())
		}
		if securityID != "" {
			if _, ok := e.validSecurityID(securityID, time.Now()); !ok {
				e.logInvalidSecurityID(r, securityID)
				securityID = ""
			}
		}
		if wantsResponseFormat(r, "json") {
			e.writeFormAPI(h, w, r, securityID)
			return
		}
		if wantsResponseFormat(r, "text") {
			h.textResponse(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.contact_lead"), http.StatusOK)
			return
		}
		submission := contactSubmission{}
		if typeValue := r.URL.Query().Get("type"); oneOf(typeValue, "abuse", "dmca", "privacy") {
			submission.Type = typeValue
		}
		h.renderTemplate(w, r, "contact.html", e.formData(h, r, securityID, submission, "form", "", ""), http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if e.isBanned(r, time.Now()) {
		e.logBlocked(r, "banned")
		securityID := requestinfo.SecurityID(r.Context())
		e.rateError(h, w, r, contactSubmission{SecurityID: securityID, Type: r.URL.Query().Get("type")})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
	if !strings.HasPrefix(r.URL.Path, "/api/") && !sameSiteFormPost(h, r) {
		e.logBlocked(r, "origin")
		e.validationError(h, w, r, contactSubmission{}, "Please submit the form from this site.")
		return
	}
	submission, err := decodeContactSubmission(r)
	if err != nil {
		e.logBlocked(r, "shape")
		e.validationError(h, w, r, submission, "Please check the submitted fields.")
		return
	}
	window, securityMode := int64(0), false
	if submission.SecurityID != "" {
		window, securityMode = e.validSecurityID(submission.SecurityID, time.Now())
		if !securityMode {
			e.logInvalidSecurityID(r, submission.SecurityID)
		}
	}
	if securityMode && submission.DisclosureDays == 0 {
		submission.DisclosureDays = 90
	}
	if submission.Step == "edit" {
		h.renderTemplate(w, r, "contact.html", e.formData(h, r, submission.SecurityID, submission, "form", "", ""), http.StatusOK)
		return
	}
	if submission.Step == "confirm" {
		e.confirm(h, w, r, submission, securityMode, window)
		return
	}
	if err := validateContactSubmission(submission, securityMode); err != nil {
		e.logBlocked(r, "shape")
		e.validationError(h, w, r, submission, err.Error(), contactValidationFields(err)...)
		return
	}
	if reason := checkContactShape(submission, securityMode); reason != "" {
		e.logBlocked(r, reason)
		e.validationError(h, w, r, submission, "Please check the submitted fields.")
		return
	}
	if !e.verifyFormToken(submission.FormToken, time.Now()) {
		reason := "fill_time"
		if e.nonceUsed(submission.FormToken) {
			reason = "replay"
		}
		e.logBlocked(r, reason)
		e.validationError(h, w, r, submission, "Please wait a moment and submit again.")
		return
	}
	honeypot := submission.Website != ""
	if honeypot {
		e.logBlocked(r, "honeypot")
	}
	if !honeypot {
		valid, captchaErr := e.checkSubmissionCaptcha(r, submission)
		if captchaErr != nil {
			e.logBlocked(r, "captcha_provider_unavailable")
			e.captchaUnavailable(h, w, r, submission)
			return
		}
		if !valid {
			e.logBlocked(r, "captcha")
			e.validationError(h, w, r, submission, "Please complete the challenge.")
			return
		}
	}
	if securityMode {
		if _, err := e.researcherKey(submission.ResearcherGPG); err != nil {
			e.validationError(h, w, r, submission, "Enter a valid, current OpenPGP encryption key or HTTPS key URL.")
			return
		}
	}
	if reason := e.checkContactContent(h, r, submission, securityMode); reason != "" {
		e.logBlocked(r, reason)
		e.validationError(h, w, r, submission, "Your message could not be sent.")
		return
	}
	if reason := e.checkLimits(r, submission.Email, false); reason != "" {
		e.logBlocked(r, reason)
		e.rateError(h, w, r, submission)
		return
	}
	if honeypot {
		submission.Website = "d"
	}
	review := e.reviewToken(submission)
	data := e.formData(h, r, submission.SecurityID, submission, "review", review, "")
	if wantsResponseFormat(r, "json") {
		h.jsonResponse(w, map[string]interface{}{"ok": true, "data": map[string]interface{}{"review": map[string]string{"type": submission.Type, "email": submission.Email, "subject": subjectFor(submission, securityMode)}, "form_token": data.FormToken, "review_token": review, "confirm_after_seconds": contactReviewMinSeconds}}, http.StatusOK)
		return
	}
	h.renderTemplate(w, r, "contact.html", data, http.StatusOK)
}

func sameSiteFormPost(h *Handlers, r *http.Request) bool {
	fetchSite := strings.TrimSpace(strings.ToLower(r.Header.Get("Sec-Fetch-Site")))
	if fetchSite != "" && fetchSite != "same-origin" {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		origin = strings.TrimSpace(r.Header.Get("Referer"))
	}
	if origin == "" {
		return fetchSite == "same-origin"
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return false
	}
	base, err := url.Parse(h.siteBaseURL(r))
	return err == nil && strings.EqualFold(parsed.Scheme, base.Scheme) && strings.EqualFold(parsed.Host, base.Host)
}

func (e *contactEngine) reviewToken(s contactSubmission) string {
	return e.reviewTokenAt(s, time.Now())
}

func (e *contactEngine) reviewTokenAt(s contactSubmission, now time.Time) string {
	data, _ := json.Marshal(reviewFields(s))
	digest := sha256.Sum256(data)
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ""
	}
	stamp, key := strconv.FormatInt(now.Unix(), 10), hex.EncodeToString(nonce[:])
	flags := ""
	if s.Website == "d" {
		flags = "d"
	}
	mac := hmac.New(sha256.New, e.installation)
	_, _ = mac.Write([]byte("contact-review|" + stamp + "|" + key + "|" + flags + "|" + hex.EncodeToString(digest[:])))
	return strings.Join([]string{stamp, key, flags, hex.EncodeToString(mac.Sum(nil))}, ".")
}

func (e *contactEngine) verifyReviewToken(token string, s contactSubmission, now time.Time) (string, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 4 {
		return "", false
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || now.Unix()-issued < contactReviewMinSeconds || now.Sub(time.Unix(issued, 0)) > contactReviewMaxDuration {
		return "", false
	}
	data, _ := json.Marshal(reviewFields(s))
	digest := sha256.Sum256(data)
	valid := false
	for _, key := range e.installationKeys(now) {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte("contact-review|" + parts[0] + "|" + parts[1] + "|" + parts[2] + "|" + hex.EncodeToString(digest[:])))
		valid = valid || hmac.Equal([]byte(parts[3]), []byte(hex.EncodeToString(mac.Sum(nil))))
	}
	if !valid {
		return "", false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.prune(now)
	if _, used := e.usedNonces[parts[1]]; used {
		return "", false
	}
	e.usedNonces[parts[1]] = now.Add(contactReviewMaxDuration)
	return parts[2], true
}

func reviewFields(s contactSubmission) contactSubmission {
	s.FormToken = ""
	s.ReviewToken = ""
	s.CaptchaID = ""
	s.Captcha = ""
	s.Step = ""
	s.Confirmed = false
	s.Website = ""
	return s
}

func subjectFor(s contactSubmission, security bool) string {
	if security {
		return s.Summary
	}
	return s.Subject
}

func (e *contactEngine) confirm(h *Handlers, w http.ResponseWriter, r *http.Request, s contactSubmission, security bool, window int64) {
	if strings.TrimSpace(s.FormToken) == "" {
		e.logBlocked(r, "shape")
		e.validationError(h, w, r, s, "Please check the submitted fields.", "form_token")
		return
	}
	if err := validateContactSubmission(s, security); err != nil || checkContactShape(s, security) != "" {
		e.logBlocked(r, "shape")
		e.validationError(h, w, r, s, "Please check the submitted fields.")
		return
	}
	confirmed := s.Confirmed
	flags, ok := e.verifyReviewToken(s.ReviewToken, s, time.Now())
	if !ok {
		reason := "review"
		if e.nonceUsed(s.ReviewToken) {
			reason = "replay"
		}
		e.logBlocked(r, reason)
		e.validationError(h, w, r, s, "Please read the details and confirm.")
		return
	}
	if !confirmed {
		e.logBlocked(r, "review")
		review := e.reviewToken(s)
		if wantsResponseFormat(r, "json") {
			details := e.contactRetryDetails(r)
			details["review_token"] = review
			h.apiError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", details)
			return
		}
		h.renderTemplate(w, r, "contact.html", e.formData(h, r, s.SecurityID, s, "review", review, "Please read the details and confirm."), http.StatusBadRequest)
		return
	}
	if reason := e.checkLimits(r, s.Email, true); reason != "" {
		e.logBlocked(r, reason)
		e.rateError(h, w, r, s)
		return
	}
	if flags == "d" {
		e.success(h, w, r, e.config.SuccessMessage, "")
		return
	}
	if !security && e.duplicateSeen(s, time.Now()) {
		e.logBlocked(r, "duplicate")
		e.success(h, w, r, e.config.SuccessMessage, "")
		return
	}
	if security {
		release, err := securityreport.AcquirePGPOperationLock(e.configDir)
		if err != nil {
			e.validationError(h, w, r, s, "The report service is unavailable.")
			return
		}
		if err := e.reloadProjectPGP(); err != nil {
			_ = release()
			e.validationError(h, w, r, s, "The report service is unavailable.")
			return
		}
		e.saveSecurityReport(h, w, r, s, window, release)
		return
	}
	if err := e.deliverContact(h, r, s); err != nil {
		log.Printf("contact.delivery_failed type=%s", s.Type)
		e.validationError(h, w, r, s, "The report could not be delivered. Please try again later.")
		return
	}
	if !security {
		e.rememberDuplicate(s, time.Now())
	}
	e.success(h, w, r, e.config.SuccessMessage, "")
}
