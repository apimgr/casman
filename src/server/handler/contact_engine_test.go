package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/i2p"
	serverlogging "github.com/apimgr/casman/src/server/logging"
	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/requestinfo"
	"github.com/apimgr/casman/src/server/securityreport"
	"github.com/apimgr/casman/src/server/store"
)

func newContactTestHandlers(t *testing.T) *Handlers {
	t.Helper()
	h := newTestHandlersWithDB(t)
	reports, _, err := securityreport.OpenOnDatabase(h.Database(), nil)
	if err != nil {
		t.Fatalf("open contact security store: %v", err)
	}
	t.Cleanup(func() { _ = reports.Close() })
	contact := config.PageContactConfig{Enabled: true}
	if err := h.Database().SetAuditLog(filepath.Join(t.TempDir(), "logs", "audit.log")); err != nil {
		t.Fatalf("initialize authoritative audit log: %v", err)
	}
	contacts := config.ContactConfig{General: config.ContactRoleConfig{Email: "general@example.test"}}
	h.cfg.Server.Pages.Contact = contact
	h.cfg.Server.Contact = contacts
	h.SetConfigSnapshot(h.cfg)
	h.ConfigureContact(contact, contacts, config.WebSecurityConfig{}, reports, []byte("installation-test-secret"), nil, nil, t.TempDir())
	return h
}

func TestInvalidSecurityIDUsesStructuredAuditEvent(t *testing.T) {
	h := newContactTestHandlers(t)
	request := httptest.NewRequest(http.MethodGet, "/server/contact?security_id=invalid", nil)
	request.RemoteAddr = "192.0.2.5:1234"
	request.Header.Set("User-Agent", "contact-test-agent/1")
	var event store.AuditEvent
	var securityEvent serverlogging.SecurityEvent
	h.SetSecurityLogger(func(value serverlogging.SecurityEvent) error {
		securityEvent = value
		return nil
	})
	h.contact.audit = func(value store.AuditEvent) error {
		event = value
		return nil
	}
	h.contact.logInvalidSecurityID(request, "sensitive-security-id")
	if event.Action != "security.security_id_invalid" || event.Category != "security" || event.Level != "warn" || event.Success {
		t.Fatalf("security ID audit event = %#v", event)
	}
	if event.Source != "web" || event.ActorType != "anonymous" || event.ActorIP != "192.0.2.5" {
		t.Fatalf("security ID audit actor = %#v", event)
	}
	if event.UserAgent != "contact-test-agent/1" {
		t.Fatalf("security ID audit user agent = %q, want request user agent", event.UserAgent)
	}
	var details map[string]string
	if err := json.Unmarshal([]byte(event.Details), &details); err != nil {
		t.Fatalf("decode security ID audit details: %v", err)
	}
	if details["supplied_hash_prefix"] == "" || strings.Contains(event.Details, "sensitive-security-id") {
		t.Fatalf("security ID audit details expose raw ID or omit hash: %s", event.Details)
	}
	if securityEvent.Name != "security.security_id_invalid" || securityEvent.RemoteIP != "192.0.2.5" || securityEvent.Endpoint != "/server/contact" || securityEvent.Details["supplied_hash_prefix"] != details["supplied_hash_prefix"] {
		t.Errorf("security log event = %#v", securityEvent)
	}
	if strings.Contains(securityEvent.Details["user_agent"], "sensitive-security-id") {
		t.Errorf("security log event contains the supplied id: %#v", securityEvent)
	}
}

func TestSecurityAuditUsesTorCircuitOrSentinel(t *testing.T) {
	for _, test := range []struct {
		name    string
		circuit string
		wantIP  string
	}{
		{name: "circuit export disabled", wantIP: "tor"},
		{name: "circuit export enabled", circuit: "tor:42", wantIP: "tor:42"},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newContactTestHandlers(t)
			request := httptest.NewRequest(http.MethodGet, "/server/contact", nil)
			request.RemoteAddr = "127.0.0.1:9050"
			request = request.WithContext(requestinfo.WithTorRequest(request.Context()))
			if test.circuit != "" {
				request = request.WithContext(requestinfo.WithTorCircuitID(request.Context(), test.circuit))
			}
			var event store.AuditEvent
			var securityEvent serverlogging.SecurityEvent
			h.SetSecurityLogger(func(value serverlogging.SecurityEvent) error {
				securityEvent = value
				return nil
			})
			h.contact.audit = func(value store.AuditEvent) error {
				event = value
				return nil
			}
			h.contact.securityAudit(request, "security.security_id_invalid", "warn", false, map[string]string{"reason": "invalid_or_expired_id"})
			if event.ActorIP != test.wantIP || securityEvent.RemoteIP != test.wantIP {
				t.Fatalf("audit IP = %q, security log IP = %q, want %q", event.ActorIP, securityEvent.RemoteIP, test.wantIP)
			}
		})
	}
}

func TestContactReloadsProjectPGPAfterRotation(t *testing.T) {
	configDir := t.TempDir()
	installationSecret := []byte("0123456789abcdef0123456789abcdef")
	oldConfigDir := t.TempDir()
	oldPublic, _, err := securityreport.GenerateKeypair(oldConfigDir, "CASMAN Security", "security@example.test", installationSecret)
	if err != nil {
		t.Fatal(err)
	}
	newConfigDir := t.TempDir()
	newPublic, _, err := securityreport.GenerateKeypair(newConfigDir, "CASMAN Security", "security@example.test", installationSecret)
	if err != nil {
		t.Fatal(err)
	}
	keyDir := filepath.Join(configDir, "security")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	publicPath := filepath.Join(keyDir, "pgp.pub.asc")
	if err := os.WriteFile(publicPath, []byte(oldPublic), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newContactTestHandlers(t)
	h.contact.configDir = configDir
	if err := h.ConfigureProjectPGP(oldPublic); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicPath, []byte(newPublic), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.contact.refreshProjectPGP(); err != nil {
		t.Fatalf("refreshProjectPGP(): %v", err)
	}
	_, gotFingerprint := h.contact.projectPGPSnapshot()
	wantFingerprint, err := securityreport.PublicKeyFingerprint(newPublic)
	if err != nil {
		t.Fatal(err)
	}
	if gotFingerprint != wantFingerprint {
		t.Fatalf("reloaded fingerprint = %q, want %q", gotFingerprint, wantFingerprint)
	}
	keyResponse := httptest.NewRecorder()
	h.ProjectPGPKey(keyResponse, httptest.NewRequest(http.MethodGet, "/.well-known/pgp-key.asc", nil))
	if keyResponse.Code != http.StatusOK || strings.TrimSpace(keyResponse.Body.String()) != strings.TrimSpace(newPublic) {
		t.Fatalf("served key after rotation = (%d, %q)", keyResponse.Code, keyResponse.Body.String())
	}
	if err := os.Remove(publicPath); err != nil {
		t.Fatal(err)
	}
	securityText := httptest.NewRecorder()
	h.SecurityText(securityText, httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil))
	if strings.Contains(securityText.Body.String(), "Encryption:") {
		t.Fatalf("security.txt advertises a deleted project key: %q", securityText.Body.String())
	}
}

func TestContactTokenCaptchaAndSecurityIDLifecycles(t *testing.T) {
	h := newContactTestHandlers(t)
	e := h.contact
	now := time.Now().UTC()
	securityID := e.securityID(now.Unix() / securityWindowSeconds)
	if window, ok := e.validSecurityID(securityID, now); !ok || window != now.Unix()/securityWindowSeconds {
		t.Fatalf("validSecurityID() = (%d, %t)", window, ok)
	}
	if _, ok := e.validSecurityID("bad", now); ok {
		t.Fatal("accepted malformed security id")
	}
	if _, ok := e.validSecurityID(e.securityID(now.Unix()/securityWindowSeconds-2), now); ok {
		t.Fatal("accepted an expired security id")
	}

	token := e.formToken(now)
	if !e.verifyFormToken(token, now.Add(contactMinFillSeconds*time.Second)) || e.verifyFormToken(token, now.Add(contactMinFillSeconds*time.Second)) || !e.nonceUsed(token) {
		t.Fatal("form token was not accepted once and then rejected as a replay")
	}
	if e.verifyFormToken("malformed", now) {
		t.Fatal("accepted malformed form token")
	}

	id, question := e.newCaptcha(now)
	parts := strings.Fields(question)
	if len(parts) != 3 {
		t.Fatalf("unexpected CAPTCHA question %q", question)
	}
	a, _ := strconv.Atoi(parts[0])
	b, _ := strconv.Atoi(parts[2])
	answer := a + b
	if parts[1] == "-" {
		answer = a - b
	}
	if !e.checkCaptcha(id, strconv.Itoa(answer), now) || e.checkCaptcha(id, strconv.Itoa(answer), now) {
		t.Fatal("CAPTCHA was not accepted exactly once")
	}
	if e.checkCaptcha("missing", "0", now) {
		t.Fatal("accepted unknown CAPTCHA")
	}
}

func TestInstallationSecretGraceAcceptsInFlightContactTokens(t *testing.T) {
	h := newContactTestHandlers(t)
	e := h.contact
	now := time.Now().UTC()
	oldSecret := []byte("0123456789abcdef0123456789abcdef")
	oldEngine := &contactEngine{installation: oldSecret}
	window := now.Unix() / securityWindowSeconds
	oldID := oldEngine.securityID(window)
	oldForm := oldEngine.formToken(now)
	submission := contactSubmission{Type: "privacy", Email: "person@example.test", Subject: "Request", Message: "Details"}
	oldReview := oldEngine.reviewToken(submission)
	e.SetPreviousInstallationSecret(oldSecret, now.Add(time.Hour))
	if got, ok := e.validSecurityID(oldID, now); !ok || got != window {
		t.Fatalf("previous-key security ID = (%d,%t)", got, ok)
	}
	if !e.verifyFormToken(oldForm, now.Add(contactMinFillSeconds*time.Second)) {
		t.Fatal("previous-key form token was rejected")
	}
	if _, ok := e.verifyReviewToken(oldReview, submission, now.Add(contactReviewMinSeconds*time.Second)); !ok {
		t.Fatal("previous-key review token was rejected")
	}
	e.SetPreviousInstallationSecret(oldSecret, now.Add(-time.Second))
	if _, ok := e.validSecurityID(oldID, now); ok {
		t.Fatal("expired previous-key security ID was accepted")
	}
}

func TestContactDecodeAndValidationRules(t *testing.T) {
	jsonRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(`{"type":"privacy","name":"A","email":"a@example.test","subject":"Data request","message":"Please help","request_kind":"export","captcha_id":"challenge","captcha_answer":"42"}`))
	jsonRequest.Header.Set("Content-Type", "application/json")
	submission, err := decodeContactSubmission(jsonRequest)
	if err != nil || submission.Type != "privacy" || submission.RequestKind != "export" || submission.CaptchaAnswer != "42" {
		t.Fatalf("decode JSON submission = %+v, %v", submission, err)
	}
	providerRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(`{"captcha_response":"provider-proof"}`))
	providerRequest.Header.Set("Content-Type", "application/json")
	providerSubmission, err := decodeContactSubmission(providerRequest)
	if err != nil || providerSubmission.CaptchaResponse != "provider-proof" {
		t.Fatalf("decode API provider CAPTCHA = %+v, %v", providerSubmission, err)
	}
	legacyRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(`{"captcha":"42"}`))
	legacyRequest.Header.Set("Content-Type", "application/json")
	if _, err := decodeContactSubmission(legacyRequest); err == nil {
		t.Fatal("accepted the browser-only captcha field in the API JSON request")
	}
	if err := validateContactSubmission(submission, false); err != nil {
		t.Fatalf("valid privacy request failed validation: %v", err)
	}
	invalidEmail := submission
	invalidEmail.Email = "invalid-address"
	validationErr := validateContactSubmission(invalidEmail, false)
	if validationErr == nil {
		t.Fatal("accepted an invalid email address")
	}
	if fields := contactValidationFields(validationErr); len(fields) != 1 || fields[0] != "email" {
		t.Fatalf("invalid fields = %#v, want [email]", fields)
	}

	unknown := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(`{"type":"privacy","unknown":"field"}`))
	unknown.Header.Set("Content-Type", "application/json")
	if _, err := decodeContactSubmission(unknown); err == nil {
		t.Fatal("accepted an unknown JSON field")
	}

	form := url.Values{"type": {"dmca"}, "name": {"A"}, "email": {"a@example.test"}, "subject": {"Notice"}, "message": {"Please review"}, "reported_url": {"https://example.test/page"}, "copyrighted_work": {"Work"}, "good_faith": {"on"}, "accuracy": {"true"}, "signature": {"A"}}
	formRequest := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader(form.Encode()))
	formRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	submission, err = decodeContactSubmission(formRequest)
	if err != nil || !submission.GoodFaith || !submission.Accuracy {
		t.Fatalf("decode form submission = %+v, %v", submission, err)
	}
	if err := validateContactSubmission(submission, false); err != nil {
		t.Fatalf("valid DMCA notice failed validation: %v", err)
	}
	if contactFieldAllowed(contactSubmission{Type: "privacy"}, "reported_url", false) || !contactFieldAllowed(contactSubmission{Type: "dmca"}, "reported_url", false) {
		t.Fatal("conditional request fields are not enforced")
	}
}

func TestContactLengthLimitsCountTrimmedUnicodeCharacters(t *testing.T) {
	privacy := contactSubmission{
		Type: "privacy", Name: "Reporter", Email: "reporter@example.test",
		Subject: " " + strings.Repeat("s", 200) + " ",
		Message: " " + strings.Repeat("m", 5000) + " ", RequestKind: "export",
	}
	if err := validateContactSubmission(privacy, false); err != nil {
		t.Fatalf("privacy fields at their trimmed limits failed validation: %v", err)
	}
	security := contactSubmission{
		Name: "Reporter", Email: "reporter@example.test", Component: "Other",
		ComponentOther: " " + strings.Repeat("c", 255) + " ", Severity: "low",
		Summary: " " + strings.Repeat("s", 200) + " ", StepsToReproduce: " " + strings.Repeat("r", 10000) + " ",
		Impact: " " + strings.Repeat("i", 5000) + " ", SuggestedFix: " " + strings.Repeat("f", 5000) + " ",
		CreditPreference: "handle", CreditHandle: " " + strings.Repeat("h", 100) + " ", CoordinatedAgree: true,
	}
	if err := validateContactSubmission(security, true); err != nil {
		t.Fatalf("security fields at their trimmed limits failed validation: %v", err)
	}
}

func TestContactReviewAndAntispamState(t *testing.T) {
	h := newContactTestHandlers(t)
	e := h.contact
	submission := contactSubmission{Type: "privacy", Email: "a@example.test", Subject: "Export", Message: "Please export my data"}
	now := time.Now()
	token := e.reviewTokenAt(submission, now)
	if token == "" {
		t.Fatal("review token generation failed")
	}
	flags, ok := e.verifyReviewToken(token, submission, now.Add(contactReviewMinSeconds*time.Second))
	if !ok || flags != "" {
		t.Fatalf("verifyReviewToken() = (%q, %t)", flags, ok)
	}
	if _, ok := e.verifyReviewToken(token, submission, now.Add(contactReviewMinSeconds*time.Second)); ok {
		t.Fatal("accepted a review token twice")
	}
	if _, ok := e.verifyReviewToken(token, contactSubmission{Subject: "changed"}, now.Add(contactReviewMinSeconds*time.Second)); ok {
		t.Fatal("accepted a review token for changed fields")
	}

	for attempt := 1; attempt <= contactPerEmailLimit; attempt++ {
		if got := e.checkLimits(httptest.NewRequest(http.MethodPost, "/server/contact", nil), "a@example.test", true); got != "" {
			t.Fatalf("request %d limit result = %q", attempt, got)
		}
	}
	if got := e.checkLimits(httptest.NewRequest(http.MethodPost, "/server/contact", nil), "a@example.test", false); got != "rate_email" {
		t.Fatalf("request over fixed email limit result = %q", got)
	}
	r := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	r.RemoteAddr = "192.0.2.5:1234"
	for strike := 1; strike < 3; strike++ {
		e.addStrike(r, time.Now())
		if e.isBanned(r, time.Now()) {
			t.Fatalf("address was banned before strike %d", strike+1)
		}
	}
	e.addStrike(r, time.Now())
	if !e.isBanned(r, time.Now()) {
		t.Fatal("third strike did not ban the test address")
	}
}

func TestContactContentRulesMatchDocumentedAcceptanceCases(t *testing.T) {
	h := newContactTestHandlers(t)
	h.routes = []string{"/server/healthz", "/man/{platform}/{name}/{section}"}
	e := h.contact
	r := httptest.NewRequest(http.MethodPost, "https://example.com/server/contact", nil)
	base := contactSubmission{Type: "privacy", Name: "Reporter", Email: "reporter@example.test", Subject: "Privacy request", Message: "Please export my data"}
	cases := []struct {
		name     string
		sub      contactSubmission
		security bool
		want     string
	}{
		{name: "HTML link markup", sub: func() contactSubmission { s := base; s.Message = `<a href="https://example.com">report</a>`; return s }(), want: "markup"},
		{name: "BBCode markup", sub: func() contactSubmission { s := base; s.Message = "[url=https://example.com]report[/url]"; return s }(), want: "markup"},
		{name: "external link", sub: func() contactSubmission { s := base; s.Message = "See https://outside.example/report"; return s }(), want: "content"},
		{name: "same-host link", sub: func() contactSubmission { s := base; s.Message = "See https://example.com/server/healthz"; return s }(), want: ""},
		{name: "security allows external links", sub: func() contactSubmission {
			s := base
			s.Type = "security"
			s.Message = "Reproduction: https://outside.example/exploit"
			return s
		}(), security: true, want: ""},
		{name: "abuse URL matches route", sub: func() contactSubmission {
			s := base
			s.Type = "abuse"
			s.DMCAReason = "terms_violation"
			s.ReportedURL = "https://example.com/server/healthz"
			return s
		}(), want: ""},
		{name: "abuse URL does not match route", sub: func() contactSubmission {
			s := base
			s.Type = "abuse"
			s.DMCAReason = "terms_violation"
			s.ReportedURL = "https://example.com/not-a-route"
			return s
		}(), want: "content"},
		{name: "abuse URL cannot be API", sub: func() contactSubmission {
			s := base
			s.Type = "abuse"
			s.DMCAReason = "terms_violation"
			s.ReportedURL = "https://example.com/api/v1/search"
			return s
		}(), want: "content"},
		{name: "abuse same-host link", sub: func() contactSubmission {
			s := base
			s.Type = "abuse"
			s.DMCAReason = "terms_violation"
			s.ReportedURL = "https://example.com/server/healthz"
			s.Message = "See https://example.com/server/healthz"
			return s
		}(), want: ""},
		{name: "DMCA same-host link", sub: func() contactSubmission {
			s := base
			s.Type = "dmca"
			s.ReportedURL = "https://example.com/server/healthz"
			s.CopyrightedWork = "Work"
			s.GoodFaith, s.Accuracy, s.Signature = true, true, "Reporter"
			s.Message = "See https://example.com/server/healthz"
			return s
		}(), want: ""},
		{name: "privacy same-host link", sub: func() contactSubmission {
			s := base
			s.Message = "See https://example.com/server/healthz"
			return s
		}(), want: ""},
		{name: "DMCA external link", sub: func() contactSubmission {
			s := base
			s.Type = "dmca"
			s.ReportedURL = "https://example.com/server/healthz"
			s.CopyrightedWork = "Work"
			s.GoodFaith, s.Accuracy, s.Signature = true, true, "Reporter"
			s.Message = "See https://outside.example/report"
			return s
		}(), want: "content"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := e.checkContactContent(h, r, test.sub, test.security); got != test.want {
				t.Fatalf("checkContactContent() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestContactLinkRuleAcceptsCurrentI2PHost(t *testing.T) {
	h := newContactTestHandlers(t)
	h.SetI2PHealthBackend(testI2PHealthBackend{info: model.I2PInfo{Hostname: "project.b32.i2p"}})
	r := i2p.WithI2PRequest(httptest.NewRequest(http.MethodPost, "http://project.b32.i2p/server/contact", nil))
	if !h.contact.contactLinkAllowed(h, r, "http://project.b32.i2p/server/privacy") {
		t.Fatal("contact link rule rejected the I2P host serving the request")
	}
}

func TestReportedManPageMustExistInCatalog(t *testing.T) {
	h := newContactTestHandlers(t)
	h.routes = []string{"/man/{os}/{section}/{name}"}
	page := &model.ManPage{
		Name: "ls", Section: "1", Title: "ls", Platform: "linux", SourceFormat: "groff",
		SourceRaw: ".TH ls", ContentHTML: "<p>ls</p>", ContentText: "ls", ContentMarkdown: "# ls",
		Synopsis: "ls", Description: "List directory contents", SearchText: "ls",
	}
	if err := h.Database().InsertManPage(page); err != nil {
		t.Fatalf("insert catalog page for reported URL: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "https://example.com/server/contact", nil)
	if !h.contact.reportedRouteExists(h, r, "https://example.com/man/linux/1/ls") {
		t.Fatal("reported catalog page was rejected")
	}
	if h.contact.reportedRouteExists(h, r, "https://example.com/man/linux/1/missing") {
		t.Fatal("reported URL for a missing catalog page was accepted")
	}
}

func TestContactTokenAgeLimitsShapeAndRateAcceptanceCases(t *testing.T) {
	h := newContactTestHandlers(t)
	e := h.contact
	now := time.Now().UTC().Truncate(time.Second)
	if e.verifyFormToken(e.formToken(now), now.Add(2*time.Second)) {
		t.Fatal("accepted a form token younger than min_fill_seconds")
	}
	if !e.verifyFormToken(e.formToken(now), now.Add(3*time.Second)) {
		t.Fatal("rejected a form token at min_fill_seconds")
	}
	if e.verifyFormToken(e.formToken(now), now.Add(contactFormTokenMaxAge+time.Second)) {
		t.Fatal("accepted an expired form token")
	}
	forged := e.formToken(now)
	last := forged[len(forged)-1]
	if last == '0' {
		forged = forged[:len(forged)-1] + "1"
	} else {
		forged = forged[:len(forged)-1] + "0"
	}
	if e.verifyFormToken(forged, now.Add(3*time.Second)) {
		t.Fatal("accepted a forged form token")
	}

	submission := contactSubmission{Type: "privacy", Email: "visitor@example.test", Subject: "Request", Message: "Please help", RequestKind: "export"}
	for _, test := range []struct {
		name string
		sub  contactSubmission
	}{
		{name: "missing type", sub: contactSubmission{Email: submission.Email, Subject: submission.Subject, Message: submission.Message}},
		{name: "unsupported type", sub: contactSubmission{Type: "support", Email: submission.Email, Subject: submission.Subject, Message: submission.Message}},
		{name: "abuse requires reported URL", sub: contactSubmission{Type: "abuse", Email: submission.Email, Subject: submission.Subject, Message: submission.Message, DMCAReason: "terms_violation"}},
		{name: "DMCA requires statements and signature", sub: contactSubmission{Type: "dmca", Email: submission.Email, Subject: submission.Subject, Message: submission.Message, ReportedURL: "https://example.com/server/healthz", CopyrightedWork: "Work"}},
		{name: "DMCA requires good-faith statement", sub: contactSubmission{Type: "dmca", Email: submission.Email, Subject: submission.Subject, Message: submission.Message, ReportedURL: "https://example.com/server/healthz", CopyrightedWork: "Work", Accuracy: true, Signature: "Reporter"}},
		{name: "DMCA requires accuracy statement", sub: contactSubmission{Type: "dmca", Email: submission.Email, Subject: submission.Subject, Message: submission.Message, ReportedURL: "https://example.com/server/healthz", CopyrightedWork: "Work", GoodFaith: true, Signature: "Reporter"}},
		{name: "DMCA requires signature", sub: contactSubmission{Type: "dmca", Email: submission.Email, Subject: submission.Subject, Message: submission.Message, ReportedURL: "https://example.com/server/healthz", CopyrightedWork: "Work", GoodFaith: true, Accuracy: true}},
		{name: "rejects general type", sub: contactSubmission{Type: "general", Email: submission.Email, Subject: submission.Subject, Message: submission.Message}},
		{name: "rejects bug type", sub: contactSubmission{Type: "bug", Email: submission.Email, Subject: submission.Subject, Message: submission.Message}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateContactSubmission(test.sub, false); err == nil {
				t.Fatal("accepted invalid contact submission")
			}
		})
	}
	submission.Subject = "forged\r\nBcc: recipient@example.test"
	if reason := checkContactShape(submission, false); reason != "shape" {
		t.Fatalf("CR/LF subject reason = %q, want shape", reason)
	}

	request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	request.RemoteAddr = "192.0.2.44:1234"
	for attempt := 1; attempt <= contactPerIPLimit; attempt++ {
		if reason := e.checkLimits(request, "visitor"+strconv.Itoa(attempt)+"@example.test", true); reason != "" {
			t.Fatalf("submission %d rate limit reason = %q", attempt, reason)
		}
	}
	if reason := e.checkLimits(request, "visitor@example.test", true); reason != "rate_ip" {
		t.Fatalf("sixth submission rate limit reason = %q, want rate_ip", reason)
	}
}

func TestContactPageAndSecurityAPIResponses(t *testing.T) {
	h := newContactTestHandlers(t)
	request := httptest.NewRequest(http.MethodGet, "/server/contact", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	h.Contact(response, request)
	var formResponse map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &formResponse); err != nil || response.Code != http.StatusOK {
		t.Fatalf("contact form API response = %d %s (%v)", response.Code, response.Body.String(), err)
	}
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
		t.Fatalf("contact response headers = %v", response.Header())
	}

	security := httptest.NewRecorder()
	h.SecurityOverview(security, httptest.NewRequest(http.MethodGet, "/server/security", nil))
	if security.Code != http.StatusOK || !strings.Contains(security.Body.String(), "Security reporting") {
		t.Fatalf("security overview = %d %s", security.Code, security.Body.String())
	}
	localizedSecurityRequest := httptest.NewRequest(http.MethodGet, "/server/security", nil)
	localizedSecurityRequest.Header.Set("Accept-Language", "es")
	localizedSecurity := httptest.NewRecorder()
	h.SecurityOverview(localizedSecurity, localizedSecurityRequest)
	if localizedSecurity.Code != http.StatusOK || !strings.Contains(localizedSecurity.Body.String(), "Informar de una vulnerabilidad") || strings.Contains(localizedSecurity.Body.String(), "Report a vulnerability") {
		t.Fatalf("localized security overview = %d %s", localizedSecurity.Code, localizedSecurity.Body.String())
	}
	securityText := httptest.NewRecorder()
	securityRequest := httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil)
	securityRequest.Host = "disclosure.example.com"
	h.SecurityText(securityText, securityRequest)
	if securityText.Code != http.StatusOK || !strings.Contains(securityText.Body.String(), "Expires:") {
		t.Fatalf("security.txt = %d %s", securityText.Code, securityText.Body.String())
	}
	if !strings.Contains(securityText.Body.String(), "Policy: http://disclosure.example.com/server/security/policy") || !strings.Contains(securityText.Body.String(), "Canonical: http://disclosure.example.com/.well-known/security.txt") {
		t.Fatalf("security.txt URLs were not resolved from the request host: %q", securityText.Body.String())
	}
}

func TestContactHTMLFormsExposeOnlyTheSelectedTypeFields(t *testing.T) {
	h := newContactTestHandlers(t)
	h.contact.contacts.Admin.Email = "admin@example.test"
	mainContent := func(path string) string {
		t.Helper()
		response := httptest.NewRecorder()
		h.Contact(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, response.Code, response.Body.String())
		}
		body := response.Body.String()
		start := strings.Index(body, "<main")
		if start < 0 {
			t.Fatalf("GET %s has no main element", path)
		}
		end := strings.Index(body[start:], "</main>")
		if end < 0 {
			t.Fatalf("GET %s has an unterminated main element", path)
		}
		return body[start : start+end+len("</main>")]
	}

	chooser := mainContent("/server/contact")
	if strings.Contains(chooser, "<input") || strings.Contains(chooser, "<select") || strings.Contains(chooser, "<textarea") {
		t.Fatalf("contact chooser contains form controls: %s", chooser)
	}
	if strings.Count(chooser, "<section") != 3 || !strings.Contains(chooser, "This form is only for security reports") || !strings.Contains(chooser, "href=\"/server/contact?type=abuse\"") || !strings.Contains(chooser, "href=\"/server/contact?type=dmca\"") || !strings.Contains(chooser, "href=\"/server/contact?type=privacy\"") {
		t.Fatalf("contact chooser does not have its exact sections and offered types: %s", chooser)
	}
	if strings.Contains(chooser, "admin@example.test") {
		t.Fatalf("contact chooser exposes an administrator address: %s", chooser)
	}
	unknownType := mainContent("/server/contact?type=support")
	if unknownType != chooser {
		t.Fatalf("unknown contact type did not render the chooser; got %s", unknownType)
	}

	securityID := h.contact.securityID(time.Now().UTC().Unix() / securityWindowSeconds)
	forms := []struct {
		name     string
		path     string
		fields   []string
		required []string
		noFields []string
	}{
		{
			name: "abuse", path: "/server/contact?type=abuse",
			fields:   []string{"csrf_token", "form_token", "captcha_id", "step", "type", "website", "name", "email", "reported_url", "reason", "subject", "message", "captcha"},
			required: []string{"name", "email", "reported_url", "reason", "subject", "message", "captcha"},
			noFields: []string{"copyrighted_work", "request_kind", "summary", "steps_to_reproduce"},
		},
		{
			name: "dmca", path: "/server/contact?type=dmca",
			fields:   []string{"csrf_token", "form_token", "captcha_id", "step", "type", "website", "name", "email", "reported_url", "copyrighted_work", "good_faith", "accuracy", "signature", "subject", "message", "captcha"},
			required: []string{"name", "email", "reported_url", "copyrighted_work", "good_faith", "accuracy", "signature", "subject", "message", "captcha"},
			noFields: []string{"reason", "request_kind", "summary", "steps_to_reproduce"},
		},
		{
			name: "privacy", path: "/server/contact?type=privacy",
			fields:   []string{"csrf_token", "form_token", "captcha_id", "step", "type", "website", "name", "email", "request_kind", "subject", "message", "captcha"},
			required: []string{"name", "email", "request_kind", "subject", "message", "captcha"},
			noFields: []string{"reported_url", "reason", "copyrighted_work", "summary", "steps_to_reproduce"},
		},
		{
			name: "security", path: "/server/contact?security_id=" + url.QueryEscape(securityID),
			fields:   []string{"csrf_token", "form_token", "captcha_id", "step", "security_id", "website", "name", "email", "researcher_gpg", "component", "component_other", "reported_url", "severity", "summary", "steps_to_reproduce", "impact", "suggested_fix", "cve_requested", "disclosure_days", "credit_preference", "credit_handle", "coordinated_agreement", "captcha"},
			required: []string{"name", "email", "component", "severity", "summary", "steps_to_reproduce", "impact", "credit_preference", "coordinated_agreement", "captcha"},
			noFields: []string{"type", "reason", "request_kind", "subject", "message", "copyrighted_work"},
		},
	}
	fieldPattern := regexp.MustCompile(`(?s)<(?:input|select|textarea)\b[^>]*\bname="([^"]+)"[^>]*>`)
	for _, test := range forms {
		t.Run(test.name, func(t *testing.T) {
			main := mainContent(test.path)
			matches := fieldPattern.FindAllStringSubmatch(main, -1)
			gotFields := make([]string, 0, len(matches))
			for _, match := range matches {
				gotFields = append(gotFields, match[1])
			}
			if strings.Join(gotFields, ",") != strings.Join(test.fields, ",") {
				t.Fatalf("rendered field names = %v, want %v", gotFields, test.fields)
			}
			for _, name := range test.noFields {
				if strings.Contains(main, `name="`+name+`"`) {
					t.Errorf("%s form contains field %q from another type", test.name, name)
				}
			}
			for _, name := range test.required {
				found := false
				for _, match := range matches {
					if match[1] == name {
						found = strings.Contains(match[0], " required")
						break
					}
				}
				if !found {
					t.Errorf("required visible field %q lacks required attribute", name)
				}
			}
			for _, match := range matches {
				if strings.Contains(match[0], `type="hidden"`) && strings.Contains(match[0], " required") {
					t.Errorf("hidden field %q has a required attribute", match[1])
				}
			}
		})
	}
}

func TestContactExpiryAndHeaderSanitizing(t *testing.T) {
	e := newContactTestHandlers(t).contact
	now := time.Now().UTC()
	if got := securityExpiry(e, now); !strings.HasSuffix(got, "Z") {
		t.Fatalf("default security expiry = %q", got)
	}
	e.webSecurity.Expires = now.Add(24 * time.Hour).Format(time.RFC3339)
	if got := securityExpiry(e, now); got != now.Add(24*time.Hour).Format(time.RFC3339) {
		t.Fatalf("configured security expiry = %q", got)
	}
	if got := cleanContactHeader("  A\r\n  B\tC  "); got != "A B C" {
		t.Fatalf("cleanContactHeader() = %q", got)
	}
	if got := contactDuplicateKey(contactSubmission{Email: "A@example.test", Subject: " Hello  world ", Message: "text"}); got == "" {
		t.Fatalf("contact duplicate key = %q", got)
	}
}
