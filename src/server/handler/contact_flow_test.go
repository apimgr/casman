package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/securityreport"
	serverstore "github.com/apimgr/casman/src/server/store"
)

type contactTestMailer struct {
	to, subject, body     string
	replyTo               string
	sends                 int
	attachment            []byte
	filename, contentType string
	attachmentBody        string
}

func TestAuditSecurityReportComponentExcludesCustomResearcherText(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{input: "API", want: "API"},
		{input: "Other", want: "Other"},
		{input: "person@example.test: local setup", want: "Other"},
		{input: "<script>alert(1)</script>", want: "Other"},
	} {
		if got := auditSecurityReportComponent(test.input); got != test.want {
			t.Errorf("auditSecurityReportComponent(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestSecurityReportSuccessMessageUsesSelectedLocale(t *testing.T) {
	const trackingID = "sec_0123456789abcdef"
	h := newContactTestHandlers(t)
	for _, language := range []string{"en", "es", "fr", "de", "it", "ar"} {
		request := httptest.NewRequest(http.MethodGet, "/server/contact?lang="+language, nil)
		request.Header.Set("Accept-Language", "en")
		request.AddCookie(&http.Cookie{Name: "lang", Value: "de"})
		message := securityReportSuccessMessage(h, request, trackingID, true)
		if !strings.Contains(message, trackingID) {
			t.Errorf("%s success message omitted tracking ID: %q", language, message)
		}
		confirmation := i18n.Translate(language, "server_ui.security_report_confirmation_sent")
		if !strings.HasSuffix(message, confirmation) {
			t.Errorf("%s success message omitted translated confirmation: %q", language, message)
		}
		if language != "en" && strings.Contains(message, "We received your report") {
			t.Errorf("%s success message contains English copy: %q", language, message)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/server/contact?lang=es", nil)
	request.Header.Set("Accept-Language", "en")
	request.AddCookie(&http.Cookie{Name: "lang", Value: "de"})
	message := securityReportSuccessMessage(h, request, trackingID, false)
	if !strings.Contains(message, trackingID) || strings.Contains(message, i18n.Translate("es", "server_ui.security_report_confirmation_sent")) {
		t.Fatalf("Spanish success message without confirmation = %q", message)
	}
}

func (m *contactTestMailer) SendAttachment(to, subject, body, filename, contentType string, attachment []byte) error {
	m.to, m.subject, m.body = to, subject, body
	m.sends++
	m.filename, m.contentType = filename, contentType
	m.attachmentBody = body
	m.attachment = append([]byte(nil), attachment...)
	return nil
}

func (m *contactTestMailer) Send(to, subject, body string) error {
	m.to, m.subject, m.body = to, subject, body
	m.sends++
	return nil
}

func (m *contactTestMailer) SendWithReplyTo(to, replyTo, subject, body string) error {
	m.to, m.replyTo, m.subject, m.body = to, replyTo, subject, body
	m.sends++
	return nil
}

type contactTestSealer struct{}

func (contactTestSealer) Encrypt(plaintext []byte) ([]byte, error) {
	ciphertext := []byte("test-ciphertext:")
	for _, value := range plaintext {
		ciphertext = append(ciphertext, value^0xa5)
	}
	return ciphertext, nil
}

func TestSecurityReportSummaryContainsOnlyOperatorLookupData(t *testing.T) {
	got := securityReportSummary("en", "casman", "sec_0123456789abcdef", "high", "Other")
	for _, want := range []string{"Severity: high", "Tracking ID: sec_0123456789abcdef", "Component: Other", "casman --maintenance security show sec_0123456789abcdef"} {
		if !strings.Contains(got, want) {
			t.Errorf("summary %q missing %q", got, want)
		}
	}
	for _, forbidden := range []string{"researcher@example.test", "Steps to reproduce", "status token", "http://", "https://"} {
		if strings.Contains(got, forbidden) {
			t.Errorf("summary contains forbidden value %q: %q", forbidden, got)
		}
	}
	spanish := securityReportSummary("es", "casman", "sec_0123456789abcdef", "high", "Other")
	if !strings.Contains(spanish, "Gravedad: high") || !strings.Contains(spanish, "ID de seguimiento: sec_0123456789abcdef") {
		t.Errorf("Spanish security report summary was not localized: %q", spanish)
	}
}

func TestContactNotificationEmailUsesRequestLanguage(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.Contact.General.Email = "operator@example.test"
	mailer := &contactTestMailer{}
	engine := &contactEngine{contacts: h.cfg.Server.Contact, mailer: mailer}
	request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	request = request.WithContext(i18n.WithRequestLanguage(request.Context(), "es"))
	submission := contactSubmission{Type: "abuse", Name: "Ada", Email: "ada@example.test", Subject: "Contenido", Message: "Informe"}
	if err := engine.deliverContact(h, request, submission); err != nil {
		t.Fatalf("deliver localized contact report: %v", err)
	}
	if !strings.Contains(mailer.body, "Nombre: Ada") || !strings.Contains(mailer.body, "Correo electrónico: ada@example.test") {
		t.Fatalf("contact notification body was not localized: %q", mailer.body)
	}
	if strings.Contains(mailer.body, "Name: Ada") || strings.Contains(mailer.subject, "[casman contact]") {
		t.Fatalf("contact notification retained English labels: subject=%q body=%q", mailer.subject, mailer.body)
	}
}

func TestSecurityReportAdminFallbackNeverReceivesReportCiphertext(t *testing.T) {
	mailer := &contactTestMailer{}
	contacts := config.ContactConfig{Admin: config.ContactRoleConfig{Email: "admin@example.test"}}
	ciphertext := []byte("encrypted-report-body")
	if !deliverSecurityMaintainerNotice("en", mailer, contacts, "sec_0123456789abcdef", "critical", "API", "pgp", ciphertext) {
		t.Fatal("admin fallback notification was not sent")
	}
	if mailer.to != "admin@example.test" || mailer.attachment != nil || strings.Contains(mailer.body, string(ciphertext)) || strings.Contains(mailer.body, "researcher@example.test") {
		t.Fatalf("admin fallback disclosed report content: %+v", mailer)
	}
	for _, want := range []string{"critical", "sec_0123456789abcdef", "Component: API", "--maintenance security show sec_0123456789abcdef"} {
		if !strings.Contains(mailer.body, want) {
			t.Errorf("admin fallback summary %q missing %q", mailer.body, want)
		}
	}
}

type recordedContactNotice struct {
	to, subject, body string
	attachment        []byte
}

type recordingContactMailer struct {
	calls []recordedContactNotice
}

func (m *recordingContactMailer) Send(to, subject, body string) error {
	m.calls = append(m.calls, recordedContactNotice{to: to, subject: subject, body: body})
	return nil
}

func (m *recordingContactMailer) SendWithReplyTo(to, replyTo, subject, body string) error {
	return m.Send(to, subject, body)
}

func (m *recordingContactMailer) SendAttachment(to, subject, body, filename, contentType string, attachment []byte) error {
	m.calls = append(m.calls, recordedContactNotice{to: to, subject: subject, body: body, attachment: append([]byte(nil), attachment...)})
	return nil
}

func TestSecurityReportNotifiesOnlyTheExplicitSecurityRole(t *testing.T) {
	mailer := &recordingContactMailer{}
	contacts := config.ContactConfig{
		Security: config.ContactRoleConfig{Email: "security@example.test"},
		Admin:    config.ContactRoleConfig{Email: "admin@example.test"},
	}
	ciphertext := []byte("encrypted-report-ciphertext")
	if !deliverSecurityMaintainerNotice("en", mailer, contacts, "sec_0123456789abcdef", "critical", "API", "pgp", ciphertext) {
		t.Fatal("security report notice was not reported as sent")
	}
	if len(mailer.calls) != 1 {
		t.Fatalf("security notice call count = %d, want one security notice", len(mailer.calls))
	}
	if mailer.calls[0].to != "security@example.test" || mailer.calls[0].body != string(ciphertext) {
		t.Fatalf("explicit security mailbox notice = %+v", mailer.calls[0])
	}
}

func TestSecurityReportWebhookPayloadIsSummaryOnlyForEachRole(t *testing.T) {
	contacts := config.ContactConfig{
		Security: config.ContactRoleConfig{Webhooks: map[string]string{"generic": "https://hooks.example/security", "generic_secret": "security-signing-secret"}},
		Admin:    config.ContactRoleConfig{Webhooks: map[string]string{"slack": "https://hooks.example/admin", "slack_secret": "admin-signing-secret"}},
	}
	entries, err := securityReportWebhookEntries("en", contacts, "sec_0123456789abcdef", "critical", "API", time.Date(2026, 1, 15, 10, 30, 0, 0, time.UTC))
	if err != nil || len(entries) != 3 {
		t.Fatalf("webhook entries = %+v, %v", entries, err)
	}
	for _, entry := range entries {
		var payload map[string]any
		if err := json.Unmarshal(entry.Payload, &payload); err != nil {
			t.Fatalf("decode webhook payload: %v", err)
		}
		for _, forbidden := range []string{"researcher@example.test", "private vulnerability details", "status-token", "security-signing-secret", "admin-signing-secret", "hooks.example"} {
			if strings.Contains(string(entry.Payload), forbidden) {
				t.Errorf("%s webhook payload leaked %q: %s", entry.Role, forbidden, entry.Payload)
			}
		}
		for _, required := range []string{"security.report_received", "critical", "sec_0123456789abcdef", "Component: API", "--maintenance security show"} {
			if !strings.Contains(string(entry.Payload), required) {
				t.Errorf("%s webhook payload missing %q: %s", entry.Role, required, entry.Payload)
			}
		}
	}
}

func TestPrivacyContactQueuesSummaryAlongsideEmailDelivery(t *testing.T) {
	h := newContactTestHandlers(t)
	h.cfg.Server.Contact.General.Email = "general@example.test"
	h.cfg.Server.Contact.General.Webhooks = map[string]string{
		"generic": "https://hooks.example/private", "generic_secret": "private-signing-secret",
	}
	mailer := &contactTestMailer{}
	h.contact.mailer = mailer
	submission := contactSubmission{
		Type: "privacy", Name: "Private Person", Email: "person@example.test",
		Subject: "Sensitive subject", Message: "Private message details", RequestKind: "export",
	}
	request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	if err := h.contact.deliverContact(h, request, submission); err != nil {
		t.Fatal(err)
	}
	if mailer.to != "general@example.test" || !strings.Contains(mailer.body, "Private message details") {
		t.Fatalf("full privacy report was not delivered through email: %+v", mailer)
	}
	if count, err := h.Database().WebhookOutboxCount(context.Background()); err != nil || count != 1 {
		t.Fatalf("privacy webhook count = %d, %v", count, err)
	}
	entries, err := h.Database().ClaimWebhookOutbox(context.Background(), time.Now().UTC(), time.Minute, 1)
	if err != nil || len(entries) != 1 {
		t.Fatalf("privacy webhook claim = %+v, %v", entries, err)
	}
	for _, forbidden := range []string{"Private Person", "person@example.test", "Sensitive subject", "Private message details", "private-signing-secret", "hooks.example"} {
		if strings.Contains(string(entries[0].Payload), forbidden) {
			t.Errorf("privacy webhook summary leaked %q: %s", forbidden, entries[0].Payload)
		}
	}
	for _, required := range []string{"contact.privacy_received", "A new report in the Privacy category was received."} {
		if !strings.Contains(string(entries[0].Payload), required) {
			t.Errorf("privacy webhook summary missing %q: %s", required, entries[0].Payload)
		}
	}
}

func TestSecurityReportWebhookOnlyStillStoresEncryptedReport(t *testing.T) {
	h := newContactTestHandlers(t)
	h.cfg.Server.Contact.Security.Webhooks = map[string]string{
		"generic": "https://hooks.example/security", "generic_secret": "private-signing-secret",
	}
	h.contact.sealer = contactTestSealer{}
	submission := contactSubmission{
		Name: "Private Researcher", Email: "researcher@example.test", Component: "API", Severity: "critical",
		Summary: "Sensitive vulnerability summary", StepsToReproduce: "Private reproduction steps", Impact: "Private impact detail",
		CreditPreference: "anonymous", DisclosureDays: 90,
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	h.contact.saveSecurityReport(h, response, request, submission, time.Now().Unix()/securityWindowSeconds, nil)
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			TrackingID string `json:"tracking_id"`
		} `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil || !result.OK || result.Data.TrackingID == "" {
		t.Fatalf("webhook-only report response = %d %s", response.Code, response.Body.String())
	}
	ciphertext, algorithm, err := h.contact.store.ExportCiphertext(result.Data.TrackingID)
	if err != nil || algorithm != "aes-256-gcm" || strings.Contains(string(ciphertext), "Sensitive vulnerability summary") || strings.Contains(string(ciphertext), "researcher@example.test") {
		t.Fatalf("webhook-only report storage = alg %q body %q err %v", algorithm, ciphertext, err)
	}
	entries, err := h.Database().ClaimWebhookOutbox(context.Background(), time.Now().UTC(), time.Minute, 10)
	if err != nil || len(entries) != 1 {
		t.Fatalf("webhook-only report outbox = %+v, %v", entries, err)
	}
	for _, forbidden := range []string{"researcher@example.test", "Private Researcher", "Sensitive vulnerability summary", "Private reproduction steps", "Private impact detail", "private-signing-secret", "hooks.example"} {
		if strings.Contains(string(entries[0].Payload), forbidden) {
			t.Errorf("webhook-only report payload leaked %q: %s", forbidden, entries[0].Payload)
		}
	}
}

func TestContactAPITwoStepSubmissionDeliversOnlyAfterConfirmation(t *testing.T) {
	h := newContactTestHandlers(t)
	mailer := &contactTestMailer{}
	h.contact.mailer = mailer
	now := time.Now()
	captchaID, question := h.contact.newCaptcha(now)
	parts := strings.Fields(question)
	if len(parts) != 3 {
		t.Fatalf("unexpected CAPTCHA question %q", question)
	}
	a, err := strconv.Atoi(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	b, err := strconv.Atoi(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	answer := a + b
	if parts[1] == "-" {
		answer = a - b
	}
	submission := contactSubmission{
		Name: "Example Visitor", Email: "visitor@example.test", Type: "privacy",
		Subject: "Export request", Message: "Please export my data.", RequestKind: "export",
		FormToken: h.contact.formToken(now.Add(-contactMinFillSeconds * time.Second)), CaptchaID: captchaID, Captcha: strconv.Itoa(answer),
	}
	request := func(s contactSubmission) *httptest.ResponseRecorder {
		values := map[string]interface{}{
			"name": s.Name, "email": s.Email, "type": s.Type, "subject": s.Subject,
			"message": s.Message, "request_kind": s.RequestKind, "form_token": s.FormToken,
			"captcha_id": s.CaptchaID, "captcha_answer": s.Captcha,
		}
		if s.Step != "" {
			values["step"] = s.Step
		}
		if s.ReviewToken != "" {
			values["review_token"] = s.ReviewToken
		}
		if s.Confirmed {
			values["confirmed"] = true
		}
		body, err := json.Marshal(values)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json")
		w := httptest.NewRecorder()
		h.Contact(w, r)
		return w
	}
	var first struct {
		OK   bool `json:"ok"`
		Data struct {
			FormToken   string `json:"form_token"`
			ReviewToken string `json:"review_token"`
		} `json:"data"`
	}
	firstResponse := request(submission)
	if firstResponse.Code != http.StatusOK || json.Unmarshal(firstResponse.Body.Bytes(), &first) != nil || !first.OK || first.Data.FormToken == "" || first.Data.ReviewToken == "" {
		t.Fatalf("review response = %d %s", firstResponse.Code, firstResponse.Body.String())
	}
	if mailer.to != "" {
		t.Fatal("report delivered before explicit confirmation")
	}

	submission.Step = "confirm"
	submission.FormToken = first.Data.FormToken
	submission.ReviewToken = first.Data.ReviewToken
	submission.Confirmed = true
	time.Sleep(time.Duration(contactReviewMinSeconds) * time.Second)
	confirmed := request(submission)
	if confirmed.Code != http.StatusOK || !strings.Contains(confirmed.Body.String(), `"ok": true`) {
		t.Fatalf("confirmation response = %d %s", confirmed.Code, confirmed.Body.String())
	}
	if mailer.to != "general@example.test" || mailer.sends != 1 || !strings.Contains(mailer.subject, "Export request") || !strings.Contains(mailer.body, "Please export my data.") {
		t.Fatalf("confirmed report was not delivered to configured contact: %+v", mailer)
	}
	if replay := request(submission); replay.Code != http.StatusBadRequest {
		t.Fatalf("replayed review token status = %d, want 400", replay.Code)
	}
}

func TestContactHoneypotGetsNormalReviewAndSilentSuccess(t *testing.T) {
	h := newContactTestHandlers(t)
	mailer := &contactTestMailer{}
	h.contact.mailer = mailer
	form := url.Values{
		"name": {"Example Visitor"}, "email": {"visitor@example.test"}, "type": {"privacy"},
		"subject": {"Export request"}, "message": {"Please export my data."},
		"request_kind": {"export"}, "form_token": {h.contact.formToken(time.Now().Add(-contactMinFillSeconds * time.Second))},
		"website": {"filled-by-bot"},
	}
	post := func(values url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "https://example.com/server/contact", strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "https://example.com")
		response := httptest.NewRecorder()
		h.Contact(response, request)
		return response
	}
	first := post(form)
	tokenStart := strings.Index(first.Body.String(), `name="review_token" value="`)
	if first.Code != http.StatusOK || tokenStart < 0 {
		t.Fatalf("honeypot review response = %d %s", first.Code, first.Body.String())
	}
	tokenStart += len(`name="review_token" value="`)
	tokenEnd := strings.IndexByte(first.Body.String()[tokenStart:], '"')
	if tokenEnd <= 0 {
		t.Fatalf("honeypot review token missing: %s", first.Body.String())
	}
	reviewToken := first.Body.String()[tokenStart : tokenStart+tokenEnd]
	if mailer.to != "" {
		t.Fatalf("honeypot delivered before confirmation: %+v", mailer)
	}
	form["step"] = []string{"confirm"}
	form["review_token"] = []string{reviewToken}
	form["confirmed"] = []string{"true"}
	time.Sleep(time.Duration(contactReviewMinSeconds) * time.Second)
	confirmed := post(form)
	if confirmed.Code != http.StatusOK || !strings.Contains(confirmed.Body.String(), "Report received") {
		t.Fatalf("honeypot confirmation response = %d %s", confirmed.Code, confirmed.Body.String())
	}
	if mailer.to != "" {
		t.Fatalf("honeypot delivered after silent confirmation: %+v", mailer)
	}
}

func TestSecurityContactConfirmationStoresEncryptedReport(t *testing.T) {
	h := newContactTestHandlers(t)
	store, _, err := securityreport.Open(filepath.Join(t.TempDir(), "reports.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close security report store: %v", err)
		}
	}()
	h.contact.store = store
	var auditEvent serverstore.AuditEvent
	h.contact.audit = func(event serverstore.AuditEvent) error {
		auditEvent = event
		return nil
	}
	h.contact.sealer = contactTestSealer{}
	mailer := &contactTestMailer{}
	h.contact.mailer = mailer
	h.cfg.Server.Contact.Security.Email = "security@example.test"
	window := time.Now().Unix() / securityWindowSeconds
	captchaID, question := h.contact.newCaptcha(time.Now())
	parts := strings.Fields(question)
	left, _ := strconv.Atoi(parts[0])
	right, _ := strconv.Atoi(parts[2])
	answer := left + right
	if parts[1] == "-" {
		answer = left - right
	}
	submission := contactSubmission{
		Name: "Security Researcher", Email: "researcher@example.test", SecurityID: h.contact.securityID(window),
		Component: "API", Severity: "high", Summary: "A reportable API issue",
		StepsToReproduce: "Send this request.", Impact: "Private data could be exposed.",
		CreditPreference: "anonymous", CoordinatedAgree: true, DisclosureDays: 90,
		FormToken: h.contact.formToken(time.Now().Add(-contactMinFillSeconds * time.Second)), CaptchaID: captchaID, Captcha: strconv.Itoa(answer),
	}
	request := func(s contactSubmission) *httptest.ResponseRecorder {
		values := map[string]interface{}{
			"name": s.Name, "email": s.Email, "security_id": s.SecurityID,
			"component": s.Component, "severity": s.Severity, "summary": s.Summary,
			"steps_to_reproduce": s.StepsToReproduce, "impact": s.Impact,
			"credit_preference": s.CreditPreference, "coordinated_agreement": s.CoordinatedAgree,
			"disclosure_days": s.DisclosureDays, "form_token": s.FormToken,
			"captcha_id": s.CaptchaID, "captcha_answer": s.Captcha,
		}
		if s.Step != "" {
			values["step"] = s.Step
		}
		if s.ReviewToken != "" {
			values["review_token"] = s.ReviewToken
		}
		if s.Confirmed {
			values["confirmed"] = true
		}
		body, err := json.Marshal(values)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Accept-Language", "fr-CA,fr;q=0.9,en;q=0.5")
		w := httptest.NewRecorder()
		h.Contact(w, r)
		return w
	}
	var first struct {
		Data struct {
			ReviewToken string `json:"review_token"`
		} `json:"data"`
	}
	response := request(submission)
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &first) != nil || first.Data.ReviewToken == "" {
		t.Fatalf("security review response = %d %s", response.Code, response.Body.String())
	}
	submission.Step, submission.ReviewToken, submission.Confirmed = "confirm", first.Data.ReviewToken, true
	time.Sleep(time.Duration(contactReviewMinSeconds) * time.Second)
	response = request(submission)
	var completed struct {
		Data struct {
			TrackingID string `json:"tracking_id"`
		} `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &completed) != nil || len(completed.Data.TrackingID) != 20 {
		t.Fatalf("security confirmation response = %d %s", response.Code, response.Body.String())
	}
	if completed.Data.TrackingID[:4] != "sec_" {
		t.Fatalf("tracking ID = %q", completed.Data.TrackingID)
	}
	var auditDetails map[string]string
	if auditEvent.Action != "security.report_received" || auditEvent.Category != "security" || json.Unmarshal([]byte(auditEvent.Details), &auditDetails) != nil {
		t.Fatalf("security report audit event = %#v", auditEvent)
	}
	if auditDetails["tracking_id"] != completed.Data.TrackingID || auditDetails["severity"] != "high" || auditDetails["component"] != "API" {
		t.Fatalf("security report audit details = %#v", auditDetails)
	}
	if mailer.filename != completed.Data.TrackingID+".enc" || mailer.contentType != "application/octet-stream" || !strings.Contains(mailer.attachmentBody, "AES-256-GCM") || len(mailer.attachment) == 0 || strings.Contains(string(mailer.attachment), submission.Email) {
		t.Fatalf("AES fallback notification is not an encrypted attachment: filename=%q type=%q body=%q attachment=%q", mailer.filename, mailer.contentType, mailer.attachmentBody, mailer.attachment)
	}
	ciphertext, algorithm, err := store.ExportCiphertext(completed.Data.TrackingID)
	if err != nil || algorithm != "aes-256-gcm" || strings.Contains(string(ciphertext), submission.Email) || !strings.HasPrefix(string(ciphertext), "test-ciphertext:") {
		t.Fatalf("stored report is not encrypted: alg=%q body=%q err=%v", algorithm, ciphertext, err)
	}
	reports, err := store.List("")
	if err != nil || len(reports) != 1 || reports[0].Severity != "high" {
		t.Fatalf("stored report metadata = %+v, %v", reports, err)
	}
	if !strings.Contains(mailer.body, completed.Data.TrackingID) || !strings.Contains(mailer.body, "Votre signalement de sécurité") {
		t.Fatalf("researcher acknowledgment did not include a private status URL: %q", mailer.body)
	}
	statusIndex := strings.LastIndex(mailer.body, "http")
	if statusIndex < 0 {
		t.Fatalf("researcher acknowledgment omitted the status URL: %q", mailer.body)
	}
	statusLine := strings.TrimSpace(mailer.body[statusIndex:])
	statusURL, err := url.Parse(statusLine)
	if err != nil || statusURL.Path != "/server/security/report/"+completed.Data.TrackingID || statusURL.Query().Get("token") == "" {
		t.Fatalf("researcher status URL = %q, parse error = %v", statusLine, err)
	}
	if language, err := store.ResearcherLanguage(completed.Data.TrackingID); err != nil || language != "fr" {
		t.Fatalf("stored researcher language = %q, %v", language, err)
	}
	headRequest := httptest.NewRequest(http.MethodHead, statusURL.String(), nil)
	headResponse := httptest.NewRecorder()
	h.SecurityReportStatus(headResponse, headRequest)
	if headResponse.Code != http.StatusOK || headResponse.Header().Get("Cache-Control") != "no-store" || headResponse.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("status HEAD response = %d, headers = %v", headResponse.Code, headResponse.Header())
	}
	statusRequest := httptest.NewRequest(http.MethodGet, statusURL.String(), nil)
	statusResponse := httptest.NewRecorder()
	h.SecurityReportStatus(statusResponse, statusRequest)
	if statusResponse.Code != http.StatusOK || statusResponse.Header().Get("Cache-Control") != "no-store" || statusResponse.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("status page response = %d, headers = %v", statusResponse.Code, statusResponse.Header())
	}
	for _, value := range []string{completed.Data.TrackingID, "Status: <strong>received</strong>"} {
		if !strings.Contains(statusResponse.Body.String(), value) {
			t.Errorf("status page omitted %q: %s", value, statusResponse.Body.String())
		}
	}
	for _, privateValue := range []string{submission.Email, submission.Summary, submission.Impact} {
		if strings.Contains(statusResponse.Body.String(), privateValue) {
			t.Errorf("status page exposed report content %q", privateValue)
		}
	}
	reusedStatus := httptest.NewRecorder()
	h.SecurityReportStatus(reusedStatus, httptest.NewRequest(http.MethodGet, statusURL.String(), nil))
	if reusedStatus.Code != http.StatusNotFound {
		t.Fatalf("same-day status-token reuse returned %d, want 404", reusedStatus.Code)
	}
}
