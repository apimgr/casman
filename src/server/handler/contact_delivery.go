package handler

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/notify"
	"github.com/apimgr/casman/src/server/securityreport"
	serverstore "github.com/apimgr/casman/src/server/store"
	"github.com/apimgr/casman/src/server/template"
	emailtemplate "github.com/apimgr/casman/src/server/template/email"
)

func (e *contactEngine) deliverContact(h *Handlers, r *http.Request, s contactSubmission) error {
	contacts := e.contacts
	if active := h.ConfigSnapshot(); active != nil {
		contacts = active.Server.Contact
	}
	var role string
	switch s.Type {
	case "abuse", "dmca":
		role = "abuse"
	case "privacy":
		role = "general"
	default:
		return fmt.Errorf("unsupported contact report type")
	}
	recipient := strings.TrimSpace(contacts.General.Email)
	if role == "abuse" {
		recipient = strings.TrimSpace(contacts.Abuse.Email)
	}
	if s.Type == "privacy" {
		recipient = strings.TrimSpace(contacts.DPO.Email)
	}
	if recipient == "" {
		recipient = strings.TrimSpace(contacts.General.Email)
	}
	if recipient == "" {
		recipient = strings.TrimSpace(contacts.Admin.Email)
	}
	targets := notify.ResolveWebhookTargets(contacts, role)
	mailReady := e.mailer != nil && recipient != ""
	if !mailReady {
		return fmt.Errorf("contact mail delivery is not configured")
	}
	language := e.researcherLanguage(r)
	translate := func(key string) string { return i18n.Translate(language, key) }
	translateOption := func(prefix, value string) string {
		if value == "" {
			return ""
		}
		return translate(prefix + value)
	}
	booleanText := func(value bool) string {
		if value {
			return translate("common.yes")
		}
		return translate("common.no")
	}
	body := i18n.TranslateFormat(language, "email.contact_report_body", map[string]string{
		"name_label": translate("server_ui.contact_fields.name"), "name": s.Name,
		"email_label": translate("server_ui.contact_fields.email"), "email": s.Email,
		"type_label": translate("server_ui.contact_fields.type"), "type": translateOption("server_ui.contact_options.type_", s.Type),
		"subject_label": translate("server_ui.contact_fields.subject"), "subject": s.Subject,
		"reported_url_label": translate("server_ui.contact_fields.reported_url"), "reported_url": s.ReportedURL,
		"reason_label": translate("server_ui.contact_fields.reason"), "reason": translateOption("server_ui.contact_options.reason_", s.DMCAReason),
		"copyrighted_work_label": translate("server_ui.contact_fields.copyrighted_work"), "copyrighted_work": s.CopyrightedWork,
		"good_faith_label": translate("server_ui.contact_fields.good_faith"), "good_faith": booleanText(s.GoodFaith),
		"accuracy_label": translate("server_ui.contact_fields.accuracy"), "accuracy": booleanText(s.Accuracy),
		"signature_label": translate("server_ui.contact_fields.signature"), "signature": s.Signature,
		"request_kind_label": translate("server_ui.contact_fields.request_kind"), "request_kind": translateOption("server_ui.contact_options.request_kind_", s.RequestKind),
		"message_label": translate("server_ui.contact_fields.message"), "message": s.Message,
	})
	mailSubject := i18n.TranslateFormat(language, "email.contact_report_subject", map[string]string{"app_name": config.ProjectName, "subject": cleanContactHeader(s.Subject)})
	if err := e.mailer.SendWithReplyTo(recipient, strings.TrimSpace(s.Email), mailSubject, body); err != nil {
		return err
	}
	if len(targets) > 0 {
		if h.Database() == nil {
			return fmt.Errorf("contact webhook storage is unavailable")
		}
		appURL := ""
		if r != nil {
			appURL = strings.TrimSuffix(h.BuildURL(r, "/"), "/")
		}
		event := notify.WebhookEvent{
			Role: role, Event: "contact." + s.Type + "_received", Subject: i18n.Translate(language, "server_ui.contact_notifications.subject"),
			Body: i18n.TranslateFormat(language, "server_ui.contact_notifications.body", map[string]string{"type": i18n.Translate(language, "server_ui.contact_options.type_"+s.Type)}), Severity: "info", Timestamp: time.Now().UTC().Truncate(time.Second),
			ProjectName: config.ProjectName, ProjectVersion: h.version, AppURL: appURL,
		}
		entries, err := notify.BuildWebhookOutboxEntries(event, targets)
		if err != nil {
			return err
		}
		queueContext := context.Background()
		if r != nil {
			queueContext = r.Context()
		}
		if err := h.Database().QueueWebhookOutboxBatch(queueContext, entries); err != nil {
			return fmt.Errorf("queue contact webhook summary")
		}
	}
	return nil
}

func (e *contactEngine) saveSecurityReport(h *Handlers, w http.ResponseWriter, r *http.Request, s contactSubmission, window int64, releaseLock func() error) {
	lockRelease := releaseLock
	defer func() {
		if lockRelease != nil {
			_ = lockRelease()
		}
	}()
	if e.store == nil || e.sealer == nil {
		e.validationError(h, w, r, s, "The report service is unavailable.")
		return
	}
	trackingBytes := make([]byte, 8)
	if _, err := rand.Read(trackingBytes); err != nil {
		e.validationError(h, w, r, s, "The report could not be accepted.")
		return
	}
	trackingID := "sec_" + hex.EncodeToString(trackingBytes)
	researcherKey, err := e.researcherKey(s.ResearcherGPG)
	if err != nil {
		e.validationError(h, w, r, s, "Enter a valid, current OpenPGP encryption key or HTTPS key URL.")
		return
	}
	researcherPublicKey, err := armoredResearcherKey(researcherKey)
	if err != nil {
		e.validationError(h, w, r, s, "The report could not be accepted.")
		return
	}
	component := s.Component
	if component == "Other" {
		component = strings.TrimSpace(s.ComponentOther)
	}
	reportContent := struct {
		Name             string `json:"name"`
		Email            string `json:"email"`
		ResearcherGPG    string `json:"researcher_gpg,omitempty"`
		Component        string `json:"component"`
		ReportedURL      string `json:"reported_url,omitempty"`
		Severity         string `json:"severity"`
		Summary          string `json:"summary"`
		StepsToReproduce string `json:"steps_to_reproduce"`
		Impact           string `json:"impact"`
		SuggestedFix     string `json:"suggested_fix,omitempty"`
		CVERequested     bool   `json:"cve_requested"`
		DisclosureDays   int    `json:"disclosure_days"`
		CreditPreference string `json:"credit_preference"`
		CreditHandle     string `json:"credit_handle,omitempty"`
		AppVersion       string `json:"app_version"`
		CommitHash       string `json:"commit_hash"`
		Timestamp        string `json:"timestamp"`
		RequestUserAgent string `json:"request_user_agent"`
	}{s.Name, s.Email, s.ResearcherGPG, component, s.ReportedURL, s.Severity, s.Summary, s.StepsToReproduce, s.Impact, s.SuggestedFix, s.CVERequested, s.DisclosureDays, s.CreditPreference, s.CreditHandle, h.version, h.commitID, time.Now().UTC().Format(time.RFC3339), cleanLog(r.UserAgent())}
	body, _ := json.Marshal(reportContent)
	bodyCipher, err := e.sealer.Encrypt(body)
	bodyAlgorithm := "aes-256-gcm"
	projectPGP, keyFingerprint := e.projectPGPSnapshot()
	if projectPGP != nil {
		bodyCipher, err = securityreport.EncryptArmored(projectPGP, body)
		bodyAlgorithm = "pgp"
	}
	if err != nil {
		e.validationError(h, w, r, s, "The report could not be accepted.")
		return
	}
	contactPlain, _ := json.Marshal(map[string]string{"email": s.Email, "researcher_gpg": researcherPublicKey})
	contactCipher, err := e.sealer.Encrypt(contactPlain)
	if err != nil {
		e.validationError(h, w, r, s, "The report could not be accepted.")
		return
	}
	statusTokenBytes := make([]byte, 32)
	if _, err := rand.Read(statusTokenBytes); err != nil {
		e.validationError(h, w, r, s, "The report could not be accepted.")
		return
	}
	statusToken := base64.RawURLEncoding.EncodeToString(statusTokenBytes)
	tokenHash := sha256.Sum256([]byte(statusToken))
	creditName := ""
	switch s.CreditPreference {
	case "name":
		creditName = s.Name
	case "handle":
		creditName = s.CreditHandle
	}
	creditPreference := s.CreditPreference
	if creditPreference == "anonymous" {
		creditPreference = "anon"
	}
	if bodyAlgorithm != "pgp" {
		keyFingerprint = ""
	}
	contacts := e.contacts
	if active := h.ConfigSnapshot(); active != nil {
		contacts = active.Server.Contact
	}
	language := e.researcherLanguage(r)
	webhookEntries, err := securityReportWebhookEntries(language, contacts, trackingID, s.Severity, s.Component, time.Now().UTC())
	if err != nil {
		e.validationError(h, w, r, s, "The report could not be accepted.")
		return
	}
	if err := e.store.SaveWithOutbox(securityreport.Report{TrackingID: trackingID, IDWindow: window, Severity: s.Severity, Component: component, Body: bodyCipher, BodyAlgorithm: bodyAlgorithm, KeyFingerprint: keyFingerprint, Contact: contactCipher, TokenHash: hex.EncodeToString(tokenHash[:]), CreditPref: creditPreference, CreditName: creditName, CVE: s.CVERequested, ResearcherLanguage: e.researcherLanguage(r)}, webhookEntries); err != nil {
		e.validationError(h, w, r, s, "The report could not be accepted.")
		return
	}
	if releaseLock != nil {
		if err := releaseLock(); err != nil {
			log.Printf("WARN: OpenPGP operation lock release failed after report persistence: %v", err)
		}
		lockRelease = nil
	}
	emailNotified := deliverSecurityMaintainerNotice(language, e.mailer, contacts, trackingID, s.Severity, s.Component, bodyAlgorithm, bodyCipher)
	notified := emailNotified || len(webhookEntries) > 0
	statusURL := h.BuildURL(r, "/server/security/report/"+url.PathEscape(trackingID)) + "?token=" + url.QueryEscape(statusToken)
	appURL := strings.TrimSuffix(h.BuildURL(r, "/"), "/")
	fqdn := ""
	if parsedURL, parseErr := url.Parse(appURL); parseErr == nil {
		fqdn = parsedURL.Hostname()
	}
	acknowledgment := ""
	ackSubject := "[casman security] Report received"
	ackSource, templateErr := emailtemplate.Load(filepath.Join(e.configDir, "template", "email"), "security_report_ack")
	if templateErr == nil {
		language := e.researcherLanguage(r)
		ackSubject, acknowledgment, templateErr = emailtemplate.Render(ackSource, map[string]string{
			"app_name": config.ProjectName, "app_url": appURL, "fqdn": fqdn, "timestamp": i18n.FormatTime(r, time.Now(), language),
			"year": time.Now().UTC().Format("2006"), "tracking_id": trackingID, "status_url": statusURL,
			"localized_subject": i18n.TranslateFormat(language, "email.security_report_ack_subject", map[string]string{"app_name": config.ProjectName}),
			"localized_body": i18n.TranslateFormat(language, "email.security_report_ack_body", map[string]string{
				"tracking_id": trackingID, "status_url": statusURL, "app_name": config.ProjectName, "fqdn": fqdn, "app_url": appURL,
			}),
		})
	}
	if templateErr != nil {
		log.Printf("WARN: security report acknowledgment template could not be rendered: %v", templateErr)
		acknowledgment = ""
	}
	if researcherKey != nil {
		ciphertext, encryptErr := securityreport.EncryptArmored(researcherKey, []byte(acknowledgment))
		if encryptErr != nil {
			acknowledgment = ""
		} else {
			acknowledgment = string(ciphertext)
		}
	}
	acknowledged := e.mailer != nil && acknowledgment != "" && e.mailer.Send(s.Email, ackSubject, acknowledgment) == nil
	e.securityAudit(r, "security.report_received", "info", true, map[string]string{
		"tracking_id": trackingID, "notified": strconv.FormatBool(notified),
		"severity": s.Severity, "component": auditSecurityReportComponent(s.Component),
	})
	message := securityReportSuccessMessage(h, r, trackingID, acknowledged)
	e.success(h, w, r, message, trackingID)
}

func securityReportSuccessMessage(h *Handlers, r *http.Request, trackingID string, acknowledged bool) string {
	language := h.LanguageForRequest(r)
	message := i18n.TranslateFormat(language, "server_ui.security_report_success", map[string]string{"tracking_id": trackingID})
	if acknowledged {
		message += " " + i18n.Translate(language, "server_ui.security_report_confirmation_sent")
	}
	return message
}

func auditSecurityReportComponent(component string) string {
	switch strings.TrimSpace(component) {
	case "Man page catalog", "Web interface", "Search", "API", "CLI", "Tor", "I2P":
		return strings.TrimSpace(component)
	default:
		return "Other"
	}
}

func securityReportWebhookEntries(language string, contacts config.ContactConfig, trackingID, reportSeverity, component string, timestamp time.Time) ([]serverstore.WebhookOutboxEntry, error) {
	severity := "info"
	switch reportSeverity {
	case "critical":
		severity = "critical"
	case "high", "medium":
		severity = "warning"
	}
	body := securityReportSummary(language, config.ProjectName, trackingID, reportSeverity, component)
	entries := make([]serverstore.WebhookOutboxEntry, 0)
	for _, role := range []string{"security", "admin"} {
		targets := notify.ResolveWebhookTargets(contacts, role)
		event := notify.WebhookEvent{
			Role: role, Event: "security.report_received", Subject: i18n.Translate(language, "server_ui.contact_notifications.security_subject"), Body: body,
			Severity: severity, Timestamp: timestamp.UTC().Truncate(time.Second), ProjectName: config.ProjectName,
		}
		roleEntries, err := notify.BuildWebhookOutboxEntries(event, targets)
		if err != nil {
			return nil, err
		}
		entries = append(entries, roleEntries...)
	}
	return entries, nil
}

func securityReportSummary(language, projectName, trackingID, severity, component string) string {
	return i18n.TranslateFormat(language, "server_ui.contact_notifications.security_body", map[string]string{
		"severity": severity, "tracking_id": trackingID, "component": cleanContactHeader(component), "app_name": projectName,
	})
}

func deliverSecurityMaintainerNotice(language string, mailer contactMailer, contacts config.ContactConfig, trackingID, severity, component, bodyAlgorithm string, bodyCipher []byte) bool {
	if mailer == nil {
		return false
	}
	subject := i18n.TranslateFormat(language, "server_ui.contact_notifications.security_maintainer_subject", map[string]string{"tracking_id": trackingID})
	securityRecipient := strings.TrimSpace(contacts.Security.Email)
	adminRecipient := strings.TrimSpace(contacts.Admin.Email)
	if securityRecipient != "" {
		if bodyAlgorithm == "aes-256-gcm" {
			return mailer.SendAttachment(securityRecipient, subject, i18n.Translate(language, "server_ui.contact_notifications.encrypted_notice"), trackingID+".enc", "application/octet-stream", bodyCipher) == nil
		}
		return mailer.Send(securityRecipient, subject, string(bodyCipher)) == nil
	}
	if adminRecipient == "" {
		return false
	}
	return mailer.Send(adminRecipient, subject, securityReportSummary(language, config.ProjectName, trackingID, severity, component)) == nil
}

func (e *contactEngine) success(h *Handlers, w http.ResponseWriter, r *http.Request, message, trackingID string) {
	if wantsResponseFormat(r, "json") {
		data := map[string]string{}
		if trackingID != "" {
			data["tracking_id"] = trackingID
		} else {
			data["message"] = message
		}
		h.jsonResponse(w, map[string]interface{}{"ok": true, "data": data}, http.StatusOK)
		return
	}
	data := template.ContactData{Title: i18n.Translate(h.LanguageForRequest(r), "server_ui.report_received"), Success: message, SecurityURL: h.BuildURL(r, "/server/security")}
	h.renderTemplate(w, r, "contact.html", data, http.StatusOK)
}

func (e *contactEngine) validationError(h *Handlers, w http.ResponseWriter, r *http.Request, s contactSubmission, message string, invalidFields ...string) {
	if wantsResponseFormat(r, "json") {
		h.apiError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", e.contactRetryDetails(r))
		return
	}
	data := e.formData(h, r, s.SecurityID, s, "form", "", localizeContactError(h.LanguageForRequest(r), message))
	if len(invalidFields) > 0 {
		data.Error = i18n.Translate(h.LanguageForRequest(r), "server_ui.validation_invalid")
		data.InvalidFields = make(map[string]bool, len(invalidFields))
		for _, field := range invalidFields {
			data.InvalidFields[field] = true
		}
	}
	h.renderTemplate(w, r, "contact.html", data, http.StatusBadRequest)
}

func (e *contactEngine) contactRetryDetails(r *http.Request) map[string]any {
	now := time.Now()
	return map[string]any{
		"form_token": e.formToken(now),
		"captcha":    e.captchaDescriptor(r, now),
	}
}

func (e *contactEngine) captchaUnavailable(h *Handlers, w http.ResponseWriter, r *http.Request, s contactSubmission) {
	if wantsResponseFormat(r, "json") {
		h.apiError(w, r, http.StatusServiceUnavailable, "CAPTCHA_UNAVAILABLE", e.contactRetryDetails(r))
		return
	}
	h.renderTemplate(w, r, "contact.html", e.formData(h, r, s.SecurityID, s, "form", "", i18n.Translate(h.LanguageForRequest(r), "server_ui.contact_errors.captcha_unavailable")), http.StatusServiceUnavailable)
}

func (e *contactEngine) rateError(h *Handlers, w http.ResponseWriter, r *http.Request, submission contactSubmission) {
	window, err := time.ParseDuration(e.config.Antispam.Window)
	if err != nil || window <= 0 {
		window = time.Hour
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(window.Seconds())))
	if wantsResponseFormat(r, "json") {
		h.apiError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", e.contactRetryDetails(r))
		return
	}
	h.renderTemplate(w, r, "contact.html", e.formData(h, r, submission.SecurityID, submission, "form", "", i18n.Translate(h.LanguageForRequest(r), "server_ui.contact_errors.rate_limited")), http.StatusTooManyRequests)
}

func localizeContactError(language, message string) string {
	keys := map[string]string{
		"submitted fields are invalid":                                 "invalid_submission",
		"Please submit the form from this site.":                          "same_site",
		"Please check the submitted fields.":                              "invalid_submission",
		"Please wait a moment and submit again.":                          "wait_before_submit",
		"Please complete the challenge.":                                  "complete_challenge",
		"Enter a valid, current OpenPGP encryption key or HTTPS key URL.": "invalid_researcher_key",
		"Your message could not be sent.":                                 "message_rejected",
		"Please read the details and confirm.":                            "confirm_review",
		"The report service is unavailable.":                              "service_unavailable",
		"The report could not be accepted.":                               "report_not_accepted",
		"The report could not be delivered. Please try again later.":      "delivery_failed",
	}
	key, ok := keys[message]
	if !ok {
		return message
	}
	return i18n.Translate(language, "server_ui.contact_errors."+key)
}
