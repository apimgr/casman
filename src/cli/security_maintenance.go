package cli

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/notify"
	"github.com/apimgr/casman/src/secret"
	"github.com/apimgr/casman/src/server"
	serverlogging "github.com/apimgr/casman/src/server/logging"
	"github.com/apimgr/casman/src/server/securityreport"
	"github.com/apimgr/casman/src/server/store"
	emailtemplate "github.com/apimgr/casman/src/server/template/email"
	"github.com/apimgr/casman/src/smtp"
	"github.com/apimgr/casman/src/ssl"
)

func handleMaintenanceSecurity(cfg *CLIConfig, appCfg *config.Config) int {
	return handleMaintenanceSecurityWithAuthorization(cfg, appCfg, authorizeMaintenancePGP)
}

func handleMaintenanceSecurityWithAuthorization(cfg *CLIConfig, appCfg *config.Config, authorize func(string, string) (bool, error)) int {
	language := maintenanceLanguage(cfg, appCfg)
	if len(cfg.MaintenanceArgs) == 0 {
		fmt.Fprintln(os.Stderr, i18n.Translate(language, "cli.security_maintenance.usage"))
		return 1
	}
	if authorized, err := authorize(appCfg.Paths.ConfigDir, language); err != nil || !authorized {
		if err == nil {
			err = fmt.Errorf("operator token is invalid")
		}
		fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "authorization_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	store, _, err := openPGPStore(appCfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "storage_unavailable", map[string]string{"error": err.Error()}))
		return 1
	}
	defer func() { _ = store.Close() }()
	action := cfg.MaintenanceArgs[0]
	switch action {
	case "list":
		status := ""
		for index := 1; index+1 < len(cfg.MaintenanceArgs); index++ {
			if cfg.MaintenanceArgs[index] == "--status" {
				status = cfg.MaintenanceArgs[index+1]
			}
		}
		entries, err := store.List(status)
		if err != nil {
			fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "list_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		for _, item := range entries {
			fmt.Printf("%s\t%s\t%s\t%s\t%s\t%s\n", item.TrackingID, item.Status, item.Severity, item.Component, maintenanceTimestamp(item.CreatedAt, language), maintenanceTimestamp(item.UpdatedAt, language))
		}
		return 0
	case "show":
		if len(cfg.MaintenanceArgs) < 2 {
			fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "usage_show", nil))
			return 1
		}
		item, err := store.Show(cfg.MaintenanceArgs[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "read_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		_, _ = fmt.Fprintln(os.Stdout, i18n.TranslateFormat(language, "cli.security_maintenance.report_details", map[string]string{
			"tracking_id": item.TrackingID, "status": item.Status, "severity": item.Severity,
			"component": item.Component, "created": maintenanceTimestamp(item.CreatedAt, language), "updated": maintenanceTimestamp(item.UpdatedAt, language),
			"comment": item.Comment, "disclosure_date": item.DisclosureDate, "cve_id": item.CVEID,
		}))
		return 0
	case "export":
		if len(cfg.MaintenanceArgs) < 2 {
			fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "usage_export", nil))
			return 1
		}
		id := cfg.MaintenanceArgs[1]
		ciphertext, _, err := store.ExportCiphertext(id)
		if err != nil {
			fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "export_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		output := id + ".asc"
		for index := 2; index+1 < len(cfg.MaintenanceArgs); index++ {
			if cfg.MaintenanceArgs[index] == "--output" {
				output = cfg.MaintenanceArgs[index+1]
			}
		}
		if output == "-" {
			if _, err := os.Stdout.Write(ciphertext); err != nil {
				fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "write_failed", map[string]string{"error": err.Error()}))
				return 1
			}
		} else if err := writeSensitiveExport(output, ciphertext); err != nil {
			fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "write_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		if err := appendSecurityAudit(appCfg, "security.report_exported", map[string]string{"tracking_id": id}); err != nil {
			fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "audit_failed_after_export", map[string]string{"error": err.Error()}))
			return 1
		}
		return 0
	case "update":
		if len(cfg.MaintenanceArgs) < 2 {
			fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "usage_update", nil))
			return 1
		}
		id := cfg.MaintenanceArgs[1]
		before, err := store.Show(id)
		if err != nil {
			fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "read_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		contactCipher, contactErr := store.EncryptedContact(id)
		values, err := parseSecurityUpdateOptions(cfg.MaintenanceArgs[2:], language)
		if err != nil {
			fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "invalid_update_options", map[string]string{"error": err.Error()}))
			return 2
		}
		if err := store.Update(id, values["status"], values["comment"], values["disclosure-date"], values["severity"], values["cve"], time.Now().UTC()); err != nil {
			fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "update_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		after, err := store.Show(id)
		if err != nil {
			fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "reread_failed_after_update", map[string]string{"error": err.Error()}))
			return 1
		}
		if err := appendSecurityAudit(appCfg, "security.report_updated", map[string]string{"tracking_id": id, "old_status": before.Status, "new_status": after.Status}); err != nil {
			fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "audit_failed_after_update", map[string]string{"error": err.Error()}))
			return 1
		}
		cveAssigned := before.CVEID != after.CVEID
		if before.Status != after.Status || cveAssigned {
			if err := queueSecurityStatusWebhook(appCfg, store, after, language); err != nil {
				fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "webhook_queue_failed", map[string]string{"error": err.Error()}))
			}
		}
		if (before.Status != after.Status || cveAssigned) && contactErr != nil {
			fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "notice_prepare_failed", map[string]string{"error": contactErr.Error()}))
		} else if (before.Status != after.Status || cveAssigned) && len(contactCipher) > 0 {
			if err := sendSecurityStatusNotice(appCfg, store, id, contactCipher, after, cveAssigned); err != nil {
				fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "notice_send_failed", map[string]string{"error": err.Error()}))
			}
		}
		return 0
	default:
		fmt.Fprintln(os.Stderr, securityMaintenanceText(language, "unknown_action", map[string]string{"action": action}))
		return 1
	}
}

func maintenanceTimestamp(value, language string) string {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return "—"
	}
	return i18n.FormatTimeInZone(parsed, language, time.Local.String())
}

func parseSecurityUpdateOptions(args []string, language string) (map[string]string, error) {
	values := make(map[string]string)
	for index := 0; index < len(args); index++ {
		argument := args[index]
		if !strings.HasPrefix(argument, "--") {
			return nil, errors.New(i18n.TranslateFormat(language, "cli.security_maintenance.unexpected_argument", map[string]string{"argument": argument}))
		}
		key := strings.TrimPrefix(argument, "--")
		switch key {
		case "status", "comment", "disclosure-date", "severity", "cve":
		default:
			return nil, i18nMessageError(language, "cli.security_maintenance.unknown_option", map[string]string{"option": argument})
		}
		if index+1 >= len(args) {
			return nil, i18nMessageError(language, "cli.security_maintenance.missing_value", map[string]string{"option": argument})
		}
		values[key] = args[index+1]
		index++
	}
	if _, ok := values["cve"]; ok {
		if err := securityreport.ValidateCVEID(values["cve"]); err != nil {
			return nil, err
		}
	}
	return values, nil
}

func securityMaintenanceText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.security_maintenance."+key, values)
}

func i18nMessageError(language, key string, values map[string]string) error {
	return errors.New(i18n.TranslateFormat(language, key, values))
}

func queueSecurityStatusWebhook(appCfg *config.Config, reports *securityreport.Store, report securityreport.Summary, language string) error {
	targets := notify.ResolveWebhookTargets(appCfg.Server.Contact, "security")
	if len(targets) == 0 {
		return nil
	}
	severity := "info"
	switch report.Severity {
	case "critical":
		severity = "critical"
	case "high", "medium":
		severity = "warning"
	}
	fqdn := strings.TrimSpace(appCfg.Server.FQDN)
	if fqdn == "" {
		fqdn = ssl.GetFQDN(config.ProjectName, appCfg.Server.Mode == "development" || appCfg.Server.Mode == "debug")
	}
	appURL := ""
	if fqdn != "" {
		scheme := "http"
		if appCfg.Server.SSL.Enabled || appCfg.Server.SSL.LetsEncrypt.Enabled {
			scheme = "https"
		}
		appURL = scheme + "://" + fqdn
	}
	subject := i18n.Translate(language, "cli.security_maintenance.webhook_status_subject")
	body := i18n.TranslateFormat(language, "cli.security_maintenance.webhook_status_body", map[string]string{
		"tracking_id": report.TrackingID, "status": report.Status, "severity": report.Severity,
		"component": report.Component, "app_name": config.ProjectName, "tracking_id_again": report.TrackingID,
	})
	if report.CVEID != "" {
		subject = i18n.Translate(language, "cli.security_maintenance.webhook_cve_subject")
		body += i18n.TranslateFormat(language, "cli.security_maintenance.webhook_cve_line", map[string]string{"cve_id": report.CVEID})
	}
	event := notify.WebhookEvent{
		Role: "security", Event: "security.report_status_updated", Subject: subject,
		Body:     body,
		Severity: severity, Timestamp: time.Now().UTC().Truncate(time.Second), ProjectName: config.ProjectName,
		ProjectVersion: appCfg.Build.Version, AppURL: appURL,
	}
	entries, err := notify.BuildWebhookOutboxEntries(event, targets)
	if err != nil {
		return err
	}
	return reports.QueueWebhookOutboxBatch(context.Background(), entries)
}

func sendSecurityStatusNotice(appCfg *config.Config, reports *securityreport.Store, trackingID string, contactCipher []byte, report securityreport.Summary, cveAssignment bool) error {
	language := maintenanceLanguage(nil, appCfg)
	vault, err := secret.LoadOrCreate(appCfg.Paths.ConfigDir)
	if err != nil {
		return err
	}
	previousKey, until, previousErr := reports.PreviousEncryptionKey(vault, time.Now().UTC())
	if previousErr != nil && !errors.Is(previousErr, sql.ErrNoRows) {
		return previousErr
	}
	if len(previousKey) > 0 && time.Now().UTC().Before(until) {
		previous, err := secret.NewVault(previousKey)
		if err != nil {
			return err
		}
		vault = vault.WithPrevious(previous)
	}
	plaintext, err := reports.DecryptContact(trackingID, vault)
	if err != nil {
		return err
	}
	var contact struct {
		Email         string `json:"email"`
		ResearcherPGP string `json:"researcher_gpg"`
	}
	if err := json.Unmarshal(plaintext, &contact); err != nil || strings.TrimSpace(contact.Email) == "" {
		return i18nMessageError(language, "cli.security_maintenance.researcher_contact_unavailable", nil)
	}
	emailConfig := server.SMTPConfigFrom(appCfg)
	if emailConfig.FQDN == "" {
		emailConfig.FQDN = ssl.GetFQDN(config.ProjectName, appCfg.Server.Mode == "development" || appCfg.Server.Mode == "debug")
	}
	if emailConfig.FQDN == "" {
		return i18nMessageError(language, "cli.security_maintenance.researcher_fqdn_required", nil)
	}
	mailer := smtp.New(emailConfig)
	if emailConfig.Host == "" {
		if _, _, ok := mailer.AutoDetect(emailConfig.FQDN); !ok {
			return i18nMessageError(language, "cli.security_maintenance.smtp_unavailable", nil)
		}
	} else if !mailer.TestConnection() {
		return i18nMessageError(language, "cli.security_maintenance.smtp_unavailable", nil)
	}
	researcherLanguage, err := reports.ResearcherLanguage(trackingID)
	if err != nil {
		return err
	}
	subject, body, err := renderSecurityStatusNotice(appCfg, emailConfig.FQDN, researcherLanguage, report, cveAssignment)
	if err != nil {
		return err
	}
	if strings.TrimSpace(contact.ResearcherPGP) != "" {
		subject, body, err = encryptResearcherStatusNotice(subject, body, contact.ResearcherPGP)
		if err != nil {
			return err
		}
		return mailer.SendWithReplyTo(contact.Email, appCfg.Server.Notifications.Email.ReplyTo, subject, body)
	}
	return mailer.SendWithReplyTo(contact.Email, appCfg.Server.Notifications.Email.ReplyTo, subject, body)
}

func encryptResearcherStatusNotice(subject, body, armoredPublicKey string) (string, string, error) {
	key, err := securityreport.ParsePublicKey(armoredPublicKey)
	if err != nil {
		return "", "", fmt.Errorf("researcher OpenPGP key is unavailable: %w", err)
	}
	ciphertext, err := securityreport.EncryptArmored(key, []byte(subject+"\r\n\r\n"+body))
	if err != nil {
		return "", "", fmt.Errorf("encrypt researcher status notice: %w", err)
	}
	return "[casman security] Encrypted status update", string(ciphertext), nil
}

func renderSecurityStatusNotice(appCfg *config.Config, fqdn, language string, report securityreport.Summary, cveAssignment bool) (string, string, error) {
	source, err := emailtemplate.Load(filepath.Join(appCfg.Paths.ConfigDir, "template", "email"), "security_report_status")
	if err != nil {
		return "", "", err
	}
	scheme := "http"
	if appCfg.Server.SSL.Enabled || appCfg.Server.SSL.LetsEncrypt.Enabled {
		scheme = "https"
	}
	appURL := ""
	if fqdn != "" {
		appURL = scheme + "://" + fqdn
	}
	subjectKey, bodyKey := "email.security_report_status_subject", "email.security_report_status_body"
	if cveAssignment {
		subjectKey, bodyKey = "email.security_report_cve_subject", "email.security_report_cve_body"
	}
	localizedBody := i18n.TranslateFormat(language, bodyKey, map[string]string{
		"tracking_id": report.TrackingID, "status": report.Status, "cve_id": report.CVEID,
	})
	if !cveAssignment && report.CVEID != "" {
		localizedBody += "\nCVE: " + report.CVEID
	}
	return emailtemplate.Render(source, map[string]string{
		"app_name": config.ProjectName, "app_url": appURL, "fqdn": fqdn,
		"timestamp": maintenanceTimestamp(time.Now().UTC().Format(time.RFC3339), language), "year": time.Now().UTC().Format("2006"),
		"tracking_id": report.TrackingID, "status": report.Status, "cve_id": report.CVEID,
		"localized_subject": i18n.TranslateFormat(language, subjectKey, map[string]string{"app_name": config.ProjectName}),
		"localized_body":    localizedBody,
	})
}

func appendSecurityAudit(appCfg *config.Config, action string, details map[string]string) error {
	if appCfg.Paths.LogDir == "" {
		return fmt.Errorf("audit log directory is not configured")
	}
	if err := os.MkdirAll(appCfg.Paths.LogDir, 0o700); err != nil {
		return err
	}
	writer, err := store.OpenAuditLog(appCfg.AuditLogPath())
	if err != nil {
		return err
	}
	if err := writer.RecordChainIssue(appCfg.AuditLogPath()); err != nil {
		return err
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		return err
	}
	if _, err = writer.Append(store.AuditEvent{Level: "info", Category: "security", Action: action, Source: "cli", ActorType: "operator", Details: string(encoded), Success: true}); err != nil {
		return err
	}
	manager, err := serverlogging.New(appCfg)
	if err != nil {
		return fmt.Errorf("open security log: %w", err)
	}
	defer func() { _ = manager.Close() }()
	return manager.LogSecurity(serverlogging.SecurityEvent{
		Name: action, Endpoint: "maintenance/security",
		Reason: "operator_action", Details: details,
	})
}
