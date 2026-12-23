package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server"
	"github.com/apimgr/casman/src/server/store"
	emailtemplate "github.com/apimgr/casman/src/server/template/email"
	"github.com/apimgr/casman/src/smtp"
	"github.com/apimgr/casman/src/ssl"
)

func handleMaintenanceEmail(cfg *CLIConfig, appCfg *config.Config) int {
	recipient, dryRun, err := parseEmailTestArgs(cfg.MaintenanceArgs, maintenanceLanguage(cfg, appCfg))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if authorized, err := authorizeMaintenancePGP(appCfg.Paths.ConfigDir, maintenanceLanguage(cfg, appCfg)); err != nil || !authorized {
		fmt.Fprintln(os.Stderr, emailMaintenanceText(cfg, appCfg, "authorization_failed", nil))
		return 1
	}
	if dryRun {
		return previewEmailTemplates(appCfg, maintenanceLanguage(cfg, appCfg))
	}
	if recipient == "" {
		recipient = strings.TrimSpace(appCfg.Server.Notifications.Email.ReplyTo)
	}
	parsedRecipient, err := mail.ParseAddress(recipient)
	if err != nil {
		fmt.Fprintln(os.Stderr, emailMaintenanceText(cfg, appCfg, "recipient_required", nil))
		return 2
	}
	recipient = parsedRecipient.Address
	clientConfig := server.SMTPConfigFrom(appCfg)
	if clientConfig.FQDN == "" {
		fmt.Fprintln(os.Stderr, emailMaintenanceText(cfg, appCfg, "fqdn_required", nil))
		return 69
	}
	client := smtp.New(clientConfig)
	if clientConfig.Host == "" {
		if _, _, ok := client.AutoDetect(clientConfig.FQDN); !ok {
			fmt.Fprintln(os.Stderr, emailMaintenanceText(cfg, appCfg, "smtp_required", nil))
			return 69
		}
	} else if !client.TestConnection() {
		fmt.Fprintln(os.Stderr, emailMaintenanceText(cfg, appCfg, "smtp_connection_failed", nil))
		return 69
	}
	templateDir := configEmailTemplateDir(appCfg)
	values := emailSampleValues(appCfg, maintenanceLanguage(cfg, appCfg))
	source, err := emailtemplate.LoadLocalized(templateDir, "test", appCfg.Server.I18N.DefaultLanguage, values)
	if err != nil {
		fmt.Fprintln(os.Stderr, emailMaintenanceText(cfg, appCfg, "template_load_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	subject, body, err := emailtemplate.Render(source, values)
	if err != nil {
		fmt.Fprintln(os.Stderr, emailMaintenanceText(cfg, appCfg, "template_render_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	subject = "[TEST] " + subject
	fmt.Printf("%s\n%s\n%s\n",
		i18n.TranslateFormat(maintenanceLanguage(cfg, appCfg), "cli.email_maintenance.recipient", map[string]string{"value": recipient}),
		i18n.TranslateFormat(maintenanceLanguage(cfg, appCfg), "cli.email_maintenance.template", map[string]string{"value": "test"}),
		i18n.TranslateFormat(maintenanceLanguage(cfg, appCfg), "cli.email_maintenance.subject", map[string]string{"value": subject}),
	)
	if err := client.SendWithReplyTo(recipient, appCfg.Server.Notifications.Email.ReplyTo, subject, body); err != nil {
		fmt.Fprintln(os.Stderr, emailMaintenanceText(cfg, appCfg, "send_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	details, _ := json.Marshal(map[string]string{"template": "test", "recipient": recipient, "subject": subject})
	if err := appendMaintenanceAudit(appCfg, store.AuditEvent{Level: "info", Category: "system", Action: "email.test_sent", Source: "cli", ActorType: "operator", Details: string(details), Success: true}); err != nil {
		fmt.Fprintln(os.Stderr, emailMaintenanceText(cfg, appCfg, "audit_failed_after_send", map[string]string{"error": err.Error()}))
		return 1
	}
	return 0
}

func parseEmailTestArgs(args []string, language string) (string, bool, error) {
	if len(args) == 0 || args[0] != "test" {
		return "", false, errors.New(i18n.Translate(language, "cli.email_maintenance.usage"))
	}
	var recipient string
	dryRun := false
	for index := 1; index < len(args); index++ {
		switch args[index] {
		case "--dry-run":
			dryRun = true
		case "--to":
			if index+1 >= len(args) || strings.HasPrefix(args[index+1], "--") {
				return "", false, errors.New(i18n.Translate(language, "cli.email_maintenance.to_required"))
			}
			index++
			recipient = args[index]
		default:
			return "", false, errors.New(i18n.TranslateFormat(language, "cli.email_maintenance.unknown_option", map[string]string{"option": args[index]}))
		}
	}
	return recipient, dryRun, nil
}

func previewEmailTemplates(appCfg *config.Config, language string) int {
	values := emailSampleValues(appCfg, language)
	directory := configEmailTemplateDir(appCfg)
	names, err := emailtemplate.Names()
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.TranslateFormat(language, "cli.email_maintenance.list_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	var validationErrors int
	for _, name := range names {
		source, err := emailtemplate.LoadForPreview(directory, name)
		if err == nil {
			err = emailtemplate.Validate(source)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(language, "cli.email_maintenance.template_invalid", map[string]string{"name": name, "error": err.Error()}))
			validationErrors++
			continue
		}
		for _, warning := range emailtemplate.Warnings(name, source) {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(language, "cli.email_maintenance.template_warning", map[string]string{"name": name, "warning": warning}))
		}
		templateValues := make(map[string]string, len(values))
		for key, value := range values {
			templateValues[key] = value
		}
		if !emailtemplate.IsValidOverride(directory, name) {
			if _, err := emailtemplate.LocalizeDefault(name, language, templateValues); err != nil {
				fmt.Fprintln(os.Stderr, i18n.TranslateFormat(language, "cli.email_maintenance.template_invalid", map[string]string{"name": name, "error": err.Error()}))
				validationErrors++
				continue
			}
		}
		subject, body, err := emailtemplate.Render(source, templateValues)
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(language, "cli.email_maintenance.template_invalid", map[string]string{"name": name, "error": err.Error()}))
			validationErrors++
			continue
		}
		fmt.Printf("%s\n%s\n%s\n%s\n",
			i18n.TranslateFormat(language, "cli.email_maintenance.template", map[string]string{"value": name}),
			i18n.TranslateFormat(language, "cli.email_maintenance.subject", map[string]string{"value": subject}),
			i18n.Translate(language, "cli.email_maintenance.body"),
			body,
		)
	}
	if validationErrors > 0 {
		fmt.Fprintln(os.Stderr, i18n.TranslateFormat(language, "cli.email_maintenance.validation_error_count", map[string]string{"count": fmt.Sprint(validationErrors)}))
		return 65
	}
	return 0
}

func maintenanceLanguage(cfg *CLIConfig, appCfg *config.Config) string {
	if cfg != nil && strings.TrimSpace(cfg.Language) != "" {
		return i18n.NormalizeLanguage(cfg.Language)
	}
	if appCfg != nil {
		return i18n.NormalizeLanguage(appCfg.Server.I18N.DefaultLanguage)
	}
	return "en"
}

func emailMaintenanceText(cfg *CLIConfig, appCfg *config.Config, key string, values map[string]string) string {
	return i18n.TranslateFormat(maintenanceLanguage(cfg, appCfg), "cli.email_maintenance."+key, values)
}

func emailSampleValues(appCfg *config.Config, language string) map[string]string {
	name := strings.TrimSpace(appCfg.Server.Branding.Title)
	if name == "" {
		name = config.ProjectName
	}
	fqdn := strings.TrimSpace(appCfg.Server.FQDN)
	if fqdn == "" {
		fqdn = ssl.GetFQDN(config.ProjectName, appCfg.Server.Mode == "development" || appCfg.Server.Mode == "debug")
	}
	scheme := "http"
	if appCfg.Server.SSL.Enabled || appCfg.Server.SSL.LetsEncrypt.Enabled {
		scheme = "https"
	}
	appURL := ""
	if fqdn != "" {
		appURL = scheme + "://" + fqdn
	}
	values := map[string]string{
		"app_name": name, "app_url": appURL, "fqdn": fqdn,
		"onion_url": "", "onion_address": "", "i2p_url": "", "i2p_address": "",
		"notification_reply_to": appCfg.Server.Notifications.Email.ReplyTo,
		"timestamp":             time.Now().UTC().Format(time.RFC3339), "year": fmt.Sprint(time.Now().UTC().Year()),
		"ip": "192.168.1.100", "filename": "backup.tar.gz", "size": "1 MiB",
		"error": "sample error", "domain": fqdn, "days_left": "7", "task_name": "backup_daily",
		"version": appCfg.Build.Version, "reason": "sample reason", "mode": appCfg.Server.Mode,
		"path": appCfg.Paths.DataDir, "used_percent": "85", "free_space": "1 GiB",
		"threshold": "85", "current_version": appCfg.Build.Version,
		"event": "Sample security event", "details": "Sample security details", "next_retry": time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		"next_run": time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		"hostname": fqdn, "free": "1 GiB", "threshold_percent": "85",
		"expires_in": "7", "expiry_date": time.Now().UTC().AddDate(0, 0, 7).Format(time.RFC3339),
		"valid_until": time.Now().UTC().AddDate(0, 90, 0).Format(time.RFC3339),
		"new_version": appCfg.Build.Version, "channel": "stable",
		"previous_version": appCfg.Build.Version, "staged_version": appCfg.Build.Version,
		"recovery_time": time.Now().UTC().Format(time.RFC3339), "status": "healthy",
		"tracking_id": "01HF7YAT00J6N2W8M51Q5WZC5R", "status_url": appURL + "/server/security/status/sample",
		"localized_subject": i18n.TranslateFormat(language, "email.security_report_status_subject", map[string]string{"app_name": name}),
		"localized_body":    i18n.TranslateFormat(language, "email.security_report_status_body", map[string]string{"tracking_id": "01HF7YAT00J6N2W8M51Q5WZC5R", "status": "triaged"}),
	}
	formatUserFacingEmailDates(values, language)
	return values
}

func formatUserFacingEmailDates(values map[string]string, language string) {
	for _, key := range []string{"timestamp", "recovery_time", "expiry_date", "valid_until", "next_retry", "next_run"} {
		if value, ok := values[key]; ok {
			values[key] = maintenanceTimestamp(value, language)
		}
	}
}

func configEmailTemplateDir(appCfg *config.Config) string {
	return filepath.Join(appCfg.Paths.ConfigDir, "template", "email")
}
