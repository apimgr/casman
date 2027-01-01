// Package notify renders server notification emails and queues signed
// webhook summaries per AI.md PARTS 12 and 18.
package notify

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	emailtemplate "github.com/apimgr/casman/src/server/template/email"
)

// SMTPClient is the subset of *smtp.Client the notifier needs. Defined as
// an interface so tests can stub it without pulling in the SMTP package.
type SMTPClient interface {
	IsAvailable() bool
	Send(to, subject, body string) error
}

// RecipientFunc returns the list of admin email recipients at the time the
// notification is about to be sent. It is invoked once per notification so
// admin email changes take effect on the next event without restart.
type RecipientFunc func() []string

// EventEnabled reports whether a named operator notification is enabled.
type EventEnabled func(string) bool

// ReplyToFunc resolves the current operator-configured reply-to address.
type ReplyToFunc func() string

type LanguageFunc func() string

type IdentityFunc func() (fqdn, appURL string)

// Notifier renders templated emails and queues summary webhooks for the admin
// role. Email methods remain safe to call when SMTP is not configured.
type Notifier struct {
	client                SMTPClient
	recipients            RecipientFunc
	eventEnabled          EventEnabled
	appName               string
	templateDir           string
	replyTo               ReplyToFunc
	language              LanguageFunc
	identity              IdentityFunc
	webhookQueue          WebhookQueueWriter
	webhookTargets        WebhookTargets
	webhookProject        string
	webhookVersion        string
	webhookMu             sync.Mutex
	lastWebhookQueueError time.Time
}

// New builds a Notifier. appName is substituted as {app_name} in subjects.
func New(client SMTPClient, appName string, recipients RecipientFunc) *Notifier {
	return NewWithEventPolicy(client, appName, recipients, nil)
}

// NewWithEventPolicy builds a notifier that honors the configured event switch
// at dispatch time, so hot-reloaded settings apply to the next notification.
func NewWithEventPolicy(client SMTPClient, appName string, recipients RecipientFunc, eventEnabled EventEnabled) *Notifier {
	if appName == "" {
		appName = "casman"
	}
	return &Notifier{client: client, recipients: recipients, eventEnabled: eventEnabled, appName: appName}
}

// SetTemplateDirectory enables file overrides. The directory is read at each
// dispatch so edits take effect immediately without restarting the server.
func (n *Notifier) SetTemplateDirectory(directory string) {
	if n != nil {
		n.templateDir = filepath.Clean(directory)
	}
}

// SetReplyToResolver supplies the hot-reloaded Reply-To value.
func (n *Notifier) SetReplyToResolver(resolve ReplyToFunc) {
	if n != nil {
		n.replyTo = resolve
	}
}

func (n *Notifier) SetLanguageResolver(resolve LanguageFunc) {
	if n != nil {
		n.language = resolve
	}
}

func (n *Notifier) outputLanguage() string {
	if n != nil && n.language != nil {
		return i18n.NormalizeLanguage(n.language())
	}
	return "en"
}

func (n *Notifier) SetIdentityResolver(resolve IdentityFunc) {
	if n != nil {
		n.identity = resolve
	}
}

func (n *Notifier) DatabaseError(since, message string) {
	n.dispatch("database_error", map[string]string{
		"app_name": n.appName, "since": since, "error": message,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

// DatabaseRecovered reports completion of remote database mirror replay and sync.
func (n *Notifier) DatabaseRecovered(duration string, replayed, conflicts uint64) {
	language := n.outputLanguage()
	n.dispatch("database_recovered", map[string]string{
		"app_name": n.appName, "outage_duration": i18n.FormatUptime(duration, language),
		"replayed_writes": i18n.FormatUint(replayed, language), "conflicts": i18n.FormatUint(conflicts, language),
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

func (n *Notifier) DiskLow(path string, usedPercent float64, freeBytes uint64, threshold float64) {
	language := n.outputLanguage()
	freeSpace := formatEmailBytes(freeBytes, language)
	n.dispatch("disk_low", map[string]string{
		"app_name": n.appName, "path": path, "used_percent": i18n.FormatPercent(usedPercent/100, language),
		"free": freeSpace, "threshold_percent": i18n.FormatPercent(threshold/100, language), "free_space": freeSpace, "threshold": i18n.FormatPercent(threshold/100, language),
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

// Startup dispatches the optional server-started notification.
func (n *Notifier) Startup(version, mode string) {
	n.dispatch("startup", map[string]string{
		"app_name": n.appName, "version": version, "mode": mode,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

// Shutdown dispatches the optional graceful-shutdown notification.
func (n *Notifier) Shutdown(version, reason string) {
	n.dispatch("shutdown", map[string]string{
		"app_name": n.appName, "version": version, "reason": reason,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

// MaintenanceRecovered dispatches the maintenance-exit notification.
func (n *Notifier) MaintenanceRecovered(recoveryTime, status, recoveryCause string) {
	n.maintenanceRecoveredEmail(recoveryTime, status, recoveryCause)
}

// MaintenanceRecoveryAvailable reports whether the recovery email can be sent
// without queueing any webhook or retry work.
func (n *Notifier) MaintenanceRecoveryAvailable() bool {
	if n == nil || n.eventEnabled != nil && !n.eventEnabled("maintenance_recovered") || n.client == nil || !n.client.IsAvailable() || n.recipients == nil {
		return false
	}
	return len(n.recipients()) > 0
}

func (n *Notifier) maintenanceRecoveredEmail(recoveryTime, status, recoveryCause string) {
	if n == nil || n.client == nil || !n.client.IsAvailable() || n.recipients == nil {
		return
	}
	language := "en"
	if n.language != nil {
		language = n.language()
	}
	causeKey := "email.maintenance_recovered_cause_" + recoveryCause
	cause := i18n.Translate(language, causeKey)
	if cause == causeKey {
		cause = recoveryCause
	}
	values := map[string]string{
		"app_name": n.appName, "recovery_time": recoveryTime, "status": status,
		"recovery_cause": cause,
		"timestamp":      recoveryTime,
	}
	if n.identity != nil {
		fqdn, appURL := n.identity()
		values["hostname"] = fqdn
		values["fqdn"] = fqdn
		values["app_url"] = appURL
	}
	formatUserFacingEmailDates(values, language)
	source, err := emailtemplate.LoadLocalized(n.templateDir, "maintenance_recovered", language, values)
	if err != nil {
		log.Printf("notify: maintenance_recovered template unavailable: %v", err)
		return
	}
	subject, body, err := emailtemplate.Render(source, values)
	if err != nil {
		log.Printf("notify: maintenance_recovered render: %v", err)
		return
	}
	for _, recipient := range n.recipients() {
		var sendErr error
		if sender, ok := n.client.(interface {
			SendWithReplyTo(to, replyTo, subject, body string) error
		}); ok && n.replyTo != nil {
			sendErr = sender.SendWithReplyTo(recipient, n.replyTo(), subject, body)
		} else {
			sendErr = n.client.Send(recipient, subject, body)
		}
		if sendErr != nil {
			log.Printf("notify: maintenance_recovered send to %s: %v", recipient, sendErr)
		}
	}
}

// BackupComplete dispatches the backup_complete template per PART 18.
func (n *Notifier) BackupComplete(filename string, sizeBytes int64) {
	n.dispatch("backup_complete",
		map[string]string{
			"app_name": n.appName, "filename": filename, "size": formatSignedEmailBytes(sizeBytes, n.outputLanguage()),
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
}

// BackupFailed dispatches the backup_failed template per PART 18.
func (n *Notifier) BackupFailed(reason string) {
	n.dispatch("backup_failed",
		map[string]string{
			"app_name": n.appName, "error": reason,
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
}

// SSLExpiring dispatches the ssl_expiring template per PART 18. The caller
// sends email only at the 7-, 3-, and 1-day thresholds.
func (n *Notifier) SSLExpiring(domain string, daysLeft int, expiryDate time.Time) {
	n.dispatch("ssl_expiring",
		map[string]string{
			"app_name": n.appName, "fqdn": domain, "expires_in": i18n.FormatInteger(daysLeft, n.outputLanguage()), "expiry_date": expiryDate.UTC().Format(time.RFC3339),
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
}

// SSLRenewed dispatches the ssl_renewed template per PART 18.
func (n *Notifier) SSLRenewed(domain string, validUntil time.Time) {
	n.dispatch("ssl_renewed",
		map[string]string{
			"app_name": n.appName, "fqdn": domain, "valid_until": validUntil.UTC().Format(time.RFC3339),
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
}

// SSLRenewalFailed dispatches the ssl_renewal_failed template per PART 18.
func (n *Notifier) SSLRenewalFailed(domain, failure string, daysLeft int, expiryDate, nextRetry time.Time) {
	n.dispatch("ssl_renewal_failed",
		map[string]string{
			"app_name": n.appName, "fqdn": domain, "expires_in": i18n.FormatInteger(daysLeft, n.outputLanguage()),
			"expiry_date": expiryDate.UTC().Format(time.RFC3339), "next_retry": nextRetry.Format(time.RFC3339),
			"error": failure, "timestamp": time.Now().UTC().Format(time.RFC3339),
		})
}

// SchedulerError dispatches the scheduler_error template per PART 18.
func (n *Notifier) SchedulerError(taskName, reason, nextRun string) {
	n.dispatch("scheduler_error",
		map[string]string{
			"app_name": n.appName, "task_name": taskName, "error": reason, "next_run": nextRun,
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
}

// SecurityAlert reports a security event that requires operator attention.
func (n *Notifier) SecurityAlert(event, sourceIP, details string) {
	n.SecurityAlertWithPolicy("security_alert", event, sourceIP, details)
}

// SecurityAlertWithPolicy sends the security alert template using a separate
// email policy key while preserving the event label in the rendered message.
func (n *Notifier) SecurityAlertWithPolicy(policyEvent, event, sourceIP, details string) {
	n.dispatchWithPolicy("security_alert", policyEvent, map[string]string{
		"app_name": n.appName, "event": event, "ip": sourceIP, "details": details,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

// UpdateAvailable dispatches an eligible server release notice to operators.
func (n *Notifier) UpdateAvailable(currentVersion, newVersion, channel string) {
	n.dispatch("update_available", map[string]string{
		"app_name": n.appName, "current_version": currentVersion,
		"new_version": newVersion, "channel": channel,
	})
}

// UpdateInstalled confirms a completed server update.
func (n *Notifier) UpdateInstalled(previousVersion, newVersion string) {
	n.dispatch("update_installed", map[string]string{
		"app_name": n.appName, "previous_version": previousVersion,
		"new_version": newVersion,
	})
}

// UpdateFailed reports a staged update failure while the old binary remains.
func (n *Notifier) UpdateFailed(newVersion, reason string) {
	n.dispatch("update_failed", map[string]string{
		"app_name": n.appName, "new_version": newVersion, "reason": reason,
	})
}

// UpdateStaged reports that a privileged restart is needed to apply a release.
func (n *Notifier) UpdateStaged(stagedVersion string) {
	n.dispatch("update_staged", map[string]string{
		"app_name": n.appName, "staged_version": stagedVersion,
	})
}

// dispatch queues a webhook summary independently, then renders and sends
// email only when the SMTP transport is available.
func (n *Notifier) dispatch(name string, values map[string]string) {
	n.dispatchWithPolicy(name, name, values)
}

func (n *Notifier) dispatchWithPolicy(name, policyEvent string, values map[string]string) {
	if n == nil {
		return
	}
	n.queueAdminWebhook(name)
	if n.eventEnabled != nil && !n.eventEnabled(policyEvent) {
		return
	}
	if n.client == nil || !n.client.IsAvailable() {
		return
	}
	if n.recipients == nil {
		return
	}
	if n.identity != nil {
		fqdn, appURL := n.identity()
		values["hostname"] = fqdn
		if _, exists := values["fqdn"]; !exists {
			values["fqdn"] = fqdn
		}
		values["app_url"] = appURL
	} else {
		if _, exists := values["hostname"]; !exists {
			values["hostname"] = values["fqdn"]
		}
		if _, exists := values["fqdn"]; !exists {
			values["fqdn"] = ""
		}
		if _, exists := values["app_url"]; !exists {
			values["app_url"] = ""
		}
	}
	recipients := n.recipients()
	if len(recipients) == 0 {
		return
	}

	language := "en"
	if n.language != nil {
		language = n.language()
	}
	formatUserFacingEmailDates(values, language)
	source, err := emailtemplate.LoadLocalized(n.templateDir, name, language, values)
	if err != nil {
		log.Printf("notify: %s template unavailable: %v", name, err)
		return
	}
	subject, body, err := emailtemplate.Render(source, values)
	if err != nil {
		log.Printf("notify: %s render: %v", name, err)
		return
	}
	for _, to := range recipients {
		var err error
		if sender, ok := n.client.(interface {
			SendWithReplyTo(to, replyTo, subject, body string) error
		}); ok && n.replyTo != nil {
			err = sender.SendWithReplyTo(to, n.replyTo(), subject, body)
		} else {
			err = n.client.Send(to, subject, body)
		}
		if err != nil {
			log.Printf("notify: %s send to %s: %v", name, to, err)
		}
	}
}

func formatUserFacingEmailDates(values map[string]string, language string) {
	for _, key := range []string{"timestamp", "recovery_time", "expiry_date", "valid_until", "next_retry", "next_run"} {
		value, ok := values[key]
		if !ok {
			continue
		}
		parsed, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			continue
		}
		values[key] = i18n.FormatTimeInZone(parsed, language, os.Getenv("TZ"))
	}
}

func formatBytes(n int64) string {
	const k = 1024
	switch {
	case n < k:
		return fmt.Sprintf("%d B", n)
	case n < k*k:
		return fmt.Sprintf("%.1f KB", float64(n)/k)
	case n < k*k*k:
		return fmt.Sprintf("%.1f MB", float64(n)/(k*k))
	default:
		return fmt.Sprintf("%.2f GB", float64(n)/(k*k*k))
	}
}

func formatSignedEmailBytes(n int64, language string) string {
	if n < 0 {
		return i18n.FormatInteger(int(n), language) + " B"
	}
	return formatEmailBytes(uint64(n), language)
}

func formatEmailBytes(n uint64, language string) string {
	const k = 1024
	switch {
	case n < k:
		return i18n.FormatUint(n, language) + " B"
	case n < k*k:
		return i18n.FormatDecimal(float64(n)/k, 1, language) + " KB"
	case n < k*k*k:
		return i18n.FormatDecimal(float64(n)/(k*k), 1, language) + " MB"
	default:
		return i18n.FormatDecimal(float64(n)/(k*k*k), 2, language) + " GB"
	}
}
