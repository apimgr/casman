package email

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/common/i18n"
)

func TestNamesContainsCompleteNotificationInventory(t *testing.T) {
	names, err := Names()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"backup_complete", "backup_failed", "database_error", "database_recovered", "disk_low",
		"maintenance_recovered", "scheduler_error", "security_alert",
		"security_report_ack", "security_report_status", "shutdown", "ssl_expiring",
		"ssl_renewal_failed", "ssl_renewed", "startup", "test", "update_available",
		"update_failed", "update_installed", "update_staged",
	}
	if len(names) != len(want) {
		t.Fatalf("template count = %d, want %d: %v", len(names), len(want), names)
	}
	for _, name := range want {
		if !contains(names, name) {
			t.Errorf("missing embedded template %q", name)
		}
	}
}

func TestEveryEmbeddedTemplateValidates(t *testing.T) {
	names, err := Names()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		source, err := Load("", name)
		if err != nil {
			t.Errorf("Load(%q): %v", name, err)
			continue
		}
		if err := Validate(source); err != nil {
			t.Errorf("Validate(%q): %v", name, err)
		}
		if source != "Subject: {localized_subject}\n---\n{localized_body}\n" {
			t.Errorf("embedded template %q contains untranslated literal copy: %q", name, source)
		}
	}
}

func TestEveryEmbeddedTemplateRendersWithCompleteSampleData(t *testing.T) {
	names, err := Names()
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]string{
		"app_name": "casman", "app_url": "https://example.test", "fqdn": "example.test",
		"onion_url": "http://example.onion", "onion_address": "example.onion",
		"i2p_url": "http://example.b32.i2p", "i2p_address": "example.b32.i2p",
		"notification_reply_to": "ops@example.test", "timestamp": "2026-11-30T12:00:00Z",
		"year": "2026", "filename": "backup.tar.gz", "size": "1 MiB", "error": "sample error",
		"domain": "example.test", "days_left": "7", "task_name": "backup_daily",
		"version": "1.2.3", "reason": "operator request", "mode": "production",
		"path": "/var/lib/casman", "used_percent": "85", "free_space": "1 GiB",
		"threshold": "85", "current_version": "1.2.3", "new_version": "1.2.4",
		"event": "Sample security event", "ip": "192.0.2.1", "details": "Sample security details", "next_retry": "2026-12-01T03:00:00Z",
		"next_run": "2026-12-01T06:00:00Z",
		"hostname": "example.test", "free": "1 GiB", "threshold_percent": "85",
		"expires_in": "7", "expiry_date": "2026-12-07T00:00:00Z", "valid_until": "2027-02-28T00:00:00Z",
		"channel": "stable", "previous_version": "1.2.3", "staged_version": "1.2.4",
		"recovery_time": "2026-11-30T12:00:00Z", "status": "healthy", "recovery_cause": "automatic self-healing",
		"tracking_id": "01HF7YAT00J6N2W8M51Q5WZC5R", "status_url": "https://example.test/status/token",
		"localized_subject": "Localized subject", "localized_body": "Localized body",
	}
	for _, name := range names {
		source, err := Load("", name)
		if err != nil {
			t.Errorf("Load(%q): %v", name, err)
			continue
		}
		subject, body, err := Render(source, values)
		if err != nil {
			t.Errorf("Render(%q): %v", name, err)
			continue
		}
		if strings.TrimSpace(subject) == "" || strings.TrimSpace(body) == "" {
			t.Errorf("Render(%q) returned an empty subject or body", name)
		}
	}
}

func TestEveryEmbeddedTemplateHasTranslationsForEveryLanguage(t *testing.T) {
	names, err := Names()
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]string{
		"app_name": "casman", "app_url": "https://example.test", "timestamp": "now",
		"filename": "backup.tar.gz", "size": "1 MiB", "error": "sample error",
		"recovery_time": "now", "status": "healthy", "task_name": "backup_daily",
		"reason": "operator request", "version": "1.2.3", "domain": "example.test",
		"days_left": "7", "mode": "production", "current_version": "1.2.3",
		"new_version": "1.2.4", "channel": "stable", "previous_version": "1.2.3",
		"staged_version": "1.2.4", "tracking_id": "tracking", "status_url": "https://example.test/status",
		"since": "now", "path": "/var/lib/casman", "used_percent": "85",
		"free_space": "1 GiB", "threshold": "85", "fqdn": "example.test",
		"event": "Sample security event", "ip": "192.0.2.1",
		"details": "Sample security details", "next_retry": "2026-12-01T03:00:00Z",
		"next_run": "2026-12-01T06:00:00Z",
		"hostname": "example.test", "free": "1 GiB", "threshold_percent": "85",
		"expires_in": "7", "expiry_date": "2026-12-07T00:00:00Z", "valid_until": "2027-02-28T00:00:00Z",
	}
	for _, locale := range i18n.Languages() {
		localeJSON, ok := i18n.LocaleJSON(locale.Code)
		if !ok {
			t.Fatalf("locale %s has no embedded JSON", locale.Code)
		}
		var document map[string]json.RawMessage
		if err := json.Unmarshal(localeJSON, &document); err != nil {
			t.Fatalf("decode locale %s: %v", locale.Code, err)
		}
		var emailKeys map[string]json.RawMessage
		if err := json.Unmarshal(document["email"], &emailKeys); err != nil {
			t.Fatalf("decode email translations for %s: %v", locale.Code, err)
		}
		for _, name := range names {
			if _, ok := emailKeys[name+"_subject"]; !ok {
				t.Errorf("locale %s is missing email.%s_subject", locale.Code, name)
			}
			if _, ok := emailKeys[name+"_body"]; !ok {
				t.Errorf("locale %s is missing email.%s_body", locale.Code, name)
			}
			var body string
			if err := json.Unmarshal(emailKeys[name+"_body"], &body); err != nil {
				t.Errorf("decode locale %s email.%s_body: %v", locale.Code, name, err)
			} else {
				identityTokens := []string{"{app_name}", "{fqdn}", "{app_url}"}
				if name == "security_report_ack" || name == "security_report_status" {
					identityTokens = nil
				}
				if name == "ssl_expiring" || name == "ssl_renewed" || name == "ssl_renewal_failed" || name == "startup" || name == "shutdown" {
					identityTokens = []string{"{app_name}", "{hostname}", "{app_url}"}
				}
				for _, identity := range identityTokens {
					if !strings.Contains(body, identity) {
						t.Errorf("locale %s email.%s_body is missing identity token %s", locale.Code, name, identity)
					}
				}
			}
			t.Run(locale.Code+"/"+name, func(t *testing.T) {
				templateValues := make(map[string]string, len(values))
				for key, value := range values {
					templateValues[key] = value
				}
				source, err := LocalizeDefault(name, locale.Code, templateValues)
				if err != nil {
					t.Fatal(err)
				}
				subject, body, err := Render(source, templateValues)
				if err != nil {
					t.Fatal(err)
				}
				if strings.TrimSpace(subject) == "" || strings.TrimSpace(body) == "" || strings.Contains(subject, "email.") || strings.Contains(body, "email.") {
					t.Fatalf("untranslated result: subject=%q body=%q", subject, body)
				}
			})
		}
	}
}

func TestLoadLocalizedPreservesValidOperatorOverride(t *testing.T) {
	dir := t.TempDir()
	want := "Subject: Operator copy\n---\nOperator-authored body.\n"
	if err := os.WriteFile(filepath.Join(dir, "test.txt"), []byte(want), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadLocalized(dir, "test", "es", map[string]string{"app_name": "casman"})
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("override changed: got %q, want %q", got, want)
	}
}

func TestLoadRejectsInvalidOverrideAndUsesEmbeddedDefault(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "maintenance_recovered.txt"), []byte("Subject: {unknown}\n---\nbody\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir, "maintenance_recovered")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "{unknown}") || !strings.Contains(got, "{localized_body}") {
		t.Fatalf("invalid override did not fall back to embedded default: %q", got)
	}
}

func TestRenderUsesSimpleVariablesAndRequiresValues(t *testing.T) {
	values := map[string]string{
		"app_name": "casman", "recovery_time": "2026-11-30T12:00:00Z", "status": "healthy", "recovery_cause": "automatic self-healing",
	}
	source, err := LocalizeDefault("maintenance_recovered", "en", values)
	if err != nil {
		t.Fatal(err)
	}
	subject, body, err := Render(source, values)
	if err != nil {
		t.Fatal(err)
	}
	if subject != "Maintenance Recovered - casman" || !strings.Contains(body, "healthy") || !strings.Contains(body, "automatic self-healing") {
		t.Fatalf("rendered subject/body = %q / %q", subject, body)
	}
	if _, _, err := Render(source, map[string]string{"app_name": "casman"}); err == nil {
		t.Fatal("missing template value unexpectedly succeeded")
	}
}

func TestValidateReportsUnknownVariable(t *testing.T) {
	err := Validate("Subject: test\n---\n{unknown}\n")
	if err == nil || !strings.Contains(err.Error(), "unknown variable: {unknown}") {
		t.Fatalf("Validate error = %v", err)
	}
}

func TestValidateSuggestsLikelyVariableTypo(t *testing.T) {
	err := Validate("Subject: test\n---\n{fqdnn}\n")
	if err == nil || !strings.Contains(err.Error(), "unknown variable: {fqdnn}. Did you mean {fqdn}?") {
		t.Fatalf("Validate error = %v", err)
	}
}

func TestValidateRejectsMalformedPlaceholderWithLine(t *testing.T) {
	err := Validate("Subject: test\n---\none\ntwo\n{bad-name}\n")
	if err == nil || err.Error() != "invalid template syntax at line 5" {
		t.Fatalf("Validate error = %v", err)
	}
}

func TestValidateReportsMissingSeparatorLine(t *testing.T) {
	err := Validate("Subject: test\nBody without separator\n")
	if err == nil || err.Error() != "invalid template syntax at line 3" {
		t.Fatalf("Validate error = %v", err)
	}
}

func TestRenderAcceptsCRLFTemplateFiles(t *testing.T) {
	subject, body, err := Render("Subject: {app_name}\r\n---\r\nBody\r\n", map[string]string{"app_name": "casman"})
	if err != nil {
		t.Fatal(err)
	}
	if subject != "casman" || body != "Body\n" {
		t.Fatalf("Render() = (%q, %q)", subject, body)
	}
}

func TestWarningsAreNonBlockingAndReportSubjectLength(t *testing.T) {
	source := "Subject: " + strings.Repeat("x", 79) + "\n---\nbody\n"
	warnings := Warnings("test", source)
	if len(warnings) != 1 || warnings[0] != "subject exceeds 78 characters" {
		t.Fatalf("Warnings() = %v", warnings)
	}
	securityWarnings := Warnings("security_alert", "Subject: Alert\n---\nReport event\n")
	if len(securityWarnings) != 1 || securityWarnings[0] != "recommended contact information is missing" {
		t.Fatalf("security warnings = %v", securityWarnings)
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
