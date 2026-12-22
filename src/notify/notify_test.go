package notify

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
)

type fakeClient struct {
	mu        sync.Mutex
	available bool
	sent      []sentMsg
	failNext  error
}

func TestNotifierLoadsCustomTemplateOnEachDispatch(t *testing.T) {
	c := &fakeClient{available: true}
	dir := t.TempDir()
	path := filepath.Join(dir, "backup_complete.txt")
	first := "Subject: First {app_name}\n---\n{filename} {size}\n"
	if err := os.WriteFile(path, []byte(first), 0o600); err != nil {
		t.Fatal(err)
	}
	n := New(c, "casman", func() []string { return []string{"admin@example.com"} })
	n.SetTemplateDirectory(dir)
	n.BackupComplete("one.tar", 1024)
	if len(c.sent) != 1 || c.sent[0].Subject != "First casman" || !strings.Contains(c.sent[0].Body, "one.tar 1 KB") {
		t.Fatalf("custom template message = %#v", c.sent)
	}
	second := "Subject: Second {app_name}\n---\n{filename}\n"
	if err := os.WriteFile(path, []byte(second), 0o600); err != nil {
		t.Fatal(err)
	}
	n.BackupComplete("two.tar", 1)
	if len(c.sent) != 2 || c.sent[1].Subject != "Second casman" || !strings.Contains(c.sent[1].Body, "two.tar") {
		t.Fatalf("reloaded template message = %#v", c.sent)
	}
}

func TestNotifierLocalizesEmbeddedDefault(t *testing.T) {
	c := &fakeClient{available: true}
	n := New(c, "casman", func() []string { return []string{"admin@example.com"} })
	n.SetLanguageResolver(func() string { return "es" })
	n.SetIdentityResolver(func() (string, string) { return "manuals.example.test", "https://manuals.example.test" })
	n.Startup("1.2.3", "production")
	if len(c.sent) != 1 || c.sent[0].Subject != "Servidor iniciado - casman" || !strings.Contains(c.sent[0].Body, "El servidor se inició.") || !strings.Contains(c.sent[0].Body, "casman (manuals.example.test)\nhttps://manuals.example.test") {
		t.Fatalf("localized default message = %#v", c.sent)
	}
}

func TestUserFacingEmailDatesUseSelectedLocale(t *testing.T) {
	t.Setenv("TZ", "UTC")
	for _, locale := range i18n.Languages() {
		t.Run(locale.Code, func(t *testing.T) {
			values := map[string]string{
				"timestamp": "2026-01-05T14:03:07Z",
				"next_run":  "2026-01-06T14:03:07Z",
				"error":     "2026-01-05T14:03:07Z",
			}
			formatUserFacingEmailDates(values, locale.Code)
			if values["timestamp"] != i18n.FormatTimeInZone(time.Date(2026, 1, 5, 14, 3, 7, 0, time.UTC), locale.Code, "UTC") {
				t.Errorf("timestamp = %q, want locale-formatted value", values["timestamp"])
			}
			if values["next_run"] != i18n.FormatTimeInZone(time.Date(2026, 1, 6, 14, 3, 7, 0, time.UTC), locale.Code, "UTC") {
				t.Errorf("next_run = %q, want locale-formatted value", values["next_run"])
			}
			if values["error"] != "2026-01-05T14:03:07Z" {
				t.Errorf("non-date template value was changed: %q", values["error"])
			}
		})
	}
}

func TestNotifierFormatsHumanFacingEmailNumbersForLocale(t *testing.T) {
	client := &fakeClient{available: true}
	notifier := New(client, "casman", func() []string { return []string{"admin@example.com"} })
	notifier.SetLanguageResolver(func() string { return "de" })
	notifier.DatabaseRecovered("2m30s", 1234, 567)
	notifier.BackupComplete("backup.tar", 1536)
	notifier.DiskLow("/data", 93.5, 1536, 85)
	notifier.SSLExpiring("example.test", 1234, time.Date(2026, time.January, 5, 0, 0, 0, 0, time.UTC))
	if len(client.sent) != 4 {
		t.Fatalf("sent %d localized email messages, want 4", len(client.sent))
	}
	for _, expected := range []string{"Wiederholte Schreibvorgänge: 1.234", "Konflikte (entfernter Wert beibehalten): 567"} {
		if !strings.Contains(client.sent[0].Body, expected) {
			t.Errorf("localized database recovery email omitted %q: %q", expected, client.sent[0].Body)
		}
	}
	if !strings.Contains(client.sent[1].Body, "Größe: 1,5 KB") {
		t.Errorf("localized backup email omitted the decimal size: %q", client.sent[1].Body)
	}
	for _, expected := range []string{"Belegt: 93,5\u00a0%", "Frei: 1,5 KB", "Grenzwert: 85\u00a0%"} {
		if !strings.Contains(client.sent[2].Body, expected) {
			t.Errorf("localized disk email omitted %q: %q", expected, client.sent[2].Body)
		}
	}
	if !strings.Contains(client.sent[3].Body, "läuft in 1.234 Tag(en) ab") {
		t.Errorf("localized SSL email omitted the grouped day count: %q", client.sent[3].Body)
	}
}

func TestMaintenanceRecoveredNamesLocalizedRecoveryCause(t *testing.T) {
	client := &fakeClient{available: true}
	notifier := New(client, "casman", func() []string { return []string{"admin@example.com"} })
	notifier.SetLanguageResolver(func() string { return "fr" })
	notifier.MaintenanceRecovered("2026-12-02T12:00:00Z", "healthy", "self_healing")
	if len(client.sent) != 1 || client.sent[0].Subject != "Service rétabli - casman" || !strings.Contains(client.sent[0].Body, "autoréparation automatique") || !strings.Contains(client.sent[0].Body, "healthy") {
		t.Fatalf("maintenance recovery message = %#v", client.sent)
	}
}

func TestDatabaseRecoveredIncludesMirrorRecoveryStats(t *testing.T) {
	client := &fakeClient{available: true}
	notifier := New(client, "casman", func() []string { return []string{"admin@example.com"} })
	notifier.DatabaseRecovered("2m30s", 4, 1)
	if len(client.sent) != 1 || client.sent[0].Subject != "Database Recovered - casman" ||
		!strings.Contains(client.sent[0].Body, "2 minutes 30 seconds") ||
		!strings.Contains(client.sent[0].Body, "Replayed writes: 4") ||
		!strings.Contains(client.sent[0].Body, "Conflicts (remote value kept): 1") {
		t.Fatalf("database recovery notification = %#v", client.sent)
	}
}

type sentMsg struct{ To, ReplyTo, Subject, Body string }

func (f *fakeClient) IsAvailable() bool { return f.available }

func (f *fakeClient) Send(to, subject, body string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext != nil {
		err := f.failNext
		f.failNext = nil
		return err
	}
	f.sent = append(f.sent, sentMsg{To: to, Subject: subject, Body: body})
	return nil
}

func (f *fakeClient) SendWithReplyTo(to, replyTo, subject, body string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, sentMsg{To: to, ReplyTo: replyTo, Subject: subject, Body: body})
	return nil
}

func TestNotifier_NoSMTPNoSend(t *testing.T) {
	c := &fakeClient{available: false}
	n := New(c, "appy", func() []string { return []string{"a@example.com"} })
	n.BackupComplete("file.tar.gz", 1024)
	if len(c.sent) != 0 {
		t.Errorf("sent %d msgs, want 0 when SMTP unavailable", len(c.sent))
	}
}

func TestNotifier_NoRecipientsNoSend(t *testing.T) {
	c := &fakeClient{available: true}
	n := New(c, "appy", func() []string { return nil })
	n.BackupFailed("disk full")
	if len(c.sent) != 0 {
		t.Errorf("sent %d msgs, want 0 with empty recipients", len(c.sent))
	}
}

func TestNotifier_EventSwitchIsCheckedAtDispatchTime(t *testing.T) {
	c := &fakeClient{available: true}
	events := map[string]bool{"backup_complete": false}
	n := NewWithEventPolicy(c, "casman", func() []string { return []string{"admin@example.com"} }, func(name string) bool {
		return events[name]
	})
	n.BackupComplete("backup.tar.gz", 1)
	if len(c.sent) != 0 {
		t.Fatalf("disabled event sent %d messages", len(c.sent))
	}
	events["backup_complete"] = true
	n.BackupComplete("backup.tar.gz", 1)
	if len(c.sent) != 1 {
		t.Fatalf("enabled event sent %d messages, want 1", len(c.sent))
	}
}

func TestNotifier_StartupAndShutdownHonorEventSwitches(t *testing.T) {
	c := &fakeClient{available: true}
	events := map[string]bool{"startup": true, "shutdown": false}
	n := NewWithEventPolicy(c, "casman", func() []string { return []string{"ops@example.com"} }, func(name string) bool {
		return events[name]
	})
	n.Startup("1.2.3", "production")
	n.Shutdown("1.2.3", "SIGTERM")
	if len(c.sent) != 1 || c.sent[0].Subject != "Server Started - casman" || !strings.Contains(c.sent[0].Body, "production") {
		t.Fatalf("startup notification = %#v", c.sent)
	}
	events["shutdown"] = true
	n.Shutdown("1.2.3", "SIGTERM")
	if len(c.sent) != 2 || c.sent[1].Subject != "Server Stopped - casman" || !strings.Contains(c.sent[1].Body, "SIGTERM") {
		t.Fatalf("shutdown notification = %#v", c.sent)
	}
}

func TestNotifierUsesReplyToResolverForEveryRecipient(t *testing.T) {
	c := &fakeClient{available: true}
	replyTo := "first@example.com"
	n := New(c, "casman", func() []string { return []string{"one@example.com", "two@example.com"} })
	n.SetReplyToResolver(func() string { return replyTo })
	n.BackupFailed("disk full")
	replyTo = "next@example.com"
	n.BackupFailed("disk full")
	if len(c.sent) != 4 {
		t.Fatalf("sent %d messages, want 4", len(c.sent))
	}
	if c.sent[0].ReplyTo != "first@example.com" || c.sent[1].ReplyTo != "first@example.com" ||
		c.sent[2].ReplyTo != "next@example.com" || c.sent[3].ReplyTo != "next@example.com" {
		t.Fatalf("Reply-To values = %#v", c.sent)
	}
}

func TestNotifier_BackupComplete_FansOut(t *testing.T) {
	c := &fakeClient{available: true}
	recips := []string{"a@example.com", "b@example.com"}
	n := New(c, "casman", func() []string { return recips })
	n.BackupComplete("backup_2026.tar.gz.enc", 2*1024*1024)

	if len(c.sent) != 2 {
		t.Fatalf("sent %d msgs, want 2", len(c.sent))
	}
	for i, msg := range c.sent {
		if msg.To != recips[i] {
			t.Errorf("recipient[%d] = %q, want %q", i, msg.To, recips[i])
		}
		if !strings.Contains(msg.Subject, "Backup Complete") || !strings.Contains(msg.Subject, "casman") {
			t.Errorf("subject: %q", msg.Subject)
		}
		if !strings.Contains(msg.Body, "backup_2026.tar.gz.enc") {
			t.Errorf("body missing filename: %q", msg.Body)
		}
		if !strings.Contains(msg.Body, "2 MB") {
			t.Errorf("body missing humanized size: %q", msg.Body)
		}
	}
}

func TestNotifier_SSLExpiring_FormatsDays(t *testing.T) {
	c := &fakeClient{available: true}
	n := New(c, "casman", func() []string { return []string{"x@example.com"} })
	n.SSLExpiring("example.com", 7, time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))
	if len(c.sent) != 1 {
		t.Fatalf("sent %d, want 1", len(c.sent))
	}
	body := c.sent[0].Body
	if !strings.Contains(body, "expiring in 7 day(s)") {
		t.Errorf("body: %q", body)
	}
	if !strings.Contains(body, "example.com") {
		t.Errorf("body missing domain")
	}
}

func TestNotifier_SSLRenewalFailedRespectsEventSwitch(t *testing.T) {
	t.Setenv("TZ", "UTC")
	c := &fakeClient{available: true}
	n := NewWithEventPolicy(c, "casman", func() []string { return []string{"admin@example.com"} }, func(name string) bool {
		return name == "ssl_renewal_failed"
	})
	n.SSLRenewalFailed("example.com", "certificate error", 2, time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC))
	if len(c.sent) != 1 || !strings.Contains(c.sent[0].Body, "example.com") || !strings.Contains(c.sent[0].Body, "certificate error") || !strings.Contains(c.sent[0].Body, "Days until expiry: 2") || !strings.Contains(c.sent[0].Body, "Expiry date: 12/03/2026 12:00 AM") || !strings.Contains(c.sent[0].Body, "Next retry: 12/01/2026 3:00 AM") {
		t.Fatalf("renewal failure messages = %#v", c.sent)
	}
}

func TestNotifierSSLUsesCertificateDomainAndServerIdentitySeparately(t *testing.T) {
	t.Setenv("TZ", "UTC")
	c := &fakeClient{available: true}
	n := New(c, "casman", func() []string { return []string{"admin@example.com"} })
	n.SetIdentityResolver(func() (string, string) { return "server.example.test", "https://server.example.test" })
	validUntil := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	n.SSLRenewed("certificate.example.test", validUntil)
	if len(c.sent) != 1 || !strings.Contains(c.sent[0].Body, "certificate.example.test") || !strings.Contains(c.sent[0].Body, "Valid until: 01/01/2027 12:00 AM") || !strings.Contains(c.sent[0].Body, "casman (server.example.test)") || !strings.Contains(c.sent[0].Body, "https://server.example.test") {
		t.Fatalf("SSL renewal notice lost certificate or server identity: %#v", c.sent)
	}
}

func TestNotifier_SchedulerError(t *testing.T) {
	t.Setenv("TZ", "UTC")
	c := &fakeClient{available: true}
	n := New(c, "casman", func() []string { return []string{"o@example.com"} })
	n.SchedulerError("backup_daily", "disk full", "2026-12-01T06:00:00Z")
	if !strings.Contains(c.sent[0].Body, `"backup_daily"`) {
		t.Errorf("expected task name in body: %q", c.sent[0].Body)
	}
	if !strings.Contains(c.sent[0].Body, "disk full") {
		t.Errorf("expected reason in body")
	}
	if !strings.Contains(c.sent[0].Body, "Next run: 12/01/2026 6:00 AM") {
		t.Errorf("expected next run in body: %q", c.sent[0].Body)
	}
	if strings.Contains(c.sent[0].Body, "admin panel") {
		t.Errorf("notification references an unavailable admin panel: %q", c.sent[0].Body)
	}
}

func TestNotifier_SendErrorsLoggedNotPanic(t *testing.T) {
	c := &fakeClient{available: true, failNext: errors.New("boom")}
	n := New(c, "casman", func() []string { return []string{"x@example.com"} })
	// Should not panic; error is logged.
	n.BackupFailed("disk")
}

func TestNotifierUpdateEventsHonorSwitchesAndRenderRequiredFields(t *testing.T) {
	c := &fakeClient{available: true}
	events := map[string]bool{}
	n := NewWithEventPolicy(c, "casman", func() []string { return []string{"ops@example.com"} }, func(name string) bool {
		return events[name]
	})
	n.SetIdentityResolver(func() (string, string) { return "manuals.example.test", "https://manuals.example.test" })

	n.UpdateAvailable("1.2.3", "1.2.4", "stable")
	n.UpdateInstalled("1.2.3", "1.2.4")
	n.UpdateFailed("1.2.4", "checksum mismatch")
	n.UpdateStaged("1.2.4")
	if len(c.sent) != 0 {
		t.Fatalf("disabled update events sent %d messages", len(c.sent))
	}

	for _, name := range []string{"update_available", "update_installed", "update_failed", "update_staged"} {
		events[name] = true
	}
	n.UpdateAvailable("1.2.3", "1.2.4", "stable")
	n.UpdateInstalled("1.2.3", "1.2.4")
	n.UpdateFailed("1.2.4", "checksum mismatch")
	n.UpdateStaged("1.2.4")
	if len(c.sent) != 4 {
		t.Fatalf("enabled update events sent %d messages, want 4", len(c.sent))
	}
	checks := [][]string{
		{"Current version: 1.2.3", "New version: 1.2.4", "Channel: stable"},
		{"Previous version: 1.2.3", "New version: 1.2.4"},
		{"1.2.4", "checksum mismatch"},
		{"1.2.4", "Restart the server to apply it"},
	}
	for index, message := range c.sent {
		for _, value := range checks[index] {
			if !strings.Contains(message.Body, value) {
				t.Errorf("update notification %d body missing %q: %q", index, value, message.Body)
			}
		}
		if !strings.Contains(message.Body, "casman (manuals.example.test)") || !strings.Contains(message.Body, "https://manuals.example.test") {
			t.Errorf("update notification %d missing server identity: %q", index, message.Body)
		}
	}
}

// Nil-receiver safety on the method itself is not part of the contract; the
// short-circuit lives in dispatch() and is exercised by the no-SMTP / no-
// recipient tests above.
