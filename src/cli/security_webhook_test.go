package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/securityreport"
	"github.com/apimgr/casman/src/server/store"
)

func TestQueueSecurityStatusWebhookContainsOnlyTriageSummary(t *testing.T) {
	db, err := store.New(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	reports, _, err := securityreport.OpenOnDatabase(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reports.Close() }()
	appCfg := &config.Config{Paths: config.PathConfig{ConfigDir: t.TempDir()}}
	appCfg.Server.Contact.Security.Webhooks = map[string]string{
		"generic": "https://hooks.example/security", "generic_secret": "signing-secret",
	}
	comment := "private operator comment"
	report := securityreport.Summary{
		TrackingID: "sec_0123456789abcdef", Status: "triaged", Severity: "high", Component: "API", Comment: comment,
	}
	if err := queueSecurityStatusWebhook(appCfg, reports, report, "en"); err != nil {
		t.Fatal(err)
	}
	entries, err := db.ClaimWebhookOutbox(context.Background(), time.Now().UTC(), time.Minute, 1)
	if err != nil || len(entries) != 1 {
		t.Fatalf("status event outbox = %+v, %v", entries, err)
	}
	var event map[string]any
	if err := json.Unmarshal(entries[0].Payload, &event); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{comment, "researcher@example.test", "https://hooks.example", "signing-secret"} {
		if strings.Contains(string(entries[0].Payload), forbidden) {
			t.Errorf("status webhook exposed %q: %s", forbidden, entries[0].Payload)
		}
	}
	for _, required := range []string{"security.report_status_updated", "sec_0123456789abcdef", "triaged", "Component: API", "--maintenance security show"} {
		if !strings.Contains(string(entries[0].Payload), required) {
			t.Errorf("status webhook missing %q: %s", required, entries[0].Payload)
		}
	}
	if err := queueSecurityStatusWebhook(appCfg, reports, report, "es"); err != nil {
		t.Fatal(err)
	}
	localized, err := db.ClaimWebhookOutbox(context.Background(), time.Now().UTC(), time.Minute, 1)
	if err != nil || len(localized) != 1 {
		t.Fatalf("localized status event outbox = %+v, %v", localized, err)
	}
	for _, required := range []string{"Estado del informe de seguridad actualizado", "Componente: API", "Lea el informe cifrado con"} {
		if !strings.Contains(string(localized[0].Payload), required) {
			t.Errorf("Spanish status webhook missing %q: %s", required, localized[0].Payload)
		}
	}
}
