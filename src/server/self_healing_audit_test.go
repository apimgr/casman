package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/casapps/casman/src/notify"
)

func TestSelfHealingExhaustionWritesAuditEvent(t *testing.T) {
	server := newConfigAuditTestServer(t)
	server.recordSelfHealingExhausted(4, "filesystem_write")
	entries, err := server.handlers.Database().GetAuditLogs(10, 0)
	if err != nil {
		t.Fatalf("read self-healing audit event: %v", err)
	}
	if len(entries) != 1 || entries[0]["action"] != "server.self_healing_exhausted" || entries[0]["category"] != "system" {
		t.Fatalf("self-healing audit entries = %#v", entries)
	}
	actor, ok := entries[0]["actor"].(map[string]interface{})
	if !ok || actor["type"] != "system" {
		t.Fatalf("self-healing audit actor = %#v, want system actor object", entries[0]["actor"])
	}
	if _, exists := actor["user_agent"]; exists {
		t.Fatalf("system self-healing actor includes user agent: %#v", actor)
	}
	var details map[string]any
	if err := json.Unmarshal([]byte(entries[0]["details"].(string)), &details); err != nil {
		t.Fatalf("decode self-healing audit details: %v", err)
	}
	if details["reason"] != "filesystem_write" || details["attempts"] != float64(4) {
		t.Fatalf("self-healing audit details = %#v", details)
	}
}

func TestSelfHealingExhaustionNotifiesConfiguredOperatorOnce(t *testing.T) {
	server := newConfigAuditTestServer(t)
	mail := &captureNotificationSMTP{}
	server.notifier = notify.NewWithEventPolicy(mail, "casman", func() []string {
		return []string{"ops@example.test"}
	}, func(event string) bool {
		return event == "database_error"
	})

	server.recordSelfHealingExhausted(4, "filesystem_write")
	if len(mail.messages) != 1 {
		t.Fatalf("self-healing exhaustion notifications = %d, want one", len(mail.messages))
	}
	for _, value := range []string{"Automatic recovery is exhausted", "4 failed attempts", "operator", "restart"} {
		if !strings.Contains(strings.ToLower(mail.messages[0]), strings.ToLower(value)) {
			t.Errorf("self-healing notification omitted %q: %s", value, mail.messages[0])
		}
	}
}
