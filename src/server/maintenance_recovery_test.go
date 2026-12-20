package server

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/notify"
	"github.com/apimgr/casman/src/server/handler"
	"github.com/apimgr/casman/src/server/store"
)

type maintenanceRecoveryMail struct {
	messages []string
}

func (m *maintenanceRecoveryMail) IsAvailable() bool { return true }

func (m *maintenanceRecoveryMail) Send(_, subject, body string) error {
	m.messages = append(m.messages, subject+"\n"+body)
	return nil
}

func TestPreviousMaintenanceRecoveryNotifiesAndAuditsOperatorRestart(t *testing.T) {
	directory := t.TempDir()
	cfg := &config.Config{}
	cfg.Server.Maintenance.Notify.OnExit = true
	handlers := handler.New(cfg, "1.0.0", "commit", "date")
	if err := handlers.Init(filepath.Join(directory, "server.db")); err != nil {
		t.Fatalf("initialize handlers: %v", err)
	}
	t.Cleanup(func() { _ = handlers.Close() })
	handlers.SetConfigSnapshot(cfg)
	database := handlers.Database()
	if err := database.SetAuditLog(filepath.Join(directory, "logs", "audit.log")); err != nil {
		t.Fatalf("set audit log: %v", err)
	}
	if err := database.LogAudit(store.AuditEvent{
		Level: "info", Category: "system", Action: "server.maintenance_entered",
		ActorType: "system", Details: `{"reason":"database_connection"}`, Success: true,
	}); err != nil {
		t.Fatalf("record maintenance entry: %v", err)
	}
	transition, err := database.LatestMaintenanceTransition()
	if err != nil || transition == nil {
		t.Fatalf("load pending transition: %#v, %v", transition, err)
	}
	mail := &maintenanceRecoveryMail{}
	notifier := notify.NewWithEventPolicy(mail, "casman", func() []string { return []string{"admin@example.test"} }, func(string) bool { return true })
	server := &Server{cfg: cfg, handlers: handlers, notifier: notifier, previousMaintenanceTransition: transition}
	server.completePreviousMaintenanceRecovery()
	if len(mail.messages) != 1 || !strings.Contains(mail.messages[0], "operator restart") {
		t.Fatalf("operator recovery notifications = %#v", mail.messages)
	}
	logs, err := database.GetAuditLogs(10, 0)
	if err != nil {
		t.Fatalf("read audit mirror: %v", err)
	}
	foundExit := false
	for _, entry := range logs {
		if entry["action"] != "server.maintenance_exited" {
			continue
		}
		foundExit = true
		if !strings.Contains(entry["details"].(string), `"recovery_cause":"operator_restart"`) {
			t.Fatalf("recovery audit details = %v", entry["details"])
		}
	}
	if !foundExit || server.previousMaintenanceTransition != nil {
		t.Fatalf("recovery exit event found=%t, pending=%#v", foundExit, server.previousMaintenanceTransition)
	}
}
