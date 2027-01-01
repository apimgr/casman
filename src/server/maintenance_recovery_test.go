package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/notify"
	"github.com/apimgr/casman/src/server/handler"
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
	cfg.Paths.DataDir = directory
	cfg.Paths.LogDir = filepath.Join(directory, "logs")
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
	episode, err := newMaintenanceEpisode("database_connection", time.Now().UTC().Add(-time.Minute))
	if err != nil {
		t.Fatalf("create pending maintenance episode: %v", err)
	}
	if err := writeMaintenanceEpisode(directory, episode); err != nil {
		t.Fatalf("write pending maintenance episode: %v", err)
	}
	mail := &maintenanceRecoveryMail{}
	notifier := notify.NewWithEventPolicy(mail, "casman", func() []string { return []string{"admin@example.test"} }, func(string) bool { return true })
	server := &Server{cfg: cfg, handlers: handlers, notifier: notifier, maintenanceState: episode}
	server.completePreviousMaintenanceRecovery()
	if len(mail.messages) != 1 || !strings.Contains(mail.messages[0], "operator restart") {
		t.Fatalf("operator recovery notifications = %#v", mail.messages)
	}
	logData, err := os.ReadFile(cfg.AuditLogPath())
	if err != nil {
		t.Fatalf("read authoritative audit log: %v", err)
	}
	if !strings.Contains(string(logData), `"event":"server.maintenance_exited"`) || !strings.Contains(string(logData), `"recovery_cause":"operator_restart"`) {
		t.Fatalf("authoritative audit log missing operator restart event: %s", logData)
	}
	if server.maintenanceState != nil {
		t.Fatalf("maintenance state remains after recovery: %#v", server.maintenanceState)
	}
	if _, err := os.Stat(maintenanceStatePath(directory)); !os.IsNotExist(err) {
		t.Fatalf("completed maintenance state still exists: %v", err)
	}
}
