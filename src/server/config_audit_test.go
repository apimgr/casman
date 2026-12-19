package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casman/src/config"
	"github.com/casapps/casman/src/server/handler"
)

func newConfigAuditTestServer(t *testing.T) *Server {
	t.Helper()
	directory := t.TempDir()
	cfg := &config.Config{}
	handlers := handler.New(cfg, "1.0.0", "commit", "date")
	if err := handlers.Init(filepath.Join(directory, "server.db")); err != nil {
		t.Fatalf("initialize audit test handlers: %v", err)
	}
	t.Cleanup(func() { _ = handlers.Close() })
	if err := handlers.Database().SetAuditLog(filepath.Join(directory, "logs", "audit.log")); err != nil {
		t.Fatalf("initialize authoritative audit log: %v", err)
	}
	return &Server{cfg: cfg, handlers: handlers}
}

func TestGeneratedSecretsWriteKeyOnlyAuditEvents(t *testing.T) {
	directory := t.TempDir()
	configDir := filepath.Join(directory, "config")
	auditPath := filepath.Join(directory, "logs", "audit.log")
	cfg := &config.Config{}
	cfg.Paths.ConfigDir = configDir
	cfg.Paths.DataDir = filepath.Join(directory, "data")
	cfg.Server.SSL.Enabled = false
	cfg.Server.Contact.Admin.Webhooks = map[string]string{"generic": "https://hooks.example.invalid/private"}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatalf("create generated-secret config directory: %v", err)
	}
	handlers := handler.New(cfg, "1.0.0", "commit", "date")
	if err := handlers.Init(filepath.Join(directory, "server.db")); err != nil {
		t.Fatalf("initialize generated-secret audit handlers: %v", err)
	}
	t.Cleanup(func() { _ = handlers.Close() })
	if err := handlers.Database().SetAuditLog(auditPath); err != nil {
		t.Fatalf("initialize generated-secret audit log: %v", err)
	}
	server := &Server{cfg: cfg, handlers: handlers}
	server.ensureWebhookSecrets(cfg)
	webhookSecret := cfg.Server.Contact.Admin.Webhooks["generic_secret"]
	if webhookSecret == "" {
		t.Fatal("webhook secret was not generated")
	}
	if err := server.initSSL(); err != nil {
		t.Fatalf("initialize generated secrets: %v", err)
	}

	content, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read generated-secret audit log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 6 {
		t.Fatalf("generated-secret audit event count = %d, want 6", len(lines))
	}
	wantKeys := map[string]bool{
		"server.contact.admin.webhooks_generic_secret": false,
		"server.security.encryption_key":               false,
		"server.token":                                 false,
		"server.metrics.auth.tokens.prometheus":        false,
		"server.metrics.auth.tokens.grafana":           false,
		"server.metrics.auth.tokens.loki":              false,
	}
	for _, line := range lines {
		var entry struct {
			Event string `json:"event"`
			Actor struct {
				Type string `json:"type"`
			} `json:"actor"`
			Target struct {
				Type string `json:"type"`
				ID   string `json:"id"`
			} `json:"target"`
			Details map[string]any `json:"details"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("decode generated-secret audit entry: %v", err)
		}
		if entry.Event != "config.secret_generated" || entry.Actor.Type != "system" || entry.Target.Type != "config" {
			t.Errorf("generated-secret audit entry has unexpected identity: event=%q actor=%q target=%q", entry.Event, entry.Actor.Type, entry.Target.Type)
		}
		key, ok := entry.Details["key"].(string)
		if !ok || len(entry.Details) != 1 || key != entry.Target.ID {
			t.Errorf("generated-secret audit details must contain only the target key name")
			continue
		}
		if _, ok := wantKeys[key]; !ok || wantKeys[key] {
			t.Errorf("unexpected or duplicate generated-secret audit key %q", key)
			continue
		}
		wantKeys[key] = true
		if strings.Contains(line, "https://hooks.example.invalid/private") || strings.Contains(line, webhookSecret) {
			t.Error("generated-secret audit event exposed webhook data")
		}
	}
	for key, found := range wantKeys {
		if !found {
			t.Errorf("generated-secret audit event for key %q is missing", key)
		}
	}
}

func TestExpiredSSLCertificateAuditIsRecordedOnceUntilRenewed(t *testing.T) {
	server := newConfigAuditTestServer(t)
	now := time.Date(2026, time.December, 3, 12, 0, 0, 0, time.UTC)
	expired := now.Add(-time.Hour)
	server.recordSSLCertificateExpiry("docs.example.test", expired, now)
	server.recordSSLCertificateExpiry("docs.example.test", expired, now.Add(time.Minute))
	server.recordSSLCertificateExpiry("docs.example.test", now.Add(time.Hour), now)
	server.recordSSLCertificateExpiry("docs.example.test", expired, now.Add(2*time.Hour))

	entries, err := server.handlers.Database().GetAuditLogs(20, 0)
	if err != nil {
		t.Fatalf("read SSL expiry audit entries: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("SSL expiry audit entries = %d, want one event per expired-certificate period", len(entries))
	}
	for _, entry := range entries {
		actor, ok := entry["actor"].(map[string]interface{})
		if !ok {
			t.Fatalf("SSL expiry audit actor = %#v, want object", entry["actor"])
		}
		if entry["action"] != "config.ssl_expired" || entry["category"] != "config" || actor["type"] != "system" || entry["target_id"] != "docs.example.test" {
			t.Errorf("SSL expiry audit entry = %#v", entry)
		}
		if _, exists := actor["ip"]; exists {
			t.Errorf("system SSL expiry actor includes IP: %#v", actor)
		}
		if _, exists := actor["user_agent"]; exists {
			t.Errorf("system SSL expiry actor includes user agent: %#v", actor)
		}
		var details map[string]string
		if err := json.Unmarshal([]byte(entry["details"].(string)), &details); err != nil {
			t.Fatalf("decode SSL expiry details: %v", err)
		}
		if details["domain"] != "docs.example.test" {
			t.Errorf("SSL expiry details = %#v", details)
		}
	}
}

func TestTorAddressRegenerationAuditStoresOnlyPrefixes(t *testing.T) {
	server := newConfigAuditTestServer(t)
	oldAddress := "abcdefgh1234567890.onion"
	newAddress := "zyxwvuts0987654321.onion"
	server.auditTorAddressRegenerated(oldAddress, newAddress)
	server.auditTorAddressRegenerated(newAddress, newAddress)

	entries, err := server.handlers.Database().GetAuditLogs(20, 0)
	if err != nil {
		t.Fatalf("read Tor address audit entries: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("Tor address audit entries = %d, want one changed address", len(entries))
	}
	entry := entries[0]
	actor, ok := entry["actor"].(map[string]interface{})
	if !ok {
		t.Fatalf("Tor address audit actor = %#v, want object", entry["actor"])
	}
	if entry["action"] != "config.tor_address_regenerated" || entry["category"] != "config" || actor["type"] != "system" || entry["target_id"] != "" {
		t.Fatalf("Tor address audit metadata = %#v", entry)
	}
	if _, exists := actor["ip"]; exists {
		t.Fatalf("system Tor address actor includes IP: %#v", actor)
	}
	if _, exists := actor["user_agent"]; exists {
		t.Fatalf("system Tor address actor includes user agent: %#v", actor)
	}
	details := entry["details"].(string)
	if strings.Contains(details, oldAddress) || strings.Contains(details, newAddress) {
		t.Fatalf("Tor address audit details expose full addresses: %s", details)
	}
	var prefixes map[string]string
	if err := json.Unmarshal([]byte(details), &prefixes); err != nil {
		t.Fatalf("decode Tor address audit details: %v", err)
	}
	if prefixes["old_prefix"] != "abcdefgh" || prefixes["new_prefix"] != "zyxwvuts" {
		t.Fatalf("Tor address audit prefixes = %#v", prefixes)
	}
}
