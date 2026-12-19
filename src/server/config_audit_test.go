package server

import (
	"encoding/json"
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
