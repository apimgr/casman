package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnsureWebhookSecretsPersistsPrivateStableSiblingSecrets(t *testing.T) {
	dir := t.TempDir()
	secretsPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("server:\n  token: keep-this-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Paths: PathConfig{ConfigDir: dir}}
	cfg.Server.Contact.Admin.Webhooks = map[string]string{"generic": "https://hooks.example/secret"}
	if _, err := EnsureWebhookSecrets(cfg); err != nil {
		t.Fatal(err)
	}
	secret := cfg.Server.Contact.Admin.Webhooks["generic_secret"]
	if len(secret) != 43 {
		t.Fatalf("generated signing secret length = %d, want 43 base64url characters", len(secret))
	}
	if !isConfigSecret("server.contact.admin.webhooks_generic_secret", secret) {
		t.Fatal("webhook signing secret is not classified as a configuration secret")
	}
	content, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !containsAll(string(content), "keep-this-value", "webhooks_generic_secret", secret) {
		t.Fatalf("secrets file did not preserve existing secrets and add the webhook secret: %s", content)
	}
	if strings.Contains(string(content), "webhooks:\n") {
		t.Fatalf("secrets file used a nested webhook map instead of flat keys: %s", content)
	}
	info, err := os.Stat(secretsPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("secrets file permissions = %v, %v", info, err)
	}
	if _, err := EnsureWebhookSecrets(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Contact.Admin.Webhooks["generic_secret"] != secret {
		t.Fatal("webhook secret changed when already configured")
	}
}

func TestEnsureWebhookSecretsPreservesOperatorProvidedSecret(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{Paths: PathConfig{ConfigDir: dir}}
	cfg.Server.Contact.Security.Webhooks = map[string]string{
		"slack":        "https://hooks.example/slack",
		"slack_secret": "operator-defined-secret",
	}
	if _, err := EnsureWebhookSecrets(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Contact.Security.Webhooks["slack_secret"] != "operator-defined-secret" {
		t.Fatal("operator-provided webhook secret was replaced")
	}
}

func TestContactRecipientAndWebhookSettingsAreHotReloadable(t *testing.T) {
	for _, key := range []string{
		"server.contact.admin.email",
		"server.contact.security.webhooks_generic",
		"server.contact.security.webhooks_generic_secret",
	} {
		if got := configChangeClass(key); got != "hot" {
			t.Errorf("configChangeClass(%q) = %q, want hot", key, got)
		}
	}
}

func containsAll(value string, parts ...string) bool {
	for _, part := range parts {
		if !strings.Contains(value, part) {
			return false
		}
	}
	return true
}
