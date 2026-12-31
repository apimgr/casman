package secret

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestLoadOrCreate_GeneratesAndReusesKey(t *testing.T) {
	dir := t.TempDir()

	v1, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}

	secretsPath := filepath.Join(dir, secretsFileName)
	info, err := os.Stat(secretsPath)
	if err != nil {
		t.Fatalf("stat secrets file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("secrets file perm = %o, want 0600", perm)
	}
	contents, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "encryption_key:") || !strings.Contains(string(contents), "operator_token: adm_") {
		t.Fatal("secrets file is missing generated credentials")
	}

	plain := []byte("hello world")
	sealed, err := v1.Encrypt(plain)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	v2, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("second load: %v", err)
	}
	got, err := v2.Decrypt(sealed)
	if err != nil {
		t.Fatalf("decrypt across instances: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Errorf("round-trip mismatch: got %q, want %q", got, plain)
	}
}

func TestOperatorTokenStateAndReplacementPreserveOtherSecrets(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadOrCreate(dir); err != nil {
		t.Fatal(err)
	}
	oldToken, present, err := ReadOperatorTokenState(dir)
	if err != nil || !present {
		t.Fatalf("read generated operator token state: present=%v err=%v", present, err)
	}
	key, err := ReadEncryptionKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	newToken, err := newOperatorToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := SetOperatorToken(dir, newToken); err != nil {
		t.Fatal(err)
	}
	got, present, err := ReadOperatorTokenState(dir)
	if err != nil || !present || got != newToken || got == oldToken {
		t.Fatalf("replaced operator token state = (%q, %v, %v)", got, present, err)
	}
	keyAfter, err := ReadEncryptionKey(dir)
	if err != nil || !bytes.Equal(keyAfter, key) {
		t.Fatalf("operator token replacement changed encryption key: err=%v", err)
	}
}

func TestProtectDNSCredentialsEncryptsAndReadsStoredValues(t *testing.T) {
	dir := t.TempDir()
	vault, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	plain := map[string]string{"CF_DNS_API_TOKEN": "private-provider-token"}
	returned, err := ProtectDNSCredentials(dir, vault, plain)
	if err != nil {
		t.Fatalf("protect credentials: %v", err)
	}
	if returned["CF_DNS_API_TOKEN"] != plain["CF_DNS_API_TOKEN"] {
		t.Fatal("plaintext credentials changed in memory")
	}
	path := filepath.Join(dir, secretsFileName)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), plain["CF_DNS_API_TOKEN"]) || !strings.Contains(string(data), "enc:v1:") {
		t.Fatal("DNS credentials were not encrypted at rest")
	}
	var decoded map[string]interface{}
	if err := yaml.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	sslValues := decoded["ssl"].(map[string]interface{})
	letsencrypt := sslValues["letsencrypt"].(map[string]interface{})
	credentials := letsencrypt["dns_credentials"].(map[string]interface{})
	stored := credentials["CF_DNS_API_TOKEN"].(string)
	if !strings.HasPrefix(stored, "enc:v1:") {
		t.Fatalf("stored credential = %q", stored)
	}
	loaded, err := ProtectDNSCredentials(dir, vault, map[string]string{"CF_DNS_API_TOKEN": stored})
	if err != nil {
		t.Fatalf("decrypt stored credentials: %v", err)
	}
	if loaded["CF_DNS_API_TOKEN"] != plain["CF_DNS_API_TOKEN"] {
		t.Fatal("stored DNS credential did not decrypt")
	}
}

func TestStageEncryptionKeyReencryptsDNSCredentialsAtomically(t *testing.T) {
	dir := t.TempDir()
	oldVault, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	plain := map[string]string{"CF_DNS_API_TOKEN": "private-provider-token"}
	if _, err := ProtectDNSCredentials(dir, oldVault, plain); err != nil {
		t.Fatal(err)
	}
	oldKey, err := ReadEncryptionKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	nextKey, err := StageEncryptionKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	activeKey, err := ReadEncryptionKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(activeKey, oldKey) {
		t.Fatal("staging changed the active key before database preparation")
	}
	stageInfo, err := os.Stat(filepath.Join(dir, secretsFileName+".new"))
	if err != nil || stageInfo.Mode().Perm() != 0o600 {
		t.Fatalf("staged secrets permissions = %v, %v", stageInfo, err)
	}
	if staged, err := ReadStagedEncryptionKey(dir); err != nil || !bytes.Equal(staged, nextKey) {
		t.Fatalf("staged key = %x, %v", staged, err)
	}
	if err := ActivateStagedEncryptionKey(dir); err != nil {
		t.Fatal(err)
	}
	newVault, err := NewVault(nextKey)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, secretsFileName))
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		t.Fatal(err)
	}
	sslValues := values["ssl"].(map[string]any)
	letsencrypt := sslValues["letsencrypt"].(map[string]any)
	credentials := letsencrypt["dns_credentials"].(map[string]any)
	stored := credentials["CF_DNS_API_TOKEN"].(string)
	loaded, err := ProtectDNSCredentials(dir, newVault, map[string]string{"CF_DNS_API_TOKEN": stored})
	if err != nil || loaded["CF_DNS_API_TOKEN"] != plain["CF_DNS_API_TOKEN"] {
		t.Fatalf("staged DNS credential did not survive activation: %v", err)
	}
}

func TestLoadOrCreateWithOperatorReusesToken(t *testing.T) {
	dir := t.TempDir()
	_, firstToken, generated, err := LoadOrCreateWithOperator(dir)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	if !validOperatorToken(firstToken) || len(generated) != 2 {
		t.Fatalf("first token/generated = (%q, %#v)", firstToken, generated)
	}
	_, secondToken, generated, err := LoadOrCreateWithOperator(dir)
	if err != nil {
		t.Fatalf("second load: %v", err)
	}
	if secondToken != firstToken || len(generated) != 0 {
		t.Fatalf("reused token/generated = (%q, %#v)", secondToken, generated)
	}
}

func TestLoadOrCreateWithOperatorRejectsMalformedTokenWithoutChangingIt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, secretsFileName)
	contents := []byte("server:\n  operator_token: adm_invalid\nsecurity:\n  encryption_key: " + strings.Repeat("0", 64) + "\n  encryption_key_version: 1\n")
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, generated, err := LoadOrCreateWithOperator(dir)
	if err == nil || !strings.Contains(err.Error(), "operator token is invalid") {
		t.Fatalf("malformed token error = %v, want redacted invalid-token error", err)
	}
	if strings.Contains(err.Error(), "adm_invalid") {
		t.Fatalf("malformed token leaked in error: %v", err)
	}
	if len(generated) != 0 {
		t.Fatalf("generated credentials despite invalid token: %#v", generated)
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !bytes.Equal(contents, after) {
		t.Fatalf("malformed operator token was changed:\nbefore %s\nafter %s", contents, after)
	}
}

func TestReadOperatorTokenIsReadOnly(t *testing.T) {
	dir := t.TempDir()
	if _, _, _, err := LoadOrCreateWithOperator(dir); err != nil {
		t.Fatalf("prepare token: %v", err)
	}
	want, err := ReadOperatorToken(dir)
	if err != nil {
		t.Fatalf("read operator token: %v", err)
	}
	if !validOperatorToken(want) {
		t.Fatal("read operator token has an invalid format")
	}
	secretsPath := filepath.Join(dir, secretsFileName)
	before, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadOperatorToken(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("read unexpectedly created a missing secrets file")
	}
	after, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("read operator token modified secrets.yml")
	}
}

func TestLoadOrCreateMetricsTokensGeneratesAndReusesIndependentValues(t *testing.T) {
	dir := t.TempDir()
	if _, _, _, err := LoadOrCreateWithOperator(dir); err != nil {
		t.Fatal(err)
	}
	first, generated, err := LoadOrCreateMetricsTokens(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(generated) != 3 {
		t.Fatalf("generated keys = %#v", generated)
	}
	for _, service := range []string{"prometheus", "grafana", "loki"} {
		if !strings.HasPrefix(first[service], "mtr_") || len(first[service]) != 36 {
			t.Errorf("invalid %s token shape", service)
		}
	}
	second, generated, err := LoadOrCreateMetricsTokens(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(generated) != 0 {
		t.Fatalf("unexpected regenerated keys: %#v", generated)
	}
	for service, token := range first {
		if second[service] != token {
			t.Errorf("%s token changed between loads", service)
		}
	}
}

func TestLoadOrCreateMigratesLegacyMasterKey(t *testing.T) {
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "security", legacyKeyName)
	if err := os.MkdirAll(filepath.Dir(legacyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	legacyKey := bytes.Repeat([]byte{0x42}, keyLen)
	if err := os.WriteFile(legacyPath, legacyKey, 0o600); err != nil {
		t.Fatal(err)
	}
	oldVault, err := newVault(legacyKey)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := oldVault.Encrypt([]byte("preserve encrypted data"))
	if err != nil {
		t.Fatal(err)
	}
	vault, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := vault.Decrypt(sealed)
	if err != nil || string(plain) != "preserve encrypted data" {
		t.Fatalf("legacy ciphertext migration = %q, %v", plain, err)
	}
	if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Error("legacy master key remains after migration")
	}
	contents, err := os.ReadFile(filepath.Join(dir, secretsFileName))
	if err != nil || !strings.Contains(string(contents), hex.EncodeToString(legacyKey)) {
		t.Fatal("secrets.yml does not preserve the migrated encryption key")
	}
}

func TestDecrypt_RejectsTamper(t *testing.T) {
	v, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	sealed, err := v.Encrypt([]byte("payload"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	sealed[len(sealed)-1] ^= 0xFF
	if _, err := v.Decrypt(sealed); err == nil {
		t.Error("expected auth failure on tampered ciphertext")
	}
}

func TestDecrypt_RejectsShort(t *testing.T) {
	v, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if _, err := v.Decrypt([]byte{0x00}); err == nil {
		t.Error("expected error for too-short ciphertext")
	}
}
