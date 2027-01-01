package securityreport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/apimgr/casman/src/secret"
	appstore "github.com/apimgr/casman/src/server/store"
)

func TestDecryptFailureAuditUsesAllowedAutonomousMetadata(t *testing.T) {
	dir := t.TempDir()
	db, err := appstore.New(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	reports, _, err := OpenOnDatabase(db)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reports.Close() }()
	auditPath := filepath.Join(dir, "audit.log")
	if err := db.SetAuditLog(auditPath); err != nil {
		t.Fatal(err)
	}
	reports.logDecryptFailure("security_reports", "row-1")
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var entry appstore.AuditEntry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &entry); err != nil {
		t.Fatalf("decode audit entry: %v", err)
	}
	if entry.Event != "security.decrypt_failed" || entry.Source != "" || entry.Actor.Type != "system" || entry.Actor.IP != "" || entry.Target == nil || entry.Target.ID != "row-1" {
		t.Fatalf("decrypt failure audit entry = %#v, want autonomous system event with no source or IP", entry)
	}
}

func TestOpenOnDatabaseSharesApplicationStore(t *testing.T) {
	db, err := appstore.New(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	reports, _, err := OpenOnDatabase(db)
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := reports.Close(); err != nil {
		t.Fatalf("closing shared report store: %v", err)
	}
	if err := db.PingContext(context.Background()); err != nil {
		t.Fatalf("shared application store was closed: %v", err)
	}
	var tableCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='security_reports'`).Scan(&tableCount); err != nil {
		t.Fatal(err)
	}
	if tableCount != 1 {
		t.Fatalf("security_reports tables in shared application store = %d, want 1", tableCount)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityReportSchemaUsesCreditNameLimitsForEachDialect(t *testing.T) {
	tests := []struct {
		dialect string
		want    string
	}{
		{dialect: "sqlite", want: "credit_name TEXT,"},
		{dialect: "libsql", want: "credit_name TEXT,"},
		{dialect: "pgx", want: "credit_name VARCHAR(100),"},
		{dialect: "mysql", want: "credit_name VARCHAR(100),"},
		{dialect: "sqlserver", want: "credit_name NVARCHAR(200),"},
	}
	for _, test := range tests {
		t.Run(test.dialect, func(t *testing.T) {
			if schema := securityReportSchema(test.dialect); !strings.Contains(schema, test.want) {
				t.Fatalf("security report schema does not contain %q", test.want)
			}
		})
	}
	for _, dialect := range []string{"sqlite", "libsql", "pgx", "mysql", "sqlserver"} {
		schema := securityReportSchema(dialect)
		if !strings.Contains(schema, "CREATE TABLE IF NOT EXISTS security_pgp_key_metadata") || !strings.Contains(schema, "fingerprint VARCHAR(40) NOT NULL") || !strings.Contains(schema, "keyservers_published TEXT NOT NULL DEFAULT '[]'") {
			t.Fatalf("%s schema omits PGP metadata columns", dialect)
		}
	}
	if strings.Contains(securityReportSchema("sqlserver"), "revoked BOOLEAN") {
		t.Fatal("SQL Server PGP metadata uses an unsupported BOOLEAN type")
	}
}

func TestPGPKeyMetadataPersistsLifecycleAndPublications(t *testing.T) {
	reports, _, err := Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reports.Close() }()
	createdAt := time.Date(2026, 12, 20, 14, 30, 0, 0, time.UTC)
	expiresAt := createdAt.AddDate(2, 0, 0)
	if err := reports.SetPGPMetadataWithExpiry("FINGERPRINT-NEW", createdAt, &expiresAt); err != nil {
		t.Fatal(err)
	}
	publications := []PublishedKeyserver{
		{Host: "keys.example.test", PublishedAt: createdAt.Add(time.Minute)},
		{Host: "keys2.example.test", PublishedAt: createdAt.Add(2 * time.Minute)},
	}
	if err := reports.SetPGPKeyserversPublished("FINGERPRINT-NEW", publications); err != nil {
		t.Fatal(err)
	}
	if err := reports.RevokePGPKey("FINGERPRINT-NEW"); err != nil {
		t.Fatal(err)
	}
	report := Report{TrackingID: "sec_revoked_pgp_key", IDWindow: 1, Severity: "high", Component: "API", Body: []byte("ciphertext"), BodyAlgorithm: "pgp", KeyFingerprint: "FINGERPRINT-NEW", TokenHash: "hash"}
	if err := reports.Save(report); err == nil {
		t.Fatal("report encrypted with a revoked PGP key was stored")
	}
	metadata, err := reports.GetPGPKeyMetadata()
	if err != nil {
		t.Fatal(err)
	}
	if metadata == nil || metadata.Fingerprint != "FINGERPRINT-NEW" || !metadata.CreatedAt.Equal(createdAt) || metadata.ExpiresAt == nil || !metadata.ExpiresAt.Equal(expiresAt) || !metadata.Revoked {
		t.Fatalf("PGP key metadata = %#v, want lifecycle and revoked state", metadata)
	}
	if len(metadata.KeyserversPublished) != 2 || metadata.KeyserversPublished[0].Host != "keys.example.test" || metadata.KeyserversPublished[1].Host != "keys2.example.test" {
		t.Fatalf("published keyservers = %#v", metadata.KeyserversPublished)
	}
	if fingerprint, err := reports.PGPFingerprint(); err != nil || fingerprint != "FINGERPRINT-NEW" {
		t.Fatalf("revoked PGP fingerprint = %q, %v", fingerprint, err)
	}
	if err := reports.SetPGPKeyserversPublished("FINGERPRINT-NEW", publications); err == nil {
		t.Fatal("revoked PGP key accepted a keyserver publication update")
	}
}

func TestPGPMetadataAdoptsExistingPublicKey(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	installationSecret := []byte("0123456789abcdef0123456789abcdef")
	public, fingerprint, err := GenerateKeypair(configDir, "Project Security", "security@example.test", installationSecret)
	if err != nil {
		t.Fatal(err)
	}
	wantFingerprint, wantCreatedAt, wantExpiresAt, err := PublicKeyMetadata(public)
	if err != nil || wantFingerprint != fingerprint {
		t.Fatalf("generated public key metadata = %q, %v; fingerprint %q", wantFingerprint, err, fingerprint)
	}
	reports, _, err := Open(filepath.Join(root, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reports.Close() }()
	if err := AdoptPGPMetadataFromPublicKey(configDir, reports); err != nil {
		t.Fatal(err)
	}
	metadata, err := reports.GetPGPKeyMetadata()
	if err != nil {
		t.Fatal(err)
	}
	if metadata == nil || metadata.Fingerprint != wantFingerprint || !metadata.CreatedAt.Equal(wantCreatedAt) || metadata.ExpiresAt == nil || wantExpiresAt == nil || !metadata.ExpiresAt.Equal(*wantExpiresAt) || metadata.Revoked {
		t.Fatalf("adopted PGP metadata = %#v", metadata)
	}
}

func TestSaveWithOutboxCommitsReportAndWebhookEventsAtomically(t *testing.T) {
	db, err := appstore.New(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	reports, _, err := OpenOnDatabase(db)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reports.Close() }()
	report := Report{TrackingID: "sec_outbox_success", Severity: "high", Component: "API", Body: []byte("encrypted report"), Contact: []byte("encrypted contact"), TokenHash: "hash"}
	entries := []appstore.WebhookOutboxEntry{
		{ID: "delivery-security", Role: "security", Transport: "generic", Event: "security.report_received", Payload: []byte(`{"role":"security"}`)},
		{ID: "delivery-admin", Role: "admin", Transport: "slack", Event: "security.report_received", Payload: []byte(`{"role":"admin"}`)},
	}
	if err := reports.SaveWithOutbox(report, entries); err != nil {
		t.Fatal(err)
	}
	if count, err := db.WebhookOutboxCount(context.Background()); err != nil || count != 2 {
		t.Fatalf("queued webhook count = %d, %v", count, err)
	}
	failedReport := Report{TrackingID: "sec_outbox_rollback", Severity: "low", Component: "CLI", Body: []byte("encrypted"), Contact: []byte("encrypted"), TokenHash: "hash"}
	if err := reports.SaveWithOutbox(failedReport, []appstore.WebhookOutboxEntry{{ID: "invalid"}}); err == nil {
		t.Fatal("invalid outbox row did not fail the report transaction")
	}
	if _, err := reports.Show(failedReport.TrackingID); err == nil {
		t.Fatal("report remained after its outbox transaction rolled back")
	}
	if count, err := db.WebhookOutboxCount(context.Background()); err != nil || count != 2 {
		t.Fatalf("outbox count after rollback = %d, %v", count, err)
	}
}

func TestResearcherLanguageIsStoredAsCanonicalSupportedLocale(t *testing.T) {
	db, err := appstore.New(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	reports, _, err := OpenOnDatabase(db)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reports.Close() }()
	for _, test := range []struct {
		id, input, want string
	}{
		{id: "sec_language_fr", input: "fr", want: "fr"},
		{id: "sec_language_invalid", input: "fr-CA", want: "en"},
	} {
		if err := reports.Save(Report{TrackingID: test.id, Severity: "low", Component: "API", Body: []byte("encrypted"), Contact: []byte("encrypted"), TokenHash: "hash", ResearcherLanguage: test.input}); err != nil {
			t.Fatalf("save %s: %v", test.id, err)
		}
		got, err := reports.ResearcherLanguage(test.id)
		if err != nil || got != test.want {
			t.Fatalf("researcher language for %s = %q, %v; want %q", test.id, got, err, test.want)
		}
	}
}

func TestCVEAssignmentValidatesAndPersistsWithoutChangingStatus(t *testing.T) {
	store, _, err := Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	report := Report{TrackingID: "sec_cve0123456789ab", IDWindow: 2, Severity: "high", Component: "API", Body: []byte("encrypted-body"), Contact: []byte("encrypted-contact"), TokenHash: "hash"}
	if err := store.Save(report); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"cve-2026-1234", "CVE-26-1234", "CVE-2026-123", "CVE-2026-ABCD", "CVE-2026-1234x"} {
		if err := store.Update(report.TrackingID, "", "", "", "", invalid, time.Now().UTC()); err == nil {
			t.Errorf("accepted malformed CVE identifier %q", invalid)
		}
	}
	if err := store.Update(report.TrackingID, "", "", "", "", "CVE-2026-12345", time.Now().UTC()); err != nil {
		t.Fatalf("assign CVE without status change: %v", err)
	}
	item, err := store.Show(report.TrackingID)
	if err != nil || item.CVEID != "CVE-2026-12345" || item.Status != "received" {
		t.Fatalf("CVE assignment changed report state unexpectedly: %#v err=%v", item, err)
	}
	if err := store.Update(report.TrackingID, "triaged", "", "", "", "", time.Now().UTC()); err != nil {
		t.Fatalf("update status after CVE assignment: %v", err)
	}
	item, err = store.Show(report.TrackingID)
	if err != nil || item.CVEID != "CVE-2026-12345" || item.Status != "triaged" {
		t.Fatalf("status update did not preserve CVE assignment: %#v err=%v", item, err)
	}
}

func TestEncryptionRotationRecoversAndReencryptsAllAESRows(t *testing.T) {
	root := t.TempDir()
	db, err := appstore.New(filepath.Join(root, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	reports, _, err := OpenOnDatabase(db)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reports.Close() }()
	configDir := filepath.Join(root, "config")
	oldVault, err := secret.LoadOrCreate(configDir)
	if err != nil {
		t.Fatal(err)
	}
	body, err := oldVault.Encrypt([]byte("report body"))
	if err != nil {
		t.Fatal(err)
	}
	contact, err := oldVault.Encrypt([]byte("researcher contact"))
	if err != nil {
		t.Fatal(err)
	}
	if err := reports.Save(Report{TrackingID: "sec_abcdef0123456789", IDWindow: 1, Severity: "high", Component: "API", Body: body, BodyAlgorithm: "aes-256-gcm", Contact: contact, TokenHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	tokenCipher, err := oldVault.Encrypt([]byte("own_secret"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO owners(id,created_at,last_seen_at) VALUES('owner-rotation',1,1)`); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO api_tokens(id,owner_id,kind,scope,token_hash,token_prefix,token_last4,token_enc,created_at) VALUES('token-rotation','owner-rotation','primary','global','hash','own_secret','cret',?,1)`, base64.RawStdEncoding.EncodeToString(tokenCipher))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	nextKey, err := secret.StageEncryptionKey(configDir)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := reports.RecoverEncryptionKeyRotation(configDir, oldVault, time.Now().UTC())
	if err != nil {
		t.Fatalf("recover staged rotation: %v", err)
	}
	if len(nextKey) != 32 {
		t.Fatal("staged encryption key has invalid length")
	}
	var bodyStored, contactStored []byte
	if err := db.QueryRow(`SELECT body_enc,contact_enc FROM security_reports WHERE tracking_id='sec_abcdef0123456789'`).Scan(&bodyStored, &contactStored); err != nil {
		t.Fatal(err)
	}
	if plain, err := rotated.Decrypt(bodyStored); err != nil || string(plain) != "report body" {
		t.Fatalf("re-encrypted report body = %q, %v", plain, err)
	}
	if plain, err := rotated.Decrypt(contactStored); err != nil || string(plain) != "researcher contact" {
		t.Fatalf("re-encrypted contact = %q, %v", plain, err)
	}
	var tokenStored string
	if err := db.QueryRow(`SELECT token_enc FROM api_tokens WHERE id='token-rotation'`).Scan(&tokenStored); err != nil {
		t.Fatal(err)
	}
	encoded, err := base64.RawStdEncoding.DecodeString(tokenStored)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := rotated.Decrypt(encoded); err != nil || string(plain) != "own_secret" {
		t.Fatalf("re-encrypted token = %q, %v", plain, err)
	}
}

func TestRotateInstallationSecretPreservesGraceAndRefusesOverlap(t *testing.T) {
	store, initial, err := Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	now := time.Now().UTC()
	next := bytes.Repeat([]byte{0x42}, 32)
	if err := store.RotateInstallationSecret(next, now); err != nil {
		t.Fatal(err)
	}
	current, previous, until, err := store.InstallationSecretState(now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(current, next) || !bytes.Equal(previous, initial) || !until.Equal(now.Add(7*24*time.Hour)) {
		t.Fatal("installation secret grace state is incorrect")
	}
	if err := store.RotateInstallationSecret(bytes.Repeat([]byte{0x43}, 32), now.Add(time.Minute)); err == nil {
		t.Fatal("overlapping installation secret rotation was accepted")
	}
}

func TestCookieSigningKeyAutomaticRotationUsesSevenDayGrace(t *testing.T) {
	store, _, err := Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	initial, err := store.AppSecretBytes("cookie_signing_key")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE app_secrets SET updated_at=? WHERE name='cookie_signing_key'`, now.Add(-91*24*time.Hour).Format(time.RFC3339Nano))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rotated, invalidTimestamp, _, err := store.RotateCookieSigningKeyIfDue(now)
	if err != nil || !rotated {
		t.Fatalf("due key rotation = %t, invalid timestamp %q, %v; want rotated", rotated, invalidTimestamp, err)
	}
	current, previous, err := store.CookieSigningKeys(now.Add(time.Second))
	if err != nil || len(current) != 32 || !bytes.Equal(previous, initial) {
		t.Fatalf("active/grace cookie keys = %d/%d bytes, %v", len(current), len(previous), err)
	}
	if bytes.Equal(current, initial) {
		t.Fatal("cookie signing key did not change")
	}
	if rotated, invalidTimestamp, timestampInvalid, err := store.RotateCookieSigningKeyIfDue(now.Add(time.Hour)); err != nil || rotated || invalidTimestamp != "" || timestampInvalid {
		t.Fatalf("overlapping rotation = %t, invalid timestamp %q, %v; want no rotation", rotated, invalidTimestamp, err)
	}
	if err := store.CleanupExpiredSecrets(now.Add(8 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, previous, err := store.CookieSigningKeys(now.Add(8 * 24 * time.Hour)); err != nil || len(previous) != 0 {
		t.Fatalf("expired previous cookie key = %d bytes, %v; want absent", len(previous), err)
	}
}

func TestCookieSigningKeyInvalidTimestampRotatesAndReportsValue(t *testing.T) {
	secrets, _, err := Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = secrets.Close() }()
	if err := secrets.db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE app_secrets SET updated_at='not-a-timestamp' WHERE name='cookie_signing_key'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	rotated, invalidTimestamp, timestampInvalid, err := secrets.RotateCookieSigningKeyIfDue(time.Now().UTC())
	if err != nil || !rotated || !timestampInvalid || invalidTimestamp != "not-a-timestamp" {
		t.Fatalf("invalid timestamp rotation = %t, %q, %v; want rotation and the bad value", rotated, invalidTimestamp, err)
	}
	var updatedAt string
	if err := secrets.db.QueryRow(`SELECT updated_at FROM app_secrets WHERE name='cookie_signing_key'`).Scan(&updatedAt); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(updatedAt, "Z") {
		t.Fatalf("rotated key updated_at = %q, want canonical UTC suffix", updatedAt)
	}
}

func TestInstallationSecretSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.db")
	first, firstSecret, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, secondSecret, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := second.Close(); err != nil {
			t.Errorf("close reopened store: %v", err)
		}
	}()
	if string(firstSecret) != string(secondSecret) {
		t.Fatal("installation secret changed after reopening the database")
	}
}

func TestCaptchaIsPersistentAndSingleUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.db")
	store, _, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	answer := "17"
	digest := sha256.Sum256([]byte(answer))
	now := time.Now().UTC()
	if err := store.AddCaptcha("challenge-a", hex.EncodeToString(digest[:]), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !store.ConsumeCaptcha("challenge-a", answer, now) {
		t.Fatal("valid challenge was rejected")
	}
	if store.ConsumeCaptcha("challenge-a", answer, now) {
		t.Fatal("challenge was accepted more than once")
	}
	if err := store.AddCaptcha("challenge-b", hex.EncodeToString(digest[:]), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if store.ConsumeCaptcha("challenge-b", "18", now) {
		t.Fatal("incorrect answer was accepted")
	}
	if store.ConsumeCaptcha("challenge-b", answer, now) {
		t.Fatal("incorrect attempt did not consume the challenge")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSaveRejectsReportEncryptedWithRetiredPGPKey(t *testing.T) {
	store, _, err := Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.SetPGPMetadata("CURRENT-FINGERPRINT", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	report := Report{TrackingID: "sec_abcdef0123456789", IDWindow: 1, Severity: "high", Component: "API", Body: []byte("ciphertext"), BodyAlgorithm: "pgp", KeyFingerprint: "OLD-FINGERPRINT", TokenHash: "hash"}
	if err := store.Save(report); err == nil {
		t.Fatal("report encrypted with retired PGP key was stored")
	}
}

func TestRotatePGPKeyReencryptsReportsAndRecoversStagedFiles(t *testing.T) {
	root := t.TempDir()
	store, installationSecret, err := Open(filepath.Join(root, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	configDir := filepath.Join(root, "config")
	oldPublic, oldFingerprint, err := GenerateKeypair(configDir, "Project Security", "security@example.test", installationSecret)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPGPMetadata(oldFingerprint, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	oldEntity, err := ParsePublicKey(oldPublic)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("encrypted vulnerability body")
	body, err := EncryptArmored(oldEntity, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(Report{TrackingID: "sec_abcdef0123456789", IDWindow: 1, Severity: "high", Component: "API", Body: body, BodyAlgorithm: "pgp", KeyFingerprint: oldFingerprint, TokenHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	oldCiphertext, err := os.ReadFile(filepath.Join(configDir, "security", "pgp.priv.asc.enc"))
	if err != nil {
		t.Fatal(err)
	}
	oldPrivate, err := DecryptPrivateKey(installationSecret, oldCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	newPublic, newFingerprint, err := StageKeypair(configDir, "Project Security", "security@example.test", installationSecret)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RotatePGPKey(oldPrivate, []byte(newPublic), newFingerprint, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := RecoverPGPRotation(configDir, store); err != nil {
		t.Fatal(err)
	}
	newCiphertext, err := os.ReadFile(filepath.Join(configDir, "security", "pgp.priv.asc.enc"))
	if err != nil {
		t.Fatal(err)
	}
	newPrivate, err := DecryptPrivateKey(installationSecret, newCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	reencrypted, _, err := store.ExportCiphertext("sec_abcdef0123456789")
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := DecryptArmored(newPrivate, reencrypted)
	if err != nil || !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("rotated report = %q, err=%v", decrypted, err)
	}
	if _, err := os.Stat(filepath.Join(configDir, "security", "pgp.priv.old.asc.enc")); err != nil {
		t.Fatalf("retired private key was not preserved: %v", err)
	}
}

func TestRecoverPGPRotationCompletesAfterPrivateKeyInstall(t *testing.T) {
	root := t.TempDir()
	store, installationSecret, err := Open(filepath.Join(root, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	configDir := filepath.Join(root, "config")
	_, oldFingerprint, err := GenerateKeypair(configDir, "Project Security", "security@example.test", installationSecret)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPGPMetadata(oldFingerprint, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	newPublic, newFingerprint, err := StageKeypair(configDir, "Project Security", "security@example.test", installationSecret)
	if err != nil {
		t.Fatal(err)
	}
	oldPrivatePath := filepath.Join(configDir, "security", "pgp.priv.asc.enc")
	oldPrivate, err := os.ReadFile(oldPrivatePath)
	if err != nil {
		t.Fatal(err)
	}
	decryptedOldPrivate, err := DecryptPrivateKey(installationSecret, oldPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RotatePGPKey(decryptedOldPrivate, []byte(newPublic), newFingerprint, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	securityDir := filepath.Join(configDir, "security")
	retiredPrivate := filepath.Join(securityDir, "pgp.priv.old.asc.enc")
	if err := os.Rename(oldPrivatePath, retiredPrivate); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(oldPrivatePath+".new", oldPrivatePath); err != nil {
		t.Fatal(err)
	}
	if err := RecoverPGPRotation(configDir, store); err != nil {
		t.Fatalf("recover rotation after private key install: %v", err)
	}
	activePublic, err := os.ReadFile(filepath.Join(securityDir, "pgp.pub.asc"))
	if err != nil {
		t.Fatal(err)
	}
	activeFingerprint, err := PublicKeyFingerprint(string(activePublic))
	if err != nil || activeFingerprint != newFingerprint {
		t.Fatalf("active public fingerprint = %q, err=%v; want %q", activeFingerprint, err, newFingerprint)
	}
	activePrivate, err := os.ReadFile(oldPrivatePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptPrivateKey(installationSecret, activePrivate); err != nil {
		t.Fatalf("active private key is not decryptable: %v", err)
	}
	retired, err := os.ReadFile(retiredPrivate)
	if err != nil || !bytes.Equal(retired, oldPrivate) {
		t.Fatalf("retired private key changed during recovery: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(securityDir, "pgp.pub.asc.new")); !os.IsNotExist(err) {
		t.Fatalf("staged public key remains after recovery: %v", err)
	}
}

func TestRecoverPGPRotationInstallsSignatureAfterPublicKeyRename(t *testing.T) {
	root := t.TempDir()
	store, installationSecret, err := Open(filepath.Join(root, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	configDir := filepath.Join(root, "config")
	oldPublic, oldFingerprint, err := GenerateKeypair(configDir, "Project Security", "security@example.test", installationSecret)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPGPMetadata(oldFingerprint, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	newPublic, newFingerprint, err := StageKeypair(configDir, "Project Security", "security@example.test", installationSecret)
	if err != nil {
		t.Fatal(err)
	}
	oldPrivatePath := filepath.Join(configDir, "security", "pgp.priv.asc.enc")
	oldCiphertext, err := os.ReadFile(oldPrivatePath)
	if err != nil {
		t.Fatal(err)
	}
	oldPrivate, err := DecryptPrivateKey(installationSecret, oldCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := SignRotatedPublicKey(oldPrivate, []byte(newPublic))
	if err != nil {
		t.Fatal(err)
	}
	if err := StageKeySignature(configDir, signature); err != nil {
		t.Fatal(err)
	}
	if err := store.RotatePGPKey(oldPrivate, []byte(newPublic), newFingerprint, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	securityDir := filepath.Join(configDir, "security")
	if err := os.Rename(oldPrivatePath, filepath.Join(securityDir, "pgp.priv.old.asc.enc")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(oldPrivatePath+".new", oldPrivatePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(securityDir, "pgp.pub.asc.new"), filepath.Join(securityDir, "pgp.pub.asc")); err != nil {
		t.Fatal(err)
	}
	if err := RecoverPGPRotation(configDir, store); err != nil {
		t.Fatalf("recover rotation after public key rename: %v", err)
	}
	installedSignature, err := os.ReadFile(filepath.Join(securityDir, "pgp.pub.asc.sig"))
	if err != nil || !bytes.Equal(installedSignature, signature) {
		t.Fatalf("installed rotation signature = %q, err=%v", installedSignature, err)
	}
	oldEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader([]byte(oldPublic)))
	if err != nil || len(oldEntities) != 1 {
		t.Fatalf("parse retiring public key: entities=%d, err=%v", len(oldEntities), err)
	}
	signer, err := openpgp.CheckArmoredDetachedSignature(oldEntities, bytes.NewReader([]byte(newPublic)), bytes.NewReader(installedSignature), nil)
	if err != nil {
		t.Fatalf("verify installed rotation signature with retiring key: %v", err)
	}
	if !bytes.Equal(signer.PrimaryKey.Fingerprint, oldEntities[0].PrimaryKey.Fingerprint) {
		t.Fatal("rotation signature was not made by the retiring key")
	}
	unrelatedPublic, _, err := GenerateKeypair(filepath.Join(root, "unrelated"), "Project Security", "security@example.test", installationSecret)
	if err != nil {
		t.Fatal(err)
	}
	unrelatedEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader([]byte(unrelatedPublic)))
	if err != nil || len(unrelatedEntities) != 1 {
		t.Fatalf("parse unrelated public key: entities=%d, err=%v", len(unrelatedEntities), err)
	}
	if _, err := openpgp.CheckArmoredDetachedSignature(unrelatedEntities, bytes.NewReader([]byte(newPublic)), bytes.NewReader(installedSignature), nil); err == nil {
		t.Fatal("rotation signature verified against an unrelated public key")
	}
	if _, err := os.Stat(filepath.Join(securityDir, "pgp.pub.asc.sig.new")); !os.IsNotExist(err) {
		t.Fatalf("staged rotation signature remains after recovery: %v", err)
	}
}

func TestRecoverPGPRotationCompletesAfterRetiringOldPrivateKey(t *testing.T) {
	root := t.TempDir()
	store, installationSecret, err := Open(filepath.Join(root, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	configDir := filepath.Join(root, "config")
	_, oldFingerprint, err := GenerateKeypair(configDir, "Project Security", "security@example.test", installationSecret)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPGPMetadata(oldFingerprint, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	newPublic, newFingerprint, err := StageKeypair(configDir, "Project Security", "security@example.test", installationSecret)
	if err != nil {
		t.Fatal(err)
	}
	oldPrivatePath := filepath.Join(configDir, "security", "pgp.priv.asc.enc")
	oldCiphertext, err := os.ReadFile(oldPrivatePath)
	if err != nil {
		t.Fatal(err)
	}
	oldPrivate, err := DecryptPrivateKey(installationSecret, oldCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RotatePGPKey(oldPrivate, []byte(newPublic), newFingerprint, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	securityDir := filepath.Join(configDir, "security")
	retiredPrivate := filepath.Join(securityDir, "pgp.priv.old.asc.enc")
	if err := os.Rename(oldPrivatePath, retiredPrivate); err != nil {
		t.Fatal(err)
	}
	if err := RecoverPGPRotation(configDir, store); err != nil {
		t.Fatalf("recover rotation after retiring old private key: %v", err)
	}
	activePrivate, err := os.ReadFile(oldPrivatePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptPrivateKey(installationSecret, activePrivate); err != nil {
		t.Fatalf("active private key is not decryptable: %v", err)
	}
	activePublic, err := os.ReadFile(filepath.Join(securityDir, "pgp.pub.asc"))
	if err != nil {
		t.Fatal(err)
	}
	activeFingerprint, err := PublicKeyFingerprint(string(activePublic))
	if err != nil || activeFingerprint != newFingerprint {
		t.Fatalf("active public fingerprint = %q, err=%v; want %q", activeFingerprint, err, newFingerprint)
	}
	retired, err := os.ReadFile(retiredPrivate)
	if err != nil || !bytes.Equal(retired, oldCiphertext) {
		t.Fatalf("retired private key changed during recovery: err=%v", err)
	}
}

func TestCleanupCaptchasRemovesExpiredRows(t *testing.T) {
	store, _, err := Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	now := time.Now().UTC()
	digest := sha256.Sum256([]byte("17"))
	if err := store.AddCaptcha("expired-challenge", hex.EncodeToString(digest[:]), now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := store.CleanupCaptchas(now); err != nil {
		t.Fatal(err)
	}
	if store.ConsumeCaptcha("expired-challenge", "17", now) {
		t.Fatal("expired challenge remained after cleanup")
	}
}

func TestFailedPGPRotationKeepsActiveKeyAndReportCiphertext(t *testing.T) {
	root := t.TempDir()
	store, installationSecret, err := Open(filepath.Join(root, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	configDir := filepath.Join(root, "config")
	oldPublic, oldFingerprint, err := GenerateKeypair(configDir, "Project Security", "security@example.test", installationSecret)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPGPMetadata(oldFingerprint, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(Report{
		TrackingID: "sec_abcdef0123456789", IDWindow: 1, Severity: "high", Component: "API",
		Body: []byte("invalid-pgp-ciphertext"), BodyAlgorithm: "pgp", KeyFingerprint: oldFingerprint, TokenHash: "hash",
	}); err != nil {
		t.Fatal(err)
	}
	oldPrivateCipher, err := os.ReadFile(filepath.Join(configDir, "security", "pgp.priv.asc.enc"))
	if err != nil {
		t.Fatal(err)
	}
	oldPrivate, err := DecryptPrivateKey(installationSecret, oldPrivateCipher)
	if err != nil {
		t.Fatal(err)
	}
	newPublic, newFingerprint, err := StageKeypair(configDir, "Project Security", "security@example.test", installationSecret)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RotatePGPKey(oldPrivate, []byte(newPublic), newFingerprint, time.Now().UTC()); err == nil {
		t.Fatal("rotation accepted a report that could not be decrypted")
	}
	if fingerprint, err := store.PGPFingerprint(); err != nil || fingerprint != oldFingerprint {
		t.Fatalf("rotation commit marker = %q, %v; want old fingerprint", fingerprint, err)
	}
	var body []byte
	var storedFingerprint string
	if err := store.db.QueryRow(`SELECT body_enc,key_fingerprint FROM security_reports WHERE tracking_id=?`, "sec_abcdef0123456789").Scan(&body, &storedFingerprint); err != nil {
		t.Fatal(err)
	}
	if string(body) != "invalid-pgp-ciphertext" || storedFingerprint != oldFingerprint {
		t.Fatalf("failed rotation changed report ciphertext or fingerprint: body=%q fingerprint=%q", body, storedFingerprint)
	}
	if err := RecoverPGPRotation(configDir, store); err != nil {
		t.Fatalf("discard uncommitted staged rotation: %v", err)
	}
	activePublic, err := os.ReadFile(filepath.Join(configDir, "security", "pgp.pub.asc"))
	if err != nil || string(activePublic) != oldPublic {
		t.Fatalf("active public key changed after failed rotation: err=%v", err)
	}
	activePrivate, err := os.ReadFile(filepath.Join(configDir, "security", "pgp.priv.asc.enc"))
	if err != nil || string(activePrivate) != string(oldPrivateCipher) {
		t.Fatalf("active private key changed after failed rotation: err=%v", err)
	}
}

func TestStatusTokenOneUsePerUTCDay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.db")
	store, _, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close security report store: %v", err)
		}
	}()
	token := "random-status-token"
	digest := sha256.Sum256([]byte(token))
	report := Report{TrackingID: "sec_0123456789abcdef", IDWindow: 1, Severity: "high", Component: "API", Body: []byte("ciphertext"), Contact: []byte("ciphertext"), TokenHash: hex.EncodeToString(digest[:])}
	if err := store.Save(report); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)
	if _, err := store.ReadStatus(report.TrackingID, token, now); err != nil {
		t.Fatalf("first status read failed: %v", err)
	}
	if _, err := store.ReadStatus(report.TrackingID, token, now.Add(time.Hour)); err == nil {
		t.Fatal("status token was accepted twice on the same UTC day")
	}
	if _, err := store.ReadStatus(report.TrackingID, token, now.Add(24*time.Hour)); err != nil {
		t.Fatalf("status token did not reset on the next UTC day: %v", err)
	}
}

func TestStatusTokenExpiresThirtyDaysAfterClosure(t *testing.T) {
	store, _, err := Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close security report store: %v", err)
		}
	}()
	token := "status-token-expiration"
	digest := sha256.Sum256([]byte(token))
	report := Report{
		TrackingID: "sec_0123456789abcdea", IDWindow: 1, Severity: "high", Component: "API",
		Body: []byte("ciphertext"), Contact: []byte("ciphertext"), TokenHash: hex.EncodeToString(digest[:]),
	}
	if err := store.Save(report); err != nil {
		t.Fatal(err)
	}
	createdAt := time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)
	if _, err := store.ReadStatus(report.TrackingID, token, createdAt); err != nil {
		t.Fatalf("status token failed before report closure: %v", err)
	}
	closedAt := createdAt.Add(24 * time.Hour)
	if err := store.Update(report.TrackingID, "wont_fix", "", "", "", "", closedAt); err != nil {
		t.Fatalf("close report: %v", err)
	}
	if _, err := store.ReadStatus(report.TrackingID, token, closedAt.Add(30*24*time.Hour+time.Second)); err == nil {
		t.Fatal("status token remained valid more than 30 days after report closure")
	}
}

func TestDisclosedUpdateCreatesPersistentCreditAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.db")
	store, _, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close security report store: %v", err)
		}
	}()
	report := Report{TrackingID: "sec_abcdef0123456789", IDWindow: 2, Severity: "high", Component: "API", Body: []byte("encrypted-body"), Contact: []byte("encrypted-contact"), TokenHash: "hash", CreditPref: "anon"}
	if err := store.Save(report); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 4, 5, 12, 0, 0, 0, time.UTC)
	if err := store.Update(report.TrackingID, "triaged", "Confirmed impact", "", "", "", now); err != nil {
		t.Fatal(err)
	}
	if err := store.Update(report.TrackingID, "disclosed", "Fix released", "2026-04-05", "critical", "", now); err != nil {
		t.Fatal(err)
	}
	entries, err := store.Thanks()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Credit != "Anonymous Researcher #1" || entries[0].Severity != "critical" {
		t.Fatalf("unexpected disclosure credit: %#v", entries)
	}
	if err := store.Update(report.TrackingID, "disclosed", "", "", "", "", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	entries, err = store.Thanks()
	if err != nil || len(entries) != 1 {
		t.Fatalf("repeat update changed disclosure credits: entries=%#v err=%v", entries, err)
	}
	if err := store.Update(report.TrackingID, "triaged", "", "", "", "", now); err == nil {
		t.Fatal("backward status transition was accepted")
	}
}
