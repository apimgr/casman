package securityreport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/secret"
	"github.com/apimgr/casman/src/server/store"
)

// Store persists encrypted deployment security reports and project secrets.
type Store struct {
	db      *store.DB
	ownedDB bool
}

// Report is an encrypted disclosure record; sensitive content is never exposed by this type.
type Report struct {
	TrackingID         string
	IDWindow           int64
	Severity           string
	Component          string
	Body               []byte
	BodyAlgorithm      string
	KeyFingerprint     string
	Contact            []byte
	TokenHash          string
	CreditPref         string
	CreditName         string
	CVE                bool
	ResearcherLanguage string
}

// PublicStatus contains only the triage information a researcher may view.
type PublicStatus struct {
	TrackingID string
	Status     string
	Comment    string
	Disclosure string
	UpdatedAt  string
}

// ThanksEntry contains only the public credit fields for a disclosed report.
type ThanksEntry struct {
	Credit   string
	Handle   string
	Severity string
	Date     string
}

// Summary contains report metadata that is safe for the maintenance list and show commands.
type Summary struct {
	TrackingID     string
	Status         string
	Severity       string
	Component      string
	CreatedAt      string
	UpdatedAt      string
	Comment        string
	DisclosureDate string
	CVEID          string
}

// PublishedKeyserver records a project public key accepted by a keyserver.
type PublishedKeyserver struct {
	Host        string    `json:"host"`
	PublishedAt time.Time `json:"published_at"`
}

// PGPKeyMetadata contains the project key's non-secret lifecycle metadata.
type PGPKeyMetadata struct {
	Fingerprint         string
	CreatedAt           time.Time
	ExpiresAt           *time.Time
	LastRotatedAt       *time.Time
	KeyserversPublished []PublishedKeyserver
	Revoked             bool
}

var cveIDPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

func ValidateCVEID(value string) error {
	if !cveIDPattern.MatchString(value) {
		return fmt.Errorf("invalid CVE identifier")
	}
	return nil
}

// List returns report metadata and never selects encrypted report contents.
func (s *Store) List(status string) ([]Summary, error) {
	query := `SELECT tracking_id,status,severity,component,created_at,updated_at,researcher_comment,COALESCE(disclosure_date,''),COALESCE(cve_id,'') FROM security_reports`
	args := []interface{}{}
	if status != "" {
		query += ` WHERE status=?`
		args = append(args, status)
	}
	query += ` ORDER BY created_at,tracking_id`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	entries := make([]Summary, 0)
	for rows.Next() {
		var item Summary
		if err := rows.Scan(&item.TrackingID, &item.Status, &item.Severity, &item.Component, &item.CreatedAt, &item.UpdatedAt, &item.Comment, &item.DisclosureDate, &item.CVEID); err != nil {
			return nil, err
		}
		entries = append(entries, item)
	}
	return entries, rows.Err()
}

// CountOpen reports reports that have not reached a terminal disclosure state.
func (s *Store) CountOpen() (int, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM security_reports WHERE status NOT IN ('disclosed','wont_fix')`).Scan(&count)
	return count, err
}

// Show returns one report's metadata without exposing either encrypted blob.
func (s *Store) Show(trackingID string) (Summary, error) {
	var item Summary
	err := s.db.QueryRow(`SELECT tracking_id,status,severity,component,created_at,updated_at,researcher_comment,COALESCE(disclosure_date,''),COALESCE(cve_id,'') FROM security_reports WHERE tracking_id=?`, trackingID).
		Scan(&item.TrackingID, &item.Status, &item.Severity, &item.Component, &item.CreatedAt, &item.UpdatedAt, &item.Comment, &item.DisclosureDate, &item.CVEID)
	return item, err
}

// ExportCiphertext returns the stored encrypted notification payload, never plaintext.
func (s *Store) ExportCiphertext(trackingID string) ([]byte, string, error) {
	var body []byte
	var algorithm string
	err := s.db.QueryRow(`SELECT body_enc,body_alg FROM security_reports WHERE tracking_id=?`, trackingID).Scan(&body, &algorithm)
	return body, algorithm, err
}

// EncryptedContact returns only the protected researcher-address field for notice delivery.
func (s *Store) EncryptedContact(trackingID string) ([]byte, error) {
	var value []byte
	err := s.db.QueryRow(`SELECT contact_enc FROM security_reports WHERE tracking_id=?`, trackingID).Scan(&value)
	return value, err
}

// DecryptContact opens a researcher's protected address and rewrites it under
// the active key when grace-period decryption was needed.
func (s *Store) DecryptContact(trackingID string, vault *secret.Vault) ([]byte, error) {
	ciphertext, err := s.EncryptedContact(trackingID)
	if err != nil {
		return nil, err
	}
	plaintext, usedPrevious, err := vault.DecryptPrevious(ciphertext)
	if err != nil {
		s.logDecryptFailure("security_reports", trackingID)
		return nil, err
	}
	if !usedPrevious {
		return plaintext, nil
	}
	updated, err := vault.Encrypt(plaintext)
	if err != nil {
		return nil, err
	}
	if err := s.db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE security_reports SET contact_enc=? WHERE tracking_id=?`, updated, trackingID)
		return err
	}); err != nil {
		return nil, err
	}
	return plaintext, nil
}

func (s *Store) logDecryptFailure(table, rowID string) {
	if err := s.db.LogAudit(store.AuditEvent{Level: "error", Category: "security", Action: "security.decrypt_failed", ActorType: "system", TargetType: table, TargetID: rowID, Success: false}); err != nil {
		log.Printf("WARN: could not record audit event security.decrypt_failed")
	}
}

// InstallationSecretState returns the active installation secret and its
// grace-period predecessor when that predecessor has not expired.
func (s *Store) InstallationSecretState(now time.Time) ([]byte, []byte, time.Time, error) {
	current, err := s.appSecretBytes("installation_secret")
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	previous, err := s.appSecretBytes("installation_secret_previous")
	if errors.Is(err, sql.ErrNoRows) {
		return current, nil, time.Time{}, nil
	}
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	var untilText string
	if err := s.db.QueryRow(`SELECT value FROM app_secrets WHERE name='installation_secret_previous_until'`).Scan(&untilText); err != nil {
		return nil, nil, time.Time{}, err
	}
	until, err := time.Parse(time.RFC3339Nano, untilText)
	if err != nil {
		until, err = time.Parse(time.RFC3339, untilText)
	}
	if err != nil {
		return nil, nil, time.Time{}, fmt.Errorf("installation secret grace timestamp is invalid")
	}
	if !now.Before(until) {
		return current, nil, until, nil
	}
	return current, previous, until, nil
}

// AppSecretBytes returns one validated generated application secret.
func (s *Store) AppSecretBytes(name string) ([]byte, error) {
	var encoded string
	if err := s.db.QueryRow(`SELECT value FROM app_secrets WHERE name=?`, name).Scan(&encoded); err != nil {
		return nil, err
	}
	value, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(value) != 32 {
		return nil, fmt.Errorf("stored %s is invalid", name)
	}
	return value, nil
}

// CookieSigningKeys returns the active key and its unexpired grace predecessor.
func (s *Store) CookieSigningKeys(now time.Time) ([]byte, []byte, error) {
	current, err := s.AppSecretBytes("cookie_signing_key")
	if err != nil {
		return nil, nil, err
	}
	previous, err := s.AppSecretBytes("cookie_signing_key_previous")
	if errors.Is(err, sql.ErrNoRows) {
		return current, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var untilText string
	if err := s.db.QueryRow(`SELECT value FROM app_secrets WHERE name='cookie_signing_key_previous_until'`).Scan(&untilText); err != nil {
		return nil, nil, err
	}
	until, err := time.Parse(time.RFC3339Nano, untilText)
	if err != nil {
		until, err = time.Parse(time.RFC3339, untilText)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("cookie signing key grace timestamp is invalid")
	}
	if !now.Before(until) {
		return current, nil, nil
	}
	return current, previous, nil
}

// RotateCookieSigningKeyIfDue rotates the key after 90 days, unless the
// previous key is still present or the remote database is degraded.
func (s *Store) RotateCookieSigningKeyIfDue(now time.Time) (bool, string, bool, error) {
	if s.db.RemoteOffline() {
		return false, "", false, nil
	}
	rotated := false
	invalidTimestamp := ""
	timestampInvalid := false
	err := s.db.Write(context.Background(), func(tx *sql.Tx) error {
		var current, updatedAt string
		if err := tx.QueryRow(`SELECT value,updated_at FROM app_secrets WHERE name='cookie_signing_key'`).Scan(&current, &updatedAt); err != nil {
			return err
		}
		stamp, stampErr := store.ParseAppSecretTimestamp(updatedAt)
		if stampErr == nil && now.Sub(stamp) < 90*24*time.Hour {
			return nil
		}
		var previous string
		if err := tx.QueryRow(`SELECT value FROM app_secrets WHERE name='cookie_signing_key_previous'`).Scan(&previous); err == nil {
			return nil
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if stampErr != nil {
			invalidTimestamp = updatedAt
			timestampInvalid = true
		}
		next := make([]byte, 32)
		if _, err := rand.Read(next); err != nil {
			return fmt.Errorf("generate cookie signing key: %w", err)
		}
		nowText := now.UTC().Format(time.RFC3339Nano)
		if _, err := tx.Exec(`INSERT INTO app_secrets(name,value,updated_at) VALUES('cookie_signing_key_previous',?,?)`, current, nowText); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO app_secrets(name,value,updated_at) VALUES('cookie_signing_key_previous_until',?,?)`, now.UTC().Add(7*24*time.Hour).Format(time.RFC3339Nano), nowText); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE app_secrets SET value=?,updated_at=? WHERE name='cookie_signing_key'`, base64.StdEncoding.EncodeToString(next), nowText); err != nil {
			return err
		}
		rotated = true
		return nil
	})
	return rotated, invalidTimestamp, timestampInvalid, err
}

func (s *Store) appSecretBytes(name string) ([]byte, error) {
	return s.AppSecretBytes(name)
}

// RotateInstallationSecret stores the old HMAC secret for its seven-day grace
// period and switches the active value in one transaction.
func (s *Store) RotateInstallationSecret(next []byte, now time.Time) error {
	if len(next) != 32 {
		return fmt.Errorf("installation secret must be 32 bytes")
	}
	return s.db.Write(context.Background(), func(tx *sql.Tx) error {
		var current string
		if err := tx.QueryRow(`SELECT value FROM app_secrets WHERE name='installation_secret'`).Scan(&current); err != nil {
			return err
		}
		var previous string
		err := tx.QueryRow(`SELECT value FROM app_secrets WHERE name='installation_secret_previous'`).Scan(&previous)
		if err == nil {
			return fmt.Errorf("installation secret rotation is already in grace")
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		stamp := now.UTC().Format(time.RFC3339Nano)
		if _, err := tx.Exec(`INSERT INTO app_secrets(name,value,updated_at) VALUES('installation_secret_previous',?,?)`, current, stamp); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO app_secrets(name,value,updated_at) VALUES('installation_secret_previous_until',?,?)`, now.UTC().Add(7*24*time.Hour).Format(time.RFC3339Nano), stamp); err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE app_secrets SET value=?,updated_at=? WHERE name='installation_secret'`, base64.StdEncoding.EncodeToString(next), stamp)
		return err
	})
}

// StorePreviousEncryptionKey wraps the previous AES key under the new key and
// records its grace deadline before the staged file can become active.
func (s *Store) StorePreviousEncryptionKey(next *secret.Vault, previousKey []byte, now time.Time) error {
	if next == nil || len(previousKey) != 32 {
		return fmt.Errorf("invalid encryption key rotation material")
	}
	wrapped, err := next.Encrypt(previousKey)
	if err != nil {
		return err
	}
	stamp := now.UTC().Format(time.RFC3339Nano)
	return s.db.Write(context.Background(), func(tx *sql.Tx) error {
		var existing string
		err := tx.QueryRow(`SELECT value FROM app_secrets WHERE name='encryption_key_previous'`).Scan(&existing)
		if err == nil {
			return fmt.Errorf("encryption key rotation is already in grace")
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO app_secrets(name,value,updated_at) VALUES('encryption_key_previous',?,?)`, base64.StdEncoding.EncodeToString(wrapped), stamp); err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO app_secrets(name,value,updated_at) VALUES('encryption_key_previous_until',?,?)`, now.UTC().Add(30*24*time.Hour).Format(time.RFC3339Nano), stamp)
		return err
	})
}

// PreviousEncryptionKey unwraps the previous AES key using the active key.
func (s *Store) PreviousEncryptionKey(current *secret.Vault, now time.Time) ([]byte, time.Time, error) {
	var encoded, untilText string
	if err := s.db.QueryRow(`SELECT value FROM app_secrets WHERE name='encryption_key_previous'`).Scan(&encoded); err != nil {
		return nil, time.Time{}, err
	}
	if err := s.db.QueryRow(`SELECT value FROM app_secrets WHERE name='encryption_key_previous_until'`).Scan(&untilText); err != nil {
		return nil, time.Time{}, err
	}
	until, err := time.Parse(time.RFC3339Nano, untilText)
	if err != nil {
		until, err = time.Parse(time.RFC3339, untilText)
	}
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("encryption key grace timestamp is invalid")
	}
	if !now.Before(until) {
		return nil, until, nil
	}
	wrapped, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("wrapped previous encryption key is invalid")
	}
	value, err := current.Decrypt(wrapped)
	if err != nil || len(value) != 32 {
		s.logDecryptFailure("app_secrets", "encryption_key_previous")
		return nil, time.Time{}, fmt.Errorf("wrapped previous encryption key cannot be opened")
	}
	return value, until, nil
}

// ReencryptEncryptionData migrates all AES-protected report and owner-token
// values in bounded batches. Re-running it safely skips rows already updated.
func (s *Store) ReencryptEncryptionData(previous, current *secret.Vault) error {
	if previous == nil || current == nil {
		return fmt.Errorf("encryption vault is unavailable")
	}
	reader := current.WithPrevious(previous)
	for _, table := range []struct{ name, id, column, filter string }{
		{"security_reports", "tracking_id", "body_enc", `body_alg='aes-256-gcm'`},
		{"security_reports", "tracking_id", "contact_enc", `contact_enc IS NOT NULL`},
		{"api_tokens", "id", "token_enc", `1=1`},
	} {
		last := ""
		for {
			rows, err := s.db.Query(fmt.Sprintf(`SELECT %s,%s FROM %s WHERE %s AND %s>? ORDER BY %s LIMIT 100`, table.id, table.column, table.name, table.filter, table.id, table.id), last)
			if err != nil {
				return err
			}
			type entry struct {
				id    string
				value []byte
			}
			batch := make([]entry, 0, 100)
			for rows.Next() {
				var item entry
				if err := rows.Scan(&item.id, &item.value); err != nil {
					_ = rows.Close()
					return err
				}
				batch = append(batch, item)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			_ = rows.Close()
			if len(batch) == 0 {
				break
			}
			failedID := ""
			writeErr := s.db.Write(context.Background(), func(tx *sql.Tx) error {
				for _, item := range batch {
					encrypted := item.value
					if table.name == "api_tokens" {
						encrypted, err = base64.RawStdEncoding.DecodeString(string(item.value))
						if err != nil {
							failedID = item.id
							return fmt.Errorf("decode token row %s: %w", item.id, err)
						}
					}
					plaintext, usedPrevious, err := reader.DecryptPrevious(encrypted)
					if err != nil {
						failedID = item.id
						return fmt.Errorf("decrypt %s row %s: %w", table.name, item.id, err)
					}
					if !usedPrevious {
						continue
					}
					ciphertext, err := current.Encrypt(plaintext)
					if err != nil {
						return err
					}
					if table.name == "api_tokens" {
						ciphertext = []byte(base64.RawStdEncoding.EncodeToString(ciphertext))
					}
					var result sql.Result
					if table.name == "api_tokens" {
						result, err = tx.Exec(`UPDATE api_tokens SET token_enc=? WHERE id=? AND token_enc=?`, string(ciphertext), item.id, string(item.value))
					} else {
						result, err = tx.Exec(fmt.Sprintf(`UPDATE %s SET %s=? WHERE %s=? AND %s=?`, table.name, table.column, table.id, table.column), ciphertext, item.id, item.value)
					}
					if err != nil {
						return err
					}
					if count, err := result.RowsAffected(); err != nil {
						return err
					} else if count == 0 {
						continue
					}
				}
				return nil
			})
			if writeErr != nil {
				if failedID != "" {
					s.logDecryptFailure(table.name, failedID)
				}
				return writeErr
			}
			last = batch[len(batch)-1].id
		}
	}
	return nil
}

// CleanupExpiredSecrets removes expired rotation predecessors in small
// batches after their documented grace windows.
func (s *Store) CleanupExpiredSecrets(now time.Time) error {
	return s.db.Write(context.Background(), func(tx *sql.Tx) error {
		for _, name := range []string{"installation_secret", "encryption_key", "cookie_signing_key"} {
			var until string
			err := tx.QueryRow(`SELECT value FROM app_secrets WHERE name=?`, name+"_previous_until").Scan(&until)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			deadline, err := time.Parse(time.RFC3339Nano, until)
			if err != nil {
				deadline, err = time.Parse(time.RFC3339, until)
			}
			if err != nil {
				return fmt.Errorf("%s grace timestamp is invalid", name)
			}
			if !now.Before(deadline) {
				if _, err := tx.Exec(`DELETE FROM app_secrets WHERE name IN (?,?)`, name+"_previous", name+"_previous_until"); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// RecoverEncryptionKeyRotation resumes a staged key rotation or restores the
// previous-key reader from the durable grace rows.
func (s *Store) RecoverEncryptionKeyRotation(configDir string, current *secret.Vault, now time.Time) (*secret.Vault, error) {
	if stagedKey, err := secret.ReadStagedEncryptionKey(configDir); err == nil {
		staged, err := secret.NewVault(stagedKey)
		if err != nil {
			return nil, err
		}
		oldKey, err := secret.ReadEncryptionKey(configDir)
		if err != nil {
			return nil, err
		}
		if err := s.StorePreviousEncryptionKey(staged, oldKey, now); err != nil {
			if !strings.Contains(err.Error(), "already in grace") {
				return nil, err
			}
			if _, _, verifyErr := s.PreviousEncryptionKey(staged, now); verifyErr != nil {
				return nil, fmt.Errorf("staged encryption key conflicts with existing grace state: %w", verifyErr)
			}
		}
		if err := secret.ActivateStagedEncryptionKey(configDir); err != nil {
			return nil, err
		}
		current = staged
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read staged encryption key: %w", err)
	}
	previousKey, until, err := s.PreviousEncryptionKey(current, now)
	if errors.Is(err, sql.ErrNoRows) {
		return current, nil
	}
	if err != nil {
		if strings.Contains(err.Error(), "wrapped previous encryption key cannot be opened") {
			if cleanupErr := s.db.Write(context.Background(), func(tx *sql.Tx) error {
				_, err := tx.Exec(`DELETE FROM app_secrets WHERE name IN ('encryption_key_previous','encryption_key_previous_until')`)
				return err
			}); cleanupErr != nil {
				return nil, cleanupErr
			}
			return current, nil
		}
		return nil, err
	}
	if len(previousKey) == 0 || !now.Before(until) {
		return current, nil
	}
	previous, err := secret.NewVault(previousKey)
	if err != nil {
		return nil, err
	}
	rotating := current.WithPrevious(previous)
	if err := s.ReencryptEncryptionData(previous, current); err != nil {
		return nil, err
	}
	return rotating, nil
}

// Update changes triage metadata and writes a disclosure credit atomically.
func (s *Store) Update(trackingID, status, comment, disclosureDate, severity, cveID string, now time.Time) error {
	validStatuses := []string{"received", "triaged", "confirmed", "patching", "disclosed", "wont_fix"}
	validSeverity := []string{"critical", "high", "medium", "low", "informational"}
	if status != "" && !contains(validStatuses, status) || severity != "" && !contains(validSeverity, severity) || len([]rune(comment)) > 2000 || cveID != "" && ValidateCVEID(cveID) != nil {
		return fmt.Errorf("invalid report update")
	}
	if disclosureDate != "" {
		if _, err := time.Parse("2006-01-02", disclosureDate); err != nil {
			return fmt.Errorf("invalid disclosure date")
		}
	}
	return s.db.Write(context.Background(), func(tx *sql.Tx) error {
		var oldStatus, creditPreference, creditName, oldSeverity, oldComment, oldDisclosure, oldCVE string
		if err := tx.QueryRow(`SELECT status,credit_pref,COALESCE(credit_name,''),severity,researcher_comment,COALESCE(disclosure_date,''),COALESCE(cve_id,'') FROM security_reports WHERE tracking_id=?`, trackingID).Scan(&oldStatus, &creditPreference, &creditName, &oldSeverity, &oldComment, &oldDisclosure, &oldCVE); err != nil {
			return err
		}
		if comment == "" {
			comment = oldComment
		}
		if disclosureDate == "" {
			disclosureDate = oldDisclosure
		}
		newStatus := oldStatus
		if status != "" {
			if !validStatusTransition(oldStatus, status) {
				return fmt.Errorf("invalid report status transition")
			}
			newStatus = status
		}
		if severity == "" {
			severity = oldSeverity
		}
		if cveID == "" {
			cveID = oldCVE
		}
		updatedAt := now.UTC().Format(time.RFC3339)
		var closedAt interface{}
		if newStatus == "disclosed" || newStatus == "wont_fix" {
			closedAt = updatedAt
		}
		if _, err := tx.Exec(`UPDATE security_reports SET status=?,researcher_comment=?,disclosure_date=?,severity=?,cve_id=?,updated_at=?,closed_at=COALESCE(closed_at,?) WHERE tracking_id=?`, newStatus, comment, nullable(disclosureDate), severity, nullable(cveID), updatedAt, closedAt, trackingID); err != nil {
			return err
		}
		if newStatus == "disclosed" && creditPreference != "no" {
			credit := creditName
			if creditPreference == "anon" {
				var count int
				if err := tx.QueryRow(`SELECT COUNT(*) FROM security_thanks WHERE credit LIKE 'Anonymous Researcher #%'`).Scan(&count); err != nil {
					return err
				}
				credit = fmt.Sprintf("Anonymous Researcher #%d", count+1)
			}
			if credit != "" {
				handle := nullable("")
				if creditPreference == "handle" {
					handle = creditName
				}
				if _, err := tx.Exec(`INSERT INTO security_thanks(tracking_id,credit,handle,visible,severity,disclosed_on) VALUES(?,?,?,1,?,?) ON CONFLICT(tracking_id) DO NOTHING`, trackingID, credit, handle, severity, now.UTC().Format("2006-01-02")); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func validStatusTransition(current, next string) bool {
	order := map[string]int{"received": 0, "triaged": 1, "confirmed": 2, "patching": 3, "disclosed": 4, "wont_fix": 5}
	if next == current {
		return true
	}
	if next == "wont_fix" {
		return current != "disclosed" && current != "wont_fix"
	}
	return current != "wont_fix" && order[next] > order[current]
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

// Open creates the database schema and initializes the persistent installation secret.
func Open(path string) (*Store, []byte, error) {
	return OpenWithLegacySecrets(path, nil)
}

// OpenWithLegacySecrets imports legacy configuration values before generating
// a new installation secret, preserving existing values on conflict.
func OpenWithLegacySecrets(path string, legacy map[string]string) (*Store, []byte, error) {
	if path == "" {
		return nil, nil, fmt.Errorf("security report database path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, fmt.Errorf("create security report database directory: %w", err)
	}
	db, err := store.OpenSQLiteFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("open security report database: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = db.Close()
		return nil, nil, fmt.Errorf("protect security report database: %w", err)
	}
	return openDatabase(db, legacy, true)
}

// OpenOnDatabase initializes report tables on the application's shared store.
func OpenOnDatabase(db *store.DB, legacy map[string]string) (*Store, []byte, error) {
	if db == nil {
		return nil, nil, fmt.Errorf("security report database is unavailable")
	}
	return openDatabase(db, legacy, false)
}

// OpenOwnedDatabase initializes security reports on a database this store closes.
func OpenOwnedDatabase(db *store.DB, legacy map[string]string) (*Store, []byte, error) {
	if db == nil {
		return nil, nil, fmt.Errorf("security report database is unavailable")
	}
	return openDatabase(db, legacy, true)
}

func openDatabase(db *store.DB, legacy map[string]string, owned bool) (*Store, []byte, error) {
	schema := securityReportSchema(db.SQLDialect())
	tableSchema, indexes := store.SeparateSchemaIndexes(schema)
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(tableSchema)
		return err
	}); err != nil {
		if owned {
			_ = db.Close()
		}
		return nil, nil, fmt.Errorf("initialize security report schema: %w", err)
	}
	if err := migrateSecurityReportCreditName(db); err != nil {
		db.MarkSchemaDegraded()
		log.Printf("ERROR: security report credit-name migration failed: %v; database is in degraded maintenance mode", err)
		if owned {
			_ = db.Close()
		}
		return nil, nil, fmt.Errorf("migrate security report credit names: %w", err)
	}
	if err := migrateSecurityReportWindow(db); err != nil {
		db.MarkSchemaDegraded()
		log.Printf("ERROR: security report schema migration failed: %v; database is in degraded maintenance mode", err)
		if owned {
			_ = db.Close()
		}
		return nil, nil, fmt.Errorf("migrate security report windows: %w", err)
	}
	if err := migrateSecurityThanksSchema(db); err != nil {
		if owned {
			_ = db.Close()
		}
		return nil, nil, fmt.Errorf("migrate security acknowledgments: %w", err)
	}
	if err := migrateSecurityReportFingerprint(db); err != nil {
		if owned {
			_ = db.Close()
		}
		return nil, nil, fmt.Errorf("migrate security report key fingerprints: %w", err)
	}
	if err := migrateSecurityReportLanguage(db); err != nil {
		if owned {
			_ = db.Close()
		}
		return nil, nil, fmt.Errorf("migrate security report researcher languages: %w", err)
	}
	if err := migrateSecurityReportCVE(db); err != nil {
		if owned {
			_ = db.Close()
		}
		return nil, nil, fmt.Errorf("migrate security report CVE identifiers: %w", err)
	}
	if err := migrateAppSecretsUpdatedAt(db); err != nil {
		if owned {
			_ = db.Close()
		}
		return nil, nil, fmt.Errorf("migrate app secret timestamps: %w", err)
	}
	if err := migratePGPKeyMetadata(db); err != nil {
		if owned {
			_ = db.Close()
		}
		return nil, nil, fmt.Errorf("migrate PGP key metadata: %w", err)
	}
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		for _, statement := range indexes {
			if _, err := tx.Exec(statement); err != nil {
				return fmt.Errorf("create security report schema index: %w", err)
			}
		}
		return nil
	}); err != nil {
		db.MarkSchemaDegraded()
		log.Printf("ERROR: security report index migration failed: %v; database is in degraded maintenance mode", err)
		if owned {
			_ = db.Close()
		}
		return nil, nil, fmt.Errorf("create security report schema indexes: %w", err)
	}
	updatedAt := time.Now().UTC().Format(time.RFC3339Nano)
	generated := make(map[string]string, 3)
	for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			if owned {
				_ = db.Close()
			}
			return nil, nil, fmt.Errorf("generate application secret %s: %w", name, err)
		}
		generated[name] = base64.StdEncoding.EncodeToString(secret)
	}
	encoded := generated["installation_secret"]
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		for name, value := range legacy {
			if _, err := tx.Exec(`INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?) ON CONFLICT(name) DO NOTHING`, name, value, updatedAt); err != nil {
				return fmt.Errorf("import legacy app secret %s: %w", name, err)
			}
		}
		for name, value := range generated {
			if _, err := tx.Exec(`INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?) ON CONFLICT(name) DO NOTHING`, name, value, updatedAt); err != nil {
				return fmt.Errorf("persist application secret %s: %w", name, err)
			}
		}
		return tx.QueryRow(`SELECT value FROM app_secrets WHERE name='installation_secret'`).Scan(&encoded)
	}); err != nil {
		if owned {
			_ = db.Close()
		}
		return nil, nil, fmt.Errorf("commit app secret initialization: %w", err)
	}
	storedSecret, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(storedSecret) != 32 {
		if owned {
			_ = db.Close()
		}
		return nil, nil, fmt.Errorf("stored installation secret is invalid")
	}
	return &Store{db: db, ownedDB: owned}, storedSecret, nil
}

func securityReportSchema(dialect string) string {
	creditNameType := "TEXT"
	pgpTimestampType := "TIMESTAMP"
	pgpRevokedType := "BOOLEAN"
	pgpFalseValue := "FALSE"
	switch dialect {
	case "pgx", "mysql":
		creditNameType = "VARCHAR(100)"
	case "sqlserver":
		creditNameType = "NVARCHAR(200)"
		pgpTimestampType = "DATETIME2"
		pgpRevokedType = "BIT"
		pgpFalseValue = "0"
	}
	return `
		CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
		CREATE TABLE IF NOT EXISTS security_reports (
			tracking_id TEXT PRIMARY KEY, id_window BIGINT NOT NULL, severity TEXT NOT NULL,
			component TEXT NOT NULL, status VARCHAR(191) NOT NULL DEFAULT 'received', body_enc BLOB NOT NULL,
			body_alg TEXT NOT NULL, key_fingerprint TEXT, contact_enc BLOB, credit_pref TEXT NOT NULL DEFAULT 'no',
			credit_name ` + creditNameType + `, researcher_comment TEXT NOT NULL DEFAULT '', disclosure_date TEXT,
			researcher_language TEXT NOT NULL DEFAULT 'en',
			cve_requested INTEGER NOT NULL DEFAULT 0, cve_id TEXT, token_hash TEXT NOT NULL,
			token_last_used TEXT, created_at VARCHAR(191) NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, closed_at TEXT);
		CREATE INDEX IF NOT EXISTS idx_security_reports_status ON security_reports(status, created_at);
		CREATE TABLE IF NOT EXISTS captcha_challenges (
			id VARCHAR(32) PRIMARY KEY, answer_hash VARCHAR(64) NOT NULL, expires_at INTEGER NOT NULL);
		CREATE INDEX IF NOT EXISTS idx_captcha_challenges_expires ON captcha_challenges(expires_at);
		CREATE TABLE IF NOT EXISTS security_thanks (
			tracking_id TEXT PRIMARY KEY, credit TEXT NOT NULL, handle TEXT,
			visible INTEGER NOT NULL DEFAULT 1, severity TEXT NOT NULL, disclosed_on TEXT NOT NULL);
		CREATE TABLE IF NOT EXISTS security_pgp_key_metadata (
			id INTEGER PRIMARY KEY CHECK (id = 1), fingerprint VARCHAR(40) NOT NULL,
			created_at ` + pgpTimestampType + ` NOT NULL, expires_at ` + pgpTimestampType + ` NULL,
			last_rotated_at ` + pgpTimestampType + ` NULL,
			keyservers_published TEXT NOT NULL DEFAULT '[]', revoked ` + pgpRevokedType + ` NOT NULL DEFAULT ` + pgpFalseValue + `);`
}

func migratePGPKeyMetadata(db *store.DB) error {
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM security_pgp_key_metadata`).Scan(&count); err != nil {
			return err
		}
		legacy := map[string]string{}
		rows, err := tx.Query(`SELECT name,value FROM app_secrets WHERE name IN ('pgp_fingerprint','pgp_created_at','pgp_expires_at','pgp_last_rotated_at','pgp_keyservers_published','pgp_revoked')`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var name, value string
			if err := rows.Scan(&name, &value); err != nil {
				_ = rows.Close()
				return err
			}
			legacy[name] = value
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if count == 0 && strings.TrimSpace(legacy["pgp_fingerprint"]) != "" {
			createdAt, err := parsePGPMetadataTime(legacy["pgp_created_at"])
			if err != nil {
				return fmt.Errorf("parse legacy PGP created_at: %w", err)
			}
			var expiresAt, lastRotatedAt any
			if value := strings.TrimSpace(legacy["pgp_expires_at"]); value != "" {
				parsed, err := parsePGPMetadataTime(value)
				if err != nil {
					return fmt.Errorf("parse legacy PGP expires_at: %w", err)
				}
				expiresAt = parsed
			}
			if value := strings.TrimSpace(legacy["pgp_last_rotated_at"]); value != "" {
				parsed, err := parsePGPMetadataTime(value)
				if err != nil {
					return fmt.Errorf("parse legacy PGP last_rotated_at: %w", err)
				}
				lastRotatedAt = parsed
			}
			published := strings.TrimSpace(legacy["pgp_keyservers_published"])
			if published == "" {
				published = "[]"
			}
			var keyservers []PublishedKeyserver
			if err := json.Unmarshal([]byte(published), &keyservers); err != nil {
				return fmt.Errorf("parse legacy PGP keyserver publications: %w", err)
			}
			publishedBytes, err := json.Marshal(keyservers)
			if err != nil {
				return fmt.Errorf("encode legacy PGP keyserver publications: %w", err)
			}
			revoked := strings.EqualFold(strings.TrimSpace(legacy["pgp_revoked"]), "true") || strings.TrimSpace(legacy["pgp_revoked"]) == "1"
			if _, err := tx.Exec(`INSERT INTO security_pgp_key_metadata(id,fingerprint,created_at,expires_at,last_rotated_at,keyservers_published,revoked) VALUES(1,?,?,?,?,?,?)`, legacy["pgp_fingerprint"], createdAt, expiresAt, lastRotatedAt, string(publishedBytes), revoked); err != nil {
				return err
			}
		}
		_, err = tx.Exec(`DELETE FROM app_secrets WHERE name IN ('pgp_fingerprint','pgp_created_at','pgp_expires_at','pgp_last_rotated_at','pgp_keyservers_published','pgp_revoked')`)
		return err
	})
}

func parsePGPMetadataTime(value string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999 -0700 MST", "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
		if parsed, err := time.Parse(layout, strings.TrimSpace(value)); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid timestamp")
}

func migrateSecurityReportCreditName(db *store.DB) error {
	if db == nil || db.SQLDialect() != "sqlserver" {
		return nil
	}
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		var dataType, nullable string
		var length sql.NullInt64
		err := tx.QueryRow(`SELECT data_type, character_maximum_length, is_nullable FROM information_schema.columns WHERE table_schema=N'dbo' AND table_name=N'srv_security_reports' AND column_name=N'credit_name'`).Scan(&dataType, &length, &nullable)
		if err != nil {
			return fmt.Errorf("inspect SQL Server credit_name column: %w", err)
		}
		if !strings.EqualFold(dataType, "varchar") || !length.Valid || length.Int64 != 100 {
			return nil
		}
		nullability := ""
		switch {
		case strings.EqualFold(nullable, "YES"):
			nullability = "NULL"
		case strings.EqualFold(nullable, "NO"):
			nullability = "NOT NULL"
		default:
			return fmt.Errorf("SQL Server credit_name nullability is invalid")
		}
		var defaultName, defaultDefinition sql.NullString
		err = tx.QueryRow(`SELECT constraint_meta.name, constraint_meta.definition
			FROM sys.default_constraints AS constraint_meta
			JOIN sys.columns AS column_meta ON column_meta.object_id=constraint_meta.parent_object_id AND column_meta.column_id=constraint_meta.parent_column_id
			JOIN sys.tables AS table_meta ON table_meta.object_id=column_meta.object_id
			JOIN sys.schemas AS schema_meta ON schema_meta.schema_id=table_meta.schema_id
			WHERE schema_meta.name=N'dbo' AND table_meta.name=N'srv_security_reports' AND column_meta.name=N'credit_name'`).Scan(&defaultName, &defaultDefinition)
		if err != nil && err != sql.ErrNoRows {
			return fmt.Errorf("inspect SQL Server credit_name default: %w", err)
		}
		if defaultName.Valid != defaultDefinition.Valid {
			return fmt.Errorf("SQL Server credit_name default metadata is incomplete")
		}
		if defaultName.Valid {
			if _, err := tx.Exec(`ALTER TABLE dbo.srv_security_reports DROP CONSTRAINT ` + quoteMSSQLIdentifier(defaultName.String)); err != nil {
				return fmt.Errorf("drop SQL Server credit_name default: %w", err)
			}
		}
		if _, err := tx.Exec(`ALTER TABLE security_reports ALTER COLUMN credit_name NVARCHAR(200) ` + nullability); err != nil {
			return fmt.Errorf("widen SQL Server credit_name column: %w", err)
		}
		if defaultName.Valid {
			if _, err := tx.Exec(`ALTER TABLE dbo.srv_security_reports ADD CONSTRAINT ` + quoteMSSQLIdentifier(defaultName.String) + ` DEFAULT ` + defaultDefinition.String + ` FOR credit_name`); err != nil {
				return fmt.Errorf("restore SQL Server credit_name default: %w", err)
			}
		}
		return nil
	})
}

func quoteMSSQLIdentifier(identifier string) string {
	return `[` + strings.ReplaceAll(identifier, `]`, `]]`) + `]`
}

func migrateSecurityReportWindow(db *store.DB) error {
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		columns, err := db.TableColumns(tx, "security_reports")
		if err != nil {
			return err
		}
		_, present := columns["id_window"]
		if !present {
			if _, err := tx.Exec(`ALTER TABLE security_reports ADD COLUMN id_window BIGINT`); err != nil {
				return err
			}
		}
		pending, err := tx.Query(`SELECT tracking_id, created_at FROM security_reports WHERE id_window IS NULL`)
		if err != nil {
			return err
		}
		type windowRecord struct {
			trackingID string
			createdAt  string
		}
		var records []windowRecord
		for pending.Next() {
			var record windowRecord
			if err := pending.Scan(&record.trackingID, &record.createdAt); err != nil {
				_ = pending.Close()
				return err
			}
			records = append(records, record)
		}
		if err := pending.Err(); err != nil {
			_ = pending.Close()
			return err
		}
		if err := pending.Close(); err != nil {
			return err
		}
		for _, record := range records {
			created, err := parseReportTimestamp(record.createdAt)
			if err != nil {
				return fmt.Errorf("report %s has an invalid created_at timestamp", record.trackingID)
			}
			window := int64(math.Floor(float64(created.Unix()) / 172800))
			if _, err := tx.Exec(`UPDATE security_reports SET id_window=? WHERE tracking_id=? AND id_window IS NULL`, window, record.trackingID); err != nil {
				return fmt.Errorf("backfill report %s: %w", record.trackingID, err)
			}
		}
		return nil
	})
}

func parseReportTimestamp(value string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid report timestamp")
}

func migrateSecurityReportLanguage(db *store.DB) error {
	present, err := tableColumnExists(db, "security_reports", "researcher_language")
	if err != nil {
		return err
	}
	if present {
		return nil
	}
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`ALTER TABLE security_reports ADD COLUMN researcher_language TEXT NOT NULL DEFAULT 'en'`)
		return err
	})
}

func migrateSecurityReportCVE(db *store.DB) error {
	present, err := tableColumnExists(db, "security_reports", "cve_id")
	if err != nil {
		return err
	}
	if present {
		return nil
	}
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`ALTER TABLE security_reports ADD COLUMN cve_id TEXT`)
		return err
	})
}

func tableColumnExists(db *store.DB, table, column string) (bool, error) {
	var exists bool
	err := db.Write(context.Background(), func(tx *sql.Tx) error {
		columns, err := db.TableColumns(tx, table)
		if err != nil {
			return err
		}
		_, exists = columns[strings.ToLower(column)]
		return nil
	})
	return exists, err
}

// ResearcherLanguage returns the canonical locale captured with a report.
func (s *Store) ResearcherLanguage(trackingID string) (string, error) {
	var language string
	err := s.db.QueryRow(`SELECT researcher_language FROM security_reports WHERE tracking_id=?`, trackingID).Scan(&language)
	return language, err
}

func canonicalResearcherLanguage(value string) string {
	if !i18n.IsSupported(value) {
		return "en"
	}
	return i18n.NormalizeLanguage(value)
}

func migrateAppSecretsUpdatedAt(db *store.DB) error {
	var columnType string
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		types, err := db.TableColumnTypes(tx, "app_secrets")
		if err != nil {
			return err
		}
		columnType = types["updated_at"]
		return nil
	}); err != nil {
		return err
	}
	hasEpochTimestamps, err := hasLegacyAppSecretEpochTimestamps(db)
	if err != nil {
		return err
	}
	if isTextSQLType(columnType) && !hasEpochTimestamps {
		return nil
	}
	if db.UsesSQLite() {
		statements := []string{
			`ALTER TABLE app_secrets RENAME TO app_secrets_legacy`,
			`CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`,
			`INSERT INTO app_secrets(name,value,updated_at) SELECT name,value,CASE WHEN CAST(updated_at AS TEXT)=CAST(CAST(updated_at AS INTEGER) AS TEXT) THEN strftime('%Y-%m-%dT%H:%M:%fZ',CAST(updated_at AS INTEGER),'unixepoch') ELSE CAST(updated_at AS TEXT) END FROM app_secrets_legacy`,
			`DROP TABLE app_secrets_legacy`,
		}
		return executeAppSecretsMigration(db, statements)
	}
	statements, err := remoteAppSecretsTimestampMigration(db.SQLDialect(), columnType)
	if err != nil {
		return err
	}
	return executeAppSecretsMigration(db, statements)
}

func executeAppSecretsMigration(db *store.DB, statements []string) error {
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		for _, statement := range statements {
			if _, err := tx.Exec(statement); err != nil {
				return err
			}
		}
		return nil
	})
}

func hasLegacyAppSecretEpochTimestamps(db *store.DB) (bool, error) {
	dialect := db.SQLDialect()
	predicate := `CAST(updated_at AS TEXT)=CAST(CAST(updated_at AS INTEGER) AS TEXT)`
	query := `SELECT COUNT(*) FROM app_secrets WHERE ` + predicate
	switch dialect {
	case "pgx":
		query = `SELECT COUNT(*) FROM app_secrets WHERE updated_at::text ~ '^-?[0-9]+$'`
	case "mysql":
		query = `SELECT COUNT(*) FROM app_secrets WHERE CAST(updated_at AS CHAR) REGEXP '^-?[0-9]+$'`
	case "sqlserver":
		query = `SELECT COUNT(*) FROM app_secrets WHERE TRY_CONVERT(bigint, updated_at) IS NOT NULL AND CONVERT(nvarchar(64), TRY_CONVERT(bigint, updated_at))=CONVERT(nvarchar(64), updated_at)`
	}
	var count int
	if err := db.Write(context.Background(), func(tx *sql.Tx) error { return tx.QueryRow(query).Scan(&count) }); err != nil {
		return false, err
	}
	return count > 0, nil
}

func remoteAppSecretsTimestampMigration(dialect, columnType string) ([]string, error) {
	if dialect == "pgx" {
		if isTextSQLType(columnType) {
			return []string{`UPDATE app_secrets SET updated_at=to_char(to_timestamp(updated_at::double precision), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') WHERE updated_at ~ '^-?[0-9]+$'`}, nil
		}
		return []string{`ALTER TABLE app_secrets ALTER COLUMN updated_at TYPE TEXT USING CASE WHEN updated_at::text ~ '^-?[0-9]+$' THEN to_char(to_timestamp(updated_at::double precision), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') ELSE updated_at::text END`}, nil
	}
	if dialect == "mysql" {
		statements := []string{}
		if !isTextSQLType(columnType) {
			statements = append(statements, `ALTER TABLE app_secrets MODIFY COLUMN updated_at TEXT NOT NULL`)
		}
		return append(statements, `UPDATE app_secrets SET updated_at=DATE_FORMAT(FROM_UNIXTIME(CAST(updated_at AS DECIMAL(20,6))), '%Y-%m-%dT%H:%i:%s.%fZ') WHERE CAST(updated_at AS CHAR) REGEXP '^-?[0-9]+(\\.[0-9]+)?$'`), nil
	}
	if dialect == "sqlserver" {
		statements := []string{}
		if !isTextSQLType(columnType) {
			statements = append(statements, `ALTER TABLE app_secrets ALTER COLUMN updated_at NVARCHAR(MAX) NOT NULL`)
		}
		return append(statements, `UPDATE app_secrets SET updated_at=CONVERT(varchar(23),DATEADD(SECOND,TRY_CONVERT(bigint,updated_at),CONVERT(datetime2,'1970-01-01')),126)+'Z' WHERE TRY_CONVERT(bigint,updated_at) IS NOT NULL AND CONVERT(nvarchar(64),TRY_CONVERT(bigint,updated_at))=CONVERT(nvarchar(64),updated_at)`), nil
	}
	return nil, fmt.Errorf("legacy app_secrets updated_at type %q cannot be migrated for SQL dialect %q", columnType, dialect)
}

func isTextSQLType(columnType string) bool {
	switch strings.ToLower(strings.TrimSpace(columnType)) {
	case "text", "tinytext", "mediumtext", "longtext", "varchar", "character varying", "nvarchar", "ntext":
		return true
	default:
		return false
	}
}

func migrateSecurityThanksSchema(db *store.DB) error {
	hasHandle, err := tableColumnExists(db, "security_thanks", "handle")
	if err != nil {
		return err
	}
	hasVisible, err := tableColumnExists(db, "security_thanks", "visible")
	if err != nil {
		return err
	}
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		if !hasHandle {
			if _, err := tx.Exec(`ALTER TABLE security_thanks ADD COLUMN handle TEXT`); err != nil {
				return err
			}
		}
		if !hasVisible {
			if _, err := tx.Exec(`ALTER TABLE security_thanks ADD COLUMN visible INTEGER NOT NULL DEFAULT 1`); err != nil {
				return err
			}
		}
		return nil
	})
}

func migrateSecurityReportFingerprint(db *store.DB) error {
	present, err := tableColumnExists(db, "security_reports", "key_fingerprint")
	if err != nil {
		return err
	}
	if present {
		return nil
	}
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`ALTER TABLE security_reports ADD COLUMN key_fingerprint TEXT`)
		return err
	})
}

// AddCaptcha stores only the challenge answer hash and its expiry.
func (s *Store) AddCaptcha(id, answerHash string, expires time.Time) error {
	return s.db.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM captcha_challenges WHERE id IN (SELECT id FROM captcha_challenges WHERE expires_at < ? LIMIT 500)`, time.Now().Unix()); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO captcha_challenges(id,answer_hash,expires_at) VALUES(?,?,?)`, id, answerHash, expires.Unix())
		return err
	})
}

// ConsumeCaptcha removes a challenge on every attempt and compares its answer hash in constant time.
func (s *Store) ConsumeCaptcha(id, answer string, now time.Time) bool {
	var expected string
	var expires int64
	valid := false
	err := s.db.Write(context.Background(), func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT answer_hash,expires_at FROM captcha_challenges WHERE id=?`, id).Scan(&expected, &expires); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		if _, err := tx.Exec(`DELETE FROM captcha_challenges WHERE id=?`, id); err != nil {
			return err
		}
		got := sha256Hex(answer)
		valid = expires >= now.Unix() && len(expected) == len(got) && subtle.ConstantTimeCompare([]byte(expected), []byte(got)) == 1
		return nil
	})
	return err == nil && valid
}

// CleanupCaptchas removes expired, unused challenges in bounded batches.
func (s *Store) CleanupCaptchas(now time.Time) error {
	return s.db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`DELETE FROM captcha_challenges WHERE id IN (SELECT id FROM captcha_challenges WHERE expires_at < ? LIMIT 1000)`, now.Unix())
		return err
	})
}

// RotatePGPKey re-encrypts every PGP-protected report and writes key metadata
// in the same database transaction, making the fingerprint the commit marker.
func (s *Store) RotatePGPKey(oldPrivate, newPublic []byte, fingerprint string, now time.Time) error {
	expiresAt := now.UTC().AddDate(2, 0, 0)
	return s.RotatePGPKeyWithMetadata(oldPrivate, newPublic, fingerprint, now, &expiresAt, now)
}

// RotatePGPKeyWithMetadata re-encrypts reports and commits the key's actual
// lifecycle dates with the fingerprint in one database transaction.
func (s *Store) RotatePGPKeyWithMetadata(oldPrivate, newPublic []byte, fingerprint string, createdAt time.Time, expiresAt *time.Time, rotatedAt time.Time) error {
	oldEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(oldPrivate))
	if err != nil || len(oldEntities) != 1 {
		return fmt.Errorf("invalid current OpenPGP private key")
	}
	newEntity, err := ParsePublicKey(string(newPublic))
	if err != nil {
		return err
	}
	return s.db.Write(context.Background(), func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT tracking_id,body_enc FROM security_reports WHERE body_alg='pgp'`)
		if err != nil {
			return err
		}
		type update struct {
			id   string
			body []byte
		}
		updates := make([]update, 0)
		for rows.Next() {
			var item update
			if err := rows.Scan(&item.id, &item.body); err != nil {
				_ = rows.Close()
				return err
			}
			updates = append(updates, item)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, item := range updates {
			plaintext, err := DecryptArmored(oldPrivate, item.body)
			if err != nil {
				return fmt.Errorf("decrypt report %s during key rotation: %w", item.id, err)
			}
			ciphertext, err := EncryptArmored(newEntity, plaintext)
			if err != nil {
				return fmt.Errorf("encrypt report %s during key rotation: %w", item.id, err)
			}
			if _, err := tx.Exec(`UPDATE security_reports SET body_enc=?,key_fingerprint=? WHERE tracking_id=?`, ciphertext, fingerprint, item.id); err != nil {
				return err
			}
		}
		return upsertPGPKeyMetadata(tx, PGPKeyMetadata{
			Fingerprint: fingerprint, CreatedAt: createdAt.UTC(), ExpiresAt: expiresAt,
			LastRotatedAt: &rotatedAt, KeyserversPublished: []PublishedKeyserver{},
		})
	})
}

// SetPGPMetadata records the fingerprint and lifecycle timestamps for a newly generated key.
func (s *Store) SetPGPMetadata(fingerprint string, created time.Time) error {
	expiresAt := created.UTC().AddDate(2, 0, 0)
	return s.SetPGPMetadataWithExpiry(fingerprint, created, &expiresAt)
}

// SetPGPMetadataWithExpiry replaces the single row for a newly installed key.
func (s *Store) SetPGPMetadataWithExpiry(fingerprint string, created time.Time, expiresAt *time.Time) error {
	return s.db.Write(context.Background(), func(tx *sql.Tx) error {
		return upsertPGPKeyMetadata(tx, PGPKeyMetadata{
			Fingerprint: fingerprint, CreatedAt: created.UTC(), ExpiresAt: expiresAt,
			KeyserversPublished: []PublishedKeyserver{},
		})
	})
}

// AdoptPGPMetadata inserts metadata only when startup finds an existing key with no row.
func (s *Store) AdoptPGPMetadata(fingerprint string, createdAt time.Time, expiresAt *time.Time) error {
	return s.db.Write(context.Background(), func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM security_pgp_key_metadata`).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return nil
		}
		return upsertPGPKeyMetadata(tx, PGPKeyMetadata{
			Fingerprint: fingerprint, CreatedAt: createdAt.UTC(), ExpiresAt: expiresAt,
			KeyserversPublished: []PublishedKeyserver{},
		})
	})
}

// GetPGPKeyMetadata returns the one persisted project key metadata row.
func (s *Store) GetPGPKeyMetadata() (*PGPKeyMetadata, error) {
	var fingerprint string
	var createdAtValue, expiresAtValue, lastRotatedAtValue any
	var published string
	var revoked bool
	err := s.db.QueryRow(`SELECT fingerprint,created_at,expires_at,last_rotated_at,keyservers_published,revoked FROM security_pgp_key_metadata WHERE id=1`).Scan(&fingerprint, &createdAtValue, &expiresAtValue, &lastRotatedAtValue, &published, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	createdAt, err := pgpMetadataTime(createdAtValue)
	if err != nil {
		return nil, fmt.Errorf("parse PGP created_at: %w", err)
	}
	metadata := &PGPKeyMetadata{Fingerprint: fingerprint, CreatedAt: createdAt, Revoked: revoked}
	if expiresAtValue != nil {
		parsed, err := pgpMetadataTime(expiresAtValue)
		if err != nil {
			return nil, fmt.Errorf("parse PGP expires_at: %w", err)
		}
		metadata.ExpiresAt = &parsed
	}
	if lastRotatedAtValue != nil {
		parsed, err := pgpMetadataTime(lastRotatedAtValue)
		if err != nil {
			return nil, fmt.Errorf("parse PGP last_rotated_at: %w", err)
		}
		metadata.LastRotatedAt = &parsed
	}
	if err := json.Unmarshal([]byte(published), &metadata.KeyserversPublished); err != nil {
		return nil, fmt.Errorf("parse PGP keyserver publication metadata: %w", err)
	}
	if metadata.KeyserversPublished == nil {
		metadata.KeyserversPublished = []PublishedKeyserver{}
	}
	return metadata, nil
}

// SetPGPKeyserversPublished replaces the published keyserver list for the active key.
func (s *Store) SetPGPKeyserversPublished(fingerprint string, entries []PublishedKeyserver) error {
	if entries == nil {
		entries = []PublishedKeyserver{}
	}
	entries = append([]PublishedKeyserver(nil), entries...)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Host < entries[j].Host })
	encoded, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	return s.db.Write(context.Background(), func(tx *sql.Tx) error {
		result, err := tx.Exec(`UPDATE security_pgp_key_metadata SET keyservers_published=? WHERE id=1 AND fingerprint=? AND revoked=?`, string(encoded), fingerprint, false)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return errors.New("active PGP key metadata does not match keyserver publication")
		}
		return nil
	})
}

// RevokePGPKey retains the key fingerprint and marks its deleted keypair revoked.
func (s *Store) RevokePGPKey(fingerprint string) error {
	return s.db.Write(context.Background(), func(tx *sql.Tx) error {
		result, err := tx.Exec(`UPDATE security_pgp_key_metadata SET revoked=? WHERE id=1 AND fingerprint=?`, true, fingerprint)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return errors.New("PGP key metadata does not match the key being revoked")
		}
		return nil
	})
}

// PGPFingerprint returns the persisted rotation commit marker.
func (s *Store) PGPFingerprint() (string, error) {
	metadata, err := s.GetPGPKeyMetadata()
	if err != nil || metadata == nil {
		return "", err
	}
	return metadata.Fingerprint, nil
}

func upsertPGPKeyMetadata(tx *sql.Tx, metadata PGPKeyMetadata) error {
	if strings.TrimSpace(metadata.Fingerprint) == "" {
		return errors.New("PGP key fingerprint is required")
	}
	if metadata.KeyserversPublished == nil {
		metadata.KeyserversPublished = []PublishedKeyserver{}
	}
	published, err := json.Marshal(metadata.KeyserversPublished)
	if err != nil {
		return err
	}
	var expiresAt, lastRotatedAt any
	if metadata.ExpiresAt != nil {
		expiresAt = metadata.ExpiresAt.UTC()
	}
	if metadata.LastRotatedAt != nil {
		lastRotatedAt = metadata.LastRotatedAt.UTC()
	}
	_, err = tx.Exec(`INSERT INTO security_pgp_key_metadata(id,fingerprint,created_at,expires_at,last_rotated_at,keyservers_published,revoked) VALUES(1,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET fingerprint=excluded.fingerprint,created_at=excluded.created_at,expires_at=excluded.expires_at,last_rotated_at=excluded.last_rotated_at,keyservers_published=excluded.keyservers_published,revoked=excluded.revoked`, metadata.Fingerprint, metadata.CreatedAt.UTC(), expiresAt, lastRotatedAt, string(published), metadata.Revoked)
	return err
}

func pgpMetadataTime(value any) (time.Time, error) {
	switch typed := value.(type) {
	case time.Time:
		return typed.UTC(), nil
	case string:
		return parsePGPMetadataTime(typed)
	case []byte:
		return parsePGPMetadataTime(string(typed))
	default:
		return time.Time{}, fmt.Errorf("unsupported timestamp value %T", value)
	}
}

// QueueWebhookOutboxBatch persists summary notices in the application store.
func (s *Store) QueueWebhookOutboxBatch(ctx context.Context, entries []store.WebhookOutboxEntry) error {
	return s.db.QueueWebhookOutboxBatch(ctx, entries)
}

// Save stores a security report after its body and researcher contact have been encrypted.
func (s *Store) Save(report Report) error {
	return s.SaveWithOutbox(report, nil)
}

// SaveWithOutbox atomically stores a report and its durable webhook summary
// deliveries so a successful submission cannot lose its operator notice.
func (s *Store) SaveWithOutbox(report Report, outbox []store.WebhookOutboxEntry) error {
	algorithm := report.BodyAlgorithm
	if algorithm == "" {
		algorithm = "aes-256-gcm"
	}
	if algorithm != "aes-256-gcm" && algorithm != "pgp" {
		return fmt.Errorf("unsupported security report encryption algorithm")
	}
	cve := 0
	if report.CVE {
		cve = 1
	}
	return s.db.Write(context.Background(), func(tx *sql.Tx) error {
		if algorithm == "pgp" && report.KeyFingerprint != "" {
			var active string
			var revoked bool
			if err := tx.QueryRow(`SELECT fingerprint,revoked FROM security_pgp_key_metadata WHERE id=1`).Scan(&active, &revoked); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return fmt.Errorf("project OpenPGP key metadata is unavailable; retry report after server reload")
				}
				return err
			}
			if revoked || active != report.KeyFingerprint {
				return fmt.Errorf("project OpenPGP key changed; retry report after server reload")
			}
		}
		_, err := tx.Exec(`INSERT INTO security_reports
			(tracking_id,id_window,severity,component,body_enc,body_alg,key_fingerprint,contact_enc,credit_pref,credit_name,cve_requested,token_hash,researcher_language)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			report.TrackingID, report.IDWindow, report.Severity, report.Component,
			report.Body, algorithm, nullable(report.KeyFingerprint), report.Contact, report.CreditPref, nullable(report.CreditName), cve, report.TokenHash, canonicalResearcherLanguage(report.ResearcherLanguage))
		if err != nil {
			return err
		}
		for _, entry := range outbox {
			if err := s.db.EnqueueWebhookOutbox(tx, entry); err != nil {
				return err
			}
		}
		return nil
	})
}

// ReadStatus verifies and consumes a report status token at most once per UTC day.
func (s *Store) ReadStatus(trackingID, token string, now time.Time) (PublicStatus, error) {
	return s.status(trackingID, token, now, true)
}

// CheckStatus validates a report status token without consuming its daily use.
func (s *Store) CheckStatus(trackingID, token string, now time.Time) (PublicStatus, error) {
	return s.status(trackingID, token, now, false)
}

func (s *Store) status(trackingID, token string, now time.Time, consume bool) (PublicStatus, error) {
	var status PublicStatus
	err := s.db.Write(context.Background(), func(tx *sql.Tx) error {
		var tokenHash, lastUsed, closedAt sql.NullString
		if err := tx.QueryRow(`SELECT tracking_id,status,researcher_comment,COALESCE(disclosure_date,''),updated_at,token_hash,token_last_used,closed_at FROM security_reports WHERE tracking_id=?`, trackingID).
			Scan(&status.TrackingID, &status.Status, &status.Comment, &status.Disclosure, &status.UpdatedAt, &tokenHash, &lastUsed, &closedAt); err != nil {
			return err
		}
		if !tokenHash.Valid {
			return sql.ErrNoRows
		}
		if closedAt.Valid {
			closed, parseErr := time.Parse(time.RFC3339Nano, closedAt.String)
			if parseErr != nil {
				closed, parseErr = time.Parse("2006-01-02 15:04:05", closedAt.String)
			}
			if parseErr == nil && now.Sub(closed) > 30*24*time.Hour {
				return sql.ErrNoRows
			}
		}
		provided := sha256Hex(token)
		expected, decodeErr := hex.DecodeString(tokenHash.String)
		actual, actualErr := hex.DecodeString(provided)
		if decodeErr != nil || actualErr != nil || len(expected) != len(actual) || subtle.ConstantTimeCompare(expected, actual) != 1 {
			return sql.ErrNoRows
		}
		today := now.UTC().Format("2006-01-02")
		if lastUsed.Valid && lastUsed.String == today {
			return sql.ErrNoRows
		}
		if !consume {
			return nil
		}
		result, err := tx.Exec(`UPDATE security_reports SET token_last_used=? WHERE tracking_id=? AND token_hash=? AND (token_last_used IS NULL OR token_last_used < ?)`, today, trackingID, tokenHash.String, today)
		if err != nil {
			return err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if rows != 1 {
			return sql.ErrNoRows
		}
		return nil
	})
	if err != nil {
		return PublicStatus{}, err
	}
	return status, nil
}

func sha256Hex(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

// Thanks returns disclosed researcher credits newest first.
func (s *Store) Thanks() ([]ThanksEntry, error) {
	rows, err := s.db.Query(`SELECT credit,COALESCE(handle,''),severity,disclosed_on FROM security_thanks WHERE visible=1 ORDER BY disclosed_on DESC,tracking_id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	entries := make([]ThanksEntry, 0)
	for rows.Next() {
		var entry ThanksEntry
		if err := rows.Scan(&entry.Credit, &entry.Handle, &entry.Severity, &entry.Date); err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

func nullable(value string) interface{} {
	if value == "" {
		return nil
	}
	return value
}

// Close releases the underlying database connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil || !s.ownedDB {
		return nil
	}
	return s.db.Close()
}

// CleanupClosed removes only reports closed beyond the retention horizon.
func (s *Store) CleanupClosed(retention time.Duration) (int64, error) {
	cutoff := time.Now().UTC().Add(-retention).Format(time.RFC3339)
	var total int64
	for {
		var removed int64
		err := s.db.Write(context.Background(), func(tx *sql.Tx) error {
			result, err := tx.Exec(`DELETE FROM security_reports WHERE tracking_id IN (
				SELECT tracking_id FROM security_reports WHERE closed_at IS NOT NULL AND closed_at <= ? LIMIT 500
			)`, cutoff)
			if err != nil {
				return err
			}
			removed, err = result.RowsAffected()
			return err
		})
		if err != nil {
			return total, err
		}
		total += removed
		if removed < 500 {
			return total, nil
		}
		time.Sleep(10 * time.Millisecond)
	}
}
