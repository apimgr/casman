// Vault stores DNS provider credentials encrypted with the server master key.
// Backing store is the users.db `ssl_credentials` table; values are JSON-
// encoded field maps sealed with secret.Vault. See AI.md PART 15.

package ssl

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"

	"github.com/apimgr/casman/src/secret"
	"github.com/apimgr/casman/src/server/store"
)

// ErrCredentialsNotFound is returned when no credentials exist for a provider.
var ErrCredentialsNotFound = errors.New("ssl: credentials not found")

// Vault persists per-provider credential bags.
type Vault struct {
	db     *store.DB
	sealer *secret.Vault
}

// NewVault initializes the ssl_credentials table and returns a ready-to-use
// vault. Both arguments are required.
func NewVault(db *store.DB, sealer *secret.Vault) (*Vault, error) {
	if db == nil {
		return nil, errors.New("ssl: nil db")
	}
	if sealer == nil {
		return nil, errors.New("ssl: nil sealer")
	}
	v := &Vault{db: db, sealer: sealer}
	if err := v.initSchema(); err != nil {
		return nil, err
	}
	return v, nil
}

func (v *Vault) initSchema() error {
	const schema = `
	CREATE TABLE IF NOT EXISTS ssl_credentials (
		provider   TEXT PRIMARY KEY,
		ciphertext BLOB NOT NULL,
		updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	);`
	return v.db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(schema)
		return err
	})
}

// Save encrypts and upserts the credential bag for the named provider.
func (v *Vault) Save(provider string, fields map[string]string) error {
	if provider == "" {
		return errors.New("ssl: empty provider")
	}
	if fields == nil {
		fields = map[string]string{}
	}
	plain, err := json.Marshal(fields)
	if err != nil {
		return fmt.Errorf("marshal credentials: %w", err)
	}
	sealed, err := v.sealer.Encrypt(plain)
	if err != nil {
		return fmt.Errorf("encrypt credentials: %w", err)
	}
	err = v.db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`
		INSERT INTO ssl_credentials (provider, ciphertext, updated_at)
		VALUES (?, ?, strftime('%s','now'))
		ON CONFLICT(provider) DO UPDATE SET
			ciphertext = excluded.ciphertext,
			updated_at = excluded.updated_at
		`, provider, sealed)
		return err
	})
	return err
}

// Load decrypts and returns the credential bag for the named provider.
func (v *Vault) Load(provider string) (map[string]string, error) {
	var sealed []byte
	err := v.db.QueryRow(
		`SELECT ciphertext FROM ssl_credentials WHERE provider = ?`,
		provider,
	).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCredentialsNotFound
	}
	if err != nil {
		return nil, err
	}
	plain, usedPrevious, err := v.sealer.DecryptPrevious(sealed)
	if err != nil {
		if auditErr := v.db.LogAudit(store.AuditEvent{Level: "error", Category: "security", Action: "security.decrypt_failed", Source: "system", ActorType: "system", TargetType: "ssl_credentials", TargetID: provider, Success: false}); auditErr != nil {
			log.Printf("WARN: could not record audit event security.decrypt_failed")
		}
		return nil, fmt.Errorf("decrypt credentials: %w", err)
	}
	if usedPrevious {
		updated, err := v.sealer.Encrypt(plain)
		if err != nil {
			return nil, err
		}
		if err := v.db.Write(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(`UPDATE ssl_credentials SET ciphertext=? WHERE provider=? AND ciphertext=?`, updated, provider, sealed)
			return err
		}); err != nil {
			return nil, err
		}
	}
	out := map[string]string{}
	if err := json.Unmarshal(plain, &out); err != nil {
		return nil, fmt.Errorf("unmarshal credentials: %w", err)
	}
	return out, nil
}

// ReencryptAll eagerly re-encrypts stored DNS provider credentials and installs
// the new current/previous-key reader for subsequent loads.
func (v *Vault) ReencryptAll(sealer *secret.Vault) error {
	if v == nil || sealer == nil {
		return errors.New("ssl: encryption vault is unavailable")
	}
	last := ""
	for {
		rows, err := v.db.Query(`SELECT provider,ciphertext FROM ssl_credentials WHERE provider>? ORDER BY provider LIMIT 100`, last)
		if err != nil {
			return err
		}
		type item struct {
			provider   string
			ciphertext []byte
		}
		batch := make([]item, 0, 100)
		for rows.Next() {
			var current item
			if err := rows.Scan(&current.provider, &current.ciphertext); err != nil {
				_ = rows.Close()
				return err
			}
			batch = append(batch, current)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()
		if len(batch) == 0 {
			break
		}
		failedProvider := ""
		writeErr := v.db.Write(context.Background(), func(tx *sql.Tx) error {
			for _, current := range batch {
				plain, usedPrevious, err := sealer.DecryptPrevious(current.ciphertext)
				if err != nil {
					failedProvider = current.provider
					return fmt.Errorf("decrypt SSL credentials for %s: %w", current.provider, err)
				}
				if !usedPrevious {
					continue
				}
				updated, err := sealer.Encrypt(plain)
				if err != nil {
					return err
				}
				if _, err := tx.Exec(`UPDATE ssl_credentials SET ciphertext=? WHERE provider=? AND ciphertext=?`, updated, current.provider, current.ciphertext); err != nil {
					return err
				}
			}
			return nil
		})
		if writeErr != nil {
			if failedProvider != "" {
				if auditErr := v.db.LogAudit(store.AuditEvent{Level: "error", Category: "security", Action: "security.decrypt_failed", Source: "system", ActorType: "system", TargetType: "ssl_credentials", TargetID: failedProvider, Success: false}); auditErr != nil {
					log.Printf("WARN: could not record audit event security.decrypt_failed")
				}
			}
			return writeErr
		}
		last = batch[len(batch)-1].provider
	}
	v.sealer = sealer
	return nil
}

// List returns the providers that have stored credentials, ordered by name.
func (v *Vault) List() ([]string, error) {
	rows, err := v.db.Query(`SELECT provider FROM ssl_credentials ORDER BY provider`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

// Delete removes the credentials for the named provider; missing rows are not
// an error.
func (v *Vault) Delete(provider string) error {
	return v.db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`DELETE FROM ssl_credentials WHERE provider = ?`, provider)
		return err
	})
}
