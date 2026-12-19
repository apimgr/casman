package store

import (
	"context"
	"database/sql"
	"time"
)

// OwnerData contains an owner's identity timestamps and stored token metadata.
type OwnerData struct {
	ID         string
	CreatedAt  int64
	LastSeenAt int64
	Tokens     []APIToken
}

// ListAllTokens returns token metadata for the maintenance inventory.
func (db *DB) ListAllTokens() ([]APIToken, error) {
	rows, err := db.Query(`SELECT id,owner_id,kind,COALESCE(scope,CASE kind WHEN 'primary' THEN 'global' ELSE 'read-write' END),COALESCE(name,''),token_hash,token_prefix,token_last4,token_enc,created_at,rotated_at,expires_at,last_used_at,revoked_at,COALESCE(revoked_reason,'') FROM api_tokens ORDER BY owner_id,CASE kind WHEN 'primary' THEN 0 ELSE 1 END,created_at,id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	tokens := make([]APIToken, 0)
	for rows.Next() {
		var token APIToken
		if err := rows.Scan(&token.ID, &token.OwnerID, &token.Kind, &token.Scope, &token.Name, &token.Hash, &token.Prefix, &token.Last4, &token.Encrypted, &token.CreatedAt, &token.RotatedAt, &token.ExpiresAt, &token.LastUsedAt, &token.RevokedAt, &token.RevokedWhy); err != nil {
			return nil, err
		}
		tokens = append(tokens, token)
	}
	return tokens, rows.Err()
}

// TokenByPrefix returns one non-revoked token matching its public prefix.
func (db *DB) TokenByPrefix(prefix string) (APIToken, error) {
	var matches int
	if err := db.QueryRow(`SELECT COUNT(*) FROM api_tokens WHERE token_prefix=? AND revoked_at IS NULL`, prefix).Scan(&matches); err != nil {
		return APIToken{}, err
	}
	if matches != 1 {
		return APIToken{}, sql.ErrNoRows
	}
	var token APIToken
	err := db.QueryRow(`SELECT id,owner_id,kind,COALESCE(scope,CASE kind WHEN 'primary' THEN 'global' ELSE 'read-write' END),COALESCE(name,''),token_hash,token_prefix,token_last4,token_enc,created_at,rotated_at,expires_at,last_used_at,revoked_at,COALESCE(revoked_reason,'') FROM api_tokens WHERE token_prefix=? AND revoked_at IS NULL`, prefix).Scan(&token.ID, &token.OwnerID, &token.Kind, &token.Scope, &token.Name, &token.Hash, &token.Prefix, &token.Last4, &token.Encrypted, &token.CreatedAt, &token.RotatedAt, &token.ExpiresAt, &token.LastUsedAt, &token.RevokedAt, &token.RevokedWhy)
	return token, err
}

// OwnerDataByTokenPrefix resolves an owner from any retained token prefix.
func (db *DB) OwnerDataByTokenPrefix(prefix string) (OwnerData, error) {
	var data OwnerData
	var owners int
	if err := db.QueryRow(`SELECT COUNT(DISTINCT o.id) FROM owners o JOIN api_tokens t ON t.owner_id=o.id WHERE t.token_prefix=?`, prefix).Scan(&owners); err != nil {
		return OwnerData{}, err
	}
	if owners != 1 {
		return OwnerData{}, sql.ErrNoRows
	}
	err := db.QueryRow(`SELECT o.id,o.created_at,o.last_seen_at FROM owners o JOIN api_tokens t ON t.owner_id=o.id WHERE t.token_prefix=?`, prefix).Scan(&data.ID, &data.CreatedAt, &data.LastSeenAt)
	if err != nil {
		return OwnerData{}, err
	}
	tokens, err := db.ListOwnerTokens(data.ID)
	if err != nil {
		return OwnerData{}, err
	}
	data.Tokens = tokens
	return data, nil
}

// CountResources returns zero because this project defines no owner resource
// tables; tokens are reported separately as credentials.
func (db *DB) CountResources() (int, error) {
	return 0, nil
}

// SecurityReportCount returns zero when optional report tables have not been
// initialized yet, as on a first-run database.
func (db *DB) SecurityReportCount() (int, error) {
	var exists bool
	err := db.Write(context.Background(), func(tx *sql.Tx) error {
		columns, err := db.TableColumns(tx, "security_reports")
		if err != nil {
			return err
		}
		exists = len(columns) > 0
		return nil
	})
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, nil
	}
	var count int
	err = db.QueryRow(`SELECT COUNT(*) FROM security_reports WHERE status NOT IN ('disclosed','wont_fix')`).Scan(&count)
	return count, err
}

// DeleteOwnerData removes one owner and all cascading token rows atomically.
func (db *DB) DeleteOwnerData(ownerID string) (deleted int, anonymized int, err error) {
	err = db.Write(context.Background(), func(tx *sql.Tx) error {
		var tokenCount int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM api_tokens WHERE owner_id=?`, ownerID).Scan(&tokenCount); err != nil {
			return err
		}
		result, err := tx.Exec(`DELETE FROM owners WHERE id=?`, ownerID)
		if err != nil {
			return err
		}
		owners, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if owners == 0 {
			return sql.ErrNoRows
		}
		deleted = tokenCount + int(owners)
		return nil
	})
	return deleted, 0, err
}

// ComplianceCounts returns counts used by the operator-only compliance report.
func (db *DB) ComplianceCounts(now time.Time) (owners, activeTokens int, err error) {
	err = db.QueryRow(`SELECT COUNT(*) FROM owners`).Scan(&owners)
	if err != nil {
		return 0, 0, err
	}
	err = db.QueryRow(`SELECT COUNT(*) FROM api_tokens WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`, now.Unix()).Scan(&activeTokens)
	return owners, activeTokens, err
}

// ComplianceEventsSince groups mirrored compliance events by action.
func (db *DB) ComplianceEventsSince(since time.Time) (map[string]int, error) {
	rows, err := db.Query(`SELECT action,COUNT(*) FROM audit_log WHERE category='compliance' AND timestamp>=? GROUP BY action ORDER BY action`, since.Unix())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	events := make(map[string]int)
	for rows.Next() {
		var action string
		var count int
		if err := rows.Scan(&action, &count); err != nil {
			return nil, err
		}
		events[action] = count
	}
	return events, rows.Err()
}
