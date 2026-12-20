package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var webhookRetryDelays = [...]time.Duration{
	time.Minute, 5 * time.Minute, 15 * time.Minute,
	time.Hour, 6 * time.Hour, 24 * time.Hour,
}

// WebhookOutboxEntry contains a redacted webhook destination and its summary
// payload. URLs and signing secrets are resolved from current configuration.
type WebhookOutboxEntry struct {
	ID        string
	Role      string
	Transport string
	Event     string
	Payload   []byte
	Attempts  int
	LeaseID   string
}

// EnqueueWebhookOutbox adds a webhook event inside the caller's transaction.
func (db *DB) EnqueueWebhookOutbox(tx *sql.Tx, entry WebhookOutboxEntry) error {
	if tx == nil || entry.ID == "" || entry.Role == "" || entry.Transport == "" || entry.Event == "" || len(entry.Payload) == 0 {
		return errors.New("invalid webhook outbox entry")
	}
	_, err := tx.Exec(`INSERT INTO webhook_outbox(id,role,transport,event,payload,attempts,next_attempt,lease_until,lease_id,created_at)
		VALUES(?,?,?,?,?,0,?,0,'',?)`, entry.ID, entry.Role, entry.Transport, entry.Event, entry.Payload, time.Now().UTC().Unix(), time.Now().UTC().Unix())
	return err
}

// QueueWebhookOutbox inserts one webhook event using a managed transaction.
func (db *DB) QueueWebhookOutbox(ctx context.Context, entry WebhookOutboxEntry) error {
	return db.QueueWebhookOutboxBatch(ctx, []WebhookOutboxEntry{entry})
}

// QueueWebhookOutboxBatch inserts every target for one event atomically.
func (db *DB) QueueWebhookOutboxBatch(ctx context.Context, entries []WebhookOutboxEntry) error {
	if len(entries) == 0 {
		return nil
	}
	return db.Write(ctx, func(tx *sql.Tx) error {
		for _, entry := range entries {
			if err := db.EnqueueWebhookOutbox(tx, entry); err != nil {
				return err
			}
		}
		return nil
	})
}

// ClaimWebhookOutbox leases due entries for one bounded worker batch.
func (db *DB) ClaimWebhookOutbox(ctx context.Context, now time.Time, lease time.Duration, limit int) ([]WebhookOutboxEntry, error) {
	if lease <= 0 || limit <= 0 {
		return nil, errors.New("webhook outbox lease and batch size must be positive")
	}
	claimed := make([]WebhookOutboxEntry, 0, limit)
	err := db.Write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id,role,transport,event,payload,attempts FROM webhook_outbox
			WHERE next_attempt<=? AND (lease_until=0 OR lease_until<=?)
			ORDER BY next_attempt,created_at,id LIMIT ?`, now.UTC().Unix(), now.UTC().Unix(), limit)
		if err != nil {
			return err
		}
		for rows.Next() {
			var entry WebhookOutboxEntry
			if err := rows.Scan(&entry.ID, &entry.Role, &entry.Transport, &entry.Event, &entry.Payload, &entry.Attempts); err != nil {
				_ = rows.Close()
				return err
			}
			entry.LeaseID = fmt.Sprintf("%s:%d", entry.ID, now.UTC().UnixNano())
			claimed = append(claimed, entry)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, entry := range claimed {
			result, err := tx.ExecContext(ctx, `UPDATE webhook_outbox SET lease_until=?,lease_id=?
				WHERE id=? AND next_attempt<=? AND (lease_until=0 OR lease_until<=?)`,
				now.UTC().Add(lease).Unix(), entry.LeaseID, entry.ID, now.UTC().Unix(), now.UTC().Unix())
			if err != nil {
				return err
			}
			updated, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if updated != 1 {
				return errors.New("webhook outbox lease conflict")
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return claimed, nil
}

// CompleteWebhookOutboxAttempt deletes delivered or exhausted entries and
// schedules the next retry for failed attempts using the PART 12 schedule.
func (db *DB) CompleteWebhookOutboxAttempt(ctx context.Context, entry WebhookOutboxEntry, delivered bool, now time.Time) (bool, error) {
	dropped := false
	err := db.Write(ctx, func(tx *sql.Tx) error {
		if delivered {
			result, err := tx.ExecContext(ctx, `DELETE FROM webhook_outbox WHERE id=? AND lease_id=?`, entry.ID, entry.LeaseID)
			if err != nil {
				return err
			}
			count, err := result.RowsAffected()
			if err == nil && count != 1 {
				return errors.New("webhook outbox lease was lost")
			}
			return err
		}
		if entry.Attempts >= len(webhookRetryDelays) {
			result, err := tx.ExecContext(ctx, `DELETE FROM webhook_outbox WHERE id=? AND lease_id=?`, entry.ID, entry.LeaseID)
			if err != nil {
				return err
			}
			count, err := result.RowsAffected()
			if err == nil && count != 1 {
				return errors.New("webhook outbox lease was lost")
			}
			dropped = err == nil
			return err
		}
		delay := webhookRetryDelays[entry.Attempts]
		result, err := tx.ExecContext(ctx, `UPDATE webhook_outbox SET attempts=attempts+1,next_attempt=?,lease_until=0,lease_id=''
			WHERE id=? AND lease_id=?`, now.UTC().Add(delay).Unix(), entry.ID, entry.LeaseID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err == nil && count != 1 {
			return errors.New("webhook outbox lease was lost")
		}
		return err
	})
	return dropped, err
}

// WebhookOutboxCount returns the current number of pending deliveries.
func (db *DB) WebhookOutboxCount(ctx context.Context) (int, error) {
	var count int
	err := db.Read(ctx, func(ctx context.Context, reader *sql.DB) error {
		return reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM webhook_outbox`).Scan(&count)
	})
	return count, err
}
