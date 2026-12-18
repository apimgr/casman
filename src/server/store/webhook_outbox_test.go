package store

import (
	"context"
	"testing"
	"time"
)

func TestWebhookOutboxLeaseRetryAndDeliveryLifecycle(t *testing.T) {
	db := newTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	entry := WebhookOutboxEntry{ID: "delivery-1", Role: "admin", Transport: "generic", Event: "backup.failed", Payload: []byte(`{"subject":"summary"}`)}
	if err := db.QueueWebhookOutbox(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
	claimed, err := db.ClaimWebhookOutbox(context.Background(), now, 30*time.Second, 10)
	if err != nil || len(claimed) != 1 || claimed[0].ID != entry.ID {
		t.Fatalf("first claim = %+v, %v", claimed, err)
	}
	if second, err := db.ClaimWebhookOutbox(context.Background(), now, 30*time.Second, 10); err != nil || len(second) != 0 {
		t.Fatalf("leased entry was claimed twice: %+v, %v", second, err)
	}
	if _, err := db.CompleteWebhookOutboxAttempt(context.Background(), claimed[0], false, now); err != nil {
		t.Fatal(err)
	}
	if due, err := db.ClaimWebhookOutbox(context.Background(), now.Add(59*time.Second), 30*time.Second, 10); err != nil || len(due) != 0 {
		t.Fatalf("entry retried before one minute: %+v, %v", due, err)
	}
	retry, err := db.ClaimWebhookOutbox(context.Background(), now.Add(time.Minute), 30*time.Second, 10)
	if err != nil || len(retry) != 1 || retry[0].Attempts != 1 {
		t.Fatalf("retry claim = %+v, %v", retry, err)
	}
	if _, err := db.CompleteWebhookOutboxAttempt(context.Background(), retry[0], true, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if count, err := db.WebhookOutboxCount(context.Background()); err != nil || count != 0 {
		t.Fatalf("outbox count after delivery = %d, %v", count, err)
	}
}

func TestWebhookOutboxExpiredLeaseCanBeRecovered(t *testing.T) {
	db := newTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	if err := db.QueueWebhookOutbox(context.Background(), WebhookOutboxEntry{ID: "delivery-2", Role: "security", Transport: "slack", Event: "security.report_received", Payload: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	first, err := db.ClaimWebhookOutbox(context.Background(), now, time.Minute, 1)
	if err != nil || len(first) != 1 {
		t.Fatalf("first claim = %+v, %v", first, err)
	}
	recovered, err := db.ClaimWebhookOutbox(context.Background(), now.Add(time.Minute), time.Minute, 1)
	if err != nil || len(recovered) != 1 || recovered[0].ID != first[0].ID || recovered[0].LeaseID == first[0].LeaseID {
		t.Fatalf("expired lease recovery = %+v, %v", recovered, err)
	}
	if _, err := db.CompleteWebhookOutboxAttempt(context.Background(), first[0], true, now.Add(time.Minute)); err == nil {
		t.Fatal("stale lease completed a reclaimed delivery")
	}
}

func TestWebhookOutboxDropsAfterSixScheduledRetries(t *testing.T) {
	db := newTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	if err := db.QueueWebhookOutbox(context.Background(), WebhookOutboxEntry{ID: "delivery-3", Role: "admin", Transport: "generic", Event: "backup.failed", Payload: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt <= len(webhookRetryDelays); attempt++ {
		claimed, err := db.ClaimWebhookOutbox(context.Background(), now, time.Minute, 1)
		if err != nil || len(claimed) != 1 {
			t.Fatalf("attempt %d claim = %+v, %v", attempt, claimed, err)
		}
		dropped, err := db.CompleteWebhookOutboxAttempt(context.Background(), claimed[0], false, now)
		if err != nil {
			t.Fatal(err)
		}
		if attempt < len(webhookRetryDelays) {
			now = now.Add(webhookRetryDelays[attempt])
			if dropped {
				t.Fatalf("delivery dropped before retry %d", attempt+1)
			}
		} else if !dropped {
			t.Fatal("delivery was not dropped after six retries")
		}
	}
	if count, err := db.WebhookOutboxCount(context.Background()); err != nil || count != 0 {
		t.Fatalf("outbox count after exhaustion = %d, %v", count, err)
	}
}
