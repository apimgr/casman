package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/store"
)

func TestInternalEventQueuesWebhookWithoutSMTPAndExcludesDetails(t *testing.T) {
	db, err := store.New(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	notifier := NewWithEventPolicy(nil, "Casman", nil, func(string) bool { return false })
	notifier.SetIdentityResolver(func() (string, string) { return "app.example", "https://app.example" })
	notifier.SetWebhookOutbox(db, config.ProjectName, "1.2.3", func(role string) []WebhookTarget {
		if role != "admin" {
			return nil
		}
		return []WebhookTarget{{Role: role, Transport: "generic", URL: "https://hooks.example/private", Secret: "private-signing-secret"}}
	})
	notifier.BackupFailed("path=/private/backup.enc password=never-send-this")
	if count, err := db.WebhookOutboxCount(context.Background()); err != nil || count != 1 {
		t.Fatalf("queued notification count = %d, %v", count, err)
	}
	entries, err := db.ClaimWebhookOutbox(context.Background(), time.Now().UTC(), time.Minute, 1)
	if err != nil || len(entries) != 1 {
		t.Fatalf("claim notification = %+v, %v", entries, err)
	}
	var event WebhookEvent
	if err := json.Unmarshal(entries[0].Payload, &event); err != nil {
		t.Fatal(err)
	}
	if event.Role != "admin" || event.Event != "backup.failed" || event.ProjectVersion != "1.2.3" || event.AppURL != "https://app.example" {
		t.Fatalf("queued webhook event = %+v", event)
	}
	for _, forbidden := range []string{"/private/backup.enc", "never-send-this", "private-signing-secret", "hooks.example"} {
		if strings.Contains(string(entries[0].Payload), forbidden) {
			t.Errorf("webhook event leaked %q: %s", forbidden, entries[0].Payload)
		}
	}
}

func TestWebhookOutboxWorkerSendsAndRemovesSuccessfulDelivery(t *testing.T) {
	db, err := store.New(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	target := WebhookTarget{Role: "admin", Transport: "generic", URL: "https://hooks.example/private", Secret: "signing-secret"}
	event := WebhookEvent{Role: "admin", Event: "backup.failed", Subject: "Backup failed", Body: "Safe summary", Severity: "critical", Timestamp: time.Now().UTC(), ProjectName: config.ProjectName}
	entries, err := BuildWebhookOutboxEntries(event, []WebhookTarget{target})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.QueueWebhookOutboxBatch(context.Background(), entries); err != nil {
		t.Fatal(err)
	}
	worker := NewWebhookOutboxWorker(db, config.ProjectName, func(string) []WebhookTarget { return []WebhookTarget{target} }, func() (string, string) {
		return "1.2.3", "https://app.example"
	})
	worker.client = webhookHTTPClientFunc(func(request *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		mac := hmac.New(sha256.New, []byte(target.Secret))
		_, _ = mac.Write(body)
		if got, want := request.Header.Get("X-Webhook-Signature"), "sha256="+hex.EncodeToString(mac.Sum(nil)); got != want {
			t.Errorf("signature = %q, want %q", got, want)
		}
		if request.Header.Get("X-Webhook-ID") != entries[0].ID {
			t.Errorf("delivery ID = %q, want stable ID %q", request.Header.Get("X-Webhook-ID"), entries[0].ID)
		}
		return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
	})
	if err := worker.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if count, err := db.WebhookOutboxCount(context.Background()); err != nil || count != 0 {
		t.Fatalf("outbox count after successful delivery = %d, %v", count, err)
	}
}

func TestWebhookOutboxWorkerRetriesAfterDatabaseRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "server.db")
	db, err := store.New(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	target := WebhookTarget{Role: "admin", Transport: "generic", URL: "https://hooks.example/private", Secret: "signing-secret"}
	event := WebhookEvent{Role: "admin", Event: "backup.failed", Subject: "Backup failed", Body: "Safe summary", Severity: "critical", Timestamp: time.Now().UTC(), ProjectName: config.ProjectName}
	entries, err := BuildWebhookOutboxEntries(event, []WebhookTarget{target})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.QueueWebhookOutboxBatch(context.Background(), entries); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	firstWorker := NewWebhookOutboxWorker(db, config.ProjectName, func(string) []WebhookTarget { return []WebhookTarget{target} }, nil)
	firstWorker.clock = func() time.Time { return now }
	firstWorker.client = webhookHTTPClientFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("discarded")), Header: make(http.Header)}, nil
	})
	if err := firstWorker.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if count, err := db.WebhookOutboxCount(context.Background()); err != nil || count != 1 {
		t.Fatalf("outbox count after failed delivery = %d, %v", count, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = store.New(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	secondWorker := NewWebhookOutboxWorker(db, config.ProjectName, func(string) []WebhookTarget { return []WebhookTarget{target} }, nil)
	secondWorker.clock = func() time.Time { return now.Add(time.Minute) }
	deliveries := 0
	secondWorker.client = webhookHTTPClientFunc(func(request *http.Request) (*http.Response, error) {
		deliveries++
		if request.Header.Get("X-Webhook-ID") != entries[0].ID {
			t.Errorf("retry delivery ID = %q, want %q", request.Header.Get("X-Webhook-ID"), entries[0].ID)
		}
		return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
	})
	if err := secondWorker.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if deliveries != 1 {
		t.Fatalf("recovered delivery attempts = %d, want 1", deliveries)
	}
	if count, err := db.WebhookOutboxCount(context.Background()); err != nil || count != 0 {
		t.Fatalf("outbox count after recovered delivery = %d, %v", count, err)
	}
}
