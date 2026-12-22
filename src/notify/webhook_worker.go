package notify

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/store"
)

const webhookBatchSize = 25

// WebhookQueueWriter atomically persists all targets for one event.
type WebhookQueueWriter interface {
	QueueWebhookOutboxBatch(context.Context, []store.WebhookOutboxEntry) error
}

// WebhookTargets resolves the active target set for an event role.
type WebhookTargets func(string) []WebhookTarget

// WebhookIdentity resolves the current project version and application URL.
type WebhookIdentity func() (string, string)

// SetWebhookOutbox enables signed webhook delivery for internal admin events.
func (n *Notifier) SetWebhookOutbox(queue WebhookQueueWriter, projectName, version string, targets WebhookTargets) {
	if n == nil {
		return
	}
	n.webhookQueue = queue
	n.webhookTargets = targets
	n.webhookProject = projectName
	n.webhookVersion = version
}

func (n *Notifier) queueAdminWebhook(name string) {
	if n.webhookQueue == nil || n.webhookTargets == nil {
		return
	}
	targets := n.webhookTargets("admin")
	if len(targets) == 0 {
		return
	}
	appURL := ""
	if n.identity != nil {
		_, appURL = n.identity()
	}
	language := n.outputLanguage()
	subjectKey := "email." + name + "_subject"
	subject := ""
	if i18n.HasTranslation(language, subjectKey) {
		subject = i18n.TranslateFormat(language, subjectKey, map[string]string{"app_name": n.appName})
	} else {
		subject = i18n.TranslateFormat(language, "email.webhook_summary_subject", map[string]string{"app_name": n.appName})
	}
	eventName := strings.ReplaceAll(name, "_", ".")
	event := WebhookEvent{
		Role: "admin", Event: eventName, Subject: subject,
		Body:     i18n.Translate(language, "email.webhook_summary_body"),
		Severity: notificationWebhookSeverity(name), Timestamp: time.Now().UTC().Truncate(time.Second),
		ProjectName: n.webhookProject, ProjectVersion: n.webhookVersion, AppURL: appURL,
	}
	entries, err := BuildWebhookOutboxEntries(event, targets)
	if err == nil {
		err = n.webhookQueue.QueueWebhookOutboxBatch(context.Background(), entries)
	}
	if err == nil {
		return
	}
	n.webhookMu.Lock()
	now := time.Now().UTC()
	if !n.lastWebhookQueueError.IsZero() && now.Sub(n.lastWebhookQueueError) < time.Minute {
		n.webhookMu.Unlock()
		return
	}
	n.lastWebhookQueueError = now
	n.webhookMu.Unlock()
	log.Printf("notify.webhook_queue_failed role=admin")
}

func notificationWebhookSeverity(name string) string {
	switch name {
	case "backup_failed", "database_error", "scheduler_error", "security_alert", "ssl_renewal_failed", "update_failed":
		return "critical"
	case "disk_low", "ssl_expiring":
		return "warning"
	default:
		return "info"
	}
}

// WebhookOutboxWorker claims, dispatches, retries, and drops durable webhook
// deliveries without logging endpoint URLs, payloads, or response bodies.
type WebhookOutboxWorker struct {
	db        *store.DB
	targets   WebhookTargets
	identity  WebhookIdentity
	project   string
	client    WebhookHTTPClient
	clock     func() time.Time
	mu        sync.Mutex
	lastError map[string]time.Time
}

// NewWebhookOutboxWorker creates a bounded durable delivery worker.
func NewWebhookOutboxWorker(db *store.DB, project string, targets WebhookTargets, identity WebhookIdentity) *WebhookOutboxWorker {
	return NewWebhookOutboxWorkerWithClient(db, project, targets, identity, nil)
}

// NewWebhookOutboxWorkerWithClient creates a durable delivery worker with an
// injected HTTP client for controlled transports and integration tests.
func NewWebhookOutboxWorkerWithClient(db *store.DB, project string, targets WebhookTargets, identity WebhookIdentity, client WebhookHTTPClient) *WebhookOutboxWorker {
	if client == nil {
		client = &http.Client{
			Timeout: webhookTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &WebhookOutboxWorker{db: db, project: project, targets: targets, identity: identity, client: client, clock: time.Now, lastError: make(map[string]time.Time)}
}

// Run processes one due batch. Transient network failures are recorded for
// retry and do not make the scheduler task itself fail.
func (w *WebhookOutboxWorker) Run(ctx context.Context) error {
	if w == nil || w.db == nil || w.targets == nil {
		return nil
	}
	now := w.clock().UTC()
	entries, err := w.db.ClaimWebhookOutbox(ctx, now, 30*time.Second, webhookBatchSize)
	if err != nil {
		return err
	}
	var firstErr error
	for _, entry := range entries {
		if err := w.deliver(ctx, entry, now); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (w *WebhookOutboxWorker) deliver(ctx context.Context, entry store.WebhookOutboxEntry, now time.Time) error {
	var event WebhookEvent
	if err := json.Unmarshal(entry.Payload, &event); err != nil {
		return w.fail(ctx, entry, now, errors.New("stored webhook event is invalid"))
	}
	if event.ProjectName == "" {
		event.ProjectName = w.project
	}
	var target *WebhookTarget
	for _, candidate := range w.targets(entry.Role) {
		if candidate.Transport == entry.Transport {
			copy := candidate
			target = &copy
			break
		}
	}
	if target == nil {
		return w.fail(ctx, entry, now, errors.New("webhook target is no longer configured"))
	}
	version, appURL := "", ""
	if w.identity != nil {
		version, appURL = w.identity()
	}
	if err := SendWebhookWithClient(ctx, w.client, event, *target, entry.ID, version, appURL, w.clock().UTC()); err != nil {
		return w.fail(ctx, entry, now, err)
	}
	_, err := w.db.CompleteWebhookOutboxAttempt(ctx, entry, true, now)
	return err
}

func (w *WebhookOutboxWorker) fail(ctx context.Context, entry store.WebhookOutboxEntry, now time.Time, deliveryErr error) error {
	dropped, err := w.db.CompleteWebhookOutboxAttempt(ctx, entry, false, now)
	if err != nil {
		return err
	}
	w.logFailure(entry.Role, entry.Transport, deliveryErr, dropped, now)
	return nil
}

func (w *WebhookOutboxWorker) logFailure(role, transport string, deliveryErr error, dropped bool, now time.Time) {
	key := strings.TrimSpace(role) + "." + strings.TrimSpace(transport)
	w.mu.Lock()
	last := w.lastError[key]
	if !last.IsZero() && now.Sub(last) < time.Minute {
		w.mu.Unlock()
		return
	}
	w.lastError[key] = now
	w.mu.Unlock()
	status := 0
	var responseErr *WebhookDeliveryError
	if errors.As(deliveryErr, &responseErr) {
		status = responseErr.StatusCode
	} else if errors.Is(deliveryErr, context.Canceled) || errors.Is(deliveryErr, context.DeadlineExceeded) {
		status = http.StatusRequestTimeout
	}
	log.Printf("notify.webhook_failed role=%s transport=%s status=%d dropped=%t", role, transport, status, dropped)
}
