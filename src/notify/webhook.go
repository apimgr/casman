package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/casapps/casman/src/config"
	"github.com/casapps/casman/src/server/store"
)

const webhookTimeout = 10 * time.Second

// NewWebhookID returns a time-ordered UUID v7 suitable for retry idempotency.
func NewWebhookID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate webhook delivery ID: %w", err)
	}
	millis := uint64(time.Now().UTC().UnixMilli())
	raw[0] = byte(millis >> 40)
	raw[1] = byte(millis >> 32)
	raw[2] = byte(millis >> 24)
	raw[3] = byte(millis >> 16)
	raw[4] = byte(millis >> 8)
	raw[5] = byte(millis)
	raw[6] = raw[6]&0x0f | 0x70
	raw[8] = raw[8]&0x3f | 0x80
	value := hex.EncodeToString(raw[:])
	return value[:8] + "-" + value[8:12] + "-" + value[12:16] + "-" + value[16:20] + "-" + value[20:], nil
}

// WebhookEvent contains only the operator-approved summary fields sent to a
// webhook. Callers must never populate Body with user content or secrets.
type WebhookEvent struct {
	Role           string    `json:"role"`
	Event          string    `json:"event"`
	Subject        string    `json:"subject"`
	Body           string    `json:"body"`
	Severity       string    `json:"severity"`
	Timestamp      time.Time `json:"timestamp"`
	ProjectName    string    `json:"project_name"`
	ProjectVersion string    `json:"project_version"`
	AppURL         string    `json:"app_url"`
	TrackingID     string    `json:"tracking_id,omitempty"`
}

// WebhookTarget is resolved from the active configuration for every attempt.
type WebhookTarget struct {
	Role      string
	Transport string
	URL       string
	Secret    string
}

// ResolveWebhookTargets applies the PART 12 role fallback chain independently
// for each transport while using the requested role in the delivered event.
func ResolveWebhookTargets(contacts config.ContactConfig, role string) []WebhookTarget {
	var chain []config.ContactRoleConfig
	switch role {
	case "security":
		chain = []config.ContactRoleConfig{contacts.Security, contacts.Admin}
	case "abuse":
		chain = []config.ContactRoleConfig{contacts.Abuse, contacts.General, contacts.Admin}
	case "general", "privacy":
		chain = []config.ContactRoleConfig{contacts.General, contacts.Admin}
	case "admin":
		chain = []config.ContactRoleConfig{contacts.Admin}
	default:
		return nil
	}
	resolved := make(map[string]WebhookTarget)
	for _, roleConfig := range chain {
		for transport, targetURL := range roleConfig.Webhooks {
			if !config.IsBuiltInWebhookTransport(transport) || strings.TrimSpace(targetURL) == "" {
				continue
			}
			if _, exists := resolved[transport]; exists {
				continue
			}
			secret := roleConfig.Webhooks[transport+"_secret"]
			if secret == "" {
				continue
			}
			resolved[transport] = WebhookTarget{Role: role, Transport: transport, URL: targetURL, Secret: secret}
		}
	}
	transports := make([]string, 0, len(resolved))
	for transport := range resolved {
		transports = append(transports, transport)
	}
	sort.Strings(transports)
	targets := make([]WebhookTarget, 0, len(transports))
	for _, transport := range transports {
		targets = append(targets, resolved[transport])
	}
	return targets
}

// BuildWebhookOutboxEntries gives every configured target a stable UUIDv7
// while keeping endpoint URLs and signing secrets out of persistent state.
func BuildWebhookOutboxEntries(event WebhookEvent, targets []WebhookTarget) ([]store.WebhookOutboxEntry, error) {
	entries := make([]store.WebhookOutboxEntry, 0, len(targets))
	for _, target := range targets {
		if target.Role != event.Role {
			return nil, errors.New("webhook target role does not match event")
		}
		id, err := NewWebhookID()
		if err != nil {
			return nil, err
		}
		payload, err := json.Marshal(event)
		if err != nil {
			return nil, errors.New("encode webhook event")
		}
		entries = append(entries, store.WebhookOutboxEntry{
			ID: id, Role: target.Role, Transport: target.Transport, Event: event.Event, Payload: payload,
		})
	}
	return entries, nil
}

// WebhookDeliveryError intentionally omits the target URL and response body,
// both of which may contain credentials or private information.
type WebhookDeliveryError struct {
	StatusCode int
}

func (e *WebhookDeliveryError) Error() string {
	if e == nil || e.StatusCode == 0 {
		return "webhook delivery failed"
	}
	return fmt.Sprintf("webhook delivery returned HTTP %d", e.StatusCode)
}

// NewWebhookRequest builds the exact signed request that a transport adapter
// sends. The delivery ID is stable across retries; attempt time is refreshed.
func NewWebhookRequest(event WebhookEvent, target WebhookTarget, deliveryID, projectVersion, appURL string, attemptTime time.Time) (*http.Request, error) {
	if strings.TrimSpace(target.Role) == "" || strings.TrimSpace(target.Transport) == "" || strings.TrimSpace(target.URL) == "" || target.Secret == "" || !isUUIDv7(deliveryID) {
		return nil, errors.New("webhook delivery configuration is incomplete")
	}
	if event.Timestamp.IsZero() {
		return nil, errors.New("webhook event timestamp is required")
	}
	if event.Severity != "info" && event.Severity != "warning" && event.Severity != "critical" {
		return nil, errors.New("webhook severity is invalid")
	}
	if event.Role != target.Role {
		return nil, errors.New("webhook event role does not match target")
	}
	if attemptTime.IsZero() {
		attemptTime = time.Now().UTC()
	}
	if event.ProjectVersion == "" {
		event.ProjectVersion = projectVersion
	}
	if event.AppURL == "" {
		event.AppURL = appURL
	}
	requestURL, body, contentType, err := webhookWireRequest(event, target)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequest(http.MethodPost, requestURL, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("webhook target URL is invalid")
	}
	mac := hmac.New(sha256.New, []byte(target.Secret))
	_, _ = mac.Write(body)
	request.Header.Set("X-Webhook-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	request.Header.Set("X-Webhook-Timestamp", fmt.Sprint(attemptTime.UTC().Unix()))
	request.Header.Set("X-Webhook-ID", deliveryID)
	request.Header.Set("X-Webhook-Event", event.Event)
	request.Header.Set("User-Agent", event.ProjectName+"/"+event.ProjectVersion+" (+"+event.AppURL+")")
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	return request, nil
}

func isUUIDv7(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' || value[14] != '7' {
		return false
	}
	switch value[19] {
	case '8', '9', 'a', 'b', 'A', 'B':
	default:
		return false
	}
	compact := strings.ReplaceAll(value, "-", "")
	_, err := hex.DecodeString(compact)
	return err == nil
}

// SendWebhook sends one delivery attempt without following redirects, which
// could otherwise forward credentials or signed payloads to another host.
func SendWebhook(ctx context.Context, event WebhookEvent, target WebhookTarget, deliveryID, projectVersion, appURL string, attemptTime time.Time) error {
	client := &http.Client{
		Timeout: webhookTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return SendWebhookWithClient(ctx, client, event, target, deliveryID, projectVersion, appURL, attemptTime)
}

// WebhookHTTPClient is the HTTP capability required by a webhook sender.
type WebhookHTTPClient interface {
	Do(*http.Request) (*http.Response, error)
}

// SendWebhookWithClient sends a delivery using the supplied HTTP client.
func SendWebhookWithClient(ctx context.Context, client WebhookHTTPClient, event WebhookEvent, target WebhookTarget, deliveryID, projectVersion, appURL string, attemptTime time.Time) error {
	request, err := NewWebhookRequest(event, target, deliveryID, projectVersion, appURL, attemptTime)
	if err != nil {
		return err
	}
	request = request.WithContext(ctx)
	response, err := client.Do(request)
	if err != nil {
		return errors.New("webhook delivery request failed")
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	statusCode := response.StatusCode
	if err := response.Body.Close(); err != nil {
		return errors.New("webhook response close failed")
	}
	if statusCode < http.StatusOK || statusCode >= http.StatusMultipleChoices {
		return &WebhookDeliveryError{StatusCode: statusCode}
	}
	return nil
}

func webhookWireRequest(event WebhookEvent, target WebhookTarget) (string, []byte, string, error) {
	parsed, err := url.Parse(strings.TrimSpace(target.URL))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return "", nil, "", errors.New("webhook target must be a credential-free HTTPS URL")
	}
	message := strings.TrimSpace(event.Subject + "\n\n" + event.Body)
	switch strings.ToLower(target.Transport) {
	case "telegram":
		query := parsed.Query()
		if query.Get("chat_id") == "" {
			return "", nil, "", errors.New("telegram webhook requires chat_id")
		}
		query.Set("text", message)
		parsed.RawQuery = query.Encode()
		return parsed.String(), nil, "", nil
	case "discord":
		body, err := json.Marshal(map[string]string{"content": message, "username": event.ProjectName})
		return parsed.String(), body, "application/json", err
	case "slack":
		body, err := json.Marshal(map[string]string{"text": message})
		return parsed.String(), body, "application/json", err
	case "generic":
		payload := map[string]any{
			"role": event.Role, "event": event.Event, "subject": event.Subject, "body": event.Body,
			"severity": event.Severity, "timestamp": event.Timestamp.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z"),
			"project_name": event.ProjectName, "project_version": event.ProjectVersion, "app_url": event.AppURL,
		}
		if event.TrackingID != "" {
			payload["tracking_id"] = event.TrackingID
		}
		body, err := json.Marshal(payload)
		return parsed.String(), body, "application/json", err
	default:
		return "", nil, "", errors.New("webhook transport is not supported")
	}
}
