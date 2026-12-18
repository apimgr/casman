package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casman/src/config"
)

type webhookHTTPClientFunc func(*http.Request) (*http.Response, error)

func (f webhookHTTPClientFunc) Do(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestNewWebhookIDIsUUIDv7(t *testing.T) {
	id, err := NewWebhookID()
	if err != nil {
		t.Fatal(err)
	}
	if !isUUIDv7(id) {
		t.Fatalf("generated delivery ID is not UUID v7: %q", id)
	}
}

func TestResolveWebhookTargetsUsesPerTransportRoleFallback(t *testing.T) {
	contacts := config.ContactConfig{
		Security: config.ContactRoleConfig{Webhooks: map[string]string{"telegram": "https://security.example/hook", "telegram_secret": "security-secret"}},
		General: config.ContactRoleConfig{Webhooks: map[string]string{
			"generic": "https://general.example", "generic_secret": "general-secret",
			"gotify": "https://gotify.example", "gotify_secret": "gotify-secret",
		}},
		Admin: config.ContactRoleConfig{Webhooks: map[string]string{"telegram": "https://admin.example/tg", "telegram_secret": "admin-secret", "slack": "https://admin.example/slack", "slack_secret": "admin-slack-secret"}},
	}
	targets := ResolveWebhookTargets(contacts, "security")
	if len(targets) != 2 || targets[0].Transport != "slack" || targets[1].Transport != "telegram" {
		t.Fatalf("security transport resolution = %+v", targets)
	}
	if targets[0].URL != "https://admin.example/slack" || targets[0].Secret != "admin-slack-secret" || targets[0].Role != "security" {
		t.Fatalf("admin fallback target = %+v", targets[0])
	}
	if targets[1].URL != "https://security.example/hook" || targets[1].Secret != "security-secret" {
		t.Fatalf("security target did not override admin fallback: %+v", targets[1])
	}
	privacyTargets := ResolveWebhookTargets(contacts, "privacy")
	if len(privacyTargets) != 3 || privacyTargets[0].Transport != "generic" || privacyTargets[0].URL != "https://general.example" {
		t.Fatalf("privacy did not use the general webhook role: %+v", privacyTargets)
	}
}

func TestNewWebhookRequestSignsExactAdapterBodyAndRefreshesAttemptTime(t *testing.T) {
	event := WebhookEvent{
		Role: "admin", Event: "backup.failed", Subject: "Backup failed", Body: "Check the backup job.",
		Severity: "critical", Timestamp: time.Date(2026, 1, 15, 10, 30, 0, 0, time.FixedZone("test", 3600)),
		ProjectName: "casman", ProjectVersion: "1.2.3", AppURL: "https://example.test",
	}
	target := WebhookTarget{Role: "admin", Transport: "discord", URL: "https://discord.example/webhook", Secret: "webhook-secret"}
	attempt := time.Date(2026, 1, 15, 10, 45, 0, 0, time.UTC)
	request, err := NewWebhookRequest(event, target, "019bb4c0-7c00-7000-8000-000000000001", "", "", attempt)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(request.Body)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, []byte(target.Secret))
	_, _ = mac.Write(body)
	wantSignature := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if got := request.Header.Get("X-Webhook-Signature"); got != wantSignature {
		t.Fatalf("signature = %q, want %q", got, wantSignature)
	}
	if request.Header.Get("X-Webhook-Timestamp") != "1768473900" {
		t.Fatalf("attempt timestamp = %q", request.Header.Get("X-Webhook-Timestamp"))
	}
	if request.Header.Get("X-Webhook-ID") != "019bb4c0-7c00-7000-8000-000000000001" || request.Header.Get("X-Webhook-Event") != event.Event {
		t.Fatalf("delivery headers = %v", request.Header)
	}
	if request.Header.Get("User-Agent") != "casman/1.2.3 (+https://example.test)" {
		t.Fatalf("user agent = %q", request.Header.Get("User-Agent"))
	}
	if !strings.Contains(string(body), `"content":"Backup failed`) {
		t.Fatalf("discord body = %s", body)
	}
}

func TestWebhookProviderWireFormats(t *testing.T) {
	event := WebhookEvent{Role: "security", Event: "security.report_received", Subject: "Report received", Body: "Tracking ID: sec_123", Severity: "warning", Timestamp: time.Date(2026, 1, 15, 10, 30, 0, 0, time.UTC), ProjectName: "casman"}
	cases := []struct {
		name, targetURL, contentType, want string
	}{
		{"telegram", "https://telegram.example/bot/sendMessage?chat_id=1", "", "text=Report+received"},
		{"slack", "https://slack.example/hook", "application/json", `"text":"Report received`},
		{"generic", "https://hooks.example/notify", "application/json", `"timestamp":"2026-01-15T10:30:00Z"`},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			target := WebhookTarget{Role: event.Role, Transport: test.name, URL: test.targetURL, Secret: "secret"}
			request, err := NewWebhookRequest(event, target, "019bb4c0-7c00-7000-8000-000000000001", "2.0.0", "https://app.example", time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if request.Method != http.MethodPost || request.Header.Get("Content-Type") != test.contentType {
				t.Fatalf("method/content type = %s/%q", request.Method, request.Header.Get("Content-Type"))
			}
			body, err := io.ReadAll(request.Body)
			if err != nil {
				t.Fatal(err)
			}
			if test.name == "telegram" {
				if request.URL.Query().Get("chat_id") != "1" || !strings.Contains(request.URL.Query().Get("text"), "Tracking ID: sec_123") || len(body) != 0 {
					t.Fatalf("telegram request = %s?%s body=%q", request.URL.Path, request.URL.RawQuery, body)
				}
				return
			}
			if !strings.Contains(string(body), test.want) {
				t.Fatalf("%s body %q missing %q", test.name, body, test.want)
			}
		})
	}
}

func TestSendWebhookReportsStatusWithoutLeakingResponseBodyOrURL(t *testing.T) {
	event := WebhookEvent{Role: "admin", Event: "backup.failed", Subject: "Backup failed", Body: "Safe summary", Severity: "critical", Timestamp: time.Now(), ProjectName: "casman"}
	target := WebhookTarget{Role: "admin", Transport: "generic", URL: "https://hooks.example/private-token", Secret: "secret"}
	err := SendWebhookWithClient(context.Background(), webhookHTTPClientFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodPost {
			t.Fatalf("method = %q", request.Method)
		}
		return &http.Response{StatusCode: http.StatusBadGateway, Body: io.NopCloser(strings.NewReader("response contains private-token")), Header: make(http.Header)}, nil
	}), event, target, "019bb4c0-7c00-7000-8000-000000000001", "1.0.0", "https://app.example", time.Now())
	if err == nil || !strings.Contains(err.Error(), "502") || strings.Contains(err.Error(), "private-token") || strings.Contains(err.Error(), target.URL) {
		t.Fatalf("delivery error = %v", err)
	}
}

func TestNewWebhookRequestRejectsUnsafeTargets(t *testing.T) {
	event := WebhookEvent{Role: "admin", Event: "backup.failed", Severity: "info", Timestamp: time.Now()}
	for _, raw := range []string{"http://hooks.example/path", "https://user:pass@hooks.example/path", "https://hooks.example/path#fragment"} { // trufflehog:ignore
		target := WebhookTarget{Role: "admin", Transport: "generic", URL: raw, Secret: "secret"}
		if _, err := NewWebhookRequest(event, target, "019bb4c0-7c00-7000-8000-000000000001", "1.0.0", "https://app.example", time.Now()); err == nil {
			t.Errorf("target %q accepted", raw)
		}
	}
	target := WebhookTarget{Role: "admin", Transport: "generic", URL: "https://hooks.example/path", Secret: "secret"}
	if _, err := NewWebhookRequest(event, target, "not-a-uuid", "1.0.0", "https://app.example", time.Now()); err == nil {
		t.Fatal("invalid delivery ID was accepted")
	}
}
