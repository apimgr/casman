package securityreport

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type keyserverRoundTripFunc func(*http.Request) (*http.Response, error)

func (roundTrip keyserverRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

func keyserverResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestPublishKeyPersistsTransientRetryAcrossInvocations(t *testing.T) {
	configDir := t.TempDir()
	host := "keyserver.example.test"
	fingerprint := "0123456789ABCDEF0123456789ABCDEF01234567"
	armored := []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\nkey-data\n-----END PGP PUBLIC KEY BLOCK-----")
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	calls := 0
	client := &http.Client{Transport: keyserverRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		if request.Method != http.MethodPost || request.URL.String() != "https://"+host+"/pks/add" {
			t.Fatalf("HKP request = %s %s", request.Method, request.URL)
		}
		if request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Fatalf("HKP Content-Type = %q", request.Header.Get("Content-Type"))
		}
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatalf("read HKP request body: %v", err)
		}
		values, err := url.ParseQuery(string(body))
		if err != nil || values.Get("keytext") != string(armored) {
			t.Fatalf("HKP keytext = %q, err=%v", values.Get("keytext"), err)
		}
		if calls == 1 {
			return keyserverResponse(http.StatusServiceUnavailable, ""), nil
		}
		return keyserverResponse(http.StatusOK, "OK"), nil
	})}

	if err := publishKey(configDir, []string{host}, armored, fingerprint, now, client); err == nil {
		t.Fatal("transient keyserver failure was accepted")
	}
	statePath := filepath.Join(configDir, "security", "keyservers.state")
	readState := func() map[string]keyserverStatus {
		t.Helper()
		data, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatalf("read retry state: %v", err)
		}
		state := map[string]keyserverStatus{}
		if err := json.Unmarshal(data, &state); err != nil {
			t.Fatalf("decode retry state: %v", err)
		}
		return state
	}
	state := readState()[host]
	if state.Attempts != 1 || state.NextAttempt != now.Add(time.Minute).Format(time.RFC3339) || state.PublishedAt != "" {
		t.Fatalf("transient retry state = %+v", state)
	}
	if err := publishKey(configDir, []string{host}, armored, fingerprint, now.Add(30*time.Second), client); err != nil {
		t.Fatalf("skip not-yet-due retry: %v", err)
	}
	if calls != 1 {
		t.Fatalf("requests before retry time = %d, want 1", calls)
	}
	retryAt := now.Add(time.Minute)
	if err := publishKey(configDir, []string{host}, armored, fingerprint, retryAt, client); err != nil {
		t.Fatalf("publish after retry time: %v", err)
	}
	if calls != 2 {
		t.Fatalf("requests after retry = %d, want 2", calls)
	}
	state = readState()[host]
	if state.Attempts != 1 || state.NextAttempt != "" || state.PublishedAt != retryAt.Format(time.RFC3339) || state.LastError != "" {
		t.Fatalf("successful retry state = %+v", state)
	}
	if err := publishKey(configDir, []string{host}, armored, fingerprint, retryAt.Add(time.Hour), client); err != nil {
		t.Fatalf("skip published key: %v", err)
	}
	if calls != 2 {
		t.Fatalf("published key was submitted again: %d requests", calls)
	}
}

func TestPublishKeyDoesNotRetryPermanentClientErrors(t *testing.T) {
	configDir := t.TempDir()
	host := "keyserver.example.test"
	calls := 0
	client := &http.Client{Transport: keyserverRoundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return keyserverResponse(http.StatusBadRequest, "invalid key"), nil
	})}
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if err := publishKey(configDir, []string{host}, []byte("key"), "fingerprint", now, client); err == nil {
		t.Fatal("permanent keyserver rejection was accepted")
	}
	data, err := os.ReadFile(filepath.Join(configDir, "security", "keyservers.state"))
	if err != nil {
		t.Fatalf("read permanent failure state: %v", err)
	}
	state := map[string]keyserverStatus{}
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("decode permanent failure state: %v", err)
	}
	if state[host].Attempts != 8 || state[host].NextAttempt != "" || state[host].LastError != "keyserver returned HTTP 400" {
		t.Fatalf("permanent failure state = %+v", state[host])
	}
	if err := publishKey(configDir, []string{host}, []byte("key"), "fingerprint", now.Add(time.Hour), client); err != nil {
		t.Fatalf("skip permanent failure: %v", err)
	}
	if calls != 1 {
		t.Fatalf("permanent failure was retried: %d requests", calls)
	}
}

func TestPublishKeyStopsAfterEightTransientAttemptsAndResetsForNewKey(t *testing.T) {
	configDir := t.TempDir()
	host := "keyserver.example.test"
	fingerprint := "0123456789ABCDEF0123456789ABCDEF01234567"
	calls := 0
	client := &http.Client{Transport: keyserverRoundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return keyserverResponse(http.StatusServiceUnavailable, ""), nil
	})}
	start := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	for attempt := 0; attempt < 8; attempt++ {
		now := start.Add(time.Duration(attempt) * 7 * time.Hour)
		if err := publishKey(configDir, []string{host}, []byte("key"), fingerprint, now, client); err == nil {
			t.Fatalf("transient failure %d was accepted", attempt+1)
		}
	}
	if calls != 8 {
		t.Fatalf("transient attempts = %d, want 8", calls)
	}
	if err := publishKey(configDir, []string{host}, []byte("key"), fingerprint, start.Add(60*time.Hour), client); err != nil {
		t.Fatalf("exhausted retry state: %v", err)
	}
	if calls != 8 {
		t.Fatalf("exhausted key retried: requests = %d", calls)
	}
	newFingerprint := "1123456789ABCDEF0123456789ABCDEF01234567"
	if err := publishKey(configDir, []string{host}, []byte("new-key"), newFingerprint, start.Add(61*time.Hour), client); err == nil {
		t.Fatal("new key transient failure was accepted")
	}
	if calls != 9 {
		t.Fatalf("new fingerprint did not start a fresh retry sequence: requests = %d", calls)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "security", "keyservers.state"))
	if err != nil {
		t.Fatalf("read retry state: %v", err)
	}
	state := map[string]keyserverStatus{}
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("decode retry state: %v", err)
	}
	entry := state[host]
	if entry.Fingerprint != newFingerprint || entry.Attempts != 1 || entry.NextAttempt == "" {
		t.Fatalf("new fingerprint retry state = %+v", entry)
	}
}

func TestPublishKeyValidatesOpenPGPOrgConfirmation(t *testing.T) {
	fingerprint := "0123456789ABCDEF0123456789ABCDEF01234567"
	var received string
	client := &http.Client{Transport: keyserverRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodPost || request.URL.String() != "https://keys.openpgp.org/vks/v1/upload" {
			t.Fatalf("VKS request = %s %s", request.Method, request.URL)
		}
		if request.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("VKS Content-Type = %q", request.Header.Get("Content-Type"))
		}
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatalf("read VKS request body: %v", err)
		}
		var payload map[string]string
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("decode VKS request body: %v", err)
		}
		received = payload["keytext"]
		return keyserverResponse(http.StatusOK, `{"key_fpr":"`+fingerprint+`","status":"uploaded"}`), nil
	})}
	armored := []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\nkey-data\n-----END PGP PUBLIC KEY BLOCK-----")
	if err := publishKey(t.TempDir(), []string{"keys.openpgp.org"}, armored, fingerprint, time.Now().UTC(), client); err != nil {
		t.Fatalf("publish to VKS: %v", err)
	}
	if received != string(armored) {
		t.Fatalf("VKS keytext = %q", received)
	}
}
