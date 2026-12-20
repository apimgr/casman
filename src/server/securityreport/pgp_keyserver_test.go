package securityreport

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

func TestPublishKeyPersistsTransientRetryAcrossRestarts(t *testing.T) {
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
	restartCalls := 0
	restartClient := &http.Client{Transport: keyserverRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		restartCalls++
		if request.Method != http.MethodPost || request.URL.String() != "https://"+host+"/pks/add" {
			t.Fatalf("HKP retry request = %s %s", request.Method, request.URL)
		}
		return keyserverResponse(http.StatusOK, "OK"), nil
	})}
	if err := publishKey(configDir, []string{host}, armored, fingerprint, retryAt, restartClient); err != nil {
		t.Fatalf("publish after retry time: %v", err)
	}
	if restartCalls != 1 {
		t.Fatalf("requests after restart = %d, want 1", restartCalls)
	}
	state = readState()[host]
	if state.Attempts != 2 || state.NextAttempt != "" || state.PublishedAt != retryAt.Format(time.RFC3339) || state.LastError != "" {
		t.Fatalf("successful retry state = %+v", state)
	}
	if err := publishKey(configDir, []string{host}, armored, fingerprint, retryAt.Add(time.Hour), client); err != nil {
		t.Fatalf("skip published key: %v", err)
	}
	if calls != 1 || restartCalls != 1 {
		t.Fatalf("published key was submitted again: initial=%d retry=%d", calls, restartCalls)
	}
}

func TestReadPublishedKeyserversFiltersByFingerprintAndSorts(t *testing.T) {
	configDir := t.TempDir()
	fingerprint := "0123456789ABCDEF0123456789ABCDEF01234567"
	firstTime := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	secondTime := firstTime.Add(time.Minute)
	if err := writeKeyserverState(filepath.Join(configDir, "security", "keyservers.state"), map[string]keyserverStatus{
		"z.example.test":     {Fingerprint: fingerprint, PublishedAt: secondTime.Format(time.RFC3339)},
		"a.example.test":     {Fingerprint: fingerprint, PublishedAt: firstTime.Format(time.RFC3339)},
		"old.example.test":   {Fingerprint: "OLD-FINGERPRINT", PublishedAt: firstTime.Format(time.RFC3339)},
		"retry.example.test": {Fingerprint: fingerprint, Attempts: 1, NextAttempt: secondTime.Format(time.RFC3339)},
	}); err != nil {
		t.Fatal(err)
	}
	entries, err := ReadPublishedKeyservers(configDir, fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Host != "a.example.test" || !entries[0].PublishedAt.Equal(firstTime) || entries[1].Host != "z.example.test" || !entries[1].PublishedAt.Equal(secondTime) {
		t.Fatalf("published keyservers = %#v", entries)
	}
}

func TestPublishKeyPersistsAttemptBeforeSubmission(t *testing.T) {
	configDir := t.TempDir()
	host := "keyserver.example.test"
	fingerprint := "0123456789ABCDEF0123456789ABCDEF01234567"
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	statePath := filepath.Join(configDir, "security", "keyservers.state")
	calls := 0
	client := &http.Client{Transport: keyserverRoundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		data, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatalf("read reserved attempt before response: %v", err)
		}
		state := map[string]keyserverStatus{}
		if err := json.Unmarshal(data, &state); err != nil {
			t.Fatalf("decode reserved attempt before response: %v", err)
		}
		entry := state[host]
		if entry.Attempts != 1 || entry.NextAttempt != now.Add(time.Minute).Format(time.RFC3339) || entry.Terminal {
			t.Fatalf("attempt reservation before response = %+v", entry)
		}
		return keyserverResponse(http.StatusServiceUnavailable, ""), nil
	})}
	if err := publishKey(configDir, []string{host}, []byte("key"), fingerprint, now, client); err == nil {
		t.Fatal("transient failure was accepted")
	}
	if calls != 1 {
		t.Fatalf("submission calls = %d, want 1", calls)
	}
}

func TestPublishKeySerializesConcurrentPublishers(t *testing.T) {
	configDir := t.TempDir()
	host := "keyserver.example.test"
	fingerprint := "0123456789ABCDEF0123456789ABCDEF01234567"
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if err := writeKeyserverState(filepath.Join(configDir, "security", "keyservers.state"), map[string]keyserverStatus{
		host: {Fingerprint: fingerprint, Attempts: 7, NextAttempt: now.Format(time.RFC3339)},
	}); err != nil {
		t.Fatalf("seed due retry state: %v", err)
	}

	firstRequest := make(chan struct{})
	releaseFirst := make(chan struct{})
	var releaseOnce sync.Once
	unblockFirst := func() { releaseOnce.Do(func() { close(releaseFirst) }) }
	defer unblockFirst()
	var calls atomic.Int32
	client := &http.Client{Transport: keyserverRoundTripFunc(func(*http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			close(firstRequest)
			<-releaseFirst
		}
		return keyserverResponse(http.StatusServiceUnavailable, ""), nil
	})}

	firstDone := make(chan error, 1)
	go func() {
		firstDone <- publishKey(configDir, []string{host}, []byte("key"), fingerprint, now, client)
	}()
	select {
	case <-firstRequest:
	case <-time.After(2 * time.Second):
		t.Fatal("first publisher did not reach the keyserver")
	}

	secondStarted := make(chan struct{})
	secondDone := make(chan error, 1)
	go func() {
		close(secondStarted)
		secondDone <- publishKey(configDir, []string{host}, []byte("key"), fingerprint, now, client)
	}()
	select {
	case <-secondStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("second publisher did not start")
	}
	select {
	case err := <-secondDone:
		unblockFirst()
		select {
		case firstErr := <-firstDone:
			if firstErr == nil {
				t.Fatal("first transient failure was accepted")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("first publisher did not finish after releasing the keyserver")
		}
		t.Fatalf("second publisher completed while the first attempt was in flight: %v", err)
	case <-time.After(250 * time.Millisecond):
	}

	unblockFirst()
	if err := <-firstDone; err == nil {
		t.Fatal("first transient failure was accepted")
	}
	if err := <-secondDone; err != nil {
		t.Fatalf("second publisher did not skip the exhausted attempt: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("concurrent publisher requests = %d, want 1", got)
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
	if state[host].Attempts != 1 || state[host].NextAttempt != "" || state[host].LastError != "keyserver returned HTTP 400" || !state[host].Terminal {
		t.Fatalf("permanent failure state = %+v", state[host])
	}
	if err := publishKey(configDir, []string{host}, []byte("key"), "fingerprint", now.Add(time.Hour), client); err != nil {
		t.Fatalf("skip permanent failure: %v", err)
	}
	if calls != 1 {
		t.Fatalf("permanent failure was retried: %d requests", calls)
	}
}

func TestPublishKeyClassifiesTransientAndPermanentFailures(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		network   bool
		transient bool
	}{
		{name: "network error", network: true, transient: true},
		{name: "rate limited", status: http.StatusTooManyRequests, transient: true},
		{name: "server error", status: http.StatusBadGateway, transient: true},
		{name: "bad request", status: http.StatusBadRequest},
		{name: "unauthorized", status: http.StatusUnauthorized},
		{name: "forbidden", status: http.StatusForbidden},
		{name: "not found", status: http.StatusNotFound},
		{name: "gone", status: http.StatusGone},
		{name: "unprocessable", status: http.StatusUnprocessableEntity},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			configDir := t.TempDir()
			host := "keyserver.example.test"
			calls := 0
			client := &http.Client{Transport: keyserverRoundTripFunc(func(*http.Request) (*http.Response, error) {
				calls++
				if test.network {
					return nil, errors.New("connection refused")
				}
				return keyserverResponse(test.status, "rejected"), nil
			})}
			now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
			if err := publishKey(configDir, []string{host}, []byte("key"), "fingerprint", now, client); err == nil {
				t.Fatal("failed submission was accepted")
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
			if test.transient {
				if entry.Attempts != 1 || entry.NextAttempt != now.Add(time.Minute).Format(time.RFC3339) {
					t.Fatalf("transient retry state = %+v", entry)
				}
				if err := publishKey(configDir, []string{host}, []byte("key"), "fingerprint", now.Add(time.Minute), client); err == nil {
					t.Fatal("due transient failure was accepted")
				}
				if calls != 2 {
					t.Fatalf("transient failure attempts = %d, want 2", calls)
				}
				return
			}
			if entry.Attempts != 1 || entry.NextAttempt != "" || !entry.Terminal {
				t.Fatalf("permanent failure state = %+v", entry)
			}
			if err := publishKey(configDir, []string{host}, []byte("key"), "fingerprint", now.Add(time.Hour), client); err != nil {
				t.Fatalf("skip permanent failure: %v", err)
			}
			if calls != 1 {
				t.Fatalf("permanent failure attempts = %d, want 1", calls)
			}
		})
	}
}

func TestPublishKeyDoublesRetryDelay(t *testing.T) {
	configDir := t.TempDir()
	host := "keyserver.example.test"
	client := &http.Client{Transport: keyserverRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return keyserverResponse(http.StatusServiceUnavailable, ""), nil
	})}
	start := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	var elapsed time.Duration
	for attempt := 0; attempt < 8; attempt++ {
		now := start.Add(elapsed)
		if err := publishKey(configDir, []string{host}, []byte("key"), "fingerprint", now, client); err == nil {
			t.Fatalf("transient failure %d was accepted", attempt+1)
		}

		data, err := os.ReadFile(filepath.Join(configDir, "security", "keyservers.state"))
		if err != nil {
			t.Fatalf("read retry state after attempt %d: %v", attempt+1, err)
		}
		state := map[string]keyserverStatus{}
		if err := json.Unmarshal(data, &state); err != nil {
			t.Fatalf("decode retry state after attempt %d: %v", attempt+1, err)
		}
		entry := state[host]
		if entry.Attempts != attempt+1 {
			t.Fatalf("attempt count after failure %d = %d", attempt+1, entry.Attempts)
		}
		if attempt == 7 {
			if entry.NextAttempt != "" {
				t.Fatalf("eighth failure scheduled another attempt: %+v", entry)
			}
			break
		}
		delay := time.Minute * time.Duration(1<<uint(attempt))
		wantNext := now.Add(delay).Format(time.RFC3339)
		if entry.NextAttempt != wantNext {
			t.Fatalf("next attempt after failure %d = %q, want %q", attempt+1, entry.NextAttempt, wantNext)
		}
		elapsed += delay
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
