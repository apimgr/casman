package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casman/src/client/cmd"
)

func TestPersistValidatedTokenFlag(t *testing.T) {
	oldToken := "own_" + strings.Repeat("a", 32)
	newToken := "adm_" + strings.Repeat("b", 32)
	tests := []struct {
		name       string
		stored     string
		statuses   map[string]int
		wantStored string
		wantConfig bool
	}{
		{name: "empty config persists only after success", statuses: map[string]int{newToken: http.StatusOK}, wantStored: newToken, wantConfig: true},
		{name: "confirmed rejected token is replaced", stored: oldToken, statuses: map[string]int{oldToken: http.StatusUnauthorized, newToken: http.StatusOK}, wantStored: newToken, wantConfig: true},
		{name: "valid stored token is not replaced", stored: oldToken, statuses: map[string]int{oldToken: http.StatusOK}, wantStored: oldToken, wantConfig: true},
		{name: "indeterminate stored token is not replaced", stored: oldToken, statuses: map[string]int{oldToken: http.StatusInternalServerError}, wantStored: oldToken, wantConfig: true},
		{name: "rejected supplied token is not saved", statuses: map[string]int{newToken: http.StatusUnauthorized}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/server/auth/check" {
					t.Errorf("auth check path = %q", r.URL.Path)
				}
				token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				status := test.statuses[token]
				if status == 0 {
					status = http.StatusUnauthorized
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				if status == http.StatusOK {
					_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": map[string]any{"valid": true}})
				} else {
					_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "UNAUTHORIZED", "message": "Authentication required"})
				}
			}))
			defer server.Close()

			path := testClientConfigProfile(t, "selected")
			if test.stored != "" {
				if err := saveClientConfig(path, clientConfigFile{"auth": map[string]any{"token": test.stored}}); err != nil {
					t.Fatal(err)
				}
			}
			cfg := &cmd.Config{ServerURL: server.URL, ConfigPath: path, Token: newToken, APIVersion: "v1", Timeout: time.Second}
			if err := persistValidatedTokenFlag(clientFlags{tokenSet: true}, cfg); err != nil {
				t.Fatal(err)
			}

			stored, err := loadClientConfig(path)
			if !test.wantConfig {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("config should not have been created; load error = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := configValue(stored, "auth", "token"); got != test.wantStored {
				t.Fatalf("stored token = %q, want %q", got, test.wantStored)
			}
		})
	}
}

func TestPersistValidatedTokenFlagDoesNotWriteExternalConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "external.yml")
	contents := []byte("server:\n  primary: https://configured.example\nauth:\n  token: existing-token\n")
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &cmd.Config{
		ServerURL: "https://configured.example", ConfigPath: path,
		Token: "adm_" + strings.Repeat("b", 32), APIVersion: "v1", Timeout: time.Second,
	}
	if err := persistValidatedTokenFlag(clientFlags{tokenSet: true}, cfg); err != nil {
		t.Fatalf("persist external token flag: %v", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(contents) || before.Mode() != after.Mode() || !reflect.DeepEqual(testFileOwnership(before), testFileOwnership(after)) {
		t.Fatalf("external config changed: bytesSame=%t modeSame=%t ownerSame=%t", string(got) == string(contents), before.Mode() == after.Mode(), reflect.DeepEqual(testFileOwnership(before), testFileOwnership(after)))
	}
}
