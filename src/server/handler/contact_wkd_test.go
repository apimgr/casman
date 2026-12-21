package handler

import (
	"context"
	"crypto/sha1"
	"encoding/base32"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/server/securityreport"
	"github.com/go-chi/chi/v5"
)

func TestProjectPGPWebKeyDirectoryRoutes(t *testing.T) {
	h := newContactTestHandlers(t)
	h.contact.contacts.Security.Email = "security@example.com"
	public, err := generateTestProjectPGP(h.contact.configDir)
	if err != nil {
		t.Fatal(err)
	}
	local := "Security"
	hash := testWKDHash(local)

	keyRequest := httptest.NewRequest(http.MethodGet, "/.well-known/openpgpkey/hu/"+hash, nil)
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("hash", hash)
	keyRequest = keyRequest.WithContext(context.WithValue(keyRequest.Context(), chi.RouteCtxKey, routeContext))
	keyResponse := httptest.NewRecorder()
	h.ProjectPGPWebKey(keyResponse, keyRequest)
	wantBinary, err := securityreport.PublicKeyBinary(public)
	if err != nil {
		t.Fatal(err)
	}
	if keyResponse.Code != http.StatusOK || keyResponse.Header().Get("Content-Type") != "application/octet-stream" || keyResponse.Body.String() != string(wantBinary) {
		t.Fatalf("WKD key response = (%d, %q, %q)", keyResponse.Code, keyResponse.Header().Get("Content-Type"), keyResponse.Body.String())
	}

	policyResponse := httptest.NewRecorder()
	h.ProjectPGPWebKeyPolicy(policyResponse, httptest.NewRequest(http.MethodGet, "/.well-known/openpgpkey/policy", nil))
	if policyResponse.Code != http.StatusOK || policyResponse.Header().Get("Content-Type") != "application/octet-stream" || policyResponse.Body.Len() != 0 {
		t.Fatalf("WKD policy response = (%d, %q, %q)", policyResponse.Code, policyResponse.Header().Get("Content-Type"), policyResponse.Body.String())
	}

	for _, test := range []struct {
		name      string
		local     string
		email     string
		malformed bool
	}{
		{name: "different hash", local: "other", email: "security@example.com"},
		{name: "malformed hash", local: "security", email: "security@example.com", malformed: true},
		{name: "different security host", local: local, email: "security@other.example"},
	} {
		t.Run(test.name, func(t *testing.T) {
			h.contact.contacts.Security.Email = test.email
			providedHash := testWKDHash(test.local)
			if test.malformed {
				providedHash = "not-a-zbase32-hash"
			}
			request := httptest.NewRequest(http.MethodGet, "/.well-known/openpgpkey/hu/"+providedHash, nil)
			routeContext := chi.NewRouteContext()
			routeContext.URLParams.Add("hash", providedHash)
			request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
			response := httptest.NewRecorder()
			h.ProjectPGPWebKey(response, request)
			if response.Code != http.StatusNotFound {
				t.Fatalf("WKD mismatched request status = %d, want 404", response.Code)
			}
		})
	}
}

func TestProjectPGPWebKeyDirectoryRequiresKey(t *testing.T) {
	h := newContactTestHandlers(t)
	h.contact.contacts.Security.Email = "security@example.com"
	request := httptest.NewRequest(http.MethodGet, "/.well-known/openpgpkey/policy", nil)
	response := httptest.NewRecorder()
	h.ProjectPGPWebKeyPolicy(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("WKD policy without key status = %d, want 404", response.Code)
	}
}

func generateTestProjectPGP(configDir string) (string, error) {
	public, _, err := securityreport.GenerateKeypair(configDir, "casman Security", "security@example.com", []byte(strings.Repeat("k", 32)))
	return public, err
}

func testWKDHash(local string) string {
	sum := sha1.Sum([]byte(strings.ToLower(local)))
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:])
	const standard = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	const zbase32 = "ybndrfg8ejkmcpqxot1uwisza345h769"
	var result strings.Builder
	result.Grow(len(encoded))
	for _, value := range encoded {
		result.WriteByte(zbase32[strings.IndexRune(standard, value)])
	}
	return result.String()
}
