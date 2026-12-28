package handler

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/i2p"
	"github.com/apimgr/casman/src/metrics"
	"github.com/apimgr/casman/src/secret"
	"github.com/apimgr/casman/src/server/ownertoken"
	"github.com/apimgr/casman/src/server/requestinfo"
	"github.com/apimgr/casman/src/server/store"
	"github.com/go-chi/chi/v5"
)

func TestAuthenticationResponseFloor(t *testing.T) {
	started := time.Now()
	padAuthenticationResponse(started)
	if elapsed := time.Since(started); elapsed < authenticationResponseFloor {
		t.Fatalf("authentication response floor = %s, want at least %s", elapsed, authenticationResponseFloor)
	}
}

func TestStatusForTokenErrorDoesNotClassifyStoreFailuresAsValidation(t *testing.T) {
	storeFailure := errors.New("remote store unavailable")
	if got := statusForTokenError(storeFailure); got != http.StatusInternalServerError {
		t.Fatalf("unexpected store error status = %d, want %d", got, http.StatusInternalServerError)
	}
	if got := statusForTokenError(errInvalidLinkedTokenInput); got != http.StatusBadRequest {
		t.Fatalf("invalid token input status = %d, want %d", got, http.StatusBadRequest)
	}
	if got := tokenErrorReason(storeFailure); got != "store_failure" {
		t.Fatalf("store error reason = %q, want store_failure", got)
	}
	if got := tokenErrorReason(errInvalidLinkedTokenInput); got != "invalid_input" {
		t.Fatalf("validation error reason = %q, want invalid_input", got)
	}
}

func TestTokenPageItemUsesLocaleAndConfiguredTimezone(t *testing.T) {
	t.Setenv("TZ", "Europe/Berlin")
	request := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens?lang=de", nil)
	created := time.Date(2025, time.January, 1, 0, 30, 0, 0, time.UTC)
	item := tokenPageItem(store.APIToken{CreatedAt: created.Unix()}, time.Now(), request, "de")
	if item.CreatedAt != "01.01.2025 01:30" {
		t.Fatalf("localized created timestamp = %q, want German Berlin time", item.CreatedAt)
	}
	if got := tokenJSON(store.APIToken{CreatedAt: created.Unix()}, time.Now())["created_at"]; got != "2025-01-01T00:30:00Z" {
		t.Fatalf("API created timestamp = %#v, want canonical UTC RFC3339", got)
	}
}

func TestRestoreOwnerTokenMergesSavedBrowserIdentity(t *testing.T) {
	h := newTestHandlers(t)
	db, err := store.New(filepath.Join(t.TempDir(), "restore-merge.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h.db.Store(db)
	h.cfg.Server.Tokens.MaxLinked = 25
	vault, err := secret.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h.ConfigureOwnerTokens(vault, OwnerTokenCookieName, 86400)
	now := time.Now().UTC()
	sourceOwner, sourceRaw, err := ownertoken.NewPrimary(vault, now)
	if err != nil {
		t.Fatal(err)
	}
	targetOwner, targetRaw, err := ownertoken.NewPrimary(vault, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateTokenOwner(sourceOwner); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateTokenOwner(targetOwner); err != nil {
		t.Fatal(err)
	}
	body := "token=" + url.QueryEscape(targetRaw)
	request := httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept-Language", "es")
	request.AddCookie(&http.Cookie{Name: OwnerTokenCookieName, Value: sourceRaw})
	response := httptest.NewRecorder()
	h.RestoreOwnerToken(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "notice=merged&count=0") {
		t.Fatalf("restore response = %d location %q", response.Code, response.Header().Get("Location"))
	}
	var restoredCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == OwnerTokenCookieName {
			restoredCookie = cookie
		}
	}
	if restoredCookie == nil || restoredCookie.Value != targetRaw {
		t.Fatal("restore did not save the target primary token")
	}
	linked, err := db.TokenByHash(ownertoken.Hash(sourceRaw), now)
	if err != nil || linked.Kind != "linked" {
		t.Fatalf("converted source token lookup = (%+v, %v), want linked token", linked, err)
	}
	var movedOwner, movedKind, movedScope, movedName string
	if err := db.QueryRow(`SELECT owner_id,kind,scope,name FROM api_tokens WHERE token_hash=?`, ownertoken.Hash(sourceRaw)).Scan(&movedOwner, &movedKind, &movedScope, &movedName); err != nil {
		t.Fatal(err)
	}
	if movedOwner != targetOwner.ID || movedKind != "linked" || movedScope != "read-write" || !strings.HasPrefix(movedName, "Vinculado desde este navegador (") {
		t.Fatalf("source primary after merge = %q %q %q %q", movedOwner, movedKind, movedScope, movedName)
	}
	mergeDate := strings.TrimSuffix(strings.TrimPrefix(movedName, "Vinculado desde este navegador ("), ")")
	if _, err := time.Parse("02/01/2006", mergeDate); err != nil {
		t.Fatalf("Spanish linked-token date = %q, want DD/MM/YYYY: %v", mergeDate, err)
	}
	sameOwner := httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", strings.NewReader(body))
	sameOwner.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sameOwner.AddCookie(&http.Cookie{Name: OwnerTokenCookieName, Value: targetRaw})
	sameResponse := httptest.NewRecorder()
	h.RestoreOwnerToken(sameResponse, sameOwner)
	if sameResponse.Code != http.StatusSeeOther || strings.Contains(sameResponse.Header().Get("Location"), "notice=merged") {
		t.Fatalf("same-owner restore response = %d location %q", sameResponse.Code, sameResponse.Header().Get("Location"))
	}
	var mergeAudits int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='token.merged'`).Scan(&mergeAudits); err != nil {
		t.Fatal(err)
	}
	if mergeAudits != 1 {
		t.Fatalf("same-owner refresh created another merge audit; got %d merge events", mergeAudits)
	}
}

func TestRestoreOwnerTokenLimitRefusalKeepsSavedIdentity(t *testing.T) {
	h := newTestHandlers(t)
	db, err := store.New(filepath.Join(t.TempDir(), "restore-limit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h.db.Store(db)
	h.cfg.Server.Tokens.MaxLinked = 1
	vault, err := secret.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h.ConfigureOwnerTokens(vault, OwnerTokenCookieName, 86400)
	now := time.Now().UTC()
	sourceOwner, sourceRaw, err := ownertoken.NewPrimary(vault, now)
	if err != nil {
		t.Fatal(err)
	}
	targetOwner, targetRaw, err := ownertoken.NewPrimary(vault, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateTokenOwner(sourceOwner); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateTokenOwner(targetOwner); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO api_tokens (id, owner_id, kind, scope, token_hash, token_prefix, token_last4, token_enc, created_at) VALUES ('already-linked',?,'linked','read','linked-hash','lnk_existing','last','encrypted',?)`, targetOwner.ID, now.Unix())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", strings.NewReader("token="+url.QueryEscape(targetRaw)))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: OwnerTokenCookieName, Value: sourceRaw})
	response := httptest.NewRecorder()
	h.RestoreOwnerToken(response, request)
	location := response.Header().Get("Location")
	if response.Code != http.StatusSeeOther || !strings.Contains(location, "notice=merge_limit") || !strings.Contains(location, "count=2") {
		t.Fatalf("limit response = %d location %q", response.Code, location)
	}
	if _, err := db.TokenByHash(ownertoken.Hash(sourceRaw), now); err != nil {
		t.Fatal("source identity was changed by a refused merge")
	}
	if _, err := db.TokenByHash(ownertoken.Hash(targetRaw), now); err != nil {
		t.Fatal("target identity was changed by a refused merge")
	}
}

func TestAuditRequestIPPreservesTorCircuitOrSentinel(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	request.RemoteAddr = "127.0.0.1:9050"
	if got := auditRequestIP(request); got != "127.0.0.1" {
		t.Fatalf("ordinary request audit IP = %q, want remote peer", got)
	}

	request = request.WithContext(requestinfo.WithTorRequest(request.Context()))
	if got := auditRequestIP(request); got != "tor" {
		t.Fatalf("Tor request without exported circuit ID = %q, want tor sentinel", got)
	}

	request = request.WithContext(requestinfo.WithTorCircuitID(request.Context(), "tor:123"))
	if got := auditRequestIP(request); got != "tor:123" {
		t.Fatalf("Tor request with exported circuit ID = %q, want tor:123", got)
	}
}

func TestAuditOwnerRequestCarriesUserAgent(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/server/preferences/tokens", nil)
	request.Header.Set("User-Agent", "casman-test-agent/1")
	metadata := auditOwnerRequest(request, "owner-1")
	if metadata.UserAgent != "casman-test-agent/1" {
		t.Fatalf("audit metadata user agent = %q, want request user agent", metadata.UserAgent)
	}
}

func TestOwnerTokenIssueAPIBearerAndBrowserCookieScopes(t *testing.T) {
	h := newTestHandlers(t)
	db, err := store.New(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h.db.Store(db)
	vault, err := secret.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h.ConfigureOwnerTokens(vault, OwnerTokenCookieName, 86400)

	issue := func(auth string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.APICreateOwnerToken(w, r)
		return w
	}

	first := issue("", nil)
	if first.Code != http.StatusCreated {
		t.Fatalf("initial issue status = %d: %s", first.Code, first.Body.String())
	}
	var response struct {
		Data struct {
			OwnerToken string `json:"owner_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(first.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(response.Data.OwnerToken, "own_") {
		t.Fatalf("issued owner token = %q", response.Data.OwnerToken)
	}
	conflict := issue("Bearer "+response.Data.OwnerToken, nil)
	if conflict.Code != http.StatusConflict {
		t.Fatalf("repeat issue with valid bearer = %d, want 409", conflict.Code)
	}
	second := issue("", &http.Cookie{Name: OwnerTokenCookieName, Value: response.Data.OwnerToken})
	if second.Code != http.StatusCreated {
		t.Fatalf("API issuance considered browser cookie authority: status %d", second.Code)
	}

	web := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/server/preferences/token/create", nil)
	request.AddCookie(&http.Cookie{Name: OwnerTokenCookieName, Value: response.Data.OwnerToken})
	h.CreateOwnerToken(web, request)
	if web.Code != http.StatusSeeOther || !strings.Contains(web.Header().Get("Location"), "/server/preferences/tokens#primary") {
		t.Fatalf("web issue with existing owner cookie = %d, location %q", web.Code, web.Header().Get("Location"))
	}
}

func TestTokenRevealReencryptsGracePeriodCiphertext(t *testing.T) {
	h := newTestHandlers(t)
	db, err := store.New(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h.db.Store(db)
	oldVault, err := secret.NewVault(bytes.Repeat([]byte{0x31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	newVault, err := secret.NewVault(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	owner, raw, err := ownertoken.NewPrimary(oldVault, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateTokenOwner(owner); err != nil {
		t.Fatal(err)
	}
	h.ConfigureOwnerTokens(newVault.WithPrevious(oldVault), OwnerTokenCookieName, 86400)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/reveal", nil)
	request.Header.Set("Authorization", "Bearer "+raw)
	response := httptest.NewRecorder()
	h.APIRevealOwnerToken(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), raw) {
		t.Fatalf("token reveal = %d: %s", response.Code, response.Body.String())
	}
	tokens, err := db.ListOwnerTokens(owner.ID)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("token rows = %#v, %v", tokens, err)
	}
	if tokens[0].Encrypted == owner.Token.Encrypted {
		t.Fatal("fallback reveal did not replace the stored ciphertext")
	}
	sealed, err := base64.RawStdEncoding.DecodeString(tokens[0].Encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := newVault.Decrypt(sealed); err != nil || string(plain) != raw {
		t.Fatalf("rewritten token = %q, %v", plain, err)
	}
}

func TestOwnerTokenCookieAttributes(t *testing.T) {
	h := &Handlers{ownerTokenCookie: OwnerTokenCookieName, ownerTokenCookieAge: 60}
	w := httptest.NewRecorder()
	now := time.Now().UTC()
	h.setOwnerTokenCookie(w, "own_test", now, httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
	response := w.Result()
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close response body: %v", err)
		}
	}()
	var got *http.Cookie
	for _, cookie := range response.Cookies() {
		if cookie.Name == OwnerTokenCookieName {
			got = cookie
		}
	}
	if got == nil || !got.HttpOnly || !got.Secure || got.SameSite != http.SameSiteStrictMode || got.Path != "/" || got.MaxAge != 60 {
		t.Fatalf("owner cookie attributes = %#v", got)
	}
}

func TestOwnerAndPreferenceCookiesOmitSecureOnI2P(t *testing.T) {
	r := i2p.WithI2PRequest(httptest.NewRequest(http.MethodGet, "http://example.b32.i2p/", nil))
	h := &Handlers{ownerTokenCookie: OwnerTokenCookieName, ownerTokenCookieAge: 60}
	w := httptest.NewRecorder()
	h.setOwnerTokenCookie(w, "own_test", time.Now().UTC(), r)
	if cookies := w.Result().Cookies(); len(cookies) != 1 || cookies[0].Secure {
		t.Fatalf("I2P owner cookie = %#v; Secure must be omitted", cookies)
	}
	if cookie := preferenceCookie(r, "theme", "dark"); cookie.Secure {
		t.Fatal("I2P preference cookie must omit Secure")
	}
}

func TestOwnerTokenRestoreAndOnePageReveal(t *testing.T) {
	h := newTestHandlers(t)
	db, err := store.New(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h.db.Store(db)
	vault, err := secret.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h.ConfigureOwnerTokens(vault, OwnerTokenCookieName, 86400)
	api := httptest.NewRecorder()
	h.APICreateOwnerToken(api, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil))
	var issue struct {
		Data struct {
			Value string `json:"owner_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &issue); err != nil {
		t.Fatal(err)
	}

	restore := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", strings.NewReader("token="+issue.Data.Value))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.RestoreOwnerToken(restore, request)
	if restore.Code != http.StatusSeeOther || len(restore.Result().Cookies()) == 0 {
		t.Fatalf("restore response = %d with cookies %v", restore.Code, restore.Result().Cookies())
	}
	ownerCookie := restore.Result().Cookies()[0]

	masked := httptest.NewRecorder()
	maskedRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens?lang=de", nil)
	maskedRequest.AddCookie(ownerCookie)
	h.OwnerTokens(masked, maskedRequest)
	if masked.Code != http.StatusOK || strings.Contains(masked.Body.String(), issue.Data.Value) || !strings.Contains(masked.Body.String(), "own_••") {
		t.Fatalf("token page did not keep the credential masked by default: status=%d body=%s", masked.Code, masked.Body.String())
	}
	if !strings.Contains(masked.Body.String(), `<html lang="de"`) || strings.Contains(masked.Body.String(), ` UTC</dd>`) {
		t.Fatal("owner-token timestamps did not use the request locale and configured timezone")
	}

	reveal := httptest.NewRecorder()
	revealRequest := httptest.NewRequest(http.MethodPost, "/server/preferences/token/reveal", nil)
	revealRequest.AddCookie(ownerCookie)
	h.RevealOwnerToken(reveal, revealRequest)
	if reveal.Code != http.StatusSeeOther {
		t.Fatalf("reveal status = %d", reveal.Code)
	}
	var viewCookie *http.Cookie
	for _, cookie := range reveal.Result().Cookies() {
		if cookie.Name == ownerTokenViewCookieName {
			viewCookie = cookie
		}
	}
	if viewCookie == nil {
		t.Fatalf("reveal view cookie = %#v", viewCookie)
	}
	if card, nonce, expiry, valid := h.parseOwnerTokenViewCookie(viewCookie.Value, time.Now().UTC()); !valid || card != "primary" || nonce == "" || expiry <= time.Now().Unix() {
		t.Fatalf("signed primary view cookie claims = %q, %q, %d, valid=%t", card, nonce, expiry, valid)
	}

	shown := httptest.NewRecorder()
	shownRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	shownRequest.AddCookie(ownerCookie)
	shownRequest.AddCookie(viewCookie)
	h.OwnerTokens(shown, shownRequest)
	if !strings.Contains(shown.Body.String(), issue.Data.Value) || !strings.Contains(shown.Body.String(), "Shown once, on this page load") {
		t.Fatal("explicit reveal did not render the token for one page load")
	}
	replayed := httptest.NewRecorder()
	replayedRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	replayedRequest.AddCookie(ownerCookie)
	replayedRequest.AddCookie(viewCookie)
	h.OwnerTokens(replayed, replayedRequest)
	if strings.Contains(replayed.Body.String(), issue.Data.Value) {
		t.Fatal("replayed signed view cookie revealed the token twice")
	}

	again := httptest.NewRecorder()
	againRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	againRequest.AddCookie(ownerCookie)
	h.OwnerTokens(again, againRequest)
	if strings.Contains(again.Body.String(), issue.Data.Value) {
		t.Fatal("token remained revealed on a subsequent page load")
	}
}

func TestLinkedTokenAPILifecycleAndPrimaryOnlyManagement(t *testing.T) {
	h := newTestHandlers(t)
	db, err := store.New(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h.db.Store(db)
	vault, err := secret.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h.ConfigureOwnerTokens(vault, OwnerTokenCookieName, 86400)
	primaryResponse := httptest.NewRecorder()
	h.APICreateOwnerToken(primaryResponse, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil))
	var primaryBody struct {
		Data struct {
			Value string `json:"owner_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(primaryResponse.Body.Bytes(), &primaryBody); err != nil {
		t.Fatal(err)
	}

	apiRequest := func(method, path, body, bearer string) *http.Request {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+bearer)
		return r
	}
	var create struct {
		Data struct {
			ID    string `json:"id"`
			Value string `json:"linked_token"`
			Scope string `json:"scope"`
		} `json:"data"`
	}
	created := httptest.NewRecorder()
	h.APICreateLinkedToken(created, apiRequest(http.MethodPost, "/api/v1/server/preferences/tokens", `{"name":"ci","scope":"read","expires":"30d"}`, primaryBody.Data.Value))
	if created.Code != http.StatusCreated {
		t.Fatalf("linked create = %d: %s", created.Code, created.Body.String())
	}
	if err := json.Unmarshal(created.Body.Bytes(), &create); err != nil || create.Data.ID == "" || create.Data.Value == "" || create.Data.Scope != "read" {
		t.Fatalf("linked create response = %s (%v)", created.Body.String(), err)
	}
	duplicate := httptest.NewRecorder()
	h.APICreateLinkedToken(duplicate, apiRequest(http.MethodPost, "/api/v1/server/preferences/tokens", `{"name":"ci"}`, primaryBody.Data.Value))
	if duplicate.Code != http.StatusConflict {
		t.Fatalf("duplicate linked name = %d, want 409", duplicate.Code)
	}

	withID := func(method, route, body, bearer string) *http.Request {
		r := apiRequest(method, route, body, bearer)
		ctx := chi.NewRouteContext()
		ctx.URLParams.Add("id", create.Data.ID)
		return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, ctx))
	}
	changeScope := httptest.NewRecorder()
	h.APIUpdateLinkedToken(changeScope, withID(http.MethodPatch, "/api/v1/server/preferences/tokens/"+create.Data.ID, `{"scope":"read-write"}`, primaryBody.Data.Value))
	if changeScope.Code != http.StatusBadRequest {
		t.Fatalf("linked token scope update = %d, want 400: %s", changeScope.Code, changeScope.Body.String())
	}
	denied := httptest.NewRecorder()
	h.APIOwnerTokens(denied, apiRequest(http.MethodGet, "/api/v1/server/preferences/tokens", "", create.Data.Value))
	if denied.Code != http.StatusForbidden {
		t.Fatalf("linked token management status = %d, want 403", denied.Code)
	}

	updated := httptest.NewRecorder()
	h.APIUpdateLinkedToken(updated, withID(http.MethodPatch, "/api/v1/server/preferences/tokens/"+create.Data.ID, `{"name":"renamed","expires":"7d"}`, primaryBody.Data.Value))
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"name": "renamed"`) || !strings.Contains(updated.Body.String(), `"expires_at": "`) {
		t.Fatalf("linked update = %d: %s", updated.Code, updated.Body.String())
	}
	rotated := httptest.NewRecorder()
	h.APIRotateLinkedToken(rotated, withID(http.MethodPost, "/api/v1/server/preferences/tokens/"+create.Data.ID+"/rotate", "", primaryBody.Data.Value))
	var rotateBody struct {
		Data struct {
			Value string `json:"linked_token"`
		} `json:"data"`
	}
	if rotated.Code != http.StatusOK || json.Unmarshal(rotated.Body.Bytes(), &rotateBody) != nil || rotateBody.Data.Value == "" || rotateBody.Data.Value == create.Data.Value {
		t.Fatalf("linked rotate = %d: %s", rotated.Code, rotated.Body.String())
	}

	revoked := httptest.NewRecorder()
	h.APIRevokeLinkedToken(revoked, withID(http.MethodDelete, "/api/v1/server/preferences/tokens/"+create.Data.ID, "", primaryBody.Data.Value))
	if revoked.Code != http.StatusOK || !strings.Contains(revoked.Body.String(), `"status": "revoked"`) || revoked.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("linked revoke = %d, Clear-Site-Data=%q: %s", revoked.Code, revoked.Header().Get("Clear-Site-Data"), revoked.Body.String())
	}
	listed := httptest.NewRecorder()
	h.APIOwnerTokens(listed, apiRequest(http.MethodGet, "/api/v1/server/preferences/tokens", "", primaryBody.Data.Value))
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"status": "revoked"`) || strings.Contains(listed.Body.String(), rotateBody.Data.Value) {
		t.Fatalf("linked token list after revoke = %d: %s", listed.Code, listed.Body.String())
	}
}

func TestPrimaryTokenRotateAndRevokeLifecycle(t *testing.T) {
	h := newTestHandlers(t)
	db, err := store.New(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h.db.Store(db)
	vault, err := secret.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h.ConfigureOwnerTokens(vault, OwnerTokenCookieName, 86400)
	issue := httptest.NewRecorder()
	h.APICreateOwnerToken(issue, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil))
	var issued struct {
		Data struct {
			Value string `json:"owner_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(issue.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	rotateRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary/rotate", nil)
	rotateRequest.Header.Set("Authorization", "Bearer "+issued.Data.Value)
	rotated := httptest.NewRecorder()
	h.APIRotatePrimaryToken(rotated, rotateRequest)
	var replacement struct {
		Data struct {
			Value string `json:"owner_token"`
		} `json:"data"`
	}
	if rotated.Code != http.StatusOK || json.Unmarshal(rotated.Body.Bytes(), &replacement) != nil || replacement.Data.Value == "" || replacement.Data.Value == issued.Data.Value {
		t.Fatalf("primary rotation = %d: %s", rotated.Code, rotated.Body.String())
	}
	oldCredential := httptest.NewRecorder()
	oldRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/tokens", nil)
	oldRequest.Header.Set("Authorization", "Bearer "+issued.Data.Value)
	h.APIOwnerTokens(oldCredential, oldRequest)
	if oldCredential.Code != http.StatusUnauthorized {
		t.Fatalf("missing credential after primary rotation = %d", oldCredential.Code)
	}
	newRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/tokens", nil)
	newRequest.Header.Set("Authorization", "Bearer "+replacement.Data.Value)
	newCredential := httptest.NewRecorder()
	h.APIOwnerTokens(newCredential, newRequest)
	if newCredential.Code != http.StatusOK {
		t.Fatalf("new primary credential status = %d", newCredential.Code)
	}
	revokeRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/server/preferences/tokens/primary", nil)
	revokeRequest.Header.Set("Authorization", "Bearer "+replacement.Data.Value)
	revoked := httptest.NewRecorder()
	h.APIRevokePrimaryToken(revoked, revokeRequest)
	if revoked.Code != http.StatusOK {
		t.Fatalf("primary revoke = %d: %s", revoked.Code, revoked.Body.String())
	}
	if got := revoked.Header().Get("Clear-Site-Data"); got != `"cache", "storage"` {
		t.Errorf("primary revoke Clear-Site-Data = %q", got)
	}
	var ownerCookieExpired bool
	for _, cookie := range revoked.Result().Cookies() {
		if cookie.Name == h.ownerTokenCookie && cookie.MaxAge < 0 {
			ownerCookieExpired = true
		}
	}
	if !ownerCookieExpired {
		t.Error("API primary revocation did not explicitly expire the owner cookie")
	}
	noOwner := httptest.NewRecorder()
	noOwnerRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/tokens", nil)
	noOwnerRequest.Header.Set("Authorization", "Bearer "+replacement.Data.Value)
	h.APIOwnerTokens(noOwner, noOwnerRequest)
	if noOwner.Code != http.StatusUnauthorized {
		t.Fatalf("revoked primary credential status = %d, want 401", noOwner.Code)
	}
}

func TestLinkedTokenValidationLimitsAndMissingIDs(t *testing.T) {
	h := newTestHandlers(t)
	db, err := store.New(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h.db.Store(db)
	h.cfg.Server.Tokens.MaxLinked = 1
	vault, err := secret.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h.ConfigureOwnerTokens(vault, OwnerTokenCookieName, 86400)
	issue := httptest.NewRecorder()
	h.APICreateOwnerToken(issue, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil))
	var issued struct {
		Data struct {
			Value string `json:"owner_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(issue.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	request := func(body string, bearer string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+bearer)
		return r
	}
	invalid := httptest.NewRecorder()
	h.APICreateLinkedToken(invalid, request(`{"name":""}`, issued.Data.Value))
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid name status = %d", invalid.Code)
	}
	invalidExpiry := httptest.NewRecorder()
	h.APICreateLinkedToken(invalidExpiry, request(`{"name":"one","expires":"custom","expires_on":"2027-01-01"}`, issued.Data.Value))
	if invalidExpiry.Code != http.StatusBadRequest {
		t.Fatalf("API custom expiry selector status = %d", invalidExpiry.Code)
	}
	first := httptest.NewRecorder()
	h.APICreateLinkedToken(first, request(`{"name":"one"}`, issued.Data.Value))
	if first.Code != http.StatusCreated {
		t.Fatalf("first linked issue status = %d: %s", first.Code, first.Body.String())
	}
	limited := httptest.NewRecorder()
	h.APICreateLinkedToken(limited, request(`{"name":"two"}`, issued.Data.Value))
	if limited.Code != http.StatusConflict {
		t.Fatalf("linked-token limit status = %d", limited.Code)
	}
	unauthorized := httptest.NewRecorder()
	h.APICreateLinkedToken(unauthorized, request(`{"name":"two"}`, "own_invalid"))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("invalid bearer status = %d", unauthorized.Code)
	}

	withID := func(method, body string) *http.Request {
		r := httptest.NewRequest(method, "/api/v1/server/preferences/tokens/missing", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+issued.Data.Value)
		r.Header.Set("Content-Type", "application/json")
		ctx := chi.NewRouteContext()
		ctx.URLParams.Add("id", "missing")
		return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, ctx))
	}
	missing := []func(http.ResponseWriter, *http.Request){h.APIRevealLinkedToken, h.APIRotateLinkedToken, h.APIUpdateLinkedToken, h.APIRevokeLinkedToken}
	methods := []string{http.MethodPost, http.MethodPost, http.MethodPatch, http.MethodDelete}
	for index, handler := range missing {
		response := httptest.NewRecorder()
		handler(response, withID(methods[index], `{}`))
		if response.Code != http.StatusNotFound {
			t.Errorf("missing token action %d status = %d, want 404", index, response.Code)
		}
	}
}

func TestWebLinkedTokenCreationRevealAndRotate(t *testing.T) {
	h := newTestHandlers(t)
	db, err := store.New(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h.db.Store(db)
	vault, err := secret.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h.ConfigureOwnerTokens(vault, OwnerTokenCookieName, 86400)
	issue := httptest.NewRecorder()
	h.APICreateOwnerToken(issue, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil))
	var issued struct {
		Data struct {
			Value string `json:"owner_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(issue.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	ownerCookie := &http.Cookie{Name: OwnerTokenCookieName, Value: issued.Data.Value}
	createRequest := httptest.NewRequest(http.MethodPost, "/server/preferences/tokens", strings.NewReader("name=browser&expires=custom&expires_on=2027-01-01"))
	createRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	createRequest.AddCookie(ownerCookie)
	created := httptest.NewRecorder()
	h.CreateLinkedToken(created, createRequest)
	if created.Code != http.StatusSeeOther || !strings.Contains(created.Header().Get("Location"), "notice=created") || !strings.Contains(created.Header().Get("Location"), "#token-") {
		t.Fatalf("web linked create = %d, location %q", created.Code, created.Header().Get("Location"))
	}
	var viewCookie *http.Cookie
	for _, cookie := range created.Result().Cookies() {
		if cookie.Name == ownerTokenViewCookieName {
			viewCookie = cookie
		}
	}
	if viewCookie == nil {
		t.Fatal("web linked create did not arm a one-time reveal")
	}
	viewCard, _, _, validView := h.parseOwnerTokenViewCookie(viewCookie.Value, time.Now().UTC())
	if !validView || viewCard == "primary" {
		t.Fatalf("linked view cookie card = %q, valid=%t", viewCard, validView)
	}
	routeRequest := func(path string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, path, nil)
		r.AddCookie(ownerCookie)
		ctx := chi.NewRouteContext()
		ctx.URLParams.Add("id", viewCard)
		return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, ctx))
	}
	shown := httptest.NewRecorder()
	showRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	showRequest.AddCookie(ownerCookie)
	showRequest.AddCookie(viewCookie)
	h.OwnerTokens(shown, showRequest)
	if shown.Code != http.StatusOK || !strings.Contains(shown.Body.String(), "Shown once, on this page load") {
		t.Fatalf("linked one-time reveal page = %d", shown.Code)
	}

	rotated := httptest.NewRecorder()
	h.RotateLinkedToken(rotated, routeRequest("/server/preferences/tokens/"+viewCookie.Value+"/rotate"))
	if rotated.Code != http.StatusSeeOther || !strings.Contains(rotated.Header().Get("Location"), "notice=rotated") {
		t.Fatalf("web linked rotate = %d, location %q", rotated.Code, rotated.Header().Get("Location"))
	}
	var rotatedView *http.Cookie
	for _, cookie := range rotated.Result().Cookies() {
		if cookie.Name == ownerTokenViewCookieName {
			rotatedView = cookie
		}
	}
	if rotatedView == nil {
		t.Fatal("web linked rotate did not arm a one-time reveal")
	}
	rotatedPage := httptest.NewRecorder()
	rotatedRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens?notice=rotated", nil)
	rotatedRequest.AddCookie(ownerCookie)
	rotatedRequest.AddCookie(rotatedView)
	h.OwnerTokens(rotatedPage, rotatedRequest)
	if !strings.Contains(rotatedPage.Body.String(), "Shown once, on this page load") || !strings.Contains(rotatedPage.Body.String(), "Token rotated successfully.") {
		t.Fatal("rotated linked token reveal or success flash was missing on the next page load")
	}
}

func TestOperatorOnlyMiddlewareDistinguishesOwnerCredentials(t *testing.T) {
	h := newTestHandlers(t)
	db, err := store.New(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h.db.Store(db)
	vault, err := secret.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h.ConfigureOwnerTokens(vault, OwnerTokenCookieName, 86400)
	operator := "adm_" + strings.Repeat("A", 32)
	h.ConfigureOperatorToken(operator)

	primaryResponse := httptest.NewRecorder()
	h.APICreateOwnerToken(primaryResponse, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil))
	var primary struct {
		Data struct {
			Value string `json:"owner_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(primaryResponse.Body.Bytes(), &primary); err != nil {
		t.Fatal(err)
	}
	linkedResponse := httptest.NewRecorder()
	linkedRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens", strings.NewReader(`{"name":"diagnostics"}`))
	linkedRequest.Header.Set("Authorization", "Bearer "+primary.Data.Value)
	linkedRequest.Header.Set("Content-Type", "application/json")
	h.APICreateLinkedToken(linkedResponse, linkedRequest)
	if linkedResponse.Code != http.StatusCreated {
		t.Fatalf("issue linked token = %d: %s", linkedResponse.Code, linkedResponse.Body.String())
	}
	var linked struct {
		Data struct {
			Value string `json:"linked_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(linkedResponse.Body.Bytes(), &linked); err != nil {
		t.Fatal(err)
	}

	protected := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	guarded := h.RequireOperatorToken(protected)
	for _, test := range []struct {
		name   string
		token  string
		status int
	}{
		{name: "missing", status: http.StatusUnauthorized},
		{name: "invalid", token: "invalid", status: http.StatusUnauthorized},
		{name: "primary owner", token: primary.Data.Value, status: http.StatusForbidden},
		{name: "linked owner", token: linked.Data.Value, status: http.StatusForbidden},
		{name: "operator", token: operator, status: http.StatusNoContent},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/debug/config", nil)
			if test.token != "" {
				request.Header.Set("Authorization", "Bearer "+test.token)
			}
			response := httptest.NewRecorder()
			guarded.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("middleware status = %d, want %d: %s", response.Code, test.status, response.Body.String())
			}
		})
	}
}

func TestAPIAuthCheckRecognizesOperatorAndOwnerTokens(t *testing.T) {
	h := newTestHandlers(t)
	metricsConfig := metrics.DefaultConfig()
	metricsConfig.Token = "metrics-test-token"
	collector := metrics.New(metricsConfig, "1.0.0", "abc", "2026-01-01")
	h.SetMetrics(collector)
	db, err := store.New(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h.db.Store(db)
	vault, err := secret.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h.ConfigureOwnerTokens(vault, OwnerTokenCookieName, 86400)
	operator := "adm_" + strings.Repeat("A", 32)
	h.ConfigureOperatorToken(operator)
	issued := httptest.NewRecorder()
	h.APICreateOwnerToken(issued, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil))
	var payload struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(issued.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct{ name, credential, want string }{
		{name: "operator", credential: operator, want: "operator"},
		{name: "owner", credential: payload.Data["owner_token"], want: "owner"},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
			r.Header.Set("Authorization", "Bearer "+test.credential)
			w := httptest.NewRecorder()
			h.APIAuthCheck(w, r)
			var response struct {
				Data map[string]string `json:"data"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if w.Code != http.StatusOK || response.Data["kind"] != test.want {
				t.Fatalf("auth check = %d %#v", w.Code, response.Data)
			}
		})
	}
	missing := httptest.NewRecorder()
	h.APIAuthCheck(missing, httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil))
	if missing.Code != http.StatusUnauthorized || missing.Header().Get("WWW-Authenticate") != `Bearer realm="casman"` {
		t.Fatalf("missing-token response = %d, %q", missing.Code, missing.Header().Get("WWW-Authenticate"))
	}
	invalidRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
	invalidRequest.Header.Set("Authorization", "Bearer invalid")
	invalid := httptest.NewRecorder()
	h.APIAuthCheck(invalid, invalidRequest)
	if invalid.Code != http.StatusUnauthorized || invalid.Header().Get("WWW-Authenticate") != missing.Header().Get("WWW-Authenticate") {
		t.Fatalf("invalid-token response = %d, %q", invalid.Code, invalid.Header().Get("WWW-Authenticate"))
	}
	metricsRequest := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	metricsRequest.Header.Set("Authorization", "Bearer metrics-test-token")
	metricsResponse := httptest.NewRecorder()
	collector.Handler().ServeHTTP(metricsResponse, metricsRequest)
	for _, sample := range []string{
		`casman_auth_attempts_total{method="owner_token",status="success"} 1`,
		`casman_auth_attempts_total{method="api_token",status="success"} 1`,
		`casman_auth_attempts_total{method="api_token",status="failed"} 2`,
	} {
		if !strings.Contains(metricsResponse.Body.String(), sample) {
			t.Errorf("metrics output missing %q", sample)
		}
	}
}

func TestCLIRejectedTokenAuditIsCauseFree(t *testing.T) {
	h := newTestHandlersWithDB(t)
	db := h.Database()
	vault, err := secret.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	owner, _, err := ownertoken.NewPrimary(vault, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateTokenOwner(owner); err != nil {
		t.Fatal(err)
	}
	expiredAt := now.Add(-time.Minute)
	expiredToken, expiredValue, err := ownertoken.NewLinked(vault, owner.ID, "expired", &expiredAt, now)
	if err != nil {
		t.Fatal(err)
	}
	expiredToken.Scope = "read"
	if err := db.CreateLinkedToken(expiredToken, 10); err != nil {
		t.Fatal(err)
	}
	revokedToken, revokedValue, err := ownertoken.NewLinked(vault, owner.ID, "revoked", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	revokedToken.Scope = "read"
	if err := db.CreateLinkedToken(revokedToken, 10); err != nil {
		t.Fatal(err)
	}
	if err := db.RevokeLinkedToken(owner.ID, revokedToken.ID, now); err != nil {
		t.Fatal(err)
	}

	unknownValue := "own_00000000000000000000000000000000"
	credentials := []struct {
		name  string
		value string
	}{
		{name: "missing"},
		{name: "unknown", value: unknownValue},
		{name: "expired", value: expiredValue},
		{name: "revoked", value: revokedValue},
	}
	var wantBody string
	for _, credential := range credentials {
		t.Run(credential.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
			r.Header.Set("User-Agent", "casman-cli/1.0.0")
			if credential.value != "" {
				r.Header.Set("Authorization", "Bearer "+credential.value)
			}
			w := httptest.NewRecorder()
			h.APIAuthCheck(w, r)
			if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != `Bearer realm="casman"` {
				t.Fatalf("rejected response = %d, %q", w.Code, w.Header().Get("WWW-Authenticate"))
			}
			if wantBody == "" {
				wantBody = w.Body.String()
			} else if w.Body.String() != wantBody {
				t.Errorf("rejected body differs by credential cause: got %q, want %q", w.Body.String(), wantBody)
			}
		})
	}

	entries, err := db.GetAuditLogs(100, 0)
	if err != nil {
		t.Fatal(err)
	}
	var rejected []map[string]interface{}
	for _, entry := range entries {
		if entry["action"] == "cli.token_rejected" {
			rejected = append(rejected, entry)
		}
	}
	if len(rejected) != len(credentials) {
		t.Fatalf("CLI rejection audit count = %d, want %d", len(rejected), len(credentials))
	}
	wantHashes := make(map[string]bool, len(credentials))
	for _, raw := range []string{"", unknownValue, expiredValue, revokedValue} {
		prefix := raw
		if len(prefix) > 12 {
			prefix = prefix[:12]
		}
		wantHashes[ownertoken.Hash(prefix)[:8]] = true
	}
	for _, entry := range rejected {
		actor, ok := entry["actor"].(map[string]interface{})
		if !ok {
			t.Fatalf("CLI rejection audit actor = %#v, want object", entry["actor"])
		}
		if entry["category"] != "auth" || actor["type"] != "anonymous" || entry["success"] != false {
			t.Errorf("CLI rejection audit metadata = %#v", entry)
		}
		for _, field := range []string{"id", "ip"} {
			if _, exists := actor[field]; exists {
				t.Errorf("anonymous CLI rejection actor includes %q: %#v", field, actor)
			}
		}
		var details map[string]string
		if err := json.Unmarshal([]byte(entry["details"].(string)), &details); err != nil {
			t.Fatalf("decode CLI rejection audit details: %v", err)
		}
		if len(details) != 1 {
			t.Errorf("CLI rejection details = %#v, want only token_prefix_sha256", details)
		}
		prefixHash := details["token_prefix_sha256"]
		if !wantHashes[prefixHash] {
			t.Errorf("token_prefix_sha256 = %q, not one of the attempted prefixes", prefixHash)
		}
		delete(wantHashes, prefixHash)
		for _, raw := range []string{unknownValue, expiredValue, revokedValue} {
			if strings.Contains(entry["details"].(string), raw) {
				t.Errorf("CLI rejection audit details expose credential %q", raw)
			}
		}
	}
	if len(wantHashes) != 0 {
		t.Errorf("CLI rejection audit did not cover attempted prefix hashes: %#v", wantHashes)
	}
	cliRejectionsBefore := 0
	for _, entry := range entries {
		if entry["action"] == "cli.token_rejected" {
			cliRejectionsBefore++
		}
	}

	nonCLI := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
	nonCLI.Header.Set("Authorization", "Bearer "+unknownValue)
	nonCLI.Header.Set("User-Agent", "curl/8.0")
	nonCLIResponse := httptest.NewRecorder()
	h.APIAuthCheck(nonCLIResponse, nonCLI)
	if nonCLIResponse.Code != http.StatusUnauthorized || nonCLIResponse.Body.String() != wantBody {
		t.Fatalf("non-CLI rejected response = %d %q", nonCLIResponse.Code, nonCLIResponse.Body.String())
	}
	entries, err = db.GetAuditLogs(100, 0)
	if err != nil {
		t.Fatal(err)
	}
	cliRejectionsAfter := 0
	for _, entry := range entries {
		if entry["action"] == "cli.token_rejected" {
			cliRejectionsAfter++
		}
	}
	if cliRejectionsAfter != cliRejectionsBefore {
		t.Fatalf("non-CLI rejection changed CLI audit event count: before=%d after=%d", cliRejectionsBefore, cliRejectionsAfter)
	}
}

func TestOwnerTokenCookieMiddlewareRecordsAuthMetrics(t *testing.T) {
	h := newTestHandlers(t)
	db, err := store.New(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h.db.Store(db)
	collectorConfig := metrics.DefaultConfig()
	collectorConfig.Token = "metrics-test-token"
	collector := metrics.New(collectorConfig, "1.0.0", "abc", "2026-01-01")
	h.SetMetrics(collector)
	vault, err := secret.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h.ConfigureOwnerTokens(vault, OwnerTokenCookieName, 86400)

	issued := httptest.NewRecorder()
	h.APICreateOwnerToken(issued, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil))
	var payload struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(issued.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	middleware := h.OwnerTokenCookieMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, value := range []string{payload.Data["owner_token"], "invalid-token"} {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.AddCookie(&http.Cookie{Name: OwnerTokenCookieName, Value: value})
		middleware.ServeHTTP(httptest.NewRecorder(), request)
	}

	metricsRequest := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	metricsRequest.Header.Set("Authorization", "Bearer metrics-test-token")
	metricsResponse := httptest.NewRecorder()
	collector.Handler().ServeHTTP(metricsResponse, metricsRequest)
	for _, sample := range []string{
		`casman_auth_attempts_total{method="owner_token",status="success"} 1`,
		`casman_auth_attempts_total{method="owner_token",status="failed"} 1`,
	} {
		if !strings.Contains(metricsResponse.Body.String(), sample) {
			t.Errorf("metrics output missing %q", sample)
		}
	}
}
