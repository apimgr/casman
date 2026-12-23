package handler

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/apimgr/casman/src/server/ownertoken"
	"github.com/apimgr/casman/src/server/store"
)

type tokenInput struct {
	Name      string `json:"name"`
	Scope     string `json:"scope"`
	Expires   string `json:"expires"`
	ExpiresOn string `json:"expires_on"`
}

var errInvalidLinkedTokenInput = errors.New("invalid linked-token input")

// CreateLinkedToken creates one owner-scoped automation token from the web page.
func (h *Handlers) CreateLinkedToken(w http.ResponseWriter, r *http.Request) {
	primary, ok := h.primaryFromCookie(w, r)
	if !ok {
		h.redirect(w, r, "/server/preferences/tokens", http.StatusSeeOther)
		return
	}
	input, err := readTokenInput(r)
	if err != nil {
		h.redirect(w, r, "/server/preferences/tokens?token_error=invalid", http.StatusSeeOther)
		return
	}
	created, _, err := h.createLinked(primary.OwnerID, input, true, r)
	if err != nil {
		h.redirect(w, r, "/server/preferences/tokens?token_error="+tokenErrorCode(err), http.StatusSeeOther)
		return
	}
	h.setOwnerTokenViewCookie(w, r, created.ID)
	redirectTokenNotice(w, r, h.ConfigSnapshot(), "token-"+created.ID, "created")
}

// APICreateLinkedToken creates one owner-scoped automation token.
func (h *Handlers) APICreateLinkedToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	primary, status := h.primaryFromBearer(r)
	if status != 0 {
		h.tokenAuthFailure(w, r, status, "A primary owner token is required")
		return
	}
	input, err := readTokenInput(r)
	if err != nil {
		h.tokenError(w, r, http.StatusBadRequest, "Invalid token request")
		return
	}
	if input.Scope == "" {
		input.Scope = "read-write"
	}
	if input.Scope != "read" && input.Scope != "read-write" {
		h.tokenError(w, r, http.StatusBadRequest, "Invalid token scope")
		return
	}
	token, value, err := h.createLinked(primary.OwnerID, input, false, r)
	if err != nil {
		h.appLogger().Warn("linked_token.creation_failed", "reason", tokenErrorReason(err))
		h.tokenError(w, r, statusForTokenError(err), tokenErrorMessage(err))
		return
	}
	data := tokenJSON(token, time.Now().UTC())
	data["linked_token"] = value
	h.jsonResponse(w, map[string]interface{}{"ok": true, "data": data}, http.StatusCreated)
}

func (h *Handlers) createLinked(ownerID string, input tokenInput, allowCustomDate bool, r *http.Request) (store.APIToken, string, error) {
	name := strings.TrimSpace(input.Name)
	if name == "" || utf8.RuneCountInString(name) > 64 {
		return store.APIToken{}, "", errInvalidLinkedTokenInput
	}
	if h.ownerTokenVault == nil {
		return store.APIToken{}, "", errors.New("owner token encryption is unavailable")
	}
	if input.Expires == "custom" {
		if !allowCustomDate {
			return store.APIToken{}, "", errInvalidLinkedTokenInput
		}
		input.Expires = ""
		if input.ExpiresOn == "" {
			return store.APIToken{}, "", errInvalidLinkedTokenInput
		}
	}
	now := time.Now().UTC()
	expires, err := ownertoken.Expiry(input.Expires, input.ExpiresOn, now)
	if err != nil {
		return store.APIToken{}, "", fmt.Errorf("%w: %v", errInvalidLinkedTokenInput, err)
	}
	token, value, err := ownertoken.NewLinked(h.ownerTokenVault, ownerID, name, expires, now)
	if err != nil {
		return store.APIToken{}, "", err
	}
	scope := input.Scope
	if scope == "" {
		scope = "read-write"
	}
	if scope != "read" && scope != "read-write" {
		return store.APIToken{}, "", errInvalidLinkedTokenInput
	}
	token.Scope = scope
	maxLinked := h.ConfigSnapshot().Server.Tokens.MaxLinked
	if maxLinked < 1 {
		maxLinked = 25
	}
	if err := h.Database().CreateLinkedTokenWithAudit(token, maxLinked, auditOwnerRequest(r, ownerID)); err != nil {
		return store.APIToken{}, "", err
	}
	return token, value, nil
}

// RevealLinkedToken arms a one-page reveal for a linked token.
func (h *Handlers) RevealLinkedToken(w http.ResponseWriter, r *http.Request) {
	primary, ok := h.primaryFromCookie(w, r)
	if !ok {
		h.redirect(w, r, "/server/preferences/tokens", http.StatusSeeOther)
		return
	}
	if token, found := h.ownerTokenByID(primary.OwnerID, chi.URLParam(r, "id")); found && token.Kind == "linked" {
		h.setOwnerTokenViewCookie(w, r, token.ID)
		recordAuditBestEffort(h.Database(), store.AuditEvent{Level: "info", Category: "auth", Action: "token.revealed", Source: auditRequestSource(r), ActorType: "owner", ActorID: primary.OwnerID, ActorIP: auditRequestIP(r), UserAgent: r.UserAgent(), TargetType: "owner_token", TargetID: token.Prefix, Success: true})
		redirectTokenAnchor(w, r, h.ConfigSnapshot(), "token-"+token.ID)
		return
	}
	h.redirect(w, r, "/server/preferences/tokens", http.StatusSeeOther)
}

// APIRevealLinkedToken returns a linked credential only to its primary token.
func (h *Handlers) APIRevealLinkedToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	primary, status := h.primaryFromBearer(r)
	if status != 0 {
		h.tokenAuthFailure(w, r, status, "A primary owner token is required")
		return
	}
	token, found := h.ownerTokenByID(primary.OwnerID, chi.URLParam(r, "id"))
	if !found || token.Kind != "linked" {
		h.tokenError(w, r, http.StatusNotFound, "Token not found")
		return
	}
	h.revealAPI(w, r, primary.OwnerID, token)
}

// RotatePrimaryToken replaces the primary credential without changing its owner.
func (h *Handlers) RotatePrimaryToken(w http.ResponseWriter, r *http.Request) {
	primary, ok := h.primaryFromCookie(w, r)
	if !ok {
		h.redirect(w, r, "/server/preferences/tokens", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil || r.Form.Get("confirm") != "1" {
		h.redirect(w, r, "/server/preferences/tokens?token_error=confirm", http.StatusSeeOther)
		return
	}
	h.rotateOwnerToken(w, r, primary, true)
}

// APIRotatePrimaryToken replaces the primary credential without changing its owner.
func (h *Handlers) APIRotatePrimaryToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	primary, status := h.primaryFromBearer(r)
	if status != 0 {
		h.tokenAuthFailure(w, r, status, "A primary owner token is required")
		return
	}
	h.rotateOwnerToken(w, r, primary, false)
}

// RevokePrimaryToken deletes the owner after the browser confirms the suffix.
func (h *Handlers) RevokePrimaryToken(w http.ResponseWriter, r *http.Request) {
	primary, ok := h.primaryFromCookie(w, r)
	if !ok {
		h.redirect(w, r, "/server/preferences/tokens", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil || r.Form.Get("last4") != primary.Last4 {
		w.Header().Set("Location", prefixRequestPath(r, h.ConfigSnapshot(), "/server/preferences/tokens?token_error=confirm"))
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	if err := h.Database().DeleteTokenOwnerWithAudit(primary.OwnerID, auditOwnerRequest(r, primary.OwnerID)); err != nil {
		h.redirect(w, r, "/server/preferences/tokens?token_error=action", http.StatusSeeOther)
		return
	}
	h.clearOwnerTokenCookie(w, r)
	clearSiteDataForTokenRevocation(h, w)
	http.Redirect(w, r, prefixRequestPath(r, h.ConfigSnapshot(), "/server/preferences/tokens?notice=revoked"), http.StatusSeeOther)
}

// APIRevokePrimaryToken deletes the owner and cascades its linked credentials.
func (h *Handlers) APIRevokePrimaryToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	primary, status := h.primaryFromBearer(r)
	if status != 0 {
		h.tokenAuthFailure(w, r, status, "A primary owner token is required")
		return
	}
	if err := h.Database().DeleteTokenOwnerWithAudit(primary.OwnerID, auditOwnerRequest(r, primary.OwnerID)); err != nil {
		h.tokenError(w, r, http.StatusInternalServerError, "Unable to revoke owner token")
		return
	}
	h.clearOwnerTokenCookie(w, r)
	clearSiteDataForTokenRevocation(h, w)
	h.jsonResponse(w, map[string]interface{}{"ok": true, "data": map[string]string{"id": primary.ID, "status": "revoked"}}, http.StatusOK)
}

func (h *Handlers) rotateOwnerToken(w http.ResponseWriter, r *http.Request, primary *store.APIToken, web bool) {
	replacement, value, err := ownertoken.NewReplacement(h.ownerTokenVault, *primary)
	if err != nil {
		h.tokenError(w, r, http.StatusInternalServerError, "Unable to rotate token")
		return
	}
	now := time.Now().UTC()
	if err := h.Database().ReplaceTokenValueWithAudit(primary.OwnerID, primary.ID, replacement, now, auditOwnerRequest(r, primary.OwnerID)); err != nil {
		h.tokenError(w, r, http.StatusInternalServerError, "Unable to rotate token")
		return
	}
	if web {
		h.setOwnerTokenCookie(w, value, now, r)
		h.setOwnerTokenViewCookie(w, r, "primary")
		redirectTokenNotice(w, r, h.ConfigSnapshot(), "primary", "rotated")
		return
	}
	data := tokenJSON(replacement, now)
	data["owner_token"] = value
	h.jsonResponse(w, map[string]interface{}{"ok": true, "data": data}, http.StatusOK)
}

// RotateLinkedToken replaces one linked credential in place.
func (h *Handlers) RotateLinkedToken(w http.ResponseWriter, r *http.Request) {
	h.linkedTokenAction(w, r, "rotate", true)
}

// APIRotateLinkedToken replaces one linked credential in place.
func (h *Handlers) APIRotateLinkedToken(w http.ResponseWriter, r *http.Request) {
	h.linkedTokenAction(w, r, "rotate", false)
}

// UpdateLinkedToken changes an automation token's name or expiry.
func (h *Handlers) UpdateLinkedToken(w http.ResponseWriter, r *http.Request) {
	h.linkedTokenAction(w, r, "update", true)
}

// APIUpdateLinkedToken changes an automation token's name or expiry.
func (h *Handlers) APIUpdateLinkedToken(w http.ResponseWriter, r *http.Request) {
	h.linkedTokenAction(w, r, "update", false)
}

// RevokeLinkedToken revokes one automation token.
func (h *Handlers) RevokeLinkedToken(w http.ResponseWriter, r *http.Request) {
	h.linkedTokenAction(w, r, "revoke", true)
}

// APIRevokeLinkedToken revokes one automation token.
func (h *Handlers) APIRevokeLinkedToken(w http.ResponseWriter, r *http.Request) {
	h.linkedTokenAction(w, r, "revoke", false)
}

func (h *Handlers) linkedTokenAction(w http.ResponseWriter, r *http.Request, action string, web bool) {
	if !web {
		w.Header().Set("Cache-Control", "no-store")
	}
	var primary *store.APIToken
	var status int
	if web {
		var ok bool
		primary, ok = h.primaryFromCookie(w, r)
		if !ok {
			h.redirect(w, r, "/server/preferences/tokens", http.StatusSeeOther)
			return
		}
	} else {
		primary, status = h.primaryFromBearer(r)
		if status != 0 {
			h.tokenAuthFailure(w, r, status, "A primary owner token is required")
			return
		}
	}
	token, found := h.ownerTokenByID(primary.OwnerID, chi.URLParam(r, "id"))
	if !found || token.Kind != "linked" || token.RevokedAt.Valid {
		h.tokenActionError(w, r, web, http.StatusNotFound, "Token not found")
		return
	}
	now := time.Now().UTC()
	switch action {
	case "rotate":
		replacement, value, err := ownertoken.NewReplacement(h.ownerTokenVault, token)
		if err != nil || h.Database().ReplaceTokenValueWithAudit(primary.OwnerID, token.ID, replacement, now, auditOwnerRequest(r, primary.OwnerID)) != nil {
			h.tokenActionError(w, r, web, http.StatusInternalServerError, "Unable to rotate token")
			return
		}
		if web {
			h.setOwnerTokenViewCookie(w, r, token.ID)
			redirectTokenNotice(w, r, h.ConfigSnapshot(), "token-"+token.ID, "rotated")
			return
		}
		data := tokenJSON(replacement, now)
		data["linked_token"] = value
		h.jsonResponse(w, map[string]interface{}{"ok": true, "data": data}, http.StatusOK)
	case "update":
		input, err := readTokenInput(r)
		if err != nil {
			h.tokenActionError(w, r, web, http.StatusBadRequest, "Invalid token request")
			return
		}
		if input.Scope != "" && input.Scope != token.Scope {
			h.tokenActionError(w, r, web, http.StatusBadRequest, "Token scope cannot be changed; revoke and create a new token")
			return
		}
		name := strings.TrimSpace(input.Name)
		if name != "" && (utf8.RuneCountInString(name) > 64 || name == "primary") {
			h.tokenActionError(w, r, web, http.StatusBadRequest, "Invalid token name")
			return
		}
		expires := token.ExpiresAt
		if input.Expires == "custom" {
			if !web {
				h.tokenActionError(w, r, false, http.StatusBadRequest, "Invalid token expiry")
				return
			}
			input.Expires = ""
			if input.ExpiresOn == "" {
				h.tokenActionError(w, r, web, http.StatusBadRequest, "Custom token expiry date is required")
				return
			}
		}
		if input.Expires != "" || input.ExpiresOn != "" {
			resolved, expiryErr := ownertoken.Expiry(input.Expires, input.ExpiresOn, now)
			if expiryErr != nil {
				h.tokenActionError(w, r, web, http.StatusBadRequest, "Invalid token expiry")
				return
			}
			expires = sql.NullInt64{}
			if resolved != nil {
				expires = sql.NullInt64{Int64: resolved.Unix(), Valid: true}
			}
		}
		if err := h.Database().UpdateLinkedTokenWithAudit(primary.OwnerID, token.ID, name, expires, auditOwnerRequest(r, primary.OwnerID)); err != nil {
			h.tokenActionError(w, r, web, statusForTokenError(err), tokenErrorMessage(err))
			return
		}
		updated := token
		if name != "" {
			updated.Name = name
		}
		updated.ExpiresAt = expires
		if web {
			redirectTokenNotice(w, r, h.ConfigSnapshot(), "token-"+token.ID, "renamed")
			return
		}
		h.jsonResponse(w, map[string]interface{}{"ok": true, "data": tokenJSON(updated, now)}, http.StatusOK)
	case "revoke":
		if err := h.Database().RevokeLinkedTokenWithAudit(primary.OwnerID, token.ID, now, auditOwnerRequest(r, primary.OwnerID)); err != nil {
			h.tokenActionError(w, r, web, http.StatusNotFound, "Token not found")
			return
		}
		clearSiteDataForTokenRevocation(h, w)
		if web {
			redirectTokenNotice(w, r, h.ConfigSnapshot(), "token-"+token.ID, "revoked")
			return
		}
		h.jsonResponse(w, map[string]interface{}{"ok": true, "data": map[string]string{"id": token.ID, "status": "revoked"}}, http.StatusOK)
	}
}

func (h *Handlers) revealAPI(w http.ResponseWriter, r *http.Request, primaryOwnerID string, token store.APIToken) {
	raw, err := h.openOwnerToken(token)
	if err != nil {
		h.tokenError(w, r, http.StatusInternalServerError, "Unable to reveal token")
		return
	}
	recordAuditBestEffort(h.Database(), store.AuditEvent{Level: "info", Category: "auth", Action: "token.revealed", Source: auditRequestSource(r), ActorType: "owner", ActorID: primaryOwnerID, ActorIP: auditRequestIP(r), UserAgent: r.UserAgent(), TargetType: "owner_token", TargetID: token.Prefix, Success: true})
	data := tokenJSON(token, time.Now().UTC())
	data["linked_token"] = raw
	h.jsonResponse(w, map[string]interface{}{"ok": true, "data": data}, http.StatusOK)
}

func (h *Handlers) ownerTokenByID(ownerID, id string) (store.APIToken, bool) {
	if id == "" || h.Database() == nil {
		return store.APIToken{}, false
	}
	tokens, err := h.Database().ListOwnerTokens(ownerID)
	if err != nil {
		return store.APIToken{}, false
	}
	for _, token := range tokens {
		if token.ID == id {
			return token, true
		}
	}
	return store.APIToken{}, false
}

func (h *Handlers) tokenActionError(w http.ResponseWriter, r *http.Request, web bool, status int, message string) {
	if web {
		w.Header().Set("Location", prefixRequestPath(r, h.ConfigSnapshot(), "/server/preferences/tokens?token_error=action"))
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	h.tokenError(w, r, status, message)
}

func (h *Handlers) tokenError(w http.ResponseWriter, r *http.Request, status int, message string) {
	code := "INTERNAL_ERROR"
	switch status {
	case http.StatusUnauthorized:
		code = "UNAUTHORIZED"
	case http.StatusForbidden:
		code = "FORBIDDEN"
	case http.StatusNotFound:
		code = "NOT_FOUND"
	case http.StatusBadRequest:
		code = "VALIDATION_FAILED"
	case http.StatusConflict:
		code = "CONFLICT"
	}
	h.apiError(w, r, status, code)
}

func readTokenInput(r *http.Request) (tokenInput, error) {
	var input tokenInput
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&input); err != nil {
			return tokenInput{}, err
		}
		return input, nil
	}
	if err := r.ParseForm(); err != nil {
		return tokenInput{}, err
	}
	input.Name, input.Scope, input.Expires, input.ExpiresOn = r.Form.Get("name"), r.Form.Get("scope"), r.Form.Get("expires"), r.Form.Get("expires_on")
	return input, nil
}

func statusForTokenError(err error) int {
	if errors.Is(err, store.ErrTokenNameConflict) || errors.Is(err, store.ErrTokenLimit) {
		return http.StatusConflict
	}
	if errors.Is(err, sql.ErrNoRows) {
		return http.StatusNotFound
	}
	if errors.Is(err, errInvalidLinkedTokenInput) {
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

func tokenErrorCode(err error) string {
	if errors.Is(err, store.ErrTokenNameConflict) || errors.Is(err, store.ErrTokenLimit) {
		return "conflict"
	}
	return "invalid"
}

func tokenErrorReason(err error) string {
	if errors.Is(err, errInvalidLinkedTokenInput) {
		return "invalid_input"
	}
	if errors.Is(err, store.ErrTokenNameConflict) {
		return "name_conflict"
	}
	if errors.Is(err, store.ErrTokenLimit) {
		return "token_limit"
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "not_found"
	}
	return "store_failure"
}

func tokenErrorMessage(err error) string {
	if errors.Is(err, store.ErrTokenLimit) {
		return "Linked token limit reached"
	}
	if errors.Is(err, store.ErrTokenNameConflict) {
		return "Token name already exists"
	}
	return "Invalid token request"
}
