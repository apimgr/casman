package handler

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/casman/src/common/httputil"
	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/i2p"
	"github.com/apimgr/casman/src/server/ownertoken"
	"github.com/apimgr/casman/src/server/requestinfo"
	"github.com/apimgr/casman/src/server/store"
	"github.com/apimgr/casman/src/server/template"
)

const authenticationResponseFloor = 100 * time.Millisecond

func padAuthenticationResponse(started time.Time) {
	if remaining := authenticationResponseFloor - time.Since(started); remaining > 0 {
		time.Sleep(remaining)
	}
}

const (
	OwnerTokenCookieName     = "casman_owner_token_htozfnmg"
	ownerTokenViewCookieName = "casman_token_view"
)

func auditRequestSource(r *http.Request) string {
	if source := requestinfo.Source(r.Context()); source != "" {
		return source
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		return "api"
	}
	return "web"
}

func auditOwnerRequest(r *http.Request, ownerID string) store.AuditMetadata {
	return store.AuditMetadata{Source: auditRequestSource(r), ActorType: "owner", ActorID: ownerID, ActorIP: auditRequestIP(r), UserAgent: r.UserAgent()}
}

func recordAuditBestEffort(db *store.DB, event store.AuditEvent) {
	if db == nil {
		return
	}
	if err := db.LogAudit(event); err != nil {
		log.Printf("WARN: could not record audit event %s", event.Action)
	}
}

func auditRequestIP(r *http.Request) string {
	if requestinfo.IsTorRequest(r.Context()) {
		if circuit := requestinfo.TorCircuitID(r.Context()); circuit != "" {
			return circuit
		}
		return "tor"
	}
	return clientAddress(r)
}

// OwnerTokenCookieMiddleware refreshes valid primary cookies and clears stale ones.
func (h *Handlers) OwnerTokenCookieMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			if cookie, err := r.Cookie(h.ownerTokenCookie); err == nil {
				if h.Database() == nil {
					h.recordAuthAttempt("owner_token", "failed")
					h.clearOwnerTokenCookie(w, r)
				} else if token, lookupErr := h.Database().TokenByHash(ownertoken.Hash(cookie.Value), time.Now().UTC()); lookupErr != nil || token.Kind != "primary" {
					h.recordAuthAttempt("owner_token", "failed")
					h.clearOwnerTokenCookie(w, r)
				} else {
					h.recordAuthAttempt("owner_token", "success")
					h.setOwnerTokenCookie(w, cookie.Value, time.Now().UTC(), r)
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// CreateOwnerToken issues an anonymous owner identity for a browser request.
func (h *Handlers) CreateOwnerToken(w http.ResponseWriter, r *http.Request) {
	h.issueOwnerToken(w, r, false)
}

// APICreateOwnerToken issues an anonymous owner identity for an API request.
func (h *Handlers) APICreateOwnerToken(w http.ResponseWriter, r *http.Request) {
	h.issueOwnerToken(w, r, true)
}

// OwnerTokens renders the browser token-management page.
func (h *Handlers) OwnerTokens(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	language := h.LanguageForRequest(r)
	data := template.OwnerTokensData{Title: i18n.Translate(language, "server_ui.owner_tokens_title"), Linked: []template.OwnerTokenItem{}, ResourceLabelPlural: i18n.Translate(language, "server_ui.man_pages")}
	switch r.URL.Query().Get("notice") {
	case "created":
		data.NoticeKey = "server_ui.token_created"
	case "rotated":
		data.NoticeKey = "server_ui.token_rotated"
	case "renamed":
		data.NoticeKey = "server_ui.token_renamed"
	case "revoked":
		data.NoticeKey = "server_ui.token_revoked"
	case "merged":
		count, countErr := strconv.Atoi(r.URL.Query().Get("count"))
		if countErr == nil && count >= 0 {
			data.NoticeText = i18n.TranslateFormat(language, "server_ui.token_merged_notice", map[string]string{"count": i18n.FormatInteger(count, language), "resources": data.ResourceLabelPlural})
		}
	case "merge_limit":
		maxLinked, maxErr := strconv.Atoi(r.URL.Query().Get("max"))
		activeLinked, activeErr := strconv.Atoi(r.URL.Query().Get("count"))
		if maxErr == nil && activeErr == nil && maxLinked > 0 && activeLinked > maxLinked {
			data.NoticeText = i18n.TranslateFormat(language, "server_ui.token_merge_limit", map[string]string{"max": i18n.FormatInteger(maxLinked, language), "count": i18n.FormatInteger(activeLinked, language)})
		}
	case "invalid_restore":
		data.NoticeKey = "server_ui.token_restore_invalid"
	}
	cookie, err := r.Cookie(h.ownerTokenCookie)
	if err == nil && cookie.Value != "" && h.Database() != nil {
		primary, lookupErr := h.Database().TokenByHash(ownertoken.Hash(cookie.Value), time.Now().UTC())
		if lookupErr == nil && primary.Kind == "primary" {
			if r.Method != http.MethodHead {
				h.setOwnerTokenCookie(w, cookie.Value, time.Now().UTC(), r)
			}
			data.HasOwner = true
			data.Primary = tokenPageItem(*primary, time.Now().UTC(), r, h.LanguageForRequest(r))
			if tokens, listErr := h.Database().ListOwnerTokens(primary.OwnerID); listErr == nil {
				for _, token := range tokens {
					if token.Kind == "linked" {
						data.Linked = append(data.Linked, tokenPageItem(token, time.Now().UTC(), r, h.LanguageForRequest(r)))
					}
				}
			}
			if view, viewErr := r.Cookie(ownerTokenViewCookieName); viewErr == nil && r.Method != http.MethodHead {
				http.SetCookie(w, &http.Cookie{Name: ownerTokenViewCookieName, Value: "", Path: prefixRequestPath(r, h.ConfigSnapshot(), "/server/preferences/tokens"), MaxAge: 0, Expires: time.Unix(1, 0), HttpOnly: true, Secure: !i2p.IsI2PRequest(r), SameSite: http.SameSiteStrictMode})
				card, nonce, expiry, valid := h.parseOwnerTokenViewCookie(view.Value, time.Now().UTC())
				consumed := valid && h.Database().ConsumeTokenViewNonce(r.Context(), nonce, expiry) == nil
				if consumed && card == "primary" {
					if raw, openErr := h.openOwnerToken(*primary); openErr == nil {
						data.RevealValue = raw
						w.Header().Set("Cache-Control", "no-store")
					}
				} else if consumed {
					if linked, found := h.ownerTokenByID(primary.OwnerID, card); found && linked.Kind == "linked" {
						if raw, openErr := h.openOwnerToken(linked); openErr == nil {
							for index := range data.Linked {
								if data.Linked[index].ID == linked.ID {
									data.Linked[index].Revealed = raw
								}
							}
							w.Header().Set("Cache-Control", "no-store")
						}
					}
				}
			}
		} else if r.Method != http.MethodHead {
			h.clearOwnerTokenCookie(w, r)
		}
	}
	h.renderTemplate(w, r, "owner_tokens.html", data, http.StatusOK)
}

// RestoreOwnerToken attaches a valid primary token to this browser.
func (h *Handlers) RestoreOwnerToken(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padAuthenticationResponse(started)
	w.Header().Set("Cache-Control", "no-store")
	if err := r.ParseForm(); err != nil {
		h.redirect(w, r, "/server/preferences/tokens?notice=invalid_restore", http.StatusSeeOther)
		return
	}
	value := strings.TrimSpace(r.Form.Get("token"))
	if len(value) != 36 || !strings.HasPrefix(value, "own_") || h.Database() == nil {
		h.redirect(w, r, "/server/preferences/tokens?notice=invalid_restore", http.StatusSeeOther)
		return
	}
	token, err := h.Database().TokenByHash(ownertoken.Hash(value), time.Now().UTC())
	if err != nil || token.Kind != "primary" {
		h.redirect(w, r, "/server/preferences/tokens?notice=invalid_restore", http.StatusSeeOther)
		return
	}
	now := time.Now().UTC()
	if currentCookie, cookieErr := r.Cookie(h.ownerTokenCookie); cookieErr == nil && currentCookie.Value != "" {
		current, currentErr := h.Database().TokenByHash(ownertoken.Hash(currentCookie.Value), now)
		if currentErr == nil && current.Kind == "primary" {
			if current.OwnerID != token.OwnerID {
				language := h.LanguageForRequest(r)
				mergeName := i18n.TranslateFormat(language, "server_ui.linked_from_this_browser", map[string]string{"date": i18n.FormatDate(r, now, language)})
				merged, mergeErr := h.Database().MergeTokenOwner(current.OwnerID, token.OwnerID, mergeName, h.ConfigSnapshot().Server.Tokens.MaxLinked, now, auditOwnerRequest(r, current.OwnerID))
				var limitErr *store.TokenMergeLimitError
				if errors.As(mergeErr, &limitErr) {
					h.redirect(w, r, "/server/preferences/tokens?notice=merge_limit&max="+strconv.Itoa(limitErr.MaxLinked)+"&count="+strconv.Itoa(limitErr.ActiveLinked), http.StatusSeeOther)
					return
				}
				if mergeErr != nil {
					log.Printf("WARN: could not merge restored owner token")
					h.redirect(w, r, "/server/preferences/tokens?notice=invalid_restore", http.StatusSeeOther)
					return
				}
				h.setOwnerTokenCookie(w, value, now, r)
				h.redirect(w, r, "/server/preferences/tokens?notice=merged&count="+strconv.Itoa(merged.ResourcesMoved)+"#primary", http.StatusSeeOther)
				return
			}
		}
	}
	h.setOwnerTokenCookie(w, value, now, r)
	recordAuditBestEffort(h.Database(), store.AuditEvent{Level: "info", Category: "auth", Action: "token.restored", Source: auditRequestSource(r), ActorType: "owner", ActorID: token.OwnerID, ActorIP: auditRequestIP(r), UserAgent: r.UserAgent(), TargetType: "owner_token", TargetID: token.Prefix, Success: true})
	redirectTokenAnchor(w, r, h.ConfigSnapshot(), "primary")
}

// RevealOwnerToken arms one page load to reveal the primary token.
func (h *Handlers) RevealOwnerToken(w http.ResponseWriter, r *http.Request) {
	primary, ok := h.primaryFromCookie(w, r)
	if !ok {
		h.redirect(w, r, "/server/preferences/tokens", http.StatusSeeOther)
		return
	}
	h.setOwnerTokenViewCookie(w, r, "primary")
	recordAuditBestEffort(h.Database(), store.AuditEvent{Level: "info", Category: "auth", Action: "token.revealed", Source: auditRequestSource(r), ActorType: "owner", ActorID: primary.OwnerID, ActorIP: auditRequestIP(r), UserAgent: r.UserAgent(), TargetType: "owner_token", TargetID: primary.Prefix, Success: true})
	redirectTokenAnchor(w, r, h.ConfigSnapshot(), "primary")
}

// ForgetOwnerToken removes this browser's owner credential without revoking it.
func (h *Handlers) ForgetOwnerToken(w http.ResponseWriter, r *http.Request) {
	h.clearOwnerTokenCookie(w, r)
	w.Header().Set("Clear-Site-Data", `"storage"`)
	h.redirect(w, r, "/server/preferences/tokens", http.StatusSeeOther)
}

// APIOwnerTokens returns primary and linked token metadata to the primary token.
func (h *Handlers) APIOwnerTokens(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	primary, status := h.primaryFromBearer(r)
	if status != 0 {
		h.tokenAuthFailure(w, r, status, "A primary owner token is required")
		return
	}
	tokens, err := h.Database().ListOwnerTokens(primary.OwnerID)
	if err != nil {
		h.apiError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR")
		return
	}
	var primaryItem map[string]interface{}
	linked := make([]map[string]interface{}, 0, len(tokens))
	for _, token := range tokens {
		item := tokenJSON(token, time.Now().UTC())
		if token.Kind == "primary" {
			primaryItem = item
		} else {
			linked = append(linked, item)
		}
	}
	h.jsonResponse(w, map[string]interface{}{"ok": true, "data": map[string]interface{}{"primary": primaryItem, "linked": linked, "max_linked": h.ConfigSnapshot().Server.Tokens.MaxLinked}}, http.StatusOK)
}

// APIRevealOwnerToken returns the primary credential in a no-store response.
func (h *Handlers) APIRevealOwnerToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	primary, status := h.primaryFromBearer(r)
	if status != 0 {
		h.tokenAuthFailure(w, r, status, "A primary owner token is required")
		return
	}
	raw, err := h.openOwnerToken(*primary)
	if err != nil {
		h.apiError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR")
		return
	}
	recordAuditBestEffort(h.Database(), store.AuditEvent{Level: "info", Category: "auth", Action: "token.revealed", Source: auditRequestSource(r), ActorType: "owner", ActorID: primary.OwnerID, ActorIP: auditRequestIP(r), UserAgent: r.UserAgent(), TargetType: "owner_token", TargetID: primary.Prefix, Success: true})
	data := tokenJSON(*primary, time.Now().UTC())
	data["owner_token"] = raw
	h.jsonResponse(w, map[string]interface{}{"ok": true, "data": data}, http.StatusOK)
}

func (h *Handlers) openOwnerToken(token store.APIToken) (string, error) {
	raw, usedPrevious, err := ownertoken.OpenWithRotation(h.ownerTokenVault, token.Encrypted)
	if err != nil || !usedPrevious {
		return raw, err
	}
	updated, err := ownertoken.Seal(h.ownerTokenVault, raw)
	if err != nil {
		return "", err
	}
	if err := h.Database().UpdateTokenEncrypted(token.ID, token.Encrypted, updated); err != nil {
		return "", err
	}
	return raw, nil
}

func (h *Handlers) primaryFromCookie(w http.ResponseWriter, r *http.Request) (*store.APIToken, bool) {
	started := time.Now()
	defer padAuthenticationResponse(started)
	cookie, err := r.Cookie(h.ownerTokenCookie)
	if err != nil || h.Database() == nil {
		return nil, false
	}
	token, err := h.Database().TokenByHash(ownertoken.Hash(cookie.Value), time.Now().UTC())
	if err != nil || token.Kind != "primary" {
		h.clearOwnerTokenCookie(w, r)
		return nil, false
	}
	h.setOwnerTokenCookie(w, cookie.Value, time.Now().UTC(), r)
	return token, true
}

// RateLimitOwnerID returns a validated owner id for strict token actions.
func (h *Handlers) RateLimitOwnerID(r *http.Request) string {
	if h.Database() == nil || r == nil {
		return ""
	}
	var value string
	if strings.HasPrefix(r.URL.Path, "/api/") {
		value = bearerToken(r.Header.Get("Authorization"))
	} else if cookie, err := r.Cookie(h.ownerTokenCookie); err == nil {
		value = cookie.Value
	}
	if value == "" {
		return ""
	}
	token, err := h.Database().TokenByHash(ownertoken.Hash(value), time.Now().UTC())
	if err != nil || token.Kind != "primary" && token.Kind != "linked" {
		return ""
	}
	return token.OwnerID
}

// RateLimitCredentialID returns a credential hash only when the Bearer token
// is currently valid.
func (h *Handlers) RateLimitCredentialID(r *http.Request) string {
	if r == nil {
		return ""
	}
	value := bearerToken(r.Header.Get("Authorization"))
	if value == "" {
		return ""
	}
	if _, status := h.tokenFromBearerUnrecorded(r); status != 0 {
		return ""
	}
	return "token:" + ownertoken.Hash(value)
}

func (h *Handlers) primaryFromBearer(r *http.Request) (*store.APIToken, int) {
	token, status := h.tokenFromBearer(r)
	if status != 0 {
		return nil, status
	}
	if token.Kind != "primary" {
		return nil, http.StatusForbidden
	}
	return token, 0
}

func (h *Handlers) tokenFromBearer(r *http.Request) (*store.APIToken, int) {
	started := time.Now()
	token, status := h.tokenFromBearerUnrecorded(r)
	method := "api_token"
	if strings.HasPrefix(bearerToken(r.Header.Get("Authorization")), "own_") {
		method = "owner_token"
	}
	outcome := "success"
	if status != 0 {
		outcome = "failed"
		if status == http.StatusUnauthorized && httputil.IsOurCLIClient(r) {
			h.auditCLIRejectedToken(r)
		}
	}
	h.recordAuthAttempt(method, outcome)
	padAuthenticationResponse(started)
	return token, status
}

func (h *Handlers) auditCLIRejectedToken(r *http.Request) {
	value := bearerToken(r.Header.Get("Authorization"))
	if len(value) > 12 {
		value = value[:12]
	}
	prefixHash := sha256.Sum256([]byte(value))
	details := `{"token_prefix_sha256":"` + hex.EncodeToString(prefixHash[:4]) + `"}`
	recordAuditBestEffort(h.Database(), store.AuditEvent{
		Level:     "warning",
		Category:  "auth",
		Action:    "cli.token_rejected",
		Source:    "cli",
		ActorType: "anonymous",
		UserAgent: r.UserAgent(),
		Details:   details,
		Success:   false,
	})
}

func (h *Handlers) recordAuthAttempt(method, outcome string) {
	if h != nil && h.metrics != nil {
		h.metrics.RecordAuthAttempt(method, outcome)
	}
}

func (h *Handlers) tokenFromBearerUnrecorded(r *http.Request) (*store.APIToken, int) {
	value := bearerToken(r.Header.Get("Authorization"))
	if value == "" {
		return nil, http.StatusUnauthorized
	}
	if h.hasOperatorToken {
		candidate := sha256.Sum256([]byte(value))
		if subtle.ConstantTimeCompare(candidate[:], h.operatorTokenHash[:]) == 1 {
			return &store.APIToken{Kind: "operator", Prefix: "adm_"}, 0
		}
	}
	if h.Database() == nil {
		return nil, http.StatusUnauthorized
	}
	token, err := h.Database().TokenByHash(ownertoken.Hash(value), time.Now().UTC())
	if err != nil {
		return nil, http.StatusUnauthorized
	}
	return token, 0
}

// APIAuthCheck reports the kind of a valid Bearer credential without echoing it.
func (h *Handlers) APIAuthCheck(w http.ResponseWriter, r *http.Request) {
	token, status := h.tokenFromBearer(r)
	if status != 0 {
		w.Header().Set("WWW-Authenticate", bearerChallenge(bearerToken(r.Header.Get("Authorization")) != ""))
		h.apiError(w, r, http.StatusUnauthorized, "UNAUTHORIZED")
		return
	}
	kind := token.Kind
	if kind == "primary" || kind == "linked" {
		kind = "owner"
	}
	h.jsonResponse(w, map[string]interface{}{"ok": true, "data": map[string]string{"kind": kind}}, http.StatusOK)
}

func bearerChallenge(_ bool) string {
	return `Bearer realm="` + config.ProjectName + `"`
}

func (h *Handlers) tokenAuthFailure(w http.ResponseWriter, r *http.Request, status int, message string) {
	switch status {
	case http.StatusUnauthorized:
		w.Header().Set("WWW-Authenticate", bearerChallenge(bearerToken(r.Header.Get("Authorization")) != ""))
	case http.StatusForbidden:
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
	}
	h.tokenError(w, r, status, message)
}

func (h *Handlers) clearOwnerTokenCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: h.ownerTokenCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: !i2p.IsI2PRequest(r), SameSite: http.SameSiteStrictMode})
}

func redirectTokenAnchor(w http.ResponseWriter, r *http.Request, cfg *config.Config, anchor string) {
	w.Header().Set("Location", prefixRequestPath(r, cfg, "/server/preferences/tokens#"+url.PathEscape(anchor)))
	w.WriteHeader(http.StatusSeeOther)
}

func redirectTokenNotice(w http.ResponseWriter, r *http.Request, cfg *config.Config, anchor, notice string) {
	target := prefixRequestPath(r, cfg, "/server/preferences/tokens?notice="+url.QueryEscape(notice)+"#"+url.PathEscape(anchor))
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusSeeOther)
}

func tokenItem(token store.APIToken, now time.Time) template.OwnerTokenItem {
	status := "active"
	if token.RevokedAt.Valid {
		status = "revoked"
	} else if token.ExpiresAt.Valid && token.ExpiresAt.Int64 <= now.Unix() {
		status = "expired"
	}
	created := time.Unix(token.CreatedAt, 0).UTC().Format(time.RFC3339)
	lastUsed, expires := "Never", "Never"
	if token.LastUsedAt.Valid {
		lastUsed = time.Unix(token.LastUsedAt.Int64, 0).UTC().Format(time.RFC3339)
	}
	if token.ExpiresAt.Valid {
		expires = time.Unix(token.ExpiresAt.Int64, 0).UTC().Format(time.RFC3339)
	}
	return template.OwnerTokenItem{ID: token.ID, Name: token.Name, Kind: token.Kind, Scope: token.Scope, Masked: "own_••••••••••••••••••••••••" + token.Last4, CreatedAt: created, LastUsed: lastUsed, ExpiresAt: expires, Status: status, Last4: token.Last4}
}

func tokenPageItem(token store.APIToken, now time.Time, r *http.Request, lang string) template.OwnerTokenItem {
	item := tokenItem(token, now)
	item.CreatedAt = i18n.FormatTime(r, time.Unix(token.CreatedAt, 0), lang)
	item.LastUsed = i18n.Translate(lang, "server_ui.never")
	if token.LastUsedAt.Valid {
		item.LastUsed = i18n.FormatTime(r, time.Unix(token.LastUsedAt.Int64, 0), lang)
	}
	item.ExpiresAt = i18n.Translate(lang, "server_ui.never")
	if token.ExpiresAt.Valid {
		item.ExpiresAt = i18n.FormatTime(r, time.Unix(token.ExpiresAt.Int64, 0), lang)
	}
	return item
}

func tokenJSON(token store.APIToken, now time.Time) map[string]interface{} {
	item := tokenItem(token, now)
	var lastUsed, expires interface{}
	if token.LastUsedAt.Valid {
		lastUsed = time.Unix(token.LastUsedAt.Int64, 0).UTC().Format(time.RFC3339)
	}
	if token.ExpiresAt.Valid {
		expires = time.Unix(token.ExpiresAt.Int64, 0).UTC().Format(time.RFC3339)
	}
	return map[string]interface{}{
		"id": item.ID, "name": item.Name, "kind": item.Kind, "scope": token.Scope,
		"token_masked": item.Masked, "created_at": item.CreatedAt,
		"last_used_at": lastUsed, "expires_at": expires, "status": item.Status,
	}
}

func (h *Handlers) issueOwnerToken(w http.ResponseWriter, r *http.Request, api bool) {
	started := time.Now()
	defer padAuthenticationResponse(started)
	w.Header().Set("Cache-Control", "no-store")
	if h.Database() == nil || h.ownerTokenVault == nil || h.ownerTokenCookieAge <= 0 {
		h.apiError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE")
		return
	}
	if token := bearerToken(r.Header.Get("Authorization")); token != "" {
		if _, err := h.Database().TokenByHash(ownertoken.Hash(token), time.Now().UTC()); err == nil {
			h.apiError(w, r, http.StatusConflict, "CONFLICT")
			return
		}
	}
	if !api {
		if cookie, err := r.Cookie(h.ownerTokenCookie); err == nil && cookie.Value != "" {
			if current, lookupErr := h.Database().TokenByHash(ownertoken.Hash(cookie.Value), time.Now().UTC()); lookupErr == nil && current.Kind == "primary" {
				h.setOwnerTokenCookie(w, cookie.Value, time.Now().UTC(), r)
				redirectTokenAnchor(w, r, h.ConfigSnapshot(), "primary")
				return
			}
		}
	}
	now := time.Now().UTC()
	owner, value, err := ownertoken.NewPrimary(h.ownerTokenVault, now)
	if err != nil {
		h.apiError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR")
		return
	}
	if err := h.Database().CreateTokenOwnerWithAudit(owner, store.AuditMetadata{Source: auditRequestSource(r), ActorType: "anonymous", ActorIP: auditRequestIP(r), UserAgent: r.UserAgent()}); err != nil {
		h.apiError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR")
		return
	}
	if api {
		h.jsonResponse(w, map[string]interface{}{"ok": true, "data": map[string]string{"owner_token": value}}, http.StatusCreated)
		return
	}
	h.setOwnerTokenCookie(w, value, now, r)
	h.setOwnerTokenViewCookie(w, r, "primary")
	redirectTokenNotice(w, r, h.ConfigSnapshot(), "primary", "created")
}

func (h *Handlers) setOwnerTokenCookie(w http.ResponseWriter, token string, now time.Time, r *http.Request) {
	maxAge := h.ownerTokenCookieAge
	http.SetCookie(w, &http.Cookie{
		Name: h.ownerTokenCookie, Value: token, Path: "/", MaxAge: maxAge,
		Expires: now.Add(time.Duration(maxAge) * time.Second), HttpOnly: true,
		Secure: !i2p.IsI2PRequest(r), SameSite: http.SameSiteStrictMode,
	})
}

func (h *Handlers) setOwnerTokenViewCookie(w http.ResponseWriter, r *http.Request, value string) {
	signed, err := h.signOwnerTokenViewCookie(value, time.Now().UTC())
	if err != nil {
		log.Printf("WARN: could not prepare one-time token reveal")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: ownerTokenViewCookieName, Value: signed, Path: prefixRequestPath(r, h.ConfigSnapshot(), "/server/preferences/tokens"), MaxAge: 60, Expires: time.Now().UTC().Add(time.Minute), HttpOnly: true, Secure: !i2p.IsI2PRequest(r), SameSite: http.SameSiteStrictMode})
}

func bearerToken(value string) string {
	parts := strings.Fields(value)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return parts[1]
}
