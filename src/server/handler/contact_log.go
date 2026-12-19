package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	serverlogging "github.com/casapps/casman/src/server/logging"
	"github.com/casapps/casman/src/server/store"
)

func (e *contactEngine) checkLimits(r *http.Request, email string, count bool) string {
	now := time.Now()
	window, err := time.ParseDuration(e.config.Antispam.Window)
	if err != nil || window <= 0 {
		window = time.Hour
	}
	keys := []string{"global", "email:" + strings.ToLower(strings.TrimSpace(email))}
	if !isAnonymousRequest(r) {
		keys = append(keys, "ip:"+auditRequestIP(r))
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, key := range keys {
		cutoff := now.Add(-window)
		retained := e.counts[key][:0]
		for _, at := range e.counts[key] {
			if at.After(cutoff) {
				retained = append(retained, at)
			}
		}
		e.counts[key] = retained
		limit := e.config.Antispam.Global
		if strings.HasPrefix(key, "email:") {
			limit = e.config.Antispam.PerEmail
		}
		if strings.HasPrefix(key, "ip:") {
			limit = e.config.Antispam.PerIP
		}
		if limit > 0 && len(retained) >= limit {
			if strings.HasPrefix(key, "email:") {
				return "rate_email"
			}
			if strings.HasPrefix(key, "ip:") {
				return "rate_ip"
			}
			return "rate_global"
		}
	}
	if count {
		for _, key := range keys {
			e.counts[key] = append(e.counts[key], now)
		}
	}
	return ""
}

func clientAddress(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func (e *contactEngine) logBlocked(r *http.Request, reason string) {
	if reason == "honeypot" || reason == "captcha" || reason == "content" || reason == "markup" || reason == "origin" || reason == "duplicate" || reason == "replay" {
		e.addStrike(r, time.Now())
	}
	log.Printf("contact.spam_blocked reason=%s ip=%s", reason, auditRequestIP(r))
}

func (e *contactEngine) logInvalidSecurityID(r *http.Request, value string) {
	digest := sha256.Sum256([]byte(value))
	userAgent := strings.Map(func(char rune) rune {
		if char < 32 || char == 127 {
			return -1
		}
		return char
	}, r.UserAgent())
	e.securityAudit(r, "security.security_id_invalid", "warn", false, map[string]string{
		"reason": "invalid_or_expired_id", "user_agent": userAgent,
		"supplied_hash_prefix": hex.EncodeToString(digest[:4]),
	})
}

func (e *contactEngine) securityAudit(r *http.Request, action, level string, success bool, details map[string]string) {
	if e.securityLog != nil {
		endpoint := ""
		if r != nil && r.URL != nil {
			endpoint = r.URL.Path
		}
		if err := e.securityLog(serverlogging.SecurityEvent{
			Name: action, RemoteIP: auditRequestIP(r), Endpoint: endpoint,
			Reason: details["reason"], Details: details,
		}); err != nil {
			log.Printf("WARN: write security log event %s: %v", action, err)
		}
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		log.Printf("WARN: encode security audit event %s: %v", action, err)
		return
	}
	if e.audit == nil {
		log.Printf("WARN: authoritative audit log is unavailable for %s", action)
		return
	}
	event := store.AuditEvent{Level: level, Category: "security", Action: action, Source: auditRequestSource(r), ActorType: "anonymous", ActorIP: auditRequestIP(r), UserAgent: r.UserAgent(), Details: string(encoded), Success: success}
	if err := e.audit(event); err != nil {
		log.Printf("WARN: write security audit event %s: %v", action, err)
	}
}

func cleanLog(value string) string {
	value = strings.Map(func(char rune) rune {
		if char < 32 || char == 127 {
			return -1
		}
		return char
	}, value)
	if len(value) > 100 {
		return value[:100]
	}
	return value
}
