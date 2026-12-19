package handler

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type ownerTokenViewClaim struct {
	card   string
	nonce  string
	expiry int64
}

func (h *Handlers) signOwnerTokenViewCookie(card string, now time.Time) (string, error) {
	if h == nil || h.ownerTokenViewKeys == nil || strings.TrimSpace(card) == "" || strings.Contains(card, ".") {
		return "", fmt.Errorf("one-time token reveal is unavailable")
	}
	current, _, err := h.ownerTokenViewKeys()
	if err != nil || len(current) != 32 {
		return "", fmt.Errorf("cookie signing key is unavailable")
	}
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return "", err
	}
	claim := ownerTokenViewClaim{card: card, nonce: base64.RawURLEncoding.EncodeToString(nonceBytes), expiry: now.Add(time.Minute).Unix()}
	payload := claim.card + "." + claim.nonce + "." + strconv.FormatInt(claim.expiry, 10)
	encoded := base64.RawURLEncoding.EncodeToString([]byte(payload))
	return encoded + "." + ownerTokenViewMAC(current, payload), nil
}

func (h *Handlers) parseOwnerTokenViewCookie(value string, now time.Time) (string, string, int64, bool) {
	if h == nil || h.ownerTokenViewKeys == nil {
		return "", "", 0, false
	}
	parts := strings.Split(value, ".")
	if len(parts) != 2 {
		return "", "", 0, false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", "", 0, false
	}
	current, previous, err := h.ownerTokenViewKeys()
	if err != nil || !verifyOwnerTokenViewMAC(current, string(payloadBytes), parts[1]) && !verifyOwnerTokenViewMAC(previous, string(payloadBytes), parts[1]) {
		return "", "", 0, false
	}
	claimParts := strings.Split(string(payloadBytes), ".")
	if len(claimParts) != 3 || claimParts[0] == "" || claimParts[1] == "" {
		return "", "", 0, false
	}
	expiry, err := strconv.ParseInt(claimParts[2], 10, 64)
	if err != nil || expiry <= now.Unix() {
		return "", "", 0, false
	}
	return claimParts[0], claimParts[1], expiry, true
}

func verifyOwnerTokenViewMAC(key []byte, payload, signature string) bool {
	if len(key) != 32 {
		return false
	}
	want := ownerTokenViewMAC(key, payload)
	return hmac.Equal([]byte(want), []byte(signature))
}

func ownerTokenViewMAC(key []byte, payload string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("v1." + payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
