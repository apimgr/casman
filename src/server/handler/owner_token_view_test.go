package handler

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestOwnerTokenViewCookieRequiresValidCurrentOrGraceSignature(t *testing.T) {
	oldKey := bytes.Repeat([]byte{0x31}, 32)
	newKey := bytes.Repeat([]byte{0x42}, 32)
	h := newTestHandlers(t)
	h.SetOwnerTokenViewKeys(func() ([]byte, []byte, error) { return oldKey, nil, nil })
	now := time.Now().UTC()
	cookie, err := h.signOwnerTokenViewCookie("primary", now)
	if err != nil {
		t.Fatal(err)
	}
	h.SetOwnerTokenViewKeys(func() ([]byte, []byte, error) { return newKey, oldKey, nil })
	card, nonce, expiry, valid := h.parseOwnerTokenViewCookie(cookie, now)
	if !valid || card != "primary" || nonce == "" || expiry != now.Add(time.Minute).Unix() {
		t.Fatalf("grace-signed view claim = %q, %q, %d, valid=%t", card, nonce, expiry, valid)
	}
	parts := strings.Split(cookie, ".")
	firstSignatureByte := "A"
	if strings.HasPrefix(parts[1], "A") {
		firstSignatureByte = "B"
	}
	tampered := parts[0] + "." + firstSignatureByte + parts[1][1:]
	if _, _, _, ok := h.parseOwnerTokenViewCookie(tampered, now); ok {
		t.Fatal("tampered view cookie signature was accepted")
	}
	if _, _, _, ok := h.parseOwnerTokenViewCookie(cookie, now.Add(2*time.Minute)); ok {
		t.Fatal("expired view cookie was accepted")
	}
}

func TestOwnerTokenViewCookieCannotBeUnsigned(t *testing.T) {
	h := newTestHandlers(t)
	if _, _, _, ok := h.parseOwnerTokenViewCookie("primary", time.Now().UTC()); ok {
		t.Fatal("unsigned legacy view cookie was accepted")
	}
	if _, err := h.signOwnerTokenViewCookie("primary", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
}
