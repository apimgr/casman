package ownertoken

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/secret"
)

func TestNewPrimaryRoundTripsEncryptedToken(t *testing.T) {
	vault, err := secret.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	owner, value, err := NewPrimary(vault, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(value) != 36 || !strings.HasPrefix(value, "own_") || owner.Token.Hash != Hash(value) {
		t.Fatalf("generated token metadata is invalid: %#v", owner.Token)
	}
	if recovered, err := Open(vault, owner.Token.Encrypted); err != nil || recovered != value {
		t.Fatalf("Open() = %q, %v; want generated token", recovered, err)
	}
	if owner.Token.ID[14] != '7' || owner.ID[14] != '4' {
		t.Fatalf("owner/token UUID versions = %q/%q, want v4/v7", owner.ID, owner.Token.ID)
	}
}

func TestOpenWithRotationIdentifiesGraceKeyCiphertext(t *testing.T) {
	oldVault, err := secret.NewVault(bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		t.Fatal(err)
	}
	current, err := secret.NewVault(bytes.Repeat([]byte{0x22}, 32))
	if err != nil {
		t.Fatal(err)
	}
	owner, value, err := NewPrimary(oldVault, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	reader := current.WithPrevious(oldVault)
	opened, usedPrevious, err := OpenWithRotation(reader, owner.Token.Encrypted)
	if err != nil || !usedPrevious || opened != value {
		t.Fatalf("grace-key open = %q, previous=%t, err=%v", opened, usedPrevious, err)
	}
	updated, err := Seal(reader, opened)
	if err != nil {
		t.Fatal(err)
	}
	opened, usedPrevious, err = OpenWithRotation(reader, updated)
	if err != nil || usedPrevious || opened != value {
		t.Fatalf("current-key open = %q, previous=%t, err=%v", opened, usedPrevious, err)
	}
}

func TestExpiryRules(t *testing.T) {
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	got, err := Expiry("", "2026-01-02", now)
	if err != nil || got == nil || !got.Equal(time.Date(2026, time.January, 3, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("same-day UTC expiry = %v, %v", got, err)
	}
	if _, err := Expiry("30d", "2026-02-01", now); err == nil {
		t.Fatal("accepted both expires and expires_on")
	}
	if _, err := Expiry("", "2026-01-01", now); err == nil {
		t.Fatal("accepted a past expiry date")
	}
	if got, err := Expiry("never", "", now); err != nil || got != nil {
		t.Fatalf("never expiry = %v, %v", got, err)
	}
}
