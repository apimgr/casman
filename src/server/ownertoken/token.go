// Package ownertoken implements owner credential generation and cryptography.
package ownertoken

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/apimgr/casman/src/secret"
	"github.com/apimgr/casman/src/server/store"
)

const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// NewValue returns a uniformly generated owner credential.
func NewValue() (string, error) {
	const prefix = "own_"
	const size = 32
	var value strings.Builder
	value.Grow(len(prefix) + size)
	value.WriteString(prefix)
	for value.Len() < len(prefix)+size {
		var sample [1]byte
		if _, err := rand.Read(sample[:]); err != nil {
			return "", fmt.Errorf("generating owner token: %w", err)
		}
		if sample[0] >= byte(len(alphabet)*(256/len(alphabet))) {
			continue
		}
		value.WriteByte(alphabet[int(sample[0])%len(alphabet)])
	}
	return value.String(), nil
}

// Hash returns the lowercase SHA-256 digest used for credential lookup.
func Hash(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

// Seal stores a token in the database in recoverable encrypted form.
func Seal(vault *secret.Vault, value string) (string, error) {
	if vault == nil {
		return "", errors.New("owner token encryption is unavailable")
	}
	ciphertext, err := vault.Encrypt([]byte(value))
	if err != nil {
		return "", fmt.Errorf("encrypting owner token: %w", err)
	}
	return base64.RawStdEncoding.EncodeToString(ciphertext), nil
}

// Open decrypts a stored owner token for the explicit reveal action.
func Open(vault *secret.Vault, encrypted string) (string, error) {
	value, _, err := OpenWithRotation(vault, encrypted)
	return value, err
}

// OpenWithRotation reports whether the encrypted copy used the grace-period
// key so callers can persist a fresh current-key ciphertext.
func OpenWithRotation(vault *secret.Vault, encrypted string) (string, bool, error) {
	if vault == nil {
		return "", false, errors.New("owner token encryption is unavailable")
	}
	ciphertext, err := base64.RawStdEncoding.DecodeString(encrypted)
	if err != nil {
		return "", false, fmt.Errorf("decoding encrypted owner token: %w", err)
	}
	plaintext, previous, err := vault.DecryptPrevious(ciphertext)
	if err != nil {
		return "", false, fmt.Errorf("decrypting owner token: %w", err)
	}
	return string(plaintext), previous, nil
}

// NewPrimary creates the credential metadata for a new owner and its primary token.
func NewPrimary(vault *secret.Vault, now time.Time) (store.TokenOwner, string, error) {
	value, err := NewValue()
	if err != nil {
		return store.TokenOwner{}, "", err
	}
	encrypted, err := Seal(vault, value)
	if err != nil {
		return store.TokenOwner{}, "", err
	}
	ownerID, err := randomUUID(false, now)
	if err != nil {
		return store.TokenOwner{}, "", err
	}
	tokenID, err := randomUUID(true, now)
	if err != nil {
		return store.TokenOwner{}, "", err
	}
	return store.TokenOwner{ID: ownerID, CreatedAt: now.Unix(), Token: store.APIToken{
		ID: tokenID, Hash: Hash(value), Prefix: value[:12], Last4: value[len(value)-4:],
		Encrypted: encrypted, CreatedAt: now.Unix(),
	}}, value, nil
}

// NewLinked creates metadata and a raw value for an owner's automation token.
func NewLinked(vault *secret.Vault, ownerID, name string, expiresAt *time.Time, now time.Time) (store.APIToken, string, error) {
	value, err := NewValue()
	if err != nil {
		return store.APIToken{}, "", err
	}
	encrypted, err := Seal(vault, value)
	if err != nil {
		return store.APIToken{}, "", err
	}
	id, err := randomUUID(true, now)
	if err != nil {
		return store.APIToken{}, "", err
	}
	token := store.APIToken{
		ID: id, OwnerID: ownerID, Kind: "linked", Name: name, Hash: Hash(value),
		Prefix: value[:12], Last4: value[len(value)-4:], Encrypted: encrypted,
		CreatedAt: now.Unix(),
	}
	if expiresAt != nil {
		token.ExpiresAt.Valid = true
		token.ExpiresAt.Int64 = expiresAt.Unix()
	}
	return token, value, nil
}

// NewReplacement creates fresh credential material for an existing token row.
func NewReplacement(vault *secret.Vault, existing store.APIToken) (store.APIToken, string, error) {
	value, err := NewValue()
	if err != nil {
		return store.APIToken{}, "", err
	}
	encrypted, err := Seal(vault, value)
	if err != nil {
		return store.APIToken{}, "", err
	}
	existing.Hash = Hash(value)
	existing.Prefix = value[:12]
	existing.Last4 = value[len(value)-4:]
	existing.Encrypted = encrypted
	return existing, value, nil
}

func randomUUID(version7 bool, now time.Time) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generating token identifier: %w", err)
	}
	if version7 {
		milliseconds := uint64(now.UnixMilli())
		raw[0] = byte(milliseconds >> 40)
		raw[1] = byte(milliseconds >> 32)
		raw[2] = byte(milliseconds >> 24)
		raw[3] = byte(milliseconds >> 16)
		raw[4] = byte(milliseconds >> 8)
		raw[5] = byte(milliseconds)
		raw[6] = raw[6]&0x0f | 0x70
	} else {
		raw[6] = raw[6]&0x0f | 0x40
	}
	raw[8] = raw[8]&0x3f | 0x80
	encoded := hex.EncodeToString(raw[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}

// Expiry resolves the documented linked-token lifetime values in UTC.
func Expiry(value, expiresOn string, now time.Time) (*time.Time, error) {
	if value != "" && expiresOn != "" {
		return nil, errors.New("expires and expires_on cannot both be set")
	}
	if expiresOn != "" {
		date, err := time.Parse("2006-01-02", expiresOn)
		if err != nil || date.Before(now.UTC().Truncate(24*time.Hour)) {
			return nil, errors.New("expires_on must be a valid UTC date that is today or later")
		}
		end := date.Add(24 * time.Hour)
		return &end, nil
	}
	switch value {
	case "", "never":
		return nil, nil
	case "7d":
		end := now.Add(7 * 24 * time.Hour)
		return &end, nil
	case "30d":
		end := now.Add(30 * 24 * time.Hour)
		return &end, nil
	case "90d":
		end := now.Add(90 * 24 * time.Hour)
		return &end, nil
	case "1y":
		end := now.AddDate(1, 0, 0)
		return &end, nil
	default:
		return nil, errors.New("expires must be never, 7d, 30d, 90d, or 1y")
	}
}
