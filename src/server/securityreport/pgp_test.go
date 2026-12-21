package securityreport

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/ecdh"
	"github.com/ProtonMail/go-crypto/openpgp/eddsa"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func TestParsePublicKeyAndEncryptArmored(t *testing.T) {
	entity, err := openpgp.NewEntity("Researcher", "", "researcher@example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	var binaryPublic bytes.Buffer
	if err := entity.Serialize(&binaryPublic); err != nil {
		t.Fatal(err)
	}
	var public bytes.Buffer
	armored, err := armor.Encode(&public, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(armored, &binaryPublic); err != nil {
		t.Fatal(err)
	}
	if err := armored.Close(); err != nil {
		t.Fatal(err)
	}
	parsed, err := ParsePublicKey(public.String())
	if err != nil {
		t.Fatalf("parse generated public key: %v", err)
	}
	plaintext := []byte("tracking ID: sec_0123456789abcdef")
	ciphertext, err := EncryptArmored(parsed, plaintext)
	if err != nil {
		t.Fatalf("encrypt acknowledgment: %v", err)
	}
	if !strings.Contains(string(ciphertext), "-----BEGIN PGP MESSAGE-----") {
		t.Fatalf("ciphertext is not armored: %q", ciphertext[:min(len(ciphertext), 80)])
	}
	if bytes.Contains(ciphertext, plaintext) {
		t.Fatal("ciphertext contains the acknowledgment plaintext")
	}
	var private bytes.Buffer
	if err := entity.SerializePrivate(&private, nil); err != nil {
		t.Fatal(err)
	}
	var privateArmored bytes.Buffer
	privateWriter, err := armor.Encode(&privateArmored, openpgp.PrivateKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(privateWriter, &private); err != nil {
		t.Fatal(err)
	}
	if err := privateWriter.Close(); err != nil {
		t.Fatal(err)
	}
	decrypted, err := DecryptArmored(privateArmored.Bytes(), ciphertext)
	if err != nil || !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypt armored message = %q, err=%v", decrypted, err)
	}
}

func TestPublicKeyBinaryReturnsUnarmoredTransferableKey(t *testing.T) {
	entity, err := openpgp.NewEntity("WKD", "", "security@example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	armored, err := serializeEntity(entity, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	binary, err := PublicKeyBinary(armored)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(binary, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
		t.Fatal("WKD key contains ASCII armor")
	}
	entities, err := openpgp.ReadKeyRing(bytes.NewReader(binary))
	if err != nil || len(entities) != 1 {
		t.Fatalf("read unarmored WKD key ring: entities=%d error=%v", len(entities), err)
	}
}

func TestGeneratedProjectKeyUsesEncryptedPrivateStorage(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	configDir := t.TempDir()
	public, fingerprint, err := GenerateKeypair(configDir, "Project Security", "security@example.test", secret)
	if err != nil {
		t.Fatal(err)
	}
	if len(fingerprint) != 40 {
		t.Fatalf("fingerprint length = %d, want 40", len(fingerprint))
	}
	entity, err := ParsePublicKey(public)
	if err != nil {
		t.Fatalf("generated public key is invalid: %v", err)
	}
	if entity.PrimaryKey.PubKeyAlgo != packet.PubKeyAlgoEdDSA {
		t.Fatalf("primary key algorithm = %v, want EdDSA", entity.PrimaryKey.PubKeyAlgo)
	}
	signingKey, ok := entity.PrimaryKey.PublicKey.(*eddsa.PublicKey)
	if !ok {
		t.Fatalf("primary key public key type = %T, want *eddsa.PublicKey", entity.PrimaryKey.PublicKey)
	}
	if signingKey.GetCurve().GetCurveName() != "ed25519" {
		t.Fatalf("signing key curve = %q, want ed25519", signingKey.GetCurve().GetCurveName())
	}
	if len(entity.Subkeys) != 1 {
		t.Fatalf("encryption subkey count = %d, want 1", len(entity.Subkeys))
	}
	subkey := entity.Subkeys[0]
	if subkey.PublicKey.PubKeyAlgo != packet.PubKeyAlgoECDH {
		t.Fatalf("encryption subkey algorithm = %v, want ECDH", subkey.PublicKey.PubKeyAlgo)
	}
	curveKey, ok := subkey.PublicKey.PublicKey.(*ecdh.PublicKey)
	if !ok {
		t.Fatalf("encryption subkey public key type = %T, want *ecdh.PublicKey", subkey.PublicKey.PublicKey)
	}
	if curveKey.GetCurve().GetCurveName() != "curve25519" {
		t.Fatalf("encryption subkey curve = %q, want curve25519", curveKey.GetCurve().GetCurveName())
	}
	if subkey.Sig == nil || !subkey.Sig.FlagsValid || !subkey.Sig.FlagEncryptCommunications || !subkey.Sig.FlagEncryptStorage {
		t.Fatal("encryption subkey is not certified for communication and storage encryption")
	}
	var lifetime *uint32
	for _, identity := range entity.Identities {
		if identity.SelfSignature != nil && identity.SelfSignature.KeyLifetimeSecs != nil {
			lifetime = identity.SelfSignature.KeyLifetimeSecs
			break
		}
	}
	wantLifetime := uint32((2 * 365 * 24 * time.Hour).Seconds())
	if lifetime == nil || *lifetime != wantLifetime {
		t.Fatalf("key lifetime = %v, want %d seconds", lifetime, wantLifetime)
	}
	if subkey.Sig.KeyLifetimeSecs == nil || *subkey.Sig.KeyLifetimeSecs != wantLifetime {
		t.Fatalf("encryption subkey lifetime = %v, want %d seconds", subkey.Sig.KeyLifetimeSecs, wantLifetime)
	}
	privatePath := filepath.Join(configDir, "security", "pgp.priv.asc.enc")
	info, err := os.Stat(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private key file mode = %o, want 600", info.Mode().Perm())
	}
	ciphertext, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	private, err := DecryptPrivateKey(secret, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(private)); err != nil {
		t.Fatalf("decrypted private key is invalid: %v", err)
	}
}

func TestPrivateKeyEncryptionAuthenticatesCiphertext(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	plain := []byte("private key material")
	ciphertext, err := EncryptPrivateKey(secret, plain)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := DecryptPrivateKey(secret, ciphertext)
	if err != nil || !bytes.Equal(decrypted, plain) {
		t.Fatalf("private key round trip = %q, err=%v", decrypted, err)
	}
	ciphertext[len(ciphertext)-1] ^= 1
	if _, err := DecryptPrivateKey(secret, ciphertext); err == nil {
		t.Fatal("tampered private key ciphertext was accepted")
	}
}

func TestPrivateKeyIdentitiesUseStableOrder(t *testing.T) {
	identities := map[string]*openpgp.Identity{
		"Zeta <zeta@example.test>":   nil,
		"Alpha <alpha@example.test>": nil,
	}
	got := sortedOpenPGPIdentities(identities)
	if len(got) != 2 || got[0] != "Alpha <alpha@example.test>" || got[1] != "Zeta <zeta@example.test>" {
		t.Fatalf("sorted OpenPGP identities = %#v", got)
	}
}

func TestInstallStagedPairStartsRetiredKeyGraceAtRotation(t *testing.T) {
	dir := t.TempDir()
	activePrivate := filepath.Join(dir, "pgp.priv.asc.enc")
	if err := os.WriteFile(activePrivate, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-90 * 24 * time.Hour)
	if err := os.Chtimes(activePrivate, old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(activePrivate+".new", []byte("new-private"), 0o600); err != nil {
		t.Fatal(err)
	}
	public := filepath.Join(dir, "pgp.pub.asc")
	if err := os.WriteFile(public+".new", []byte("new-public"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := installStagedPair(dir); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "pgp.priv.old.asc.enc"))
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(info.ModTime()) > time.Minute {
		t.Fatalf("retired key grace uses stale mtime %s", info.ModTime())
	}
}

func TestInstallStagedPairReplacesPreviouslyRetiredKey(t *testing.T) {
	dir := t.TempDir()
	activePrivate := filepath.Join(dir, "pgp.priv.asc.enc")
	retiredPrivate := filepath.Join(dir, "pgp.priv.old.asc.enc")
	if err := os.WriteFile(activePrivate, []byte("current"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(retiredPrivate, []byte("previously retired"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(activePrivate+".new", []byte("next"), 0o600); err != nil {
		t.Fatal(err)
	}
	public := filepath.Join(dir, "pgp.pub.asc")
	if err := os.WriteFile(public+".new", []byte("next public"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := installStagedPair(dir); err != nil {
		t.Fatal(err)
	}
	active, err := os.ReadFile(activePrivate)
	if err != nil || string(active) != "next" {
		t.Fatalf("active private key = %q, err=%v", active, err)
	}
	retired, err := os.ReadFile(retiredPrivate)
	if err != nil || string(retired) != "current" {
		t.Fatalf("retired private key = %q, err=%v; want the previously active key", retired, err)
	}
	installedPublic, err := os.ReadFile(public)
	if err != nil || string(installedPublic) != "next public" {
		t.Fatalf("active public key = %q, err=%v", installedPublic, err)
	}
}

func TestCleanupRetiredPrivateKeyGracePeriod(t *testing.T) {
	now := time.Date(2026, time.December, 20, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name       string
		age        time.Duration
		wantExists bool
	}{
		{name: "before grace", age: 30*24*time.Hour - time.Second, wantExists: true},
		{name: "at grace boundary", age: 30 * 24 * time.Hour, wantExists: false},
		{name: "after grace", age: 31 * 24 * time.Hour, wantExists: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			configDir := t.TempDir()
			keyDir := filepath.Join(configDir, "security")
			if err := os.MkdirAll(keyDir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(keyDir, "pgp.priv.old.asc.enc")
			if err := os.WriteFile(path, []byte("retired"), 0o600); err != nil {
				t.Fatal(err)
			}
			modified := now.Add(-test.age)
			if err := os.Chtimes(path, modified, modified); err != nil {
				t.Fatal(err)
			}
			if err := CleanupRetiredPrivateKey(configDir, now); err != nil {
				t.Fatalf("cleanup retired key: %v", err)
			}
			_, err := os.Stat(path)
			if exists := err == nil; exists != test.wantExists {
				t.Fatalf("retired key exists = %t, want %t (stat error: %v)", exists, test.wantExists, err)
			}
		})
	}
}

func TestCleanupRetiredPrivateKeyIgnoresMissingKey(t *testing.T) {
	if err := CleanupRetiredPrivateKey(t.TempDir(), time.Now()); err != nil {
		t.Fatalf("cleanup missing retired key: %v", err)
	}
}

func TestParsePublicKeyRejectsInvalidAndOversizedInput(t *testing.T) {
	if _, err := ParsePublicKey("not an OpenPGP key"); err == nil {
		t.Fatal("invalid key was accepted")
	}
	if _, err := ParsePublicKey(strings.Repeat("x", 16385)); err == nil {
		t.Fatal("oversized key was accepted")
	}
}
