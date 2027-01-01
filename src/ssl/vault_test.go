package ssl

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/apimgr/casman/src/secret"
	"github.com/apimgr/casman/src/server/store"
)

func newTestVault(t *testing.T) *Vault {
	t.Helper()
	db, err := store.OpenSQLiteFile(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	sealer, err := secret.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("sealer: %v", err)
	}

	v, err := NewVault(db, sealer)
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	return v
}

func TestVaultReencryptsAndFallbackLoadsUseCurrentKey(t *testing.T) {
	db, err := store.OpenSQLiteFile(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	oldKey := bytes.Repeat([]byte{0x21}, 32)
	newKey := bytes.Repeat([]byte{0x32}, 32)
	oldVault, err := secret.NewVault(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	newVault, err := secret.NewVault(newKey)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := NewVault(db, oldVault)
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Save("cloudflare", map[string]string{"token": "provider-secret"}); err != nil {
		t.Fatal(err)
	}
	if err := vault.ReencryptAll(newVault.WithPrevious(oldVault)); err != nil {
		t.Fatal(err)
	}
	if got, err := vault.Load("cloudflare"); err != nil || got["token"] != "provider-secret" {
		t.Fatalf("re-encrypted credentials = %#v, %v", got, err)
	}
	oldCipher, err := oldVault.Encrypt([]byte(`{"token":"stale-secret"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO ssl_credentials(provider,ciphertext) VALUES('stale',?)`, oldCipher)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := vault.Load("stale"); err != nil || got["token"] != "stale-secret" {
		t.Fatalf("grace-period credential = %#v, %v", got, err)
	}
	var rewritten []byte
	if err := db.QueryRow(`SELECT ciphertext FROM ssl_credentials WHERE provider='stale'`).Scan(&rewritten); err != nil {
		t.Fatal(err)
	}
	if _, err := oldVault.Decrypt(rewritten); err == nil {
		t.Fatal("fallback read left credential encrypted with previous key")
	}
	if plain, err := newVault.Decrypt(rewritten); err != nil || string(plain) != `{"token":"stale-secret"}` {
		t.Fatalf("rewritten credential ciphertext = %q, %v", plain, err)
	}
}

func TestVault_SaveLoadRoundTrip(t *testing.T) {
	v := newTestVault(t)

	want := map[string]string{
		"api_token": "super-secret-token",
		"zone_id":   "abc123",
	}
	if err := v.Save("cloudflare", want); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := v.Load("cloudflare")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("round-trip mismatch: got %v want %v", got, want)
	}
}

func TestVault_LoadMissing(t *testing.T) {
	v := newTestVault(t)
	if _, err := v.Load("nope"); !errors.Is(err, ErrCredentialsNotFound) {
		t.Errorf("expected ErrCredentialsNotFound, got %v", err)
	}
}

func TestVault_OverwriteOnSave(t *testing.T) {
	v := newTestVault(t)
	if err := v.Save("godaddy", map[string]string{"key": "v1"}); err != nil {
		t.Fatalf("save v1: %v", err)
	}
	if err := v.Save("godaddy", map[string]string{"key": "v2"}); err != nil {
		t.Fatalf("save v2: %v", err)
	}
	got, _ := v.Load("godaddy")
	if got["key"] != "v2" {
		t.Errorf("expected upsert to take latest, got %v", got)
	}
}

func TestVault_ListAndDelete(t *testing.T) {
	v := newTestVault(t)
	for _, p := range []string{"route53", "cloudflare", "manual"} {
		if err := v.Save(p, map[string]string{"x": p}); err != nil {
			t.Fatalf("save %s: %v", p, err)
		}
	}
	got, err := v.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	want := []string{"cloudflare", "manual", "route53"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("list = %v, want %v", got, want)
	}
	if err := v.Delete("manual"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	got, _ = v.List()
	want = []string{"cloudflare", "route53"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("after delete list = %v, want %v", got, want)
	}
}

func TestVault_EmptyProviderRejected(t *testing.T) {
	v := newTestVault(t)
	if err := v.Save("", map[string]string{"x": "y"}); err == nil {
		t.Error("expected empty provider to be rejected")
	}
}

func TestNewVault_NilArgs(t *testing.T) {
	if _, err := NewVault(nil, nil); err == nil {
		t.Error("expected error for nil db")
	}
}
