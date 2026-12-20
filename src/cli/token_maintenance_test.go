package cli

import (
	"bytes"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/store"
)

func TestTokenInventoryPrintsOnlyPrefixesAndMetadata(t *testing.T) {
	t.Setenv("TZ", "UTC")
	var output bytes.Buffer
	token := store.APIToken{ID: "private-id", OwnerID: "owner-id", Kind: "linked", Name: "reader", Hash: "private-hash", Prefix: "own-public", Last4: "private-last4", Encrypted: "private-ciphertext", CreatedAt: 1_700_000_000}
	if err := writeTokenInventory(&output, []store.APIToken{token}, time.Unix(1_800_000_000, 0), "en"); err != nil {
		t.Fatal(err)
	}
	value := output.String()
	if !strings.Contains(value, "own-public") || !strings.Contains(value, "owner-id") || !strings.Contains(value, "Active") || !strings.Contains(value, "Never") || strings.Contains(value, "2023-11-14T22:13:20Z") {
		t.Fatalf("inventory omitted public metadata: %s", value)
	}
	for _, forbidden := range []string{token.ID, token.Hash, token.Last4, token.Encrypted} {
		if strings.Contains(value, forbidden) {
			t.Errorf("inventory contains secret or internal field %q: %s", forbidden, value)
		}
	}
}

func TestTokenInventoryLocalizesHumanReadableValues(t *testing.T) {
	t.Setenv("TZ", "UTC")
	token := store.APIToken{Kind: "linked", Prefix: "own-public", OwnerID: "owner-id", CreatedAt: 1_700_000_000}
	for _, locale := range i18n.Languages() {
		t.Run(locale.Code, func(t *testing.T) {
			var output bytes.Buffer
			if err := writeTokenInventory(&output, []store.APIToken{token}, time.Unix(1_800_000_000, 0), locale.Code); err != nil {
				t.Fatal(err)
			}
			value := output.String()
			for _, key := range []string{"never", "kind_linked", "status_active"} {
				translated := i18n.TranslateFormat(locale.Code, "cli.maintenance_token."+key, nil)
				if !strings.Contains(value, translated) {
					t.Errorf("inventory omits localized %s value %q: %s", key, translated, value)
				}
			}
			if strings.Contains(value, "2023-11-14T22:13:20Z") {
				t.Fatalf("inventory includes a machine timestamp: %s", value)
			}
		})
	}
}

func TestTokenStatusPrioritizesRevocationThenExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	if got := tokenStatus(store.APIToken{}, now); got != "active" {
		t.Fatalf("active status = %q", got)
	}
	if got := tokenStatus(store.APIToken{ExpiresAt: sql.NullInt64{Int64: now.Unix(), Valid: true}}, now); got != "expired" {
		t.Fatalf("expired status = %q", got)
	}
	if got := tokenStatus(store.APIToken{ExpiresAt: sql.NullInt64{Int64: now.Unix(), Valid: true}, RevokedAt: sql.NullInt64{Valid: true}}, now); got != "revoked" {
		t.Fatalf("revoked status = %q", got)
	}
}
