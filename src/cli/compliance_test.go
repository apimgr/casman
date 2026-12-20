package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/server/store"
)

func TestBuildDataExportContainsOnlyAllowedTokenMetadata(t *testing.T) {
	owner := store.OwnerData{
		ID: "owner-random-id", CreatedAt: 1_700_000_000, LastSeenAt: 1_700_000_100,
		Tokens: []store.APIToken{{
			Hash: "private-hash", Encrypted: "private-ciphertext", Last4: "secretlast4",
			Prefix: "own_publicprefix", Kind: "primary", Name: "main", CreatedAt: 1_700_000_000,
		}},
	}
	encoded, err := json.Marshal(buildDataExport(owner, time.Unix(1_800_000_000, 0)))
	if err != nil {
		t.Fatal(err)
	}
	value := string(encoded)
	for _, forbidden := range []string{"private-hash", "private-ciphertext", "secretlast4", "token_hash", "token_value"} {
		if strings.Contains(value, forbidden) {
			t.Errorf("export contains forbidden credential field %q: %s", forbidden, value)
		}
	}
	for _, expected := range []string{`"format":1`, `"prefix":"own_publicprefix"`, `"status":"active"`, `"resources":[]`} {
		if !strings.Contains(value, expected) {
			t.Errorf("export is missing %s: %s", expected, value)
		}
	}
}

func TestComplianceExportPathUsesOwnerAndUTCDate(t *testing.T) {
	got := complianceExportPath("", "owner-1", time.Date(2026, 12, 3, 1, 0, 0, 0, time.FixedZone("east", 5*60*60)))
	if got != "casman-export-owner-1-20261202.json" {
		t.Fatalf("export path = %q", got)
	}
}

func TestWriteComplianceExportCreatesPrivateNonOverwritingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "owner-export.json")
	if err := writeComplianceExport(path, []byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("export mode = %04o, want 0600", info.Mode().Perm())
	}
	if err := writeComplianceExport(path, []byte("overwritten")); err == nil {
		t.Fatal("existing export file was overwritten")
	}
	content, err := os.ReadFile(path)
	if err != nil || string(content) != "{}\n" {
		t.Fatalf("export content = %q, %v", content, err)
	}
}

func TestMaintenanceComplianceMessagesExistInEveryLocale(t *testing.T) {
	for _, language := range []string{"en", "es", "fr", "de", "it", "ar"} {
		for _, message := range []string{
			complianceMaintenanceText(language, "report_title", nil),
			complianceMaintenanceText(language, "delete_prompt", map[string]string{"owner": "owner-id"}),
			tokenMaintenanceText(language, "inventory_header", nil),
			tokenMaintenanceText(language, "linked_prompt", map[string]string{"prefix": "own-prefix"}),
		} {
			if strings.Contains(message, "cli.maintenance_") || strings.Contains(message, "{owner}") || strings.Contains(message, "{prefix}") {
				t.Errorf("%s maintenance message unresolved: %q", language, message)
			}
		}
	}
}
