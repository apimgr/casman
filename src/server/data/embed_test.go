package data

import (
	"compress/gzip"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestEmbeddedCatalogContainsLicensedGNUCoreutilsPage(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "catalog.db")
	if err := os.WriteFile(databasePath, ManPagesDB, 0o600); err != nil {
		t.Fatalf("write embedded catalog fixture: %v", err)
	}
	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatalf("open embedded catalog: %v", err)
	}
	defer func() {
		if err := database.Close(); err != nil {
			t.Errorf("close embedded catalog: %v", err)
		}
	}()

	var raw, sourceID, noticeID, publisher, sourceURL, version, revision, license, licenseURL, licenseBasis, retrievedAt, modifications string
	err = database.QueryRow(`SELECT source_raw, source_id, source_notice_id, source_publisher,
		source_url, source_version, source_revision, source_license, source_license_url,
		source_license_basis, source_retrieved_at, source_modifications
		FROM manpages WHERE name = ? AND section = ? AND platform = ? AND language = ? AND source_id = ?`,
		"ls", "1", "linux", "en", "gnu_coreutils").Scan(
		&raw, &sourceID, &noticeID, &publisher, &sourceURL, &version, &revision,
		&license, &licenseURL, &licenseBasis, &retrievedAt, &modifications,
	)
	if err != nil {
		t.Fatalf("query licensed GNU coreutils page: %v", err)
	}
	if sourceID != "gnu_coreutils" || noticeID != "gnu_coreutils:GPL-3.0-or-later" || publisher != "GNU Project" {
		t.Fatalf("GNU source identity = (%q, %q, %q)", sourceID, noticeID, publisher)
	}
	if version != "9.13" || revision != "v9.13" || license != "GPL-3.0-or-later" || licenseBasis != "page-license-statement" {
		t.Fatalf("GNU source terms = version %q revision %q license %q basis %q", version, revision, license, licenseBasis)
	}
	if sourceURL != "https://git.savannah.gnu.org/cgit/coreutils.git/tree/man/ls.1?h=v9.13" || licenseURL != "https://spdx.org/licenses/GPL-3.0-or-later.html" {
		t.Fatalf("GNU attribution URLs = source %q license %q", sourceURL, licenseURL)
	}
	if strings.HasPrefix(raw, "\x1f\x8b") {
		reader, err := gzip.NewReader(strings.NewReader(raw))
		if err != nil {
			t.Fatalf("open compressed GNU source: %v", err)
		}
		content, err := io.ReadAll(reader)
		closeErr := reader.Close()
		if err != nil {
			t.Fatalf("read compressed GNU source: %v", err)
		}
		if closeErr != nil {
			t.Fatalf("close compressed GNU source: %v", closeErr)
		}
		raw = string(content)
	}
	if !strings.Contains(raw, "License GPLv3+: GNU GPL version 3 or later") || retrievedAt == "" || modifications == "" {
		t.Fatal("GNU page does not retain its license statement and complete provenance")
	}
}

func TestEmbeddedCatalogSourcesMatchRegistryImportStatus(t *testing.T) {
	manifestPath := filepath.Join("..", "..", "..", "scripts", "catalog-sources.tsv")
	manifestFile, err := os.Open(manifestPath)
	if err != nil {
		t.Fatalf("open catalog source registry: %v", err)
	}
	reader := csv.NewReader(manifestFile)
	reader.Comma = '\t'
	records, readErr := reader.ReadAll()
	closeErr := manifestFile.Close()
	if readErr != nil {
		t.Fatalf("read catalog source registry: %v", readErr)
	}
	if closeErr != nil {
		t.Fatalf("close catalog source registry: %v", closeErr)
	}
	if len(records) < 2 || records[0][0] != "id" || records[0][10] != "import_status" {
		t.Fatal("catalog source registry is missing its required header or entries")
	}
	registry := make(map[string]bool, len(records)-1)
	for _, record := range records[1:] {
		if len(record) != 12 || record[0] == "" {
			t.Fatalf("catalog source registry row has an invalid shape: %v", record)
		}
		if _, exists := registry[record[0]]; exists {
			t.Fatalf("catalog source %q has duplicate registry rows", record[0])
		}
		registry[record[0]] = registryStatusHasActiveRows(record[10])
	}

	databasePath := filepath.Join(t.TempDir(), "catalog.db")
	if err := os.WriteFile(databasePath, ManPagesDB, 0o600); err != nil {
		t.Fatalf("write embedded catalog: %v", err)
	}
	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatalf("open embedded catalog: %v", err)
	}
	defer func() {
		if err := database.Close(); err != nil {
			t.Errorf("close embedded catalog: %v", err)
		}
	}()
	rows, err := database.Query(`SELECT DISTINCT source_id FROM manpages WHERE source_id IS NOT NULL AND source_id <> ''`)
	if err != nil {
		t.Fatalf("query embedded catalog source IDs: %v", err)
	}
	active := make(map[string]bool)
	for rows.Next() {
		var sourceID string
		if err := rows.Scan(&sourceID); err != nil {
			t.Fatalf("read embedded catalog source ID: %v", err)
		}
		active[sourceID] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate embedded catalog source IDs: %v", err)
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("close embedded catalog source rows: %v", err)
	}
	for sourceID := range active {
		if imported, exists := registry[sourceID]; !exists || !imported {
			t.Errorf("embedded catalog source %q is absent from the registry or is not marked imported", sourceID)
		}
	}
	for sourceID, imported := range registry {
		if imported && !active[sourceID] {
			t.Errorf("catalog source %q is marked imported but has no active database rows", sourceID)
		}
	}
}

func registryStatusHasActiveRows(status string) bool {
	status = strings.ToLower(status)
	return strings.Contains(status, "import") &&
		!strings.Contains(status, "do not import") &&
		!strings.Contains(status, "zero imports") &&
		!strings.Contains(status, "no imports")
}

func TestLicenseTextIncludesEveryEmbeddedCatalogLicense(t *testing.T) {
	licenses := []string{
		"0BSD",
		"BSD-2-Clause",
		"BSD-3-Clause",
		"BSD-4-Clause-UC",
		"ISC",
		"GPL-1.0-or-later",
		"GPL-2.0-only",
		"GPL-2.0-or-later",
		"GPL-3.0-or-later",
		"LGPL-2.1-or-later",
		"Linux-man-pages-copyleft",
		"Linux-man-pages-copyleft-2-para",
		"Linux-man-pages-copyleft-var",
		"MIT",
	}
	for _, license := range licenses {
		text, ok := LicenseText(license)
		if !ok || text == "" {
			t.Errorf("LicenseText(%q) = (%q, %t), want bundled license text", license, text, ok)
		}
	}
}

func TestEmbeddedLicenseTextsMatchRetainedUpstreamNotices(t *testing.T) {
	licenses := []string{
		"BSD-2-Clause", "BSD-3-Clause", "BSD-4-Clause-UC", "ISC",
		"GPL-1.0-or-later", "GPL-2.0-only", "GPL-2.0-or-later",
		"GPL-3.0-or-later", "Linux-man-pages-copyleft",
		"Linux-man-pages-copyleft-2-para", "Linux-man-pages-copyleft-var", "MIT",
	}
	for _, license := range licenses {
		if license == "ISC" {
			text, ok := LicenseText(license)
			if !ok {
				t.Fatal("embedded ISC text is missing")
			}
			digest := sha256.Sum256([]byte(text))
			if got := hex.EncodeToString(digest[:]); got != "b5b79c2aaa2751bee13e3b5c020419dd9d7364f91f99c4bf5bbc839828bafda6" {
				t.Fatalf("embedded ISC text SHA-256 = %s, want the pinned SPDX text", got)
			}
			continue
		}
		t.Run(license, func(t *testing.T) {
			want, err := os.ReadFile(filepath.Join("..", "..", "data", "man", "_sources", "linux_manpages", "LICENSES", license+".txt"))
			if err != nil {
				t.Fatalf("read retained upstream license: %v", err)
			}
			got, ok := LicenseText(license)
			if !ok || got != string(want) {
				t.Fatalf("embedded %s text differs from retained upstream text", license)
			}
		})
	}
	lgpl, err := os.ReadFile(filepath.Join("..", "..", "data", "man", "_sources", "systemd", "LICENSE.LGPL2.1"))
	if err != nil {
		t.Fatalf("read retained systemd LGPL text: %v", err)
	}
	if got, ok := LicenseText("LGPL-2.1-or-later"); !ok || got != string(lgpl) {
		t.Fatal("embedded LGPL-2.1-or-later text differs from the pinned systemd source")
	}

	text, ok := LicenseText("0BSD")
	if !ok {
		t.Fatal("0BSD text is missing")
	}
	digest := sha256.Sum256([]byte(text))
	if got := hex.EncodeToString(digest[:]); got != "570d1995f89099e006c07968e1148e0aad5e20fc797027f3947fbffeaeb5e408" {
		t.Fatalf("0BSD text SHA-256 = %s, want the pinned SPDX text", got)
	}
}

func TestLicenseTextRejectsInvalidIdentifiers(t *testing.T) {
	for _, license := range []string{"", "../LICENSE", "licenses/MIT", `..\\LICENSE`} {
		if text, ok := LicenseText(license); ok || text != "" {
			t.Errorf("LicenseText(%q) = (%q, %t), want rejection", license, text, ok)
		}
	}
}
