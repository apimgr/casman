package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
)

func TestCatalogImportBatchLimitRespectsSQLServerParameters(t *testing.T) {
	batchSize := catalogImportBatchLimit(dialectMSSQL)
	parameterCount := batchSize * catalogImportColumnCount()
	if parameterCount > catalogImportMSSQLParameterLimit {
		t.Fatalf("SQL Server catalog batch uses %d parameters, limit is %d", parameterCount, catalogImportMSSQLParameterLimit)
	}
	if batchSize <= 0 || batchSize >= catalogImportBatchSize {
		t.Fatalf("SQL Server catalog batch size = %d, want a positive size below %d", batchSize, catalogImportBatchSize)
	}
	if got := catalogImportBatchLimit(dialectSQLite); got != catalogImportBatchSize {
		t.Fatalf("SQLite catalog batch size = %d, want %d", got, catalogImportBatchSize)
	}
}

func TestImportCatalogFromMergesRowsAndRebuildsSearchIndex(t *testing.T) {
	sourcePath := filepath.Join(t.TempDir(), "bundled.db")
	source, err := New(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	page := samplePage("ls", "1", "linux")
	page.Version = "9.11"
	page.SourceID = "gnu_coreutils"
	page.SourceNoticeID = "gnu_coreutils:GPL-3.0-or-later"
	page.SourcePublisher = "GNU Project"
	page.SourceURL = "https://example.org/coreutils/man/ls.1"
	page.SourceVersion = "9.11"
	page.SourceRevision = "v9.11"
	page.SourceLicense = "GPL-3.0-or-later"
	page.SourceLicenseURL = "https://spdx.org/licenses/GPL-3.0-or-later.html"
	page.SourceLicenseBasis = "SPDX-License-Identifier"
	page.SourceRetrievedAt = "2026-11-29T00:00:00Z"
	page.SourceModifications = "Rendered source for display"
	if err := source.InsertManPage(page); err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}

	target := newTestDB(t)
	if err := target.InsertManPage(samplePage("custom", "1", "local")); err != nil {
		t.Fatal(err)
	}
	if err := target.ImportCatalogFrom(sourcePath); err != nil {
		t.Fatalf("ImportCatalogFrom: %v", err)
	}
	stats, err := target.GetStats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.TotalPages != 2 {
		t.Fatalf("catalog page count = %d, want 2", stats.TotalPages)
	}
	imported, err := target.GetManPage("linux", "1", "ls")
	if err != nil || imported == nil {
		t.Fatalf("imported page = (%+v, %v)", imported, err)
	}
	if imported.Version != page.Version || imported.SourceID != page.SourceID || imported.SourceNoticeID != page.SourceNoticeID || imported.SourcePublisher != page.SourcePublisher || imported.SourceURL != page.SourceURL || imported.SourceVersion != page.SourceVersion || imported.SourceRevision != page.SourceRevision || imported.SourceLicense != page.SourceLicense || imported.SourceLicenseURL != page.SourceLicenseURL || imported.SourceLicenseBasis != page.SourceLicenseBasis || imported.SourceRetrievedAt != page.SourceRetrievedAt || imported.SourceModifications != page.SourceModifications {
		t.Fatalf("imported provenance = (%+v)", imported)
	}
	if err := target.VerifyCatalog(); err != nil {
		t.Fatalf("VerifyCatalog after import: %v", err)
	}
	results, _, err := target.Search("ls", "", "linux", 1, 10)
	if err != nil {
		t.Fatalf("Search imported page: %v", err)
	}
	if len(results) != 1 || results[0].Name != "ls" {
		t.Fatalf("Search imported results = %#v, want ls", results)
	}
}

func TestImportCatalogFromUsesMultipleBoundedBatches(t *testing.T) {
	sourcePath := filepath.Join(t.TempDir(), "large-bundled.db")
	source, err := New(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Write(context.Background(), func(tx *sql.Tx) error {
		for i := 0; i <= catalogImportBatchSize; i++ {
			name := fmt.Sprintf("page-%04d", i)
			if _, err := tx.Exec(`INSERT INTO manpages (name, section, title, platform, synopsis, description, search_text)
				VALUES (?, '1', ?, 'linux', ?, ?, ?)`, name, name, name, name, name); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed bundled catalog: %v", err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}

	target := newTestDB(t)
	if err := target.ImportCatalogFrom(sourcePath); err != nil {
		t.Fatalf("ImportCatalogFrom: %v", err)
	}
	stats, err := target.GetStats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.TotalPages != catalogImportBatchSize+1 {
		t.Fatalf("catalog page count = %d, want %d", stats.TotalPages, catalogImportBatchSize+1)
	}
}
