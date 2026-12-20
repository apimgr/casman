package main

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/store"
)

func TestRunReturnsUsageExitCodeWhenInputIsMissing(t *testing.T) {
	oldVerify, oldCompact, oldDownload, oldSourceDir, oldSamples := *verify, *compact, *download, *sourceDir, *samples
	t.Cleanup(func() {
		*verify = oldVerify
		*compact = oldCompact
		*download = oldDownload
		*sourceDir = oldSourceDir
		*samples = oldSamples
	})
	*verify = false
	*compact = false
	*download = false
	*sourceDir = ""
	*samples = false

	if got := run(); got != 2 {
		t.Fatalf("run() exit status = %d, want usage status 2", got)
	}
}

func TestDownloadManPagesRejectsUnverifiedMirrorContent(t *testing.T) {
	db, err := store.New(filepath.Join(t.TempDir(), "catalog.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	err = downloadManPages(db)
	if err == nil || !strings.Contains(err.Error(), "pinned, license-verified sources") {
		t.Fatalf("downloadManPages error = %v, want fail-closed guidance", err)
	}
	if page, err := db.GetManPage("linux", "1", "ls"); err == nil && page != nil {
		t.Fatal("unverified mirror content was inserted into the catalog")
	}
}

func TestReadManPageGzipExtensionAndSignature(t *testing.T) {
	root := t.TempDir()
	plainPath := filepath.Join(root, "rendered.gz")
	plain := "Rendered manual text\n"
	if err := os.WriteFile(plainPath, []byte(plain), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readManPage(plainPath)
	if err != nil || got != plain {
		t.Fatalf("read plain .gz = (%q, %v), want (%q, nil)", got, err, plain)
	}

	compressedPath := filepath.Join(root, "source.gz")
	file, err := os.Create(compressedPath)
	if err != nil {
		t.Fatal(err)
	}
	writer := gzip.NewWriter(file)
	if _, err := writer.Write([]byte("compressed source")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	got, err = readManPage(compressedPath)
	if err != nil || got != "compressed source" {
		t.Fatalf("read compressed .gz = (%q, %v), want decoded source", got, err)
	}
}

func TestVerifySourceLicenseTexts(t *testing.T) {
	db, err := store.New(filepath.Join(t.TempDir(), "catalog.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	page := &model.ManPage{
		Name:            "licensed",
		Section:         "1",
		Platform:        "linux",
		SourceID:        "linux_manpages",
		SourceNoticeID:  "linux_manpages:BSD-2-Clause",
		SourcePublisher: "Linux man-pages project",
		SourceVersion:   "6.20",
		SourceURL:       "https://example.org/intro.1",
		SourceLicense:   "BSD-2-Clause",
	}
	if err := db.InsertManPage(page); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}
	if err := verifySourceLicenseTexts(db); err != nil {
		t.Fatalf("verifySourceLicenseTexts rejected bundled license: %v", err)
	}

	page.Name = "unlicensed"
	page.SourceNoticeID = "linux_manpages:LicenseRef-unavailable"
	page.SourceLicense = "LicenseRef-unavailable"
	if err := db.InsertManPage(page); err != nil {
		t.Fatalf("InsertManPage unknown license: %v", err)
	}
	if err := verifySourceLicenseTexts(db); err == nil {
		t.Fatal("verifySourceLicenseTexts accepted a license without bundled text")
	}
}

func TestVerifyCatalogProvenanceRequiresCompleteNoticeAndRawSource(t *testing.T) {
	db, err := store.New(filepath.Join(t.TempDir(), "catalog.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	page := &model.ManPage{
		Name: "manual", Section: "1", Platform: "linux", Language: "en",
		SourceRaw: ".TH MANUAL 1\n.SH NAME\nmanual \\- sample\n",
	}
	if err := db.InsertManPage(page); err != nil {
		t.Fatalf("InsertManPage incomplete: %v", err)
	}
	if err := verifyCatalogProvenance(db); err == nil || !strings.Contains(err.Error(), "incomplete or unsupported provenance") {
		t.Fatalf("verifyCatalogProvenance incomplete error = %v", err)
	}
	page.SourceID = "license_test"
	page.SourceNoticeID = "license_test:MIT"
	page.SourcePublisher = "Example Publisher"
	page.SourceURL = "https://example.org/man/manual.1"
	page.SourceVersion = "1.0"
	page.SourceRevision = "0123456789abcdef0123456789abcdef01234567"
	page.SourceLicense = "MIT"
	page.SourceLicenseURL = "https://spdx.org/licenses/MIT.html"
	page.SourceLicenseBasis = "SPDX-License-Identifier"
	page.SourceRetrievedAt = "2026-11-30T12:00:00Z"
	page.SourceModifications = "Rendered source for display"
	if err := db.InsertManPage(page); err != nil {
		t.Fatalf("InsertManPage complete: %v", err)
	}
	if err := verifyCatalogProvenance(db); err != nil {
		t.Fatalf("verifyCatalogProvenance complete error = %v", err)
	}
	page.SourceRaw = " "
	if err := db.InsertManPage(page); err != nil {
		t.Fatalf("InsertManPage without raw source: %v", err)
	}
	if err := verifyCatalogProvenance(db); err == nil || !strings.Contains(err.Error(), "no preserved source") {
		t.Fatalf("verifyCatalogProvenance without raw source error = %v", err)
	}
}

func TestVerifyCatalogFromEnvironment(t *testing.T) {
	path := os.Getenv("CASMAN_VERIFY_CATALOG_PATH")
	if path == "" {
		t.Skip("CASMAN_VERIFY_CATALOG_PATH is not set")
	}
	db, err := store.New(path)
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.VerifyCatalog(); err != nil {
		t.Fatalf("VerifyCatalog: %v", err)
	}
	if err := verifyCatalogProvenance(db); err != nil {
		t.Fatalf("verifyCatalogProvenance: %v", err)
	}
	if err := verifySourceLicenseTexts(db); err != nil {
		t.Fatalf("verifySourceLicenseTexts: %v", err)
	}
}

func TestRenderedTextPathDetection(t *testing.T) {
	path := filepath.Join("catalog", "linux", "1", "page.with-dot.gz")
	if !isRenderedTextFile(path, "PAGE(1) title\n\nBody") {
		t.Fatal("rendered text file was not detected")
	}
	if got := renderedNameFromPath(path); got != "page.with-dot" {
		t.Fatalf("rendered name = %q, want page.with-dot", got)
	}
	if isRenderedTextFile(path, ".TH PAGE 1\n.SH NAME") {
		t.Fatal("roff source was classified as rendered text")
	}
}

func TestReadSourceMetadataBesidePlatformSources(t *testing.T) {
	sourceRoot := filepath.Join(t.TempDir(), "linux")
	pagePath := filepath.Join(sourceRoot, "_catalog_sources", "gnu_coreutils", "1", "ls.1")
	metadataPath := filepath.Join(sourceRoot, "_metadata", "_catalog_sources", "gnu_coreutils", "1", "ls.1.json")
	if err := os.MkdirAll(filepath.Dir(metadataPath), 0755); err != nil {
		t.Fatal(err)
	}
	metadata := `{"source_id":"gnu_coreutils","source_notice_id":"gnu_coreutils:GPL-3.0-or-later","source_publisher":"GNU Project","source_url":"https://example.org/ls.1","source_version":"9.11","source_revision":"v9.11","source_license":"GPL-3.0-or-later","source_license_url":"https://spdx.org/licenses/GPL-3.0-or-later.html","source_license_basis":"SPDX-License-Identifier","source_retrieved_at":"2026-11-29T00:00:00Z","source_modifications":"Rendered source for display"}`
	if err := os.WriteFile(metadataPath, []byte(metadata), 0600); err != nil {
		t.Fatal(err)
	}

	got, err := readSourceMetadata(sourceRoot, pagePath)
	if err != nil {
		t.Fatalf("readSourceMetadata: %v", err)
	}
	if got == nil || got.Version != "9.11" || got.Revision != "v9.11" || got.License != "GPL-3.0-or-later" || !sourceMetadataEligible(got) {
		t.Fatalf("source metadata = %+v, want pinned source provenance", got)
	}
	if isManPageFile(metadataPath) {
		t.Fatal("metadata JSON was classified as a manual page")
	}
}

func TestSourceMetadataRequiresProvenanceAndExactLicense(t *testing.T) {
	valid := &sourceMetadata{
		SourceID: "systemd", SourceNoticeID: "systemd:LGPL-2.1-or-later", SourcePublisher: "systemd project",
		URL: "https://example.org/page.xml", Version: "262.2", Revision: "abc123",
		License: "LGPL-2.1-or-later", LicenseURL: "https://spdx.org/licenses/LGPL-2.1-or-later.html",
		LicenseBasis: "upstream-project-default", RetrievedAt: "2026-11-29T00:00:00Z", Modifications: "Generated from XML",
	}
	if !sourceMetadataEligible(valid) {
		t.Fatal("complete independently licensed source metadata was rejected")
	}
	missing := *valid
	missing.SourceNoticeID = ""
	if sourceMetadataEligible(&missing) {
		t.Fatal("metadata without a notice key was accepted")
	}
	unknown := *valid
	unknown.License = "NOASSERTION"
	unknown.SourceNoticeID = "systemd:NOASSERTION"
	if sourceMetadataEligible(&unknown) {
		t.Fatal("unknown license metadata was accepted")
	}
	compound := *valid
	compound.License = "MIT OR GPL-3.0-only"
	compound.SourceNoticeID = "systemd:MIT OR GPL-3.0-only"
	if sourceMetadataEligible(&compound) {
		t.Fatal("compound license metadata was accepted")
	}
	linuxManual := *valid
	linuxManual.SourceID = "linux_manpages"
	linuxManual.SourceNoticeID = "linux_manpages:Linux-man-pages-copyleft"
	linuxManual.License = "Linux-man-pages-copyleft"
	linuxManual.LicenseURL = "https://spdx.org/licenses/Linux-man-pages-copyleft.html"
	linuxManual.LicenseBasis = "SPDX-License-Identifier"
	if !sourceMetadataEligible(&linuxManual) {
		t.Fatal("recognized Linux man-pages license metadata was rejected")
	}
	freeBSDManual := *valid
	freeBSDManual.SourceID = "freebsd_src"
	freeBSDManual.SourceNoticeID = "freebsd_src:BSD-3-Clause"
	freeBSDManual.SourcePublisher = "FreeBSD project"
	freeBSDManual.License = "BSD-3-Clause"
	freeBSDManual.LicenseURL = "https://spdx.org/licenses/BSD-3-Clause.html"
	freeBSDManual.LicenseBasis = "canonical-license-text"
	if !sourceMetadataEligible(&freeBSDManual) {
		t.Fatal("canonical BSD license notice metadata was rejected")
	}
	for _, license := range []string{"Linux-man-pages-copyleft-var", "Linux-man-pages-copyleft-2-para"} {
		variant := linuxManual
		variant.License = license
		variant.SourceNoticeID = "linux_manpages:" + license
		variant.LicenseURL = "https://spdx.org/licenses/" + license + ".html"
		if !sourceMetadataEligible(&variant) {
			t.Errorf("recognized Linux man-pages license %q was rejected", license)
		}
	}
}

func TestSourceMetadataAcceptsExplicitPageLicenseStatement(t *testing.T) {
	metadata := &sourceMetadata{
		SourceID: "gnu_coreutils", SourceNoticeID: "gnu_coreutils:GPL-3.0-or-later", SourcePublisher: "GNU Project",
		URL: "https://example.org/ls.1", Version: "9.12", Revision: "v9.12",
		License: "GPL-3.0-or-later", LicenseURL: "https://spdx.org/licenses/GPL-3.0-or-later.html",
		LicenseBasis: "page-license-statement", RetrievedAt: "2026-11-30T22:45:27Z", Modifications: "Rendered from the pinned upstream manual source for catalog display.",
	}
	if !sourceMetadataEligible(metadata) {
		t.Fatal("explicit page-level license statement was rejected")
	}
}
