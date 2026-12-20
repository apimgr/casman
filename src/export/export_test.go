package export

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/server/model"
)

func sampleDoc() *Document {
	return &Document{
		Title:    "ls(1)",
		Subtitle: "Linux man pages",
		Pages: []*model.ManPage{{
			Name:            "ls",
			Section:         "1",
			Platform:        "linux",
			Title:           "list directory contents",
			Synopsis:        "ls [OPTION]... [FILE]...",
			ContentText:     "List information about the FILEs (the current directory by default).",
			ContentHTML:     "<p>List information about the <em>FILEs</em>.</p>",
			ContentMarkdown: "List information about the *FILEs*.",
		}},
	}
}

func TestParseFormat(t *testing.T) {
	cases := map[string]Format{
		"pdf": FormatPDF, ".pdf": FormatPDF, "PDF": FormatPDF,
		"epub": FormatEPUB, ".EPUB": FormatEPUB,
		"html": FormatHTML, "mobi": FormatMOBI,
	}
	for in, want := range cases {
		got, err := ParseFormat(in)
		if err != nil || got != want {
			t.Errorf("ParseFormat(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
}

func TestBuildPDF_Smoke(t *testing.T) {
	doc := sampleDoc()
	out, ct, err := Build(doc, FormatPDF)
	if err != nil {
		t.Fatalf("BuildPDF: %v", err)
	}
	if !bytes.HasPrefix(out, []byte("%PDF-")) {
		t.Errorf("output is not a PDF (first bytes: %q)", out[:8])
	}
	if ct != "application/pdf" {
		t.Errorf("content-type = %q", ct)
	}
}

func TestPDFLabelsUseRequestedLanguage(t *testing.T) {
	labels := pdfLabelsForLanguage("es", "linux", "1", 1)
	for _, value := range []string{
		"1 página", "Contenido", "Plataforma: linux", "Sección: 1",
		"Sinopsis", "Resumen rápido", "Descripción", "No hay contenido de texto disponible",
	} {
		if !strings.Contains(strings.Join([]string{labels.PageCount, labels.Contents, labels.PlatformSection, labels.Synopsis, labels.TLDR, labels.Description, labels.NoTextContent}, "\n"), value) {
			t.Errorf("Spanish PDF labels omit %q", value)
		}
	}
}

func TestCatalogForLanguageTranslatesFormatDescriptions(t *testing.T) {
	formats := CatalogForLanguage("es")
	if len(formats) == 0 || formats[0].ID != "pdf" || formats[0].Description != "PDF de calidad de impresión, con un capítulo por página de manual." {
		t.Fatalf("Spanish export format catalogue = %#v", formats)
	}
}

func TestBuildEPUB_Smoke(t *testing.T) {
	doc := sampleDoc()
	doc.Pages[0].ContentHTML = `<p onclick="alert(1)">List <em>FILEs</em>.</p><script>alert(1)</script><br>`
	out, ct, err := Build(doc, FormatEPUB)
	if err != nil {
		t.Fatalf("BuildEPUB: %v", err)
	}
	// EPUB is a ZIP, so it starts with PK signature.
	if !bytes.HasPrefix(out, []byte{0x50, 0x4B, 0x03, 0x04}) {
		t.Errorf("output is not a ZIP/EPUB (first bytes: % x)", out[:4])
	}
	if ct != "application/epub+zip" {
		t.Errorf("content-type = %q", ct)
	}
	archive, err := zip.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatalf("read EPUB archive: %v", err)
	}
	if len(archive.File) == 0 || archive.File[0].Name != "mimetype" || archive.File[0].Method != zip.Store {
		t.Fatal("EPUB must start with an uncompressed mimetype entry")
	}
	entries := make(map[string]string, len(archive.File))
	for _, file := range archive.File {
		reader, err := file.Open()
		if err != nil {
			t.Fatalf("open EPUB entry %s: %v", file.Name, err)
		}
		content, readErr := io.ReadAll(reader)
		closeErr := reader.Close()
		if readErr != nil || closeErr != nil {
			t.Fatalf("read EPUB entry %s: read=%v close=%v", file.Name, readErr, closeErr)
		}
		entries[file.Name] = string(content)
		if strings.HasSuffix(file.Name, ".xhtml") || strings.HasSuffix(file.Name, ".opf") || strings.HasSuffix(file.Name, ".xml") {
			decoder := xml.NewDecoder(strings.NewReader(string(content)))
			for {
				_, err := decoder.Token()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("EPUB entry %s is not well-formed XML: %v", file.Name, err)
				}
			}
		}
	}
	if entries["mimetype"] != "application/epub+zip" || !strings.Contains(entries["EPUB/page-1.xhtml"], "<em>FILEs</em>") {
		t.Error("EPUB is missing its required MIME type or formatted man-page content")
	}
	if strings.Contains(entries["EPUB/page-1.xhtml"], "onclick") || strings.Contains(entries["EPUB/page-1.xhtml"], "<script") {
		t.Error("EPUB retained active or executable page content")
	}
}

func TestBuildHTML_Smoke(t *testing.T) {
	doc := sampleDoc()
	out, ct, err := Build(doc, FormatHTML)
	if err != nil {
		t.Fatalf("BuildHTML: %v", err)
	}
	if !strings.HasPrefix(string(out), "<!DOCTYPE html>") {
		t.Errorf("output is not standalone HTML (first 30 bytes: %q)", out[:30])
	}
	if !strings.Contains(string(out), "ls(1)") {
		t.Error("output missing page title")
	}
	if ct != "text/html; charset=utf-8" {
		t.Errorf("content-type = %q", ct)
	}
}

func TestBuildHTMLPreservesConditionalLinuxLicenseHeader(t *testing.T) {
	doc := sampleDoc()
	doc.Language = "fr"
	page := doc.Pages[0]
	header := `.\" Copyright 2007, an author
.\" SPDX-License-Identifier: Linux-man-pages-copyleft
`
	page.SourceLicense = "Linux-man-pages-copyleft"
	page.SourceRaw = header + ".TH ls 1\n.SH NAME\n"
	out, _, err := Build(doc, FormatHTML)
	if err != nil {
		t.Fatalf("Build HTML: %v", err)
	}
	content := string(out)
	if !strings.Contains(content, "Mention de la source originale") || !strings.Contains(content, "Copyright 2007, an author") || !strings.Contains(content, "SPDX-License-Identifier: Linux-man-pages-copyleft") {
		t.Fatalf("HTML export did not preserve the source header: %s", content)
	}
}

func TestBuildHTML_ExportOptions(t *testing.T) {
	doc := sampleDoc()
	doc.Language = "fr"
	doc.IncludeTOC = true
	doc.IncludeTLDR = true
	out, _, err := Build(doc, FormatHTML)
	if err != nil {
		t.Fatalf("BuildHTML with options: %v", err)
	}
	content := string(out)
	for _, expected := range []string{`<html lang="fr">`, `aria-label="Table of contents"`, `href="#ls-1-linux"`, "<h3>TLDR</h3><p>list directory contents</p>"} {
		if !strings.Contains(content, expected) {
			t.Errorf("standalone export missing %q", expected)
		}
	}
}

func TestBuildMOBI_Smoke(t *testing.T) {
	out, contentType, err := Build(sampleDoc(), FormatMOBI)
	if err != nil {
		t.Fatalf("BuildMOBI: %v", err)
	}
	if !bytes.Contains(out, []byte("BOOKMOBI")) {
		t.Fatal("output does not contain the Palm MOBI signature")
	}
	if contentType != "application/x-mobipocket-ebook" {
		t.Errorf("content-type = %q", contentType)
	}
}

func TestBuild_EmptyDoc(t *testing.T) {
	if _, _, err := Build(&Document{Title: "empty"}, FormatPDF); err == nil {
		t.Error("expected error for empty doc")
	}
}

func TestBuild_UnknownFormat(t *testing.T) {
	if _, _, err := Build(sampleDoc(), Format("xyz")); err == nil {
		t.Error("expected error for unknown format")
	}
}

func TestCatalog_HasAll(t *testing.T) {
	cat := Catalog()
	if len(cat) != len(Available()) {
		t.Errorf("Catalog has %d entries, Available has %d", len(cat), len(Available()))
	}
	ids := map[string]bool{}
	for _, fi := range cat {
		ids[fi.ID] = true
	}
	for _, want := range []string{"pdf", "epub", "html", "mobi"} {
		if !ids[want] {
			t.Errorf("catalog missing %q", want)
		}
	}
}
