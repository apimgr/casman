package export

import (
	"bytes"
	"fmt"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/jung-kurt/gofpdf"
)

type pdfLabels struct {
	PageCount       string
	Contents        string
	PlatformSection string
	Synopsis        string
	TLDR            string
	Description     string
	NoTextContent   string
}

func pdfLabelsForLanguage(language, platform, section string, pageCount int) pdfLabels {
	return pdfLabels{
		PageCount: i18n.TranslatePlural(language, "plurals.export_pages", pageCount),
		Contents:  i18n.Translate(language, "export.contents_heading"),
		PlatformSection: i18n.TranslateFormat(language, "export.pdf_platform_section", map[string]string{
			"platform": platform, "section": section,
		}),
		Synopsis:      i18n.Translate(language, "export.synopsis_heading"),
		TLDR:          i18n.Translate(language, "export.tldr_heading"),
		Description:   i18n.Translate(language, "export.description_heading"),
		NoTextContent: i18n.Translate(language, "export.no_text_content"),
	}
}

// BuildPDF renders a Document as a multi-section PDF. Layout is:
//   - Title page with the document title and subtitle.
//   - One chapter per page in doc.Pages, page-broken between chapters.
//   - Synopsis rendered in monospace; body text from page.ContentText so we
//     stay independent of the HTML toolchain.
func BuildPDF(doc *Document) ([]byte, error) {
	labels := pdfLabelsForLanguage(doc.Language, "", "", len(doc.Pages))
	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.SetMargins(20, 20, 20)
	pdf.SetAutoPageBreak(true, 25)

	pdf.AddPage()
	pdf.SetFont("Helvetica", "B", 24)
	pdf.MultiCell(0, 12, doc.Title, "", "C", false)
	if doc.Subtitle != "" {
		pdf.SetFont("Helvetica", "", 14)
		pdf.Ln(4)
		pdf.MultiCell(0, 8, doc.Subtitle, "", "C", false)
	}
	pdf.Ln(10)
	pdf.SetFont("Helvetica", "", 10)
	pdf.MultiCell(0, 6, labels.PageCount, "", "C", false)
	if doc.IncludeTOC {
		pdf.AddPage()
		pdf.SetFont("Helvetica", "B", 18)
		pdf.MultiCell(0, 10, labels.Contents, "", "L", false)
		pdf.SetFont("Helvetica", "", 11)
		for _, page := range doc.Pages {
			if page != nil {
				pdf.MultiCell(0, 7, fmt.Sprintf("%s(%s)", page.Name, page.Section), "", "L", false)
			}
		}
	}

	for _, page := range doc.Pages {
		if page == nil {
			continue
		}
		pdf.AddPage()

		pdf.SetFont("Helvetica", "B", 18)
		pdf.MultiCell(0, 10, fmt.Sprintf("%s(%s)", page.Name, page.Section), "", "L", false)

		pdf.SetFont("Helvetica", "I", 11)
		pdf.MultiCell(0, 6, page.Title, "", "L", false)

		pdf.SetFont("Helvetica", "", 9)
		labels = pdfLabelsForLanguage(doc.Language, page.Platform, page.Section, len(doc.Pages))
		pdf.MultiCell(0, 5, labels.PlatformSection, "", "L", false)
		pdf.Ln(4)

		if page.Synopsis != "" {
			pdf.SetFont("Helvetica", "B", 12)
			pdf.MultiCell(0, 7, labels.Synopsis, "", "L", false)
			pdf.SetFont("Courier", "", 9)
			pdf.MultiCell(0, 5, page.Synopsis, "", "L", false)
			pdf.Ln(3)
		}
		if doc.IncludeTLDR {
			pdf.SetFont("Helvetica", "B", 12)
			pdf.MultiCell(0, 7, labels.TLDR, "", "L", false)
			pdf.SetFont("Helvetica", "", 10)
			pdf.MultiCell(0, 5, page.Title, "", "L", false)
			pdf.Ln(3)
		}

		body := page.ContentText
		if header := sourceHeader(page); header != "" {
			body = i18n.Translate(doc.Language, "manpage.source_notice") + "\n" + header + "\n" + body
		}
		if body == "" {
			body = page.ContentMarkdown
		}
		if body == "" {
			body = "[" + labels.NoTextContent + "]"
		}
		pdf.SetFont("Helvetica", "B", 12)
		pdf.MultiCell(0, 7, labels.Description, "", "L", false)
		pdf.SetFont("Courier", "", 9)
		pdf.MultiCell(0, 4.5, body, "", "L", false)
	}

	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, fmt.Errorf("pdf output: %w", err)
	}
	return buf.Bytes(), nil
}
