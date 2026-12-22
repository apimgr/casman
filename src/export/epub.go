package export

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	htmlstd "html"
	"io"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/model"
)

// BuildEPUB packages the document as an EPUB 3 archive entirely in memory.
func BuildEPUB(doc *Document) ([]byte, error) {
	if doc == nil {
		return nil, fmt.Errorf("build EPUB: document is nil")
	}
	language := epubDocumentLanguage(doc)
	identifier := epubIdentifier(doc)
	var output bytes.Buffer
	archive := zip.NewWriter(&output)
	if err := writeEPUBEntry(archive, "mimetype", "application/epub+zip", zip.Store); err != nil {
		return nil, err
	}
	if err := writeEPUBEntry(archive, "META-INF/container.xml", epubContainer, zip.Deflate); err != nil {
		return nil, err
	}
	if err := writeEPUBEntry(archive, "EPUB/nav.xhtml", epubNavigation(doc, language), zip.Deflate); err != nil {
		return nil, err
	}
	for index, page := range doc.Pages {
		if page == nil {
			continue
		}
		content, err := epubPage(page, language, doc.IncludeTLDR)
		if err != nil {
			return nil, fmt.Errorf("render EPUB page %s(%s): %w", page.Name, page.Section, err)
		}
		if err := writeEPUBEntry(archive, fmt.Sprintf("EPUB/page-%d.xhtml", index+1), content, zip.Deflate); err != nil {
			return nil, err
		}
	}
	if err := writeEPUBEntry(archive, "EPUB/package.opf", epubPackage(doc, language, identifier), zip.Deflate); err != nil {
		return nil, err
	}
	if err := archive.Close(); err != nil {
		return nil, fmt.Errorf("close EPUB archive: %w", err)
	}
	return output.Bytes(), nil
}

const epubContainer = `<?xml version="1.0" encoding="UTF-8"?>
<container xmlns="urn:oasis:names:tc:opendocument:xmlns:container" version="1.0"><rootfiles><rootfile full-path="EPUB/package.opf" media-type="application/oebps-package+xml"/></rootfiles></container>`

func epubIdentifier(doc *Document) string {
	var source strings.Builder
	source.WriteString(doc.Title)
	for _, page := range doc.Pages {
		if page == nil {
			continue
		}
		_, _ = fmt.Fprintf(&source, "\x00%s\x00%s\x00%s\x00%s", page.Platform, page.Section, page.Name, page.ContentText)
	}
	digest := sha256.Sum256([]byte(source.String()))
	return "urn:sha256:" + hex.EncodeToString(digest[:])
}

func epubNavigation(doc *Document, language string) string {
	var items strings.Builder
	for index, page := range doc.Pages {
		if page == nil {
			continue
		}
		label := fmt.Sprintf("%s(%s)", page.Name, page.Section)
		_, _ = fmt.Fprintf(&items, `<li><a href="page-%d.xhtml">%s</a></li>`, index+1, htmlstd.EscapeString(label))
	}
	language = epubLanguage(language)
	return `<?xml version="1.0" encoding="UTF-8"?>` +
		`<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops" lang="` + htmlstd.EscapeString(language) + `" xml:lang="` + htmlstd.EscapeString(language) + `"><head><title>` + htmlstd.EscapeString(doc.Title) + `</title></head><body><nav epub:type="toc" id="toc"><h1>` + htmlstd.EscapeString(i18n.Translate(language, "server_ui.bookmarks_bundle_contents")) + `</h1><ol>` + items.String() + `</ol></nav></body></html>`
}

func epubDocumentLanguage(doc *Document) string {
	if doc == nil {
		return "en"
	}
	language := strings.TrimSpace(doc.Language)
	if language == "" {
		for _, page := range doc.Pages {
			if page != nil && strings.TrimSpace(page.Language) != "" {
				language = page.Language
				break
			}
		}
	}
	return i18n.NormalizeLanguage(language)
}

func epubPackage(doc *Document, language, identifier string) string {
	var manifest, spine strings.Builder
	manifest.WriteString(`<item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>`)
	for index, page := range doc.Pages {
		if page == nil {
			continue
		}
		id := fmt.Sprintf("page-%d", index+1)
		fmt.Fprintf(&manifest, `<item id="%s" href="%s.xhtml" media-type="application/xhtml+xml"/>`, id, id)
		fmt.Fprintf(&spine, `<itemref idref="%s"/>`, id)
	}
	title := strings.TrimSpace(doc.Title)
	if title == "" {
		title = "casman"
	}
	return `<?xml version="1.0" encoding="UTF-8"?>` +
		`<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="book-id"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="book-id">` + identifier + `</dc:identifier><dc:title>` + htmlstd.EscapeString(title) + `</dc:title><dc:language>` + htmlstd.EscapeString(epubLanguage(language)) + `</dc:language><dc:creator>casman</dc:creator>` +
		func() string {
			if doc.Subtitle == "" {
				return ""
			}
			return `<dc:description>` + htmlstd.EscapeString(doc.Subtitle) + `</dc:description>`
		}() + `</metadata><manifest>` + manifest.String() + `</manifest><spine>` + spine.String() + `</spine></package>`
}

func epubPage(page *model.ManPage, language string, includeTLDR bool) (string, error) {
	var body strings.Builder
	_, _ = fmt.Fprintf(&body, `<h1>%s(%s)</h1><p><em>%s</em></p>`, htmlstd.EscapeString(page.Name), htmlstd.EscapeString(page.Section), htmlstd.EscapeString(page.Title))
	if header := sourceHeader(page); header != "" {
		body.WriteString(`<section><h2>` + htmlstd.EscapeString(i18n.Translate(language, "manpage.source_notice")) + `</h2><pre>` + htmlstd.EscapeString(header) + `</pre></section>`)
	}
	if page.Synopsis != "" {
		body.WriteString(`<section><h2>` + htmlstd.EscapeString(i18n.Translate(language, "server_ui.synopsis")) + `</h2><pre>` + htmlstd.EscapeString(page.Synopsis) + `</pre></section>`)
	}
	if includeTLDR {
		body.WriteString(`<section><h2>` + htmlstd.EscapeString(i18n.Translate(language, "export.tldr_heading")) + `</h2><p>` + htmlstd.EscapeString(page.Title) + `</p></section>`)
	}
	fragment := page.ContentHTML
	if fragment == "" {
		fragment = `<pre>` + htmlstd.EscapeString(page.ContentText) + `</pre>`
	}
	nodes, err := html.ParseFragment(strings.NewReader(fragment), &html.Node{Type: html.ElementNode, DataAtom: atom.Body, Data: "body"})
	if err != nil {
		return "", fmt.Errorf("parse page content: %w", err)
	}
	for _, node := range nodes {
		if err := writeXHTMLNode(&body, node); err != nil {
			return "", err
		}
	}
	lang := epubLanguage(language)
	return `<?xml version="1.0" encoding="UTF-8"?>` + `<html xmlns="http://www.w3.org/1999/xhtml" lang="` + htmlstd.EscapeString(lang) + `" xml:lang="` + htmlstd.EscapeString(lang) + `"><head><title>` + htmlstd.EscapeString(page.Name+"("+page.Section+")") + `</title><meta charset="UTF-8"/><style>body{font-family:serif;line-height:1.5}pre{white-space:pre-wrap;overflow-wrap:anywhere}img{max-width:100%}</style></head><body>` + body.String() + `</body></html>`, nil
}

func writeXHTMLNode(output io.Writer, node *html.Node) error {
	switch node.Type {
	case html.TextNode:
		return xml.EscapeText(output, []byte(node.Data))
	case html.ElementNode:
		if isUnsafeEPUBElement(node.Data) {
			return nil
		}
		if _, err := io.WriteString(output, "<"+node.Data); err != nil {
			return err
		}
		for _, attribute := range node.Attr {
			if strings.HasPrefix(strings.ToLower(attribute.Key), "on") || strings.EqualFold(attribute.Key, "srcdoc") {
				continue
			}
			if _, err := io.WriteString(output, " "+attribute.Key+`="`); err != nil {
				return err
			}
			if err := xml.EscapeText(output, []byte(attribute.Val)); err != nil {
				return err
			}
			if _, err := io.WriteString(output, `"`); err != nil {
				return err
			}
		}
		if isVoidEPUBElement(node.Data) {
			_, err := io.WriteString(output, "/>")
			return err
		}
		if _, err := io.WriteString(output, ">"); err != nil {
			return err
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if err := writeXHTMLNode(output, child); err != nil {
				return err
			}
		}
		_, err := io.WriteString(output, "</"+node.Data+">")
		return err
	case html.CommentNode:
		return nil
	default:
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if err := writeXHTMLNode(output, child); err != nil {
				return err
			}
		}
	}
	return nil
}

func isUnsafeEPUBElement(name string) bool {
	switch strings.ToLower(name) {
	case "script", "iframe", "object", "embed", "form", "base":
		return true
	default:
		return false
	}
}

func isVoidEPUBElement(name string) bool {
	switch strings.ToLower(name) {
	case "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr":
		return true
	default:
		return false
	}
}

func epubLanguage(language string) string {
	language = strings.TrimSpace(language)
	if language == "" {
		return "en"
	}
	return language
}

func writeEPUBEntry(archive *zip.Writer, name, content string, method uint16) error {
	header := &zip.FileHeader{Name: name, Method: method}
	writer, err := archive.CreateHeader(header)
	if err != nil {
		return fmt.Errorf("create EPUB entry %s: %w", name, err)
	}
	if _, err := io.WriteString(writer, content); err != nil {
		return fmt.Errorf("write EPUB entry %s: %w", name, err)
	}
	return nil
}
