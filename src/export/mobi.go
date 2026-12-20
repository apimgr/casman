package export

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	kfmobi "github.com/leotaku/mobi"
	"golang.org/x/text/language"
)

// BuildMOBI creates a reproducible KF8 MOBI book with one chapter per page.
func BuildMOBI(doc *Document) (result []byte, err error) {
	if doc == nil || len(doc.Pages) == 0 {
		return nil, fmt.Errorf("export: empty document")
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			result = nil
			err = fmt.Errorf("export: build MOBI: %v", recovered)
		}
	}()

	chapters := make([]kfmobi.Chapter, 0, len(doc.Pages))
	identity := bytes.NewBufferString(doc.Title)
	if doc.IncludeTOC {
		var toc strings.Builder
		toc.WriteString("<h1>Contents</h1><ol>")
		for _, page := range doc.Pages {
			if page == nil {
				continue
			}
			fmt.Fprintf(&toc, "<li>%s(%s)</li>", html.EscapeString(page.Name), html.EscapeString(page.Section))
		}
		toc.WriteString("</ol>")
		chapters = append(chapters, kfmobi.Chapter{Title: "Contents", Chunks: kfmobi.Chunks(toc.String())})
	}
	for _, page := range doc.Pages {
		if page == nil {
			continue
		}
		title := fmt.Sprintf("%s(%s)", page.Name, page.Section)
		body := bytes.NewBuffer(nil)
		fmt.Fprintf(body, "<h1>%s</h1>", html.EscapeString(title))
		if page.Title != "" {
			fmt.Fprintf(body, "<p><em>%s</em></p>", html.EscapeString(page.Title))
		}
		if header := sourceHeader(page); header != "" {
			fmt.Fprintf(body, "<details><summary>%s</summary><pre>%s</pre></details>", html.EscapeString(i18n.Translate(doc.Language, "manpage.source_notice")), html.EscapeString(header))
		}
		if page.Synopsis != "" {
			fmt.Fprintf(body, "<h2>Synopsis</h2><pre>%s</pre>", html.EscapeString(page.Synopsis))
		}
		if doc.IncludeTLDR {
			fmt.Fprintf(body, "<h2>TLDR</h2><p>%s</p>", html.EscapeString(page.Title))
		}
		if page.ContentHTML != "" {
			body.WriteString(page.ContentHTML)
		} else {
			fmt.Fprintf(body, "<pre>%s</pre>", html.EscapeString(page.ContentText))
		}
		chapters = append(chapters, kfmobi.Chapter{Title: title, Chunks: kfmobi.Chunks(body.String())})
		fmt.Fprintf(identity, "\x00%s\x00%s\x00%s", page.Platform, title, body.String())
	}
	if len(chapters) == 0 {
		return nil, fmt.Errorf("export: no non-nil pages")
	}
	checksum := sha256.Sum256(identity.Bytes())
	book := kfmobi.Book{
		Title:       doc.Title,
		Authors:     []string{"casman"},
		CreatedDate: time.Unix(0, 0).UTC(),
		Language:    language.English,
		Chapters:    chapters,
		UniqueID:    binary.BigEndian.Uint32(checksum[:4]),
	}
	if book.UniqueID == 0 {
		book.UniqueID = 1
	}
	var output bytes.Buffer
	if err := book.Realize().Write(&output); err != nil {
		return nil, fmt.Errorf("export: write MOBI: %w", err)
	}
	return output.Bytes(), nil
}
