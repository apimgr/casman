package export

import (
	"bytes"
	"fmt"
	"html"
	"strings"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/manpage"
	"github.com/apimgr/casman/src/server/model"
)

// BuildHTML returns a standalone HTML document with embedded CSS, suitable
// for saving locally and opening offline. Per IDEA.md "Export Formats".
func BuildHTML(doc *Document) ([]byte, error) {
	var b bytes.Buffer
	language := doc.Language
	if language == "" && len(doc.Pages) > 0 && doc.Pages[0] != nil {
		language = doc.Pages[0].Language
	}
	if language == "" {
		language = "en"
	}
	language = i18n.NormalizeLanguage(language)
	fmt.Fprintf(&b, `<!DOCTYPE html>
<html lang="%s">
<head>
  <meta charset="UTF-8">
  <title>%s</title>
  <meta name="generator" content="casman export">
  <style>
%s
  </style>
</head>
<body>
<header>
  <h1>%s</h1>
  %s
</header>
<main>
	`,
		html.EscapeString(language),
		html.EscapeString(doc.Title),
		standaloneCSS,
		html.EscapeString(doc.Title),
		subtitleHTML(doc.Subtitle),
	)

	if doc.IncludeTOC {
		ariaLabel := i18n.Translate(language, "common.table_of_contents")
		contents := i18n.Translate(language, "common.contents")
		fmt.Fprintf(&b, `<nav aria-label="%s"><h2>%s</h2><ol>`+"\n", html.EscapeString(ariaLabel), html.EscapeString(contents))
		for _, page := range doc.Pages {
			if page == nil {
				continue
			}
			fmt.Fprintf(&b, `<li><a href="#%s">%s(%s)</a></li>`+"\n", pageExportID(page), html.EscapeString(page.Name), html.EscapeString(page.Section))
		}
		b.WriteString("</ol></nav>\n")
	}

	for _, page := range doc.Pages {
		if page == nil {
			continue
		}
		fmt.Fprintf(&b, `<section class="manpage">
  <h2 id="%s">%s(%s)</h2>
  <p class="meta"><em>%s</em> &mdash; %s</p>
`,
			html.EscapeString(pageExportID(page)),
			html.EscapeString(page.Name),
			html.EscapeString(page.Section),
			html.EscapeString(page.Title),
			html.EscapeString(page.Platform),
		)
		if header := sourceHeader(page); header != "" {
			fmt.Fprintf(&b, "  <details><summary>%s</summary><pre>%s</pre></details>\n", html.EscapeString(i18n.Translate(language, "manpage.source_notice")), html.EscapeString(header))
		}
		if page.Synopsis != "" {
			fmt.Fprintf(&b, "  <h3>%s</h3><pre>%s</pre>\n",
				html.EscapeString(i18n.Translate(language, "export.synopsis_heading")), html.EscapeString(page.Synopsis))
		}
		if doc.IncludeTLDR {
			fmt.Fprintf(&b, "  <h3>%s</h3><p>%s</p>\n",
				html.EscapeString(i18n.Translate(language, "export.tldr_heading")), html.EscapeString(page.Title))
		}
		body := page.ContentHTML
		if body == "" {
			body = "<pre>" + html.EscapeString(page.ContentText) + "</pre>"
		}
		b.WriteString(body)
		b.WriteString("\n</section>\n")
	}

	generatedBy := i18n.TranslateFormat(language, "export.generated_by", map[string]string{"name": "casman"})
	fmt.Fprintf(&b, `</main>
<footer><p>%s</p></footer>
</body>
</html>
`, html.EscapeString(generatedBy))
	return b.Bytes(), nil
}

func sourceHeader(page *model.ManPage) string {
	if page == nil || !strings.HasPrefix(page.SourceLicense, "Linux-man-pages-copyleft") {
		return ""
	}
	return manpage.SourceHeader(page.SourceRaw)
}

func pageExportID(page *model.ManPage) string {
	return strings.ToLower(page.Name) + "-" + page.Section + "-" + strings.ToLower(page.Platform)
}

func subtitleHTML(s string) string {
	if s == "" {
		return ""
	}
	return "<p>" + html.EscapeString(s) + "</p>"
}

const standaloneCSS = `
body { font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
       max-width: 880px; margin: 2rem auto; padding: 0 1rem;
       color: #1f2330; background: #ffffff; line-height: 1.6; }
header { border-bottom: 2px solid #d0d3dc; padding-bottom: 1rem; margin-bottom: 2rem; }
h1 { color: #d63a55; margin: 0 0 0.5rem; }
h2 { border-bottom: 1px solid #d0d3dc; padding-bottom: 0.4rem; margin-top: 2.5rem; }
h3 { margin-top: 1.5rem; }
section.manpage { margin-bottom: 3rem; page-break-after: always; }
section.manpage:last-child { page-break-after: auto; }
.meta { color: #5b6273; }
pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      background: #f1f3f7; padding: 0.75rem 1rem; border-radius: 4px;
      overflow-x: auto; white-space: pre-wrap; }
code { background: #f1f3f7; padding: 0.1rem 0.3rem; border-radius: 3px; }
footer { color: #5b6273; font-size: 0.85rem; margin-top: 3rem;
         border-top: 1px solid #d0d3dc; padding-top: 1rem; text-align: center; }
@media print {
  body { color: #000; }
  section.manpage { page-break-after: always; }
  pre { background: #f5f5f5; }
}
`
