package template

import (
	"bytes"
	htmltemplate "html/template"
	"strings"
	"testing"

	"github.com/casapps/casman/src/server/model"
)

func TestManPageTOCIsServerRenderedAndNative(t *testing.T) {
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	data := ManPageData{
		Title:       "ls(1)",
		Name:        "ls",
		Section:     "1",
		Platform:    "linux",
		ContentHTML: htmltemplate.HTML(`<section id="name"><h2 id="name">NAME</h2></section>`),
		TOC:         []TOCItem{{ID: "name", Title: "NAME"}, {ID: "description", Title: "DESCRIPTION"}},
	}
	var output bytes.Buffer
	if err := templates.Render(&output, "manpage.html", data); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`data-js-has-toc`,
		`<nav class="toc-sidebar"`,
		`<details open>`,
		`<summary class="toc-toggle" aria-controls="tocList">`,
		`<ol id="tocList" class="toc-list">`,
		`href="#name" data-js-toc-target="name">NAME</a>`,
	} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("server-rendered table of contents missing %q", want)
		}
	}
	if strings.Contains(output.String(), `id="tocList" class="toc-list" hidden`) {
		t.Fatal("native table of contents is hidden without JavaScript")
	}
	if !strings.Contains(output.String(), `data-js-bookmark hidden`) {
		t.Fatal("JavaScript-only bookmark control is visible without its handler")
	}
}

func TestManPageCommonUsageIsASecondLevelHeading(t *testing.T) {
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	data := ManPageData{
		Name: "ls", Section: "1", Platform: "linux",
		TLDR: &model.TLDR{CommonExamples: []model.TLDRExample{{Command: "ls -la"}}},
	}
	var output bytes.Buffer
	if err := templates.Render(&output, "manpage.html", data); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `<h2>Common usage</h2>`) {
		t.Fatal("common usage must be a second-level heading under the page title")
	}
}
