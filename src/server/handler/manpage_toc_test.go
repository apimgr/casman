package handler

import (
	"reflect"
	"testing"

	"github.com/apimgr/casman/src/server/template"
)

func TestManPageTOCExtractsSectionHeadings(t *testing.T) {
	content := `<div class="man-page"><section id="name"><h2 id="name">NAME</h2></section><section id="exit-status"><h2 id="exit-status">EXIT STATUS</h2></section></div>`
	want := []template.TOCItem{{ID: "sec-synopsis", Title: "Synopsis"}, {ID: "name", Title: "NAME"}, {ID: "exit-status", Title: "EXIT STATUS"}}
	if got := manPageTOC(content, true, "en"); !reflect.DeepEqual(got, want) {
		t.Fatalf("man page table of contents = %#v, want %#v", got, want)
	}
}
