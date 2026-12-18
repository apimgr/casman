package server

import (
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func TestDebugAppScriptEmbedsResolvedLocaleMessages(t *testing.T) {
	document, err := html.Parse(strings.NewReader(`<!doctype html><html lang="es"><body>` + debugAppScript("es") + `</body></html>`))
	if err != nil {
		t.Fatalf("parse debug page script: %v", err)
	}
	var messagesJSON string
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "script" {
			for _, attribute := range node.Attr {
				if attribute.Key == "data-messages" {
					messagesJSON = attribute.Val
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(document)
	var messages map[string]string
	if err := json.Unmarshal([]byte(messagesJSON), &messages); err != nil {
		t.Fatalf("decode debug script messages: %v", err)
	}
	if messages["copy_code"] != "Copiar código" {
		t.Errorf("debug app script copy label = %q, want the Spanish translation", messages["copy_code"])
	}
}
