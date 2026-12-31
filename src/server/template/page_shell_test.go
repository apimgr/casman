package template

import (
	"bytes"
	htmltemplate "html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/model"
)

func TestServerPageShellConformance(t *testing.T) {
	pages := []struct {
		name       string
		data       any
		breadcrumb string
	}{
		{"healthz.html", HealthData{Title: "Health", Health: model.HealthResponse{Project: model.ProjectInfo{Name: "casman", Tagline: "Man pages", Description: "Reference pages"}, Status: "healthy"}}, ""},
		{"contact.html", ContactData{Title: "Contact", CSRFToken: "csrf", FormToken: "form", Values: map[string]string{}}, ""},
		{"contact.html", ContactData{Title: "Contact", CSRFToken: "csrf", FormToken: "form", CaptchaID: "fallback-id", CaptchaProvider: "recaptcha", CaptchaSiteKey: "public-site-key", Challenge: "What is 2 + 2?", Values: map[string]string{}}, ""},
		{"preferences.html", PreferencesData{Title: "Preferences", CSRFToken: "csrf", CanonicalURL: "https://example.test/server/preferences", Languages: nil, HubPages: RegisteredHubPages("/server/preferences", "en", nil)}, ""},
		{"preferences_sync.html", PreferencesSyncData{Title: "Sync", CSRFToken: "csrf", URL: "https://example.test/preferences"}, "/server/preferences"},
		{"bookmarks.html", BookmarkData{Lang: "en", Title: "Bookmarks", CSRFToken: "csrf"}, "/server/preferences"},
		{"owner_tokens.html", OwnerTokensData{Title: "Tokens", CSRFToken: "csrf"}, "/server/preferences"},
		{"owner_tokens.html", OwnerTokensData{Title: "Tokens", CSRFToken: "csrf", HasOwner: true, RevealValue: "primary-token", Primary: OwnerTokenItem{Revealed: "linked-token"}}, "/server/preferences"},
		{"healthz.html", HealthData{Title: "Health", Health: model.HealthResponse{Project: model.ProjectInfo{Name: "casman", Tagline: "Man pages", Description: "Reference pages"}, Status: "healthy", Cluster: model.ClusterInfo{Enabled: true, Primary: "node", Nodes: []string{"node"}}, Features: model.FeaturesInfo{Tor: model.TorInfo{Enabled: true, Status: "healthy", Hostname: "example.onion"}}}}, ""},
		{"security_thanks.html", SecurityThanksData{Title: "Acknowledgments"}, ""},
		{"security_report_status.html", SecurityReportStatusData{Title: "Report status", TrackingID: "tracking"}, ""},
		{"error.html", ErrorData{Title: "Not found", Code: 404, Message: "Not found"}, ""},
		{"server_page.html", ServerPageData{Title: "About", Heading: "About", Intro: "About this service", SEO: SEOData{DocsURL: "https://example.test/tree/main/docs"}, Sections: []ServerPageSection{{Heading: "Details", Body: "Information"}}}, ""},
		{"server_page.html", ServerPageData{Title: "About", Heading: "About", Intro: "About this service", SEO: SEOData{ConsentBanner: true, ConsentMessage: "Consent", ConsentPolicyURL: "/server/privacy", ConsentPolicyText: "Privacy", ConsentDecline: "Decline", ConsentAccept: "Accept"}, Sections: []ServerPageSection{{Heading: "Details", Body: "Information"}}}, ""},
		{"server_page.html", ServerPageData{Title: "About", Heading: "About", Intro: "About this service", Sections: []ServerPageSection{{Heading: "Reference", Body: "[Help for MCP](/server/help/mcp)\n\n| Name | Value |\n| --- | --- |\n| one | two |", BodyFormat: "markdown"}}}, ""},
	}
	for _, path := range []string{"about", "privacy", "help", "terms", "contact", "dpo", "help/mcp", "security", "security/policy"} {
		page, ok := ServerPageContentFor(path, "1.0.0", "https://example.test", "en", nil)
		if !ok {
			t.Fatalf("server page %q is missing its registered content", path)
		}
		breadcrumb := ""
		switch path {
		case "help/mcp":
			breadcrumb = "/server/help"
		}
		pages = append(pages, struct {
			name       string
			data       any
			breadcrumb string
		}{name: "server_page.html", data: page, breadcrumb: breadcrumb})
	}
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, page := range pages {
		t.Run(page.name, func(t *testing.T) {
			var output bytes.Buffer
			if err := templates.Render(&output, page.name, page.data); err != nil {
				t.Fatal(err)
			}
			assertPageShell(t, output.String(), page.breadcrumb, page.name != "preferences.html")
			if serverPage, ok := page.data.(ServerPageData); ok && serverPage.SEO.DocsURL != "" && !strings.Contains(output.String(), `href="https://example.test/tree/main/docs" target="_blank" rel="noopener noreferrer">Docs</a>`) {
				t.Error("server page footer does not link to the canonical documentation URL")
			}
		})
	}
	for code := 400; code < 600; code++ {
		if http.StatusText(code) == "" {
			continue
		}
		code := code
		t.Run("error-"+http.StatusText(code), func(t *testing.T) {
			var output bytes.Buffer
			if err := templates.Render(&output, "error.html", ErrorData{Title: http.StatusText(code), Code: code, Message: http.StatusText(code)}); err != nil {
				t.Fatal(err)
			}
			assertPageShell(t, output.String(), "")
		})
	}

	request := httptest.NewRequest("GET", "https://example.test/server/docs/swagger", nil)
	var output bytes.Buffer
	fallback := DocsPageFallback{Operations: []DocsOperation{{Method: "GET", Path: "/api/v1/server/healthz", Summary: "Read health"}}}
	if err := RenderDocsPage(&output, request, "API Documentation", "/server/docs/swagger", "Explore the API.", "REST endpoints", "dark", htmltemplate.HTML("<p>Endpoints</p>"), "/api/v1/server/swagger", "https://example.test", "1.0.0", fallback); err != nil {
		t.Fatal(err)
	}
	assertPageShell(t, output.String(), "")
	if !strings.Contains(output.String(), "<noscript>") || !strings.Contains(output.String(), "/api/v1/server/swagger") {
		t.Fatal("documentation page is missing its no-JavaScript API fallback")
	}
	textRequest := httptest.NewRequest("GET", "https://example.test/server/docs/swagger", nil)
	textRequest.Header.Set("User-Agent", "Lynx/2.9")
	output.Reset()
	if err := RenderDocsPage(&output, textRequest, "API Documentation", "/server/docs/swagger", "Explore the API.", "REST endpoints", "dark", htmltemplate.HTML("<p>Interactive</p>"), "/api/v1/server/swagger", "https://example.test", "1.0.0", fallback); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "GET /api/v1/server/healthz") || strings.Contains(output.String(), "<p>Interactive</p>") || strings.Contains(output.String(), "<noscript>") {
		t.Fatalf("text-browser Swagger fallback is incomplete: operation=%t tool=%t noscript=%t", strings.Contains(output.String(), "GET /api/v1/server/healthz"), strings.Contains(output.String(), "<p>Interactive</p>"), strings.Contains(output.String(), "<noscript>"))
	}
	graphqlFallback := DocsPageFallback{GraphQLQuery: "{ __typename }", GraphQLLabel: "GraphQL query", GraphQLSubmit: "Run query"}
	output.Reset()
	if err := RenderDocsPage(&output, textRequest, "GraphQL API", "/server/docs/graphql", "Explore GraphQL.", "GraphQL", "dark", htmltemplate.HTML("<p>Interactive</p>"), "/api/v1/server/graphql", "https://example.test", "1.0.0", graphqlFallback); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `method="get" action="/api/v1/server/graphql"`) || !strings.Contains(output.String(), `name="query"`) || !strings.Contains(output.String(), "{ __typename }") {
		t.Fatal("text-browser GraphQL fallback did not render its GET query form")
	}
}

func TestPreferencesPageHeaderAndActionsFollowContract(t *testing.T) {
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	data := PreferencesData{
		Title: "Preferences", Lang: "en", Theme: "dark", CSRFToken: "csrf",
		CanonicalURL: "https://example.test/server/preferences",
		CancelURL:    "/browse?section=8",
		HubPages:     RegisteredHubPages("/server/preferences", "en", nil),
	}
	if err := templates.Render(&output, "preferences.html", data); err != nil {
		t.Fatal(err)
	}
	rendered := output.String()
	if strings.Contains(rendered, `class="theme-toggle-form"`) {
		t.Fatal("Preferences page rendered the shared header theme toggle")
	}
	document, err := html.Parse(strings.NewReader(rendered))
	if err != nil {
		t.Fatal(err)
	}
	var actionRow *html.Node
	var findActionRow func(*html.Node)
	findActionRow = func(node *html.Node) {
		if node.Type == html.ElementNode && hasClass(attributeValue(node, "class"), "preferences-actions") {
			actionRow = node
			return
		}
		for child := node.FirstChild; child != nil && actionRow == nil; child = child.NextSibling {
			findActionRow(child)
		}
	}
	findActionRow(document)
	if actionRow == nil {
		t.Fatal("Preferences form action row is missing")
	}
	var controls []*html.Node
	for child := actionRow.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			controls = append(controls, child)
		}
	}
	if len(controls) != 3 || controls[0].Data != "button" || !hasClass(attributeValue(controls[0], "class"), "btn-primary") || !strings.Contains(controls[0].FirstChild.Data, "Save") {
		t.Fatalf("first action must be Save/primary, got %#v", controls)
	}
	if controls[1].Data != "a" || !hasClass(attributeValue(controls[1], "class"), "btn-secondary") || !strings.Contains(controls[1].FirstChild.Data, "Cancel") || attributeValue(controls[1], "href") != "/browse?section=8" {
		t.Fatalf("second action must be Cancel/secondary, got <%s class=%q>", controls[1].Data, attributeValue(controls[1], "class"))
	}
	if controls[2].Data != "div" || !hasClass(attributeValue(controls[2], "class"), "preferences-reset-group") {
		t.Fatalf("third action must be the separate Reset group, got <%s class=%q>", controls[2].Data, attributeValue(controls[2], "class"))
	}
	var resetTrigger *html.Node
	for child := controls[2].FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && hasClass(attributeValue(child, "class"), "preferences-reset-trigger") {
			resetTrigger = child
			break
		}
	}
	if resetTrigger == nil || !hasClass(attributeValue(resetTrigger, "class"), "btn-danger") {
		t.Fatal("Reset action is missing its outlined danger trigger")
	}
}

func TestRenderDocsPageLocalizesFallbackSEODescription(t *testing.T) {
	request := httptest.NewRequest("GET", "https://example.test/server/docs/swagger?lang=es", nil)
	var output bytes.Buffer
	if err := RenderDocsPage(&output, request, "API Documentation", "/server/docs/swagger", "Explore the API.", "REST endpoints", "dark", htmltemplate.HTML("<p>Endpoints</p>"), "/api/v1/server/swagger", "https://example.test", "1.0.0", DocsPageFallback{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `content="Explora y busca en el catálogo de páginas de manual de Unix."`) {
		t.Fatal("documentation page fallback SEO description was not localized")
	}
}

func TestProviderCaptchaContactFormHasNoScriptFallback(t *testing.T) {
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	data := ContactData{Title: "Contact", CSRFToken: "csrf", FormToken: "form", CaptchaID: "fallback-id", CaptchaProvider: "hcaptcha", CaptchaSiteKey: "public-site-key", Challenge: "What is 2 + 2?", Values: map[string]string{}}
	var output bytes.Buffer
	if err := templates.Render(&output, "contact.html", data); err != nil {
		t.Fatal(err)
	}
	rendered := output.String()
	if !strings.Contains(rendered, `src="https://js.hcaptcha.com/1/api.js"`) || !strings.Contains(rendered, `data-sitekey="public-site-key"`) || !strings.Contains(rendered, `<noscript>`) {
		t.Fatal("provider CAPTCHA widget or no-JavaScript fallback was not rendered")
	}
	if !strings.Contains(rendered, `name="captcha_id" value="fallback-id"`) || !strings.Contains(rendered, `name="captcha" inputmode="numeric"`) {
		t.Fatal("no-JavaScript CAPTCHA fallback is missing its simple challenge proof fields")
	}
}

func TestContactFormRendersDescriptorDrivenEnhancementMetadata(t *testing.T) {
	tmpl, err := New()
	if err != nil {
		t.Fatal(err)
	}
	baseLimit, conditionalLimit := 16384, 2048
	data := ContactData{
		Title: "Security report", Values: map[string]string{},
		Fields: []ContactField{
			{Name: "component", Label: "Component", Type: "select", Options: []string{"Other"}, OptionLabels: []string{"Other"}},
			{Name: "component_other", Label: "Other component", Type: "text", RequiredWhen: &ContactRequiredWhen{Field: "component", Equals: "Other"}},
			{Name: "researcher_gpg", Label: "Researcher key", Type: "textarea", MaxLength: &baseLimit, MaxLengthWhen: &[]ContactLengthWhen{{Prefix: "https://", MaxLength: conditionalLimit}}},
		},
	}
	var output bytes.Buffer
	if err := tmpl.Render(&output, "contact.html", data); err != nil {
		t.Fatal(err)
	}
	page := output.String()
	for _, expected := range []string{
		`data-contact-form`,
		`data-contact-field-group="component_other"`,
		`data-required-when="{&#34;field&#34;:&#34;component&#34;,&#34;equals&#34;:&#34;Other&#34;}"`,
		`data-contact-required-cue hidden`,
		`data-max-length="16384"`,
		`data-max-length-when="[{&#34;prefix&#34;:&#34;https://&#34;,&#34;max_length&#34;:2048}]"`,
	} {
		if !strings.Contains(page, expected) {
			t.Errorf("contact page missing descriptor enhancement metadata %q", expected)
		}
	}
	if strings.Contains(page, `<div class="form-group" data-contact-field-group="component_other" hidden`) {
		t.Fatal("conditional field group must remain visible when JavaScript is disabled")
	}
}

func TestOperatorHeaderHTMLIsStrictlySanitized(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Branding.Content.Header = config.PageContentConfig{Format: "html", Body: `<p class="brand-note" onclick="evil()">Built by <a href="https://example.test" target="_blank">Example</a><script>alert(1)</script></p><img src="javascript:alert(1)" onerror="evil()">`}
	request := WithOperatorPageContext(httptest.NewRequest(http.MethodGet, "/", nil), cfg, "en", "1.2.3")
	got := string(OperatorHTML(request, "header"))
	for _, want := range []string{`<p class="brand-note">`, `<a href="https://example.test" target="_blank" rel="noopener noreferrer">Example</a>`, `<img alt="">`} {
		if !strings.Contains(got, want) {
			t.Errorf("sanitized header fragment is missing %q: %s", want, got)
		}
	}
	for _, forbidden := range []string{"onclick", "onerror", "javascript:", "<script", "alert(1)"} {
		if strings.Contains(got, forbidden) {
			t.Errorf("sanitized header fragment retained %q: %s", forbidden, got)
		}
	}
}

func TestOperatorHeaderFragmentIsLastHeaderChild(t *testing.T) {
	page, ok := ServerPageContentFor("about", "1.0.0", "https://example.test", "en", nil)
	if !ok {
		t.Fatal("about page content is missing")
	}
	cfg := &config.Config{}
	cfg.Server.Branding.Content.Header = config.PageContentConfig{Format: "html", Body: `<p class="brand-note">{project_name} {project_version}</p>`}
	page.SEO.Request = WithOperatorPageContext(httptest.NewRequest(http.MethodGet, "/server/about", nil), cfg, "en", "1.2.3")
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := templates.Render(&output, "server_page.html", page); err != nil {
		t.Fatal(err)
	}
	document, err := html.Parse(strings.NewReader(output.String()))
	if err != nil {
		t.Fatal(err)
	}
	var header *html.Node
	var findHeader func(*html.Node)
	findHeader = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "header" && hasClass(attributeValue(node, "class"), "site-header") {
			header = node
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			findHeader(child)
		}
	}
	findHeader(document)
	if header == nil {
		t.Fatal("shared header is missing")
	}
	var children []*html.Node
	for child := header.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			children = append(children, child)
		}
	}
	if len(children) != 5 || children[4].Data != "p" || attributeValue(children[4], "class") != "brand-note" || strings.TrimSpace(children[4].FirstChild.Data) != config.ProjectName+" 1.2.3" {
		t.Fatalf("operator fragment is not the final header child: %s", output.String())
	}
	lastChild := children[3].NextSibling
	children[3].NextSibling = nil
	assertHeaderConformance(t, header)
	children[3].NextSibling = lastChild
}

func TestOperatorFooterFragmentIsAboveApplicationFooter(t *testing.T) {
	page, ok := ServerPageContentFor("about", "1.0.0", "https://example.test", "en", nil)
	if !ok {
		t.Fatal("about page content is missing")
	}
	cfg := &config.Config{}
	cfg.Server.Branding.Content.Footer = config.PageContentConfig{Format: "html", Body: `<p class="brand-note">{project_name} {project_version}</p>`}
	page.SEO.Request = WithOperatorPageContext(httptest.NewRequest(http.MethodGet, "/server/about", nil), cfg, "en", "1.2.3")
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := templates.Render(&output, "server_page.html", page); err != nil {
		t.Fatal(err)
	}
	fragment := strings.Index(output.String(), `<p class="brand-note">casman 1.2.3</p>`)
	footer := strings.Index(output.String(), `<footer class="site-footer">`)
	if fragment < 0 || fragment > footer || footer < 0 {
		t.Fatalf("operator footer content must appear before the application footer: %s", output.String())
	}
}

func assertPageShell(t *testing.T, rendered, breadcrumb string, themeToggle ...bool) {
	t.Helper()
	document, err := html.Parse(strings.NewReader(rendered))
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	ids := map[string]bool{}
	labels := map[string]bool{}
	var cards []*html.Node
	var forms []*html.Node
	var controls []*html.Node
	var scripts []*html.Node
	var tables []*html.Node
	var headers []*html.Node
	var links []*html.Node
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode {
			counts[node.Data]++
			if node.Data == "img" && attributeValue(node, "alt") == "" {
				t.Error("image is missing alt text")
			}
			jsOnlyControl := false
			hiddenControl := false
			for _, attribute := range node.Attr {
				if attribute.Key == "id" {
					ids[attribute.Val] = true
				}
				if attribute.Key == "style" || strings.HasPrefix(strings.ToLower(attribute.Key), "on") {
					t.Errorf("prohibited inline attribute %q", attribute.Key)
				}
				if attribute.Key == "class" && hasClass(attribute.Val, "section-card") {
					cards = append(cards, node)
				}
				if attribute.Key == "data-js-copy" || attribute.Key == "data-js-copy-visible" || attribute.Key == "data-js-bookmark" {
					jsOnlyControl = true
				}
				if attribute.Key == "hidden" {
					hiddenControl = true
				}
			}
			if jsOnlyControl && !hiddenControl {
				t.Errorf("JavaScript-only control %s is visible before its handler loads", node.Data)
			}
			if node.Data == "form" {
				forms = append(forms, node)
			}
			if node.Data == "table" {
				tables = append(tables, node)
			}
			if node.Data == "header" && hasClass(attributeValue(node, "class"), "site-header") {
				headers = append(headers, node)
			}
			if node.Data == "a" {
				links = append(links, node)
			}
			if node.Data == "label" {
				if target := attributeValue(node, "for"); target != "" {
					labels[target] = true
				} else {
					markWrappedControls(node, labels)
				}
			}
			if node.Data == "input" && strings.EqualFold(attributeValue(node, "type"), "hidden") {
			} else if node.Data == "input" || node.Data == "select" || node.Data == "textarea" {
				controls = append(controls, node)
			}
			if node.Data == "script" {
				scripts = append(scripts, node)
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(document)
	assertBodyShellOrder(t, document)
	if counts["main"] != 1 || counts["h1"] != 1 {
		t.Errorf("main/h1 counts = %d/%d, want exactly one each", counts["main"], counts["h1"])
	}
	if !hasIDOnElement(document, "main", "main-content") {
		t.Error("main content is missing its skip-link target")
	}
	if !skipLinksComeFirst(document) {
		t.Error("the shared skip links are not the first body elements")
	}
	if counts["style"] != 0 || counts["main"] > 0 && !hasClassOnElement(document, "h1", "page-title") {
		t.Error("page has an inline stylesheet or its unique h1 lacks page-title")
	}
	for _, script := range scripts {
		if attributeValue(script, "src") == "" && attributeValue(script, "type") != "application/ld+json" {
			t.Error("page has an executable inline script")
		}
	}
	containers := 0
	var countContainers func(*html.Node)
	countContainers = func(node *html.Node) {
		if node.Type == html.ElementNode && hasClass(attributeValue(node, "class"), "container") {
			containers++
			widths := 0
			for _, width := range []string{"container-sm", "container-md", "container-lg"} {
				if hasClass(attributeValue(node, "class"), width) {
					widths++
				}
			}
			if widths != 1 {
				t.Errorf("container has %d width modifiers, want one", widths)
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			countContainers(child)
		}
	}
	countContainers(document)
	if containers != 1 {
		t.Errorf("container count = %d, want exactly one", containers)
	}
	for _, control := range controls {
		id := attributeValue(control, "id")
		if id != "" && labels[id] || wrappedByLabel(control) {
			continue
		}
		t.Errorf("form control %s#%s has no label", control.Data, id)
	}
	if counts["header"] < 2 || counts["footer"] != 1 {
		t.Errorf("shared chrome counts header/footer = %d/%d", counts["header"], counts["footer"])
	}
	if len(cards) == 0 {
		t.Fatal("page has no section card")
	}
	for _, card := range cards {
		labelledBy := attributeValue(card, "aria-labelledby")
		if labelledBy == "" || !ids[labelledBy] {
			t.Errorf("section card is not labelled by an existing heading: %q", labelledBy)
		}
	}
	for _, form := range forms {
		if strings.EqualFold(attributeValue(form, "method"), "post") && !formHasCSRF(form) {
			t.Error("POST form is missing its CSRF field")
		}
	}
	for _, table := range tables {
		if !hasDescendant(table, "thead") {
			t.Error("table is missing its thead")
		}
		if !hasAncestorClass(table, "table-wrapper") {
			t.Error("table is not inside .table-wrapper")
		} else {
			wrapper := table.Parent
			for wrapper != nil && !hasClass(attributeValue(wrapper, "class"), "table-wrapper") {
				wrapper = wrapper.Parent
			}
			if wrapper == nil || attributeValue(wrapper, "tabindex") != "0" {
				t.Error("scrollable .table-wrapper is not keyboard-focusable")
			}
		}
		if !hasAncestorClass(table, "section-card") {
			t.Error("table is not inside a labelled content card")
		}
		if !allHeaderCellsHaveColumnScope(table) {
			t.Error("table header cells must use scope=col")
		}
	}
	if len(headers) != 1 {
		t.Errorf("header count = %d, want one", len(headers))
	} else {
		showThemeToggle := true
		if len(themeToggle) > 0 {
			showThemeToggle = themeToggle[0]
		}
		assertHeaderConformance(t, headers[0], showThemeToggle)
	}
	for _, link := range links {
		href := attributeValue(link, "href")
		if !strings.HasPrefix(href, "/") {
			continue
		}
		parsed, err := url.Parse(href)
		if err != nil || !knownInternalPagePath(parsed.Path) {
			t.Errorf("internal link %q does not resolve to a known route", href)
		}
	}
	breadcrumbs := 0
	var breadcrumbHref string
	var findBreadcrumb func(*html.Node)
	findBreadcrumb = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "nav" && attributeValue(node, "class") == "breadcrumb" {
			breadcrumbs++
			var findLink func(*html.Node)
			findLink = func(child *html.Node) {
				if child.Type == html.ElementNode && child.Data == "a" {
					breadcrumbHref = attributeValue(child, "href")
				}
				for nested := child.FirstChild; nested != nil; nested = nested.NextSibling {
					findLink(nested)
				}
			}
			findLink(node)
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			findBreadcrumb(child)
		}
	}
	findBreadcrumb(document)
	if breadcrumb == "" && breadcrumbs != 0 || breadcrumb != "" && (breadcrumbs != 1 || breadcrumbHref != breadcrumb) {
		t.Errorf("breadcrumb count/href = %d/%q, want %q", breadcrumbs, breadcrumbHref, breadcrumb)
	}
}

func assertBodyShellOrder(t *testing.T, document *html.Node) {
	t.Helper()
	var body *html.Node
	var findBody func(*html.Node)
	findBody = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "body" {
			body = node
			return
		}
		for child := node.FirstChild; child != nil && body == nil; child = child.NextSibling {
			findBody(child)
		}
	}
	findBody(document)
	if body == nil {
		t.Fatal("document has no body")
	}
	if !hasClass(attributeValue(body, "class"), "has-dock-reserve") {
		t.Error("the server-rendered shell must reserve dock space before first paint")
	}
	if hasIDOnElement(document, "aside", "cookie-consent") && !hasClass(attributeValue(body, "class"), "has-consent-banner") {
		t.Error("a server-rendered consent banner must carry its body state class")
	}
	for _, attribute := range body.Attr {
		if attribute.Key != "class" {
			t.Errorf("body has prohibited %q attribute; only class is allowed", attribute.Key)
		}
	}
	var children []*html.Node
	for child := body.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			children = append(children, child)
		}
	}
	classIs := func(node *html.Node, class string) bool { return hasClass(attributeValue(node, "class"), class) }
	expected := []func(*html.Node) bool{
		func(node *html.Node) bool { return node.Data == "a" && classIs(node, "skip-link") },
		func(node *html.Node) bool { return node.Data == "a" && classIs(node, "skip-link") },
		func(node *html.Node) bool { return node.Data == "div" && classIs(node, "banner-dock") },
		func(node *html.Node) bool { return node.Data == "input" && classIs(node, "nav-checkbox") },
		func(node *html.Node) bool { return node.Data == "header" && classIs(node, "site-header") },
		func(node *html.Node) bool {
			return node.Data == "main" && attributeValue(node, "id") == "main-content" && classIs(node, "site-main")
		},
		func(node *html.Node) bool { return node.Data == "footer" && classIs(node, "site-footer") },
		func(node *html.Node) bool { return node.Data == "nav" && classIs(node, "nav-panel") },
		func(node *html.Node) bool { return node.Data == "label" && classIs(node, "nav-overlay") },
		func(node *html.Node) bool { return node.Data == "div" && classIs(node, "toast-container") },
	}
	if len(children) < len(expected)+1 {
		t.Fatalf("body has %d element children, want at least %d", len(children), len(expected)+1)
	}
	for index, check := range expected {
		if !check(children[index]) {
			t.Errorf("body child %d violates the PART 16 shared-shell order: <%s class=%q id=%q>", index+1, children[index].Data, attributeValue(children[index], "class"), attributeValue(children[index], "id"))
		}
	}
	index := len(expected)
	for index < len(children)-1 && (children[index].Data == "dialog" || children[index].Data == "template") {
		index++
	}
	if index >= len(children) || children[index].Data != "script" || !strings.Contains(attributeValue(children[index], "src"), "/static/js/app.js") {
		t.Errorf("body must load the external app script after shared dialogs and templates; found %d children", len(children))
		return
	}
	index++
	for ; index < len(children); index++ {
		if children[index].Data != "script" || attributeValue(children[index], "src") == "" {
			t.Errorf("scoped scripts must follow app.js as external scripts; found <%s>", children[index].Data)
			return
		}
	}
}

func assertHeaderConformance(t *testing.T, header *html.Node, themeToggle ...bool) {
	t.Helper()
	showThemeToggle := true
	if len(themeToggle) > 0 {
		showThemeToggle = themeToggle[0]
	}
	var children []*html.Node
	for child := header.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			children = append(children, child)
		}
	}
	want := []struct{ tag, class string }{{"a", "site-brand"}, {"nav", "nav-links"}, {"label", "nav-toggle"}, {"div", "site-header-actions"}}
	if len(children) != len(want) {
		t.Fatalf("header has %d direct elements, want %d", len(children), len(want))
	}
	for index, expected := range want {
		if children[index].Data != expected.tag || !hasClass(attributeValue(children[index], "class"), expected.class) {
			t.Errorf("header element %d = <%s class=%q>, want <%s class=%s>", index, children[index].Data, attributeValue(children[index], "class"), expected.tag, expected.class)
		}
	}
	actions := children[3]
	var actionChildren []*html.Node
	for child := actions.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			actionChildren = append(actionChildren, child)
		}
	}
	wantActions := 1
	if showThemeToggle {
		wantActions = 2
	}
	if len(actionChildren) != wantActions || actionChildren[0].Data != "a" || !hasClass(attributeValue(actionChildren[0], "class"), "site-header-link") {
		t.Errorf("header actions have %d elements, want preferences link and theme-toggle=%t", len(actionChildren), showThemeToggle)
		return
	}
	if showThemeToggle {
		if actionChildren[1].Data != "form" || !hasClass(attributeValue(actionChildren[1], "class"), "theme-toggle-form") {
			t.Error("header theme toggle is missing outside the Preferences page")
		}
	}
	if attributeValue(actionChildren[0], "aria-label") == "" || !hasDescendant(actionChildren[0], "svg") {
		t.Error("preferences header control must have an accessible name and an inline SVG icon")
	}
	var checkIconColor func(*html.Node)
	checkIconColor = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "path" && attributeValue(node, "stroke") != "currentColor" {
			t.Errorf("header icon path stroke = %q, want currentColor", attributeValue(node, "stroke"))
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			checkIconColor(child)
		}
	}
	checkIconColor(actionChildren[0])
}

func hasDescendant(node *html.Node, tag string) bool {
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && (child.Data == tag || hasDescendant(child, tag)) {
			return true
		}
	}
	return false
}

func allHeaderCellsHaveColumnScope(table *html.Node) bool {
	valid := true
	var walk func(*html.Node, bool)
	walk = func(node *html.Node, inHead bool) {
		if node.Type == html.ElementNode && node.Data == "thead" {
			inHead = true
		}
		if inHead && node.Type == html.ElementNode && node.Data == "th" && attributeValue(node, "scope") != "col" {
			valid = false
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child, inHead)
		}
	}
	walk(table, false)
	return valid
}

func hasAncestorClass(node *html.Node, class string) bool {
	for ancestor := node.Parent; ancestor != nil; ancestor = ancestor.Parent {
		if ancestor.Type == html.ElementNode && hasClass(attributeValue(ancestor, "class"), class) {
			return true
		}
	}
	return false
}

func knownInternalPagePath(path string) bool {
	for _, route := range []string{
		"/", "/browse", "/search", "/compare", "/whatis", "/apropos",
		"/server/about", "/server/privacy", "/server/contact", "/server/dpo", "/server/help", "/server/help/mcp",
		"/server/terms", "/server/healthz", "/server/security", "/server/security/policy", "/server/security/thanks",
		"/server/preferences", "/server/preferences/sync", "/server/preferences/tokens", "/server/preferences/bookmarks",
		"/server/docs/swagger", "/server/docs/graphql", "/.well-known/security.txt", "/.well-known/pgp-key.asc",
		"/api/v1/server/swagger", "/api/v1/server/graphql", "/api/v1/server/mcp", "/manifest.json",
	} {
		if path == route {
			return true
		}
	}
	for _, prefix := range []string{"/browse/", "/compare/", "/whatis/", "/man/", "/static/", "/branding/", "/server/security/report/"} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func hasClass(value, class string) bool {
	for _, item := range strings.Fields(value) {
		if item == class {
			return true
		}
	}
	return false
}

func attributeValue(node *html.Node, key string) string {
	for _, attribute := range node.Attr {
		if attribute.Key == key {
			return attribute.Val
		}
	}
	return ""
}

func formHasCSRF(form *html.Node) bool {
	var found bool
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "input" && attributeValue(node, "name") == "csrf_token" {
			found = true
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(form)
	return found
}

func markWrappedControls(label *html.Node, labels map[string]bool) {
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && (node.Data == "input" || node.Data == "select" || node.Data == "textarea") {
			if id := attributeValue(node, "id"); id != "" {
				labels[id] = true
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(label)
}

func wrappedByLabel(control *html.Node) bool {
	for ancestor := control.Parent; ancestor != nil; ancestor = ancestor.Parent {
		if ancestor.Type == html.ElementNode && ancestor.Data == "label" {
			return true
		}
	}
	return false
}

func hasClassOnElement(document *html.Node, tag, class string) bool {
	found := false
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == tag && hasClass(attributeValue(node, "class"), class) {
			found = true
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(document)
	return found
}

func hasIDOnElement(document *html.Node, tag, id string) bool {
	found := false
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == tag && attributeValue(node, "id") == id {
			found = true
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(document)
	return found
}

func skipLinksComeFirst(document *html.Node) bool {
	var body *html.Node
	var findBody func(*html.Node)
	findBody = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "body" {
			body = node
			return
		}
		for child := node.FirstChild; child != nil && body == nil; child = child.NextSibling {
			findBody(child)
		}
	}
	findBody(document)
	if body == nil {
		return false
	}
	found := 0
	for child := body.FirstChild; child != nil && found < 2; child = child.NextSibling {
		if child.Type != html.ElementNode {
			continue
		}
		if child.Data != "a" || !hasClass(attributeValue(child, "class"), "skip-link") {
			return false
		}
		found++
	}
	return found == 2
}
