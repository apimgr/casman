package template

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/model"
)

func TestServerPageContentUsesOperatorContentSafely(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Branding.Content.About = config.PageContentConfig{
		Format: "html",
		Body:   map[string]interface{}{"default": "<h1>Operator heading</h1><h2>Subheading</h2><p>Run by <strong>operators</strong>.</p><script>alert(1)</script><a href=\"javascript:alert(1)\">unsafe</a>"},
	}

	page, ok := ServerPageContentFor("about", "1.2.3", "https://man.example", "en", cfg)
	if !ok {
		t.Fatal("about page was not found")
	}
	page.Request = WithOperatorPageContext(httptest.NewRequest(http.MethodGet, "/server/about", nil), cfg, "en", "1.2.3")
	fragment := string(OperatorHTML(page.Request, "about"))
	rendered := renderServerPage(t, page)
	if !strings.Contains(rendered, fragment) {
		t.Fatalf("operator content is missing from the rendered about page: %s", rendered)
	}
	if !strings.Contains(fragment, "<strong>operators</strong>") {
		t.Fatalf("sanitized extension lost allowed markup: %s", fragment)
	}
	for _, heading := range []string{"<h3>Operator heading</h3>", "<h4>Subheading</h4>"} {
		if !strings.Contains(fragment, heading) {
			t.Errorf("operator content did not shift heading to %q: %s", heading, fragment)
		}
	}
	for _, forbidden := range []string{"<script", "javascript:", "alert(1)"} {
		if strings.Contains(fragment, forbidden) {
			t.Errorf("extension contains unsafe content %q: %s", forbidden, fragment)
		}
	}
}

func TestHelpPageUsesLocalizedOperatorContent(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Pages.Help.Content = map[string]interface{}{
		"es":      "Ayuda en español",
		"default": "Default help content",
	}

	localized, ok := ServerPageContentFor("help", "1.2.3", "https://man.example", "es", cfg)
	if !ok || localized.OperatorContent != "Ayuda en español" {
		t.Fatalf("localized help page = %+v", localized)
	}
	localized.Request = WithOperatorPageContext(httptest.NewRequest(http.MethodGet, "/server/help", nil), cfg, "es", "1.2.3")
	if rendered := renderServerPage(t, localized); !strings.Contains(rendered, "Ayuda en español") {
		t.Fatalf("localized help content missing from rendered page: %s", rendered)
	}
	fallback, ok := ServerPageContentFor("help", "1.2.3", "https://man.example", "fr", cfg)
	if !ok || fallback.OperatorContent != "Default help content" {
		t.Fatalf("default help fallback = %+v", fallback)
	}
}

func TestHelpPagePlacesStaticInstallGuidanceBeforeMoreHelp(t *testing.T) {
	page, ok := ServerPageContentFor("help", "1.2.3", "https://man.example", "en", nil)
	if !ok {
		t.Fatal("help page was not found")
	}
	rendered := renderServerPage(t, page)
	features := strings.Index(rendered, `id="features"`)
	install := strings.Index(rendered, `id="install"`)
	moreHelp := strings.Index(rendered, `id="more-help-heading"`)
	if features < 0 || install < 0 || moreHelp < 0 || features >= install || install >= moreHelp {
		t.Fatalf("help page order must be Features, Install, then More help: features=%d install=%d more-help=%d", features, install, moreHelp)
	}
	if got := strings.Count(rendered, `data-install-action`); got != 1 {
		t.Fatalf("help page install-action controls = %d, want exactly one", got)
	}
	for _, browser := range []string{"Chrome", "Edge", "Safari on iOS", "Safari on macOS", "Firefox on Android", "Firefox on desktop"} {
		if !strings.Contains(rendered, browser) {
			t.Errorf("static install instructions omit browser family %q", browser)
		}
	}
	for _, detail := range []string{"offline", "account", "permission", "uninstall"} {
		if !strings.Contains(strings.ToLower(rendered), detail) {
			t.Errorf("install guidance omits required detail %q", detail)
		}
	}
	if !strings.Contains(rendered, `data-install-action hidden`) {
		t.Fatal("install action must be hidden in server-rendered markup")
	}
	if strings.Contains(rendered, `data-js-install-ios`) {
		t.Fatal("install instructions must be static instead of detected by browser JavaScript")
	}
}

func TestMCPHelpPageUsesResolvedURLsAndProjectContent(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Pages.Help.MCP = "Use **getSearch** to find `ls(1)`."
	page, ok := ServerPageContentForURLs("help/mcp", "1.2.3", "https://man.example", "https://man.example/api/v2", "en", cfg)
	if !ok || page.MCPHelp == nil {
		t.Fatalf("MCP help page = %+v, found %t", page, ok)
	}
	if page.MCPHelp.URL != "https://man.example/api/v2/server/mcp" || len(page.MCPHelp.Aliases) != 2 || page.MCPHelp.Aliases[0] != "https://man.example/api/mcp" || page.MCPHelp.Aliases[1] != "https://man.example/mcp" {
		t.Fatalf("MCP endpoints were not resolved from the request: %+v", page.MCPHelp)
	}
	wantIDs := []string{"overview", "endpoint", "authentication", "connect", "tools", "limits", "troubleshooting", "project"}
	if len(page.Sections) != len(wantIDs) {
		t.Fatalf("MCP help sections = %d, want %d", len(page.Sections), len(wantIDs))
	}
	for index, section := range page.Sections {
		if section.ID != wantIDs[index] {
			t.Errorf("MCP help section %d id = %q, want %q", index, section.ID, wantIDs[index])
		}
	}
	if page.MCPHelp.Project != cfg.Server.Pages.Help.MCP || !strings.Contains(page.Sections[len(page.Sections)-1].Body, "getSearch") {
		t.Fatalf("configured project guidance missing from shared page model: %+v", page.MCPHelp)
	}
}

func TestMCPDefaultProjectContentStartsAtThirdLevelHeading(t *testing.T) {
	page, ok := ServerPageContentFor("help/mcp", "1.2.3", "https://man.example", "en", nil)
	if !ok {
		t.Fatal("MCP help page was not found")
	}
	rendered := renderServerPage(t, page)
	if !strings.Contains(rendered, "<h3>casman manual-page catalog</h3>") {
		t.Fatalf("MCP project content must start at h3 within its card: %s", rendered)
	}
	if strings.Contains(rendered, "<h5>casman manual-page catalog</h5>") {
		t.Fatal("MCP project content skipped heading levels")
	}
}

func TestMCPHelpToolDescriptionsRenderSanitizedMarkdown(t *testing.T) {
	page := ServerPageData{
		Lang:    "en",
		Heading: "MCP help",
		Intro:   "Connect an MCP client.",
		Sections: []ServerPageSection{{
			ID:      "tools",
			Heading: "Tools",
		}},
		MCPHelp: &MCPHelpData{Tools: []MCPHelpTool{{
			Name:        "getSearch",
			Description: "**Search** with `query`. [Docs](https://example.test) <script>alert(1)</script> [unsafe](javascript:alert(1))",
		}}},
	}
	rendered := renderServerPage(t, page)
	for _, want := range []string{"<strong>Search</strong>", "<code>query</code>", `href="https://example.test"`} {
		if !strings.Contains(rendered, want) {
			t.Errorf("MCP help description is missing rendered Markdown %q: %s", want, rendered)
		}
	}
	for _, forbidden := range []string{"**Search**", "`query`", "<script>alert(1)</script>", "alert(1)", "javascript:"} {
		if strings.Contains(rendered, forbidden) {
			t.Errorf("MCP help description retained unsafe or raw Markdown %q: %s", forbidden, rendered)
		}
	}
}

func TestContactHoneypotUsesOffscreenCSSWithoutDisplayNone(t *testing.T) {
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := templates.Render(&output, "contact.html", ContactData{Lang: "en"}); err != nil {
		t.Fatal(err)
	}
	rendered := output.String()
	for _, expected := range []string{
		`class="contact-honeypot" aria-hidden="true" tabindex="-1"`,
		`name="website" autocomplete="off" tabindex="-1"`,
	} {
		if !strings.Contains(rendered, expected) {
			t.Errorf("contact form is missing honeypot contract %q", expected)
		}
	}

	css, err := os.ReadFile("../static/css/common.css")
	if err != nil {
		t.Fatal(err)
	}
	cssText := string(css)
	selector := strings.Index(cssText, ".contact-honeypot {")
	if selector < 0 {
		t.Fatal("contact honeypot class has no CSS rule")
	}
	close := strings.Index(cssText[selector:], "}")
	if close < 0 {
		t.Fatal("contact honeypot CSS rule is incomplete")
	}
	rule := cssText[selector : selector+close]
	for _, property := range []string{"position: absolute;", "inset-inline-start: -10000px;"} {
		if !strings.Contains(rule, property) {
			t.Errorf("contact honeypot CSS rule is missing %q", property)
		}
	}
	if strings.Contains(rule, "display: none;") || strings.Contains(rule, "clip:") {
		t.Fatalf("contact honeypot is hidden instead of positioned off-screen: %s", rule)
	}
}

func TestContactValidationErrorsAreLinkedToFields(t *testing.T) {
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	data := ContactData{
		Lang:          "en",
		Title:         "Contact",
		Error:         "Please check the submitted fields.",
		InvalidFields: map[string]bool{"email": true},
		Values:        map[string]string{},
		Fields: []ContactField{
			{Name: "email", Label: "Email", Type: "email", Required: true},
			{Name: "message", Label: "Message", Type: "textarea"},
		},
	}
	if err := templates.Render(&output, "contact.html", data); err != nil {
		t.Fatal(err)
	}
	rendered := output.String()
	for _, expected := range []string{
		`id="contact-validation-error"`,
		`id="field-email" type="email" name="email" value="" required aria-invalid="true" aria-describedby="contact-validation-error"`,
		`aria-invalid="true" aria-describedby="contact-validation-error"`,
	} {
		if !strings.Contains(rendered, expected) {
			t.Errorf("contact validation error is missing accessible association %q", expected)
		}
	}
	if strings.Count(rendered, `aria-invalid="true"`) != 1 {
		t.Errorf("contact validation state was not limited to the invalid field: %s", rendered)
	}
}

func TestSecurityContactFormKeepsSecurityPolicyPointer(t *testing.T) {
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	data := ContactData{Lang: "en", Title: "Security report", SecurityMode: true, Values: map[string]string{}}
	if err := templates.Render(&output, "contact.html", data); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `href="/server/security">/server/security</a>`) {
		t.Fatalf("security report form omitted the security policy pointer: %s", output.String())
	}
}

func TestServerPageEmptyStatesIncludeNextActions(t *testing.T) {
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		data any
		want []string
	}{
		{
			name: "security acknowledgments",
			data: SecurityThanksData{Lang: "en", Title: "Acknowledgments"},
			want: []string{`class="empty-state"`, `href="/server/security"`, "Security reporting information"},
		},
		{
			name: "MCP tools",
			data: ServerPageData{
				Lang: "en", Title: "MCP help", Heading: "MCP help", Intro: "Connect an MCP client.",
				Sections: []ServerPageSection{{ID: "tools", Heading: "Tools"}},
				MCPHelp:  &MCPHelpData{},
			},
			want: []string{`class="empty-state"`, `href="/server/docs/swagger"`, "API Docs"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			filename := "security_thanks.html"
			if _, ok := test.data.(ServerPageData); ok {
				filename = "server_page.html"
			}
			if err := templates.Render(&output, filename, test.data); err != nil {
				t.Fatal(err)
			}
			for _, expected := range test.want {
				if !strings.Contains(output.String(), expected) {
					t.Errorf("empty state is missing next-action contract %q", expected)
				}
			}
		})
	}
}

func TestServerPageContentUsesBuiltInTermsForInvalidFormat(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Branding.Content.Terms = config.PageContentConfig{Format: "unknown", Body: "operator text"}

	page, ok := ServerPageContentFor("terms", "1.2.3", "https://man.example", "en", cfg)
	if !ok {
		t.Fatal("terms page was not found")
	}
	if !strings.Contains(page.ContentMarkdown, "Acceptance") || strings.Contains(page.ContentMarkdown, "operator text") {
		t.Fatalf("invalid override did not fall back to built-in terms: %s", page.ContentMarkdown)
	}
}

func TestAboutPageUsesLocalizedTaglineWithoutMetadataDescription(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Branding.Title = "Manual Catalog"
	cfg.Server.Branding.Tagline = config.LocalizedText{Entries: []config.LocalizedTextEntry{{Language: "en", Text: "Reference manuals"}, {Language: "es", Text: "Manuales de referencia"}}}
	cfg.Server.Branding.Description = config.LocalizedText{Text: "Metadata-only description"}
	page, ok := ServerPageContentFor("about", "1.2.3", "https://man.example", "es", cfg)
	if !ok {
		t.Fatal("about page was not found")
	}
	if page.Intro != "Manuales de referencia" {
		t.Fatalf("Spanish About tagline = %q", page.Intro)
	}
	if len(page.Sections) == 0 || strings.Contains(page.Sections[0].Body, "Metadata-only description") {
		t.Fatalf("metadata description replaced visible About content: %+v", page.Sections)
	}
}

func TestPrivacyExtensionAppearsBeforeContact(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Branding.Content.Privacy = config.PageContentConfig{
		Format: "md",
		Body:   "Deployment contact: privacy@example.test",
	}

	page, ok := ServerPageContentFor("privacy", "1.2.3", "https://man.example", "en", cfg)
	if !ok {
		t.Fatal("privacy page was not found")
	}
	page.Request = WithOperatorPageContext(httptest.NewRequest(http.MethodGet, "/server/privacy", nil), cfg, "en", "1.2.3")
	rendered := renderServerPage(t, page)
	extension := strings.Index(rendered, "Deployment contact: privacy@example.test")
	contact := strings.Index(rendered, "For privacy-related requests")
	if extension < 0 || contact < 0 || extension >= contact {
		t.Fatalf("privacy extension must be rendered before Contact (extension=%d, contact=%d): %s", extension, contact, rendered)
	}
}

func TestPrivacyPageRendersNoJavaScriptConsentForm(t *testing.T) {
	page, ok := ServerPageContentFor("privacy", "1.2.3", "https://man.example", "en", nil)
	if !ok {
		t.Fatal("privacy page was not found")
	}
	page.PagePath = "privacy"
	page.CSRFToken = "csrf-token"
	page.Request = WithOperatorPageContext(httptest.NewRequest(http.MethodGet, "/server/privacy", nil), nil, "en", "1.2.3")
	page.PreferencesOffered = true
	page.AnalyticsOffered = true
	rendered := renderServerPage(t, page)
	for _, want := range []string{
		`id="cookie-preferences"`,
		`action="/server/consent"`,
		`name="csrf_token" value="csrf-token"`,
		`name="choice" value="save"`,
		`name="consent_preferences"`,
		`name="consent_analytics"`,
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("privacy page no-JavaScript consent form is missing %q", want)
		}
	}
}

func TestPrivacyPageUsesPublicDPOContactAndDynamicDataUsage(t *testing.T) {
	for _, test := range []struct {
		name, dpoEmail, generalEmail, adminEmail, wantEmail string
		sold, analyticsEnabled                              bool
		wantUsage, wantCookieDisclosure                     string
	}{
		{name: "DPO email", dpoEmail: "dpo@example.test", generalEmail: "general@example.test", adminEmail: "admin@example.test", wantEmail: "dpo@example.test", analyticsEnabled: true, wantUsage: "personal data is not sold", wantCookieDisclosure: "Analytics data is never sold."},
		{name: "general email fallback", generalEmail: "general@example.test", adminEmail: "admin@example.test", wantEmail: "general@example.test", analyticsEnabled: true, wantUsage: "personal data is not sold", wantCookieDisclosure: "Analytics data is never sold."},
		{name: "sold data", dpoEmail: "dpo@example.test", wantEmail: "dpo@example.test", sold: true, analyticsEnabled: true, wantUsage: "personal data may be sold or shared", wantCookieDisclosure: "Analytics data may be shared with or sold to third parties."},
		{name: "no public email", adminEmail: "admin@example.test", analyticsEnabled: true, wantUsage: "personal data is not sold", wantCookieDisclosure: "Analytics data is never sold."},
		{name: "analytics category disabled", wantUsage: "personal data is not sold", wantCookieDisclosure: "Analytics data is never sold."},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Server.Privacy.Data.Sold = test.sold
			cfg.Server.Privacy.Cookies.AnalyticsEnabled = test.analyticsEnabled
			cfg.Server.Contact.DPO.Email = test.dpoEmail
			cfg.Server.Contact.General.Email = test.generalEmail
			cfg.Server.Contact.Admin.Email = test.adminEmail
			page, ok := ServerPageContentFor("privacy", "1.2.3", "https://man.example", "en", cfg)
			if !ok {
				t.Fatal("privacy page was not found")
			}
			contact := page.Sections[len(page.Sections)-1]
			if len(contact.Links) != 1 {
				t.Fatalf("privacy contact links = %+v", contact.Links)
			}
			if test.wantEmail != "" {
				if contact.Links[0].URL != "mailto:"+test.wantEmail || contact.Links[0].Label != test.wantEmail {
					t.Errorf("privacy contact link = %+v, want public DPO email %q", contact.Links[0], test.wantEmail)
				}
			} else if contact.Links[0].URL != "/server/security" {
				t.Errorf("privacy contact link = %+v, want security page fallback", contact.Links[0])
			}
			if test.adminEmail != "" && strings.Contains(page.ContentMarkdown, test.adminEmail) {
				t.Errorf("privacy page exposed the admin email %q", test.adminEmail)
			}
			if !strings.Contains(page.ContentMarkdown, test.wantUsage) {
				t.Errorf("privacy page omitted configured data-sale statement %q", test.wantUsage)
			}
			cookieSection := page.Sections[1]
			if !strings.Contains(cookieSection.Body, test.wantCookieDisclosure) {
				t.Errorf("privacy page cookie section omitted disclosure %q: %q", test.wantCookieDisclosure, cookieSection.Body)
			}
		})
	}
}

func renderServerPage(t *testing.T, page ServerPageData) string {
	t.Helper()
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := templates.Render(&output, "server_page.html", page); err != nil {
		t.Fatal(err)
	}
	return output.String()
}

func TestDPOPageUsesOnlyDPOAndGeneralContact(t *testing.T) {
	for _, test := range []struct {
		name, dpoEmail, generalEmail, adminEmail, wantEmail, wantLink string
	}{
		{name: "DPO email", dpoEmail: "dpo@example.test", generalEmail: "general@example.test", adminEmail: "admin@example.test", wantEmail: "dpo@example.test", wantLink: "mailto:dpo@example.test"},
		{name: "general fallback", generalEmail: "general@example.test", adminEmail: "admin@example.test", wantEmail: "general@example.test", wantLink: "mailto:general@example.test"},
		{name: "no configured public email", adminEmail: "admin@example.test", wantLink: "/server/security"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Server.Contact.DPO.Name = "Privacy Officer"
			cfg.Server.Contact.DPO.Email = test.dpoEmail
			cfg.Server.Contact.General.Email = test.generalEmail
			cfg.Server.Contact.Admin.Email = test.adminEmail
			page, ok := ServerPageContentFor("dpo", "1.2.3", "https://man.example", "en", cfg)
			if !ok {
				t.Fatal("DPO page was not found")
			}
			if !strings.Contains(page.ContentMarkdown, "Privacy Officer") || !strings.Contains(page.ContentMarkdown, test.wantLink) || !strings.Contains(page.ContentMarkdown, "/server/privacy") {
				t.Fatalf("DPO page omitted required contact or privacy links: %s", page.ContentMarkdown)
			}
			if test.wantEmail != "" && !strings.Contains(page.ContentMarkdown, test.wantEmail) {
				t.Fatalf("DPO page omitted public email %q: %s", test.wantEmail, page.ContentMarkdown)
			}
			if strings.Contains(page.ContentMarkdown, test.adminEmail) && test.adminEmail != "" {
				t.Fatalf("DPO page exposed admin email: %s", page.ContentMarkdown)
			}
		})
	}
}

func TestSafePageLinkRejectsContactAndUnsafeSchemes(t *testing.T) {
	for _, value := range []string{"/server/contact", "/%73erver/contact", "javascript:alert(1)", "//evil.example/path"} {
		if safePageLink(value) {
			t.Errorf("safePageLink(%q) = true, want false", value)
		}
	}
	for _, value := range []string{"/server/help", "https://example.org/policy", "mailto:security@example.org"} {
		if !safePageLink(value) {
			t.Errorf("safePageLink(%q) = false, want true", value)
		}
	}
}

func TestSafeSecurityContactLinkRequiresCurrentSecurityIDShape(t *testing.T) {
	for _, value := range []string{
		"/server/contact?security_id=0123456789abcdef",
		"https://example.test/server/contact?security_id=0123456789abcdef",
	} {
		if !safeSecurityContactLink(value) {
			t.Errorf("safeSecurityContactLink(%q) = false, want true", value)
		}
	}
	for _, value := range []string{
		"/server/contact",
		"/server/contact?security_id=invalid",
		"/server/contact?security_id=0123456789abcdef&next=https://evil.example",
		"//evil.example/server/contact?security_id=0123456789abcdef",
		"https://evil.example/server/contact?security_id=0123456789abcdef#fragment",
	} {
		if safeSecurityContactLink(value) {
			t.Errorf("safeSecurityContactLink(%q) = true, want false", value)
		}
	}
}

func TestOperatorContentSuppressesClearnetLinksOnlyOnOverlayHosts(t *testing.T) {
	onionHost := strings.Repeat("a", 56) + ".onion"
	i2pHost := strings.Repeat("b", 52) + ".b32.i2p"
	onionHTML := `<p><a href="https://example.test/policy">Clearnet policy</a> <a href="https://` + onionHost + `/about">Overlay page</a> <a href="/server/help">Relative page</a> <a href="mailto:privacy@example.test">Email</a></p>`
	for _, host := range []string{onionHost, onionHost + ":80", i2pHost} {
		got := string(sanitizePageHTMLForHost(onionHTML, host))
		if strings.Contains(got, `href="https://example.test/policy"`) || strings.Contains(got, `href="mailto:privacy@example.test"`) {
			t.Errorf("overlay host %q retained a clearnet link: %s", host, got)
		}
		for _, want := range []string{`>Clearnet policy</a>`, `href="https://` + onionHost + `/about"`, `href="/server/help"`, `>Email</a>`} {
			if !strings.Contains(got, want) {
				t.Errorf("overlay host %q output missing %q: %s", host, want, got)
			}
		}
	}
	clearnet := string(sanitizePageHTMLForHost(onionHTML, "man.example.test"))
	if !strings.Contains(clearnet, `href="https://example.test/policy"`) || !strings.Contains(clearnet, `href="mailto:privacy@example.test"`) {
		t.Errorf("clearnet request lost valid operator links: %s", clearnet)
	}

	brandingHTML := `<p><a href="https://example.test/policy">Policy</a> <a href="/server/help">Help</a></p>`
	branding := string(sanitizeBrandingHTMLForHost(brandingHTML, onionHost))
	if strings.Contains(branding, `href="https://example.test/policy"`) || !strings.Contains(branding, `href="/server/help"`) {
		t.Errorf("branding content did not apply overlay link policy: %s", branding)
	}
	brandingOverlayLink := string(sanitizeBrandingHTMLForHost(`<a href="http://`+onionHost+`/server/help">Overlay</a>`, onionHost))
	if !strings.Contains(brandingOverlayLink, `href="http://`+onionHost+`/server/help"`) {
		t.Errorf("branding sanitizer removed a same-overlay link: %s", brandingOverlayLink)
	}

	cfg := &config.Config{}
	cfg.Server.Branding.Content.About = config.PageContentConfig{
		Format: "html",
		Body:   map[string]interface{}{"default": onionHTML},
	}
	request := httptest.NewRequest(http.MethodGet, "http://"+onionHost+"/server/about", nil)
	request = WithOperatorPageContext(request, cfg, "en", "1.2.3")
	operatorOutput := string(OperatorHTML(request, "about"))
	if strings.Contains(operatorOutput, `href="https://example.test/policy"`) || !strings.Contains(operatorOutput, `href="/server/help"`) {
		t.Errorf("request-scoped renderer did not use the request host: %s", operatorOutput)
	}
}

func TestServerLabelAndLongValueStylesPreserveWords(t *testing.T) {
	css, err := os.ReadFile("../static/css/components.css")
	if err != nil {
		t.Fatal(err)
	}
	styles := string(css)
	for _, rule := range []string{
		".form-group-label", "min-inline-size: min(8rem, 100%)", "overflow-wrap: normal", "word-break: normal",
		".data-table th", ".info-list dt", ".long-string", "word-break: break-all", "overflow-wrap: anywhere",
	} {
		if !strings.Contains(styles, rule) {
			t.Errorf("label/value CSS is missing %q", rule)
		}
	}
}

func TestPreferencesResetActionUsesSeparatedOutlineStyles(t *testing.T) {
	css, err := os.ReadFile("../static/css/components.css")
	if err != nil {
		t.Fatal(err)
	}
	styles := string(css)
	for _, rule := range []string{
		".preferences-reset-group",
		"margin-inline-start: auto",
		"padding-inline-start: var(--space-4)",
		".preferences-reset-trigger.btn-danger",
		"background: var(--color-bg-card)",
		"margin-block-end: 0",
		"color: var(--color-error)",
		"margin-block-end: var(--space-6)",
	} {
		if !strings.Contains(styles, rule) {
			t.Errorf("Preferences reset action styling is missing %q", rule)
		}
	}
}

func TestServerPageMarkdownSupportsTablesAndSanitizesRawHTML(t *testing.T) {
	got := renderPageContent("| Field | Value |\n| --- | --- |\n| safe | text |\n\n<script>alert(1)</script>", "markdown", "1.2.3")
	if !strings.Contains(string(got), "<table class=\"data-table\">") || !strings.Contains(string(got), "<td>safe</td>") {
		t.Fatalf("Markdown table was not rendered: %s", got)
	}
	if strings.Contains(string(got), "<script") || strings.Contains(string(got), "alert(1)") {
		t.Fatalf("raw HTML was not sanitized: %s", got)
	}
}

func TestPageSectionContentShiftsHeadingsAndSanitizes(t *testing.T) {
	got := string(renderPageSectionBody("# One\n\n## Two\n\n#### Four\n\n<h1>Raw heading</h1><script>alert(1)</script>", "markdown", "1.2.3"))
	for _, heading := range []string{"<h3>One</h3>", "<h4>Two</h4>", "<h5>Four</h5>", "<h3>Raw heading</h3>"} {
		if !strings.Contains(got, heading) {
			t.Errorf("section content missing shifted heading %q: %s", heading, got)
		}
	}
	if strings.Contains(got, "<h1") || strings.Contains(got, "<script") || strings.Contains(got, "alert(1)") {
		t.Errorf("section content retained unsafe heading or script: %s", got)
	}
}

func TestPageSectionContentRelevelsShallowestHeadingAndClampsSkippedLevels(t *testing.T) {
	got := string(renderPageSectionBody("### First\n\n##### Skipped\n\n## Back", "markdown", "1.2.3"))
	for _, heading := range []string{"<h4>First</h4>", "<h5>Skipped</h5>", "<h3>Back</h3>"} {
		if !strings.Contains(got, heading) {
			t.Errorf("section content is missing normalized heading %q: %s", heading, got)
		}
	}
}

func TestServerPageUsesSharedShellAndOneCardPerSection(t *testing.T) {
	page, ok := ServerPageContentFor("about", "1.2.3", "https://man.example", "en", nil)
	if !ok {
		t.Fatal("about page was not found")
	}
	templates, err := New()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	page.SourceNotices = []model.SourceNotice{{
		ID:            "linux_manpages:Linux-man-pages-copyleft",
		Publisher:     "Linux man-pages project",
		Version:       "6.20",
		Revision:      "6.20",
		URL:           "https://example.org/man/intro.1",
		License:       "Linux-man-pages-copyleft",
		LicenseURL:    "https://spdx.org/licenses/Linux-man-pages-copyleft.html",
		LicenseBasis:  "SPDX-License-Identifier",
		RetrievedAt:   "2026-11-29T19:04:57Z",
		Modifications: "Rendered source for display; original source retained.",
		LicenseText:   "Copyright (c) Example authors. Permission is granted.",
	}}
	if err := templates.Render(&output, "server_page.html", page); err != nil {
		t.Fatal(err)
	}
	rendered := output.String()
	for _, attribution := range []string{"Linux man-pages project", "revision 6.20", "SPDX-License-Identifier", "2026-11-29T19:04:57Z", "Rendered source for display; original source retained.", "Copyright (c) Example authors. Permission is granted."} {
		if !strings.Contains(rendered, attribution) {
			t.Errorf("about page is missing source attribution %q: %s", attribution, rendered)
		}
	}
	if !strings.Contains(rendered, `<a href="https://db-ip.com/">IP Geolocation by DB-IP</a>`) {
		t.Errorf("about page is missing the required verbatim DB-IP attribution: %s", rendered)
	}
	if got := strings.Count(rendered, `<h1 class="page-title">`); got != 1 {
		t.Errorf("page has %d page-title headings, want exactly one", got)
	}
	if got := strings.Count(rendered, "<h2 "); got != len(page.Sections)+1 {
		t.Errorf("page has %d card headings, want one for each of %d sections plus the source notices", got, len(page.Sections))
	}
	if strings.Contains(rendered, `class="server-page`) || strings.Contains(rendered, `<h2 id="server-page-content">`) {
		t.Errorf("page uses a page-specific wrapper or repeats its title in a card: %s", rendered)
	}
	for index := range page.Sections {
		id := `aria-labelledby="server-page-section-` + strconv.Itoa(index) + `"`
		if !strings.Contains(rendered, id) {
			t.Errorf("page section %d is missing its heading association", index)
		}
	}
}

func TestSecurityPolicyUsesConfiguredPolicyWithoutBreadcrumb(t *testing.T) {
	cfg := &config.Config{}
	cfg.Web.Security.Policy = "# Coordinated disclosure\n\nPlease contact the operator privately."
	page, ok := ServerPageContentFor("security/policy", "1.2.3", "https://man.example", "en", cfg)
	if !ok || !page.PolicyCustom || page.ContentMarkdown != cfg.Web.Security.Policy {
		t.Fatalf("configured security policy was not applied: ok=%t custom=%t content=%q", ok, page.PolicyCustom, page.ContentMarkdown)
	}
	if page.BreadcrumbURL != "" || page.BreadcrumbKey != "" {
		t.Fatalf("security policy must not have a breadcrumb: %q / %q", page.BreadcrumbURL, page.BreadcrumbKey)
	}
}

func TestArabicAboutPageKeepsDBIPAttributionTextVerbatim(t *testing.T) {
	page, ok := ServerPageContentFor("about", "1.2.3", "https://man.example", "ar", nil)
	if !ok {
		t.Fatal("about page was not found")
	}
	rendered := renderServerPage(t, page)
	if !strings.Contains(rendered, `<a href="https://db-ip.com/">IP Geolocation by DB-IP</a>`) {
		t.Fatalf("Arabic about page must preserve the license-mandated DB-IP link text: %s", rendered)
	}
}
