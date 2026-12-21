package template

import (
	"bytes"
	"context"
	"fmt"
	htmltemplate "html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	goldmarkhtml "github.com/yuin/goldmark/renderer/html"
)

const maxPageContentBytes = 256 * 1024

var overlayAddressPattern = regexp.MustCompile(`^(?:[a-z2-7]{56}\.onion|[a-z2-7]{52}\.b32\.i2p)$`)
var securityContactIDPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

type operatorPageContextKey struct{}

type operatorPageContext struct {
	config   *config.Config
	language string
	version  string
	host     string
}

// WithOperatorPageContext attaches the configuration snapshot, locale and
// request host needed by the shared operator-content renderer.
func WithOperatorPageContext(r *http.Request, cfg *config.Config, language, version string) *http.Request {
	if r == nil {
		return nil
	}
	ctx := context.WithValue(r.Context(), operatorPageContextKey{}, operatorPageContext{
		config: cfg, language: language, version: version, host: r.Host,
	})
	return r.WithContext(ctx)
}

// operatorHTML is the single request-scoped renderer for operator-authored
// public-page content. Every returned fragment has passed the format rules,
// placeholder expansion, and the appropriate sanitizer.
func operatorHTML(r *http.Request, name string) htmltemplate.HTML {
	if r == nil {
		return ""
	}
	pageContext, ok := r.Context().Value(operatorPageContextKey{}).(operatorPageContext)
	if !ok || pageContext.config == nil {
		return ""
	}
	page, ok := operatorPageConfig(pageContext.config, name)
	if !ok {
		return ""
	}
	configuredBody := strings.TrimSpace(page.ContentFor(pageContext.language))
	if configuredBody == "" {
		return ""
	}
	key := "server.branding.content." + name
	if len(configuredBody) > maxPageContentBytes {
		log.Printf("WARNING: ignoring oversized %s", key)
		return ""
	}
	body, format, ok := usableOperatorContent(page, pageContext.language, name == "header" || name == "footer")
	if !ok {
		log.Printf("WARNING: ignoring %s with unsupported format %q", key, page.Format)
		return ""
	}
	if name == "header" || name == "footer" {
		return sanitizeBrandingHTMLForHost(expandPageVariables(body, pageContext.version), pageContext.host)
	}
	return renderPageSectionBodyForHost(body, format, pageContext.version, pageContext.host)
}

func operatorPageConfig(cfg *config.Config, name string) (config.PageContentConfig, bool) {
	switch name {
	case "header":
		return cfg.Server.Branding.Content.Header, true
	case "about":
		return cfg.Server.Branding.Content.About, true
	case "privacy":
		return cfg.Server.Branding.Content.Privacy, true
	case "terms":
		return cfg.Server.Branding.Content.Terms, true
	case "footer":
		return cfg.Server.Branding.Content.Footer, true
	default:
		return config.PageContentConfig{}, false
	}
}

func usableOperatorContent(page config.PageContentConfig, language string, strictHTML bool) (string, string, bool) {
	body := strings.TrimSpace(page.ContentFor(language))
	if body == "" || len(body) > maxPageContentBytes {
		return "", "", false
	}
	format := strings.ToLower(strings.TrimSpace(page.Format))
	if strictHTML {
		return body, "html", format == "html"
	}
	if format == "" || format == "md" {
		format = "markdown"
	}
	if format != "markdown" && format != "html" && format != "txt" {
		return "", "", false
	}
	return body, format, true
}

// OperatorHTML returns the final sanitized content fragment for a request.
func OperatorHTML(r *http.Request, name string) htmltemplate.HTML {
	return operatorHTML(r, name)
}

// ServerPageContent builds the default content shared by public server pages and APIs.
func ServerPageContent(path, version, baseURL string) (ServerPageData, bool) {
	return ServerPageContentFor(path, version, baseURL, "en", nil)
}

// ServerPageContentFor builds a page from project details and operator configuration.
func ServerPageContentFor(path, version, baseURL, language string, cfg *config.Config) (ServerPageData, bool) {
	return ServerPageContentForURLs(path, version, baseURL, strings.TrimRight(baseURL, "/")+"/api/v1", language, cfg)
}

// ServerPageContentForURLs builds pages using request-resolved origin and API URLs.
func ServerPageContentForURLs(path, version, baseURL, apiBaseURL, language string, cfg *config.Config) (ServerPageData, bool) {
	requestURL := &url.URL{Path: "/server/" + strings.TrimLeft(path, "/")}
	request := (&http.Request{URL: requestURL, Header: make(http.Header)}).WithContext(context.Background())
	return ServerPageContentForRequest(request, path, version, baseURL, apiBaseURL, language, cfg)
}

// ServerPageContentForRequest builds a page with the same resolved request
// context used by the shared base template and operator-content renderer.
func ServerPageContentForRequest(r *http.Request, path, version, baseURL, apiBaseURL, language string, cfg *config.Config) (ServerPageData, bool) {
	r = WithOperatorPageContext(r, cfg, language, version)
	data := ServerPageData{Request: r, PagePath: path, Version: version, ContentFormat: "markdown"}
	var content string
	switch path {
	case "about":
		name, tagline, description := "casman", pageT(language, "pages.about.tagline"), pageT(language, "pages.about.description")
		if cfg != nil {
			if cfg.Server.Branding.Title != "" {
				name = cfg.Server.Branding.Title
			}
			if cfg.Server.Branding.Tagline != "" {
				tagline = cfg.Server.Branding.Tagline
			}
			if cfg.Server.Branding.Description != "" {
				description = cfg.Server.Branding.Description
			}
		}
		title := pageTF(language, "pages.about.title", map[string]string{"name": name})
		data.Title, data.Heading, data.Intro = title, title, tagline
		data.Sections = []ServerPageSection{
			{Heading: pageT(language, "pages.about.heading"), Body: description},
			{Heading: pageT(language, "pages.about.features_heading"), Body: pageT(language, "pages.about.features")},
			{Heading: pageT(language, "pages.about.version_heading"), Body: version},
			{Heading: pageT(language, "pages.about.links_heading"), Body: pageT(language, "pages.about.maintained"), Links: []ServerPageLink{{Label: pageT(language, "pages.about.project_source"), URL: "https://github.com/apimgr/casman"}, {Label: pageT(language, "pages.about.documentation"), URL: "/server/help"}, {Label: pageT(language, "pages.about.terms"), URL: "/server/terms"}}},
			{Heading: pageT(language, "pages.about.attribution_heading"), Body: pageT(language, "pages.about.attribution")},
		}
		content = sectionsMarkdown(data.Sections)
		setOperatorAPIContent(&data, cfg, language, "about", version)
	case "privacy":
		data.Title, data.Heading, data.Intro = pageT(language, "pages.privacy.title"), pageT(language, "pages.privacy.title"), pageT(language, "pages.privacy.intro")
		data.IsPrivacyPage = true
		privacy := defaultPrivacy(language)
		if cfg != nil {
			privacy = cfg.Server.Privacy
		}
		data.Privacy = privacy
		var dpoName, dpoEmail string
		if cfg != nil {
			dpoName, dpoEmail = cfg.Server.Contact.PublicDPOContact()
		}
		data.Sections = privacyPageSections(privacy, language, dpoName, dpoEmail)
		content = sectionsMarkdown(data.Sections)
	case "help":
		data.Title, data.Heading, data.Intro = pageT(language, "pages.help.title"), pageT(language, "pages.help.title"), pageT(language, "pages.help.intro")
		data.Sections = helpPageSections(apiBaseURL, language)
		data.HubPages = RegisteredHubPages("/server/help", language, cfg)
		content = sectionsMarkdown(data.Sections)
		if cfg != nil {
			pageContent := strings.TrimSpace(cfg.Server.Pages.Help.ContentFor(language))
			if pageContent != "" {
				data.OperatorContent = expandPageVariables(pageContent, version)
				if len(pageContent) <= maxPageContentBytes {
					data.ExtensionHTML = renderPageSectionBody(pageContent, "markdown", version)
				} else {
					log.Printf("WARNING: ignoring oversized server.pages.help.content")
				}
			}
		}
	case "terms":
		data.Title, data.Heading, data.Intro = pageT(language, "pages.terms.title"), pageT(language, "pages.terms.heading"), pageT(language, "pages.terms.intro")
		data.Sections = termsPageSections(language)
		content = sectionsMarkdown(data.Sections)
		setOperatorAPIContent(&data, cfg, language, "terms", version)
	case "contact":
		data.Title, data.Heading = pageT(language, "pages.contact.title"), pageT(language, "pages.contact.title")
		data.Intro = pageT(language, "pages.contact.intro")
		data.Sections = []ServerPageSection{{Heading: pageT(language, "pages.contact.security_heading"), Body: pageT(language, "pages.contact.security_body"), Links: []ServerPageLink{{Label: pageT(language, "pages.contact.security_link"), URL: "/.well-known/security.txt"}}}}
		content = sectionsMarkdown(data.Sections)
	case "dpo":
		data.Title, data.Heading = pageT(language, "pages.dpo.title"), pageT(language, "pages.dpo.title")
		data.Intro = pageT(language, "pages.dpo.intro")
		var name, email string
		if cfg != nil {
			name, email = cfg.Server.Contact.PublicDPOContact()
		}
		data.Sections = []ServerPageSection{}
		if name != "" {
			data.Sections = append(data.Sections, ServerPageSection{Heading: pageT(language, "pages.dpo.name"), Body: name})
		}
		if email != "" {
			data.Sections = append(data.Sections, ServerPageSection{Heading: pageT(language, "pages.dpo.email"), Body: email, Links: []ServerPageLink{{Label: pageT(language, "pages.dpo.email_link"), URL: "mailto:" + email}}})
		} else {
			data.Sections = append(data.Sections, ServerPageSection{Heading: pageT(language, "pages.dpo.contact"), Body: pageT(language, "pages.dpo.no_email")})
			data.Sections[len(data.Sections)-1].Links = append(data.Sections[len(data.Sections)-1].Links, ServerPageLink{Label: pageT(language, "pages.dpo.security_link"), URL: "/server/security"})
		}
		data.Sections = append(data.Sections, ServerPageSection{Heading: pageT(language, "pages.dpo.privacy"), Body: pageT(language, "pages.dpo.privacy_body"), Links: []ServerPageLink{{Label: pageT(language, "pages.dpo.privacy_link"), URL: "/server/privacy"}}})
		content = sectionsMarkdown(data.Sections)
	case "help/mcp":
		data.Title, data.Heading = pageT(language, "pages.mcp.title"), pageT(language, "pages.mcp.heading")
		data.Intro = pageT(language, "pages.mcp.intro")
		data.BreadcrumbURL, data.BreadcrumbKey = "/server/help", "nav.help"
		endpoint := strings.TrimRight(apiBaseURL, "/") + "/server/mcp"
		aliases := []string{strings.TrimRight(baseURL, "/") + "/api/mcp", strings.TrimRight(baseURL, "/") + "/mcp"}
		data.MCPHelp = &MCPHelpData{
			Enabled: true, URL: endpoint, Aliases: aliases,
			Project:          config.DefaultMCPHelpContent,
			ClaudeCommand:    fmt.Sprintf("claude mcp add --transport http %s %s --header \"Authorization: Bearer $MCP_TOKEN\"", config.ProjectName, endpoint),
			ClientConfig:     fmt.Sprintf("{\n  \"mcpServers\": {\n    \"%s\": {\n      \"type\": \"http\",\n      \"url\": \"%s\",\n      \"headers\": {\"Authorization\": \"Bearer ${MCP_TOKEN}\"}\n    }\n  }\n}", config.ProjectName, endpoint),
			ToolsListCommand: fmt.Sprintf(`curl -X POST '%s' -H 'Authorization: Bearer $MCP_TOKEN' -H 'Content-Type: application/json' -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: tools/list' --data '{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"} }'`, endpoint),
		}
		if cfg != nil && strings.TrimSpace(cfg.Server.Pages.Help.MCP) != "" {
			data.MCPHelp.Project = strings.TrimSpace(cfg.Server.Pages.Help.MCP)
		}
		operatorAccess := pageT(language, "pages.mcp.overview")
		data.Sections = []ServerPageSection{
			{ID: "overview", Heading: pageT(language, "pages.mcp.overview_heading"), Body: operatorAccess},
			{ID: "endpoint", Heading: pageT(language, "pages.mcp.endpoint_heading"), Body: pageT(language, "pages.mcp.endpoint_body")},
			{ID: "authentication", Heading: pageT(language, "pages.mcp.authentication_heading"), Body: pageT(language, "pages.mcp.authentication_body")},
			{ID: "connect", Heading: pageT(language, "pages.mcp.connect_heading"), Body: pageT(language, "pages.mcp.connect_body")},
			{ID: "tools", Heading: pageT(language, "pages.mcp.tools_heading"), Body: pageT(language, "pages.mcp.tools_body")},
			{ID: "limits", Heading: pageT(language, "pages.mcp.limits_heading"), Body: pageT(language, "pages.mcp.limits_body")},
			{ID: "troubleshooting", Heading: pageT(language, "pages.mcp.troubleshooting_heading"), Body: pageT(language, "pages.mcp.troubleshooting_body")},
			{ID: "project", Heading: pageT(language, "pages.mcp.project_heading"), Body: data.MCPHelp.Project, BodyFormat: "markdown"},
		}
		content = sectionsMarkdown(data.Sections)
	case "security":
		data.Title, data.Heading = pageT(language, "pages.security.title"), pageT(language, "pages.security.heading")
		data.Intro = pageT(language, "pages.security.intro")
		data.Sections = []ServerPageSection{{Heading: pageT(language, "pages.security.contact_heading"), Body: pageT(language, "pages.security.contact_body"), Links: []ServerPageLink{{Label: pageT(language, "pages.security.policy_link"), URL: "/server/security/policy"}, {Label: pageT(language, "pages.security.security_txt_link"), URL: "/.well-known/security.txt"}}}}
		content = sectionsMarkdown(data.Sections)
	case "security/policy":
		data.Title, data.Heading = pageT(language, "pages.security.policy_title"), pageT(language, "pages.security.policy_title")
		data.Intro = pageT(language, "pages.security.policy_intro")
		data.Sections = []ServerPageSection{{Heading: pageT(language, "pages.security.scope_heading"), Body: pageTF(language, "pages.security.scope_body", map[string]string{"url": baseURL})}, {Heading: pageT(language, "pages.security.out_of_scope_heading"), Body: pageT(language, "pages.security.out_of_scope_body")}, {Heading: pageT(language, "pages.security.safe_harbor_heading"), Body: pageT(language, "pages.security.safe_harbor_body"), Links: []ServerPageLink{{Label: pageT(language, "pages.security.reporting_link"), URL: "/server/security"}}}}
		data.BreadcrumbURL, data.BreadcrumbKey = "/server/security", "nav.security"
		if cfg != nil && strings.TrimSpace(cfg.Web.Security.Policy) != "" {
			policy := strings.TrimSpace(cfg.Web.Security.Policy)
			data.Intro = pageT(language, "pages.security.custom_intro")
			data.Sections = []ServerPageSection{{Heading: pageT(language, "pages.security.disclosure_heading"), Body: policy}}
			data.ContentMarkdown = policy
			data.PolicyCustom = true
		}
		content = sectionsMarkdown(data.Sections)
	default:
		return ServerPageData{}, false
	}
	if content != "" && !data.PolicyCustom {
		data.ContentMarkdown = content
	}
	data.ContentHTML = renderPageContent(content, data.ContentFormat, version)
	return data, true
}

func defaultPrivacy(language string) config.PrivacyConfig {
	return config.PrivacyConfig{Data: config.PrivacyDataConfig{StoredOnServer: true}, Cookies: config.PrivacyCookiesConfig{
		Essential:   config.PrivacyCookieConfig{Enabled: true, Description: pageT(language, "pages.privacy.cookie_essential")},
		Preferences: config.PrivacyCookieConfig{Enabled: true, Description: pageT(language, "pages.privacy.cookie_preferences")},
		Analytics:   config.PrivacyCookieConfig{Description: pageT(language, "pages.privacy.cookie_analytics")},
	}, Retention: config.PrivacyRetentionConfig{Period: pageT(language, "pages.privacy.retention_default")}}
}

func pageT(language, key string) string {
	return i18n.Translate(language, key)
}

func pageTF(language, key string, args map[string]string) string {
	return i18n.TranslateFormat(language, key, args)
}

func setOperatorAPIContent(data *ServerPageData, cfg *config.Config, language, name, version string) {
	if cfg == nil {
		return
	}
	page, ok := operatorPageConfig(cfg, name)
	if !ok {
		return
	}
	body, format, ok := usableOperatorContent(page, language, false)
	if !ok {
		return
	}
	data.OperatorContent = expandPageVariables(body, version)
	data.ContentFormat = format
}

func sanitizeBrandingHTMLForHost(source, requestHost string) htmltemplate.HTML {
	document, err := html.Parse(strings.NewReader(source))
	if err != nil {
		return ""
	}
	var output strings.Builder
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.TextNode {
			_ = html.Render(&output, &html.Node{Type: html.TextNode, Data: node.Data})
			return
		}
		if node.Type != html.ElementNode {
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				walk(child)
			}
			return
		}
		switch node.Data {
		case "script", "style", "noscript", "iframe", "frame", "object", "embed", "form", "input", "button", "textarea", "select", "link", "meta", "base", "svg":
			return
		}
		if !allowedBrandingTag(node.Data) {
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				walk(child)
			}
			return
		}
		attributes := brandingAttributesForHost(node, requestHost)
		output.WriteByte('<')
		output.WriteString(node.Data)
		for _, attribute := range attributes {
			output.WriteByte(' ')
			output.WriteString(attribute.Key)
			output.WriteString("=\"")
			output.WriteString(html.EscapeString(attribute.Val))
			output.WriteByte('"')
		}
		output.WriteByte('>')
		if node.Data != "img" && node.Data != "br" {
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				walk(child)
			}
			output.WriteString("</" + node.Data + ">")
		}
	}
	walk(document)
	return htmltemplate.HTML(output.String())
}

func allowedBrandingTag(name string) bool {
	switch name {
	case "p", "br", "span", "div", "strong", "b", "em", "i", "u", "s", "small", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "a", "img":
		return true
	default:
		return false
	}
}

func brandingAttributesForHost(node *html.Node, requestHost string) []html.Attribute {
	attributes := make([]html.Attribute, 0, len(node.Attr)+1)
	for _, attribute := range node.Attr {
		switch attribute.Key {
		case "class", "id":
			attributes = append(attributes, html.Attribute{Key: attribute.Key, Val: attribute.Val})
		case "href":
			if node.Data == "a" && safeBrandingHref(attribute.Val) && !suppressOverlayExternalLink(attribute.Val, requestHost) {
				attributes = append(attributes, html.Attribute{Key: "href", Val: attribute.Val})
			}
		case "title", "target", "rel":
			if node.Data == "a" && (attribute.Key != "target" || attribute.Val == "_blank" || attribute.Val == "_self") && (attribute.Key != "rel" || brandingAttributeValue(node, "target") != "_blank") {
				attributes = append(attributes, html.Attribute{Key: attribute.Key, Val: attribute.Val})
			}
		case "src":
			if node.Data == "img" && safeBrandingImageURL(attribute.Val) {
				attributes = append(attributes, html.Attribute{Key: "src", Val: attribute.Val})
			}
		case "alt", "width", "height":
			if node.Data == "img" {
				attributes = append(attributes, html.Attribute{Key: attribute.Key, Val: attribute.Val})
			}
		}
	}
	if node.Data == "img" && !hasBrandingAttribute(node, "alt") {
		attributes = append(attributes, html.Attribute{Key: "alt", Val: ""})
	}
	if node.Data == "a" && brandingAttributeValue(node, "target") == "_blank" {
		attributes = append(attributes, html.Attribute{Key: "rel", Val: "noopener noreferrer"})
	}
	return attributes
}

func brandingAttributeValue(node *html.Node, name string) string {
	for _, attribute := range node.Attr {
		if attribute.Key == name {
			return attribute.Val
		}
	}
	return ""
}

func hasBrandingAttribute(node *html.Node, name string) bool {
	for _, attribute := range node.Attr {
		if attribute.Key == name {
			return true
		}
	}
	return false
}

func safeBrandingImageURL(value string) bool {
	value = strings.TrimSpace(value)
	parsed, err := url.Parse(value)
	if err != nil || parsed.User != nil {
		return false
	}
	if parsed.IsAbs() {
		return strings.EqualFold(parsed.Scheme, "https") && parsed.Host != ""
	}
	return value != "" && !strings.HasPrefix(value, "//") && !strings.HasPrefix(value, "#")
}

func safeBrandingHref(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || strings.Contains(strings.ToLower(value), "/server/contact") || strings.ContainsAny(value, "\r\n") {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.User != nil {
		return false
	}
	if parsed.IsAbs() {
		if strings.EqualFold(parsed.Scheme, "https") && parsed.Host != "" {
			return true
		}
		return strings.EqualFold(parsed.Scheme, "http") && overlayAddressPattern.MatchString(strings.ToLower(parsed.Hostname()))
	}
	return !strings.HasPrefix(value, "//")
}

func sectionsMarkdown(sections []ServerPageSection) string {
	var out strings.Builder
	for _, section := range sections {
		out.WriteString("## " + section.Heading + "\n\n" + section.Body + "\n")
		for _, link := range section.Links {
			out.WriteString("\n- [" + link.Label + "](" + link.URL + ")")
		}
		out.WriteString("\n\n")
	}
	return out.String()
}

func privacyPageSections(p config.PrivacyConfig, language, dpoName, dpoEmail string) []ServerPageSection {
	stored := pageT(language, "pages.privacy.stored_yes")
	if !p.Data.StoredOnServer {
		stored = pageT(language, "pages.privacy.stored_no")
	}
	sold := pageT(language, "pages.privacy.sold_no")
	if p.Data.Sold {
		sold = pageT(language, "pages.privacy.sold_yes")
	}
	usage := pageT(language, "pages.privacy.usage_body") + "\n\n" + sold
	sharing := pageT(language, "pages.privacy.sharing_none")
	if len(p.Data.Sharing) > 0 {
		var lines []string
		for _, item := range p.Data.Sharing {
			lines = append(lines, pageTF(language, "pages.privacy.sharing_item", map[string]string{"condition": item.Condition, "when": item.When, "data": item.Data}))
		}
		sharing = strings.Join(lines, "\n")
	}
	retention := p.Retention.Period
	if retention == "" {
		retention = pageT(language, "pages.privacy.retention_fallback")
	}
	sections := []ServerPageSection{
		{ID: "privacy-summary", Heading: pageT(language, "pages.privacy.summary_heading"), Body: stored + " " + sold},
		{ID: "privacy-cookies", Heading: pageT(language, "pages.privacy.cookies_heading"), Body: pageTF(language, "pages.privacy.cookies_body", map[string]string{"essential": p.Cookies.Essential.Description, "preferences": p.Cookies.Preferences.Description, "analytics": p.Cookies.Analytics.Description})},
		{ID: "privacy-collection", Heading: pageT(language, "pages.privacy.collection_heading"), Body: pageT(language, "pages.privacy.collection_body")},
		{ID: "privacy-usage", Heading: pageT(language, "pages.privacy.usage_heading"), Body: usage},
		{ID: "privacy-security", Heading: pageT(language, "pages.privacy.security_heading"), Body: pageT(language, "pages.privacy.security_body")},
		{ID: "privacy-storage", Heading: pageT(language, "pages.privacy.storage_heading"), Body: sharing},
		{ID: "privacy-retention", Heading: pageT(language, "pages.privacy.retention_heading"), Body: retention},
	}
	if len(p.ThirdParty.Services) == 0 {
		sections = append(sections, ServerPageSection{ID: "privacy-third-parties", Heading: pageT(language, "pages.privacy.third_parties_heading"), Body: pageT(language, "pages.privacy.third_parties_none")})
	} else {
		var lines []string
		for _, service := range p.ThirdParty.Services {
			line := pageTF(language, "pages.privacy.third_party_item", map[string]string{"name": service.Name, "purpose": service.Purpose, "data": service.DataSent})
			if safePageLink(service.PolicyURL) {
				line += " [" + pageT(language, "pages.privacy.policy_link") + "](" + service.PolicyURL + ")"
			}
			lines = append(lines, line)
		}
		sections = append(sections, ServerPageSection{ID: "privacy-third-parties", Heading: pageT(language, "pages.privacy.third_parties_heading"), Body: strings.Join(lines, "\n")})
	}
	rights := pageT(language, "pages.privacy.rights_default")
	if p.Retention.ExportAvailable || p.Retention.DeletionAvailable {
		rights = pageT(language, "pages.privacy.rights_custom")
		if p.Retention.ExportAvailable {
			rights += " " + pageT(language, "pages.privacy.export_available")
		}
		if p.Retention.DeletionAvailable {
			rights += " " + pageT(language, "pages.privacy.deletion_available")
		}
	}
	sections = append(sections, ServerPageSection{ID: "privacy-rights", Heading: pageT(language, "pages.privacy.rights_heading"), Body: rights, Links: []ServerPageLink{{Label: pageT(language, "pages.privacy.preferences_link"), URL: "/server/preferences"}}})
	contact := ServerPageSection{ID: "privacy-contact", Heading: pageT(language, "pages.privacy.contact_heading"), Body: pageT(language, "pages.privacy.contact_body"), Links: []ServerPageLink{{Label: pageT(language, "pages.privacy.security_link"), URL: "/server/security"}}}
	if dpoEmail != "" {
		contact.Body = dpoName
		if contact.Body == "" {
			contact.Body = pageT(language, "pages.dpo.email_link")
		}
		contact.Links = []ServerPageLink{{Label: dpoEmail, URL: "mailto:" + dpoEmail}}
	}
	return append(sections, contact)
}

func helpPageSections(apiBaseURL, language string) []ServerPageSection {
	return []ServerPageSection{
		{Heading: pageT(language, "pages.help.start_heading"), Body: pageTF(language, "pages.help.start_body", map[string]string{"url": apiBaseURL})},
		{Heading: pageT(language, "pages.help.search_heading"), Body: pageT(language, "pages.help.search_body")},
		{Heading: pageT(language, "pages.help.read_heading"), Body: pageT(language, "pages.help.read_body")},
		{Heading: pageT(language, "pages.help.preferences_heading"), Body: pageT(language, "pages.help.preferences_body")},
		{Heading: pageT(language, "pages.help.api_heading"), Body: pageT(language, "pages.help.api_body"), Links: []ServerPageLink{{Label: pageT(language, "pages.help.openapi_link"), URL: "/server/docs/swagger"}, {Label: pageT(language, "pages.help.graphql_link"), URL: "/server/docs/graphql"}}},
		{Heading: pageT(language, "pages.help.faq_heading"), Body: pageT(language, "pages.help.faq_body")},
		{Heading: pageT(language, "pages.help.troubleshooting_heading"), Body: pageT(language, "pages.help.troubleshooting_body")},
		{ID: "features", Heading: pageT(language, "pages.about.features_heading"), Body: pageT(language, "pages.about.features")},
		{ID: "install", Heading: pageT(language, "install.title"), Body: installPageBody(language)},
	}
}

func installPageBody(language string) string {
	return "### " + pageT(language, "install.why_heading") + "\n\n" +
		"- " + pageT(language, "install.reason_window") + "\n" +
		"- " + pageT(language, "install.reason_launcher") + "\n" +
		"- " + pageT(language, "install.reason_offline") + "\n\n" +
		pageT(language, "install.no_store") + "\n\n" +
		"### " + pageT(language, "install.how_heading") + "\n\n" +
		"- " + pageT(language, "install.chrome_edge") + "\n" +
		"- " + pageT(language, "install.safari_ios") + "\n" +
		"- " + pageT(language, "install.safari_macos") + "\n" +
		"- " + pageT(language, "install.firefox_android") + "\n" +
		"- " + pageT(language, "install.firefox_desktop")
}

func termsPageSections(language string) []ServerPageSection {
	return []ServerPageSection{
		{Heading: pageT(language, "pages.terms.acceptance_heading"), Body: pageT(language, "pages.terms.acceptance_body")},
		{Heading: pageT(language, "pages.terms.use_heading"), Body: pageT(language, "pages.terms.use_body")},
		{Heading: pageT(language, "pages.terms.liability_heading"), Body: pageT(language, "pages.terms.liability_body")},
		{Heading: pageT(language, "pages.terms.changes_heading"), Body: pageT(language, "pages.terms.changes_body")},
		{Heading: pageT(language, "pages.terms.law_heading"), Body: pageT(language, "pages.terms.law_body")},
		{Heading: pageT(language, "pages.terms.catalog_heading"), Body: pageT(language, "pages.terms.catalog_body")},
	}
}

func expandPageVariables(source, version string) string {
	return strings.NewReplacer("{project_name}", config.ProjectName, "{project_org}", config.ProjectOrg, "{project_version}", version, "{current_year}", fmt.Sprint(time.Now().Year())).Replace(source)
}

func renderPageContent(source, format, version string) htmltemplate.HTML {
	if strings.TrimSpace(source) == "" || len(source) > maxPageContentBytes {
		if len(source) > maxPageContentBytes {
			log.Printf("WARNING: ignoring oversized public page content")
		}
		return ""
	}
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" || format == "md" {
		format = "markdown"
	}
	source = expandPageVariables(source, version)
	switch format {
	case "markdown":
		return sanitizePageHTML(renderMarkdown(source))
	case "html":
		return sanitizePageHTML(source)
	case "txt":
		var paragraphs []string
		for _, paragraph := range strings.Split(strings.TrimSpace(source), "\n\n") {
			paragraphs = append(paragraphs, "<p>"+htmltemplate.HTMLEscapeString(strings.ReplaceAll(paragraph, "\n", " "))+"</p>")
		}
		return htmltemplate.HTML(strings.Join(paragraphs, "\n"))
	default:
		log.Printf("WARNING: ignoring public page content with unsupported format %q", format)
		return ""
	}
}

func renderPageSectionBody(source, format, version string) htmltemplate.HTML {
	return renderPageSectionBodyForHost(source, format, version, "")
}

func renderPageSectionBodyForHost(source, format, version, requestHost string) htmltemplate.HTML {
	if strings.TrimSpace(source) == "" || len(source) > maxPageContentBytes {
		if len(source) > maxPageContentBytes {
			log.Printf("WARNING: ignoring oversized public page content")
		}
		return ""
	}
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" || format == "md" {
		format = "markdown"
	}
	source = expandPageVariables(source, version)
	var rendered string
	switch format {
	case "markdown":
		rendered = renderMarkdown(source)
	case "html":
		rendered = source
	case "txt":
		return renderPageContent(source, format, version)
	default:
		log.Printf("WARNING: ignoring public page content with unsupported format %q", format)
		return ""
	}
	rendered = shiftPageHeadings(rendered)
	return sanitizePageHTMLForHost(rendered, requestHost)
}

func shiftPageHeadings(source string) string {
	context := &html.Node{Type: html.ElementNode, Data: "div", DataAtom: atom.Div}
	nodes, err := html.ParseFragment(strings.NewReader(source), context)
	if err != nil {
		return ""
	}
	var headings []*html.Node
	var collect func(*html.Node)
	collect = func(node *html.Node) {
		if node.Type == html.ElementNode && len(node.Data) == 2 && node.Data[0] == 'h' && node.Data[1] >= '1' && node.Data[1] <= '6' {
			headings = append(headings, node)
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			collect(child)
		}
	}
	for _, node := range nodes {
		collect(node)
	}
	if len(headings) == 0 {
		return source
	}
	shallowest := 6
	for _, heading := range headings {
		level := int(heading.Data[1] - '0')
		if level < shallowest {
			shallowest = level
		}
	}
	previous := 0
	for _, heading := range headings {
		level := int(heading.Data[1]-'0') - shallowest + 3
		if level > 6 {
			level = 6
		}
		if previous > 0 && level > previous+1 {
			level = previous + 1
		}
		heading.Data = fmt.Sprintf("h%d", level)
		heading.DataAtom = atom.Lookup([]byte(heading.Data))
		previous = level
	}
	var out strings.Builder
	for _, node := range nodes {
		if err := html.Render(&out, node); err != nil {
			return ""
		}
	}
	return out.String()
}

func renderMarkdown(source string) string {
	var rendered bytes.Buffer
	markdown := goldmark.New(goldmark.WithExtensions(extension.Table), goldmark.WithRendererOptions(goldmarkhtml.WithUnsafe()))
	if err := markdown.Convert([]byte(source), &rendered); err != nil {
		log.Printf("WARNING: rendering public Markdown failed: %v", err)
		return ""
	}
	return rendered.String()
}

func safePageLink(value string) bool {
	if strings.TrimSpace(value) == "" || strings.Contains(strings.ToLower(value), "/server/contact") {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.User != nil {
		return false
	}
	if strings.HasPrefix(strings.ToLower(parsed.Path), "/server/contact") {
		return false
	}
	if parsed.IsAbs() {
		if parsed.Scheme == "https" {
			return parsed.Host != ""
		}
		if parsed.Scheme == "http" {
			return overlayAddressPattern.MatchString(strings.ToLower(parsed.Hostname()))
		}
		return parsed.Scheme == "mailto" && parsed.Opaque != ""
	}
	return strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//")
}

func safeSecurityContactLink(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.User != nil || parsed.Path != "/server/contact" || parsed.RawPath != "" || parsed.Fragment != "" {
		return false
	}
	if parsed.IsAbs() {
		if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return false
		}
	} else if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
		return false
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil || len(query) != 1 || len(query["security_id"]) != 1 {
		return false
	}
	securityID := query.Get("security_id")
	return len(securityID) == 16 && securityContactIDPattern.MatchString(securityID) && parsed.RawQuery == "security_id="+securityID
}

func sanitizePageHTML(source string) htmltemplate.HTML {
	return sanitizePageHTMLForHost(source, "")
}

func sanitizePageHTMLForHost(source, requestHost string) htmltemplate.HTML {
	doc, err := html.Parse(strings.NewReader(source))
	if err != nil {
		return ""
	}
	var out strings.Builder
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.TextNode {
			_ = html.Render(&out, &html.Node{Type: html.TextNode, Data: node.Data})
			return
		}
		if node.Type == html.ElementNode {
			switch node.Data {
			case "script", "style", "iframe", "form", "input", "button", "textarea", "select", "object", "svg":
				return
			}
			if !allowedPageTag(node.Data) {
				for child := node.FirstChild; child != nil; child = child.NextSibling {
					walk(child)
				}
				return
			}
			if node.Data == "table" {
				out.WriteString(`<div class="table-wrapper" tabindex="0">`)
			}
			attributes := []html.Attribute{}
			if node.Data == "a" {
				for _, attr := range node.Attr {
					if attr.Key == "href" && safePageLink(attr.Val) && !suppressOverlayExternalLink(attr.Val, requestHost) {
						attributes = append(attributes, html.Attribute{Key: "href", Val: attr.Val})
					}
				}
			}
			if node.Data == "table" {
				attributes = append(attributes, html.Attribute{Key: "class", Val: "data-table"})
			}
			if node.Data == "th" && hasHTMLAncestor(node, "thead") {
				attributes = append(attributes, html.Attribute{Key: "scope", Val: "col"})
			}
			out.WriteByte('<')
			out.WriteString(node.Data)
			for _, attr := range attributes {
				out.WriteByte(' ')
				out.WriteString(attr.Key)
				out.WriteString("=\"")
				out.WriteString(html.EscapeString(attr.Val))
				out.WriteByte('"')
			}
			out.WriteByte('>')
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				walk(child)
			}
			if node.Data != "br" && node.Data != "hr" {
				out.WriteString("</" + node.Data + ">")
			}
			if node.Data == "table" {
				out.WriteString("</div>")
			}
			return
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	return htmltemplate.HTML(out.String())
}

func suppressOverlayExternalLink(value, requestHost string) bool {
	host := strings.TrimSpace(strings.ToLower(requestHost))
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	host = strings.TrimSuffix(host, ".")
	if !overlayAddressPattern.MatchString(host) {
		return false
	}
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || !parsed.IsAbs() {
		return false
	}
	if parsed.Scheme == "mailto" {
		return true
	}
	if !strings.EqualFold(parsed.Scheme, "http") && !strings.EqualFold(parsed.Scheme, "https") {
		return false
	}
	target := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if target == "" || overlayAddressPattern.MatchString(target) {
		return false
	}
	return target != host
}

func hasHTMLAncestor(node *html.Node, tag string) bool {
	for ancestor := node.Parent; ancestor != nil; ancestor = ancestor.Parent {
		if ancestor.Type == html.ElementNode && ancestor.Data == tag {
			return true
		}
	}
	return false
}

func allowedPageTag(name string) bool {
	switch name {
	case "p", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "a", "strong", "em", "b", "i", "code", "pre", "blockquote", "table", "thead", "tbody", "tr", "th", "td", "hr", "dl", "dt", "dd", "sup", "sub", "br":
		return true
	default:
		return false
	}
}
