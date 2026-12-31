// Package template provides HTML templates for casman.
package template

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	htmltemplate "html/template"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"

	"github.com/apimgr/casman/src/common/httputil"
	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/requestinfo"
)

var titleCaser = cases.Title(language.Und)
var submitControlTag = regexp.MustCompile(`(?is)<(?:button|input)\b[^>]*>`)
var submitControlType = regexp.MustCompile(`(?i)\btype\s*=\s*(?:"submit"|'submit'|submit\b)`)
var submitControlLoading = regexp.MustCompile(`(?i)\bdata-loading-text\s*=`)
var htmlLanguage = regexp.MustCompile(`(?i)<html\b[^>]*\blang\s*=\s*(?:"([^"]*)"|'([^']*)')`)

//go:embed *.html
var templateFS embed.FS

// Templates holds all parsed templates.
type Templates struct {
	templates *htmltemplate.Template
}

// New creates a new Templates instance.
func New() (*Templates, error) {
	funcMap := htmltemplate.FuncMap{
		"lower":    strings.ToLower,
		"upper":    strings.ToUpper,
		"title":    titleCaser.String,
		"contains": strings.Contains,
		"join":     strings.Join,
		"jsonData": func(value interface{}) string {
			encoded, err := json.Marshal(value)
			if err != nil {
				return "null"
			}
			return string(encoded)
		},
		"safe":             func(s string) htmltemplate.HTML { return htmltemplate.HTML(s) },
		"frontendMessages": FrontendMessages,
		"markdownToHTML": func(source string) htmltemplate.HTML {
			return renderPageContent(source, "markdown", "")
		},
		"operatorHTML":     operatorHTML,
		"t":                i18n.Translate,
		"healthCheckLabel": i18n.HealthCheckLabel,
		"tf": func(lang, key string, values ...interface{}) string {
			args := make(map[string]string, len(values)/2)
			for i := 0; i+1 < len(values); i += 2 {
				args[fmt.Sprint(values[i])] = fmt.Sprint(values[i+1])
			}
			return i18n.TranslateFormat(lang, key, args)
		},
		"tp":           i18n.TranslatePlural,
		"direction":    i18n.Direction,
		"languageName": i18n.NativeName,
		"nextTheme": func(current string) string {
			switch current {
			case "dark":
				return "light"
			case "light":
				return "auto"
			default:
				return "dark"
			}
		},
		"isCurrentPage": func(canonical, target string) bool {
			parsed, err := url.Parse(canonical)
			return err == nil && parsed.Path == target
		},
		"add":                     func(a, b int) int { return a + b },
		"sub":                     func(a, b int) int { return a - b },
		"safePageLink":            safePageLink,
		"safeSecurityContactLink": safeSecurityContactLink,
		"hubPath":                 RegisteredHubPath,
		"isHomePage": func(value interface{}) bool {
			_, ok := value.(HomeData)
			return ok
		},
		"isHealthPage": func(value interface{}) bool {
			_, ok := value.(HealthData)
			return ok
		},
		"isComparePage": func(value interface{}) bool {
			_, ok := value.(CompareData)
			return ok
		},
		"isSearchPage": func(value interface{}) bool {
			switch value.(type) {
			case HomeData, SearchData:
				return true
			default:
				return false
			}
		},
		"isManPage": func(value interface{}) bool {
			_, ok := value.(ManPageData)
			return ok
		},
		"isBookmarkPage": func(value interface{}) bool {
			_, ok := value.(BookmarkData)
			return ok
		},
		"isContactForm": func(value interface{}) bool {
			data, ok := value.(ContactData)
			return ok && !data.ChooseType && data.Success == "" && data.Step != "review"
		},
		"path": func(value string) string { return prefixTemplatePath("/", value) },
	}

	t, err := htmltemplate.New("").Funcs(funcMap).ParseFS(templateFS, "*.html")
	if err != nil {
		return nil, err
	}

	return &Templates{templates: t}, nil
}

// FrontendMessages returns localized strings for progressive enhancement data attributes.
func FrontendMessages(lang string) string {
	read := func(locale string) map[string]string {
		data, ok := i18n.LocaleJSON(locale)
		if !ok {
			return nil
		}
		type localeDocument struct {
			Frontend map[string]string `json:"frontend"`
		}
		var document localeDocument
		if json.Unmarshal(data, &document) != nil {
			return nil
		}
		return document.Frontend
	}
	messages := read(lang)
	if messages == nil {
		messages = make(map[string]string)
	}
	for key, value := range read("en") {
		if messages[key] == "" {
			messages[key] = value
		}
	}
	encoded, err := json.Marshal(messages)
	if err != nil {
		return "{}"
	}
	return string(encoded)
}

// Render renders a template to the writer.
// It first clones the templates, then parses the specific page template to define "content",
// and finally executes the "base" template.
func (t *Templates) Render(w io.Writer, name string, data interface{}) error {
	return t.RenderWithBaseURL(w, name, data, "/")
}

// RenderWithBaseURL renders a template with links scoped to the deployment prefix.
func (t *Templates) RenderWithBaseURL(w io.Writer, name string, data interface{}, baseURL string) error {
	if page, ok := data.(ServerPageData); ok {
		for index := range page.Sections {
			if page.Sections[index].BodyHTML == "" {
				page.Sections[index].BodyHTML = renderPageSectionBody(page.Sections[index].Body, page.Sections[index].BodyFormat, page.Version)
			}
		}
		data = page
	}

	// Clone the base templates
	tmpl, err := t.templates.Clone()
	if err != nil {
		return err
	}
	prefix, err := config.NormalizeBaseURL(baseURL)
	if err != nil {
		return fmt.Errorf("invalid template base URL: %w", err)
	}
	tmpl.Funcs(htmltemplate.FuncMap{"path": func(value string) string { return prefixTemplatePath(prefix, value) }})

	// Parse the specific page template to define "content"
	pageContent, err := templateFS.ReadFile(name)
	if err != nil {
		return err
	}

	_, err = tmpl.Parse(string(pageContent))
	if err != nil {
		return err
	}

	var rendered bytes.Buffer
	if err := tmpl.ExecuteTemplate(&rendered, "base", data); err != nil {
		return err
	}
	_, err = w.Write(AddSubmitLoadingLabels(rendered.Bytes()))
	return err
}

// AddSubmitLoadingLabels adds a localized loading label to submit controls.
func AddSubmitLoadingLabels(document []byte) []byte {
	result := append([]byte(nil), document...)
	language := "en"
	if matches := htmlLanguage.FindSubmatch(result); len(matches) == 3 {
		if len(matches[1]) > 0 {
			language = string(matches[1])
		} else if len(matches[2]) > 0 {
			language = string(matches[2])
		}
	}
	loadingText := htmltemplate.HTMLEscapeString(i18n.Translate(language, "common.loading"))
	result = submitControlTag.ReplaceAllFunc(result, func(tag []byte) []byte {
		if !submitControlType.Match(tag) || submitControlLoading.Match(tag) {
			return tag
		}
		end := len(tag) - 1
		if end > 0 && tag[end-1] == '/' {
			end--
		}
		updated := make([]byte, 0, len(tag)+len(loadingText)+25)
		updated = append(updated, tag[:end]...)
		updated = append(updated, ` data-loading-text="`...)
		updated = append(updated, loadingText...)
		updated = append(updated, '"')
		updated = append(updated, tag[end:]...)
		return updated
	})
	return result
}

func prefixTemplatePath(prefix, value string) string {
	target, err := url.Parse(strings.TrimSpace(value))
	if err != nil || target.IsAbs() || target.Host != "" || !strings.HasPrefix(target.Path, "/") || strings.HasPrefix(target.Path, "//") {
		return value
	}
	if prefix == "" || prefix == "/" || target.Path == prefix || strings.HasPrefix(target.Path, prefix+"/") {
		return value
	}
	target.Path = prefix + target.Path
	target.RawPath = ""
	return target.String()
}

// HomeData holds data for the home page.
type HomeData struct {
	Lang          string
	CSRFToken     string
	ConsentNotice bool
	Theme         string
	CanonicalURL  string
	AssetStamp    string
	Title         string
	SEO           SEOData
	Tagline       string
	Homepage      model.HomepageData
	Version       string
}

// ManPageData holds data for man page view.
type ManPageData struct {
	Lang                string
	CSRFToken           string
	ConsentNotice       bool
	Theme               string
	CanonicalURL        string
	AssetStamp          string
	Title               string
	SEO                 SEOData
	Name                string
	Section             string
	PageTitle           string
	Platform            string
	Version             string
	SourceID            string
	SourceNoticeID      string
	SourcePublisher     string
	SourceURL           string
	SourceVersion       string
	SourceRevision      string
	SourceLicense       string
	SourceLicenseURL    string
	SourceLicenseBasis  string
	SourceRetrievedAt   string
	SourceModifications string
	SourceHeader        string
	Synopsis            string
	ContentHTML         htmltemplate.HTML
	SeeAlso             []model.SeeAlsoEntry
	OtherPlatforms      []string
	ExportLanguages     []model.LanguageCoverage
	ExportLanguage      string
	Bookmarked          bool
	TOC                 []TOCItem
	// TLDR is the auto-generated quick summary; nil when unavailable so the
	// template can omit the card entirely. Per IDEA.md "TLDR Display".
	TLDR *model.TLDR
}

type TOCItem struct {
	ID    string
	Title string
}

// SearchData holds data for search results.
type SearchData struct {
	Lang          string
	CSRFToken     string
	ConsentNotice bool
	Theme         string
	CanonicalURL  string
	AssetStamp    string
	Title         string
	SEO           SEOData
	Query         string
	Section       string
	Platform      string
	Results       []model.SearchResult
	Total         int
	Page          int
	Limit         int
	HasPrevious   bool
	HasMore       bool
	PreviousURL   string
	NextURL       string
	PageLinks     []PageLink
	Sections      []model.Section
	Platforms     []model.Platform
	Version       string
}

// PageLink describes one numbered result page.
type PageLink struct {
	Page     int
	URL      string
	Current  bool
	GapAfter bool
}

// BrowseData holds data for browse page.
type BrowseData struct {
	Lang          string
	CSRFToken     string
	ConsentNotice bool
	Theme         string
	CanonicalURL  string
	AssetStamp    string
	Title         string
	SEO           SEOData
	Section       string
	Platform      string
	Pages         []model.ManPageSummary
	Total         int
	Page          int
	Limit         int
	HasMore       bool
	Sections      []model.Section
	Platforms     []model.Platform
	Version       string
}

// CompareData holds data for compare page.
type CompareData struct {
	Lang          string
	CSRFToken     string
	ConsentNotice bool
	Theme         string
	CanonicalURL  string
	AssetStamp    string
	Title         string
	SEO           SEOData
	Name          string
	Section       string
	Result        *model.CompareResult
	Version       string
}

// ErrorData holds data for error pages.
type ErrorData struct {
	Lang          string
	CSRFToken     string
	ConsentNotice bool
	Theme         string
	CanonicalURL  string
	AssetStamp    string
	Title         string
	SEO           SEOData
	Code          int
	Message       string
	Version       string
}

// WhatisData holds the results for a one-line description lookup.
type WhatisData struct {
	Lang          string
	CSRFToken     string
	ConsentNotice bool
	Theme         string
	CanonicalURL  string
	AssetStamp    string
	Title         string
	SEO           SEOData
	Name          string
	Results       []model.ManPageSummary
	Version       string
}

// AproposData holds the results for a description search.
type AproposData struct {
	Lang          string
	CSRFToken     string
	ConsentNotice bool
	Theme         string
	CanonicalURL  string
	AssetStamp    string
	Title         string
	SEO           SEOData
	Query         string
	Results       []model.ManPageSummary
	Version       string
}

// DocsPageData renders an interactive API documentation page in the shared chrome.
type DocsPageData struct {
	Lang          string
	CSRFToken     string
	ConsentNotice bool
	Theme         string
	CanonicalURL  string
	AssetStamp    string
	Title         string
	SEO           SEOData
	Heading       string
	Intro         string
	ToolHeading   string
	ToolHTML      htmltemplate.HTML
	PlainEndpoint string
	TextBrowser   bool
	Operations    []DocsOperation
	GraphQLQuery  string
	GraphQLLabel  string
	GraphQLSubmit string
	Version       string
}

// DocsOperation is one public OpenAPI operation rendered for text browsers.
type DocsOperation struct {
	Method  string
	Path    string
	Summary string
}

// DocsPageFallback contains server-rendered content for API documentation tools.
type DocsPageFallback struct {
	Operations    []DocsOperation
	GraphQLQuery  string
	GraphQLLabel  string
	GraphQLSubmit string
}

// RenderDocsPage writes a documentation page using the shared server-page shell.
func RenderDocsPage(w io.Writer, r *http.Request, title, path, intro, toolHeading, theme string, toolHTML htmltemplate.HTML, plainEndpoint, canonicalBase, version string, fallback DocsPageFallback, seo ...SEOData) error {
	pages, err := New()
	if err != nil {
		return err
	}
	if theme != "dark" && theme != "light" && theme != "auto" {
		theme = "dark"
	}
	lang := i18n.LangFromRequest(requestinfo.WithoutOptionalPreferenceCookies(r))
	canonical := ""
	if parsed, parseErr := url.Parse(strings.TrimSpace(canonicalBase)); parseErr == nil && parsed.IsAbs() && parsed.Host != "" {
		parsed.Path = strings.TrimRight(parsed.Path, "/") + path
		parsed.RawQuery = ""
		parsed.Fragment = ""
		canonical = parsed.String()
	}
	pageSEO := NewSEOData(title, path, config.BrandingConfig{Title: config.ProjectName}, config.SEOConfig{TitleSeparator: " | "}, canonical, true, lang, "en", []string{"en"})
	if len(seo) > 0 {
		pageSEO = seo[0]
	}
	data := DocsPageData{
		Lang: lang, CSRFToken: r.Header.Get("X-CSRF-Token"), ConsentNotice: r.URL.Query().Get("consent_required") == "1",
		Theme: theme, CanonicalURL: canonical, AssetStamp: version, Title: title,
		SEO:     pageSEO,
		Heading: title, Intro: intro, ToolHeading: toolHeading, ToolHTML: toolHTML, PlainEndpoint: plainEndpoint, Version: version,
		TextBrowser: httputil.IsTextBrowser(r), Operations: fallback.Operations,
		GraphQLQuery: fallback.GraphQLQuery, GraphQLLabel: fallback.GraphQLLabel, GraphQLSubmit: fallback.GraphQLSubmit,
	}
	return pages.Render(w, "docs_page.html", data)
}

// ServerPageData holds content for public server information pages.
type ServerPageData struct {
	Request            *http.Request `json:"-"`
	PagePath           string        `json:"-"`
	Lang               string
	CSRFToken          string
	ConsentNotice      bool
	Theme              string
	CanonicalURL       string
	AssetStamp         string
	Title              string
	SEO                SEOData
	Heading            string
	Intro              string
	BreadcrumbURL      string
	BreadcrumbKey      string
	PolicyCustom       bool `json:"-"`
	Sections           []ServerPageSection
	SourceNotices      []model.SourceNotice
	HubPages           []HubPage
	MCPHelp            *MCPHelpData `json:"-"`
	ContentHTML        htmltemplate.HTML
	ExtensionHTML      htmltemplate.HTML
	ContentMarkdown    string
	ContentFormat      string
	OperatorContent    string
	Privacy            config.PrivacyConfig `json:"-"`
	IsPrivacyPage      bool                 `json:"-"`
	CCPAOptedOut       bool                 `json:"-"`
	ConsentPreferences bool                 `json:"-"`
	ConsentAnalytics   bool                 `json:"-"`
	PreferencesOffered bool                 `json:"-"`
	AnalyticsOffered   bool                 `json:"-"`
	Version            string
}

// ServerPageSection is a short section on a public information page.
type ServerPageSection struct {
	ID         string            `json:"id,omitempty"`
	Heading    string            `json:"heading"`
	Body       string            `json:"body"`
	BodyFormat string            `json:"-"`
	BodyHTML   htmltemplate.HTML `json:"-"`
	Links      []ServerPageLink  `json:"links,omitempty"`
}

// MCPHelpData is the request-specific model shared by MCP help HTML and JSON.
type MCPHelpData struct {
	Enabled                bool          `json:"enabled"`
	URL                    string        `json:"url"`
	Aliases                []string      `json:"aliases"`
	Tools                  []MCPHelpTool `json:"tools"`
	Project                string        `json:"project"`
	OperatorToolsAvailable bool          `json:"-"`
	ClaudeCommand          string        `json:"-"`
	ClientConfig           string        `json:"-"`
	ToolsListCommand       string        `json:"-"`
}

// MCPHelpTool contains the public name and description of a registered MCP tool.
type MCPHelpTool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// ServerPageLink is a link within a public information page.
type ServerPageLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// ContactField describes one current visitor-facing report form field.
type ContactField struct {
	Name          string               `json:"name"`
	Label         string               `json:"label"`
	Type          string               `json:"type"`
	Required      bool                 `json:"required"`
	MaxLength     *int                 `json:"max_length"`
	RequiredWhen  *ContactRequiredWhen `json:"required_when"`
	MaxLengthWhen *[]ContactLengthWhen `json:"max_length_when"`
	Options       []string             `json:"options,omitempty"`
	OptionLabels  []string             `json:"-"`
	Placeholder   string               `json:"placeholder,omitempty"`
}

// ContactRequiredWhen describes a conditional required rule.
type ContactRequiredWhen struct {
	Field  string   `json:"field"`
	Equals string   `json:"equals,omitempty"`
	In     []string `json:"in,omitempty"`
}

// ContactLengthWhen describes a conditional maximum character count.
type ContactLengthWhen struct {
	Prefix    string `json:"prefix"`
	MaxLength int    `json:"max_length"`
}

// ContactData renders the no-JavaScript public report form and its review step.
type ContactData struct {
	Lang            string
	ConsentNotice   bool
	Title           string
	SEO             SEOData
	Theme           string
	CanonicalURL    string
	AssetStamp      string
	Version         string
	CSRFToken       string
	FormToken       string
	CaptchaID       string
	CaptchaProvider string
	CaptchaSiteKey  string
	SecurityID      string
	SecurityMode    bool
	Step            string
	ReviewToken     string
	ConfirmAfter    int
	Challenge       string
	Error           string
	InvalidFields   map[string]bool
	Success         string
	SecurityURL     string
	AbuseEmail      string
	ChooseType      bool
	Values          map[string]string
	Fields          []ContactField
}

// SecurityReportStatusData contains the private, redacted triage summary.
type SecurityReportStatusData struct {
	Lang          string
	CSRFToken     string
	ConsentNotice bool
	Title         string
	SEO           SEOData
	Theme         string
	CanonicalURL  string
	AssetStamp    string
	Version       string
	TrackingID    string
	Status        string
	Comment       string
	Disclosure    string
	UpdatedAt     string
}

// SecurityThanksData renders the public researcher credit list.
type SecurityThanksData struct {
	Lang          string
	CSRFToken     string
	ConsentNotice bool
	Title         string
	SEO           SEOData
	Theme         string
	CanonicalURL  string
	AssetStamp    string
	Version       string
	Entries       []SecurityThanksEntry
}

// SecurityThanksEntry is a credit without any report contact or identifier data.
type SecurityThanksEntry struct {
	Credit   string
	Severity string
	Date     string
}

// PreferencesData holds visitor-side display preferences.
type PreferencesData struct {
	Lang               string
	ConsentNotice      bool
	Title              string
	SEO                SEOData
	Theme              string
	CanonicalURL       string
	CancelURL          string
	AssetStamp         string
	CSRFToken          string
	Version            string
	Languages          []i18n.Locale
	LanguageExplicit   bool
	ConsentPreferences bool
	ConsentAnalytics   bool
	PreferencesOffered bool
	AnalyticsOffered   bool
	CCPAApplicable     bool
	CCPAOptedOut       bool
	PrivacySignal      string
	HubPages           []HubPage
}

// BookmarkData renders browser-local bookmark management and transfer forms.
type BookmarkData struct {
	Lang               string
	ConsentNotice      bool
	Title              string
	SEO                SEOData
	Theme              string
	CanonicalURL       string
	AssetStamp         string
	CSRFToken          string
	Version            string
	StatusKey          string
	BookmarkStateJSON  string
	ManagedBookmarks   []BookmarkEntry
	BookmarkFileLoaded bool
}

// BookmarkEntry is one normalized item in the no-JavaScript bookmark file editor.
type BookmarkEntry struct {
	Name     string
	Section  string
	Platform string
	Key      string
	Path     string
	Tags     string
}

// PreferencesSyncData holds the stateless preference export and import form.
type PreferencesSyncData struct {
	Lang          string
	ConsentNotice bool
	Title         string
	SEO           SEOData
	Theme         string
	CanonicalURL  string
	AssetStamp    string
	CSRFToken     string
	Version       string
	URL           string
	Code          string
}

// OwnerTokensData renders masked owner credentials and one-request reveals.
type OwnerTokensData struct {
	Lang                string
	ConsentNotice       bool
	Title               string
	SEO                 SEOData
	Theme               string
	CanonicalURL        string
	AssetStamp          string
	CSRFToken           string
	Version             string
	HasOwner            bool
	ResourceLabelPlural string
	Primary             OwnerTokenItem
	Linked              []OwnerTokenItem
	RevealValue         string
	NoticeKey           string
	NoticeText          string
}

// OwnerTokenItem contains only display-safe token metadata.
type OwnerTokenItem struct {
	ID        string
	Name      string
	Kind      string
	Scope     string
	Masked    string
	CreatedAt string
	LastUsed  string
	ExpiresAt string
	Status    string
	Revealed  string
	Last4     string
}

// HealthData holds data for health page.
type HealthData struct {
	Lang                       string
	CSRFToken                  string
	ConsentNotice              bool
	Theme                      string
	CanonicalURL               string
	AssetStamp                 string
	Title                      string
	TimestampText              string
	UptimeText                 string
	MaintenanceSinceText       string
	MaintenanceNextAttemptText string
	SEO                        SEOData
	Health                     model.HealthResponse
	Version                    string
}

// SEOData is the fully resolved, escaped-template-ready metadata for one page.
type SEOData struct {
	Request                       *http.Request
	APIVersion                    string
	Announcements                 []AnnouncementBanner
	ToastPosition                 string
	ToastDuration                 int
	ToastWarningDuration          int
	RuntimeCSS                    bool
	BrandTitle                    string
	RepositoryURL                 string
	DocsURL                       string
	OnionAddress                  string
	I2PAddress                    string
	LastUpdated                   string
	ConsentBanner                 bool
	ConsentMessage                string
	ConsentPolicyURL              string
	ConsentPolicyText             string
	ConsentDecline                string
	ConsentAccept                 string
	ConsentManage                 string
	ConsentShowManage             bool
	ConsentCSRFToken              string
	ConsentEssentialDescription   string
	ConsentPreferencesOffered     bool
	ConsentPreferences            bool
	ConsentPreferencesDescription string
	ConsentAnalyticsOffered       bool
	ConsentAnalytics              bool
	ConsentAnalyticsDescription   string
	DataSold                      bool
	HeaderHTML                    htmltemplate.HTML
	FooterHTML                    htmltemplate.HTML
	LogoURL                       string
	LogoSrcSet                    string
	FaviconURL                    string
	PageTitle                     string
	TitleSeparator                string
	Tagline                       string
	Description                   string
	Keywords                      string
	Author                        string
	Robots                        string
	CanonicalURL                  string
	CurrentURL                    string
	OGImage                       string
	OGType                        string
	OGSiteName                    string
	TwitterCard                   string
	TwitterHandle                 string
	TwitterCreator                string
	OpenGraphEnabled              bool
	TwitterEnabled                bool
	MetaTags                      map[string]string
	VerificationTags              []SEOVerificationTag
	JSONLD                        htmltemplate.JS
	NoIndex                       bool
}

type AnnouncementBanner struct {
	ID          string
	Type        string
	Title       string
	Message     string
	Role        string
	Icon        string
	Dismissible bool
	ShowDismiss bool
	CSRFToken   string
	ReturnTo    string
}

// SEOVerificationTag describes a validated search-provider verification element.
type SEOVerificationTag struct {
	Name     string
	Property string
	Content  string
}

// NewSEOData resolves default values shared by HTML views.
func NewSEOData(title, path string, brand config.BrandingConfig, seo config.SEOConfig, canonical string, noindex bool, lang, defaultLanguage string, availableLanguages []string) SEOData {
	tagline := brand.Tagline.Resolve("tagline", lang, defaultLanguage, availableLanguages)
	description := brand.Description.Resolve("description", lang, defaultLanguage, availableLanguages)
	if description == "" {
		description = tagline
	}
	if description == "" {
		description = i18n.Translate(lang, "homepage.description")
	}
	siteName := seo.OpenGraph.SiteName
	if siteName == "" {
		siteName = brand.Title
	}
	if siteName == "" {
		siteName = config.ProjectName
	}
	canonicalURL := canonical
	if seo.Canonical != "" {
		canonicalURL = strings.TrimRight(seo.Canonical, "/") + path
	}
	keywords := strings.Join(seo.Keywords, ", ")
	brandTitle := brand.Title
	if brandTitle == "" {
		brandTitle = config.ProjectName
	}
	data := SEOData{ToastPosition: "top-right", ToastDuration: 3, ToastWarningDuration: 5, BrandTitle: brandTitle, LogoURL: brandAssetURL(brand.Logo, "/branding/logo", "/branding/logo"), FaviconURL: brandAssetURL(brand.Favicon, "/branding/favicon", "/static/favicon.svg"), PageTitle: title, TitleSeparator: seo.TitleSeparator, Tagline: tagline, Description: description, Keywords: keywords, Author: seo.Author, Robots: "noindex,nofollow", CanonicalURL: canonicalURL, CurrentURL: canonicalURL, OGImage: seo.OGImage, OGType: seo.OpenGraph.Type, OGSiteName: siteName, TwitterCard: seo.Twitter.Card, TwitterHandle: seo.TwitterHandle, TwitterCreator: seo.Twitter.Creator, OpenGraphEnabled: seo.OpenGraph.Enabled, TwitterEnabled: seo.Twitter.Enabled, MetaTags: seo.MetaTags, NoIndex: noindex || seo.NoIndex}
	if data.OGType == "" {
		data.OGType = "website"
	}
	if data.TwitterCard == "" {
		data.TwitterCard = "summary_large_image"
	}
	if data.NoIndex {
		data.Robots = "noindex,nofollow"
	} else {
		data.Robots = "index,follow"
	}
	encoded, _ := json.Marshal(map[string]string{"@context": "https://schema.org", "@type": "WebSite", "name": siteName, "description": description, "url": data.CurrentURL})
	data.JSONLD = htmltemplate.JS(encoded)
	verification := seo.Verification
	for _, entry := range []struct{ name, content string }{
		{"google-site-verification", verification.Google},
		{"msvalidate.01", verification.Bing},
		{"yandex-verification", verification.Yandex},
		{"baidu-site-verification", verification.Baidu},
		{"p:domain_verify", verification.Pinterest},
	} {
		if entry.content != "" {
			data.VerificationTags = append(data.VerificationTags, SEOVerificationTag{Name: entry.name, Content: entry.content})
		}
	}
	if verification.Facebook != "" {
		data.VerificationTags = append(data.VerificationTags, SEOVerificationTag{Property: "fb:domain_verification", Content: verification.Facebook})
	}
	for _, custom := range verification.Custom {
		data.VerificationTags = append(data.VerificationTags, SEOVerificationTag{Name: custom.Name, Property: custom.Property, Content: custom.Content})
	}
	return data
}

func brandAssetURL(value, localPath, defaultPath string) string {
	if value == "" {
		return defaultPath
	}
	if strings.HasPrefix(value, "data:") {
		return value
	}
	return localPath
}
