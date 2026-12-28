package model

import "encoding/json"

// APIEmptyRequest describes a request with no path, query, or body fields.
type APIEmptyRequest struct{}

// APIBrowserReportRequest identifies the browser report destination.
type APIBrowserReportRequest struct {
	Name string `json:"name" path:"name"`
}

// APIEmptyResponse documents a successful response with no body.
type APIEmptyResponse struct{}

// APINameRequest is a request addressed by a manual page name.
type APINameRequest struct {
	Name string `json:"name" path:"name"`
}

// APISectionNameRequest identifies a page by section and name.
type APISectionNameRequest struct {
	Section string `json:"section" path:"section"`
	Name    string `json:"name" path:"name"`
}

// APIPlatformSectionNameRequest identifies a page by platform, section, and name.
type APIPlatformSectionNameRequest struct {
	Platform string `json:"os" path:"os"`
	Section  string `json:"section" path:"section"`
	Name     string `json:"name" path:"name"`
}

// APITranslationRequest identifies an exact stored translation.
type APITranslationRequest struct {
	Language string `json:"lang" path:"lang"`
	Platform string `json:"os" path:"os"`
	Section  string `json:"section" path:"section"`
	Name     string `json:"name" path:"name"`
}

// APISearchRequest describes the supported search filters.
type APISearchRequest struct {
	Query    string `json:"q" query:"q"`
	Section  string `json:"section,omitempty" query:"section"`
	Platform string `json:"platform,omitempty" query:"platform"`
	Page     int    `json:"page,omitempty" query:"page"`
	Limit    int    `json:"limit,omitempty" query:"limit"`
}

// APIBrowseRequest describes the catalog-wide browse page number.
type APIBrowseRequest struct {
	Page int `json:"page,omitempty" query:"page"`
}

// APIBrowseSectionRequest describes a section-filtered browse request.
type APIBrowseSectionRequest struct {
	Section string `json:"section" path:"section"`
	Page    int    `json:"page,omitempty" query:"page"`
}

// APIBrowseOSRequest describes a platform-filtered browse request.
type APIBrowseOSRequest struct {
	OS   string `json:"os" path:"os"`
	Page int    `json:"page,omitempty" query:"page"`
}

// APIBrowseResponse contains the data rendered by a browse page.
type APIBrowseResponse struct {
	Section   string           `json:"section,omitempty"`
	Platform  string           `json:"platform,omitempty"`
	Pages     []ManPageSummary `json:"pages"`
	Total     int              `json:"total"`
	Page      int              `json:"page"`
	Limit     int              `json:"limit"`
	HasMore   bool             `json:"has_more"`
	Sections  []Section        `json:"sections"`
	Platforms []Platform       `json:"platforms"`
}

// APIAproposRequest describes a manual-page description search.
type APIAproposRequest struct {
	Query string `json:"q" query:"q"`
}

// APIAutocompleteRequest describes an autocomplete lookup.
type APIAutocompleteRequest struct {
	Query string `json:"q" query:"q"`
}

// APISuggestRequest describes a related-page lookup.
type APISuggestRequest struct {
	Query string `json:"q" query:"q"`
}

// APICompareRequest identifies a page and an optional section comparison filter.
type APICompareRequest struct {
	Name    string `json:"name" path:"name"`
	Section string `json:"section,omitempty" query:"section"`
}

// APICompareSectionRequest identifies a page by section and name.
type APICompareSectionRequest struct {
	Section string `json:"section" path:"section"`
	Name    string `json:"name" path:"name"`
}

// APIPreferenceSyncImportRequest imports a preference URL or short code.
type APIPreferenceSyncImportRequest struct {
	Code        string            `json:"code,omitempty" query:"code"`
	Theme       string            `json:"theme,omitempty" query:"theme"`
	Lang        string            `json:"lang,omitempty" query:"lang"`
	Preferences map[string]string `json:"-"`
}

// APIContactFormRequest selects the public form mode and optional report token.
type APIContactFormRequest struct {
	Type       string `json:"type,omitempty" query:"type"`
	SecurityID string `json:"security_id,omitempty" query:"security_id"`
}

// APITLDRRequest describes a quick-summary lookup.
type APITLDRRequest struct {
	Name    string `json:"name" path:"name"`
	Section string `json:"section,omitempty" query:"section"`
}

// APIGraphQLGetRequest describes query-string GraphQL input.
type APIGraphQLGetRequest struct {
	Query         string `json:"query" query:"query"`
	Variables     string `json:"variables,omitempty" query:"variables"`
	OperationName string `json:"operationName,omitempty" query:"operationName"`
}

// APIGraphQLPostRequest describes a JSON GraphQL request.
type APIGraphQLPostRequest struct {
	Query         string         `json:"query"`
	Variables     map[string]any `json:"variables,omitempty"`
	OperationName string         `json:"operationName,omitempty"`
}

// APIPreferenceRequest carries visitor-controlled preference values.
type APIPreferenceRequest struct {
	Theme string            `json:"theme,omitempty"`
	Lang  string            `json:"lang,omitempty"`
	Prefs map[string]string `json:"-"`
}

// APITokenCreateRequest defines the supported linked-token fields.
type APITokenCreateRequest struct {
	Name      string `json:"name"`
	Scope     string `json:"scope,omitempty"`
	Expires   string `json:"expires,omitempty"`
	ExpiresOn string `json:"expires_on,omitempty"`
}

// APITokenUpdateRequest defines mutable linked-token metadata.
type APITokenUpdateRequest struct {
	ID        string `json:"-" path:"id"`
	Name      string `json:"name,omitempty"`
	Expires   string `json:"expires,omitempty"`
	ExpiresOn string `json:"expires_on,omitempty"`
}

// APITokenIDRequest identifies an owner token.
type APITokenIDRequest struct {
	ID string `json:"id" path:"id"`
}

// APIContactRequest describes public abuse, DMCA, privacy, and security reports.
type APIContactRequest struct {
	Name                 string `json:"name"`
	Email                string `json:"email"`
	Type                 string `json:"type,omitempty"`
	Subject              string `json:"subject,omitempty"`
	Message              string `json:"message,omitempty"`
	Website              string `json:"website,omitempty"`
	CSRFToken            string `json:"-"`
	ReportedURL          string `json:"reported_url,omitempty"`
	ComponentOther       string `json:"component_other,omitempty"`
	Reason               string `json:"reason,omitempty"`
	CopyrightedWork      string `json:"copyrighted_work,omitempty"`
	GoodFaith            bool   `json:"good_faith,omitempty"`
	Accuracy             bool   `json:"accuracy,omitempty"`
	Signature            string `json:"signature,omitempty"`
	RequestKind          string `json:"request_kind,omitempty"`
	SecurityID           string `json:"security_id,omitempty"`
	ResearcherGPG        string `json:"researcher_gpg,omitempty"`
	Component            string `json:"component,omitempty"`
	Severity             string `json:"severity,omitempty"`
	Summary              string `json:"summary,omitempty"`
	StepsToReproduce     string `json:"steps_to_reproduce,omitempty"`
	Impact               string `json:"impact,omitempty"`
	SuggestedFix         string `json:"suggested_fix,omitempty"`
	CreditPreference     string `json:"credit_preference,omitempty"`
	CreditHandle         string `json:"credit_handle,omitempty"`
	CVERequested         bool   `json:"cve_requested,omitempty"`
	DisclosureDays       int    `json:"disclosure_days,omitempty"`
	CoordinatedAgreement bool   `json:"coordinated_agreement,omitempty"`
	Confirmed            bool   `json:"confirmed,omitempty"`
	FormToken            string `json:"form_token,omitempty"`
	ReviewToken          string `json:"review_token,omitempty"`
	CaptchaID            string `json:"captcha_id,omitempty"`
	CaptchaResponse      string `json:"captcha_response,omitempty"`
	CaptchaAnswer        string `json:"captcha_answer,omitempty"`
	Step                 string `json:"step,omitempty"`
}

// HomepageData is the shared, localized content model rendered by the home page.
type HomepageData struct {
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Actions     []HomepageAction  `json:"actions"`
	Sections    []HomepageSection `json:"sections"`
}

type HomepageAction struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	URL     string `json:"url"`
	Primary bool   `json:"primary"`
}

// HomepageSection groups stable, project-defined homepage links.
type HomepageSection struct {
	ID          string         `json:"id"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Items       []HomepageItem `json:"items,omitempty"`
	Component   string         `json:"component,omitempty"`
}

// HomepageItem is a validated local or HTTPS homepage link.
type HomepageItem struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	URL         string `json:"url"`
	Description string `json:"description"`
}

// APIHomepageResponse wraps the localized homepage data contract.
type APIHomepageResponse struct {
	OK   bool         `json:"ok"`
	Data HomepageData `json:"data"`
}

type APIAutodiscoverResponse struct {
	OK   bool                `json:"ok"`
	Data APIAutodiscoverData `json:"data"`
}

type APIAutodiscoverData struct {
	Name          string                          `json:"name"`
	Version       string                          `json:"version"`
	API           APIServiceVersion               `json:"api"`
	URLs          []string                        `json:"urls"`
	CLIVersions   map[string]CLIReleaseDescriptor `json:"cli_versions"`
	CLIMinVersion string                          `json:"cli_min_version,omitempty"`
	Onion         string                          `json:"onion,omitempty"`
	I2P           string                          `json:"i2p,omitempty"`
}

type APIServiceVersion struct {
	CurrentVersion string `json:"current_version"`
}

type CLIReleaseDescriptor struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type APIClientBinaryRequest struct {
	Filename string `json:"filename"`
}

type APIClientBinaryResponse struct{}

// APIErrorResponse is the standard structured API failure response.
type APIErrorResponse struct {
	OK      bool           `json:"ok"`
	Error   string         `json:"error"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

// APISuggestionsResponse contains matching page-name suggestions.
type APISuggestionsResponse struct {
	Suggestions []ManPageSummary `json:"suggestions"`
}

// APIAproposResponse contains the query and matching page descriptions.
type APIAproposResponse struct {
	Query   string           `json:"query"`
	Results []ManPageSummary `json:"results"`
}

// APIExportFormatsResponse lists the supported export representations.
type APIExportFormatsResponse struct {
	Formats []APIExportFormat `json:"formats"`
}

// APIExportFormat describes one export representation.
type APIExportFormat struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Extension   string `json:"extension"`
	ContentType string `json:"content_type"`
}

// APIServerPageResponse contains public server-page content mirrored as JSON.
type APIServerPageResponse struct {
	OK   bool              `json:"ok"`
	Data APIServerPageData `json:"data"`
}

// APIBookmarksResponse describes the browser-local bookmark manager page.
type APIBookmarksResponse struct {
	OK   bool             `json:"ok"`
	Data APIBookmarksData `json:"data"`
}

// APIBookmarksData describes browser-local bookmark storage and import.
type APIBookmarksData struct {
	Title            string `json:"title"`
	Lead             string `json:"lead"`
	Storage          string `json:"storage"`
	ImportPath       string `json:"import_path"`
	ManagePath       string `json:"manage_path"`
	MaxTransferBytes int    `json:"max_transfer_bytes"`
}

// APIBookmarkImportRequest carries one browser-owned bookmark document.
type APIBookmarkImportRequest struct {
	Bookmarks json.RawMessage `json:"bookmarks"`
}

// APIBookmarkManageRequest carries one browser-owned working copy and action.
type APIBookmarkManageRequest struct {
	Action    string          `json:"action"`
	Bookmarks json.RawMessage `json:"bookmarks"`
	Key       string          `json:"key,omitempty"`
	Name      string          `json:"name,omitempty"`
	Section   string          `json:"section,omitempty"`
	Platform  string          `json:"platform,omitempty"`
}

// APIBookmarkTransferResponse returns a normalized browser-owned working copy.
type APIBookmarkTransferResponse struct {
	OK   bool                    `json:"ok"`
	Data APIBookmarkTransferData `json:"data"`
}

// APIBookmarkTransferData contains the action result without server persistence.
type APIBookmarkTransferData struct {
	Action    string        `json:"action"`
	Bookmarks []APIBookmark `json:"bookmarks"`
}

// APIBookmark is a normalized browser bookmark.
type APIBookmark struct {
	Name     string   `json:"name"`
	Section  string   `json:"section"`
	Platform string   `json:"platform"`
	Added    string   `json:"added"`
	Tags     []string `json:"tags,omitempty"`
}

// APIServerPageData contains the page-specific public content fields.
type APIServerPageData struct {
	Title    string                 `json:"title"`
	Heading  string                 `json:"heading"`
	Intro    string                 `json:"intro"`
	Sections []APIServerPageSection `json:"sections"`
	Content  string                 `json:"content"`
	Format   string                 `json:"format"`
	Version  string                 `json:"version"`
	Pages    []APIServerHubPage     `json:"pages,omitempty"`
	Policy   string                 `json:"policy,omitempty"`
}

// APIServerPageSection describes a heading, body, and related links.
type APIServerPageSection struct {
	Heading string              `json:"heading"`
	Body    string              `json:"body"`
	Links   []APIServerPageLink `json:"links,omitempty"`
}

// APIServerPageLink is a public link included in a server page.
type APIServerPageLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// APIServerHubPage describes a public information page listed in a help hub.
type APIServerHubPage struct {
	Path        string `json:"path"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Order       int    `json:"order"`
}

// APIContactField describes one contact form field and its constraints.
type APIContactField struct {
	Name          string                       `json:"name"`
	Label         string                       `json:"label"`
	Type          string                       `json:"type"`
	Required      bool                         `json:"required"`
	MaxLength     *int                         `json:"max_length"`
	MaxLengthWhen *[]APIContactLengthCondition `json:"max_length_when"`
	Options       []string                     `json:"options,omitempty"`
	Placeholder   string                       `json:"placeholder,omitempty"`
	RequiredWhen  *APIContactCondition         `json:"required_when"`
}

// APIContactLengthCondition describes a conditional field length limit.
type APIContactLengthCondition struct {
	Prefix    string `json:"prefix"`
	MaxLength int    `json:"max_length"`
}

// APISecurityThanksResponse contains published researcher acknowledgments.
type APISecurityThanksResponse struct {
	OK   bool `json:"ok"`
	Data struct {
		Entries []APISecurityThanksEntry `json:"entries"`
	} `json:"data"`
}

// APISecurityThanksEntry is one disclosed researcher acknowledgment.
type APISecurityThanksEntry struct {
	Credit   string `json:"credit"`
	Severity string `json:"severity"`
	Date     string `json:"date"`
}

// APIContactCondition expresses a conditional contact field requirement.
type APIContactCondition struct {
	Field  string   `json:"field"`
	Equals string   `json:"equals,omitempty"`
	In     []string `json:"in,omitempty"`
}

// APIContactFormResponse contains a dynamic public report form descriptor.
type APIContactFormResponse struct {
	OK   bool               `json:"ok"`
	Data APIContactFormData `json:"data"`
}

// APIContactFormData contains fields, challenge, and submission metadata.
type APIContactFormData struct {
	Fields      []APIContactField `json:"fields"`
	Captcha     APICaptcha        `json:"captcha"`
	FormToken   string            `json:"form_token"`
	Types       []string          `json:"types"`
	SecurityID  string            `json:"security_id,omitempty"`
	SecurityURL string            `json:"security_url"`
	AbuseEmail  string            `json:"abuse_email"`
}

// APICaptcha describes the challenge provider and active challenge.
type APICaptcha struct {
	Provider  string `json:"provider"`
	CaptchaID string `json:"captcha_id"`
	Question  string `json:"question"`
}

// APIContactSubmissionResponse describes contact review and submission results.
type APIContactSubmissionResponse struct {
	OK        bool                     `json:"ok"`
	Data      APIContactSubmissionData `json:"data,omitempty"`
	Error     string                   `json:"error,omitempty"`
	Message   string                   `json:"message,omitempty"`
	FormToken string                   `json:"form_token,omitempty"`
	Captcha   APICaptcha               `json:"captcha,omitempty"`
}

// APIContactSubmissionData carries a review token or completed report id.
type APIContactSubmissionData struct {
	Review              APIContactReview `json:"review,omitempty"`
	ReviewToken         string           `json:"review_token,omitempty"`
	ConfirmAfterSeconds int              `json:"confirm_after_seconds,omitempty"`
	TrackingID          string           `json:"tracking_id,omitempty"`
	Message             string           `json:"message,omitempty"`
}

// APIContactReview summarizes the report shown before confirmation.
type APIContactReview struct {
	Type    string `json:"type"`
	Email   string `json:"email"`
	Subject string `json:"subject"`
}

// APISecurityOverviewResponse contains live disclosure channel metadata.
type APISecurityOverviewResponse struct {
	OK   bool                    `json:"ok"`
	Data APISecurityOverviewData `json:"data"`
}

// APISecurityOverviewData describes reporting routes and encryption state.
type APISecurityOverviewData struct {
	Contacts  []APISecurityContact `json:"contacts"`
	Expires   string               `json:"expires"`
	PGP       APIPGPOverview       `json:"pgp"`
	PolicyURL string               `json:"policy_url"`
	ThanksURL string               `json:"thanks_url"`
	ReportURL string               `json:"report_url,omitempty"`
}

// APISecurityContact describes one disclosure channel.
type APISecurityContact struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// APIPGPOverview describes whether a report encryption key is published.
type APIPGPOverview struct {
	Available   bool    `json:"available"`
	Fingerprint *string `json:"fingerprint"`
	URL         *string `json:"url"`
}

// APIPreferencesResponse contains effective browser preferences.
type APIPreferencesResponse struct {
	OK   bool               `json:"ok"`
	Data APIPreferencesData `json:"data"`
}

// APIPreferencesData carries preference values and sync results.
type APIPreferencesData struct {
	Theme           string            `json:"theme"`
	Lang            string            `json:"lang"`
	Prefs           map[string]string `json:"prefs"`
	Applied         []string          `json:"applied,omitempty"`
	Ignored         []string          `json:"ignored,omitempty"`
	ConsentRequired bool              `json:"consent_required,omitempty"`
	URL             string            `json:"url,omitempty"`
	Code            string            `json:"code,omitempty"`
}

// APITokenItem describes a token without exposing its stored secret.
type APITokenItem struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Kind        string  `json:"kind"`
	Scope       string  `json:"scope"`
	TokenMasked string  `json:"token_masked"`
	CreatedAt   string  `json:"created_at"`
	LastUsedAt  *string `json:"last_used_at"`
	ExpiresAt   *string `json:"expires_at"`
	Status      string  `json:"status"`
	OwnerToken  string  `json:"owner_token,omitempty"`
	LinkedToken string  `json:"linked_token,omitempty"`
}

// APIOwnerTokensData lists the owner's primary and linked credentials.
type APIOwnerTokensData struct {
	Primary   APITokenItem   `json:"primary"`
	Linked    []APITokenItem `json:"linked"`
	MaxLinked int            `json:"max_linked"`
}

// APIOwnerTokensResponse is the owner-token inventory response.
type APIOwnerTokensResponse struct {
	OK   bool               `json:"ok"`
	Data APIOwnerTokensData `json:"data"`
}

// APITokenResponse returns token metadata and, only for reveal/create/rotate, its secret.
type APITokenResponse struct {
	OK   bool         `json:"ok"`
	Data APITokenItem `json:"data"`
}

// APINewOwnerTokenResponse returns a newly issued owner credential once.
type APINewOwnerTokenResponse struct {
	OK   bool `json:"ok"`
	Data struct {
		OwnerToken string `json:"owner_token"`
	} `json:"data"`
}

// APIRevokedTokenResponse confirms token revocation.
type APIRevokedTokenResponse struct {
	OK   bool `json:"ok"`
	Data struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	} `json:"data"`
}

// APIGraphQLResponse is the GraphQL data/errors envelope.
type APIGraphQLResponse struct {
	Data   map[string]any    `json:"data,omitempty"`
	Errors []APIGraphQLError `json:"errors,omitempty"`
}

// APIGraphQLError describes a GraphQL execution error.
type APIGraphQLError struct {
	Message string `json:"message"`
}

// APIMCPResponse is the JSON-RPC response envelope.
type APIMCPResponse struct {
	JSONRPC string       `json:"jsonrpc"`
	ID      any          `json:"id"`
	Result  any          `json:"result,omitempty"`
	Error   *APIMCPError `json:"error,omitempty"`
}

// APIMCPRequest describes one stateless JSON-RPC MCP transport request.
type APIMCPRequest struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      any            `json:"id,omitempty"`
	Method  string         `json:"method"`
	Params  map[string]any `json:"params,omitempty"`
	Meta    map[string]any `json:"_meta,omitempty"`
}

// APIMetricsResponse describes the text exposition body of an internal metrics route.
type APIMetricsResponse struct {
	Text string `json:"text"`
}

// APIMCPError describes a JSON-RPC protocol error.
type APIMCPError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// APIAuthCheckResponse reports a credential class without echoing a secret.
type APIAuthCheckResponse struct {
	OK   bool `json:"ok"`
	Data struct {
		Kind string `json:"kind"`
	} `json:"data"`
}

// APIOpenAPIDocument models the public machine-readable API document.
type APIOpenAPIDocument struct {
	OpenAPI    string                        `json:"openapi"`
	Info       APIOpenAPIInfo                `json:"info"`
	Servers    []APIOpenAPIServer            `json:"servers"`
	Paths      map[string]APIOpenAPIPathItem `json:"paths"`
	Tags       []APIOpenAPITag               `json:"tags,omitempty"`
	Components *APIOpenAPIComponents         `json:"components,omitempty"`
}

// APIOpenAPIComponents contains reusable OpenAPI schemas and security schemes.
type APIOpenAPIComponents struct {
	SecuritySchemes map[string]APIOpenAPISecurityScheme `json:"securitySchemes,omitempty"`
}

// APIOpenAPISecurityScheme describes one reusable OpenAPI authentication mechanism.
type APIOpenAPISecurityScheme struct {
	Type   string `json:"type"`
	Scheme string `json:"scheme,omitempty"`
}

// APIOpenAPIPathItem groups the HTTP operations for one OpenAPI path.
type APIOpenAPIPathItem struct {
	Get    *APIOpenAPIOperation `json:"get,omitempty"`
	Post   *APIOpenAPIOperation `json:"post,omitempty"`
	Put    *APIOpenAPIOperation `json:"put,omitempty"`
	Patch  *APIOpenAPIOperation `json:"patch,omitempty"`
	Delete *APIOpenAPIOperation `json:"delete,omitempty"`
}

// APIOpenAPIOperation describes a documented operation and its request/response schemas.
type APIOpenAPIOperation struct {
	OperationID   string                        `json:"operationId,omitempty"`
	Summary       string                        `json:"summary"`
	Description   string                        `json:"description,omitempty"`
	Tags          []string                      `json:"tags,omitempty"`
	Parameters    []APIOpenAPIParameter         `json:"parameters,omitempty"`
	RequestBody   *APIOpenAPIRequestBody        `json:"requestBody,omitempty"`
	Responses     map[string]APIOpenAPIResponse `json:"responses"`
	Security      []map[string][]string         `json:"security,omitempty"`
	Auth          string                        `json:"x-casman-auth,omitempty"`
	Visibility    string                        `json:"x-casman-visibility,omitempty"`
	Listed        bool                          `json:"x-casman-listed"`
	MCPAllowed    bool                          `json:"x-casman-mcp-allowed"`
	OperatorOnly  bool                          `json:"x-casman-operator-only"`
	RequestModel  string                        `json:"x-casman-request-model,omitempty"`
	ResponseModel string                        `json:"x-casman-response-model,omitempty"`
	Primary       string                        `json:"x-casman-primary,omitempty"`
	Message       string                        `json:"x-casman-message,omitempty"`
	PrimaryFields []string                      `json:"x-casman-primary-fields,omitempty"`
}

// APIOpenAPIParameter describes one path, query, or header parameter.
type APIOpenAPIParameter struct {
	Name        string           `json:"name"`
	In          string           `json:"in"`
	Description string           `json:"description,omitempty"`
	Required    bool             `json:"required,omitempty"`
	Schema      APIOpenAPISchema `json:"schema"`
}

// APIOpenAPIRequestBody documents accepted request representations.
type APIOpenAPIRequestBody struct {
	Description string                         `json:"description,omitempty"`
	Required    bool                           `json:"required,omitempty"`
	Content     map[string]APIOpenAPIMediaType `json:"content"`
}

// APIOpenAPIMediaType describes a request content type and schema.
type APIOpenAPIMediaType struct {
	Schema *APIOpenAPISchema `json:"schema,omitempty"`
}

// APIOpenAPIResponse documents one HTTP response.
type APIOpenAPIResponse struct {
	Description string            `json:"description"`
	Schema      *APIOpenAPISchema `json:"schema,omitempty"`
}

// APIOpenAPISchema models the structural schema used by OpenAPI.
type APIOpenAPISchema struct {
	Type                 string                      `json:"type"`
	Format               string                      `json:"format,omitempty"`
	Nullable             bool                        `json:"nullable,omitempty"`
	Items                *APIOpenAPISchema           `json:"items,omitempty"`
	Properties           map[string]APIOpenAPISchema `json:"properties,omitempty"`
	AdditionalProperties *APIOpenAPISchema           `json:"additionalProperties,omitempty"`
	Required             []string                    `json:"required,omitempty"`
}

// APIOpenAPIInfo contains API title, summary, and version.
type APIOpenAPIInfo struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	Version     string `json:"version"`
}

// APIOpenAPIServer describes one API base URL.
type APIOpenAPIServer struct {
	URL         string `json:"url"`
	Description string `json:"description"`
}

// APIOpenAPITag groups related API operations.
type APIOpenAPITag struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}
