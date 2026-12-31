// Package swagger provides OpenAPI/Swagger specification and UI for casman.
// See AI.md for details.
package swagger

//go:generate go run ./internal/openapi-snapshot

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/model"
	servertemplate "github.com/apimgr/casman/src/server/template"
)

//go:embed openapi.json
var openAPISnapshot embed.FS

// Spec holds the OpenAPI specification.
type Spec struct {
	OpenAPI    string              `json:"openapi"`
	Info       Info                `json:"info"`
	Servers    []Server            `json:"servers"`
	Paths      map[string]PathItem `json:"paths"`
	Tags       []Tag               `json:"tags,omitempty"`
	Components Components          `json:"components,omitempty"`
}

// Components holds reusable OpenAPI authentication definitions.
type Components struct {
	SecuritySchemes map[string]SecurityScheme `json:"securitySchemes,omitempty"`
}

// SecurityScheme describes a reusable credential mechanism.
type SecurityScheme struct {
	Type   string `json:"type"`
	Scheme string `json:"scheme,omitempty"`
}

// Info holds API information.
type Info struct {
	Title        string `json:"title"`
	Description  string `json:"description"`
	XDescription string `json:"x-description,omitempty"`
	Version      string `json:"version"`
}

// Server holds server information.
type Server struct {
	URL          string `json:"url"`
	Description  string `json:"description"`
	XDescription string `json:"x-description,omitempty"`
}

// Tag holds tag information.
type Tag struct {
	Name         string `json:"name"`
	Description  string `json:"description"`
	XDescription string `json:"x-description,omitempty"`
}

// PathItem holds path operations.
type PathItem struct {
	Get    *Operation `json:"get,omitempty"`
	Post   *Operation `json:"post,omitempty"`
	Put    *Operation `json:"put,omitempty"`
	Delete *Operation `json:"delete,omitempty"`
	Patch  *Operation `json:"patch,omitempty"`
}

// Operation holds operation details.
type Operation struct {
	OperationID           string                `json:"operationId,omitempty"`
	Summary               string                `json:"summary"`
	Description           string                `json:"description,omitempty"`
	XDescription          string                `json:"x-description,omitempty"`
	RequestModel          string                `json:"x-casman-request-model,omitempty"`
	ResponseModel         string                `json:"x-casman-response-model,omitempty"`
	Primary               string                `json:"x-casman-primary,omitempty"`
	Message               string                `json:"x-casman-message,omitempty"`
	Tags                  []string              `json:"tags,omitempty"`
	Parameters            []Parameter           `json:"parameters,omitempty"`
	RequestBody           *RequestBody          `json:"requestBody,omitempty"`
	Responses             map[string]Response   `json:"responses"`
	Security              []map[string][]string `json:"security,omitempty"`
	Auth                  string                `json:"x-casman-auth,omitempty"`
	GraphQLField          string                `json:"x-casman-graphql-field,omitempty"`
	GraphQLExcludedReason string                `json:"x-casman-graphql-excluded-reason,omitempty"`
	Visibility            string                `json:"x-casman-visibility,omitempty"`
	Listed                bool                  `json:"x-casman-listed"`
	MCPAllowed            bool                  `json:"x-casman-mcp-allowed"`
	OperatorOnly          bool                  `json:"x-casman-operator-only"`
	Binary                string                `json:"x-casman-binary,omitempty"`
	PrimaryFields         []string              `json:"x-casman-primary-fields,omitempty"`
}

// RequestBody describes an OpenAPI JSON request body.
type RequestBody struct {
	Description  string               `json:"description,omitempty"`
	XDescription string               `json:"x-description,omitempty"`
	Required     bool                 `json:"required,omitempty"`
	Content      map[string]MediaType `json:"content"`
}

// MediaType describes the schema for one request content type.
type MediaType struct {
	Schema *Schema `json:"schema,omitempty"`
}

func graphQLRequestBody() *RequestBody {
	return &RequestBody{
		Description: "GraphQL query, optional variables, and optional operation name.",
		Required:    true,
		Content: map[string]MediaType{"application/json": {Schema: &Schema{
			Type: "object",
			Properties: map[string]Schema{
				"query":         {Type: "string"},
				"variables":     {Type: "object"},
				"operationName": {Type: "string"},
			},
			Required: []string{"query"},
		}}},
	}
}

func graphQLQueryParameters() []Parameter {
	return []Parameter{
		{Name: "query", In: "query", Description: "GraphQL query document.", Required: true, Schema: Schema{Type: "string"}},
		{Name: "variables", In: "query", Description: "Optional JSON-encoded GraphQL variables object.", Schema: Schema{Type: "string"}},
		{Name: "operationName", In: "query", Description: "Name of the operation to execute when the document contains multiple operations.", Schema: Schema{Type: "string"}},
	}
}

// MCPTool describes one API operation using its OpenAPI operation metadata.
type MCPTool struct {
	Name         string         `json:"name"`
	Description  string         `json:"description"`
	Summary      string         `json:"-"`
	InputSchema  MCPInputSchema `json:"inputSchema"`
	Annotations  MCPAnnotations `json:"annotations"`
	Method       string         `json:"-"`
	Path         string         `json:"-"`
	OperatorOnly bool           `json:"-"`
}

// ListedEndpoint is the public discovery view of a live API operation.
type ListedEndpoint struct {
	Method          string
	Path            string
	Summary         string
	Auth            string
	RequestDetails  []string
	ResponseDetails []string
	ResponseModel   string
	PrimaryFields   []string
}

// MCPInputSchema is the JSON Schema object exposed for tool arguments.
type MCPInputSchema struct {
	Type                 string                    `json:"type"`
	Properties           map[string]map[string]any `json:"properties,omitempty"`
	PatternProperties    map[string]Schema         `json:"patternProperties,omitempty"`
	Required             []string                  `json:"required,omitempty"`
	AdditionalProperties bool                      `json:"additionalProperties"`
}

// MCPAnnotations communicates the operation's HTTP safety properties.
type MCPAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint,omitempty"`
	IdempotentHint  bool `json:"idempotentHint,omitempty"`
}

// Parameter holds parameter details.
type Parameter struct {
	Name         string `json:"name"`
	In           string `json:"in"`
	Description  string `json:"description,omitempty"`
	XDescription string `json:"x-description,omitempty"`
	Required     bool   `json:"required,omitempty"`
	Schema       Schema `json:"schema"`
}

// Schema holds schema details.
type Schema struct {
	Type                 string            `json:"type"`
	Description          string            `json:"description,omitempty"`
	XDescription         string            `json:"x-description,omitempty"`
	Format               string            `json:"format,omitempty"`
	Default              any               `json:"default,omitempty"`
	MaxLength            int               `json:"maxLength,omitempty"`
	Enum                 []string          `json:"enum,omitempty"`
	Nullable             bool              `json:"nullable,omitempty"`
	Items                *Schema           `json:"items,omitempty"`
	Properties           map[string]Schema `json:"properties,omitempty"`
	PatternProperties    map[string]Schema `json:"patternProperties,omitempty"`
	AdditionalProperties *Schema           `json:"additionalProperties,omitempty"`
	Required             []string          `json:"required,omitempty"`
	RequiredWhen         *ContactCondition `json:"x-casman-required-when,omitempty"`
	OneOf                []Schema          `json:"oneOf,omitempty"`
}

// ContactCondition documents a field that is required for selected report types.
type ContactCondition struct {
	Field  string   `json:"field"`
	Equals string   `json:"equals,omitempty"`
	In     []string `json:"in,omitempty"`
}

// Response holds response details.
type Response struct {
	Description  string               `json:"description"`
	XDescription string               `json:"x-description,omitempty"`
	Schema       *Schema              `json:"schema,omitempty"`
	Content      map[string]MediaType `json:"content,omitempty"`
}

// Handler provides HTTP handlers for Swagger UI and spec.
type Handler struct {
	spec        *Spec
	version     string
	fqdn        string
	apiVersion  string
	registry    *RouteRegistry
	seoResolver func(*http.Request, string) servertemplate.SEOData
}

// SetSEOResolver supplies the server's per-request branding and indexing policy.
func (h *Handler) SetSEOResolver(resolve func(*http.Request, string) servertemplate.SEOData) {
	if h != nil {
		h.seoResolver = resolve
	}
}

// New creates a new Swagger handler.
func New(version, fqdn string) *Handler {
	return NewWithAPIVersion(version, fqdn, "v1")
}

// NewWithAPIVersion creates a Swagger handler for the configured API version.
func NewWithAPIVersion(version, fqdn, apiVersion string) *Handler {
	apiVersion = strings.TrimPrefix(strings.TrimSpace(apiVersion), "/")
	if !isAPIVersionSegment(apiVersion) || strings.Trim(apiVersion[1:], "0") == "" {
		apiVersion = "v1"
	}
	h := &Handler{
		version:    version,
		fqdn:       fqdn,
		apiVersion: apiVersion,
	}
	h.registry = NewRouteRegistry()
	canonicalRoutes := canonicalRouteDefinitions()
	for index := range canonicalRoutes {
		route := &canonicalRoutes[index]
		if apiVersion != "v1" {
			route.Path = strings.Replace(route.Path, "/api/v1", "/api/"+apiVersion, 1)
		}
		route.GraphQLField = deriveGraphQLField(*route)
		deriveRouteSchemas(route)
		if err := h.registry.Add(*route); err != nil {
			panic("invalid canonical API route: " + err.Error())
		}
	}
	h.spec = loadOpenAPISnapshot()
	h.spec.Info.Version = version
	h.spec.Servers = []Server{{URL: fqdn, Description: "Production server"}}
	return h
}

func loadOpenAPISnapshot() *Spec {
	data, err := openAPISnapshot.ReadFile("openapi.json")
	if err != nil {
		panic("embedded OpenAPI snapshot is unavailable: " + err.Error())
	}
	var spec Spec
	if err := json.Unmarshal(data, &spec); err != nil {
		panic("embedded OpenAPI snapshot is invalid: " + err.Error())
	}
	return &spec
}

// EmbeddedOpenAPISnapshot returns the committed base OpenAPI document.
func EmbeddedOpenAPISnapshot() ([]byte, error) {
	return openAPISnapshot.ReadFile("openapi.json")
}

// GenerateOpenAPISnapshot returns the canonical base document built from the
// registered route contracts for candidate comparison.
func GenerateOpenAPISnapshot() ([]byte, error) {
	handler := New("development", "")
	return json.MarshalIndent(handler.generateSpec(), "", "  ")
}

func deriveGraphQLField(route Route) string {
	if route.Method != http.MethodGet || route.Internal || route.Auth != "none" || route.Binary != "" || route.GraphQLExcludedReason != "" {
		return ""
	}
	if route.Path == "/api/healthz" || strings.HasSuffix(route.Path, "/server/healthz") {
		return "health"
	}
	name := route.OperationID
	for _, prefix := range []string{"get", "list", "read", "fetch"} {
		if strings.HasPrefix(name, prefix) && len(name) > len(prefix) {
			name = name[len(prefix):]
			break
		}
	}
	if name == "" {
		return route.OperationID
	}
	return strings.ToLower(name[:1]) + name[1:]
}

// Registry returns the shared contract for mounted API operations.
func (h *Handler) Registry() *RouteRegistry {
	if h == nil {
		return nil
	}
	return h.registry
}

// ReconcileMountedRoutes removes undocumented operations that are not
// registered by the live router before discovery and MCP consume the registry.
func (h *Handler) ReconcileMountedRoutes(mounted []MountedOperation) {
	if h == nil || h.registry == nil {
		return
	}
	active := make(map[string]struct{}, len(mounted))
	for _, route := range mounted {
		method := strings.ToUpper(strings.TrimSpace(route.Method))
		active[method+" "+route.Path] = struct{}{}
	}
	for _, route := range h.registry.Routes() {
		if !mountedRouteIsActive(active, route.Method, route.Path) {
			h.registry.Remove(route.Method, route.Path)
		}
	}
	for _, mountedRoute := range mounted {
		method := strings.ToUpper(strings.TrimSpace(mountedRoute.Method))
		if method != http.MethodGet && method != "" && method != "*" {
			continue
		}
		if auth, ok := metricsRouteAuth(mountedRoute.Path, h.apiVersion); ok {
			_ = h.registry.Add(Route{
				Method: http.MethodGet, Path: mountedRoute.Path,
				Operation: Operation{
					OperationID: "internalMetrics_" + strings.ReplaceAll(strings.Trim(mountedRoute.Path, "/"), "/", "_"),
					Summary:     "Internal metrics endpoint", Auth: auth, Visibility: "internal",
				},
				Internal: true,
				Request:  model.APIEmptyRequest{}, Response: model.APIMetricsResponse{},
			})
		}
	}
}

func mountedRouteIsActive(active map[string]struct{}, method, path string) bool {
	if _, ok := active[strings.ToUpper(method)+" "+path]; ok {
		return true
	}
	for _, wildcard := range []string{"* ", " "} {
		if _, ok := active[wildcard+path]; ok {
			return true
		}
	}
	return false
}

func metricsRouteAuth(path, apiVersion string) (string, bool) {
	paths := map[string]string{
		"/server/metrics": "prometheus", "/server/metrics/prometheus": "prometheus",
		"/server/metrics/grafana": "grafana", "/server/metrics/loki": "loki",
		"/api/" + apiVersion + "/server/metrics":            "prometheus",
		"/api/" + apiVersion + "/server/metrics/prometheus": "prometheus",
		"/api/" + apiVersion + "/server/metrics/grafana":    "grafana",
		"/api/" + apiVersion + "/server/metrics/loki":       "loki",
		"/api/metrics": "prometheus", "/api/metrics/prometheus": "prometheus",
		"/api/metrics/grafana": "grafana", "/api/metrics/loki": "loki",
		"/metrics": "prometheus", "/metrics/prometheus": "prometheus",
		"/metrics/grafana": "grafana", "/metrics/loki": "loki",
	}
	service, ok := paths[path]
	if !ok {
		return "", false
	}
	return "Bearer token (" + service + ")", true
}

func setOperation(item *PathItem, method string, operation *Operation) {
	switch strings.ToUpper(method) {
	case http.MethodGet:
		item.Get = operation
	case http.MethodPost:
		item.Post = operation
	case http.MethodPut:
		item.Put = operation
	case http.MethodPatch:
		item.Patch = operation
	case http.MethodDelete:
		item.Delete = operation
	}
}

// MCPTools returns tools derived from the same OpenAPI operations used by Swagger.
func (h *Handler) MCPTools() []MCPTool {
	var tools []MCPTool
	for _, route := range h.registry.Routes() {
		if route.OperationID == "" || !route.MCPAllowed || !h.isVersionedAPIRoute(route.Path) {
			continue
		}
		tool := MCPTool{Name: route.OperationID, Description: route.Description, Summary: route.Summary, InputSchema: MCPInputSchema{Type: "object", Properties: map[string]map[string]any{}, AdditionalProperties: false}, Method: route.Method, Path: route.Path}
		tool.OperatorOnly = route.OperatorOnly
		if tool.Description == "" {
			tool.Description = route.Summary
		}
		for _, parameter := range routePathAndQueryParameters(route) {
			property := mcpSchemaProperty(parameter.Schema, parameter.Description)
			tool.InputSchema.Properties[parameter.Name] = property
			if parameter.Required {
				tool.InputSchema.Required = append(tool.InputSchema.Required, parameter.Name)
			}
		}
		if route.RequestSchema != nil {
			for name, schema := range route.RequestSchema.Properties {
				tool.InputSchema.Properties[name] = mcpSchemaProperty(schema, "")
			}
			tool.InputSchema.Required = append(tool.InputSchema.Required, route.RequestSchema.Required...)
			if len(route.RequestSchema.PatternProperties) != 0 {
				tool.InputSchema.PatternProperties = route.RequestSchema.PatternProperties
			}
			if route.RequestSchema.AdditionalProperties != nil {
				tool.InputSchema.AdditionalProperties = true
			}
		}
		if len(tool.InputSchema.Properties) == 0 {
			tool.InputSchema.Properties = nil
		}
		tool.Annotations.ReadOnlyHint = route.Method == http.MethodGet
		tool.Annotations.DestructiveHint = route.Method == http.MethodDelete
		tool.Annotations.IdempotentHint = route.Method == http.MethodPut || route.Method == http.MethodDelete
		tools = append(tools, tool)
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	return tools
}

// LocalizeMCPTool returns a copy of one MCP tool with its human-readable
// operation and input-property descriptions resolved for the requested locale.
func LocalizeMCPTool(language string, tool MCPTool) MCPTool {
	language = i18n.NormalizeLanguage(language)
	operationID := tool.Name
	if translated, found := swaggerLookup(language, swaggerOperationKey(operationID, "description")); found {
		tool.Description = translated
	} else if translated, found := swaggerLookup(language, swaggerOperationKey(operationID, "summary")); found {
		tool.Description = translated
	}
	properties := make(map[string]map[string]any, len(tool.InputSchema.Properties))
	for name, property := range tool.InputSchema.Properties {
		properties[name] = localizeMCPProperty(language, operationID, name, property)
	}
	tool.InputSchema.Properties = properties
	return tool
}

func localizeMCPProperty(language, operationID, name string, property map[string]any) map[string]any {
	localized := make(map[string]any, len(property))
	for key, value := range property {
		localized[key] = value
	}
	if description, ok := localized["description"].(string); ok && description != "" {
		specificKey := swaggerOperationKey(operationID, "parameters."+name)
		sharedKey := "swagger.parameters." + name
		if translated, found := swaggerLookup(language, specificKey); found {
			localized["description"] = translated
		} else if translated, found := swaggerLookup(language, sharedKey); found {
			localized["description"] = translated
		} else if translated, found := swaggerLookup(language, "swagger.schema_fields."+name); found {
			localized["description"] = translated
		}
	}
	if nested, ok := localized["properties"].(map[string]any); ok {
		localizedNested := make(map[string]any, len(nested))
		for childName, child := range nested {
			if childProperty, ok := child.(map[string]any); ok {
				localizedNested[childName] = localizeMCPProperty(language, operationID, childName, childProperty)
			} else {
				localizedNested[childName] = child
			}
		}
		localized["properties"] = localizedNested
	}
	return localized
}

func mcpSchemaProperty(schema Schema, description string) map[string]any {
	encoded, _ := json.Marshal(schema)
	property := make(map[string]any)
	_ = json.Unmarshal(encoded, &property)
	if description != "" {
		property["description"] = description
	}
	return property
}

// ListedEndpoints returns live API operations suitable for llms.txt discovery.
func (h *Handler) ListedEndpoints() []ListedEndpoint {
	var endpoints []ListedEndpoint
	for _, route := range h.registry.Routes() {
		if !route.Listed || route.Internal || !h.isAPIRoute(route.Path) {
			continue
		}
		endpoint := ListedEndpoint{Method: route.Method, Path: route.Path, Summary: route.Summary, Auth: discoveryAuthText(route.Auth)}
		endpoint.ResponseModel = route.ResponseModel
		endpoint.PrimaryFields = append([]string(nil), route.PrimaryFields...)
		for _, parameter := range routePathAndQueryParameters(route) {
			detail, err := json.Marshal(struct {
				Description string `json:"description,omitempty"`
				Required    bool   `json:"required"`
				Schema      Schema `json:"schema"`
			}{Description: parameter.Description, Required: parameter.Required, Schema: parameter.Schema})
			if err == nil {
				endpoint.RequestDetails = append(endpoint.RequestDetails, parameter.Name+" ("+parameter.In+"): "+string(detail))
			}
		}
		contentTypes := make([]string, 0, len(route.RequestSchemas))
		for contentType := range route.RequestSchemas {
			contentTypes = append(contentTypes, contentType)
		}
		sort.Strings(contentTypes)
		for _, contentType := range contentTypes {
			detail, err := json.Marshal(struct {
				Required bool    `json:"required"`
				Schema   *Schema `json:"schema"`
			}{Required: route.RequestRequired, Schema: route.RequestSchemas[contentType]})
			if err == nil {
				endpoint.RequestDetails = append(endpoint.RequestDetails, "body ("+contentType+"): "+string(detail))
			}
		}
		for status, description := range route.ResponseDescriptions {
			detail := status + ": " + description
			if responseSchema := route.ResponseSchemas[status]; responseSchema != nil {
				if schema, err := json.Marshal(responseSchema); err == nil {
					detail += " schema=" + string(schema)
				}
			}
			endpoint.ResponseDetails = append(endpoint.ResponseDetails, detail)
		}
		sort.Strings(endpoint.ResponseDetails)
		endpoints = append(endpoints, endpoint)
	}
	sort.Slice(endpoints, func(i, j int) bool {
		if endpoints[i].Path == endpoints[j].Path {
			return endpoints[i].Method < endpoints[j].Method
		}
		return endpoints[i].Path < endpoints[j].Path
	})
	return endpoints
}

func discoveryAuthText(auth string) string {
	switch auth {
	case "none":
		return "none"
	case "owner":
		return "owner Bearer token required"
	case "token":
		return "Bearer token required"
	default:
		return auth
	}
}

// SyncRoutes adds every canonical API route discovered from the live router.
func (h *Handler) SyncRoutes(routes []string) {
	active := make(map[string]struct{})
	for _, route := range routes {
		parts := strings.SplitN(route, " ", 2)
		if len(parts) != 2 || parts[0] == "HEAD" || parts[0] == "OPTIONS" {
			continue
		}
		active[strings.ToUpper(parts[0])+" "+parts[1]] = struct{}{}
	}
	for _, route := range h.registry.Routes() {
		if !mountedRouteIsActive(active, route.Method, route.Path) {
			h.registry.Remove(route.Method, route.Path)
		}
	}
	for _, mounted := range routes {
		parts := strings.SplitN(mounted, " ", 2)
		if len(parts) != 2 {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(parts[0]))
		if method != http.MethodGet && method != "" && method != "*" {
			continue
		}
		if auth, ok := metricsRouteAuth(parts[1], h.apiVersion); ok {
			_ = h.registry.Add(Route{
				Method: http.MethodGet, Path: parts[1], Internal: true,
				Operation: Operation{
					OperationID: "internalMetrics_" + strings.ReplaceAll(strings.Trim(parts[1], "/"), "/", "_"),
					Summary:     "Internal metrics endpoint", Auth: auth, Visibility: "internal",
				},
				Request: model.APIEmptyRequest{}, Response: model.APIMetricsResponse{},
			})
		}
	}
}

func routePathAndQueryParameters(route Route) []Parameter {
	parameters := append([]Parameter(nil), route.Parameters...)
	for name, parameter := range route.PathParams {
		found := false
		for index := range parameters {
			if parameters[index].In == "path" && parameters[index].Name == name {
				parameters[index] = parameter
				found = true
				break
			}
		}
		if !found {
			parameters = append(parameters, parameter)
		}
	}
	sort.Slice(parameters, func(i, j int) bool {
		if parameters[i].In == parameters[j].In {
			return parameters[i].Name < parameters[j].Name
		}
		return parameters[i].In < parameters[j].In
	})
	return parameters
}

func operationRequestSchema(operation *Operation) *Schema {
	if operation == nil || operation.RequestBody == nil {
		return nil
	}
	content, ok := operation.RequestBody.Content["application/json"]
	if !ok || content.Schema == nil {
		return nil
	}
	schema := *content.Schema
	return &schema
}

func operationRequestSchemas(operation *Operation) map[string]*Schema {
	if operation == nil || operation.RequestBody == nil {
		return nil
	}
	schemas := make(map[string]*Schema)
	for mediaType, content := range operation.RequestBody.Content {
		if content.Schema == nil {
			continue
		}
		schema := *content.Schema
		schemas[mediaType] = &schema
	}
	if len(schemas) == 0 {
		return nil
	}
	return schemas
}

func operationResponseSchemas(operation *Operation) map[string]*Schema {
	if operation == nil {
		return nil
	}
	schemas := make(map[string]*Schema)
	for status, response := range operation.Responses {
		if response.Schema == nil {
			continue
		}
		schema := *response.Schema
		schemas[status] = &schema
	}
	if len(schemas) == 0 {
		return nil
	}
	return schemas
}

func operationResponseDescriptions(operation *Operation) map[string]string {
	if operation == nil {
		return nil
	}
	descriptions := make(map[string]string, len(operation.Responses))
	for status, response := range operation.Responses {
		descriptions[status] = response.Description
	}
	return descriptions
}

func deriveRouteSchemas(route *Route) {
	if route == nil {
		return
	}
	if route.Request != nil {
		applyRouteModelParameters(route)
	}
	if route.RequestBody != nil {
		applyRouteRequestSchema(route)
	}
	applyRouteResponseSchema(route)
	if route.Primary != "" && len(route.PrimaryFields) == 0 {
		route.PrimaryFields = []string{route.Primary}
	}
	if route.OperationID == "postServerReportsName" {
		parameter, ok := route.PathParams["name"]
		if ok {
			parameter.Description = "Report destination."
			parameter.Schema.Enum = []string{"csp", "nel", "default", "deprecation", "intervention", "crash", "error"}
			route.PathParams["name"] = parameter
		}
	}
	separateRoutePathParameters(route)
	route.RequestRequired = route.RequestBody != nil && route.RequestBody.Required
	route.RequestSchema = operationRequestSchema(&route.Operation)
	route.RequestSchemas = operationRequestSchemas(&route.Operation)
	route.ResponseSchemas = operationResponseSchemas(&route.Operation)
	route.ResponseDescriptions = operationResponseDescriptions(&route.Operation)
}

func applyRouteResponseSchema(route *Route) {
	if route == nil || route.Response == nil {
		return
	}
	modelType := reflect.TypeOf(route.Response)
	if modelType.Kind() == reflect.Slice {
		modelType = modelType.Elem()
	}
	schema := schemaForType(modelType)
	if route.OperationID == "getServerPreferences" || route.OperationID == "postServerPreferences" || route.OperationID == "getServerPreferencesSync" || route.OperationID == "getServerPreferencesSyncImport" {
		if prefs, ok := schema.Properties["data"]; ok {
			if dataPrefs, ok := prefs.Properties["prefs"]; ok {
				dataPrefs.PatternProperties = preferencePatternProperties()
				prefs.Properties["prefs"] = dataPrefs
				schema.Properties["data"] = prefs
			}
		}
	}
	for status, response := range route.Responses {
		if status == "204" {
			response.Schema = nil
			route.Responses[status] = response
			continue
		}
		if route.Binary != "" {
			contentType := "application/json"
			responseSchema := schemaForType(reflect.TypeOf(model.APIErrorResponse{}))
			if status == "200" {
				contentType = route.Binary
				responseSchema = Schema{Type: "string", Format: "binary"}
			}
			response.Schema = nil
			response.Content = map[string]MediaType{contentType: {Schema: &responseSchema}}
			route.Responses[status] = response
			continue
		}
		responseSchema := schema
		if strings.HasPrefix(status, "4") || strings.HasPrefix(status, "5") {
			responseSchema = schemaForType(reflect.TypeOf(model.APIErrorResponse{}))
			if route.OperationID == "postServerContact" {
				responseSchema = schemaForType(reflect.TypeOf(model.APIContactSubmissionResponse{}))
			}
			if strings.Contains(route.OperationID, "Graphql") {
				responseSchema = schema
			}
		}
		response.Schema = &responseSchema
		route.Responses[status] = response
	}
}

func applyRouteRequestSchema(route *Route) {
	if route == nil || route.RequestBody == nil || route.Request == nil || route.OperationID == "postServerReportsName" {
		return
	}
	schema := schemaForType(reflect.TypeOf(route.Request))
	if route.OperationID == "postServerPreferences" {
		schema.AdditionalProperties = &Schema{Type: "string"}
		schema.PatternProperties = preferencePatternProperties()
	}
	if route.OperationID == "postServerContact" {
		applyContactConditionalSchema(&schema)
	}
	for contentType, content := range route.RequestBody.Content {
		contentSchema := schema
		if route.OperationID == "postServerContact" && contentType == "application/json" {
			contentSchema.Properties = copySchemaProperties(schema.Properties)
			delete(contentSchema.Properties, "website")
		}
		if route.OperationID == "postServerContact" && contentType == "application/x-www-form-urlencoded" {
			contentSchema.Properties = copySchemaProperties(schema.Properties)
			contentSchema.Properties["csrf_token"] = Schema{Type: "string"}
		}
		content.Schema = &contentSchema
		route.RequestBody.Content[contentType] = content
	}
}

func preferencePatternProperties() map[string]Schema {
	return map[string]Schema{"^[a-z][a-z0-9]*_pref_[a-z][a-z0-9_]{0,63}$": {Type: "string", MaxLength: 64}}
}

func applyContactConditionalSchema(schema *Schema) {
	if schema == nil || schema.Properties == nil {
		return
	}
	schema.Required = []string{"name", "email", "form_token"}
	setContactSchema(schema, "type", []string{"abuse", "dmca", "privacy"}, 0)
	setContactSchema(schema, "name", nil, 100)
	setContactSchema(schema, "email", nil, 254)
	setContactSchema(schema, "subject", nil, 200)
	setContactSchema(schema, "message", nil, 5000)
	setContactSchema(schema, "reported_url", nil, 2048)
	setContactSchema(schema, "copyrighted_work", nil, 2000)
	setContactSchema(schema, "signature", nil, 100)
	setContactSchema(schema, "reason", []string{"illegal_content", "terms_violation", "harassment", "malware_phishing", "other"}, 0)
	setContactSchema(schema, "request_kind", []string{"access", "export", "deletion", "correction", "opt_out", "other"}, 0)
	schema.Properties["step"] = Schema{Type: "string", Enum: []string{"submit", "confirm", "edit"}, Default: "submit"}
	conditions := map[string]ContactCondition{
		"reported_url":     {Field: "type", In: []string{"abuse", "dmca"}},
		"reason":           {Field: "type", Equals: "abuse"},
		"copyrighted_work": {Field: "type", Equals: "dmca"},
		"good_faith":       {Field: "type", Equals: "dmca"},
		"accuracy":         {Field: "type", Equals: "dmca"},
		"signature":        {Field: "type", Equals: "dmca"},
		"request_kind":     {Field: "type", Equals: "privacy"},
		"review_token":     {Field: "step", Equals: "confirm"},
		"confirmed":        {Field: "step", Equals: "confirm"},
	}
	for name, condition := range conditions {
		field, ok := schema.Properties[name]
		if ok {
			copy := condition
			field.RequiredWhen = &copy
			schema.Properties[name] = field
		}
	}
	schema.OneOf = contactRequestVariants()
}

func contactRequestVariants() []Schema {
	variants := make([]Schema, 0, 12)
	for _, reportType := range []string{"abuse", "dmca", "privacy", "security"} {
		for _, step := range []string{"submit", "confirm"} {
			required := []string{"name", "email", "form_token", "type", "subject", "message"}
			properties := map[string]Schema{"type": {Type: "string", Enum: []string{reportType}}}
			if step == "confirm" {
				properties["step"] = Schema{Type: "string", Enum: []string{step}}
				required = append(required, "step")
			}
			if reportType == "security" {
				delete(properties, "type")
				delete(properties, "subject")
				delete(properties, "message")
				required = []string{"name", "email", "form_token", "security_id", "component", "severity", "summary", "steps_to_reproduce", "impact", "credit_preference", "coordinated_agreement"}
				properties["security_id"] = Schema{Type: "string"}
				if step == "confirm" {
					required = append(required, "step")
				}
			}
			if step == "confirm" {
				required = append(required, "review_token", "confirmed")
				properties["confirmed"] = Schema{Type: "boolean", Default: true}
			}
			if reportType != "security" {
				switch reportType {
				case "abuse":
					required = append(required, "reported_url", "reason")
				case "dmca":
					required = append(required, "reported_url", "copyrighted_work", "good_faith", "accuracy", "signature")
				case "privacy":
					required = append(required, "request_kind")
				}
			}
			proofs := [][]string{{}}
			if step == "submit" {
				proofs = [][]string{{"captcha_id", "captcha_answer"}, {"captcha_response"}}
			}
			for _, proof := range proofs {
				variantRequired := append([]string(nil), required...)
				variantProperties := copySchemaProperties(properties)
				for _, field := range proof {
					variantRequired = append(variantRequired, field)
					variantProperties[field] = Schema{Type: "string"}
				}
				variants = append(variants, Schema{Type: "object", Properties: variantProperties, Required: variantRequired})
			}
		}
	}
	return variants
}

func setContactSchema(schema *Schema, name string, values []string, maxLength int) {
	field, ok := schema.Properties[name]
	if !ok {
		return
	}
	field.Enum = values
	field.MaxLength = maxLength
	schema.Properties[name] = field
}

func copySchemaProperties(properties map[string]Schema) map[string]Schema {
	copyOfProperties := make(map[string]Schema, len(properties)+1)
	for name, schema := range properties {
		copyOfProperties[name] = schema
	}
	return copyOfProperties
}

func applyRouteModelParameters(route *Route) {
	if route == nil || route.Request == nil {
		return
	}
	requestType := reflect.TypeOf(route.Request)
	for requestType.Kind() == reflect.Pointer {
		requestType = requestType.Elem()
	}
	if requestType.Kind() != reflect.Struct {
		return
	}
	for index := 0; index < requestType.NumField(); index++ {
		field := requestType.Field(index)
		location := field.Tag.Get("path")
		if location != "" {
			location = "path"
		} else if field.Tag.Get("query") != "" {
			location = "query"
		} else {
			continue
		}
		fieldName, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		if fieldName == "" || fieldName == "-" {
			continue
		}
		parameterName := field.Tag.Get(location)
		if parameterName == "" {
			continue
		}
		parameter := Parameter{
			Name: parameterName, In: location, Required: location == "path" || !strings.Contains(options, "omitempty"),
			Description: apiParameterDescription(parameterName), Schema: schemaForType(field.Type),
		}
		if location == "path" {
			if route.PathParams == nil {
				route.PathParams = make(map[string]Parameter)
			}
			route.PathParams[parameter.Name] = parameter
			continue
		}
		found := false
		for index := range route.Parameters {
			if route.Parameters[index].Name == parameter.Name && route.Parameters[index].In == parameter.In {
				route.Parameters[index] = parameter
				found = true
				break
			}
		}
		if !found {
			route.Parameters = append(route.Parameters, parameter)
		}
	}
}

func apiParameterDescription(name string) string {
	descriptions := map[string]string{
		"q": "Search or suggestion text.", "name": "Manual-page name.", "section": "Manual-page section identifier.",
		"os": "Platform identifier.", "lang": "Exact stored language code.", "platform": "Platform identifier filter.",
		"page": "One-based result page number.", "limit": "Maximum number of results to return.", "query": "GraphQL query document.",
		"variables": "JSON-encoded GraphQL variables object.", "operationName": "GraphQL operation to execute.", "type": "Report form type.", "theme": "Browser theme preference to import.",
		"security_id": "Short-lived security-report flow identifier.", "code": "Short preference import code.", "id": "Owner-token identifier.",
	}
	return descriptions[name]
}

func schemaForType(value reflect.Type) Schema {
	return schemaForTypeWithSeen(value, make(map[reflect.Type]bool))
}

func schemaForTypeWithSeen(value reflect.Type, visiting map[reflect.Type]bool) Schema {
	if value == nil {
		return Schema{Type: "object"}
	}
	nullable := false
	for value.Kind() == reflect.Pointer {
		nullable = true
		value = value.Elem()
	}
	var schema Schema
	if value == reflect.TypeOf(time.Time{}) {
		schema = Schema{Type: "string", Format: "date-time"}
	} else {
		if isCompositeSchemaType(value) && visiting[value] {
			return Schema{Type: "object", Nullable: nullable}
		}
		if isCompositeSchemaType(value) {
			visiting[value] = true
			defer delete(visiting, value)
		}
		schema = schemaForKind(value, visiting)
	}
	schema.Nullable = nullable
	return schema
}

func isCompositeSchemaType(value reflect.Type) bool {
	switch value.Kind() {
	case reflect.Struct, reflect.Slice, reflect.Array, reflect.Map:
		return true
	default:
		return false
	}
}

func schemaForKind(value reflect.Type, visiting map[reflect.Type]bool) Schema {
	switch value.Kind() {
	case reflect.Struct:
		properties := make(map[string]Schema)
		var required []string
		for index := 0; index < value.NumField(); index++ {
			field := value.Field(index)
			if !field.IsExported() {
				continue
			}
			name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name == "-" {
				continue
			}
			if name == "" {
				name = field.Name
			}
			properties[name] = schemaForTypeWithSeen(field.Type, visiting)
			if options == "" || !strings.Contains(","+field.Tag.Get("json")+",", ",omitempty,") {
				required = append(required, name)
			}
		}
		return Schema{Type: "object", Properties: properties, Required: required}
	case reflect.Slice, reflect.Array:
		item := schemaForTypeWithSeen(value.Elem(), visiting)
		return Schema{Type: "array", Items: &item}
	case reflect.Map:
		item := schemaForTypeWithSeen(value.Elem(), visiting)
		return Schema{Type: "object", AdditionalProperties: &item}
	case reflect.Bool:
		return Schema{Type: "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return Schema{Type: "integer"}
	case reflect.Float32, reflect.Float64:
		return Schema{Type: "number"}
	case reflect.String:
		return Schema{Type: "string"}
	default:
		return Schema{Type: "object"}
	}
}

func (h *Handler) isVersionedAPIRoute(route string) bool {
	base := "/api/" + h.apiVersion
	return route == base || strings.HasPrefix(route, base+"/")
}

func (h *Handler) isAPIRoute(route string) bool {
	return strings.HasPrefix(route, "/api/") || route == "/mcp"
}

func operations(item PathItem) map[string]*Operation {
	result := map[string]*Operation{}
	for method, operation := range map[string]*Operation{"GET": item.Get, "POST": item.Post, "PUT": item.Put, "PATCH": item.Patch, "DELETE": item.Delete} {
		if operation != nil {
			result[method] = operation
		}
	}
	return result
}

func isAPIVersionSegment(part string) bool {
	if len(part) < 2 || part[0] != 'v' {
		return false
	}
	for _, char := range part[1:] {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

// canonicalRouteDefinitions declares the API route contracts used by all API surfaces.
func canonicalRouteDefinitions() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/api/v1/homepage", Request: model.APIEmptyRequest{}, Response: model.APIHomepageResponse{}, Operation: Operation{OperationID: "getHomepage", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Get localized homepage data", Tags: []string{"Homepage"}, Responses: map[string]Response{"200": {Description: "Localized title, description, actions, and homepage sections"}},
			Description:   "Return the localized, validated homepage title, description, actions, and sections rendered at the web root.",
			Message:       "Homepage data retrieved.",
			Primary:       "data",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "APIHomepageResponse",
			GraphQLField:  "homepage",
			PrimaryFields: []string{"data"},
		}},
		{Method: http.MethodGet, Path: "/api/v1", Request: model.APIEmptyRequest{}, Response: model.APIAutodiscoverResponse{}, Operation: Operation{OperationID: "get", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Discover API service and release information", Tags: []string{"Health"}, Responses: map[string]Response{"200": {Description: "The same discovery envelope as /api/autodiscover"}},
			Description:   "Return the same API discovery envelope as /api/autodiscover.",
			Message:       "API discovery information retrieved.",
			Primary:       "data",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "APIAutodiscoverResponse",
			GraphQLField:  "apiInfo",
			PrimaryFields: []string{"data"},
		}},
		{Method: http.MethodGet, Path: "/api/healthz", Request: model.APIEmptyRequest{}, Response: model.HealthResponse{}, Operation: Operation{OperationID: "getHealthzAlias", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Health check compatibility alias", Tags: []string{"Health"}, Responses: map[string]Response{"200": {Description: "Healthy"}},
			Description:   "Return the same health report from the unversioned API health alias.",
			Message:       "Health status retrieved.",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "HealthResponse",
			GraphQLField:  "health",
		}},
		{Method: http.MethodGet, Path: "/api/autodiscover", Request: model.APIEmptyRequest{}, Response: model.APIAutodiscoverResponse{}, Operation: Operation{
			OperationID: "getAutodiscover", Auth: "none", Visibility: "public", Listed: false, MCPAllowed: false,
			Summary: "Discover server and client release information", Description: "Return public server origins, the configured API version, verified CLI release checksums, and only explicitly exposed overlay addresses.",
			RequestModel: "APIEmptyRequest", ResponseModel: "APIAutodiscoverResponse",
			GraphQLExcludedReason: "Machine-only autodiscovery is not exposed as a GraphQL field.", Tags: []string{"Health"},
			Responses:     map[string]Response{"200": {Description: "Autodiscovery document"}},
			Message:       "Autodiscovery information retrieved.",
			Primary:       "data",
			PrimaryFields: []string{"data"},
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/healthz", Request: model.APIEmptyRequest{}, Response: model.HealthResponse{}, Operation: Operation{
			OperationID: "getServerHealthz", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false,
			Summary: "Health check", Tags: []string{"Health"},
			Responses:     map[string]Response{"200": {Description: "Server and catalog health"}},
			Description:   "Return the same health report from the server-scoped compatibility route.",
			Message:       "Health status retrieved.",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "HealthResponse",
			GraphQLField:  "health",
		}},
		{Method: http.MethodGet, Path: "/api/v1/stats", Request: model.APIEmptyRequest{}, Response: model.Stats{}, Operation: Operation{
			OperationID: "getStats", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false,
			Summary: "Get database statistics",
			Tags:    []string{"Health"},
			Responses: map[string]Response{
				"200": {Description: "Statistics"},
			},
			Description:   "Return catalog totals, platform and section counts, language coverage, and the last update time.",
			Message:       "Catalog statistics retrieved.",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "Stats",
			GraphQLField:  "stats",
		}},
		{Method: http.MethodGet, Path: "/api/v1/browse", Request: model.APIBrowseRequest{}, Response: model.APIBrowseResponse{}, Operation: Operation{
			OperationID: "getBrowse", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false,
			Summary: "Browse manual pages", Description: "Return the first page of the public manual catalog and the available sections and platforms.",
			RequestModel: "APIBrowseRequest", ResponseModel: "APIBrowseResponse", PrimaryFields: []string{"pages", "total", "page", "limit", "has_more", "sections", "platforms"},
			Tags: []string{"Browse"}, Parameters: []Parameter{{Name: "page", In: "query", Description: "Optional one-based result page.", Schema: Schema{Type: "integer"}}},
			Responses:    map[string]Response{"200": {Description: "Manual pages and available browse filters"}},
			Message:      "Catalog browse results retrieved.",
			Primary:      "pages",
			GraphQLField: "browse",
		}},
		{Method: http.MethodGet, Path: "/api/v1/browse/{section}", Request: model.APIBrowseSectionRequest{}, Response: model.APIBrowseResponse{}, Operation: Operation{
			OperationID: "getBrowseSection", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true,
			Summary: "Browse manual pages in a section", Description: "Return a page of catalog entries for the requested manual section.",
			RequestModel: "APIBrowseSectionRequest", ResponseModel: "APIBrowseResponse", Primary: "pages",
			PrimaryFields: []string{"pages", "total", "page", "limit", "has_more", "sections", "platforms"},
			Tags:          []string{"Browse"}, Responses: map[string]Response{"200": {Description: "Manual pages in the requested section"}},
			Message: "Section browse results retrieved.", GraphQLField: "browse",
		}},
		{Method: http.MethodGet, Path: "/api/v1/browse/os/{os}", Request: model.APIBrowseOSRequest{}, Response: model.APIBrowseResponse{}, Operation: Operation{
			OperationID: "getBrowseOS", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true,
			Summary: "Browse manual pages for a platform", Description: "Return a page of catalog entries for the requested operating-system platform.",
			RequestModel: "APIBrowseOSRequest", ResponseModel: "APIBrowseResponse", Primary: "pages",
			PrimaryFields: []string{"pages", "total", "page", "limit", "has_more", "sections", "platforms"},
			Tags:          []string{"Browse"}, Responses: map[string]Response{"200": {Description: "Manual pages for the requested platform"}},
			Message: "Platform browse results retrieved.", GraphQLField: "browse",
		}},
		{Method: http.MethodGet, Path: "/api/v1/sections", Request: model.APIEmptyRequest{}, Response: []model.Section{}, Operation: Operation{
			OperationID: "getSections", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false,
			Summary: "List all sections",
			Tags:    []string{"Browse"},
			Responses: map[string]Response{
				"200": {Description: "List of sections"},
			},
			Description:   "List manual-page sections with their identifiers, descriptions, and catalog counts.",
			Message:       "Manual-page sections retrieved.",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "[]Section",
			GraphQLField:  "sections",
		}},
		{Method: http.MethodGet, Path: "/api/v1/platforms", Request: model.APIEmptyRequest{}, Response: []model.Platform{}, Operation: Operation{
			OperationID: "getPlatforms", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false,
			Summary: "List all platforms",
			Tags:    []string{"Browse"},
			Responses: map[string]Response{
				"200": {Description: "List of platforms"},
			},
			Description:   "List supported manual-page platforms with their identifiers and catalog counts.",
			Message:       "Manual-page platforms retrieved.",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "[]Platform",
			GraphQLField:  "platforms",
		}},
		{Method: http.MethodGet, Path: "/api/v1/languages", Request: model.APIEmptyRequest{}, Response: []model.LanguageCoverage{}, Operation: Operation{OperationID: "getLanguages", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "List languages present in the database", Tags: []string{"Browse"}, Responses: map[string]Response{"200": {Description: "Stored language codes and page counts"}},
			Description:   "List languages for which translated catalog pages are stored.",
			Message:       "Stored languages retrieved.",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "[]LanguageCoverage",
			GraphQLField:  "languages",
		}},
		{Method: http.MethodGet, Path: "/api/v1/popular", Request: model.APIEmptyRequest{}, Response: []model.ManPageSummary{}, Operation: Operation{OperationID: "getPopular", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "List popular man pages", Tags: []string{"Man Pages"}, Responses: map[string]Response{"200": {Description: "Popular pages"}},
			Description:   "Return the most-viewed manual pages in the public catalog.",
			Message:       "Popular manual pages retrieved.",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "[]ManPageSummary",
			GraphQLField:  "popular",
		}},
		{Method: http.MethodGet, Path: "/api/v1/man/{name}", Request: model.APINameRequest{}, Response: model.ManPage{}, Operation: Operation{
			OperationID: "getManName", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true,
			Summary: "Get a manual page by name", Description: "Return the best matching public manual page for the requested name.",
			RequestModel: "APINameRequest", ResponseModel: "ManPage", Primary: "content_text", PrimaryFields: []string{"name", "section", "platform", "content_text"},
			Tags: []string{"Man Pages"}, GraphQLField: "manPage", Message: "Manual page retrieved.",
			Responses: map[string]Response{"200": {Description: "Manual page"}, "404": {Description: "Manual page not found"}},
		}},
		{Method: http.MethodGet, Path: "/api/v1/man/{section}/{name}", Request: model.APISectionNameRequest{}, Response: model.ManPage{}, Operation: Operation{
			OperationID: "getManSectionName", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true,
			Summary: "Get a manual page by section and name", Description: "Return a manual page matching the requested section and name.",
			RequestModel: "APISectionNameRequest", ResponseModel: "ManPage", Primary: "content_text", PrimaryFields: []string{"name", "section", "platform", "content_text"},
			Tags: []string{"Man Pages"}, GraphQLField: "manPage", Message: "Manual page retrieved.",
			Responses: map[string]Response{"200": {Description: "Manual page"}, "404": {Description: "Manual page not found"}},
		}},
		{Method: http.MethodGet, Path: "/api/v1/man/{os}/{section}/{name}", Request: model.APIPlatformSectionNameRequest{}, Response: model.ManPage{}, Operation: Operation{
			OperationID: "getManOsSectionName", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true,
			Summary: "Get a platform manual page", Description: "Return the manual page matching the requested platform, section, and name.",
			RequestModel: "APIPlatformSectionNameRequest", ResponseModel: "ManPage", Primary: "content_text", PrimaryFields: []string{"name", "section", "platform", "content_text"},
			Tags: []string{"Man Pages"}, GraphQLField: "manPage", Message: "Manual page retrieved.",
			Responses: map[string]Response{"200": {Description: "Manual page"}, "404": {Description: "Manual page not found"}},
		}},
		{Method: http.MethodGet, Path: "/api/v1/man/{lang}/{os}/{section}/{name}", Request: model.APITranslationRequest{}, Response: model.ManPage{}, Operation: Operation{
			OperationID: "getManLangOsSectionName", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true,
			Summary: "Get an exact translated manual page", Description: "Return the exact stored translation identified by language, platform, section, and name.",
			RequestModel: "APITranslationRequest", ResponseModel: "ManPage", Primary: "content_text", PrimaryFields: []string{"name", "section", "platform", "language", "content_text"},
			Tags: []string{"Man Pages"}, GraphQLField: "manPage", Message: "Translated manual page retrieved.",
			Responses: map[string]Response{"200": {Description: "Translated manual page"}, "404": {Description: "Translation not found"}},
		}},
		{Method: http.MethodGet, Path: "/api/v1/search", Request: model.APISearchRequest{}, Response: model.SearchResponse{}, Operation: Operation{
			OperationID: "getSearch", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, ResponseModel: "SearchResponse", PrimaryFields: []string{"query", "total", "page", "limit", "results"},
			Summary: "Search man pages",
			Tags:    []string{"Search"},
			Parameters: []Parameter{
				{Name: "q", In: "query", Required: true, Schema: Schema{Type: "string"}, Description: "Search query"},
				{Name: "section", In: "query", Schema: Schema{Type: "string"}, Description: "Filter by section"},
				{Name: "platform", In: "query", Schema: Schema{Type: "string"}, Description: "Filter by platform"},
				{Name: "page", In: "query", Schema: Schema{Type: "integer"}, Description: "Page number"},
			},
			Responses: map[string]Response{
				"200": {Description: "Search results"},
			},
			Description:  "Search manual pages by query and optional section, platform, page, and result limit.",
			Message:      "Search results retrieved.",
			Primary:      "results",
			RequestModel: "APISearchRequest",
			GraphQLField: "search",
		}},
		{Method: http.MethodGet, Path: "/api/v1/apropos", Request: model.APIAproposRequest{}, Response: model.APIAproposResponse{}, Operation: Operation{
			OperationID: "getApropos", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false,
			Summary: "Search man page descriptions",
			Tags:    []string{"Search"},
			Parameters: []Parameter{
				{Name: "q", In: "query", Required: true, Schema: Schema{Type: "string"}},
			},
			Responses: map[string]Response{
				"200": {Description: "Apropos results"},
			},
			Description:   "Search manual-page descriptions using the supplied query.",
			Message:       "Description search results retrieved.",
			RequestModel:  "APIAproposRequest",
			ResponseModel: "APIAproposResponse",
			GraphQLField:  "apropos",
		}},
		{Method: http.MethodGet, Path: "/api/v1/autocomplete", Request: model.APIAutocompleteRequest{}, Response: model.APISuggestionsResponse{}, Operation: Operation{OperationID: "getAutocomplete", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Autocomplete a man page query", Tags: []string{"Search"}, Parameters: []Parameter{{Name: "q", In: "query", Schema: Schema{Type: "string"}}}, Responses: map[string]Response{"200": {Description: "Autocomplete suggestions"}},
			Description:   "Return page-name suggestions matching the supplied partial query.",
			Message:       "Autocomplete suggestions retrieved.",
			RequestModel:  "APIAutocompleteRequest",
			ResponseModel: "APISuggestionsResponse",
			GraphQLField:  "autocomplete",
		}},
		{Method: http.MethodGet, Path: "/api/v1/suggest", Request: model.APISuggestRequest{}, Response: model.APISuggestionsResponse{}, Operation: Operation{OperationID: "getSuggest", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Suggest related man pages", Tags: []string{"Search"}, Parameters: []Parameter{{Name: "q", In: "query", Schema: Schema{Type: "string"}}}, Responses: map[string]Response{"200": {Description: "Related page suggestions"}},
			Description:   "Return page-name suggestions related to the supplied query.",
			Message:       "Related manual-page suggestions retrieved.",
			RequestModel:  "APISuggestRequest",
			ResponseModel: "APISuggestionsResponse",
			GraphQLField:  "suggest",
		}},
		{Method: http.MethodGet, Path: "/api/v1/compare/{name}", Request: model.APICompareRequest{}, Response: model.CompareResult{}, Operation: Operation{
			OperationID: "getCompareName", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true,
			Summary: "Compare a manual page across platforms", Description: "Return the available platform versions of a manual page, optionally limited to one section.",
			RequestModel: "APICompareRequest", ResponseModel: "CompareResult", PrimaryFields: []string{"name", "section", "platforms"},
			Tags: []string{"Compare"}, GraphQLField: "compare", Message: "Manual-page comparison retrieved.",
			Responses: map[string]Response{"200": {Description: "Platform comparison"}, "404": {Description: "Manual page not found"}},
		}},
		{Method: http.MethodGet, Path: "/api/v1/compare/{section}/{name}", Request: model.APICompareSectionRequest{}, Response: model.CompareResult{}, Operation: Operation{
			OperationID: "getCompareSectionName", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true,
			Summary: "Compare a manual page within a section", Description: "Return the available platform versions matching the requested section and name.",
			RequestModel: "APICompareSectionRequest", ResponseModel: "CompareResult", PrimaryFields: []string{"name", "section", "platforms"},
			Tags: []string{"Compare"}, GraphQLField: "compare", Message: "Manual-page comparison retrieved.",
			Responses: map[string]Response{"200": {Description: "Platform comparison"}, "404": {Description: "Manual page not found"}},
		}},
		{Method: http.MethodGet, Path: "/api/v1/whatis/{name}", Request: model.APINameRequest{}, Response: []model.WhatisResult{}, Operation: Operation{
			OperationID: "getWhatisName", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true,
			Summary: "Get one-line manual page descriptions", Description: "Return one-line descriptions for manual pages matching the requested name.",
			RequestModel: "APINameRequest", ResponseModel: "[]WhatisResult", PrimaryFields: []string{"name", "section", "title", "platform"},
			Tags: []string{"Man Pages"}, GraphQLField: "whatis", Message: "Manual-page descriptions retrieved.",
			Responses: map[string]Response{"200": {Description: "Matching manual-page descriptions"}, "404": {Description: "Manual page not found"}},
		}},
		{Method: http.MethodGet, Path: "/api/v1/tldr/{name}", Request: model.APITLDRRequest{}, Response: model.TLDR{}, Operation: Operation{
			OperationID: "getTldrName", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true,
			Summary: "Get a short manual page summary", Description: "Return the stored short summary and examples for the requested manual page.",
			RequestModel: "APITLDRRequest", ResponseModel: "TLDR", Primary: "one_liner", PrimaryFields: []string{"name", "section", "one_liner", "common_examples", "key_options"},
			Tags: []string{"Man Pages"}, GraphQLField: "tldr", Message: "Manual-page summary retrieved.",
			Responses: map[string]Response{"200": {Description: "Short summary and examples"}, "404": {Description: "Manual page not found"}},
		}},
		{Method: http.MethodGet, Path: "/api/v1/cli/binaries/{filename}", Class: "download", Request: model.APIClientBinaryRequest{}, Response: model.APIClientBinaryResponse{}, Operation: Operation{
			OperationID: "getClientBinary", Auth: "none", Visibility: "public", Listed: false, MCPAllowed: false,
			Summary: "Download a verified CLI binary", Description: "Stream an operator-provisioned CLI release binary after validating its filename and published SHA-256 checksum. Bearer authentication is required only when cli.binary_download.require_auth is enabled.",
			RequestModel: "APIClientBinaryRequest", ResponseModel: "APIClientBinaryResponse", Binary: "application/octet-stream",
			Tags: []string{"CLI"}, GraphQLExcludedReason: "Binary download responses cannot be represented by GraphQL.",
			Parameters: []Parameter{{Name: "filename", In: "path", Required: true, Description: "Published CLI binary filename.", Schema: Schema{Type: "string"}}},
			Responses:  map[string]Response{"200": {Description: "Verified CLI binary"}, "404": {Description: "Binary unavailable or checksum invalid"}},
			Message:    "CLI binary download started.",
		}},
		{Method: http.MethodPost, Path: "/api/v1/server/reports/{name}", Request: model.APIBrowserReportRequest{}, Response: model.APIEmptyResponse{}, Operation: Operation{
			OperationID: "postServerReportsName", Auth: "none", Visibility: "machine-only", Listed: false, MCPAllowed: false,
			Summary: "Receive browser security reports", Description: "Accept supported browser reports without reflecting report content. Supported names are csp, nel, default, deprecation, intervention, crash, and error.",
			RequestModel: "APIBrowserReportRequest", ResponseModel: "APIEmptyResponse", GraphQLExcludedReason: "Browser report intake is a machine-only write operation.",
			Tags: []string{"Security"}, Parameters: []Parameter{{Name: "name", In: "path", Required: true, Description: "Report destination.", Schema: Schema{Type: "string", Enum: []string{"csp", "nel", "default", "deprecation", "intervention", "crash", "error"}}}},
			RequestBody: &RequestBody{Required: true, Description: "Browser report payload; content is never echoed.", Content: map[string]MediaType{
				"application/csp-report":   {Schema: &Schema{Type: "object", AdditionalProperties: &Schema{}}},
				"application/reports+json": {Schema: &Schema{Type: "array", Items: &Schema{Type: "object", AdditionalProperties: &Schema{}}}},
				"application/json":         {Schema: &Schema{Type: "object", AdditionalProperties: &Schema{}}},
			}},
			Responses: map[string]Response{"204": {Description: "Report accepted or discarded without a response body"}, "415": {Description: "Unsupported report media type"}, "429": {Description: "Per-IP report rate limit reached"}},
			Message:   "Browser report processed.",
		}},
		{Method: http.MethodGet, Path: "/api/v1/export/formats", Request: model.APIEmptyRequest{}, Response: model.APIExportFormatsResponse{}, Operation: Operation{OperationID: "getExportFormats", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "List available export formats", Tags: []string{"Man Pages"}, Responses: map[string]Response{"200": {Description: "Export formats"}},
			Description:   "List formats supported by the manual-page export subsystem.",
			Message:       "Export formats retrieved.",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "APIExportFormatsResponse",
			GraphQLField:  "exportFormats",
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/swagger", Request: model.APIEmptyRequest{}, Response: model.APIOpenAPIDocument{}, Operation: Operation{OperationID: "getServerSwagger", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Get the OpenAPI document", Tags: []string{"Health"}, Responses: map[string]Response{"200": {Description: "OpenAPI JSON"}},
			Description:           "Return the canonical machine-readable OpenAPI document.",
			Message:               "OpenAPI document retrieved.",
			RequestModel:          "APIEmptyRequest",
			ResponseModel:         "APIOpenAPIDocument",
			GraphQLExcludedReason: "Document",
		}},
		{Method: http.MethodGet, Path: "/api/swagger", Request: model.APIEmptyRequest{}, Response: model.APIOpenAPIDocument{}, Operation: Operation{OperationID: "getSwagger", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Get the OpenAPI document compatibility alias", Tags: []string{"Health"}, Responses: map[string]Response{"200": {Description: "OpenAPI JSON"}},
			Description:           "Return the OpenAPI document from the unversioned compatibility route.",
			Message:               "OpenAPI document retrieved.",
			RequestModel:          "APIEmptyRequest",
			ResponseModel:         "APIOpenAPIDocument",
			GraphQLExcludedReason: "Document",
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/graphql", Request: model.APIGraphQLGetRequest{}, Response: model.APIGraphQLResponse{}, Operation: Operation{OperationID: "getServerGraphql", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Execute a GraphQL query", Tags: []string{"GraphQL"}, Parameters: graphQLQueryParameters(), Responses: map[string]Response{"200": {Description: "GraphQL query result"}, "400": {Description: "Invalid query"}},
			Description:           "Execute a read-only GraphQL query supplied in query parameters.",
			Message:               "GraphQL query executed.",
			RequestModel:          "APIGraphQLGetRequest",
			ResponseModel:         "APIGraphQLResponse",
			GraphQLExcludedReason: "This is a GraphQL transport operation, not a separate GraphQL data field.",
		}},
		{Method: http.MethodPost, Path: "/api/v1/server/graphql", Request: model.APIGraphQLPostRequest{}, Response: model.APIGraphQLResponse{}, Operation: Operation{OperationID: "postServerGraphql", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Execute a GraphQL query", Tags: []string{"GraphQL"}, RequestBody: graphQLRequestBody(), Responses: map[string]Response{"200": {Description: "GraphQL query result"}, "400": {Description: "Invalid query"}},
			Description:           "Execute a read-only GraphQL query supplied in a JSON request body.",
			Message:               "GraphQL query executed.",
			RequestModel:          "APIGraphQLPostRequest",
			ResponseModel:         "APIGraphQLResponse",
			GraphQLExcludedReason: "This is a GraphQL transport operation, not a separate GraphQL data field.",
		}},
		{Method: http.MethodGet, Path: "/api/graphql", Request: model.APIGraphQLGetRequest{}, Response: model.APIGraphQLResponse{}, Operation: Operation{OperationID: "getGraphql", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Execute a GraphQL query compatibility alias", Tags: []string{"GraphQL"}, Parameters: graphQLQueryParameters(), Responses: map[string]Response{"200": {Description: "GraphQL query result"}, "400": {Description: "Invalid query"}},
			Description:           "Execute a read-only GraphQL query through the unversioned query-string compatibility route.",
			Message:               "GraphQL query executed.",
			RequestModel:          "APIGraphQLGetRequest",
			ResponseModel:         "APIGraphQLResponse",
			GraphQLExcludedReason: "This is a GraphQL transport operation, not a separate GraphQL data field.",
		}},
		{Method: http.MethodPost, Path: "/api/graphql", Request: model.APIGraphQLPostRequest{}, Response: model.APIGraphQLResponse{}, Operation: Operation{OperationID: "postGraphql", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Execute a GraphQL query compatibility alias", Tags: []string{"GraphQL"}, RequestBody: graphQLRequestBody(), Responses: map[string]Response{"200": {Description: "GraphQL query result"}, "400": {Description: "Invalid query"}},
			Description:           "Execute a read-only GraphQL query through the unversioned JSON compatibility route.",
			Message:               "GraphQL query executed.",
			RequestModel:          "APIGraphQLPostRequest",
			ResponseModel:         "APIGraphQLResponse",
			GraphQLExcludedReason: "This is a GraphQL transport operation, not a separate GraphQL data field.",
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/security/policy", Request: model.APIEmptyRequest{}, Response: model.APIServerPageResponse{}, Operation: Operation{OperationID: "getServerSecurityPolicy", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Get the public security disclosure policy page data", Tags: []string{"Health"}, Responses: map[string]Response{"200": {Description: "Security disclosure page data and policy text"}},
			Description:   "Return the public coordinated-disclosure policy and reporting instructions.",
			Message:       "Security disclosure policy retrieved.",
			Primary:       "data.content",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "APIServerPageResponse",
			GraphQLField:  "securityPolicy",
			PrimaryFields: []string{"data.content"},
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/about", Request: model.APIEmptyRequest{}, Response: model.APIServerPageResponse{}, Operation: Operation{OperationID: "getServerAbout", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Get the public about page data", Tags: []string{"Server Pages"}, Responses: map[string]Response{"200": {Description: "About page content"}},
			Description:   "Return public project information and configured about-page content.",
			Message:       "About page retrieved.",
			Primary:       "data.content",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "APIServerPageResponse",
			GraphQLField:  "serverAbout",
			PrimaryFields: []string{"data.content"},
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/privacy", Request: model.APIEmptyRequest{}, Response: model.APIServerPageResponse{}, Operation: Operation{OperationID: "getServerPrivacy", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Get the public privacy page data", Tags: []string{"Server Pages"}, Responses: map[string]Response{"200": {Description: "Privacy page content"}},
			Description:   "Return the public privacy notice and configured privacy-page content.",
			Message:       "Privacy page retrieved.",
			Primary:       "data.content",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "APIServerPageResponse",
			GraphQLField:  "serverPrivacy",
			PrimaryFields: []string{"data.content"},
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/contact", Request: model.APIContactFormRequest{}, Response: model.APIContactFormResponse{}, Operation: Operation{OperationID: "getServerContact", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Describe the current public report form", Tags: []string{"Contact"}, Responses: map[string]Response{"200": {Description: "Form fields, CAPTCHA challenge, submission token, and security URL"}},
			Description:           "Return current public report-form field descriptors, anti-spam challenge, submission token, and security-report URL.",
			Message:               "Contact form description retrieved.",
			RequestModel:          "APIContactFormRequest",
			ResponseModel:         "APIContactFormResponse",
			GraphQLExcludedReason: "Stateful: the form read issues one-use challenge and submission values.",
		}},
		{Method: http.MethodPost, Path: "/api/v1/server/contact", Request: model.APIContactRequest{}, Response: model.APIContactSubmissionResponse{}, Operation: Operation{OperationID: "postServerContact", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: false, OperatorOnly: false, Summary: "Submit or confirm a public report", Tags: []string{"Contact"}, Responses: map[string]Response{"200": {Description: "Review token or report tracking identifier"}, "400": {Description: "Invalid report fields or confirmation"}, "429": {Description: "Report submission rate limit reached"}},
			Description:           "Submit or confirm an abuse, DMCA, privacy, or security report.",
			Message:               "Report submission processed.",
			RequestModel:          "APIContactRequest",
			ResponseModel:         "APIContactSubmissionResponse",
			GraphQLExcludedReason: "GraphQL is query-only; this operation is not a public read.",
			RequestBody:           &RequestBody{Required: true, Description: "Review token or report tracking identifier", Content: map[string]MediaType{"application/json": {}, "application/x-www-form-urlencoded": {}, "multipart/form-data": {}}},
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/dpo", Request: model.APIEmptyRequest{}, Response: model.DPOContactResponse{}, Operation: Operation{OperationID: "getServerDpo", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Get the public Data Protection Officer contact", Tags: []string{"Server Pages"}, Responses: map[string]Response{"200": {Description: "DPO name, public email, and request-resolved privacy URL"}},
			Description:   "Return the public Data Protection Officer contact and request-resolved privacy URL.",
			Message:       "DPO contact retrieved.",
			Primary:       "email",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "DPOContactResponse",
			GraphQLField:  "dpo",
			PrimaryFields: []string{"email"},
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/help", Request: model.APIEmptyRequest{}, Response: model.APIServerPageResponse{}, Operation: Operation{OperationID: "getServerHelp", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Get the public help page data", Tags: []string{"Server Pages"}, Responses: map[string]Response{"200": {Description: "Help page content"}},
			Description:   "Return the public help hub content and links to registered help pages.",
			Message:       "Help page retrieved.",
			Primary:       "data.content",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "APIServerPageResponse",
			GraphQLField:  "help",
			PrimaryFields: []string{"data.content"},
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/help/mcp", Request: model.APIEmptyRequest{}, Response: model.APIServerPageResponse{}, Operation: Operation{OperationID: "getServerHelpMcp", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Get the public MCP help page data", Tags: []string{"Server Pages"}, Responses: map[string]Response{"200": {Description: "MCP help page content"}},
			Description:   "Return public MCP transport, credential, and tool-use guidance.",
			Message:       "MCP help page retrieved.",
			Primary:       "data.content",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "APIServerPageResponse",
			GraphQLField:  "mcpHelp",
			PrimaryFields: []string{"data.content"},
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/terms", Request: model.APIEmptyRequest{}, Response: model.APIServerPageResponse{}, Operation: Operation{OperationID: "getServerTerms", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Get the public terms page data", Tags: []string{"Server Pages"}, Responses: map[string]Response{"200": {Description: "Terms page content"}},
			Description:   "Return the public terms of service and configured terms content.",
			Message:       "Terms page retrieved.",
			Primary:       "data.content",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "APIServerPageResponse",
			GraphQLField:  "terms",
			PrimaryFields: []string{"data.content"},
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/security", Request: model.APIEmptyRequest{}, Response: model.APISecurityOverviewResponse{}, Operation: Operation{OperationID: "getServerSecurity", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Get the public security page data", Tags: []string{"Server Pages"}, Responses: map[string]Response{"200": {Description: "Security reporting page content"}},
			Description:   "Return live security-reporting channels, expiry, encryption-key status, and policy links.",
			Message:       "Security reporting information retrieved.",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "APISecurityOverviewResponse",
			GraphQLField:  "securityInfo",
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/security/thanks", Request: model.APIEmptyRequest{}, Response: model.APISecurityThanksResponse{}, Operation: Operation{OperationID: "getServerSecurityThanks", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "List security researcher acknowledgments", Tags: []string{"Server Pages"}, Responses: map[string]Response{"200": {Description: "Published researcher acknowledgments"}},
			Description:   "Return public acknowledgments for security researchers.",
			Message:       "Security acknowledgments retrieved.",
			RequestModel:  "APIEmptyRequest",
			ResponseModel: "APISecurityThanksResponse",
			GraphQLField:  "securityThanks",
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/preferences", Request: model.APIEmptyRequest{}, Response: model.APIPreferencesResponse{}, Operation: Operation{OperationID: "getServerPreferences", Auth: "none", Visibility: "browser-only", Listed: false, MCPAllowed: false, OperatorOnly: false, Summary: "Read guest preferences", Tags: []string{"Preferences"}, Responses: map[string]Response{"200": {Description: "Effective theme, language, and app preferences"}},
			Description:           "Return the effective browser theme, language, and project preferences for this request.",
			Message:               "Preferences retrieved.",
			RequestModel:          "APIEmptyRequest",
			ResponseModel:         "APIPreferencesResponse",
			GraphQLExcludedReason: "Personalized: the effective preferences depend on this browser's cookies.",
		}},
		{Method: http.MethodPost, Path: "/api/v1/server/preferences", Request: model.APIPreferenceRequest{}, Response: model.APIPreferencesResponse{}, Operation: Operation{OperationID: "postServerPreferences", Auth: "none", Visibility: "browser-only", Listed: false, MCPAllowed: false, OperatorOnly: false, Summary: "Update guest preferences", Tags: []string{"Preferences"}, Responses: map[string]Response{"200": {Description: "Updated preferences"}, "400": {Description: "No valid preferences supplied"}},
			Description:           "Validate and apply consent-gated browser preference values.",
			Message:               "Preferences updated.",
			RequestModel:          "APIPreferenceRequest",
			ResponseModel:         "APIPreferencesResponse",
			GraphQLExcludedReason: "Cookie-bound browser preference routes are not GraphQL data; preference sync import is state-changing.",
			RequestBody:           &RequestBody{Required: true, Description: "Updated preferences", Content: map[string]MediaType{"application/json": {}, "application/x-www-form-urlencoded": {}, "multipart/form-data": {}}},
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/preferences/bookmarks", Request: model.APIEmptyRequest{}, Response: model.APIBookmarksResponse{}, Operation: Operation{OperationID: "getServerPreferencesBookmarks", Summary: "Describe browser-local bookmark management", Description: "Return localized bookmark page labels, browser-local storage policy, and import and manage paths without reading saved browser records. Export is returned as a submitted working copy and is not retained.", Auth: "none", Visibility: "browser-only", Listed: false, MCPAllowed: false, OperatorOnly: false, RequestModel: "APIEmptyRequest", ResponseModel: "APIBookmarksResponse", Message: "Browser-local bookmark manager data retrieved", Tags: []string{"Preferences"}, Responses: map[string]Response{"200": {Description: "Bookmark manager labels, browser storage policy, and transfer paths"}},
			GraphQLExcludedReason: "Cookie-bound browser preference routes are not GraphQL data; preference sync import is state-changing.",
		}},
		{Method: http.MethodPost, Path: "/api/v1/server/preferences/bookmarks/import", Request: model.APIBookmarkImportRequest{}, Response: model.APIBookmarkTransferResponse{}, Operation: Operation{OperationID: "postServerPreferencesBookmarksImport", Summary: "Normalize a browser bookmark document", Description: "Validate and normalize only the submitted browser-owned bookmark document. The server does not store bookmark records.", Auth: "none", Visibility: "browser-only", Listed: false, MCPAllowed: false, OperatorOnly: false, RequestModel: "APIBookmarkImportRequest", ResponseModel: "APIBookmarkTransferResponse", Message: "Bookmark document normalized", Tags: []string{"Preferences"}, Responses: map[string]Response{"200": {Description: "Normalized bookmark working copy"}, "400": {Description: "Invalid bookmark document"}, "413": {Description: "Bookmark document exceeds the transfer limit"}},
			GraphQLExcludedReason: "Bookmark transfer routes process browser-owned working copies and are state-changing.",
			RequestBody:           &RequestBody{Required: true, Description: "Browser-owned bookmark document", Content: map[string]MediaType{"application/json": {}}},
		}},
		{Method: http.MethodPost, Path: "/api/v1/server/preferences/bookmarks/manage", Request: model.APIBookmarkManageRequest{}, Response: model.APIBookmarkTransferResponse{}, Operation: Operation{OperationID: "postServerPreferencesBookmarksManage", Summary: "Manage a browser bookmark working copy", Description: "Apply add, remove, clear, upload, or export to only the submitted browser-owned bookmark working copy. The server does not store bookmark records.", Auth: "none", Visibility: "browser-only", Listed: false, MCPAllowed: false, OperatorOnly: false, RequestModel: "APIBookmarkManageRequest", ResponseModel: "APIBookmarkTransferResponse", Message: "Bookmark working copy updated", Tags: []string{"Preferences"}, Responses: map[string]Response{"200": {Description: "Updated bookmark working copy"}, "400": {Description: "Invalid bookmark action or working copy"}, "413": {Description: "Bookmark working copy exceeds the transfer limit"}},
			GraphQLExcludedReason: "Bookmark transfer routes process browser-owned working copies and are state-changing.",
			RequestBody:           &RequestBody{Required: true, Description: "Bookmark action and browser-owned working copy", Content: map[string]MediaType{"application/json": {}}},
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/preferences/sync", Request: model.APIEmptyRequest{}, Response: model.APIPreferencesResponse{}, Operation: Operation{OperationID: "getServerPreferencesSync", Auth: "none", Visibility: "browser-only", Listed: false, MCPAllowed: false, OperatorOnly: false, Summary: "Export guest preferences", Tags: []string{"Preferences"}, Responses: map[string]Response{"200": {Description: "Effective preferences with an import URL and short code"}},
			Description:           "Return exportable preferences with a shareable URL and short code.",
			Message:               "Preference export retrieved.",
			RequestModel:          "APIEmptyRequest",
			ResponseModel:         "APIPreferencesResponse",
			GraphQLExcludedReason: "Cookie-bound browser preference routes are not GraphQL data; preference sync import is state-changing.",
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/preferences/sync/import", Request: model.APIPreferenceSyncImportRequest{}, Response: model.APIPreferencesResponse{}, Operation: Operation{OperationID: "getServerPreferencesSyncImport", Auth: "none", Visibility: "browser-only", Listed: false, MCPAllowed: false, OperatorOnly: false, Summary: "Import guest preferences", Tags: []string{"Preferences"}, Responses: map[string]Response{"200": {Description: "Resulting preferences and applied or ignored parameter names"}},
			Description:           "Import consent-gated browser preferences from a URL or short code.",
			Message:               "Preference import processed.",
			RequestModel:          "APIPreferenceSyncImportRequest",
			ResponseModel:         "APIPreferencesResponse",
			GraphQLExcludedReason: "Cookie-bound browser preference routes are not GraphQL data; preference sync import is state-changing.",
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/preferences/tokens", Request: model.APIEmptyRequest{}, Response: model.APIOwnerTokensResponse{}, Operation: Operation{OperationID: "getServerPreferencesTokens", Auth: "owner", Visibility: "browser-only", Listed: true, MCPAllowed: false, OperatorOnly: false, Summary: "List owner tokens", Tags: []string{"Owner Tokens"}, Security: bearerSecurity(), Responses: map[string]Response{"200": {Description: "Masked primary and linked token metadata"}, "401": {Description: "Primary bearer token required"}, "403": {Description: "Linked tokens cannot manage tokens"}},
			Description:           "List masked primary and linked owner-token metadata; never reveal token values.",
			Message:               "Owner tokens retrieved.",
			RequestModel:          "APIEmptyRequest",
			ResponseModel:         "APIOwnerTokensResponse",
			GraphQLExcludedReason: "This route requires authentication; GraphQL exposes public reads only per AI.md.",
		}},
		{Method: http.MethodPost, Path: "/api/v1/server/preferences/tokens", Request: model.APITokenCreateRequest{}, Response: model.APITokenResponse{}, Operation: Operation{OperationID: "postServerPreferencesTokens", Auth: "owner", Visibility: "browser-only", Listed: true, MCPAllowed: false, OperatorOnly: false, Summary: "Create linked token", Tags: []string{"Owner Tokens"}, Security: bearerSecurity(), Responses: map[string]Response{"201": {Description: "Token metadata and the new linked_token value"}, "400": {Description: "Invalid token request"}, "409": {Description: "Duplicate name or token limit reached"}, "401": {Description: "Primary bearer token required"}, "403": {Description: "Linked tokens cannot manage tokens"}},
			Description:           "Create a linked owner token with the requested name, scope, and expiry.",
			Message:               "Linked token created.",
			RequestModel:          "APITokenCreateRequest",
			ResponseModel:         "APITokenResponse",
			GraphQLExcludedReason: "This route requires authentication; GraphQL exposes public reads only per AI.md.",
			RequestBody:           &RequestBody{Required: true, Description: "Token metadata and the new linked_token value", Content: map[string]MediaType{"application/json": {}, "application/x-www-form-urlencoded": {}, "multipart/form-data": {}}},
		}},
		{Method: http.MethodPost, Path: "/api/v1/server/preferences/tokens/primary", Request: model.APIEmptyRequest{}, Response: model.APINewOwnerTokenResponse{}, Operation: Operation{OperationID: "postServerPreferencesTokensPrimary", Auth: "none", Visibility: "public", Listed: true, MCPAllowed: false, OperatorOnly: false, Summary: "Issue an owner token", Tags: []string{"Owner Tokens"}, Responses: map[string]Response{"201": {Description: "New owner_token value"}, "409": {Description: "A valid owner token is already presented"}},
			Description:           "Issue a primary owner token when no valid owner token is presented.",
			Message:               "Primary owner token issued.",
			Primary:               "data.owner_token",
			RequestModel:          "APIEmptyRequest",
			ResponseModel:         "APINewOwnerTokenResponse",
			GraphQLExcludedReason: "Token issuance is a state-changing operation and is not exposed in GraphQL.",
			PrimaryFields:         []string{"data.owner_token"},
		}},
		{Method: http.MethodDelete, Path: "/api/v1/server/preferences/tokens/primary", Request: model.APIEmptyRequest{}, Response: model.APIRevokedTokenResponse{}, Operation: Operation{OperationID: "deleteServerPreferencesTokensPrimary", Auth: "owner", Visibility: "browser-only", Listed: true, MCPAllowed: false, OperatorOnly: false, Summary: "Revoke primary token and delete owner", Tags: []string{"Owner Tokens"}, Security: bearerSecurity(), Responses: map[string]Response{"200": {Description: "Owner revoked"}, "401": {Description: "Primary bearer token required"}, "403": {Description: "Linked tokens cannot manage tokens"}},
			Description:           "Revoke the primary owner token and delete its owner identity.",
			Message:               "Primary owner token revoked.",
			RequestModel:          "APIEmptyRequest",
			ResponseModel:         "APIRevokedTokenResponse",
			GraphQLExcludedReason: "This route requires authentication; GraphQL exposes public reads only per AI.md.",
		}},
		{Method: http.MethodPost, Path: "/api/v1/server/preferences/tokens/primary/reveal", Request: model.APIEmptyRequest{}, Response: model.APITokenResponse{}, Operation: Operation{OperationID: "postServerPreferencesTokensPrimaryReveal", Auth: "owner", Visibility: "browser-only", Listed: true, MCPAllowed: false, OperatorOnly: false, Summary: "Reveal primary token", Tags: []string{"Owner Tokens"}, Security: bearerSecurity(), Responses: map[string]Response{"200": {Description: "Primary token value and metadata"}, "401": {Description: "Primary bearer token required"}, "403": {Description: "Linked tokens cannot manage tokens"}},
			Description:           "Reveal the primary owner token once in a no-store response.",
			Message:               "Primary owner token revealed.",
			Primary:               "data.owner_token",
			RequestModel:          "APIEmptyRequest",
			ResponseModel:         "APITokenResponse",
			GraphQLExcludedReason: "This route requires authentication; GraphQL exposes public reads only per AI.md.",
			PrimaryFields:         []string{"data.owner_token"},
		}},
		{Method: http.MethodPost, Path: "/api/v1/server/preferences/tokens/primary/rotate", Request: model.APIEmptyRequest{}, Response: model.APITokenResponse{}, Operation: Operation{OperationID: "postServerPreferencesTokensPrimaryRotate", Auth: "owner", Visibility: "browser-only", Listed: true, MCPAllowed: false, OperatorOnly: false, Summary: "Rotate primary token", Tags: []string{"Owner Tokens"}, Security: bearerSecurity(), Responses: map[string]Response{"200": {Description: "Updated token metadata and owner_token value"}, "401": {Description: "Primary bearer token required"}, "403": {Description: "Linked tokens cannot manage tokens"}},
			Description:           "Rotate the primary owner token and invalidate its previous value.",
			Message:               "Primary owner token rotated.",
			Primary:               "data.owner_token",
			RequestModel:          "APIEmptyRequest",
			ResponseModel:         "APITokenResponse",
			GraphQLExcludedReason: "This route requires authentication; GraphQL exposes public reads only per AI.md.",
			PrimaryFields:         []string{"data.owner_token"},
		}},
		{Method: http.MethodPost, Path: "/api/v1/server/preferences/tokens/{id}/reveal", Request: model.APITokenIDRequest{}, Response: model.APITokenResponse{}, Operation: Operation{OperationID: "postServerPreferencesTokensIdReveal", Auth: "owner", Visibility: "browser-only", Listed: true, MCPAllowed: false, OperatorOnly: false, Summary: "Reveal linked token", Tags: []string{"Owner Tokens"}, Security: bearerSecurity(), Parameters: []Parameter{{Name: "id", In: "path", Required: true, Schema: Schema{Type: "string"}}}, Responses: map[string]Response{"200": {Description: "Linked token value and metadata"}, "401": {Description: "Primary bearer token required"}, "403": {Description: "Linked tokens cannot manage tokens"}, "404": {Description: "Linked token not found"}},
			Description:           "Reveal one linked owner token once in a no-store response.",
			Message:               "Linked token revealed.",
			Primary:               "data.linked_token",
			RequestModel:          "APITokenIDRequest",
			ResponseModel:         "APITokenResponse",
			GraphQLExcludedReason: "Token-management routes are not exposed in GraphQL.",
			PrimaryFields:         []string{"data.linked_token"},
		}},
		{Method: http.MethodPost, Path: "/api/v1/server/preferences/tokens/{id}/rotate", Request: model.APITokenIDRequest{}, Response: model.APITokenResponse{}, Operation: Operation{OperationID: "postServerPreferencesTokensIdRotate", Auth: "owner", Visibility: "browser-only", Listed: true, MCPAllowed: false, OperatorOnly: false, Summary: "Rotate linked token", Tags: []string{"Owner Tokens"}, Security: bearerSecurity(), Parameters: []Parameter{{Name: "id", In: "path", Required: true, Schema: Schema{Type: "string"}}}, Responses: map[string]Response{"200": {Description: "Updated linked token value and metadata"}, "401": {Description: "Primary bearer token required"}, "403": {Description: "Linked tokens cannot manage tokens"}, "404": {Description: "Linked token not found"}},
			Description:           "Rotate one linked owner token in place while preserving its name and expiry.",
			Message:               "Linked token rotated.",
			Primary:               "data.linked_token",
			RequestModel:          "APITokenIDRequest",
			ResponseModel:         "APITokenResponse",
			GraphQLExcludedReason: "Token-management routes are not exposed in GraphQL.",
			PrimaryFields:         []string{"data.linked_token"},
		}},
		{Method: http.MethodPatch, Path: "/api/v1/server/preferences/tokens/{id}", Request: model.APITokenUpdateRequest{}, Response: model.APITokenResponse{}, Operation: Operation{OperationID: "patchServerPreferencesTokensId", Auth: "owner", Visibility: "browser-only", Listed: true, MCPAllowed: false, OperatorOnly: false, Summary: "Update linked token", Tags: []string{"Owner Tokens"}, Security: bearerSecurity(), Parameters: []Parameter{{Name: "id", In: "path", Required: true, Description: "Owner-token identifier.", Schema: Schema{Type: "string"}}}, Responses: map[string]Response{"200": {Description: "Updated linked token metadata"}, "400": {Description: "Invalid token update"}, "401": {Description: "Primary bearer token required"}, "403": {Description: "Linked tokens cannot manage tokens"}, "404": {Description: "Linked token not found"}},
			Description:           "Rename one linked owner token or change its expiry.",
			Message:               "Linked token updated.",
			RequestModel:          "APITokenUpdateRequest",
			ResponseModel:         "APITokenResponse",
			GraphQLExcludedReason: "Token-management routes are not exposed in GraphQL.",
			RequestBody:           &RequestBody{Required: true, Description: "Linked token fields to update", Content: map[string]MediaType{"application/json": {}}},
		}},
		{Method: http.MethodDelete, Path: "/api/v1/server/preferences/tokens/{id}", Request: model.APITokenIDRequest{}, Response: model.APIRevokedTokenResponse{}, Operation: Operation{OperationID: "deleteServerPreferencesTokensId", Auth: "owner", Visibility: "browser-only", Listed: true, MCPAllowed: false, OperatorOnly: false, Summary: "Revoke linked token", Tags: []string{"Owner Tokens"}, Security: bearerSecurity(), Parameters: []Parameter{{Name: "id", In: "path", Required: true, Schema: Schema{Type: "string"}}}, Responses: map[string]Response{"200": {Description: "Revoked linked token metadata"}, "401": {Description: "Primary bearer token required"}, "403": {Description: "Linked tokens cannot manage tokens"}, "404": {Description: "Linked token not found"}},
			Description:           "Revoke one linked owner token immediately.",
			Message:               "Linked token revoked.",
			RequestModel:          "APITokenIDRequest",
			ResponseModel:         "APIRevokedTokenResponse",
			GraphQLExcludedReason: "Token-management routes are not exposed in GraphQL.",
		}},
		{Method: http.MethodPost, Path: "/api/v1/server/mcp", Request: model.APIMCPRequest{}, Response: model.APIMCPResponse{}, Operation: Operation{OperationID: "postServerMcp", Auth: "token", Visibility: "machine-only", Listed: true, MCPAllowed: false, OperatorOnly: false, Summary: "MCP Streamable HTTP endpoint", Description: "Stateless JSON-RPC 2.0 endpoint using API Bearer authentication.", Tags: []string{"MCP"}, Security: bearerSecurity(), Parameters: []Parameter{
			{Name: "MCP-Protocol-Version", In: "header", Description: "Required MCP protocol version negotiated by the client.", Required: true, Schema: Schema{Type: "string"}},
			{Name: "Mcp-Method", In: "header", Description: "Must match the JSON-RPC method in the request body.", Required: true, Schema: Schema{Type: "string"}},
			{Name: "Mcp-Name", In: "header", Description: "Must match the requested tool, resource, or prompt name when that method requires one.", Schema: Schema{Type: "string"}},
			{Name: "Origin", In: "header", Description: "Optional browser origin, checked against the configured origin policy.", Schema: Schema{Type: "string"}},
		}, Responses: map[string]Response{"200": {Description: "MCP JSON-RPC response"}, "400": {Description: "Invalid protocol or headers"}, "401": {Description: "Valid Bearer token required"}, "403": {Description: "Origin not allowed"}},
			Message:               "MCP request processed.",
			RequestModel:          "APIMCPRequest",
			ResponseModel:         "APIMCPResponse",
			GraphQLExcludedReason: "This route requires authentication; GraphQL exposes public reads only per AI.md.",
			RequestBody:           &RequestBody{Required: true, Description: "Stateless JSON-RPC 2.0 endpoint using API Bearer authentication.", Content: map[string]MediaType{"application/json": {}}},
		}},
		{Method: http.MethodPost, Path: "/api/mcp", Request: model.APIMCPRequest{}, Response: model.APIMCPResponse{}, Operation: Operation{
			OperationID: "postApiMcpAlias", Auth: "token", Visibility: "machine-only", Listed: false, MCPAllowed: false,
			Summary: "MCP Streamable HTTP compatibility alias", Description: "Direct alias of the versioned MCP endpoint.",
			RequestModel: "APIMCPRequest", ResponseModel: "APIMCPResponse", Tags: []string{"MCP"}, Security: bearerSecurity(),
			Message:               "MCP request processed.",
			GraphQLExcludedReason: "MCP is a machine-only protocol endpoint.",
			Responses:             map[string]Response{"200": {Description: "MCP JSON-RPC response"}, "400": {Description: "Invalid protocol or headers"}, "401": {Description: "Valid Bearer token required"}, "403": {Description: "Origin not allowed"}},
			RequestBody:           &RequestBody{Required: true, Description: "Stateless JSON-RPC 2.0 request.", Content: map[string]MediaType{"application/json": {}}},
		}},
		{Method: http.MethodPost, Path: "/mcp", Request: model.APIMCPRequest{}, Response: model.APIMCPResponse{}, Operation: Operation{
			OperationID: "postMcpAlias", Auth: "token", Visibility: "machine-only", Listed: false, MCPAllowed: false,
			Summary: "MCP Streamable HTTP root alias", Description: "Direct root alias of the versioned MCP endpoint.",
			RequestModel: "APIMCPRequest", ResponseModel: "APIMCPResponse", Tags: []string{"MCP"}, Security: bearerSecurity(),
			Message:               "MCP request processed.",
			GraphQLExcludedReason: "MCP is a machine-only protocol endpoint.",
			Responses:             map[string]Response{"200": {Description: "MCP JSON-RPC response"}, "400": {Description: "Invalid protocol or headers"}, "401": {Description: "Valid Bearer token required"}, "403": {Description: "Origin not allowed"}},
			RequestBody:           &RequestBody{Required: true, Description: "Stateless JSON-RPC 2.0 request.", Content: map[string]MediaType{"application/json": {}}},
		}},
		{Method: http.MethodGet, Path: "/api/v1/server/auth/check", Request: model.APIEmptyRequest{}, Response: model.APIAuthCheckResponse{}, Operation: Operation{OperationID: "getServerAuthCheck", Auth: "token", Visibility: "public", Listed: true, MCPAllowed: true, OperatorOnly: false, Summary: "Validate a Bearer token", Description: "Return the valid token kind without echoing the credential.", Tags: []string{"Authentication"}, Security: bearerSecurity(), Responses: map[string]Response{"200": {Description: "Token kind"}, "401": {Description: "Missing or invalid Bearer token"}},
			Message:               "Bearer credential validated.",
			Primary:               "data.kind",
			RequestModel:          "APIEmptyRequest",
			ResponseModel:         "APIAuthCheckResponse",
			GraphQLExcludedReason: "This route requires authentication; GraphQL exposes public reads only per AI.md.",
			PrimaryFields:         []string{"data.kind"},
		}},
	}
}

// generateSpec builds the OpenAPI document from the canonical route registry.
func (h *Handler) generateSpec() *Spec {
	spec := &Spec{
		OpenAPI: "3.0.0",
		Info: Info{
			Title:       "casman API",
			Description: "Universal Man Page API",
			Version:     h.version,
		},
		Servers: []Server{
			{URL: h.fqdn, Description: "Production server"},
		},
		Tags: []Tag{
			{Name: "Health", Description: "Health check endpoints"},
			{Name: "Homepage", Description: "Localized project homepage content"},
			{Name: "Man Pages", Description: "Man page retrieval"},
			{Name: "Search", Description: "Search functionality"},
			{Name: "Browse", Description: "Browse man pages"},
			{Name: "Compare", Description: "Compare pages across platforms"},
			{Name: "Owner Tokens", Description: "Manage anonymous owner credentials"},
		},
		Components: Components{SecuritySchemes: map[string]SecurityScheme{"BearerAuth": {Type: "http", Scheme: "bearer"}}},
		Paths:      make(map[string]PathItem),
	}
	for _, route := range h.registry.Routes() {
		if route.Internal || !h.isAPIRoute(route.Path) {
			continue
		}
		item := spec.Paths[route.Path]
		setOperation(&item, route.Method, &route.Operation)
		spec.Paths[route.Path] = item
	}
	return spec
}

func bearerSecurity() []map[string][]string {
	return []map[string][]string{{"BearerAuth": {}}}
}

// ServeSpec returns the OpenAPI specification as JSON.
func (h *Handler) ServeSpec(w http.ResponseWriter, r *http.Request) {
	h.ServeSpecAt(w, r, h.fqdn)
}

// ServeSpecAt returns the OpenAPI document with a request-resolved server URL.
func (h *Handler) ServeSpecAt(w http.ResponseWriter, r *http.Request, serverURL string) {
	spec := h.DocumentAtLanguage(serverURL, i18n.LangFromRequest(r))
	body, err := json.MarshalIndent(&spec, "", "  ")
	if err != nil {
		http.Error(w, i18n.Translate(i18n.LangFromRequest(r), "server_ui.http_errors.openapi_document_unavailable"), http.StatusInternalServerError)
		return
	}
	digest := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=60")
	w.Header().Set("Vary", "Accept-Language, Cookie")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag || r.Header.Get("If-None-Match") == "*" {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

// DocumentAt returns the exact request-scoped OpenAPI document served by the
// HTTP handler, including the resolved origin and mounted route set.
func (h *Handler) DocumentAt(serverURL string) Spec {
	return h.DocumentAtLanguage(serverURL, "en")
}

// DocumentAtLanguage returns the request-scoped OpenAPI document localized to
// the requested supported language.
func (h *Handler) DocumentAtLanguage(serverURL, language string) Spec {
	language = i18n.NormalizeLanguage(language)
	spec := *h.spec
	spec.Info.Title = swaggerText(language, "swagger.info.title", spec.Info.Title)
	spec.Info.Description = swaggerText(language, "swagger.info.description", spec.Info.Description)
	spec.Info.XDescription = spec.Info.Description
	spec.Tags = append([]Tag(nil), spec.Tags...)
	for index := range spec.Tags {
		key := swaggerTagKey(spec.Tags[index].Name)
		spec.Tags[index].Name = swaggerText(language, key+".name", spec.Tags[index].Name)
		spec.Tags[index].Description = swaggerText(language, key+".description", spec.Tags[index].Description)
		spec.Tags[index].XDescription = spec.Tags[index].Description
	}
	spec.Paths = make(map[string]PathItem)
	for _, route := range h.registry.Routes() {
		if route.Internal || !h.isAPIRoute(route.Path) {
			continue
		}
		snapshotPath := route.Path
		if h.apiVersion != "v1" {
			snapshotPath = strings.Replace(snapshotPath, "/api/"+h.apiVersion, "/api/v1", 1)
		}
		snapshotItem, exists := h.spec.Paths[snapshotPath]
		if !exists {
			continue
		}
		snapshotOperation := pathItemOperation(snapshotItem, route.Method)
		if snapshotOperation == nil {
			continue
		}
		parameters := routePathAndQueryParameters(route)
		localized := cloneOperation(*snapshotOperation)
		localized.Parameters = parameters
		localized.Summary = swaggerText(language, swaggerOperationKey(route.OperationID, "summary"), localized.Summary)
		localized.Description = swaggerText(language, swaggerOperationKey(route.OperationID, "description"), localized.Description)
		localized.XDescription = localized.Description
		localized.Message = swaggerText(language, swaggerOperationKey(route.OperationID, "message"), localized.Message)
		localized.GraphQLExcludedReason = swaggerText(language, swaggerOperationKey(route.OperationID, "graphql_excluded_reason"), localized.GraphQLExcludedReason)
		for index := range localized.Tags {
			localized.Tags[index] = swaggerText(language, swaggerTagKey(localized.Tags[index])+".name", localized.Tags[index])
		}
		for index := range localized.Parameters {
			localized.Parameters[index].Description = swaggerFieldText(language, swaggerOperationKey(route.OperationID, "parameters."+localized.Parameters[index].Name), "swagger.parameters."+localized.Parameters[index].Name, localized.Parameters[index].Description)
			localized.Parameters[index].XDescription = localized.Parameters[index].Description
			localized.Parameters[index].Schema = localizeSchema(language, localized.Parameters[index].Schema, "")
		}
		if localized.RequestBody != nil {
			localized.RequestBody.Description = swaggerText(language, swaggerOperationKey(route.OperationID, "request_body"), localized.RequestBody.Description)
			localized.RequestBody.XDescription = localized.RequestBody.Description
			for contentType, media := range localized.RequestBody.Content {
				media.Schema = localizeSchemaPointer(language, media.Schema, "")
				localized.RequestBody.Content[contentType] = media
			}
		}
		for status, response := range localized.Responses {
			response.Description = swaggerFieldText(language, swaggerOperationKey(route.OperationID, "responses."+status), "swagger.responses."+status, response.Description)
			response.XDescription = response.Description
			for contentType, media := range response.Content {
				media.Schema = localizeSchemaPointer(language, media.Schema, "")
				response.Content[contentType] = media
			}
			response.Schema = localizeSchemaPointer(language, response.Schema, "")
			localized.Responses[status] = response
		}
		operation := &Operation{
			OperationID: localized.OperationID, Summary: localized.Summary, Description: localized.Description, XDescription: localized.XDescription,
			RequestModel: localized.RequestModel, ResponseModel: localized.ResponseModel,
			Primary: localized.Primary, Message: localized.Message, Tags: append([]string(nil), localized.Tags...),
			Parameters: localized.Parameters, RequestBody: localized.RequestBody, Responses: localized.Responses,
			Security: localized.Security, Auth: localized.Auth, GraphQLField: localized.GraphQLField,
			GraphQLExcludedReason: localized.GraphQLExcludedReason, Visibility: localized.Visibility,
			Listed: localized.Listed, MCPAllowed: localized.MCPAllowed, OperatorOnly: localized.OperatorOnly,
			Binary: localized.Binary, PrimaryFields: append([]string(nil), localized.PrimaryFields...),
		}
		item := spec.Paths[route.Path]
		setOperation(&item, route.Method, operation)
		spec.Paths[route.Path] = item
	}
	serverDescription := swaggerText(language, "swagger.server.current_request_origin", "Current request origin")
	spec.Servers = []Server{{URL: serverURL, Description: serverDescription, XDescription: serverDescription}}
	return spec
}

func pathItemOperation(item PathItem, method string) *Operation {
	switch strings.ToUpper(method) {
	case http.MethodGet:
		return item.Get
	case http.MethodPost:
		return item.Post
	case http.MethodPut:
		return item.Put
	case http.MethodPatch:
		return item.Patch
	case http.MethodDelete:
		return item.Delete
	default:
		return nil
	}
}

func swaggerText(language, key, fallback string) string {
	translated, ok := swaggerLookup(language, key)
	if !ok {
		return fallback
	}
	return translated
}

func swaggerFieldText(language, specificKey, sharedKey, fallback string) string {
	if translated, ok := swaggerLookup(language, specificKey); ok {
		return translated
	}
	if translated, ok := swaggerLookup(language, sharedKey); ok {
		return translated
	}
	return fallback
}

func swaggerLookup(language, key string) (string, bool) {
	if i18n.NormalizeLanguage(language) == "en" {
		return "", false
	}
	translated := i18n.Translate(language, key)
	return translated, translated != key && translated != ""
}

func swaggerOperationKey(operationID, field string) string {
	return "swagger.operations." + operationID + "." + field
}

func swaggerTagKey(tag string) string {
	return "swagger.tags." + strings.ToLower(strings.ReplaceAll(tag, " ", "_"))
}

func cloneOperation(operation Operation) Operation {
	operation.Tags = append([]string(nil), operation.Tags...)
	operation.Parameters = append([]Parameter(nil), operation.Parameters...)
	for index := range operation.Parameters {
		operation.Parameters[index].Schema = cloneSchema(operation.Parameters[index].Schema)
	}
	if operation.RequestBody != nil {
		body := *operation.RequestBody
		body.Content = make(map[string]MediaType, len(operation.RequestBody.Content))
		for contentType, media := range operation.RequestBody.Content {
			media.Schema = cloneSchemaPointer(media.Schema)
			body.Content[contentType] = media
		}
		operation.RequestBody = &body
	}
	responses := operation.Responses
	operation.Responses = make(map[string]Response, len(responses))
	for status, response := range responses {
		response.Schema = cloneSchemaPointer(response.Schema)
		content := response.Content
		response.Content = make(map[string]MediaType, len(content))
		for contentType, media := range content {
			media.Schema = cloneSchemaPointer(media.Schema)
			response.Content[contentType] = media
		}
		operation.Responses[status] = response
	}
	return operation
}

func cloneSchemaPointer(schema *Schema) *Schema {
	if schema == nil {
		return nil
	}
	copy := cloneSchema(*schema)
	return &copy
}

func cloneSchema(schema Schema) Schema {
	schema.Enum = append([]string(nil), schema.Enum...)
	schema.Required = append([]string(nil), schema.Required...)
	schema.OneOf = append([]Schema(nil), schema.OneOf...)
	for index := range schema.OneOf {
		schema.OneOf[index] = cloneSchema(schema.OneOf[index])
	}
	schema.Items = cloneSchemaPointer(schema.Items)
	schema.AdditionalProperties = cloneSchemaPointer(schema.AdditionalProperties)
	properties := make(map[string]Schema, len(schema.Properties))
	for name, property := range schema.Properties {
		properties[name] = cloneSchema(property)
	}
	schema.Properties = properties
	patterns := make(map[string]Schema, len(schema.PatternProperties))
	for name, property := range schema.PatternProperties {
		patterns[name] = cloneSchema(property)
	}
	schema.PatternProperties = patterns
	return schema
}

func localizeSchemaPointer(language string, schema *Schema, field string) *Schema {
	if schema == nil {
		return nil
	}
	localized := localizeSchema(language, *schema, field)
	return &localized
}

func localizeSchema(language string, schema Schema, field string) Schema {
	if field != "" {
		schema.Description = swaggerText(language, "swagger.schema_fields."+field, field)
	}
	schema.XDescription = schema.Description
	for name, property := range schema.Properties {
		schema.Properties[name] = localizeSchema(language, property, name)
	}
	for name, property := range schema.PatternProperties {
		schema.PatternProperties[name] = localizeSchema(language, property, name)
	}
	if schema.Items != nil {
		schema.Items = localizeSchemaPointer(language, schema.Items, field)
	}
	if schema.AdditionalProperties != nil {
		schema.AdditionalProperties = localizeSchemaPointer(language, schema.AdditionalProperties, field)
	}
	for index := range schema.OneOf {
		schema.OneOf[index] = localizeSchema(language, schema.OneOf[index], field)
	}
	return schema
}

// ServeUI returns the Swagger UI HTML page.
func (h *Handler) ServeUI(w http.ResponseWriter, r *http.Request) {
	etag := `"` + h.version + `"`
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("ETag", etag)
	w.Header().Set("Vary", "Cookie")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		return
	}
	language := i18n.LangFromRequest(r)
	document := h.DocumentAtLanguage(h.fqdn, language)
	paths := make([]string, 0, len(document.Paths))
	for path := range document.Paths {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	var tool bytes.Buffer
	if err := openAPIPage.Execute(&tool, struct {
		Paths                                         []string
		APIVersion, Specification, Endpoints, GraphQL string
	}{
		Paths: paths, APIVersion: h.apiVersion,
		Specification: i18n.Translate(language, "server_ui.docs.swagger_specification"),
		Endpoints:     i18n.Translate(language, "server_ui.docs.swagger_endpoints"),
		GraphQL:       i18n.Translate(language, "server_ui.docs.swagger_graphql_api"),
	}); err != nil {
		http.Error(w, i18n.Translate(language, "server_ui.http_errors.swagger_docs_render_failed"), http.StatusInternalServerError)
		return
	}
	var seo []servertemplate.SEOData
	if h.seoResolver != nil {
		seo = append(seo, h.seoResolver(r, i18n.Translate(language, "server_ui.docs.swagger_title")))
	}
	if err := servertemplate.RenderDocsPage(
		w, r, i18n.Translate(language, "server_ui.docs.swagger_title"), "/server/docs/swagger",
		i18n.Translate(language, "server_ui.docs.swagger_intro"), i18n.Translate(language, "server_ui.docs.swagger_tool_heading"),
		themeForRequest(r), template.HTML(tool.String()), "/api/"+h.apiVersion+"/server/swagger", h.fqdn, h.version,
		servertemplate.DocsPageFallback{Operations: docsPageOperations(document)}, seo...,
	); err != nil {
		http.Error(w, i18n.Translate(language, "server_ui.http_errors.swagger_docs_render_failed"), http.StatusInternalServerError)
	}
}

func docsPageOperations(document Spec) []servertemplate.DocsOperation {
	operations := make([]servertemplate.DocsOperation, 0, len(document.Paths))
	paths := make([]string, 0, len(document.Paths))
	for path := range document.Paths {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	methods := []struct {
		name string
		get  func(PathItem) *Operation
	}{
		{"GET", func(item PathItem) *Operation { return item.Get }},
		{"POST", func(item PathItem) *Operation { return item.Post }},
		{"PUT", func(item PathItem) *Operation { return item.Put }},
		{"PATCH", func(item PathItem) *Operation { return item.Patch }},
		{"DELETE", func(item PathItem) *Operation { return item.Delete }},
	}
	for _, path := range paths {
		item := document.Paths[path]
		for _, method := range methods {
			if operation := method.get(item); operation != nil {
				operations = append(operations, servertemplate.DocsOperation{
					Method: method.name, Path: path, Summary: operation.Summary,
				})
			}
		}
	}
	return operations
}

var openAPIPage = template.Must(template.New("openapi").Parse(`<p>{{.Specification}} <a href="/api/{{.APIVersion}}/server/swagger">JSON</a></p><h3>{{.Endpoints}}</h3><ul>{{range .Paths}}<li><code>{{.}}</code></li>{{end}}</ul><p><a href="/server/docs/graphql">{{.GraphQL}}</a></p>`))
