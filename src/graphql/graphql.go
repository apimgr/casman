// Package graphql provides the read-only GraphQL API for casman.
package graphql

import (
	"bytes"
	"context"
	"encoding/json"
	htmltemplate "html/template"
	"net/http"
	"net/url"
	"strings"
	"sync"

	gql "github.com/graphql-go/graphql"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/store"
	"github.com/apimgr/casman/src/server/template"
)

// Handler executes read-only GraphQL queries through registered public API routes.
type Handler struct {
	version       string
	apiVersion    string
	canonicalBase string
	schema        gql.Schema
	err           error
	schemaMu      sync.RWMutex
	localized     map[string]gql.Schema
	localizedErr  map[string]error
	seoResolver   func(*http.Request, string) template.SEOData
}

// SetSEOResolver supplies the server's per-request branding and indexing policy.
func (h *Handler) SetSEOResolver(resolve func(*http.Request, string) template.SEOData) {
	if h != nil {
		h.seoResolver = resolve
	}
}

type (
	publicReadContextKey struct{}
	graphqlRequestKey    struct{}
)

// PublicReadResolver reuses an existing public API handler for GraphQL.
type PublicReadResolver func(*http.Request) (interface{}, error)

// WithPublicReadResolver registers an existing public API GET handler as a
// GraphQL data field resolver for the current request.
func WithPublicReadResolver(ctx context.Context, field string, resolver PublicReadResolver) context.Context {
	resolvers, _ := ctx.Value(publicReadContextKey{}).(map[string]PublicReadResolver)
	copyOfResolvers := make(map[string]PublicReadResolver, len(resolvers)+1)
	for name, existing := range resolvers {
		copyOfResolvers[name] = existing
	}
	copyOfResolvers[field] = resolver
	return context.WithValue(ctx, publicReadContextKey{}, copyOfResolvers)
}

func publicReadFromContext(ctx context.Context, field string) PublicReadResolver {
	resolvers, _ := ctx.Value(publicReadContextKey{}).(map[string]PublicReadResolver)
	return resolvers[field]
}

// New creates the GraphQL handler and its executable schema.
func New(version string, _ *store.DB) *Handler {
	return NewWithAPIVersion(version, nil, "v1")
}

// NewWithAPIVersion creates a GraphQL handler using the configured API route version.
func NewWithAPIVersion(version string, _ *store.DB, apiVersion string) *Handler {
	apiVersion = strings.TrimPrefix(strings.TrimSpace(apiVersion), "/")
	if apiVersion == "" {
		apiVersion = "v1"
	}
	h := &Handler{version: version, apiVersion: apiVersion, localized: make(map[string]gql.Schema), localizedErr: make(map[string]error)}
	h.schema, h.err = buildSchema(version, apiVersion, "en")
	return h
}

// SetCanonicalBase sets the configured public origin used by the UI metadata.
func (h *Handler) SetCanonicalBase(base string) {
	if parsed, err := url.Parse(strings.TrimSpace(base)); err == nil && parsed.IsAbs() && parsed.Host != "" {
		h.canonicalBase = strings.TrimRight(parsed.String(), "/")
	}
}

// Request represents a GraphQL request.
type Request struct {
	Query         string                 `json:"query"`
	OperationName string                 `json:"operationName,omitempty"`
	Variables     map[string]interface{} `json:"variables,omitempty"`
}

// Response represents a GraphQL response.
type Response struct {
	Data   interface{}  `json:"data,omitempty"`
	Errors []GraphError `json:"errors,omitempty"`
}

// GraphError represents a GraphQL error.
type GraphError struct {
	Message    string                 `json:"message"`
	Extensions map[string]interface{} `json:"extensions,omitempty"`
}

type resolverError struct {
	message string
	code    string
	status  int
}

func (e resolverError) Error() string { return e.message }

func (e resolverError) Extensions() map[string]interface{} {
	return map[string]interface{}{"code": e.code, "status": e.status}
}

// NewResolverError preserves the REST error code and status in GraphQL errors.
func NewResolverError(message, code string, status int) error {
	if code == "" {
		code = "INTERNAL_SERVER_ERROR"
	}
	if status < 400 || status > 599 {
		status = http.StatusInternalServerError
	}
	return resolverError{message: message, code: code, status: status}
}

// ServeGraphQL executes a query. GET and POST are supported; mutations are not.
func (h *Handler) ServeGraphQL(w http.ResponseWriter, r *http.Request) {
	var req Request
	switch r.Method {
	case http.MethodPost:
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			if err := r.ParseForm(); err != nil {
				writeError(w, i18n.Translate(i18n.LangFromRequest(r), "server_ui.graphql_errors.invalid_request_body"))
				return
			}
			req.Query = r.Form.Get("query")
			req.OperationName = r.Form.Get("operationName")
		} else if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, i18n.Translate(i18n.LangFromRequest(r), "server_ui.graphql_errors.invalid_request_body"))
			return
		}
	case http.MethodGet:
		req.Query = r.URL.Query().Get("query")
		req.OperationName = r.URL.Query().Get("operationName")
		if raw := r.URL.Query().Get("variables"); raw != "" {
			if err := json.Unmarshal([]byte(raw), &req.Variables); err != nil {
				writeError(w, i18n.Translate(i18n.LangFromRequest(r), "server_ui.graphql_errors.invalid_variables"))
				return
			}
		}
	}
	if req.Query == "" {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/graphql-response+json; charset=utf-8")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(Response{Errors: []GraphError{{Message: i18n.TranslateFormat(i18n.LangFromRequest(r), "server_ui.graphql_errors.missing_query_parameter", map[string]string{"parameter": "query"}), Extensions: map[string]interface{}{"code": "BAD_REQUEST", "status": http.StatusUnprocessableEntity}}}})
			return
		}
		writeError(w, i18n.Translate(i18n.LangFromRequest(r), "server_ui.graphql_errors.query_required"))
		return
	}
	language := i18n.LangFromRequest(r)
	schema, schemaErr := h.schemaForLanguage(language)
	if schemaErr != nil {
		writeError(w, i18n.Translate(i18n.LangFromRequest(r), "server_ui.graphql_errors.schema_unavailable"))
		return
	}
	ctx := context.WithValue(r.Context(), graphqlRequestKey{}, r)
	result := gql.Do(gql.Params{Schema: schema, RequestString: req.Query, OperationName: req.OperationName, VariableValues: req.Variables, Context: ctx})
	if result != nil && len(result.Errors) > 0 {
		validationFailure := true
		for index := range result.Errors {
			graphqlErr := &result.Errors[index]
			if len(graphqlErr.Path) > 0 {
				validationFailure = false
			}
			if graphqlErr.Extensions == nil {
				if len(graphqlErr.Path) > 0 {
					graphqlErr.Extensions = map[string]interface{}{"code": "INTERNAL_SERVER_ERROR", "status": http.StatusInternalServerError}
				} else {
					graphqlErr.Extensions = map[string]interface{}{"code": "BAD_REQUEST", "status": http.StatusBadRequest}
				}
			}
		}
		if validationFailure {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(result)
}

func (h *Handler) schemaForLanguage(language string) (gql.Schema, error) {
	language = i18n.NormalizeLanguage(language)
	if language == "en" {
		return h.schema, h.err
	}
	h.schemaMu.RLock()
	schema, ok := h.localized[language]
	err := h.localizedErr[language]
	h.schemaMu.RUnlock()
	if ok || err != nil {
		return schema, err
	}
	h.schemaMu.Lock()
	defer h.schemaMu.Unlock()
	if schema, ok = h.localized[language]; ok {
		return schema, h.localizedErr[language]
	}
	schema, err = buildSchema(h.version, h.apiVersion, language)
	h.localized[language] = schema
	h.localizedErr[language] = err
	return schema, err
}

func (h *Handler) ServeUI(w http.ResponseWriter, r *http.Request) {
	if setHTMLHeaders(w, r, h.version) || r.Method == http.MethodHead {
		return
	}
	language := i18n.LangFromRequest(r)
	var tool bytes.Buffer
	if err := graphqlPage.Execute(&tool, struct {
		APIVersion, Query, RunQuery, RESTDocs string
	}{
		APIVersion: h.apiVersion,
		Query:      i18n.Translate(language, "server_ui.docs.graphql_query"),
		RunQuery:   i18n.Translate(language, "server_ui.docs.graphql_run_query"),
		RESTDocs:   i18n.Translate(language, "server_ui.docs.graphql_rest_docs"),
	}); err != nil {
		http.Error(w, i18n.Translate(language, "server_ui.http_errors.graphql_docs_render_failed"), http.StatusInternalServerError)
		return
	}
	var seo []template.SEOData
	if h.seoResolver != nil {
		seo = append(seo, h.seoResolver(r, i18n.Translate(language, "server_ui.docs.graphql_title")))
	}
	if err := template.RenderDocsPage(
		w, r, i18n.Translate(language, "server_ui.docs.graphql_title"), "/server/docs/graphql",
		i18n.Translate(language, "server_ui.docs.graphql_intro"), i18n.Translate(language, "server_ui.docs.graphql_tool_heading"),
		themeForRequest(r), htmltemplate.HTML(tool.String()), "/api/"+h.apiVersion+"/server/graphql", h.canonicalBase, h.version,
		template.DocsPageFallback{
			GraphQLQuery:  "{ __typename }",
			GraphQLLabel:  i18n.Translate(language, "server_ui.docs.graphql_query"),
			GraphQLSubmit: i18n.Translate(language, "server_ui.docs.graphql_run_query"),
		}, seo...,
	); err != nil {
		http.Error(w, i18n.Translate(language, "server_ui.http_errors.graphql_docs_render_failed"), http.StatusInternalServerError)
	}
}

func setHTMLHeaders(w http.ResponseWriter, r *http.Request, stamp string) bool {
	etag := `"` + stamp + `"`
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("ETag", etag)
	w.Header().Set("Vary", "Cookie")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return true
	}
	return false
}

func writeError(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(Response{Errors: []GraphError{{Message: message, Extensions: map[string]interface{}{"code": "BAD_REQUEST", "status": http.StatusBadRequest}}}})
}

const IntrospectionQuery = `query IntrospectionQuery { __schema { queryType { name } types { name kind description } } }`

var graphqlPage = htmltemplate.Must(htmltemplate.New("graphql").Parse(`<form method="post" action="/api/{{.APIVersion}}/server/graphql"><label for="query">{{.Query}}</label><textarea id="query" name="query" rows="12" required>{ __typename }</textarea><button class="btn btn-primary" type="submit">{{.RunQuery}}</button></form><p><a href="/server/docs/swagger">{{.RESTDocs}}</a></p>`))
