// Package graphql provides the read-only GraphQL API for casman.
package graphql

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	htmltemplate "html/template"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	gql "github.com/graphql-go/graphql"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/common/requestinfo"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/export"
	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/store"
	"github.com/apimgr/casman/src/server/template"
)

// Handler executes read-only GraphQL queries against the man page store.
type Handler struct {
	version       string
	apiVersion    string
	canonicalBase string
	db            *store.DB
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
	baseURLContextKey    struct{}
	pageConfigContextKey struct{}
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

func publicReadField(valueType *gql.Scalar, field string) *gql.Field {
	return &gql.Field{Type: valueType, Resolve: func(p gql.ResolveParams) (interface{}, error) {
		resolver := publicReadFromContext(p.Context, field)
		request, _ := p.Context.Value(graphqlRequestKey{}).(*http.Request)
		if resolver == nil || request == nil {
			return nil, fmt.Errorf("public API field %q is unavailable", field)
		}
		return resolver(request)
	}}
}

type pageConfigContext struct {
	config   *config.Config
	language string
}

// WithBaseURL supplies the trusted public origin used by server-page resolvers.
func WithBaseURL(ctx context.Context, baseURL string) context.Context {
	return context.WithValue(ctx, baseURLContextKey{}, baseURL)
}

func baseURLFromContext(ctx context.Context) string {
	baseURL, _ := ctx.Value(baseURLContextKey{}).(string)
	return baseURL
}

// WithPageConfig supplies the language-aware server page settings to resolvers.
func WithPageConfig(ctx context.Context, cfg *config.Config, language string) context.Context {
	return context.WithValue(ctx, pageConfigContextKey{}, pageConfigContext{config: cfg, language: language})
}

func pageConfigFromContext(ctx context.Context) pageConfigContext {
	value, _ := ctx.Value(pageConfigContextKey{}).(pageConfigContext)
	return value
}

// New creates the GraphQL handler and its executable schema.
func New(version string, db *store.DB) *Handler {
	return NewWithAPIVersion(version, db, "v1")
}

// NewWithAPIVersion creates a GraphQL handler using the configured API route version.
func NewWithAPIVersion(version string, db *store.DB, apiVersion string) *Handler {
	apiVersion = strings.TrimPrefix(strings.TrimSpace(apiVersion), "/")
	if apiVersion == "" {
		apiVersion = "v1"
	}
	h := &Handler{version: version, apiVersion: apiVersion, db: db, localized: make(map[string]gql.Schema), localizedErr: make(map[string]error)}
	h.schema, h.err = Schema(version, db)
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

func graphQLRequestLanguage(ctx context.Context) string {
	if ctx == nil {
		return "en"
	}
	request, _ := ctx.Value(graphqlRequestKey{}).(*http.Request)
	return i18n.LangFromRequest(request)
}

// GraphError represents a GraphQL error.
type GraphError struct {
	Message string `json:"message"`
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
			_ = json.NewEncoder(w).Encode(Response{Errors: []GraphError{{Message: i18n.TranslateFormat(i18n.LangFromRequest(r), "server_ui.graphql_errors.missing_query_parameter", map[string]string{"parameter": "query"})}}})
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
	schema, err = buildSchema(h.version, h.db, language)
	h.localized[language] = schema
	h.localizedErr[language] = err
	return schema, err
}

func buildSchema(version string, db *store.DB, language string) (gql.Schema, error) {
	stringType := gql.String
	jsonType := gql.NewScalar(gql.ScalarConfig{
		Name: "JSON", Description: i18n.Translate(language, "graphql.json_description"),
		Serialize: func(value interface{}) interface{} { return value },
	})
	stringList := gql.NewList(gql.String)
	object := func(name string, fields gql.Fields) *gql.Object {
		for field, definition := range fields {
			definition.Description = i18n.TranslateFormat(language, "graphql.field_description", map[string]string{"field": field})
			for argument, argumentDefinition := range definition.Args {
				argumentDefinition.Description = i18n.TranslateFormat(language, "graphql.argument_description", map[string]string{"argument": argument})
			}
		}
		return gql.NewObject(gql.ObjectConfig{
			Name: name, Description: i18n.TranslateFormat(language, "graphql.type_description", map[string]string{"type": name}), Fields: fields,
		})
	}
	seeAlso := object("SeeAlsoEntry", gql.Fields{"name": &gql.Field{Type: gql.NewNonNull(stringType)}, "section": &gql.Field{Type: gql.NewNonNull(stringType)}, "url": &gql.Field{Type: gql.NewNonNull(stringType)}})
	manPage := object("ManPage", gql.Fields{
		"id": &gql.Field{Type: gql.NewNonNull(gql.ID)}, "name": &gql.Field{Type: gql.NewNonNull(stringType)}, "section": &gql.Field{Type: gql.NewNonNull(stringType)}, "title": &gql.Field{Type: gql.NewNonNull(stringType)}, "platform": &gql.Field{Type: gql.NewNonNull(stringType)},
		"distro": &gql.Field{Type: stringType}, "version": &gql.Field{Type: stringType}, "sourceURL": &gql.Field{Type: stringType}, "sourceRevision": &gql.Field{Type: stringType}, "sourceLicense": &gql.Field{Type: stringType}, "sourceLicenseURL": &gql.Field{Type: stringType}, "language": &gql.Field{Type: stringType}, "synopsis": &gql.Field{Type: stringType}, "description": &gql.Field{Type: stringType},
		"contentHTML": &gql.Field{Type: gql.NewNonNull(stringType)}, "contentText": &gql.Field{Type: gql.NewNonNull(stringType)}, "contentMarkdown": &gql.Field{Type: gql.NewNonNull(stringType)}, "contentRaw": &gql.Field{Type: gql.NewNonNull(stringType), Resolve: func(p gql.ResolveParams) (interface{}, error) {
			if page, ok := p.Source.(*model.ManPage); ok {
				return page.SourceRaw, nil
			}
			return "", nil
		}},
		"seeAlso": &gql.Field{Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(seeAlso)))}, "otherPlatforms": &gql.Field{Type: gql.NewNonNull(stringList), Resolve: func(p gql.ResolveParams) (interface{}, error) {
			if db == nil {
				return []string{}, nil
			}
			if page, ok := p.Source.(*model.ManPage); ok {
				platforms, err := db.GetOtherPlatforms(page.Name, page.Section, page.Platform)
				if err != nil {
					return nil, err
				}
				visible := make([]string, 0, len(platforms))
				for _, platform := range platforms {
					id := model.ManPageContentID(page.Name, page.Section, platform, page.Language)
					if !geoContentDenied(p.Context, id) {
						visible = append(visible, platform)
					}
				}
				return visible, nil
			}
			return []string{}, nil
		}}, "updatedAt": &gql.Field{Type: gql.NewNonNull(stringType)}, "createdAt": &gql.Field{Type: gql.NewNonNull(stringType)},
	})
	searchResult := object("SearchResult", gql.Fields{"name": &gql.Field{Type: gql.NewNonNull(stringType)}, "section": &gql.Field{Type: gql.NewNonNull(stringType)}, "title": &gql.Field{Type: gql.NewNonNull(stringType)}, "platform": &gql.Field{Type: gql.NewNonNull(stringType)}, "distro": &gql.Field{Type: stringType}, "snippet": &gql.Field{Type: stringType}, "score": &gql.Field{Type: gql.Float}, "url": &gql.Field{Type: gql.NewNonNull(stringType)}})
	pageSummary := object("ManPageSummary", gql.Fields{"name": &gql.Field{Type: gql.NewNonNull(stringType)}, "section": &gql.Field{Type: gql.NewNonNull(stringType)}, "title": &gql.Field{Type: gql.NewNonNull(stringType)}, "platform": &gql.Field{Type: gql.NewNonNull(stringType)}, "url": &gql.Field{Type: gql.NewNonNull(stringType)}})
	section := object("Section", gql.Fields{"id": &gql.Field{Type: gql.NewNonNull(stringType)}, "name": &gql.Field{Type: gql.NewNonNull(stringType)}, "description": &gql.Field{Type: gql.NewNonNull(stringType)}, "count": &gql.Field{Type: gql.NewNonNull(gql.Int)}})
	platform := object("Platform", gql.Fields{"id": &gql.Field{Type: gql.NewNonNull(stringType)}, "name": &gql.Field{Type: gql.NewNonNull(stringType)}, "description": &gql.Field{Type: gql.NewNonNull(stringType)}, "count": &gql.Field{Type: gql.NewNonNull(gql.Int)}})
	languageType := object("LanguageCoverage", gql.Fields{"code": &gql.Field{Type: gql.NewNonNull(stringType)}, "pageCount": &gql.Field{Type: gql.NewNonNull(gql.Int)}})
	tldrExample := object("TLDRExample", gql.Fields{"command": &gql.Field{Type: gql.NewNonNull(stringType)}, "description": &gql.Field{Type: gql.NewNonNull(stringType)}})
	tldrOption := object("TLDROption", gql.Fields{"flag": &gql.Field{Type: gql.NewNonNull(stringType)}, "description": &gql.Field{Type: gql.NewNonNull(stringType)}})
	tldr := object("TLDR", gql.Fields{"name": &gql.Field{Type: gql.NewNonNull(stringType)}, "section": &gql.Field{Type: gql.NewNonNull(stringType)}, "oneLiner": &gql.Field{Type: gql.NewNonNull(stringType)}, "commonExamples": &gql.Field{Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(tldrExample)))}, "keyOptions": &gql.Field{Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(tldrOption)))}, "generatedAt": &gql.Field{Type: gql.NewNonNull(stringType), Resolve: func(p gql.ResolveParams) (interface{}, error) {
		if value, ok := p.Source.(*model.TLDR); ok {
			return value.GeneratedAt.UTC().Format(time.RFC3339), nil
		}
		if value, ok := p.Source.(model.TLDR); ok {
			return value.GeneratedAt.UTC().Format(time.RFC3339), nil
		}
		return "", nil
	}}, "source": &gql.Field{Type: gql.NewNonNull(stringType)}})
	exportFormat := object("ExportFormat", gql.Fields{"id": &gql.Field{Type: gql.NewNonNull(stringType)}, "name": &gql.Field{Type: gql.NewNonNull(stringType)}, "extension": &gql.Field{Type: gql.NewNonNull(stringType)}, "contentType": &gql.Field{Type: gql.NewNonNull(stringType)}, "description": &gql.Field{Type: gql.NewNonNull(stringType)}})
	searchResponse := object("SearchResponse", gql.Fields{"query": &gql.Field{Type: gql.NewNonNull(stringType)}, "total": &gql.Field{Type: gql.NewNonNull(gql.Int)}, "page": &gql.Field{Type: gql.NewNonNull(gql.Int)}, "limit": &gql.Field{Type: gql.NewNonNull(gql.Int)}, "results": &gql.Field{Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(searchResult)))}, "suggestions": &gql.Field{Type: stringList}})
	comparePlatform := object("ComparePlatform", gql.Fields{"platform": &gql.Field{Type: gql.NewNonNull(stringType)}, "title": &gql.Field{Type: gql.NewNonNull(stringType)}, "synopsis": &gql.Field{Type: stringType}, "options": &gql.Field{Type: stringList}, "contentHTML": &gql.Field{Type: stringType}, "available": &gql.Field{Type: gql.NewNonNull(gql.Boolean)}})
	compareResult := object("CompareResult", gql.Fields{"name": &gql.Field{Type: gql.NewNonNull(stringType)}, "section": &gql.Field{Type: gql.NewNonNull(stringType)}, "platforms": &gql.Field{Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(comparePlatform)))}})
	serverPageLink := object("ServerPageLink", gql.Fields{"label": &gql.Field{Type: gql.NewNonNull(stringType)}, "url": &gql.Field{Type: gql.NewNonNull(stringType)}})
	serverPageSection := object("ServerPageSection", gql.Fields{"heading": &gql.Field{Type: gql.NewNonNull(stringType)}, "body": &gql.Field{Type: gql.NewNonNull(stringType)}, "links": &gql.Field{Type: gql.NewList(gql.NewNonNull(serverPageLink))}})
	serverPage := object("ServerPage", gql.Fields{"title": &gql.Field{Type: gql.NewNonNull(stringType)}, "heading": &gql.Field{Type: gql.NewNonNull(stringType)}, "intro": &gql.Field{Type: gql.NewNonNull(stringType)}, "content": &gql.Field{Type: gql.NewNonNull(stringType), Resolve: func(p gql.ResolveParams) (interface{}, error) {
		if page, ok := p.Source.(template.ServerPageData); ok {
			if page.OperatorContent != "" {
				return page.OperatorContent, nil
			}
			return page.ContentMarkdown, nil
		}
		return "", nil
	}}, "format": &gql.Field{Type: gql.NewNonNull(stringType), Resolve: func(p gql.ResolveParams) (interface{}, error) {
		if page, ok := p.Source.(template.ServerPageData); ok {
			return page.ContentFormat, nil
		}
		return "markdown", nil
	}}, "version": &gql.Field{Type: gql.NewNonNull(stringType)}, "sections": &gql.Field{Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(serverPageSection)))}})
	whatis := object("WhatisResult", gql.Fields{"name": &gql.Field{Type: gql.NewNonNull(stringType)}, "section": &gql.Field{Type: gql.NewNonNull(stringType)}, "title": &gql.Field{Type: gql.NewNonNull(stringType)}, "platform": &gql.Field{Type: gql.NewNonNull(stringType)}})
	sectionCount := object("SectionCount", gql.Fields{"section": &gql.Field{Type: gql.NewNonNull(stringType)}, "count": &gql.Field{Type: gql.NewNonNull(gql.Int)}})
	platformCount := object("PlatformCount", gql.Fields{"platform": &gql.Field{Type: gql.NewNonNull(stringType)}, "count": &gql.Field{Type: gql.NewNonNull(gql.Int)}})
	stats := object("Stats", gql.Fields{"totalPages": &gql.Field{Type: gql.NewNonNull(gql.Int)}, "totalSections": &gql.Field{Type: gql.NewNonNull(gql.Int)}, "totalPlatforms": &gql.Field{Type: gql.NewNonNull(gql.Int)}, "totalLanguages": &gql.Field{Type: gql.NewNonNull(gql.Int)}, "bySection": &gql.Field{Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(sectionCount)))}, "byPlatform": &gql.Field{Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(platformCount)))}, "lastUpdated": &gql.Field{Type: gql.NewNonNull(stringType)}})
	query := object("Query", gql.Fields{
		"version":       &gql.Field{Type: gql.NewNonNull(stringType), Resolve: func(p gql.ResolveParams) (interface{}, error) { return version, nil }},
		"apiInfo":       publicReadField(jsonType, "apiInfo"),
		"homepage":      publicReadField(jsonType, "homepage"),
		"health":        publicReadField(jsonType, "health"),
		"serverAbout":   publicReadField(jsonType, "serverAbout"),
		"serverPrivacy": publicReadField(jsonType, "serverPrivacy"),
		"contactForm": &gql.Field{Type: jsonType, Args: gql.FieldConfigArgument{
			"type":       &gql.ArgumentConfig{Type: stringType},
			"securityID": &gql.ArgumentConfig{Type: stringType},
		}, Resolve: func(p gql.ResolveParams) (interface{}, error) {
			resolver := publicReadFromContext(p.Context, "contactForm")
			request, _ := p.Context.Value(graphqlRequestKey{}).(*http.Request)
			if resolver == nil || request == nil {
				return nil, fmt.Errorf("public API field %q is unavailable", "contactForm")
			}
			requestCopy := request.Clone(request.Context())
			urlCopy := *request.URL
			query := urlCopy.Query()
			if value := argString(p, "type"); value != "" {
				query.Set("type", value)
			}
			if value := argString(p, "securityID"); value != "" {
				query.Set("security_id", value)
			}
			urlCopy.RawQuery = query.Encode()
			requestCopy.URL = &urlCopy
			requestCopy.Method = http.MethodGet
			return resolver(requestCopy)
		}},
		"dpo":            publicReadField(jsonType, "dpo"),
		"help":           publicReadField(jsonType, "help"),
		"mcpHelp":        publicReadField(jsonType, "mcpHelp"),
		"terms":          publicReadField(jsonType, "terms"),
		"securityInfo":   publicReadField(jsonType, "securityInfo"),
		"securityPolicy": publicReadField(jsonType, "securityPolicy"),
		"securityThanks": publicReadField(jsonType, "securityThanks"),
		"serverPage": &gql.Field{Type: serverPage, Args: gql.FieldConfigArgument{"path": &gql.ArgumentConfig{Type: gql.NewNonNull(stringType)}}, Resolve: func(p gql.ResolveParams) (interface{}, error) {
			pageSettings := pageConfigFromContext(p.Context)
			page, ok := template.ServerPageContentFor(p.Args["path"].(string), version, baseURLFromContext(p.Context), pageSettings.language, pageSettings.config)
			if !ok {
				return nil, nil
			}
			return page, nil
		}},
		"manPage": &gql.Field{Type: manPage, Args: gql.FieldConfigArgument{"name": &gql.ArgumentConfig{Type: gql.NewNonNull(stringType)}, "section": &gql.ArgumentConfig{Type: stringType}, "platform": &gql.ArgumentConfig{Type: stringType}, "language": &gql.ArgumentConfig{Type: stringType}}, Resolve: func(p gql.ResolveParams) (interface{}, error) {
			if db == nil {
				return nil, nil
			}
			var page *model.ManPage
			var err error
			if language := argString(p, "language"); language != "" {
				page, err = db.GetManPageLanguage(language, argString(p, "platform"), argString(p, "section"), p.Args["name"].(string))
			} else {
				page, err = db.GetManPageByName(p.Args["name"].(string), argString(p, "section"), argString(p, "platform"))
			}
			if err != nil || page == nil || geoContentDenied(p.Context, page.GeoIPContentID()) {
				return nil, err
			}
			return page, nil
		}},
		"search": &gql.Field{Type: gql.NewNonNull(searchResponse), Args: gql.FieldConfigArgument{"query": &gql.ArgumentConfig{Type: gql.NewNonNull(stringType)}, "section": &gql.ArgumentConfig{Type: stringType}, "platform": &gql.ArgumentConfig{Type: stringType}, "page": &gql.ArgumentConfig{Type: gql.Int}, "limit": &gql.ArgumentConfig{Type: gql.Int}}, Resolve: func(p gql.ResolveParams) (interface{}, error) {
			if db == nil {
				return nil, nil
			}
			page, limit := argInt(p, "page", 1), argInt(p, "limit", 20)
			rows, total, err := visibleSearch(p.Context, db, p.Args["query"].(string), argString(p, "section"), argString(p, "platform"), page, limit)
			return map[string]interface{}{"query": p.Args["query"], "total": total, "page": page, "limit": limit, "results": rows}, err
		}},
		"browse": &gql.Field{Type: jsonType, Args: gql.FieldConfigArgument{"section": &gql.ArgumentConfig{Type: stringType}, "platform": &gql.ArgumentConfig{Type: stringType}, "page": &gql.ArgumentConfig{Type: gql.Int}}, Resolve: func(p gql.ResolveParams) (interface{}, error) {
			page := argInt(p, "page", 1)
			sectionValue := argString(p, "section")
			platformValue := argString(p, "platform")
			pages := make([]model.ManPageSummary, 0)
			total := 0
			sections := model.Sections
			platforms := model.Platforms
			if db != nil {
				var err error
				pages, total, err = visibleBrowse(p.Context, db, sectionValue, platformValue, page, 50)
				if err != nil {
					return nil, err
				}
				_, sections, platforms, _, err = db.GetCatalogMetadata(requestinfo.GeoIPContentRestrictions(p.Context))
				if err != nil {
					return nil, err
				}
			}
			language := graphQLRequestLanguage(p.Context)
			sections = model.LocalizeSections(language, sections)
			platforms = model.LocalizePlatforms(language, platforms)
			result := model.APIBrowseResponse{
				Section: sectionValue, Platform: platformValue, Pages: pages,
				Total: total, Page: page, Limit: 50, HasMore: total > page*50,
				Sections: sections, Platforms: platforms,
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				return nil, err
			}
			value := make(map[string]interface{})
			if err := json.Unmarshal(encoded, &value); err != nil {
				return nil, err
			}
			return value, nil
		}},
		"sections": &gql.Field{Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(section))), Resolve: func(p gql.ResolveParams) (interface{}, error) {
			if db == nil {
				return []model.Section{}, nil
			}
			_, sections, _, _, err := db.GetCatalogMetadata(requestinfo.GeoIPContentRestrictions(p.Context))
			return model.LocalizeSections(graphQLRequestLanguage(p.Context), sections), err
		}},
		"platforms": &gql.Field{Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(platform))), Resolve: func(p gql.ResolveParams) (interface{}, error) {
			if db == nil {
				return []model.Platform{}, nil
			}
			_, _, platforms, _, err := db.GetCatalogMetadata(requestinfo.GeoIPContentRestrictions(p.Context))
			return model.LocalizePlatforms(graphQLRequestLanguage(p.Context), platforms), err
		}},
		"languages": &gql.Field{Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(languageType))), Resolve: func(p gql.ResolveParams) (interface{}, error) {
			if db == nil {
				return []model.LanguageCoverage{}, nil
			}
			_, _, _, languages, err := db.GetCatalogMetadata(requestinfo.GeoIPContentRestrictions(p.Context))
			return languages, err
		}},
		"popular": &gql.Field{Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(pageSummary))), Resolve: func(p gql.ResolveParams) (interface{}, error) {
			if db == nil {
				return []model.ManPageSummary{}, nil
			}
			return visiblePopular(p.Context, db, 20)
		}},
		"compare": &gql.Field{Type: compareResult, Args: gql.FieldConfigArgument{"name": &gql.ArgumentConfig{Type: gql.NewNonNull(stringType)}, "section": &gql.ArgumentConfig{Type: stringType}}, Resolve: func(p gql.ResolveParams) (interface{}, error) {
			if db == nil {
				return nil, nil
			}
			result, err := db.Compare(p.Args["name"].(string), argString(p, "section"))
			result = filterCompareResult(p.Context, result)
			if result == nil {
				return nil, err
			}
			return result, err
		}},
		"autocomplete": &gql.Field{Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(pageSummary))), Args: gql.FieldConfigArgument{"query": &gql.ArgumentConfig{Type: gql.NewNonNull(stringType)}}, Resolve: func(p gql.ResolveParams) (interface{}, error) {
			query := argString(p, "query")
			if db == nil || len(query) < 2 {
				return []model.ManPageSummary{}, nil
			}
			return visibleAutocomplete(p.Context, db, query, 10)
		}},
		"suggest": &gql.Field{Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(pageSummary))), Args: gql.FieldConfigArgument{"query": &gql.ArgumentConfig{Type: gql.NewNonNull(stringType)}}, Resolve: func(p gql.ResolveParams) (interface{}, error) {
			query := argString(p, "query")
			if db == nil || len(query) < 2 {
				return []model.ManPageSummary{}, nil
			}
			return visibleAutocomplete(p.Context, db, query, 10)
		}},
		"tldr": &gql.Field{Type: tldr, Args: gql.FieldConfigArgument{"name": &gql.ArgumentConfig{Type: gql.NewNonNull(stringType)}, "section": &gql.ArgumentConfig{Type: stringType}}, Resolve: func(p gql.ResolveParams) (interface{}, error) {
			if db == nil {
				return nil, nil
			}
			result, err := db.GetTLDRForLanguage(p.Args["name"].(string), argString(p, "section"), graphQLRequestLanguage(p.Context))
			if result != nil && geoContentDenied(p.Context, result.ContentID) {
				return nil, err
			}
			return result, err
		}},
		"exportFormats": &gql.Field{Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(exportFormat))), Resolve: func(p gql.ResolveParams) (interface{}, error) {
			request, _ := p.Context.Value(graphqlRequestKey{}).(*http.Request)
			return export.CatalogForLanguage(i18n.LangFromRequest(request)), nil
		}},
		"stats": &gql.Field{Type: gql.NewNonNull(stats), Resolve: func(p gql.ResolveParams) (interface{}, error) {
			if db == nil {
				return nil, nil
			}
			value, _, _, _, err := db.GetCatalogMetadata(requestinfo.GeoIPContentRestrictions(p.Context))
			return statsForGraphQL(value), err
		}},
		"whatis": &gql.Field{Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(whatis))), Args: gql.FieldConfigArgument{"name": &gql.ArgumentConfig{Type: gql.NewNonNull(stringType)}}, Resolve: func(p gql.ResolveParams) (interface{}, error) {
			if db == nil {
				return []model.ManPageSummary{}, nil
			}
			results, err := db.Whatis(p.Args["name"].(string))
			return filterPageSummaries(p.Context, results), err
		}},
		"apropos": &gql.Field{Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(whatis))), Args: gql.FieldConfigArgument{"query": &gql.ArgumentConfig{Type: gql.NewNonNull(stringType)}}, Resolve: func(p gql.ResolveParams) (interface{}, error) {
			if db == nil {
				return []model.ManPageSummary{}, nil
			}
			results, err := db.Apropos(p.Args["query"].(string))
			return filterPageSummaries(p.Context, results), err
		}},
	})
	return gql.NewSchema(gql.SchemaConfig{Query: query})
}

// ServeUI returns the no-JavaScript GraphiQL query form.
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
			GraphQLQuery:  "{ version }",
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
	_ = json.NewEncoder(w).Encode(Response{Errors: []GraphError{{Message: message}}})
}

const IntrospectionQuery = `query IntrospectionQuery { __schema { queryType { name } types { name kind description } } }`

var graphqlPage = htmltemplate.Must(htmltemplate.New("graphql").Parse(`<form method="post" action="/api/{{.APIVersion}}/server/graphql"><label for="query">{{.Query}}</label><textarea id="query" name="query" rows="12" required>{ version }</textarea><button class="btn btn-primary" type="submit">{{.RunQuery}}</button></form><p><a href="/server/docs/swagger">{{.RESTDocs}}</a></p>`))
