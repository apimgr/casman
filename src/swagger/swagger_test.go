package swagger

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/model"
	servertemplate "github.com/apimgr/casman/src/server/template"
)

func TestOpenAPISnapshotMatchesRegisteredRoutes(t *testing.T) {
	projectTmp := os.Getenv("PROJECT_TMP_DIR")
	if projectTmp == "" {
		t.Fatal("PROJECT_TMP_DIR is required for OpenAPI snapshot comparison")
	}
	candidate, err := GenerateOpenAPISnapshot()
	if err != nil {
		t.Fatalf("generate OpenAPI snapshot: %v", err)
	}
	runsDir := filepath.Join(projectTmp, "runs")
	if err := os.MkdirAll(runsDir, 0o700); err != nil {
		t.Fatalf("create OpenAPI snapshot run directory: %v", err)
	}
	runDir, err := os.MkdirTemp(runsDir, "casman-openapi-snapshot-")
	if err != nil {
		t.Fatalf("create OpenAPI snapshot candidate directory: %v", err)
	}
	candidatePath := filepath.Join(runDir, "generated-api", "openapi.json")
	if err := os.MkdirAll(filepath.Dir(candidatePath), 0o700); err != nil {
		t.Fatalf("create OpenAPI snapshot candidate parent: %v", err)
	}
	candidate = append(candidate, '\n')
	if err := os.WriteFile(candidatePath, candidate, 0o600); err != nil {
		t.Fatalf("write OpenAPI snapshot candidate: %v", err)
	}
	committed, err := EmbeddedOpenAPISnapshot()
	if err != nil {
		t.Fatalf("read embedded OpenAPI snapshot: %v", err)
	}
	if !reflect.DeepEqual(candidate, committed) {
		t.Fatalf("OpenAPI snapshot differs; retained candidate at %s (review and manually promote if accepted)", candidatePath)
	}
	if err := os.RemoveAll(runDir); err != nil {
		t.Fatalf("remove matching OpenAPI candidate directory: %v", err)
	}
}

func TestNew(t *testing.T) {
	h := New("1.2.3", "https://example.com")
	document := h.DocumentAt("https://example.com")
	if document.Info.Version != "1.2.3" {
		t.Errorf("Version = %q", document.Info.Version)
	}
	if len(document.Servers) != 1 || document.Servers[0].URL != "https://example.com" {
		t.Errorf("Servers = %+v", document.Servers)
	}
	if len(document.Paths) == 0 {
		t.Error("expected non-empty Paths")
	}
}

func TestDocumentAtLanguageLocalizesOpenAPIMetadata(t *testing.T) {
	document := New("1.0.0", "https://example.test").DocumentAtLanguage("https://example.test", "es")
	operation := document.Paths["/api/v1/man/{name}"].Get
	if operation == nil {
		t.Fatal("manual-page operation is missing")
	}
	if operation.Summary != "Obtener una página de manual por nombre" || operation.Description != "Devuelve la página de manual pública que mejor coincide con el nombre solicitado." {
		t.Fatalf("localized operation metadata = %q / %q", operation.Summary, operation.Description)
	}
	if operation.XDescription != operation.Description {
		t.Fatalf("localized operation x-description = %q, want %q", operation.XDescription, operation.Description)
	}
	if len(operation.Parameters) != 1 || operation.Parameters[0].Name != "name" || operation.Parameters[0].Description != "Nombre de la página de manual que se busca." {
		t.Fatalf("localized operation parameters = %#v", operation.Parameters)
	}
	if operation.Parameters[0].XDescription != operation.Parameters[0].Description {
		t.Fatalf("localized parameter x-description = %q, want %q", operation.Parameters[0].XDescription, operation.Parameters[0].Description)
	}
	if operation.Responses["200"].Description != "Página de manual coincidente." {
		t.Fatalf("localized response description = %q", operation.Responses["200"].Description)
	}
	if operation.Responses["200"].XDescription != operation.Responses["200"].Description {
		t.Fatalf("localized response x-description = %q, want %q", operation.Responses["200"].XDescription, operation.Responses["200"].Description)
	}
	if !schemaHasFieldDescription(operation.Responses["200"].Schema, "name") {
		t.Fatal("localized response schema omits the name field description")
	}
	for _, tag := range document.Tags {
		if tag.Name == "Man Pages" {
			t.Fatal("OpenAPI tag name was not localized")
		}
	}
}

func TestDocumentAtLanguageTranslatesAllHumanDescriptions(t *testing.T) {
	h := New("1.0.0", "https://example.test")
	english := h.DocumentAtLanguage("https://example.test", "en")
	spanish := h.DocumentAtLanguage("https://example.test", "es")
	missing := make([]string, 0)
	check := func(path, field, source, translated string) {
		if source == translated && len(source) > 8 && strings.ContainsAny(source, " .:;") {
			missing = append(missing, path+" "+field)
		}
	}
	check("info", "title", english.Info.Title, spanish.Info.Title)
	check("info", "description", english.Info.Description, spanish.Info.Description)
	if spanish.Info.XDescription != spanish.Info.Description {
		missing = append(missing, "info x-description")
	}
	for index, tag := range english.Tags {
		check("tag "+tag.Name, "name", tag.Name, spanish.Tags[index].Name)
		check("tag "+tag.Name, "description", tag.Description, spanish.Tags[index].Description)
		if spanish.Tags[index].XDescription != spanish.Tags[index].Description {
			missing = append(missing, "tag "+tag.Name+" x-description")
		}
	}
	for index, server := range english.Servers {
		if spanish.Servers[index].XDescription != spanish.Servers[index].Description {
			missing = append(missing, "server x-description")
		}
		check("server", "description", server.Description, spanish.Servers[index].Description)
	}
	var checkSchema func(string, *Schema, *Schema)
	checkSchema = func(path string, source, translated *Schema) {
		if source == nil || translated == nil {
			if source != translated {
				missing = append(missing, path+" schema")
			}
			return
		}
		check(path, "schema description", source.Description, translated.Description)
		if translated.XDescription != translated.Description {
			missing = append(missing, path+" schema x-description")
		}
		for name, property := range source.Properties {
			other, ok := translated.Properties[name]
			if !ok {
				missing = append(missing, path+"."+name+" schema")
				continue
			}
			propertyCopy, otherCopy := property, other
			checkSchema(path+"."+name, &propertyCopy, &otherCopy)
		}
		for name, property := range source.PatternProperties {
			other, ok := translated.PatternProperties[name]
			if !ok {
				missing = append(missing, path+"."+name+" pattern schema")
				continue
			}
			propertyCopy, otherCopy := property, other
			checkSchema(path+"."+name, &propertyCopy, &otherCopy)
		}
		checkSchema(path+" items", source.Items, translated.Items)
		checkSchema(path+" additional properties", source.AdditionalProperties, translated.AdditionalProperties)
		if len(source.OneOf) != len(translated.OneOf) {
			missing = append(missing, path+" oneOf schemas")
			return
		}
		for index := range source.OneOf {
			checkSchema(path+" oneOf", &source.OneOf[index], &translated.OneOf[index])
		}
	}
	for path, item := range english.Paths {
		localized := spanish.Paths[path]
		for method, operation := range operations(item) {
			other := operations(localized)[method]
			name := method + " " + path
			check(name, "summary", operation.Summary, other.Summary)
			check(name, "description", operation.Description, other.Description)
			check(name, "message", operation.Message, other.Message)
			if other.XDescription != other.Description {
				missing = append(missing, name+" x-description")
			}
			if operation.RequestBody != nil {
				otherBody := other.RequestBody
				if otherBody == nil {
					missing = append(missing, name+" request body")
				} else {
					check(name+" request body", "description", operation.RequestBody.Description, otherBody.Description)
					if otherBody.XDescription != otherBody.Description {
						missing = append(missing, name+" request body x-description")
					}
					for contentType, media := range operation.RequestBody.Content {
						otherMedia, ok := otherBody.Content[contentType]
						if !ok {
							missing = append(missing, name+" request body content "+contentType)
							continue
						}
						checkSchema(name+" request body "+contentType, media.Schema, otherMedia.Schema)
					}
				}
			}
			for index, parameter := range operation.Parameters {
				check(name+" parameter "+parameter.Name, "description", parameter.Description, other.Parameters[index].Description)
				if other.Parameters[index].XDescription != other.Parameters[index].Description {
					missing = append(missing, name+" parameter "+parameter.Name+" x-description")
				}
				checkSchema(name+" parameter "+parameter.Name, &parameter.Schema, &other.Parameters[index].Schema)
			}
			for status, response := range operation.Responses {
				localizedResponse := other.Responses[status]
				check(name+" response "+status, "description", response.Description, localizedResponse.Description)
				if localizedResponse.XDescription != localizedResponse.Description {
					missing = append(missing, name+" response "+status+" x-description")
				}
				checkSchema(name+" response "+status, response.Schema, localizedResponse.Schema)
				for contentType, media := range response.Content {
					localizedMedia, ok := localizedResponse.Content[contentType]
					if !ok {
						missing = append(missing, name+" response content "+contentType)
						continue
					}
					checkSchema(name+" response "+status+" "+contentType, media.Schema, localizedMedia.Schema)
				}
			}
		}
	}
	if len(missing) > 0 {
		if len(missing) > 20 {
			missing = missing[:20]
		}
		t.Fatalf("OpenAPI descriptions still use English fallbacks: %v", missing)
	}
}

func TestEveryOpenAPIDescriptionHasLocaleKeys(t *testing.T) {
	h := New("1.0.0", "https://example.test")
	keys := make(map[string]struct{})
	alternatives := make([][]string, 0)
	add := func(key string, value string) {
		if strings.TrimSpace(value) != "" {
			keys[key] = struct{}{}
		}
	}
	addAlternative := func(value string, candidates ...string) {
		if strings.TrimSpace(value) != "" {
			alternatives = append(alternatives, candidates)
		}
	}
	var addSchema func(*Schema, string)
	addSchema = func(schema *Schema, field string) {
		if schema == nil {
			return
		}
		if field != "" {
			keys["swagger.schema_fields."+field] = struct{}{}
		}
		for name, property := range schema.Properties {
			addSchema(&property, name)
		}
		for name, property := range schema.PatternProperties {
			addSchema(&property, name)
		}
		addSchema(schema.Items, field)
		addSchema(schema.AdditionalProperties, field)
		for index := range schema.OneOf {
			addSchema(&schema.OneOf[index], field)
		}
	}
	for _, route := range h.registry.Routes() {
		if route.Internal || !h.isAPIRoute(route.Path) {
			continue
		}
		add(swaggerOperationKey(route.OperationID, "summary"), route.Summary)
		add(swaggerOperationKey(route.OperationID, "description"), route.Description)
		add(swaggerOperationKey(route.OperationID, "message"), route.Message)
		add(swaggerOperationKey(route.OperationID, "graphql_excluded_reason"), route.GraphQLExcludedReason)
		for _, tag := range route.Tags {
			key := swaggerTagKey(tag)
			add(key+".name", tag)
			add(key+".description", tag)
		}
		for _, parameter := range routePathAndQueryParameters(route) {
			addAlternative(parameter.Description,
				swaggerOperationKey(route.OperationID, "parameters."+parameter.Name),
				"swagger.parameters."+parameter.Name,
			)
			addSchema(&parameter.Schema, "")
		}
		if route.RequestBody != nil {
			add(swaggerOperationKey(route.OperationID, "request_body"), route.RequestBody.Description)
			for _, media := range route.RequestBody.Content {
				addSchema(media.Schema, "")
			}
		}
		for status, response := range route.Responses {
			addAlternative(response.Description,
				swaggerOperationKey(route.OperationID, "responses."+status),
				"swagger.responses."+status,
			)
			addSchema(response.Schema, "")
			for _, media := range response.Content {
				addSchema(media.Schema, "")
			}
		}
	}
	for _, key := range []string{"swagger.info.title", "swagger.info.description", "swagger.server.current_request_origin"} {
		keys[key] = struct{}{}
	}
	for _, language := range i18n.RequiredLanguageCodes() {
		if language == "en" {
			continue
		}
		for key := range keys {
			if _, ok := swaggerLookup(language, key); !ok {
				t.Errorf("%s is missing OpenAPI translation key %s", language, key)
			}
		}
		for _, candidates := range alternatives {
			found := false
			for _, key := range candidates {
				if _, ok := swaggerLookup(language, key); ok {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s is missing OpenAPI translation alternatives %v", language, candidates)
			}
		}
	}
}

func schemaHasFieldDescription(schema *Schema, field string) bool {
	if schema == nil {
		return false
	}
	if property, exists := schema.Properties[field]; exists && property.Description == "Nombre" {
		return true
	}
	for _, property := range schema.Properties {
		copy := property
		if schemaHasFieldDescription(&copy, field) {
			return true
		}
	}
	for _, media := range schema.PatternProperties {
		copy := media
		if schemaHasFieldDescription(&copy, field) {
			return true
		}
	}
	return schemaHasFieldDescription(schema.Items, field) || schemaHasFieldDescription(schema.AdditionalProperties, field)
}

func TestAPIDocumentationListsEveryCanonicalOperation(t *testing.T) {
	documentation, err := os.ReadFile("../../docs/api.md")
	if err != nil {
		t.Fatalf("read API documentation: %v", err)
	}
	text := string(documentation)
	for _, route := range New("1.0.0", "https://example.test").Registry().Routes() {
		if !documentationListsRoute(text, route.Method, route.Path) {
			t.Errorf("API documentation does not list %s %s", route.Method, route.Path)
		}
	}
	for _, path := range []string{"/api/v1", "/api/swagger", "/api/graphql", "/api/healthz", "/server/docs/swagger", "/server/docs/graphql"} {
		if !strings.Contains(text, "`"+path+"`") && !strings.Contains(text, "`"+path+" ") {
			t.Errorf("API documentation does not describe required API alias or public docs route %s", path)
		}
	}
}

func TestContactRequestSchemaMatchesReportAndReviewSteps(t *testing.T) {
	contact, ok := New("1.0.0", "https://example.test").Registry().Lookup(http.MethodPost, "/api/v1/server/contact")
	if !ok || contact.RequestSchema == nil {
		t.Fatal("contact request contract is missing")
	}
	schema := contact.RequestSchema
	if !reflect.DeepEqual(schema.Required, []string{"name", "email", "form_token"}) {
		t.Fatalf("base required fields = %#v", schema.Required)
	}
	if !reflect.DeepEqual(schema.Properties["type"].Enum, []string{"abuse", "dmca", "privacy"}) {
		t.Fatalf("report type enum = %#v", schema.Properties["type"].Enum)
	}
	if !reflect.DeepEqual(schema.Properties["step"].Enum, []string{"submit", "confirm", "edit"}) || schema.Properties["step"].Default != "submit" {
		t.Fatalf("step schema = %+v", schema.Properties["step"])
	}
	for _, field := range []string{"review_token", "confirmed"} {
		condition := schema.Properties[field].RequiredWhen
		if condition == nil || condition.Field != "step" || condition.Equals != "confirm" {
			t.Errorf("%s required_when = %+v, want step=confirm", field, condition)
		}
	}
	if len(schema.OneOf) != 12 {
		t.Fatalf("contact request variants = %d, want CAPTCHA proof alternatives for reports and security mode across submit and confirm", len(schema.OneOf))
	}
	for index, variant := range schema.OneOf {
		if variant.Type != "object" || len(variant.Required) == 0 {
			t.Errorf("contact request variant %d is incomplete: %+v", index, variant)
		}
	}
	for _, field := range []string{"reported_url", "reason", "copyrighted_work", "good_faith", "accuracy", "signature", "request_kind", "component", "severity", "summary", "steps_to_reproduce", "impact", "credit_preference", "coordinated_agreement"} {
		if _, ok := schema.Properties[field]; !ok {
			t.Errorf("contact schema omits conditional field %q", field)
		}
	}
	for _, field := range []string{"captcha_id", "captcha_answer", "captcha_response"} {
		if _, ok := schema.Properties[field]; !ok {
			t.Errorf("contact schema omits API CAPTCHA field %q", field)
		}
	}
	if _, ok := schema.Properties["captcha"]; ok {
		t.Error("contact API schema exposes the browser-only captcha field")
	}
}

func TestRouteContractsSeparatePathParamsFromQueryParameters(t *testing.T) {
	route, ok := New("1.0.0", "https://example.test").Registry().Lookup(http.MethodGet, "/api/v1/man/linux/1/ls")
	if !ok {
		t.Fatal("manual-page route contract is missing")
	}
	want := []string{"name", "os", "section"}
	if len(route.PathParams) != len(want) {
		t.Fatalf("path parameter schemas = %#v, want %v", route.PathParams, want)
	}
	for _, name := range want {
		parameter, exists := route.PathParams[name]
		if !exists || parameter.In != "path" || parameter.Name != name || !parameter.Required || parameter.Schema.Type != "string" {
			t.Errorf("path parameter %q = %+v, found=%t", name, parameter, exists)
		}
	}
	for _, parameter := range route.Parameters {
		if parameter.In == "path" {
			t.Errorf("path parameter %q was duplicated in query parameter list", parameter.Name)
		}
	}
}

func documentationListsRoute(documentation, method, path string) bool {
	for _, line := range strings.Split(documentation, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "|") {
			continue
		}
		methodFound, pathFound := false, false
		for _, rawCell := range strings.Split(line, "|") {
			cell := strings.Trim(strings.TrimSpace(rawCell), "`")
			for _, value := range strings.Split(cell, ",") {
				if strings.TrimSpace(value) == method {
					methodFound = true
				}
			}
			if cell == path || strings.HasPrefix(cell, path+"?") {
				pathFound = true
			}
		}
		if methodFound && pathFound {
			return true
		}
	}
	return false
}

func TestAPIDocumentationListsBrowserFormActions(t *testing.T) {
	documentation, err := os.ReadFile("../../docs/api.md")
	if err != nil {
		t.Fatalf("read API documentation: %v", err)
	}
	for _, route := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/server/ccpa"},
		{http.MethodPost, "/server/consent"},
		{http.MethodPost, "/server/contact"},
		{http.MethodPost, "/server/preferences"},
		{http.MethodPost, "/server/preferences/bookmarks/import"},
		{http.MethodPost, "/server/preferences/sync"},
		{http.MethodGet, "/server/preferences/sync/import"},
		{http.MethodPost, "/server/preferences/token/reveal"},
		{http.MethodPost, "/server/preferences/token/rotate"},
		{http.MethodPost, "/server/preferences/token/revoke"},
		{http.MethodPost, "/server/preferences/token/restore"},
		{http.MethodPost, "/server/preferences/token/forget"},
		{http.MethodPost, "/server/preferences/token/create"},
		{http.MethodPost, "/server/preferences/tokens"},
		{http.MethodPost, "/server/preferences/tokens/{id}/reveal"},
		{http.MethodPost, "/server/preferences/tokens/{id}/rotate"},
		{http.MethodPost, "/server/preferences/tokens/{id}/update"},
		{http.MethodPost, "/server/preferences/tokens/{id}/revoke"},
	} {
		if !documentationListsRoute(string(documentation), route.method, route.path) {
			t.Errorf("API documentation does not list browser action %s %s", route.method, route.path)
		}
	}
}

type recursiveSchemaNode struct {
	Child    *recursiveSchemaNode  `json:"child,omitempty"`
	Children []recursiveSchemaNode `json:"children,omitempty"`
}

type recursiveSchemaMap map[string]recursiveSchemaMap

func TestSchemaForTypeStopsRecursiveTypes(t *testing.T) {
	nodeSchema := schemaForType(reflect.TypeOf(recursiveSchemaNode{}))
	child := nodeSchema.Properties["child"]
	if child.Type != "object" || !child.Nullable || len(child.Properties) != 0 {
		t.Fatalf("recursive pointer schema = %+v, want a nullable object boundary", child)
	}
	children := nodeSchema.Properties["children"]
	if children.Type != "array" || children.Items == nil || children.Items.Type != "object" {
		t.Fatalf("recursive slice schema = %+v, want an array with an object item boundary", children)
	}

	mapSchema := schemaForType(reflect.TypeOf(recursiveSchemaMap{}))
	if mapSchema.Type != "object" || mapSchema.AdditionalProperties == nil || mapSchema.AdditionalProperties.Type != "object" {
		t.Fatalf("recursive map schema = %+v, want an object with an object value boundary", mapSchema)
	}
}

func TestEveryOpenAPIOperationHasCompleteRouteContractMetadata(t *testing.T) {
	h := New("1.2.3", "https://example.com")
	for path, item := range h.DocumentAt("https://example.com").Paths {
		for method, operation := range operations(item) {
			if operation.OperationID == "" {
				t.Errorf("%s %s has no operation ID", method, path)
				continue
			}
			if operation.Summary == "" || operation.Description == "" || operation.RequestModel == "" || operation.ResponseModel == "" || operation.Message == "" {
				t.Errorf("%s %s has incomplete summary, description, model, or message metadata: %+v", method, path, operation)
			}
			if operation.GraphQLField == "" && operation.GraphQLExcludedReason == "" {
				t.Errorf("%s %s has neither a GraphQL field nor an AI.md exclusion reason", method, path)
			}
			route, ok := h.Registry().Lookup(method, path)
			if !ok {
				t.Errorf("%s %s has no canonical Route definition", method, path)
				continue
			}
			request := route.Request
			response := route.Response
			if request == nil || reflect.TypeOf(request).Kind() != reflect.Struct {
				t.Errorf("%s %s has no concrete request struct", method, path)
			} else if operation.RequestModel != reflect.TypeOf(request).Name() {
				t.Errorf("%s %s request model name = %q, want %q", method, path, operation.RequestModel, reflect.TypeOf(request).Name())
			}
			if response == nil {
				t.Errorf("%s %s has no concrete response model", method, path)
			} else {
				responseType := reflect.TypeOf(response)
				responseModelName := responseType.Name()
				if responseType.Kind() == reflect.Slice || responseType.Kind() == reflect.Array {
					responseModelName = "[]" + responseType.Elem().Name()
				}
				if operation.ResponseModel != responseModelName {
					t.Errorf("%s %s response model name = %q, want %q", method, path, operation.ResponseModel, responseModelName)
				}
			}
			if operation.Primary != "" && !modelHasJSONPath(reflect.TypeOf(response), operation.Primary) {
				t.Errorf("%s %s primary path %q is absent from response model %s", method, path, operation.Primary, operation.ResponseModel)
			}
			for status, documented := range operation.Responses {
				if documented.Schema == nil && len(documented.Content) == 0 && status != "204" {
					t.Errorf("%s %s response %s has no model schema: %#v", method, path, status, documented)
				}
				for mediaType, content := range documented.Content {
					if content.Schema == nil {
						t.Errorf("%s %s response %s media type %s has no schema", method, path, status, mediaType)
					}
				}
			}
			for _, parameter := range operation.Parameters {
				if parameter.Description == "" || parameter.Schema.Type == "" {
					t.Errorf("%s %s parameter %q lacks a description or schema", method, path, parameter.Name)
				}
			}
			if operation.RequestBody != nil {
				for contentType, content := range operation.RequestBody.Content {
					if content.Schema == nil {
						t.Errorf("%s %s request body %s has no model schema", method, path, contentType)
					}
				}
			}
		}
	}
}

func TestBrowseOpenAPIParametersMatchEachRoute(t *testing.T) {
	h := New("1.2.3", "https://example.com")
	for path, want := range map[string]map[string]bool{
		"/api/v1/browse":           {"query:page": true},
		"/api/v1/browse/{section}": {"path:section": true, "query:page": true},
		"/api/v1/browse/os/{os}":   {"path:os": true, "query:page": true},
	} {
		operation := h.DocumentAt("https://example.com").Paths[path].Get
		if operation == nil {
			t.Fatalf("GET %s is missing", path)
		}
		got := make(map[string]bool, len(operation.Parameters))
		for _, parameter := range operation.Parameters {
			got[parameter.In+":"+parameter.Name] = true
		}
		if len(got) != len(want) {
			t.Errorf("GET %s parameters = %v, want %v", path, got, want)
			continue
		}
		for parameter := range want {
			if !got[parameter] {
				t.Errorf("GET %s parameters = %v, missing %s", path, got, parameter)
			}
		}
	}
}

func TestSharedRouteContractCarriesOpenAPIMetadataAndDynamicFields(t *testing.T) {
	h := New("1.2.3", "https://example.com")
	search, ok := h.Registry().Lookup(http.MethodGet, "/api/v1/search")
	if !ok || search.Primary != "results" || len(search.PrimaryFields) == 0 || search.Message == "" || search.ResponseModel != "SearchResponse" || search.ResponseSchemas["200"] == nil {
		t.Fatalf("search route contract lost response and text metadata: %+v, found=%t", search, ok)
	}
	manPage, ok := h.Registry().Lookup(http.MethodGet, "/api/v1/man/ls")
	if !ok || manPage.ResponseSchemas["200"] == nil {
		t.Fatalf("man-page response schema missing from route contract: %+v, found=%t", manPage, ok)
	}
	for _, field := range []string{"source_url", "source_revision", "source_license", "source_license_url"} {
		if _, found := manPage.ResponseSchemas["200"].Properties[field]; !found {
			t.Errorf("OpenAPI man-page schema omits provenance field %q", field)
		}
	}
	route, ok := h.Registry().Lookup(http.MethodPost, "/api/v1/server/preferences")
	if !ok || route.OperationID != "postServerPreferences" || route.Description == "" || route.Visibility != "browser-only" || route.Auth == "" || route.Message == "" || route.RequestSchema == nil {
		t.Fatalf("preference route contract is incomplete: %+v, found=%t", route, ok)
	}
	if len(route.RequestSchema.PatternProperties) != 1 {
		t.Fatalf("dynamic preference request fields missing from shared contract: %+v", route.RequestSchema)
	}
	errorSchema := route.ResponseSchemas["400"]
	if errorSchema == nil {
		t.Fatalf("preference validation error schema is missing: %+v", route.ResponseSchemas)
	}
	errorDetails, hasDetails := errorSchema.Properties["details"]
	if !hasDetails || errorDetails.Type != "object" || errorDetails.AdditionalProperties == nil {
		t.Fatalf("canonical error details schema is missing: %+v", errorSchema.Properties)
	}
	readPreferences, ok := h.Registry().Lookup(http.MethodGet, "/api/v1/server/preferences")
	if !ok || readPreferences.ResponseSchemas["200"] == nil {
		t.Fatalf("preference response contract is missing: %+v, found=%t", readPreferences, ok)
	}
	responseData := readPreferences.ResponseSchemas["200"].Properties["data"]
	responsePrefs := responseData.Properties["prefs"]
	if len(responsePrefs.PatternProperties) != 1 || responsePrefs.AdditionalProperties == nil || responsePrefs.AdditionalProperties.Type != "string" {
		t.Fatalf("dynamic preference response fields missing from shared contract: %+v", responsePrefs)
	}
	contact, ok := h.Registry().Lookup(http.MethodPost, "/api/v1/server/contact")
	if !ok || contact.RequestSchema == nil {
		t.Fatalf("contact request route contract missing schema: %+v, found=%t", contact, ok)
	}
	condition := contact.RequestSchema.Properties["copyrighted_work"].RequiredWhen
	if condition == nil || condition.Field != "type" || condition.Equals != "dmca" {
		t.Fatalf("conditional DMCA field requirement missing from shared route contract: %+v", condition)
	}
	graphQL, ok := h.Registry().Lookup(http.MethodGet, "/api/v1/server/graphql")
	if !ok || len(graphQL.Parameters) == 0 || graphQL.Parameters[0].Name != "query" || graphQL.RequestSchemas != nil {
		t.Fatalf("GraphQL GET route contract lost query parameters: %+v, found=%t", graphQL, ok)
	}
	graphQLTransport, ok := h.Registry().Lookup(http.MethodPost, "/api/v1/server/graphql")
	if !ok || !strings.Contains(graphQLTransport.GraphQLExcludedReason, "transport operation") {
		t.Fatalf("GraphQL transport exclusion reason missing from contract: %+v, found=%t", graphQLTransport, ok)
	}
	ownerRead, ok := h.Registry().Lookup(http.MethodGet, "/api/v1/server/preferences/tokens")
	if !ok || !strings.Contains(ownerRead.GraphQLExcludedReason, "requires authentication") {
		t.Fatalf("owner-only GraphQL exclusion reason missing from contract: %+v, found=%t", ownerRead, ok)
	}
	alias, ok := h.Registry().Lookup(http.MethodGet, "/api/healthz")
	if !ok || alias.OperationID != "getHealthzAlias" || alias.ResponseSchemas["200"] == nil {
		t.Fatalf("unversioned health alias contract is incomplete: %+v, found=%t", alias, ok)
	}
	if alias.GraphQLField != "health" {
		t.Fatalf("unversioned health alias maps to GraphQL field %q, want health", alias.GraphQLField)
	}
}

func TestBrowserReportsOpenAPIRouteContract(t *testing.T) {
	h := New("1.2.3", "https://example.com")
	path := "/api/v1/server/reports/{name}"
	item, ok := h.DocumentAt("https://example.com").Paths[path]
	if !ok || item.Post == nil {
		t.Fatalf("browser report operation is missing from OpenAPI")
	}
	operation := item.Post
	if operation.OperationID != "postServerReportsName" || len(operation.Parameters) != 1 || operation.Parameters[0].Name != "name" || !operation.Parameters[0].Required {
		t.Fatalf("browser report operation metadata = %+v", operation)
	}
	if got := operation.Parameters[0].Schema.Enum; strings.Join(got, ",") != "csp,nel,default,deprecation,intervention,crash,error" {
		t.Errorf("report names = %v", got)
	}
	if operation.RequestBody == nil || operation.RequestBody.Content["application/csp-report"].Schema == nil ||
		operation.RequestBody.Content["application/reports+json"].Schema == nil || operation.RequestBody.Content["application/json"].Schema == nil {
		t.Errorf("browser report request content is incomplete: %+v", operation.RequestBody)
	}
	for _, status := range []string{"204", "415", "429"} {
		if _, ok := operation.Responses[status]; !ok {
			t.Errorf("browser report operation is missing %s response", status)
		}
	}
	if route, ok := h.Registry().Lookup(http.MethodPost, path); !ok || route.MCPAllowed || route.Listed {
		t.Errorf("browser report registry route = %+v, %t", route, ok)
	}
}

func TestCanonicalRegistryCoversProjectAndTemplateAPIRoutes(t *testing.T) {
	h := New("1.2.3", "https://example.com")
	want := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/browse"},
		{http.MethodGet, "/api/v1/browse/{section}"},
		{http.MethodGet, "/api/v1/browse/os/{os}"},
		{http.MethodGet, "/api/v1/man/{name}"},
		{http.MethodGet, "/api/v1/man/{section}/{name}"},
		{http.MethodGet, "/api/v1/man/{os}/{section}/{name}"},
		{http.MethodGet, "/api/v1/man/{lang}/{os}/{section}/{name}"},
		{http.MethodGet, "/api/v1/compare/{name}"},
		{http.MethodGet, "/api/v1/compare/{section}/{name}"},
		{http.MethodGet, "/api/v1/whatis/{name}"},
		{http.MethodGet, "/api/v1/tldr/{name}"},
		{http.MethodGet, "/api/v1/cli/binaries/{filename}"},
		{http.MethodPost, "/api/v1/server/reports/{name}"},
		{http.MethodGet, "/api/swagger"},
		{http.MethodGet, "/api/graphql"},
		{http.MethodPost, "/api/graphql"},
		{http.MethodGet, "/api/healthz"},
		{http.MethodPost, "/api/mcp"},
		{http.MethodPost, "/api/v1/server/mcp"},
		{http.MethodPost, "/mcp"},
	}
	for _, route := range want {
		if _, ok := h.Registry().Lookup(route.method, route.path); !ok {
			t.Errorf("canonical registry is missing %s %s", route.method, route.path)
		}
	}
	binaryRoute, ok := h.Registry().Lookup(http.MethodGet, "/api/v1/cli/binaries/{filename}")
	if !ok || binaryRoute.Binary != "application/octet-stream" || !binaryRoute.PathParams["filename"].Required {
		t.Errorf("CLI binary route contract is incomplete: %+v, found=%t", binaryRoute, ok)
	}
	binaryOperation := h.DocumentAt("https://example.com").Paths["/api/v1/cli/binaries/{filename}"].Get
	if binaryOperation == nil || binaryOperation.Responses["200"].Content["application/octet-stream"].Schema == nil {
		t.Error("OpenAPI document is missing the CLI binary response schema")
	}
	for _, path := range []string{"/api/swagger", "/api/graphql", "/api/healthz", "/api/mcp"} {
		if _, ok := h.DocumentAt("https://request.example").Paths[path]; !ok {
			t.Errorf("OpenAPI document is missing compatibility alias %s", path)
		}
	}
	if _, ok := h.DocumentAt("https://request.example").Paths["/mcp"]; !ok {
		t.Error("root MCP API alias is missing from the OpenAPI path document")
	}
}

func TestWildcardMountedMCPAliasesRemainInCanonicalRegistry(t *testing.T) {
	h := New("1.2.3", "https://example.com")
	h.SyncRoutes([]string{"* /api/mcp", "* /mcp"})
	for _, path := range []string{"/api/mcp", "/mcp"} {
		if _, ok := h.Registry().Lookup(http.MethodPost, path); !ok {
			t.Errorf("wildcard-mounted MCP alias %s was removed from the registry", path)
		}
	}
	if _, ok := h.DocumentAt("https://example.com").Paths["/api/mcp"]; !ok {
		t.Error("wildcard-mounted API MCP alias was removed from OpenAPI")
	}
}

func modelHasJSONPath(modelType reflect.Type, fieldPath string) bool {
	for _, name := range strings.Split(fieldPath, ".") {
		for modelType != nil && modelType.Kind() == reflect.Pointer {
			modelType = modelType.Elem()
		}
		if modelType == nil || modelType.Kind() != reflect.Struct {
			return false
		}
		found := false
		for index := 0; index < modelType.NumField(); index++ {
			field := modelType.Field(index)
			jsonName := strings.Split(field.Tag.Get("json"), ",")[0]
			if jsonName == name {
				modelType = field.Type
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func TestNewWithAPIVersionUsesConfiguredPrefix(t *testing.T) {
	h := NewWithAPIVersion("1.2.3", "https://example.com", "v12")
	if _, ok := h.DocumentAt("https://example.com").Paths["/api/v12/server/healthz"]; !ok {
		t.Fatal("versioned health operation is missing from OpenAPI")
	}
	for path := range h.DocumentAt("https://example.com").Paths {
		if strings.HasPrefix(path, "/api/v1/") || path == "/api/v1" {
			t.Errorf("default API path %q remains in v12 OpenAPI", path)
		}
	}
}

func TestReconcileMountedRoutesRemovesOperationsAbsentFromRouter(t *testing.T) {
	h := New("1.2.3", "https://example.com")
	h.ReconcileMountedRoutes([]MountedOperation{
		{Method: http.MethodGet, Path: "/api/v1/server/healthz"},
		{Method: http.MethodGet, Path: "/api/v1/search"},
	})
	if _, ok := h.DocumentAt("https://example.com").Paths["/api/v1/server/healthz"]; !ok {
		t.Fatal("mounted health route was removed from OpenAPI")
	}
	if _, ok := h.DocumentAt("https://example.com").Paths["/api/v1/search"]; !ok {
		t.Fatal("mounted search route was removed from OpenAPI")
	}
	if _, ok := h.DocumentAt("https://example.com").Paths["/api/v1/server/preferences"]; ok {
		t.Fatal("unmounted preference route remained in OpenAPI")
	}
	if _, ok := h.Registry().Lookup(http.MethodGet, "/api/v1/search"); !ok {
		t.Fatal("mounted search route was not added to the shared registry")
	}
}

func TestListedEndpointsUseLiveVersionedOperationsAndSummaries(t *testing.T) {
	h := NewWithAPIVersion("1.2.3", "https://example.com", "v2")
	h.SyncRoutes([]string{"GET /api/v2/server/healthz", "GET /api/v2/server/metrics", "POST /api/v2/server/mcp"})
	endpoints := h.ListedEndpoints()
	seenHealth, seenMCP, seenMetrics := false, false, false
	for _, endpoint := range endpoints {
		switch endpoint.Path {
		case "/api/v2/server/healthz":
			seenHealth = endpoint.Method == http.MethodGet && endpoint.Summary == "Health check" && endpoint.Auth == "none"
		case "/api/v2/server/mcp":
			seenMCP = endpoint.Auth == "Bearer token required"
		case "/api/v2/server/metrics":
			seenMetrics = true
		}
	}
	if !seenHealth || !seenMCP || seenMetrics {
		t.Fatalf("listed endpoints health=%t mcp=%t metrics=%t: %#v", seenHealth, seenMCP, seenMetrics, endpoints)
	}
}

func TestListedEndpointsExposeExplicitAuthAndCompleteSchemas(t *testing.T) {
	h := New("1.2.3", "https://example.com")
	endpoints := h.ListedEndpoints()
	var contact, mcp *ListedEndpoint
	for index := range endpoints {
		endpoint := &endpoints[index]
		switch endpoint.Path {
		case "/api/v1/server/contact":
			if endpoint.Method == http.MethodPost {
				contact = endpoint
			}
		case "/api/v1/server/mcp":
			mcp = endpoint
		}
	}
	if contact == nil || mcp == nil {
		t.Fatalf("listed contact or MCP operation missing: contact=%v mcp=%v", contact, mcp)
	}
	if mcp.Auth != "Bearer token required" {
		t.Errorf("MCP auth = %q, want explicit token requirement", mcp.Auth)
	}
	if len(contact.RequestDetails) == 0 || !strings.Contains(strings.Join(contact.RequestDetails, "\n"), `"properties"`) {
		t.Errorf("contact request details omit the complete request body schema: %#v", contact.RequestDetails)
	}
	responses := strings.Join(contact.ResponseDetails, "\n")
	if !strings.Contains(responses, "schema={") || !strings.Contains(responses, `"properties"`) {
		t.Errorf("contact response details omit the response schema: %#v", contact.ResponseDetails)
	}
}

func TestMCPToolsUseOpenAPIOperationsAndExcludePreferences(t *testing.T) {
	h := New("1.2.3", "https://example.com")
	tools := h.MCPTools()
	if len(tools) == 0 {
		t.Fatal("MCP tool list is empty")
	}
	seen := map[string]bool{}
	for _, tool := range tools {
		if tool.Name == "" || tool.Description == "" || tool.InputSchema.Type != "object" {
			t.Errorf("incomplete MCP tool metadata: %#v", tool)
		}
		if tool.InputSchema.AdditionalProperties {
			t.Errorf("MCP tool %q accepts undocumented top-level arguments", tool.Name)
		}
		if seen[tool.Name] {
			t.Errorf("duplicate MCP operationId %q", tool.Name)
		}
		seen[tool.Name] = true
		if strings.Contains(tool.Path, "/server/preferences") || strings.HasSuffix(tool.Path, "/server/mcp") {
			t.Errorf("excluded route exposed as a tool: %s", tool.Path)
		}
	}
	if !seen["getServerHealthz"] {
		t.Error("MCP tools do not include the health API operation")
	}
	graphQLPost := h.DocumentAt("https://example.com").Paths["/api/v1/server/graphql"].Post
	if graphQLPost == nil || graphQLPost.RequestBody == nil {
		t.Fatal("OpenAPI registry omitted the GraphQL POST request schema")
	}
	encoded, err := json.Marshal(h.DocumentAt("https://example.com"))
	if err != nil || !strings.Contains(string(encoded), `"requestBody"`) {
		t.Fatalf("OpenAPI document omitted the GraphQL POST request schema: %v", err)
	}
	for _, name := range []string{"postServerGraphql"} {
		var found *MCPTool
		for i := range tools {
			if tools[i].Name == name {
				found = &tools[i]
				break
			}
		}
		if found == nil {
			t.Errorf("MCP tool %q is missing", name)
			continue
		}
		if found.InputSchema.AdditionalProperties {
			t.Errorf("MCP tool %q accepts undocumented top-level arguments", name)
		}
		if query, ok := found.InputSchema.Properties["query"]; !ok || query["type"] != "string" {
			t.Errorf("MCP tool %q has no query string schema: %#v", name, found.InputSchema)
		}
		if variables, ok := found.InputSchema.Properties["variables"]; !ok || variables["type"] != "object" {
			t.Errorf("MCP tool %q has no variables object schema: %#v", name, found.InputSchema)
		}
		queryRequired := false
		for _, required := range found.InputSchema.Required {
			queryRequired = queryRequired || required == "query"
		}
		if !queryRequired {
			t.Errorf("MCP tool %q does not require its query: %#v", name, found.InputSchema.Required)
		}
		encodedTool, err := json.Marshal(found)
		if err != nil || !strings.Contains(string(encodedTool), `"additionalProperties":false`) {
			t.Errorf("MCP tool %q schema does not close undocumented arguments: %v", name, err)
		}
	}
	var graphQLGet *MCPTool
	for i := range tools {
		if tools[i].Name == "getServerGraphql" {
			graphQLGet = &tools[i]
			break
		}
	}
	if graphQLGet == nil || graphQLGet.InputSchema.Properties["query"]["type"] != "string" {
		t.Fatalf("GraphQL GET MCP tool has no query argument schema: %#v", graphQLGet)
	}
	queryRequired := false
	for _, required := range graphQLGet.InputSchema.Required {
		queryRequired = queryRequired || required == "query"
	}
	if !queryRequired {
		t.Errorf("GraphQL GET MCP tool does not require query: %#v", graphQLGet.InputSchema.Required)
	}
}

func TestSyncRoutesExcludesInternalMetricsFromOpenAPIAndMCP(t *testing.T) {
	h := New("1.2.3", "https://example.com")
	paths := []string{
		"/api/v1/server/healthz", "/api/v1/search",
		"/server/metrics", "/server/metrics/prometheus", "/server/metrics/grafana", "/server/metrics/loki",
		"/api/v1/server/metrics", "/api/v1/server/metrics/prometheus", "/api/v1/server/metrics/grafana", "/api/v1/server/metrics/loki",
		"/api/metrics", "/api/metrics/prometheus", "/api/metrics/grafana", "/api/metrics/loki",
		"/metrics", "/metrics/prometheus", "/metrics/grafana", "/metrics/loki",
	}
	mounted := make([]MountedOperation, 0, len(paths))
	for _, path := range paths {
		mounted = append(mounted, MountedOperation{Method: http.MethodGet, Path: path})
	}
	h.ReconcileMountedRoutes(mounted)
	for _, path := range paths {
		if strings.Contains(path, "/metrics") && strings.HasPrefix(path, "/api/v1/") {
			if _, exists := h.DocumentAt("https://example.com").Paths[path]; exists {
				t.Errorf("internal metrics path %q appears in OpenAPI", path)
			}
		}
		if !strings.Contains(path, "/metrics") {
			continue
		}
		route, ok := h.Registry().Lookup(http.MethodGet, path)
		if !ok || !route.Internal || route.Listed || route.MCPAllowed || route.Auth == "" {
			t.Errorf("internal metrics route %q has incomplete registry metadata: %+v, found=%t", path, route, ok)
		}
	}
	if _, ok := h.Registry().Lookup(http.MethodGet, "/server/metrics/grafana"); !ok {
		t.Fatal("mounted metrics route was not added to the shared route registry")
	}
	for _, endpoint := range h.ListedEndpoints() {
		if strings.Contains(endpoint.Path, "/metrics") {
			t.Errorf("internal metrics path %q appears in public discovery", endpoint.Path)
		}
	}
	for _, tool := range h.MCPTools() {
		if strings.Contains(tool.Path, "/metrics") {
			t.Errorf("internal metrics path %q appears as an MCP tool", tool.Path)
		}
	}
	if _, ok := h.Registry().Lookup(http.MethodGet, "/api/v1/search"); !ok {
		t.Fatal("reconciling metrics routes removed the public API contract")
	}
	if auth, ok := metricsRouteAuth("/metrics/loki", "v1"); !ok || auth != "Bearer token (loki)" {
		t.Fatalf("Loki route auth = %q, found=%t", auth, ok)
	}
	if _, ok := metricsRouteAuth("/api/v1/reports/metrics", "v1"); ok {
		t.Fatal("an unrelated route was classified as an internal metrics endpoint")
	}
}

func TestMetricsPathSegmentDoesNotOverridePublicRouteContract(t *testing.T) {
	h := New("1.2.3", "https://example.com")
	path := "/api/v1/reports/metrics"
	if err := h.Registry().Add(Route{
		Method: http.MethodGet, Path: path,
		Operation: Operation{
			OperationID: "getMetricsReport", Summary: "Metrics report",
			Responses: map[string]Response{"200": {Description: "Metrics report"}},
			Auth:      "none", Visibility: "public", Listed: true, MCPAllowed: true,
		},
		Request: model.APIEmptyRequest{}, Response: model.APIMetricsResponse{},
	}); err != nil {
		t.Fatalf("add explicit public route contract: %v", err)
	}
	h.ReconcileMountedRoutes([]MountedOperation{{Method: http.MethodGet, Path: path}})
	route, ok := h.Registry().Lookup(http.MethodGet, path)
	if !ok || route.Internal || !route.Listed || !route.MCPAllowed {
		t.Fatalf("explicit public route contract was overridden: %+v, found=%t", route, ok)
	}
	foundListed, foundMCP := false, false
	for _, endpoint := range h.ListedEndpoints() {
		foundListed = foundListed || endpoint.Path == path
	}
	for _, tool := range h.MCPTools() {
		foundMCP = foundMCP || tool.Path == path
	}
	if !foundListed || !foundMCP {
		t.Fatalf("metrics-segment route visibility: listed=%t MCP=%t", foundListed, foundMCP)
	}
}

func TestExplicitRouteContractsDriveDiscoveryAndMCP(t *testing.T) {
	h := New("1.2.3", "https://example.com")
	h.SyncRoutes([]string{
		"GET /api/v1/search",
		"GET /api/v1/server/preferences/sync",
		"GET /api/v1/server/preferences/tokens",
		"POST /api/v1/operator/catalog/reindex",
		"GET /api/v1/server/metrics",
	})
	search := h.DocumentAt("https://example.com").Paths["/api/v1/search"].Get
	if search == nil || search.Visibility != "public" || !search.Listed || !search.MCPAllowed || search.ResponseModel != "SearchResponse" || len(search.PrimaryFields) == 0 {
		t.Fatalf("search route metadata = %+v", search)
	}
	syncPreference := h.DocumentAt("https://example.com").Paths["/api/v1/server/preferences/sync"].Get
	if syncPreference == nil || syncPreference.Visibility != "browser-only" || syncPreference.Listed || syncPreference.MCPAllowed {
		t.Fatalf("preference sync route metadata = %+v", syncPreference)
	}
	tokens := h.DocumentAt("https://example.com").Paths["/api/v1/server/preferences/tokens"].Get
	if tokens == nil || tokens.Visibility != "browser-only" || !tokens.Listed || tokens.MCPAllowed {
		t.Fatalf("token management route metadata = %+v", tokens)
	}
	encoded, err := json.Marshal(h.DocumentAt("https://example.com"))
	if err != nil {
		t.Fatalf("marshal OpenAPI contract: %v", err)
	}
	if !strings.Contains(string(encoded), `"x-casman-listed":false`) || !strings.Contains(string(encoded), `"x-casman-mcp-allowed":false`) {
		t.Fatalf("OpenAPI document omitted explicit false contract values: %s", encoded)
	}
	for path, item := range h.DocumentAt("https://example.com").Paths {
		for method, operation := range operations(item) {
			if operation.OperationID == "" || operation.Auth == "" || operation.Visibility == "" {
				t.Errorf("operation %s %s is missing explicit route contract: %+v", method, path, operation)
			}
		}
	}
	if _, exists := h.DocumentAt("https://example.com").Paths["/api/v1/operator/catalog/reindex"]; exists {
		t.Fatal("route without an OpenAPI contract was added to the specification")
	}
	if _, exists := h.DocumentAt("https://example.com").Paths["/api/v1/server/metrics"]; exists {
		t.Fatal("internal metrics route appeared in the OpenAPI route registry")
	}
	for _, endpoint := range h.ListedEndpoints() {
		if endpoint.Path == "/api/v1/search" && (endpoint.ResponseModel != "SearchResponse" || len(endpoint.PrimaryFields) == 0) {
			t.Fatalf("discovery metadata lost route response model: %+v", endpoint)
		}
		if endpoint.Path == "/api/v1/server/preferences/sync" {
			t.Fatalf("browser-only preference route was advertised: %+v", endpoint)
		}
	}
	for _, tool := range h.MCPTools() {
		if strings.Contains(tool.Path, "/server/preferences") || strings.Contains(tool.Path, "/server/metrics") {
			t.Fatalf("restricted route was exposed as an MCP tool: %+v", tool)
		}
		if tool.Name == "postOperatorCatalogReindex" {
			t.Fatalf("unclassified operator route was exposed as an MCP tool: %+v", tool)
		}
	}
}

func TestOperationIDDoesNotDetermineRouteContract(t *testing.T) {
	h := New("1.2.3", "https://example.com")
	route, ok := h.Registry().Lookup(http.MethodGet, "/api/v1/search")
	if !ok {
		t.Fatal("search route is missing")
	}
	contract := route.Operation
	route.OperationID = "postOperatorArbitrary"
	if err := h.Registry().Update(route); err != nil {
		t.Fatalf("update route operation ID: %v", err)
	}
	updated, ok := h.Registry().Lookup(http.MethodGet, "/api/v1/search")
	if !ok || updated.Visibility != contract.Visibility || updated.Listed != contract.Listed || updated.MCPAllowed != contract.MCPAllowed || updated.OperatorOnly != contract.OperatorOnly || updated.Auth != contract.Auth {
		t.Fatalf("operation ID changed explicit route contract: %+v", updated)
	}
}

func TestRouteRegistryUpdatesDriveOpenAPIAndDiscovery(t *testing.T) {
	h := New("1.2.3", "https://example.com")
	registry := h.Registry()
	route, ok := registry.Lookup(http.MethodGet, "/api/v1/search")
	if !ok {
		t.Fatal("search route contract is missing")
	}
	route.Summary = "Canonical registry summary"
	route.Description = "Canonical registry description"
	route.Message = "Canonical registry message"
	if err := registry.Update(route); err != nil {
		t.Fatalf("update route contract: %v", err)
	}
	operation := h.DocumentAt("https://request.example").Paths[route.Path].Get
	if operation == nil || operation.Summary == route.Summary || operation.Description == route.Description || operation.Message == route.Message {
		t.Fatalf("runtime OpenAPI document did not use the embedded snapshot: %+v", operation)
	}
	candidate := h.generateSpec().Paths[route.Path].Get
	if candidate == nil || candidate.Summary != route.Summary || candidate.Description != route.Description || candidate.Message != route.Message {
		t.Fatalf("generated OpenAPI candidate did not use canonical route metadata: %+v", candidate)
	}
	found := false
	for _, endpoint := range h.ListedEndpoints() {
		if endpoint.Path == route.Path {
			found = endpoint.Summary == route.Summary
		}
	}
	if !found {
		t.Fatal("llms discovery did not use canonical route summary")
	}
}

func TestRestrictedOperationsAreNotMCPTools(t *testing.T) {
	h := New("1.2.3", "https://example.com")
	for _, route := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/server/preferences/tokens"},
		{http.MethodPost, "/api/v1/server/preferences/tokens/primary"},
		{http.MethodPost, "/api/v1/server/mcp"},
	} {
		if _, ok := h.Registry().Lookup(route.method, route.path); !ok {
			t.Fatalf("expected registered operation %s %s", route.method, route.path)
		}
	}
	for _, tool := range h.MCPTools() {
		if strings.Contains(tool.Path, "/server/preferences/tokens") || strings.HasSuffix(tool.Path, "/server/mcp") {
			t.Errorf("restricted operation exposed as MCP tool: %s %s", tool.Method, tool.Path)
		}
	}
}

func TestServeSpec(t *testing.T) {
	h := New("1.0.0", "https://example.com")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil)
	w := httptest.NewRecorder()

	h.ServeSpec(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("Content-Type = %q", ct)
	}

	var spec Spec
	if err := json.NewDecoder(w.Body).Decode(&spec); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if spec.OpenAPI != "3.0.0" {
		t.Errorf("OpenAPI = %q", spec.OpenAPI)
	}
	if _, ok := spec.Paths["/api/v1/server/healthz"]; !ok {
		t.Error("expected /api/v1/server/healthz path in spec")
	}
	if _, ok := spec.Paths["/api/v1/openapi"]; ok {
		t.Error("obsolete /api/v1/openapi path appeared in the spec")
	}
	for _, path := range []string{"/api/v1/server/swagger", "/api/v1/server/graphql", "/api/swagger", "/api/graphql"} {
		if _, ok := spec.Paths[path]; !ok {
			t.Errorf("expected %s path in spec", path)
		}
	}
	for _, path := range []string{
		"/api/v1/server/about", "/api/v1/server/privacy", "/api/v1/server/contact",
		"/api/v1/server/help", "/api/v1/server/help/mcp", "/api/v1/server/terms",
		"/api/v1/server/security", "/api/v1/server/dpo",
	} {
		if item, ok := spec.Paths[path]; !ok || item.Get == nil {
			t.Errorf("expected GET operation for %s", path)
		}
	}
	dpo := spec.Paths["/api/v1/server/dpo"].Get.Responses["200"].Schema
	if dpo == nil || dpo.Type != "object" || dpo.Properties["name"].Type != "string" || dpo.Properties["email"].Type != "string" || dpo.Properties["privacy_url"].Type != "string" || !dpo.Properties["privacy_url"].Nullable {
		t.Fatalf("DPO API response schema = %#v", dpo)
	}
	for _, endpoint := range h.ListedEndpoints() {
		if endpoint.Path == "/api/v1/server/dpo" && !reflect.DeepEqual(endpoint.PrimaryFields, []string{"email"}) {
			t.Fatalf("DPO discovery fields = %#v", endpoint.PrimaryFields)
		}
	}
	for _, path := range []string{
		"/api/v1/server/preferences/tokens", "/api/v1/server/preferences/tokens/primary",
		"/api/v1/server/preferences/tokens/primary/reveal", "/api/v1/server/preferences/tokens/{id}",
		"/api/v1/server/preferences/tokens/{id}/reveal", "/api/v1/server/preferences/tokens/{id}/rotate",
	} {
		if _, ok := spec.Paths[path]; !ok {
			t.Errorf("expected owner-token path %s", path)
		}
	}
	if scheme := spec.Components.SecuritySchemes["BearerAuth"]; scheme.Type != "http" || scheme.Scheme != "bearer" {
		t.Fatalf("BearerAuth scheme = %#v", scheme)
	}
	if spec.Paths["/api/v1/server/preferences/tokens"].Get.Security == nil {
		t.Fatal("owner token listing does not declare bearer authentication")
	}
}

func TestServeSpecAtUsesRequestOrigin(t *testing.T) {
	h := New("1.0.0", "https://configured.example")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil)
	w := httptest.NewRecorder()
	h.ServeSpecAt(w, req, "https://request.example")
	var spec Spec
	if err := json.NewDecoder(w.Body).Decode(&spec); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(spec.Servers) != 1 || spec.Servers[0].URL != "https://request.example" {
		t.Fatalf("servers = %#v", spec.Servers)
	}
}

func TestServeSpecAtUsesRequestLanguage(t *testing.T) {
	h := New("1.0.0", "https://example.com")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil)
	req.Header.Set("Accept-Language", "es")
	w := httptest.NewRecorder()
	h.ServeSpecAt(w, req, "https://request.example")
	var spec Spec
	if err := json.NewDecoder(w.Body).Decode(&spec); err != nil {
		t.Fatalf("decode: %v", err)
	}
	operation := spec.Paths["/api/v1/man/{name}"].Get
	if operation == nil || operation.Summary != "Obtener una página de manual por nombre" {
		t.Fatalf("request-language OpenAPI summary = %+v", operation)
	}
	if !strings.Contains(w.Header().Get("Vary"), "Accept-Language") || !strings.Contains(w.Header().Get("Vary"), "Cookie") {
		t.Fatalf("language-dependent OpenAPI response Vary = %q", w.Header().Get("Vary"))
	}
}

func TestServeUI(t *testing.T) {
	h := New("1.0.0", "https://example.com")
	h.SetSEOResolver(func(_ *http.Request, _ string) servertemplate.SEOData {
		return servertemplate.SEOData{PageTitle: "API Documentation", BrandTitle: "Configured Brand", TitleSeparator: " | ", Robots: "index,follow", CanonicalURL: "https://public.example/server/docs/swagger"}
	})
	req := httptest.NewRequest(http.MethodGet, "/server/docs/swagger", nil)
	w := httptest.NewRecorder()

	h.ServeUI(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Errorf("Content-Type = %q", ct)
	}
	if !strings.Contains(w.Body.String(), "REST endpoints") || strings.Contains(w.Body.String(), "unpkg.com") {
		t.Error("expected local server-rendered API documentation")
	}
	if !strings.Contains(w.Body.String(), `href="/api/v1/server/swagger"`) || strings.Contains(w.Body.String(), `href="/openapi.json"`) {
		t.Error("Swagger page does not use canonical spec route")
	}
	for _, want := range []string{`<title>API Documentation | Configured Brand</title>`, `name="robots" content="index,follow"`, `href="https://public.example/server/docs/swagger"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("Swagger page is missing resolved SEO metadata %q", want)
		}
	}
	for _, want := range []string{`class="container container-md"`, `class="page-title"`, `class="section-card"`, `<noscript>`, `class="site-header"`, `class="site-footer"`, `class="skip-link"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("Swagger page missing shared shell element %q", want)
		}
	}
	if got := strings.Count(w.Body.String(), `<h1 class="page-title">`); got != 1 {
		t.Errorf("page title count = %d, want 1", got)
	}
}

func TestServeUIUsesResolvedLanguage(t *testing.T) {
	h := New("1.0.0", "https://example.com")
	req := httptest.NewRequest(http.MethodGet, "/server/docs/swagger", nil)
	req = req.WithContext(i18n.WithRequestLanguage(req.Context(), "es"))
	w := httptest.NewRecorder()
	h.ServeUI(w, req)
	for _, want := range []string{"Documentación de la API", "Especificación de OpenAPI", "Endpoints REST", "API de GraphQL"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("Spanish Swagger page is missing %q", want)
		}
	}
}
