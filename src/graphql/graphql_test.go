package graphql

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gql "github.com/graphql-go/graphql"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/template"
)

func TestServeGraphQL_POST(t *testing.T) {
	h := New("1.0.0", nil)
	body := strings.NewReader(`{"query":"{ __typename }"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", body)
	w := httptest.NewRecorder()

	h.ServeGraphQL(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var resp Response
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Errors != nil {
		t.Errorf("unexpected errors: %v", resp.Errors)
	}
}

func TestServeGraphQLExecutesSchemaAndRejectsUnknownFields(t *testing.T) {
	h := New("1.0.0", nil)
	for _, tc := range []struct {
		query string
		want  string
	}{
		{query: `{ __typename }`, want: `"__typename":"Query"`},
		{query: `{ notAField }`, want: `"errors"`},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(tc.query)+`}`))
		w := httptest.NewRecorder()
		h.ServeGraphQL(w, req)
		if !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("query %q response = %s, want %q", tc.query, w.Body.String(), tc.want)
		}
	}
}

func TestServeGraphQLBrowseReturnsPairedCatalogShape(t *testing.T) {
	h := New("1.0.0", nil)
	query := `{ browse(page: 2) { section platform page limit hasMore pages { name } } }`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(query)+`}`))
	request = request.WithContext(WithPublicReadResolver(request.Context(), "browse", func(*http.Request) (interface{}, error) {
		return map[string]interface{}{"section": "1", "platform": "linux", "page": 2, "limit": 50, "has_more": false, "pages": []interface{}{}}, nil
	}))
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"errors"`) {
		t.Fatalf("browse query failed: status=%d body=%s", response.Code, response.Body.String())
	}
	for _, want := range []string{`"section":"1"`, `"platform":"linux"`, `"page":2`, `"limit":50`, `"hasMore":false`, `"pages":[]`} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("browse response missing %s: %s", want, response.Body.String())
		}
	}
}

func TestServeGraphQLLocalizesTaxonomyData(t *testing.T) {
	h := New("1.0.0", nil)
	query := `{ sections { id name description } platforms { id name description } }`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(query)+`}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept-Language", "es")
	ctx := WithPublicReadResolver(request.Context(), "sections", func(*http.Request) (interface{}, error) {
		return []interface{}{map[string]interface{}{"id": "1", "name": "Comandos de usuario", "description": "Programas ejecutables y comandos de shell"}}, nil
	})
	ctx = WithPublicReadResolver(ctx, "platforms", func(*http.Request) (interface{}, error) {
		return []interface{}{map[string]interface{}{"id": "linux", "name": "Linux", "description": "Distribuciones de Linux"}}, nil
	})
	request = request.WithContext(ctx)
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"errors"`) {
		t.Fatalf("localized taxonomy query failed: status=%d body=%s", response.Code, response.Body.String())
	}
	for _, want := range []string{"Comandos de usuario", "Programas ejecutables y comandos de shell", "Distribuciones de Linux"} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("Spanish GraphQL taxonomy is missing %q: %s", want, response.Body.String())
		}
	}
}

func TestServeGraphQLLocalizesGeneratedTLDRDescriptions(t *testing.T) {
	h := New("1.0.0", nil)
	query := `{ tldrName(name: "ls") { oneLiner commonExamples { cmd desc } keyOptions { flag desc } } }`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(query)+`}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept-Language", "es")
	request = request.WithContext(WithPublicReadResolver(request.Context(), "tldrName", func(*http.Request) (interface{}, error) {
		return map[string]interface{}{
			"one_liner":       "Listar todos los archivos con detalles",
			"common_examples": []interface{}{map[string]interface{}{"cmd": "ls -l", "desc": "Formato largo"}},
			"key_options":     []interface{}{},
		}, nil
	}))
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, request)
	for _, want := range []string{"Listar todos los archivos con detalles", "Formato largo"} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("Spanish TLDR response is missing %q: %s", want, response.Body.String())
		}
	}
}

func TestPublicReadOperationsAndSourceProvenanceAreInGraphQLSchema(t *testing.T) {
	h := New("1.2.3", nil)
	query := `{ homepage { title } }`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(query)+`}`))
	request.Header.Set("Content-Type", "application/json")
	request = request.WithContext(WithPublicReadResolver(request.Context(), "homepage", func(*http.Request) (interface{}, error) {
		return map[string]interface{}{"title": "Search manual pages"}, nil
	}))
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"errors"`) {
		t.Fatalf("public GraphQL reads failed: status=%d body=%s", response.Code, response.Body.String())
	}
	introspectionQuery := `{ __type(name: "ManPage") { fields { name } } }`
	introspection := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(introspectionQuery)+`}`))
	introspection.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	h.ServeGraphQL(response, introspection)
	for _, field := range []string{"sourceUrl", "sourceRevision", "sourceLicense", "sourceLicenseUrl"} {
		if !strings.Contains(response.Body.String(), `"name":"`+field+`"`) {
			t.Errorf("ManPage GraphQL type omits provenance field %q: %s", field, response.Body.String())
		}
	}
}

func TestPublicRestReadFieldsResolveExistingEndpointData(t *testing.T) {
	h := New("1.2.3", nil)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(`{ get { name } homepage { title } }`)+`}`))
	request.Header.Set("Content-Type", "application/json")
	ctx := WithPublicReadResolver(request.Context(), "get", func(*http.Request) (interface{}, error) {
		return map[string]interface{}{"name": "casman"}, nil
	})
	ctx = WithPublicReadResolver(ctx, "homepage", func(*http.Request) (interface{}, error) {
		return map[string]interface{}{"title": "Search manual pages"}, nil
	})
	request = request.WithContext(ctx)
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, request)
	for _, want := range []string{`"get":{"name":"casman"}`, `"homepage":{"title":"Search manual pages"}`} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("GraphQL public REST field omitted existing endpoint data %q: %s", want, response.Body.String())
		}
	}
}

func TestStatefulContactFormIsNotAGraphQLField(t *testing.T) {
	h := New("1.2.3", nil)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(`{ contactForm }`)+`}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "Cannot query field") {
		t.Fatalf("stateful contactForm query = (%d, %s), want a validation error", response.Code, response.Body.String())
	}
}

func TestGraphQLExecutionErrorsIncludeRESTExtensions(t *testing.T) {
	h := New("1.2.3", nil)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(`{ homepage { title } }`)+`}`))
	request.Header.Set("Content-Type", "application/json")
	request = request.WithContext(WithPublicReadResolver(request.Context(), "homepage", func(*http.Request) (interface{}, error) {
		return nil, NewResolverError("Unavailable", "SERVICE_UNAVAILABLE", http.StatusServiceUnavailable)
	}))
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, request)
	var body struct {
		Errors []struct {
			Extensions map[string]interface{} `json:"extensions"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode GraphQL error response: %v", err)
	}
	if response.Code != http.StatusOK || len(body.Errors) != 1 || body.Errors[0].Extensions["code"] != "SERVICE_UNAVAILABLE" || body.Errors[0].Extensions["status"] != float64(http.StatusServiceUnavailable) {
		t.Fatalf("GraphQL execution error = (%d, %#v), want REST code and status extensions", response.Code, body)
	}
}

func TestOpenAPIDocumentIsNotAGraphQLField(t *testing.T) {
	h := New("1.2.3", nil)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(`{ openAPISpec }`)+`}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"errors"`) {
		t.Fatalf("OpenAPI GraphQL field query = (%d, %s), want a GraphQL validation error", response.Code, response.Body.String())
	}
}

func TestServeGraphQLServerPageResolver(t *testing.T) {
	h := New("1.0.0", nil)
	query := `{ serverAbout { title heading content format } }`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(query)+`}`))
	req = req.WithContext(WithPublicReadResolver(req.Context(), "serverAbout", func(*http.Request) (interface{}, error) {
		return map[string]interface{}{"title": "About casman", "heading": "About casman", "content": "Features", "format": "markdown"}, nil
	}))
	w := httptest.NewRecorder()
	h.ServeGraphQL(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	for _, want := range []string{`"title":"About casman"`, `"heading":"About casman"`, `"content":"Features"`, `"format":"markdown"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("GraphQL response %q does not contain %q", w.Body.String(), want)
		}
	}
}

func mustJSON(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func TestServeGraphQL_FormPost(t *testing.T) {
	h := New("1.0.0", nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader("query=%7B+__typename+%7D"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeGraphQL(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"__typename":"Query"`) {
		t.Fatalf("form query response = %d %s", w.Code, w.Body.String())
	}
}

func TestServeGraphQL_GET(t *testing.T) {
	h := New("1.0.0", nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql?query={__typename}", nil)
	w := httptest.NewRecorder()

	h.ServeGraphQL(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestServeGraphQL_MissingQuery(t *testing.T) {
	h := New("1.0.0", nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql", nil)
	w := httptest.NewRecorder()

	h.ServeGraphQL(w, req)

	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", w.Code)
	}
	if got := w.Header().Get("Content-Type"); got != "application/graphql-response+json; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want GraphQL response JSON", got)
	}
	var resp Response
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Errors) != 1 || resp.Errors[0].Message != "Missing required query parameter: query" || resp.Data != nil {
		t.Fatalf("missing query response = %#v", resp)
	}
}

func TestServeGraphQL_InvalidBody(t *testing.T) {
	h := New("1.0.0", nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader("not json"))
	w := httptest.NewRecorder()

	h.ServeGraphQL(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
}

func TestServeGraphQL_Introspection(t *testing.T) {
	h := New("1.0.0", nil)
	reqBody, _ := json.Marshal(Request{Query: IntrospectionQuery})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(string(reqBody)))
	w := httptest.NewRecorder()

	h.ServeGraphQL(w, req)

	var resp Response
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	data, ok := resp.Data.(map[string]interface{})
	if !ok {
		t.Fatalf("expected data to be a map, got %T", resp.Data)
	}
	if _, ok := data["__schema"]; !ok {
		t.Error("expected __schema in introspection response")
	}
}

func TestServeUI(t *testing.T) {
	h := New("1.0.0", nil)
	h.SetSEOResolver(func(_ *http.Request, _ string) template.SEOData {
		return template.SEOData{PageTitle: "GraphQL API", BrandTitle: "Configured Brand", TitleSeparator: " | ", Robots: "index,follow", CanonicalURL: "https://public.example/server/docs/graphql"}
	})
	req := httptest.NewRequest(http.MethodGet, "/server/docs/graphql", nil)
	w := httptest.NewRecorder()

	h.ServeUI(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Errorf("Content-Type = %q", ct)
	}
	if !strings.Contains(w.Body.String(), `name="query"`) || strings.Contains(w.Body.String(), "unpkg.com") {
		t.Error("expected local no-script GraphQL query form")
	}
	if !strings.Contains(w.Body.String(), `action="/api/v1/server/graphql"`) || strings.Contains(w.Body.String(), `href="/openapi"`) {
		t.Error("GraphQL form does not use canonical API and documentation routes")
	}
	for _, want := range []string{`<title>GraphQL API | Configured Brand</title>`, `name="robots" content="index,follow"`, `href="https://public.example/server/docs/graphql"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("GraphQL page is missing resolved SEO metadata %q", want)
		}
	}
	for _, want := range []string{`class="container container-md"`, `class="page-title"`, `class="section-card"`, `<noscript>`, `class="site-header"`, `class="site-footer"`, `class="skip-link"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("GraphQL page missing shared shell element %q", want)
		}
	}
	if got := strings.Count(w.Body.String(), `<h1 class="page-title">`); got != 1 {
		t.Errorf("page title count = %d, want 1", got)
	}
}

func TestServeUIUsesResolvedLanguage(t *testing.T) {
	h := New("1.0.0", nil)
	req := httptest.NewRequest(http.MethodGet, "/server/docs/graphql", nil)
	req = req.WithContext(i18n.WithRequestLanguage(req.Context(), "es"))
	w := httptest.NewRecorder()
	h.ServeUI(w, req)
	for _, want := range []string{"API de GraphQL", "Consulta", "Ejecutar consulta", "Documentación de la API REST"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("Spanish GraphQL page is missing %q", want)
		}
	}
}

func TestGetSchema(t *testing.T) {
	h := New("1.0.0", nil)
	if h.err != nil {
		t.Fatalf("build schema: %v", h.err)
	}
	if h.schema.QueryType().Name() != "Query" {
		t.Errorf("query type = %q, want Query", h.schema.QueryType().Name())
	}
}

func TestGeneratedSchemaUsesRegisteredTypedFieldsAndArguments(t *testing.T) {
	schema, err := GenerateSchemaSDL("1.0.0", "v1")
	if err != nil {
		t.Fatalf("generate GraphQL schema: %v", err)
	}
	for _, required := range []string{
		"type Query {", "homepage", "browseSection(page: Int, section: String!", "manName(name: String!",
		"scalar Int64", "type MapEntryCLIReleaseDescriptor", "key: String!",
	} {
		if !strings.Contains(schema, required) {
			t.Errorf("generated SDL omits %q", required)
		}
	}
	if strings.Contains(schema, "scalar JSON") || strings.Contains(schema, "JSON!") {
		t.Fatalf("generated SDL contains an untyped JSON scalar: %s", schema)
	}
}

func TestCommittedSchemaSnapshotMatchesRouteRegistry(t *testing.T) {
	generated, err := GenerateSchemaSDL("development", "v1")
	if err != nil {
		t.Fatalf("generate GraphQL schema: %v", err)
	}
	projectTmp := os.Getenv("PROJECT_TMP_DIR")
	if projectTmp == "" {
		t.Fatal("PROJECT_TMP_DIR is required for GraphQL snapshot comparison")
	}
	runsDir := filepath.Join(projectTmp, "runs")
	if err := os.MkdirAll(runsDir, 0o700); err != nil {
		t.Fatalf("create snapshot run directory: %v", err)
	}
	runDir, err := os.MkdirTemp(runsDir, "casman-graphql-snapshot-")
	if err != nil {
		t.Fatalf("create snapshot candidate directory: %v", err)
	}
	candidate := filepath.Join(runDir, "generated-api", "schema.graphql")
	if err := os.MkdirAll(filepath.Dir(candidate), 0o700); err != nil {
		t.Fatalf("create snapshot candidate parent: %v", err)
	}
	if err := os.WriteFile(candidate, []byte(generated), 0o600); err != nil {
		t.Fatalf("write snapshot candidate: %v", err)
	}
	if EmbeddedSchemaSDL() != generated {
		t.Fatalf("committed GraphQL SDL snapshot differs; retained candidate at %s (review and manually promote if accepted)", candidate)
	}
	if err := os.RemoveAll(runDir); err != nil {
		t.Fatalf("remove matching snapshot candidate directory: %v", err)
	}
}

func TestResolvePublicReadForwardsOnlyDeclaredArguments(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", nil)
	var got *http.Request
	ctx := WithPublicReadResolver(request.Context(), "manName", func(resolved *http.Request) (interface{}, error) {
		got = resolved
		return map[string]interface{}{"name": "ls"}, nil
	})
	ctx = context.WithValue(ctx, graphqlRequestKey{}, request)
	params := gql.ResolveParams{Context: ctx, Args: map[string]interface{}{"name": "ls", "section": "1"}}
	if _, err := resolvePublicRead(params, "manName"); err != nil {
		t.Fatalf("resolve public read: %v", err)
	}
	if got == nil || got.URL.Query().Get("name") != "ls" || got.URL.Query().Get("section") != "1" {
		t.Fatalf("resolved request query = %v, want GraphQL arguments", got)
	}
}

func TestGraphQLIntrospectionDescriptionsUseRequestLanguage(t *testing.T) {
	h := New("1.0.0", nil)
	query := `{ __type(name: "ManPage") { description fields { name description } } }`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(query)+`}`))
	request.Header.Set("Content-Type", "application/json")
	request = request.WithContext(i18n.WithRequestLanguage(request.Context(), "es"))
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, request)
	for _, want := range []string{"Objeto GraphQL que contiene datos de ManPage.", "Valor devuelto por el campo name."} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("Spanish GraphQL introspection is missing %q: %s", want, response.Body.String())
		}
	}
}

func TestAPIDocumentationListsEveryGraphQLQueryField(t *testing.T) {
	documentation, err := os.ReadFile("../../docs/api.md")
	if err != nil {
		t.Fatalf("read API documentation: %v", err)
	}
	h := New("1.0.0", nil)
	if h.err != nil {
		t.Fatalf("build GraphQL schema: %v", h.err)
	}
	for name := range h.schema.QueryType().Fields() {
		if !strings.Contains(string(documentation), "| `"+name+"` |") {
			t.Errorf("API documentation does not list GraphQL query field %q", name)
		}
	}
}
