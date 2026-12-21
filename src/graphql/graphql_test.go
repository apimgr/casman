package graphql

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/store"
	"github.com/apimgr/casman/src/server/template"
)

func TestServeGraphQL_POST(t *testing.T) {
	h := New("1.0.0", nil)
	body := strings.NewReader(`{"query":"{ version }"}`)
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
		{query: `{ sections { id name } }`, want: `"sections":[]`},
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
	query := `{ browse(section: "1", platform: "linux", page: 2) }`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(query)+`}`))
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"errors"`) {
		t.Fatalf("browse query failed: status=%d body=%s", response.Code, response.Body.String())
	}
	for _, want := range []string{`"section":"1"`, `"platform":"linux"`, `"page":2`, `"limit":50`, `"has_more":false`, `"pages":[]`} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("browse response missing %s: %s", want, response.Body.String())
		}
	}
}

func TestServeGraphQLLocalizesTaxonomyData(t *testing.T) {
	db, err := store.New(filepath.Join(t.TempDir(), "taxonomy.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h := New("1.0.0", db)
	query := `{ sections { id name description } platforms { id name description } }`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(query)+`}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept-Language", "es")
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
	db, err := store.New(filepath.Join(t.TempDir(), "tldr.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.InsertManPage(&model.ManPage{
		Name: "ls", Section: "1", Title: "ls - list directory contents", Platform: "linux",
		SourceFormat: "groff", SourceRaw: ".TH ls", ContentHTML: "<p>ls content</p>",
		ContentText: "ls content", ContentMarkdown: "# ls", Synopsis: "ls -l [OPTIONS]",
		Description: "Lists directory contents", SearchText: "ls list directory contents",
	}); err != nil {
		t.Fatalf("InsertManPage: %v", err)
	}
	h := New("1.0.0", db)
	query := `{ tldr(name: "ls", section: "1") { commonExamples { description } keyOptions { flag description } } }`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(query)+`}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept-Language", "es")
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
	query := `{ homepage languages { code pageCount } popular { name } autocomplete(query: "") { name } suggest(query: "") { name } exportFormats { id contentType } }`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(query)+`}`))
	request.Header.Set("Content-Type", "application/json")
	request = request.WithContext(WithPublicReadResolver(request.Context(), "homepage", func(*http.Request) (interface{}, error) {
		return map[string]interface{}{"ok": true, "data": map[string]interface{}{"title": "casman"}}, nil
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
	for _, field := range []string{"sourceURL", "sourceRevision", "sourceLicense", "sourceLicenseURL"} {
		if !strings.Contains(response.Body.String(), `"name":"`+field+`"`) {
			t.Errorf("ManPage GraphQL type omits provenance field %q: %s", field, response.Body.String())
		}
	}
}

func TestPublicRestReadFieldsResolveExistingEndpointData(t *testing.T) {
	h := New("1.2.3", nil)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(`{ apiInfo homepage }`)+`}`))
	request.Header.Set("Content-Type", "application/json")
	ctx := WithPublicReadResolver(request.Context(), "apiInfo", func(*http.Request) (interface{}, error) {
		return map[string]interface{}{"name": "casman"}, nil
	})
	ctx = WithPublicReadResolver(ctx, "homepage", func(*http.Request) (interface{}, error) {
		return map[string]interface{}{"ok": true, "data": map[string]interface{}{"title": "casman"}}, nil
	})
	request = request.WithContext(ctx)
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, request)
	for _, want := range []string{`"apiInfo":{"name":"casman"}`, `"homepage":{"data":{"title":"casman"},"ok":true}`} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("GraphQL public REST field omitted existing endpoint data %q: %s", want, response.Body.String())
		}
	}
}

func TestOpenAPIDocumentIsNotAGraphQLField(t *testing.T) {
	h := New("1.2.3", nil)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(`{ openAPISpec }`)+`}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"errors"`) {
		t.Fatalf("OpenAPI GraphQL field query = (%d, %s), want a GraphQL validation error", response.Code, response.Body.String())
	}
}

func TestServeGraphQLServerPageResolver(t *testing.T) {
	h := New("1.0.0", nil)
	query := `{ serverPage(path: "about") { title heading intro content format version sections { heading body links { label url } } } }`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":`+mustJSON(query)+`}`))
	req = req.WithContext(WithBaseURL(req.Context(), "https://example.test"))
	w := httptest.NewRecorder()
	h.ServeGraphQL(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	for _, want := range []string{`"title":"About casman"`, `"heading":"About casman"`, `"format":"markdown"`, `"heading":"Features"`, `"url":"/server/help"`} {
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
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader("query=%7B+version+%7D"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeGraphQL(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"version":"1.0.0"`) {
		t.Fatalf("form query response = %d %s", w.Code, w.Body.String())
	}
}

func TestServeGraphQL_GET(t *testing.T) {
	h := New("1.0.0", nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql?query={version}", nil)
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
