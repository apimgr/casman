package graphql

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/common/i18n"
	gql "github.com/graphql-go/graphql"
)

func TestGraphQLErrorMessagesUseResolvedLanguage(t *testing.T) {
	h := New("1.0.0", nil)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql", nil)
	request = request.WithContext(i18n.WithRequestLanguage(request.Context(), "es"))
	response := httptest.NewRecorder()
	h.ServeGraphQL(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "Falta el parámetro de consulta obligatorio: query") {
		t.Fatalf("localized GraphQL error = (%d, %q)", response.Code, response.Body.String())
	}
}

func TestGraphQLSchemaTypesFieldsAndArgumentsHaveLocalizedDescriptions(t *testing.T) {
	for _, language := range []string{"en", "es", "fr", "ar", "de", "it"} {
		t.Run(language, func(t *testing.T) {
			handler := New("1.0.0", nil)
			schema, err := handler.schemaForLanguage(language)
			if err != nil {
				t.Fatalf("build %s schema: %v", language, err)
			}
			for name, definition := range schema.TypeMap() {
				if strings.HasPrefix(name, "__") || isBuiltinGraphQLType(name) {
					continue
				}
				if description := strings.TrimSpace(definition.Description()); description == "" || strings.Contains(description, "{type}") {
					t.Errorf("type %s has no localized description: %q", name, description)
				}
				object, ok := definition.(*gql.Object)
				if !ok {
					continue
				}
				for fieldName, field := range object.Fields() {
					if description := strings.TrimSpace(field.Description); description == "" || strings.Contains(description, "{field}") {
						t.Errorf("type %s field %s has no localized description: %q", name, fieldName, description)
					}
					for _, argument := range field.Args {
						if description := strings.TrimSpace(argument.Description()); description == "" || strings.Contains(description, "{argument}") {
							t.Errorf("type %s field %s argument %s has no localized description: %q", name, fieldName, argument.Name(), description)
						}
					}
				}
			}
		})
	}
}

func isBuiltinGraphQLType(name string) bool {
	switch name {
	case "String", "Int", "Float", "Boolean", "ID":
		return true
	default:
		return false
	}
}
