package swagger

import (
	"net/http"
	"testing"
)

func TestRouteRegistryAddsAndMatchesParameterizedRoute(t *testing.T) {
	registry := NewRouteRegistry()
	pathParams := map[string]Parameter{
		"name":   {Name: "name", In: "path", Required: true, Schema: Schema{Type: "string"}},
		"format": {Name: "format", In: "path", Required: true, Schema: Schema{Type: "string"}},
	}
	if err := registry.Add(Route{Method: http.MethodGet, Path: "/api/v1/man/{name}.{format}", Operation: Operation{OperationID: "getManPage"}, PathParams: pathParams}); err != nil {
		t.Fatal(err)
	}
	if err := registry.Add(Route{Method: http.MethodGet, Path: "/api/v1/man/{name}.{format}", PathParams: pathParams}); err == nil {
		t.Fatal("duplicate route definition was accepted")
	}
	if route, ok := registry.Lookup(http.MethodHead, "/api/v1/man/ls.txt"); !ok || route.OperationID != "getManPage" {
		t.Fatalf("HEAD lookup = (%+v, %t), want GET route for ls.txt", route, ok)
	}
	if got := len(registry.Routes()); got != 1 {
		t.Fatalf("registered route count = %d, want 1", got)
	}
}

func TestRouteRegistryDefaultsAndValidatesRequestClass(t *testing.T) {
	registry := NewRouteRegistry()
	if err := registry.Add(Route{Method: http.MethodGet, Path: "/api/v1/items"}); err != nil {
		t.Fatal(err)
	}
	if route, ok := registry.Lookup(http.MethodGet, "/api/v1/items"); !ok || route.Class != "standard" {
		t.Fatalf("default request class = %q, found=%t; want standard", route.Class, ok)
	}
	for _, class := range []string{"upload", "download", "stream", "job"} {
		if err := NewRouteRegistry().Add(Route{Method: http.MethodGet, Path: "/api/v1/items", Class: class}); err != nil {
			t.Errorf("accepted request class %q: %v", class, err)
		}
	}
	if err := NewRouteRegistry().Add(Route{Method: http.MethodGet, Path: "/api/v1/items", Class: "unbounded"}); err == nil {
		t.Fatal("accepted unsupported request class")
	}
}

func TestRouteRegistryRequiresOneRequiredSchemaPerPathPlaceholder(t *testing.T) {
	for _, params := range []map[string]Parameter{
		{},
		{"id": {Name: "id", In: "path", Required: false, Schema: Schema{Type: "string"}}},
		{"other": {Name: "other", In: "path", Required: true, Schema: Schema{Type: "string"}}},
	} {
		if err := NewRouteRegistry().Add(Route{Method: http.MethodGet, Path: "/api/v1/items/{id}", PathParams: params}); err == nil {
			t.Errorf("accepted invalid path parameter contract: %#v", params)
		}
	}
}

func TestRouteRegistryBindsLiveHandlerToContract(t *testing.T) {
	registry := NewRouteRegistry()
	contract := Route{Method: http.MethodGet, Path: "/api/v1/search", Operation: Operation{OperationID: "getSearch", Auth: "none", Visibility: "public"}}
	if err := registry.Add(contract); err != nil {
		t.Fatal(err)
	}
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	bound, err := registry.BindHandler(http.MethodGet, "/api/v1/search", handler)
	if err != nil {
		t.Fatal(err)
	}
	if bound.OperationID != contract.OperationID || bound.Path != contract.Path || bound.Handler == nil {
		t.Fatalf("bound handler route = %+v, want original contract with handler", bound)
	}
	stored, ok := registry.Lookup(http.MethodGet, "/api/v1/search")
	if !ok || stored.Handler == nil {
		t.Fatalf("stored contract lost bound handler: %+v, found=%t", stored, ok)
	}
}
