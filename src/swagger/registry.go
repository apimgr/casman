package swagger

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// Route is the shared metadata contract for an API operation. The live router
// inventory is reconciled with these values before discovery and MCP are
// exposed, so all machine-facing surfaces use the same operation metadata.
type Route struct {
	Operation
	Method               string
	Path                 string
	Class                string
	Internal             bool
	DebugOnly            bool
	Request              any
	Response             any
	PathParams           map[string]Parameter
	RequestRequired      bool
	RequestSchemas       map[string]*Schema
	RequestSchema        *Schema
	ResponseSchemas      map[string]*Schema
	ResponseDescriptions map[string]string
	Handler              http.HandlerFunc
}

// MountedOperation identifies an HTTP method and route pattern registered by
// the live server router.
type MountedOperation struct {
	Method string
	Path   string
}

// RouteRegistry stores one route contract per method and path.
type RouteRegistry struct {
	routes map[string]Route
}

// NewRouteRegistry creates an empty route registry.
func NewRouteRegistry() *RouteRegistry {
	return &RouteRegistry{routes: make(map[string]Route)}
}

// Add adds a route contract, rejecting duplicate method/path definitions.
func (registry *RouteRegistry) Add(route Route) error {
	if registry == nil {
		return fmt.Errorf("route registry is required")
	}
	route.Method = strings.ToUpper(strings.TrimSpace(route.Method))
	route.Path = strings.TrimSpace(route.Path)
	if route.Method == "" || route.Path == "" {
		return fmt.Errorf("route method and path are required")
	}
	if route.Class == "" {
		route.Class = "standard"
	}
	if !validRequestClass(route.Class) {
		return fmt.Errorf("route %s %s has unsupported request class %q", route.Method, route.Path, route.Class)
	}
	if route.Visibility == "internal" {
		route.Internal = true
	}
	separateRoutePathParameters(&route)
	if err := validatePathParams(route.Path, route.PathParams); err != nil {
		return err
	}
	key := route.Method + " " + route.Path
	if _, exists := registry.routes[key]; exists {
		return fmt.Errorf("duplicate route definition %s", key)
	}
	registry.routes[key] = route
	return nil
}

// Update replaces an existing route contract while preserving its method and
// path identity. The registry is the canonical contract used by API surfaces.
func (registry *RouteRegistry) Update(route Route) error {
	if registry == nil {
		return fmt.Errorf("route registry is required")
	}
	route.Method = strings.ToUpper(strings.TrimSpace(route.Method))
	route.Path = strings.TrimSpace(route.Path)
	key := route.Method + " " + route.Path
	if _, exists := registry.routes[key]; !exists {
		return fmt.Errorf("route definition not found for %s", key)
	}
	if route.Method == "" || route.Path == "" {
		return fmt.Errorf("route method and path are required")
	}
	if route.Class == "" {
		route.Class = "standard"
	}
	if !validRequestClass(route.Class) {
		return fmt.Errorf("route %s %s has unsupported request class %q", route.Method, route.Path, route.Class)
	}
	if route.Visibility == "internal" {
		route.Internal = true
	}
	separateRoutePathParameters(&route)
	if err := validatePathParams(route.Path, route.PathParams); err != nil {
		return err
	}
	registry.routes[key] = route
	return nil
}

func validRequestClass(class string) bool {
	switch class {
	case "standard", "upload", "download", "stream", "job":
		return true
	default:
		return false
	}
}

// Remove deletes a route contract by method and path.
func (registry *RouteRegistry) Remove(method, path string) {
	if registry == nil {
		return
	}
	key := strings.ToUpper(strings.TrimSpace(method)) + " " + strings.TrimSpace(path)
	delete(registry.routes, key)
}

func routePathParameterMap(parameters []Parameter) map[string]Parameter {
	pathParameters := make(map[string]Parameter)
	for _, parameter := range parameters {
		if parameter.In == "path" {
			pathParameters[parameter.Name] = parameter
		}
	}
	return pathParameters
}

func separateRoutePathParameters(route *Route) {
	if route == nil {
		return
	}
	if route.PathParams == nil {
		route.PathParams = routePathParameterMap(route.Parameters)
	}
	queryParameters := make([]Parameter, 0, len(route.Parameters))
	for _, parameter := range route.Parameters {
		if parameter.In == "path" {
			if _, exists := route.PathParams[parameter.Name]; !exists {
				route.PathParams[parameter.Name] = parameter
			}
			continue
		}
		queryParameters = append(queryParameters, parameter)
	}
	route.Parameters = queryParameters
}

func validatePathParams(path string, params map[string]Parameter) error {
	want := make(map[string]bool)
	for index := 0; index < len(path); index++ {
		if path[index] != '{' {
			continue
		}
		end := strings.IndexByte(path[index+1:], '}')
		if end < 0 {
			return fmt.Errorf("route path %q has an unterminated placeholder", path)
		}
		name := path[index+1 : index+1+end]
		if name == "" || strings.ContainsAny(name, "{}") {
			return fmt.Errorf("route path %q has an invalid placeholder", path)
		}
		want[name] = true
		index += end + 1
	}
	if len(want) != len(params) {
		return fmt.Errorf("route %q has %d path placeholders but %d path parameter schemas", path, len(want), len(params))
	}
	for name := range want {
		parameter, ok := params[name]
		if !ok || parameter.Name != name || parameter.In != "path" || !parameter.Required || parameter.Schema.Type == "" {
			return fmt.Errorf("route %q requires a matching required path parameter schema for %q", path, name)
		}
	}
	return nil
}

// Routes returns a stable snapshot of route contracts.
func (registry *RouteRegistry) Routes() []Route {
	if registry == nil {
		return nil
	}
	routes := make([]Route, 0, len(registry.routes))
	for _, route := range registry.routes {
		routes = append(routes, route)
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Path == routes[j].Path {
			return routes[i].Method < routes[j].Method
		}
		return routes[i].Path < routes[j].Path
	})
	return routes
}

// Lookup finds a route by its mounted path, including chi-style path
// parameters. GET contracts also describe HEAD requests unless a HEAD route
// is registered separately.
func (registry *RouteRegistry) Lookup(method, path string) (Route, bool) {
	if registry == nil {
		return Route{}, false
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if route, ok := registry.routes[method+" "+path]; ok {
		return route, true
	}
	if method == http.MethodHead {
		if route, ok := registry.Lookup(http.MethodGet, path); ok {
			return route, true
		}
	}
	for _, route := range registry.routes {
		if route.Method == method && routePathMatches(route.Path, path) {
			return route, true
		}
	}
	return Route{}, false
}

// BindHandler associates a live router handler with its explicit operation
// contract and returns the contract to use for mounting that handler.
func (registry *RouteRegistry) BindHandler(method, path string, handler http.HandlerFunc) (Route, error) {
	if handler == nil {
		return Route{}, fmt.Errorf("route handler is required")
	}
	route, ok := registry.Lookup(method, path)
	if !ok {
		return Route{}, fmt.Errorf("route contract not found for %s %s", strings.ToUpper(strings.TrimSpace(method)), path)
	}
	key := route.Method + " " + route.Path
	route.Handler = handler
	registry.routes[key] = route
	return route, nil
}

func routePathMatches(pattern, path string) bool {
	patternParts := strings.Split(strings.Trim(pattern, "/"), "/")
	pathParts := strings.Split(strings.Trim(path, "/"), "/")
	if len(patternParts) != len(pathParts) {
		return false
	}
	for index, part := range patternParts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			if pathParts[index] == "" {
				return false
			}
			continue
		}
		if strings.Contains(part, "{") && strings.Contains(part, "}") {
			prefix := part[:strings.IndexByte(part, '{')]
			suffix := part[strings.LastIndexByte(part, '}')+1:]
			if !strings.HasPrefix(pathParts[index], prefix) || !strings.HasSuffix(pathParts[index], suffix) {
				return false
			}
			continue
		}
		if part != pathParts[index] {
			return false
		}
	}
	return true
}
