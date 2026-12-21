package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"

	servertemplate "github.com/apimgr/casman/src/server/template"
	"github.com/go-chi/chi/v5"
)

var routePathCell = regexp.MustCompile("^`(/[^`]+)`$")
var routeMethodCell = regexp.MustCompile(`^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)([/,](GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS))*$`)
var wellKnownPathCell = regexp.MustCompile("`(/\\.well-known/[^`]+)`")
var wellKnownMethodPath = regexp.MustCompile("\\b(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) (/\\.well-known/[^\\s`;,]+)")

type routeInventory struct {
	methods  map[string]struct{}
	prefixes []string
	invalid  []string
}

func TestTemplateAndProjectRouteInventoriesMatchLiveServer(t *testing.T) {
	root := projectRootForTest(t)
	ai, err := os.ReadFile(filepath.Join(root, "AI.md"))
	if err != nil {
		t.Fatal(err)
	}
	idea, err := os.ReadFile(filepath.Join(root, "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	templateRoutes := parseTemplateRouteInventory(string(ai), "v1")
	wellKnownRoutes := parseWellKnownRouteInventory(string(ai), string(idea))
	projectAPIRoutes, hasAPIInventory := parseIDEARouteSection(string(idea), "API routes", "v1")
	projectPageRoutes, hasPageInventory := parseIDEARouteSection(string(idea), "Page routes", "v1")
	if len(templateRoutes.invalid) > 0 || len(projectAPIRoutes.invalid) > 0 || len(projectPageRoutes.invalid) > 0 {
		t.Fatalf("invalid route inventory prefix rows: AI.md=%v IDEA.md API=%v IDEA.md pages=%v", templateRoutes.invalid, projectAPIRoutes.invalid, projectPageRoutes.invalid)
	}
	if !hasAPIInventory {
		t.Fatal("IDEA.md is missing the required ### API routes inventory")
	}
	if !hasPageInventory {
		t.Fatal("IDEA.md is missing the required ### Page routes inventory")
	}

	server := newRoutableServer(t)
	server.cfg.RuntimeOverrides = map[string]any{"debug.enabled": true}
	server.cfg.Server.Debug.PProf = true
	router := server.setupRouter()
	mounted := make(map[string]struct{})
	if err := chi.Walk(router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		mounted[routeKey(method, route)] = struct{}{}
		return nil
	}); err != nil {
		t.Fatalf("walk mounted routes: %v", err)
	}

	expected := mergeRouteInventories(templateRoutes.methods, projectAPIRoutes.methods, projectPageRoutes.methods, wellKnownRoutes.methods)
	assertRouteSetsContain(t, "router", expected, inventoryRouterRoutes(mounted))
	assertPrefixesRegistered(t, templateRoutes.prefixes, mounted)
	for _, hub := range []string{"/server/help", "/server/preferences"} {
		for _, page := range servertemplate.RegisteredHubPages(hub, "en", server.cfg) {
			if _, registered := mounted[routeKey(http.MethodGet, page.Path)]; !registered {
				t.Errorf("registered server page %s is missing from the router", page.Path)
			}
		}
	}

	openAPIRoutes := make(map[string]struct{})
	for path, item := range server.swagger.DocumentAt("").Paths {
		if item.Get != nil {
			openAPIRoutes[routeKey(http.MethodGet, path)] = struct{}{}
		}
		if item.Post != nil {
			openAPIRoutes[routeKey(http.MethodPost, path)] = struct{}{}
		}
		if item.Put != nil {
			openAPIRoutes[routeKey(http.MethodPut, path)] = struct{}{}
		}
		if item.Patch != nil {
			openAPIRoutes[routeKey(http.MethodPatch, path)] = struct{}{}
		}
		if item.Delete != nil {
			openAPIRoutes[routeKey(http.MethodDelete, path)] = struct{}{}
		}
	}
	expectedOpenAPI := make(map[string]struct{})
	for key := range expected {
		_, path, _ := strings.Cut(key, " ")
		if !isOpenAPIRoute(path) {
			continue
		}
		expectedOpenAPI[key] = struct{}{}
	}
	assertRouteSetsContain(t, "OpenAPI", expectedOpenAPI, openAPIRoutes)
	assertRouteSetsContain(t, "router", inventoryOpenAPIRoutes(openAPIRoutes), inventoryRouterRoutes(mounted))
	for _, pageAlias := range []string{"/healthz", "/metrics"} {
		for key := range openAPIRoutes {
			_, path, _ := strings.Cut(key, " ")
			if path == pageAlias || strings.HasPrefix(path, pageAlias+"/") {
				t.Errorf("PAGE-class root alias %s appeared in OpenAPI as %s", pageAlias, key)
			}
		}
	}
	assertInternalRoutesHidden(t, server, templateRoutes.methods, mounted)
}

func projectRootForTest(t *testing.T) string {
	t.Helper()
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve route test source path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(filename), "..", ".."))
}

func parseTemplateRouteInventory(markdown, apiVersion string) routeInventory {
	var inventory routeInventory
	inventory.methods = make(map[string]struct{})
	parseMarkdownRouteTables(markdown, func(path string, methods []string, description string, optional bool) {
		if len(methods) == 1 && methods[0] == "ALL" && !strings.HasSuffix(path, "/*") {
			inventory.invalid = append(inventory.invalid, "ALL method on non-prefix path "+path)
			return
		}
		if optional || strings.Contains(path, "{base}") || strings.Contains(path, "{resource}") {
			return
		}
		path = strings.ReplaceAll(path, "{api_version}", apiVersion)
		path = strings.ReplaceAll(path, "{admin_path}", "/admin")
		path = stripRouteQuery(path)
		if strings.HasPrefix(path, "/api/"+apiVersion+"/") {
			path = strings.TrimSuffix(path, ".txt")
		}
		for _, expanded := range expandOptionalRouteSegments(path) {
			for _, method := range methods {
				if method == "ALL" {
					inventory.prefixes = append(inventory.prefixes, expanded)
					continue
				}
				inventory.methods[routeKey(method, expanded)] = struct{}{}
			}
		}
	})
	return inventory
}

func parseWellKnownRouteInventory(ai, idea string) routeInventory {
	inventory := routeInventory{methods: make(map[string]struct{})}
	lines := sectionLines(ai, "### Well-Known Support Matrix")
	parseMarkdownTable(lines, func(header, cells []string) {
		pathColumn := tableColumn(header, "Path")
		if pathColumn < 0 || len(cells) <= pathColumn {
			return
		}
		pathCell := cells[pathColumn]
		paths := wellKnownPathCell.FindAllStringSubmatch(pathCell, -1)
		for _, match := range paths {
			path := match[1]
			if strings.HasSuffix(path, "/**") {
				continue
			}
			if !wellKnownRouteEnabled(path, idea) {
				continue
			}
			addMethods(inventory.methods, path, []string{http.MethodGet, http.MethodHead})
		}
		if strings.Contains(strings.ToLower(pathCell), "llms.txt") && strings.Contains(strings.ToLower(strings.Join(cells, " ")), "also served at `/llms.txt`") {
			addMethods(inventory.methods, "/llms.txt", []string{http.MethodGet, http.MethodHead})
		}
	})

	if wellKnownFeatureMentioned("est service", idea) || wellKnownFeatureMentioned("rfc 7030", idea) {
		for _, row := range parseWellKnownProtocolExceptions(sectionLines(ai, "### Well-Known Protocol Exceptions (per-standard route declarations)")) {
			addMethods(inventory.methods, row.path, row.methods)
		}
	}
	if wellKnownFeatureMentioned("mail autoconfiguration", idea) || wellKnownFeatureMentioned("mail client autoconfiguration", idea) {
		for _, row := range parseWellKnownProtocolExceptions(sectionLines(ai, "### Well-Known Protocol Exceptions (per-standard route declarations)")) {
			if strings.Contains(row.path, "/autoconfig/") {
				addMethods(inventory.methods, row.path, row.methods)
			}
		}
	}
	return inventory
}

type wellKnownMethodRoute struct {
	path    string
	methods []string
}

func parseWellKnownProtocolExceptions(markdown string) []wellKnownMethodRoute {
	var routes []wellKnownMethodRoute
	parseMarkdownTable(markdown, func(header, cells []string) {
		methodPathColumn := tableColumn(header, "Method and path")
		if methodPathColumn < 0 || len(cells) <= methodPathColumn {
			return
		}
		cell := cells[methodPathColumn]
		matches := wellKnownMethodPath.FindAllStringSubmatch(cell, -1)
		for _, match := range matches {
			method, path := match[1], match[2]
			routes = append(routes, wellKnownMethodRoute{path: path, methods: []string{method}})
			if method == http.MethodPost && strings.Contains(strings.ToLower(cell), "same for `simplereenroll`") && strings.HasSuffix(path, "/simpleenroll") {
				routes = append(routes, wellKnownMethodRoute{path: strings.TrimSuffix(path, "simpleenroll") + "simplereenroll", methods: []string{method}})
			}
		}
	})
	return routes
}

func wellKnownRouteEnabled(path, idea string) bool {
	switch path {
	case "/.well-known/security.txt", "/.well-known/llms.txt":
		return true
	case "/.well-known/pgp-key.asc", "/.well-known/openpgpkey/hu/{hash}", "/.well-known/openpgpkey/policy":
		return wellKnownFeatureMentioned("pgp", idea)
	case "/.well-known/acme-challenge/{token}":
		return wellKnownFeatureMentioned("acme", idea)
	case "/.well-known/webfinger":
		return wellKnownFeatureMentioned("webfinger", idea) || strings.Contains(strings.ToLower(idea), "acct:")
	case "/.well-known/nodeinfo":
		return wellKnownFeatureMentioned("nodeinfo", idea) || wellKnownFeatureMentioned("federat", idea)
	case "/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server":
		return wellKnownFeatureMentioned("oauth", idea)
	case "/.well-known/gpc.json":
		return wellKnownFeatureMentioned("global privacy control", idea)
	case "/.well-known/openid-configuration":
		return wellKnownFeatureMentioned("oidc provider", idea) || wellKnownFeatureMentioned("openid provider", idea)
	case "/.well-known/assetlinks.json":
		return wellKnownFeatureMentioned("android app links", idea)
	case "/.well-known/apple-app-site-association":
		return wellKnownFeatureMentioned("apple universal links", idea) || wellKnownFeatureMentioned("app clips", idea)
	case "/.well-known/mta-sts.txt":
		return wellKnownFeatureMentioned("mta-sts", idea) || wellKnownFeatureMentioned("inbound mail policy", idea)
	case "/.well-known/autoconfig/mail/config-v1.1.xml":
		return wellKnownFeatureMentioned("mail autoconfiguration", idea)
	default:
		return false
	}
}

func wellKnownFeatureMentioned(feature, idea string) bool {
	return strings.Contains(strings.ToLower(idea), strings.ToLower(feature))
}

func addMethods(routes map[string]struct{}, path string, methods []string) {
	for _, method := range methods {
		routes[routeKey(method, path)] = struct{}{}
	}
}

func sectionLines(markdown, heading string) string {
	lines := strings.Split(markdown, "\n")
	start := -1
	for index, line := range lines {
		if strings.TrimSpace(line) == heading {
			start = index + 1
			break
		}
	}
	if start < 0 {
		return ""
	}
	end := len(lines)
	for index := start; index < len(lines); index++ {
		if strings.HasPrefix(strings.TrimSpace(lines[index]), "### ") {
			end = index
			break
		}
	}
	return strings.Join(lines[start:end], "\n")
}

func parseMarkdownTable(markdown string, add func(header, cells []string)) {
	lines := strings.Split(markdown, "\n")
	for index := 0; index < len(lines); index++ {
		line := strings.TrimSpace(lines[index])
		if !strings.HasPrefix(line, "|") {
			continue
		}
		header := markdownTableCells(line)
		for index++; index < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[index]), "|"); index++ {
			cells := markdownTableCells(strings.TrimSpace(lines[index]))
			if !isMarkdownSeparator(cells) && len(cells) == len(header) {
				add(header, cells)
			}
		}
		index--
	}
}

func tableColumn(header []string, name string) int {
	for index, cell := range header {
		if strings.EqualFold(strings.TrimSpace(cell), name) {
			return index
		}
	}
	return -1
}

func inventoryRouterRoutes(routes map[string]struct{}) map[string]struct{} {
	filtered := make(map[string]struct{}, len(routes))
	for route := range routes {
		_, path, _ := strings.Cut(route, " ")
		if isNonInventoryStaticRoute(path) {
			continue
		}
		filtered[route] = struct{}{}
	}
	return filtered
}

func isNonInventoryStaticRoute(path string) bool {
	if path == "/favicon.ico" || path == "/robots.txt" || path == "/manifest.json" || path == "/service-worker.js" || path == "/static/*" {
		return true
	}
	return path == "/sitemap.xml" || path == "/sitemap-{chunk}.xml" || path == "/feed.xml" || path == "/rss.xml"
}

func parseIDEARouteSection(markdown, title, apiVersion string) (routeInventory, bool) {
	var inventory routeInventory
	inventory.methods = make(map[string]struct{})
	lines := strings.Split(markdown, "\n")
	start := -1
	for index, line := range lines {
		if strings.TrimSpace(line) == "### "+title {
			start = index + 1
			break
		}
	}
	if start < 0 {
		return inventory, false
	}
	end := len(lines)
	for index := start; index < len(lines); index++ {
		if strings.HasPrefix(strings.TrimSpace(lines[index]), "### ") {
			end = index
			break
		}
	}
	parseMarkdownRouteTables(strings.Join(lines[start:end], "\n"), func(path string, methods []string, _ string, _ bool) {
		if len(methods) == 1 && methods[0] == "ALL" && !strings.HasSuffix(path, "/*") {
			inventory.invalid = append(inventory.invalid, "ALL method on non-prefix path "+path)
			return
		}
		path = strings.ReplaceAll(path, "{api_version}", apiVersion)
		path = stripRouteQuery(path)
		if strings.HasPrefix(path, "/api/"+apiVersion+"/") {
			path = strings.TrimSuffix(path, ".txt")
		}
		for _, expanded := range expandOptionalRouteSegments(path) {
			for _, method := range methods {
				if method == "ALL" {
					inventory.prefixes = append(inventory.prefixes, expanded)
					continue
				}
				inventory.methods[routeKey(method, expanded)] = struct{}{}
			}
		}
	})
	return inventory, true
}

func parseMarkdownRouteTables(markdown string, add func(path string, methods []string, description string, optional bool)) {
	lines := strings.Split(markdown, "\n")
	inFence := false
	optionalDepth := 0
	for index := 0; index < len(lines); index++ {
		line := strings.TrimSpace(lines[index])
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if strings.HasPrefix(line, "#") {
			depth := len(line) - len(strings.TrimLeft(line, "#"))
			if optionalDepth > 0 && depth <= optionalDepth {
				optionalDepth = 0
			}
			if strings.Contains(strings.ToUpper(line), "OPTIONAL") {
				optionalDepth = depth
			}
		}
		if !strings.HasPrefix(line, "|") {
			continue
		}
		header := markdownTableCells(line)
		pathColumn, methodColumn := routeTableColumns(header)
		if pathColumn < 0 || methodColumn < 0 {
			continue
		}
		for index++; index < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[index]), "|"); index++ {
			cells := markdownTableCells(strings.TrimSpace(lines[index]))
			if len(cells) <= maxInt(pathColumn, methodColumn) || isMarkdownSeparator(cells) {
				continue
			}
			pathMatch := routePathCell.FindStringSubmatch(strings.TrimSpace(cells[pathColumn]))
			if len(pathMatch) != 2 {
				continue
			}
			methodCell := strings.TrimSpace(cells[methodColumn])
			methods := []string{}
			if methodCell == "ALL" {
				methods = append(methods, "ALL")
			} else if routeMethodCell.MatchString(methodCell) {
				methods = append(methods, strings.FieldsFunc(methodCell, func(r rune) bool { return r == '/' || r == ',' })...)
			} else {
				continue
			}
			description := ""
			if len(cells) > maxInt(pathColumn, methodColumn) {
				description = strings.Join(cells, " ")
			}
			lowerDescription := strings.ToLower(description)
			defaultEnabled := strings.Contains(lowerDescription, "default on") || strings.Contains(lowerDescription, "default true")
			conditional := strings.Contains(lowerDescription, "x-mounted-when") || strings.Contains(lowerDescription, "mounted only") || strings.Contains(lowerDescription, "when server.") || strings.Contains(lowerDescription, "when `server.")
			optional := optionalDepth > 0 || conditional && !defaultEnabled
			if strings.Contains(lowerDescription, "server.healthz.root.enabled") {
				optional = false
			}
			add(pathMatch[1], methods, description, optional)
		}
		index--
	}
}

func markdownTableCells(line string) []string {
	line = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(line), "|"), "|"))
	cells := strings.Split(line, "|")
	for index := range cells {
		cells[index] = strings.TrimSpace(cells[index])
	}
	return cells
}

func routeTableColumns(header []string) (int, int) {
	pathColumn, methodColumn := -1, -1
	for index, cell := range header {
		switch strings.ToLower(strings.TrimSpace(cell)) {
		case "endpoint", "path", "route", "api route":
			pathColumn = index
		case "method", "methods":
			methodColumn = index
		}
	}
	return pathColumn, methodColumn
}

func isMarkdownSeparator(cells []string) bool {
	if len(cells) == 0 {
		return false
	}
	for _, cell := range cells {
		if strings.Trim(cell, ":- ") != "" {
			return false
		}
	}
	return true
}

func expandOptionalRouteSegments(path string) []string {
	start := strings.IndexByte(path, '[')
	if start < 0 {
		return []string{path}
	}
	end := strings.IndexByte(path[start:], ']')
	if end < 0 {
		return []string{path}
	}
	end += start
	without := path[:start] + path[end+1:]
	with := path[:start] + path[start+1:end] + path[end+1:]
	return append(expandOptionalRouteSegments(without), expandOptionalRouteSegments(with)...)
}

func mergeRouteInventories(inventories ...map[string]struct{}) map[string]struct{} {
	merged := make(map[string]struct{})
	for _, inventory := range inventories {
		for key := range inventory {
			merged[key] = struct{}{}
		}
	}
	return merged
}

func routeKey(method, path string) string {
	return strings.ToUpper(method) + " " + path
}

func stripRouteQuery(path string) string {
	path, _, _ = strings.Cut(path, "?")
	return path
}

func assertPrefixesRegistered(t *testing.T, prefixes []string, mounted map[string]struct{}) {
	t.Helper()
	for _, prefix := range prefixes {
		found := false
		prefixPath := strings.TrimSuffix(prefix, "*")
		for key := range mounted {
			_, path, _ := strings.Cut(key, " ")
			if strings.HasPrefix(path, prefixPath) {
				found = true
			}
		}
		if !found {
			t.Errorf("inventory prefix %s has no mounted route", prefix)
		}
	}
}

func assertRouteSetsContain(t *testing.T, label string, expected, actual map[string]struct{}) {
	t.Helper()
	var missing []string
	for route := range expected {
		method, path, _ := strings.Cut(route, " ")
		if !hasMatchingRoute(actual, method, path) {
			missing = append(missing, route)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("%s is missing inventoried routes: %v", label, missing)
	}
}

func hasMatchingRoute(routes map[string]struct{}, method, expectedPath string) bool {
	for route := range routes {
		actualMethod, actualPath, _ := strings.Cut(route, " ")
		if actualMethod != method || !routePatternMatches(expectedPath, actualPath) {
			continue
		}
		return true
	}
	return false
}

func routePatternMatches(pattern, path string) bool {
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
		if part != pathParts[index] {
			return false
		}
	}
	return true
}

func inventoryOpenAPIRoutes(routes map[string]struct{}) map[string]struct{} {
	filtered := make(map[string]struct{}, len(routes))
	for route := range routes {
		_, path, _ := strings.Cut(route, " ")
		if isOpenAPIRoute(path) {
			filtered[route] = struct{}{}
		}
	}
	return filtered
}

func isOpenAPIRoute(path string) bool {
	if isInternalRoutePath(path) {
		return false
	}
	return strings.HasPrefix(path, "/api/") || path == "/mcp"
}

func isInternalRoutePath(path string) bool {
	return strings.HasPrefix(path, "/debug/") || path == "/metrics" || strings.HasPrefix(path, "/metrics/") || strings.HasPrefix(path, "/server/metrics") || path == "/api/metrics" || strings.HasPrefix(path, "/api/metrics/") || strings.Contains(path, "/server/metrics") || strings.HasPrefix(path, "/server/tor/")
}

func assertInternalRoutesHidden(t *testing.T, server *Server, inventory, mounted map[string]struct{}) {
	t.Helper()
	internal := make(map[string]struct{})
	for key := range inventory {
		_, path, _ := strings.Cut(key, " ")
		if isInternalRoutePath(path) {
			internal[key] = struct{}{}
		}
	}
	for route := range inventoryRouterRoutes(mounted) {
		_, path, _ := strings.Cut(route, " ")
		if isInternalRoutePath(path) {
			internal[route] = struct{}{}
		}
	}
	listed := make(map[string]struct{})
	for _, endpoint := range server.swagger.ListedEndpoints() {
		listed[routeKey(endpoint.Method, endpoint.Path)] = struct{}{}
	}
	for route := range internal {
		if _, found := listed[route]; found {
			t.Errorf("INTERNAL route %s appeared in llms.txt discovery", route)
		}
	}
	tools := make(map[string]struct{})
	for _, tool := range server.swagger.MCPTools() {
		tools[routeKey(tool.Method, tool.Path)] = struct{}{}
	}
	for route := range internal {
		if _, found := tools[route]; found {
			t.Errorf("INTERNAL route %s appeared in MCP tools", route)
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ __schema { queryType { fields { name description } } } }"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.graphql.ServeGraphQL(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GraphQL schema query returned %d: %s", response.Code, response.Body.String())
	}
	for route := range internal {
		_, path, _ := strings.Cut(route, " ")
		if strings.Contains(response.Body.String(), path) {
			t.Errorf("INTERNAL route %s appeared in GraphQL schema", route)
		}
	}
}

func maxInt(left, right int) int {
	if left > right {
		return left
	}
	return right
}

func TestRouteInventoryParserRejectsInlineMethodsAndExpandsPrefixes(t *testing.T) {
	markdown := strings.Join([]string{
		"| Method | Endpoint | Description |",
		"|--------|----------|-------------|",
		"| GET,POST | `/api/v1/items` | valid |",
		"| GET | `/api/v1/search?q={term}` | query is not part of route path |",
		"| GET /api/v1/inline | | illustrative |",
		"| ALL | `/admin/*` | prefix |",
		"| GET | `/metrics[/{service}]` | optional segment |",
	}, "\n")
	got := parseTemplateRouteInventory(markdown, "v1")
	for _, key := range []string{"GET /api/v1/items", "POST /api/v1/items", "GET /api/v1/search", "GET /metrics", "GET /metrics/{service}"} {
		if _, exists := got.methods[key]; !exists {
			t.Errorf("route inventory is missing %q", key)
		}
	}
	if len(got.prefixes) != 1 || got.prefixes[0] != "/admin/*" {
		t.Errorf("prefixes = %v, want [/admin/*]", got.prefixes)
	}
	if _, exists := got.methods["GET /api/v1/inline"]; exists {
		t.Error("inline method/path example was incorrectly treated as an inventory row")
	}
}

func TestWellKnownRouteInventoryUsesFixedMethodsAndFeatureConditions(t *testing.T) {
	ai := strings.Join([]string{
		"### Well-Known Protocol Exceptions (per-standard route declarations)",
		"| Standard | Method and path | Auth | Request | Response | Present when |",
		"|----------|-----------------|------|---------|----------|--------------|",
		"| RFC 7030 EST | `GET /.well-known/est/cacerts` and `GET /.well-known/est/{label}/cacerts` | None | None | 200 | The project runs an EST service (`IDEA.md`) |",
		"| RFC 7030 EST | `POST /.well-known/est/simpleenroll` and `POST /.well-known/est/{label}/simpleenroll`; the same for `simplereenroll` | Client credential | Body | 200 | The project runs an EST service (`IDEA.md`) |",
		"### Well-Known Support Matrix",
		"| Path | Present | Required When | Source | Content-Type | Behavior |",
		"|------|---------|---------------|--------|--------------|----------|",
		"| `/.well-known/security.txt` | Always | All projects | Generated | text/plain | RFC 9116 |",
		"| `/.well-known/llms.txt` | Always | All projects | Generated | text/plain | AI discovery file (also served at `/llms.txt`) |",
		"| `/.well-known/pgp-key.asc` | With feature | Keypair exists | Generated | text/plain | PGP public key |",
		"| `/.well-known/openpgpkey/hu/{hash}` and `/.well-known/openpgpkey/policy` | When defined | PGP key and same-host security contact | Generated | application/octet-stream | WKD direct method |",
		"| `/.well-known/est/**` | When defined | EST service | Dynamic | per method | EST |",
	}, "\n")
	got := parseWellKnownRouteInventory(ai, "No optional integrations are defined.")
	want := []string{
		"GET /.well-known/security.txt", "HEAD /.well-known/security.txt",
		"GET /.well-known/llms.txt", "HEAD /.well-known/llms.txt",
		"GET /llms.txt", "HEAD /llms.txt",
	}
	for _, route := range want {
		if _, ok := got.methods[route]; !ok {
			t.Errorf("fixed well-known inventory is missing %q", route)
		}
	}
	for _, route := range []string{
		"GET /.well-known/pgp-key.asc", "GET /.well-known/est/cacerts",
		"GET /.well-known/openpgpkey/hu/{hash}", "GET /.well-known/openpgpkey/policy",
		"POST /.well-known/est/simpleenroll", "POST /.well-known/est/simplereenroll",
	} {
		if _, ok := got.methods[route]; ok {
			t.Errorf("disabled well-known feature unexpectedly added %q", route)
		}
	}
	enabledPGP := parseWellKnownRouteInventory(ai, "This project has a PGP security key and contact.")
	for _, route := range []string{
		"GET /.well-known/pgp-key.asc", "HEAD /.well-known/pgp-key.asc",
		"GET /.well-known/openpgpkey/hu/{hash}", "HEAD /.well-known/openpgpkey/hu/{hash}",
		"GET /.well-known/openpgpkey/policy", "HEAD /.well-known/openpgpkey/policy",
	} {
		if _, ok := enabledPGP.methods[route]; !ok {
			t.Errorf("enabled PGP inventory is missing %q", route)
		}
	}
	enabledEST := parseWellKnownRouteInventory(ai, "This project runs an EST service.")
	for _, route := range []string{
		"GET /.well-known/est/cacerts", "GET /.well-known/est/{label}/cacerts",
		"POST /.well-known/est/simpleenroll", "POST /.well-known/est/{label}/simpleenroll",
		"POST /.well-known/est/simplereenroll", "POST /.well-known/est/{label}/simplereenroll",
	} {
		if _, ok := enabledEST.methods[route]; !ok {
			t.Errorf("enabled EST inventory is missing %q", route)
		}
	}
	if !isNonInventoryStaticRoute("/static/*") || !isNonInventoryStaticRoute("/feed.xml") || !isNonInventoryStaticRoute("/sitemap.xml") {
		t.Error("documented static and generated feed routes were not excluded from the generic inventory")
	}
	for _, path := range []string{"/feed.json", "/feed/{platform}.xml", "/sitemap-pages.xml", "/locales/{lang}.json"} {
		if isNonInventoryStaticRoute(path) {
			t.Errorf("unlisted route %q was hidden by a broad static-route exclusion", path)
		}
	}
}
