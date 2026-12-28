package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"

	servertemplate "github.com/apimgr/casman/src/server/template"
	"github.com/go-chi/chi/v5"
)

var routePathCell = regexp.MustCompile("^`(/[^`\\s|]*)`$")
var routeMethodCell = regexp.MustCompile(`^(GET|POST|PUT|PATCH|DELETE)([/,]\s*(GET|POST|PUT|PATCH|DELETE))*$`)
var protocolMethodCell = regexp.MustCompile(`^[A-Z]+([/,][A-Z]+)*$`)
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
		t.Fatalf("invalid route inventory rows: AI.md=%v IDEA.md API=%v IDEA.md pages=%v", templateRoutes.invalid, projectAPIRoutes.invalid, projectPageRoutes.invalid)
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
	assertPrefixesRegistered(t, templateRoutes.prefixes, expected, mounted)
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
	assertRouteSetsMatch(t, "OpenAPI", expectedOpenAPI, openAPIRoutes)
	assertRouteSetsMatch(t, "API router", expectedOpenAPI, inventoryOpenAPIRoutes(mounted))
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
	parseMarkdownRouteTables(markdown, "AI.md", 0, false, &inventory.invalid, func(path string, methods []string, description string, optional bool) {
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
	if strings.Contains(markdown, "/api/{api_version}/server/metrics[/{service}]") {
		for _, service := range []string{"", "prometheus", "grafana", "loki"} {
			path := "/api/" + apiVersion + "/server/metrics"
			if service != "" {
				path += "/" + service
			}
			inventory.methods[routeKey(http.MethodGet, path)] = struct{}{}
		}
	}
	return inventory
}

func parseWellKnownRouteInventory(ai, idea string) routeInventory {
	inventory := routeInventory{methods: make(map[string]struct{})}
	parseMarkdownTable(sectionLines(ai, "### Well-Known Support Matrix"), func(header, cells []string) {
		pathColumn := tableColumn(header, "Path")
		if pathColumn < 0 || len(cells) <= pathColumn {
			return
		}
		pathCell := cells[pathColumn]
		for _, match := range wellKnownPathCell.FindAllStringSubmatch(pathCell, -1) {
			path := match[1]
			if strings.HasSuffix(path, "/**") || !wellKnownRouteEnabled(path, idea) {
				continue
			}
			addMethods(inventory.methods, path, []string{http.MethodGet, http.MethodHead})
		}
		if strings.Contains(strings.ToLower(pathCell), "llms.txt") && strings.Contains(strings.ToLower(strings.Join(cells, " ")), "also served at `/llms.txt`") {
			addMethods(inventory.methods, "/llms.txt", []string{http.MethodGet, http.MethodHead})
		}
	})

	protocolRows := parseWellKnownProtocolExceptions(sectionLines(ai, "### Well-Known Protocol Exceptions (per-standard route declarations)"))
	if wellKnownFeatureMentioned("est service", idea) || wellKnownFeatureMentioned("rfc 7030", idea) {
		for _, row := range protocolRows {
			addMethods(inventory.methods, row.path, row.methods)
		}
	}
	if wellKnownFeatureMentioned("mail autoconfiguration", idea) || wellKnownFeatureMentioned("mail client autoconfiguration", idea) {
		for _, row := range protocolRows {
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
		for _, match := range wellKnownMethodPath.FindAllStringSubmatch(cell, -1) {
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
	case "/.well-known/pgp-key.asc":
		return wellKnownFeatureMentioned("pgp", idea)
	case "/.well-known/acme-challenge/{token}":
		return wellKnownFeatureMentioned("acme", idea)
	case "/.well-known/webfinger":
		return strings.Contains(strings.ToLower(idea), "acct:") || wellKnownFeatureMentioned("webfinger", idea)
	case "/.well-known/nodeinfo":
		return wellKnownFeatureMentioned("federat", idea)
	case "/.well-known/oauth-protected-resource":
		return wellKnownFeatureMentioned("oauth for mcp", idea) || wellKnownFeatureMentioned("oauth for its api", idea)
	case "/.well-known/oauth-authorization-server":
		return wellKnownFeatureMentioned("oauth authorization server", idea)
	case "/.well-known/gpc.json":
		return wellKnownFeatureMentioned("global privacy control", idea)
	case "/.well-known/openpgpkey/hu/{hash}", "/.well-known/openpgpkey/policy":
		return wellKnownFeatureMentioned("pgp", idea) && wellKnownFeatureMentioned("security contact", idea)
	case "/.well-known/openid-configuration":
		return wellKnownFeatureMentioned("oidc provider", idea)
	case "/.well-known/assetlinks.json":
		return wellKnownFeatureMentioned("android app links", idea)
	case "/.well-known/apple-app-site-association":
		return wellKnownFeatureMentioned("apple universal links", idea) || wellKnownFeatureMentioned("webcredentials", idea) || wellKnownFeatureMentioned("app clips", idea)
	case "/.well-known/mta-sts.txt":
		return wellKnownFeatureMentioned("inbound mail policy", idea)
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
	return path == "/feed.xml" || path == "/rss.xml"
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
	section := strings.Join(lines[start:end], "\n")
	if title == "Page routes" {
		inventory.invalid = append(inventory.invalid, validateIDEAPageRouteSection(section, start)...)
	}
	parseMarkdownRouteTables(section, "IDEA.md", start, true, &inventory.invalid, func(path string, methods []string, _ string, _ bool) {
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

func validateIDEAPageRouteSection(markdown string, lineOffset int) []string {
	requiredColumns := []string{"Path", "Method", "Page or action", "Auth", "Purpose", "Form fields", "Paired API route"}
	lines := strings.Split(markdown, "\n")
	invalid := make([]string, 0)
	headerFound := false
	for index := 0; index < len(lines); index++ {
		line := strings.TrimSpace(lines[index])
		if !strings.HasPrefix(line, "|") {
			continue
		}
		header := markdownTableCells(line)
		pathColumn, methodColumn := routeTableColumns(header)
		if pathColumn < 0 || methodColumn < 0 {
			continue
		}
		headerFound = true
		columns := make(map[string]int, len(header))
		for column, name := range header {
			columns[strings.ToLower(strings.TrimSpace(name))] = column
		}
		for _, required := range requiredColumns {
			if _, exists := columns[strings.ToLower(required)]; !exists {
				invalid = append(invalid, routeCellError("IDEA.md", lineOffset+index+1, "header", strings.Join(header, " | "), "is missing required column `"+required+"`"))
			}
		}
		if len(invalid) > 0 {
			return invalid
		}
		for index++; index < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[index]), "|"); index++ {
			cells := markdownTableCells(strings.TrimSpace(lines[index]))
			if isMarkdownSeparator(cells) {
				continue
			}
			lineNumber := lineOffset + index + 1
			if len(cells) != len(header) {
				invalid = append(invalid, routeCellError("IDEA.md", lineNumber, "row", strings.Join(cells, " | "), "does not match the page route header"))
				continue
			}
			method := strings.TrimSpace(cells[columns["method"]])
			pageAction := strings.TrimSpace(cells[columns["page or action"]])
			auth := strings.TrimSpace(cells[columns["auth"]])
			purpose := strings.TrimSpace(cells[columns["purpose"]])
			fields := strings.TrimSpace(cells[columns["form fields"]])
			pairedAPI := strings.TrimSpace(cells[columns["paired api route"]])
			if pageAction == "" || auth == "" || purpose == "" {
				invalid = append(invalid, routeCellError("IDEA.md", lineNumber, "Page or action/Auth/Purpose", "", "must not be empty"))
			}
			switch method {
			case http.MethodGet:
				if fields != "N/A" || pairedAPI != "N/A" {
					invalid = append(invalid, routeCellError("IDEA.md", lineNumber, "Form fields/Paired API route", fields+" / "+pairedAPI, "must be `N/A` on a page row"))
				}
			case http.MethodPost:
				if fields == "" || fields == "N/A" {
					invalid = append(invalid, routeCellError("IDEA.md", lineNumber, "Form fields", fields, "must list action fields"))
				}
				lowerPurpose := strings.ToLower(purpose)
				if pairedAPI == "N/A" && !strings.Contains(lowerPurpose, "working copy") && !strings.Contains(lowerPurpose, "working-copy") {
					invalid = append(invalid, routeCellError("IDEA.md", lineNumber, "Paired API route", pairedAPI, "may be `N/A` only for a working-copy action"))
				}
				if pairedAPI != "N/A" {
					pairedPath := routePathCell.FindStringSubmatch(pairedAPI)
					if len(pairedPath) != 2 || !strings.HasPrefix(pairedPath[1], "/api/") {
						invalid = append(invalid, routeCellError("IDEA.md", lineNumber, "Paired API route", pairedAPI, "must be `N/A` or one backticked `/api/` path"))
					}
				}
			default:
				invalid = append(invalid, routeCellError("IDEA.md", lineNumber, "Method", method, "must be `GET` for a page or `POST` for a form action"))
			}
		}
		break
	}
	if !headerFound {
		return []string{routeCellError("IDEA.md", lineOffset+1, "header", "", "is missing the required methoded page route table")}
	}
	return invalid
}

func parseMarkdownRouteTables(markdown, source string, lineOffset int, allowProtocolMethods bool, invalid *[]string, add func(path string, methods []string, description string, optional bool)) {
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
		if illustrativeTableBefore(lines, index) {
			for index+1 < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[index+1]), "|") {
				index++
			}
			continue
		}
		header := markdownTableCells(line)
		pathColumn, methodColumn := routeTableColumns(header)
		if pathColumn < 0 || methodColumn < 0 {
			continue
		}
		for index++; index < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[index]), "|"); index++ {
			cells := markdownTableCells(strings.TrimSpace(lines[index]))
			if isMarkdownSeparator(cells) {
				continue
			}
			lineNumber := lineOffset + index + 1
			if len(cells) <= maxInt(pathColumn, methodColumn) {
				*invalid = append(*invalid, routeCellError(source, lineNumber, "row", "", "is missing the path or method cell"))
				continue
			}
			pathCell := strings.TrimSpace(cells[pathColumn])
			pathMatch := routePathCell.FindStringSubmatch(pathCell)
			if len(pathMatch) != 2 {
				*invalid = append(*invalid, routeCellError(source, lineNumber, header[pathColumn], pathCell, "must contain exactly one backticked path starting with `/`"))
				continue
			}
			methodCell := strings.TrimSpace(cells[methodColumn])
			methods, validMethodCell := parseRouteMethods(methodCell, allowProtocolMethods)
			if !validMethodCell {
				*invalid = append(*invalid, routeCellError(source, lineNumber, header[methodColumn], methodCell, "contains an unsupported or malformed method list"))
				continue
			}
			if len(methods) == 1 && methods[0] == "ALL" && !strings.HasSuffix(pathMatch[1], "/*") {
				*invalid = append(*invalid, routeCellError(source, lineNumber, header[methodColumn], methodCell, "`ALL` is valid only when the path ends in `/*`"))
				continue
			}
			if strings.HasSuffix(pathMatch[1], "/*") && (len(methods) != 1 || methods[0] != "ALL") {
				*invalid = append(*invalid, routeCellError(source, lineNumber, header[methodColumn], methodCell, "a prefix path ending in `/*` requires the `ALL` method"))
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

func illustrativeTableBefore(lines []string, tableStart int) bool {
	for index := tableStart - 1; index >= 0; index-- {
		line := strings.TrimSpace(lines[index])
		if line == "" {
			return false
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "illustrative") && strings.Contains(lower, "example") {
			return true
		}
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "|") || strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			return false
		}
	}
	return false
}

func parseRouteMethods(cell string, allowProtocolMethods bool) ([]string, bool) {
	if cell == "ALL" {
		return []string{"ALL"}, true
	}
	valid := routeMethodCell.MatchString(cell)
	if allowProtocolMethods {
		valid = protocolMethodCell.MatchString(cell)
	}
	if !valid {
		return nil, false
	}
	methods := strings.FieldsFunc(cell, func(r rune) bool { return r == '/' || r == ',' })
	for index := range methods {
		methods[index] = strings.TrimSpace(methods[index])
	}
	for _, method := range methods {
		if method == "ALL" {
			return nil, false
		}
	}
	return methods, true
}

func routeCellError(source string, line int, column, value, reason string) string {
	return source + ":" + strconv.Itoa(line) + ": " + column + " cell " + strconv.Quote(value) + " " + reason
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
	pathColumnCount := 0
	for index, cell := range header {
		column := strings.ToLower(strings.TrimSpace(cell))
		if (strings.Contains(column, "route") && !strings.Contains(column, "paired")) || column == "path" || column == "endpoint" {
			pathColumnCount++
		}
		switch column {
		case "endpoint", "path", "route", "api route":
			if pathColumn >= 0 {
				return -1, -1
			}
			pathColumn = index
		case "method", "methods":
			methodColumn = index
		}
	}
	if pathColumnCount > 1 {
		return -1, -1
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

func assertPrefixesRegistered(t *testing.T, prefixes []string, expected, mounted map[string]struct{}) {
	t.Helper()
	for _, prefix := range prefixes {
		found := false
		prefixPath := strings.TrimSuffix(prefix, "*")
		for key := range mounted {
			method, path, _ := strings.Cut(key, " ")
			if method == http.MethodHead && hasMatchingRoute(expected, http.MethodGet, path) {
				continue
			}
			if strings.HasPrefix(path, prefixPath) {
				found = true
				if !hasMatchingRoute(expected, method, path) {
					t.Errorf("router route %s under inventory prefix %s has no explicit route inventory row", key, prefix)
				}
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

func assertRouteSetsMatch(t *testing.T, label string, expected, actual map[string]struct{}) {
	t.Helper()
	assertRouteSetsContain(t, label, expected, actual)
	var unexpected []string
	for route := range actual {
		method, path, _ := strings.Cut(route, " ")
		if method == http.MethodOptions && !hasMatchingRoute(expected, method, path) {
			continue
		}
		if method == http.MethodHead && hasMatchingRoute(expected, http.MethodGet, path) {
			continue
		}
		if strings.HasPrefix(path, "/.well-known/") && !hasMatchingRoute(expected, method, path) {
			continue
		}
		if !hasMatchingRoute(expected, method, path) {
			unexpected = append(unexpected, route)
		}
	}
	sort.Strings(unexpected)
	if len(unexpected) > 0 {
		t.Errorf("%s has routes absent from the inventories: %v", label, unexpected)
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
		method, path, _ := strings.Cut(route, " ")
		if method == http.MethodHead {
			if _, getExists := routes[routeKey(http.MethodGet, path)]; getExists {
				continue
			}
		}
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
	if len(got.invalid) != 0 {
		t.Fatalf("valid inventory was rejected: %v", got.invalid)
	}
}

func TestRouteInventoryParserRejectsMalformedRows(t *testing.T) {
	cases := []struct {
		name string
		row  string
		cell string
	}{
		{name: "multiple paths", row: "| GET | `/one` and `/two` | invalid |", cell: "Endpoint cell"},
		{name: "inline path", row: "| GET /inline | | invalid |", cell: "Endpoint cell"},
		{name: "empty method", row: "| | `/empty-method` | invalid |", cell: "Method cell"},
		{name: "head is implicit", row: "| HEAD | `/head` | invalid |", cell: "Method cell"},
		{name: "options is middleware generated", row: "| OPTIONS | `/options` | invalid |", cell: "Method cell"},
		{name: "all is not a route method", row: "| ALL | `/admin` | invalid |", cell: "Method cell"},
		{name: "all cannot be combined", row: "| ALL/GET | `/admin/*` | invalid |", cell: "Method cell"},
		{name: "prefix needs all", row: "| GET | `/admin/*` | invalid |", cell: "Method cell"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			markdown := strings.Join([]string{
				"| Method | Endpoint | Description |",
				"|--------|----------|-------------|",
				test.row,
			}, "\n")
			got := parseTemplateRouteInventory(markdown, "v1")
			if len(got.invalid) != 1 {
				t.Fatalf("invalid rows = %v, want one row error", got.invalid)
			}
			if !strings.Contains(got.invalid[0], "AI.md:3: "+test.cell) {
				t.Errorf("error %q does not identify the source line and cell", got.invalid[0])
			}
		})
	}
}

func TestProjectRouteInventoryReportsMalformedCellsAndKeepsProtocolMethods(t *testing.T) {
	idea := strings.Join([]string{
		"### API routes",
		"| Method | Path | Notes |",
		"|--------|------|-------|",
		"| PROPFIND,OPTIONS | `/dav` | Protocol route |",
		"| GET | `/one` and `/two` | malformed path |",
	}, "\n")
	inventory, found := parseIDEARouteSection(idea, "API routes", "v1")
	if !found {
		t.Fatal("API route section was not found")
	}
	for _, route := range []string{"PROPFIND /dav", "OPTIONS /dav"} {
		if _, exists := inventory.methods[route]; !exists {
			t.Errorf("project protocol route inventory is missing %q", route)
		}
	}
	if len(inventory.invalid) != 1 || !strings.Contains(inventory.invalid[0], "IDEA.md:5: Path cell") {
		t.Errorf("malformed IDEA route error = %v, want IDEA.md line 5 path cell", inventory.invalid)
	}
}

func TestMethodlessWellKnownAndPairingTablesAreNotRouteInventories(t *testing.T) {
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
		"### API/web pairing examples",
		"| Web route | API route | Method |",
		"|-----------|-----------|--------|",
		"| `GET /server/about` | `/api/v1/server/about` | GET |",
		"### Methoded inventory",
		"| Method | Path |",
		"|--------|------|",
		"| GET | `/.well-known/security.txt` |",
		"",
		"The following illustrative example shows a generic route.",
		"| Method | Path |",
		"|--------|------|",
		"| GET | `/api/v1/{resource}` |",
	}, "\n")
	got := parseTemplateRouteInventory(ai, "v1")
	if len(got.invalid) != 0 {
		t.Fatalf("descriptive methodless tables produced malformed route errors: %v", got.invalid)
	}
	if len(got.methods) != 1 {
		t.Fatalf("methodless tables contributed routes: got %v", got.methods)
	}
	if _, ok := got.methods["GET /.well-known/security.txt"]; !ok {
		t.Fatal("methoded inventory row was not parsed")
	}
	if !isNonInventoryStaticRoute("/static/*") || !isNonInventoryStaticRoute("/feed.xml") || isNonInventoryStaticRoute("/sitemap.xml") || isNonInventoryStaticRoute("/sitemap-{n}.xml") {
		t.Error("sitemap routes must remain visible to the project route inventory")
	}
	for _, path := range []string{"/feed.json", "/feed/{platform}.xml", "/sitemap-pages.xml", "/locales/{lang}.json"} {
		if isNonInventoryStaticRoute(path) {
			t.Errorf("unlisted route %q was hidden by a broad static-route exclusion", path)
		}
	}
}

func TestWellKnownSupportMatrixUsesItsExplicitDriftRule(t *testing.T) {
	ai := strings.Join([]string{
		"### Well-Known Protocol Exceptions (per-standard route declarations)",
		"| Standard | Method and path | Auth | Request | Response | Present when |",
		"|----------|-----------------|------|---------|----------|--------------|",
		"| RFC 7030 EST | `GET /.well-known/est/cacerts` and `GET /.well-known/est/{label}/cacerts` | None | None | 200 | IDEA.md |",
		"| RFC 7030 EST | `POST /.well-known/est/simpleenroll`; the same for `simplereenroll` | Client credential | Body | 200 | IDEA.md |",
		"### Well-Known Support Matrix",
		"| Path | Present | Required When | Source | Content-Type | Behavior |",
		"|------|---------|---------------|--------|--------------|----------|",
		"| `/.well-known/security.txt` | Always | All projects | Generated | text/plain | RFC 9116 |",
		"| `/.well-known/llms.txt` | Always | All projects | Generated | text/plain | AI discovery file (also served at `/llms.txt`) |",
		"| `/.well-known/pgp-key.asc` | With feature | Keypair exists | Generated | text/plain | PGP public key |",
		"| `/.well-known/openpgpkey/hu/{hash}` and `/.well-known/openpgpkey/policy` | When defined | PGP key and contact | Generated | application/octet-stream | WKD direct method |",
	}, "\n")
	got := parseWellKnownRouteInventory(ai, "No optional integrations are defined.")
	for _, route := range []string{
		"GET /.well-known/security.txt", "HEAD /.well-known/security.txt",
		"GET /.well-known/llms.txt", "HEAD /.well-known/llms.txt",
		"GET /llms.txt", "HEAD /llms.txt",
	} {
		if _, exists := got.methods[route]; !exists {
			t.Errorf("well-known matrix inventory is missing %q", route)
		}
	}
	for _, route := range []string{
		"GET /.well-known/pgp-key.asc", "GET /.well-known/openpgpkey/hu/{hash}",
		"GET /.well-known/est/cacerts", "POST /.well-known/est/simpleenroll",
	} {
		if _, exists := got.methods[route]; exists {
			t.Errorf("disabled well-known feature unexpectedly added %q", route)
		}
	}
	enabled := parseWellKnownRouteInventory(ai, "This project has a PGP key and security contact and runs an EST service.")
	for _, route := range []string{
		"GET /.well-known/pgp-key.asc", "HEAD /.well-known/pgp-key.asc",
		"GET /.well-known/openpgpkey/hu/{hash}", "HEAD /.well-known/openpgpkey/policy",
		"GET /.well-known/est/cacerts", "GET /.well-known/est/{label}/cacerts",
		"POST /.well-known/est/simpleenroll", "POST /.well-known/est/simplereenroll",
	} {
		if _, exists := enabled.methods[route]; !exists {
			t.Errorf("enabled well-known feature is missing %q", route)
		}
	}
}
