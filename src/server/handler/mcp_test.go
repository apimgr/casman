package handler

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/secret"
	"github.com/apimgr/casman/src/server/ownertoken"
	"github.com/apimgr/casman/src/server/requestinfo"
	"github.com/apimgr/casman/src/server/store"
	"github.com/apimgr/casman/src/swagger"
)

func TestMCPValidationAndInProcessToolDispatch(t *testing.T) {
	h := newTestHandlers(t)
	db, err := store.New(filepath.Join(t.TempDir(), "mcp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h.db.Store(db)
	h.ConfigureOperatorToken("operator-secret")
	vault, err := secret.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	owner, token, err := ownertoken.NewPrimary(vault, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateTokenOwner(owner); err != nil {
		t.Fatal(err)
	}
	readOwner, readToken, err := ownertoken.NewLinked(vault, owner.ID, "read-only", nil, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	readOwner.Scope = "read"
	if err := db.CreateLinkedToken(readOwner, 25); err != nil {
		t.Fatal(err)
	}
	called := false
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if source := requestinfo.Source(r.Context()); source != "mcp" {
			t.Errorf("dispatch source = %q, want mcp", source)
		}
		if r.RemoteAddr != "203.0.113.42:4567" {
			t.Errorf("dispatch remote address = %q, want original MCP client address", r.RemoteAddr)
		}
		if peer := requestinfo.OriginalPeer(r.Context()); peer != "192.0.2.10:8443" {
			t.Errorf("dispatch original peer = %q, want original MCP transport peer", peer)
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Errorf("dispatch authorization = %q", r.Header.Get("Authorization"))
		}
		if r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("dispatch path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	tool := swagger.MCPTool{Name: "getServerHealthz", Description: "Health check", Method: http.MethodGet, Path: "/api/v1/server/healthz"}
	writeTool := swagger.MCPTool{Name: "postContact", Description: "Submit contact", Method: http.MethodPost, Path: "/api/v1/server/contact"}
	operatorTool := swagger.MCPTool{Name: "reindexCatalog", Description: "Reindex the catalog", Method: http.MethodPost, Path: "/api/v1/operator/catalog/reindex", OperatorOnly: true}
	mcp := h.MCPHandler([]swagger.MCPTool{tool, writeTool, operatorTool}, api)

	request := func(method, body string, authenticated bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/mcp", strings.NewReader(body))
		if authenticated {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		if method == http.MethodPost {
			r.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
			r.Header.Set("Mcp-Method", "tools/list")
		}
		w := httptest.NewRecorder()
		mcp.ServeHTTP(w, r)
		return w
	}

	unauthorized := request(http.MethodPost, `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`, false)
	if unauthorized.Code != http.StatusUnauthorized || unauthorized.Header().Get("WWW-Authenticate") != `Bearer realm="casman"` {
		t.Fatalf("unauthorized response = %d, %q", unauthorized.Code, unauthorized.Header().Get("WWW-Authenticate"))
	}
	malformed := request(http.MethodPost, `not-json`, true)
	if malformed.Code != http.StatusBadRequest || !strings.Contains(malformed.Body.String(), `"error": "BAD_REQUEST"`) || strings.Contains(malformed.Body.String(), `"jsonrpc"`) {
		t.Fatalf("malformed request response = %d: %s", malformed.Code, malformed.Body.String())
	}
	legacy := request(http.MethodPost, `{"jsonrpc":"2.0","id":2,"method":"initialize"}`, true)
	if legacy.Code != http.StatusBadRequest || !strings.Contains(legacy.Body.String(), `"code":-32022`) || !strings.Contains(legacy.Body.String(), mcpProtocolVersion) {
		t.Fatalf("legacy response = %d: %s", legacy.Code, legacy.Body.String())
	}
	unsupported := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":8,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}`))
	unsupported.Header.Set("Authorization", "Bearer "+token)
	unsupported.Header.Set("MCP-Protocol-Version", "2025-11-25")
	unsupported.Header.Set("Mcp-Method", "tools/list")
	unsupportedResponse := httptest.NewRecorder()
	mcp.ServeHTTP(unsupportedResponse, unsupported)
	if unsupportedResponse.Code != http.StatusBadRequest || !strings.Contains(unsupportedResponse.Body.String(), `"code":-32022`) || !strings.Contains(unsupportedResponse.Body.String(), `"requested":"2025-11-25"`) || !strings.Contains(unsupportedResponse.Body.String(), mcpProtocolVersion) {
		t.Fatalf("unsupported-version response = %d: %s", unsupportedResponse.Code, unsupportedResponse.Body.String())
	}
	missingVersion := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`))
	missingVersion.Header.Set("Authorization", "Bearer "+token)
	missingVersion.Header.Set("Mcp-Method", "tools/list")
	missingVersionResponse := httptest.NewRecorder()
	mcp.ServeHTTP(missingVersionResponse, missingVersion)
	if missingVersionResponse.Code != http.StatusBadRequest || !strings.Contains(missingVersionResponse.Body.String(), `"code":-32020`) {
		t.Fatalf("missing-version-header response = %d: %s", missingVersionResponse.Code, missingVersionResponse.Body.String())
	}
	listed := request(http.MethodPost, `{"jsonrpc":"2.0","id":3,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`, true)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), "getServerHealthz") {
		t.Fatalf("tools/list response = %d: %s", listed.Code, listed.Body.String())
	}
	if strings.Contains(listed.Body.String(), "reindexCatalog") {
		t.Fatalf("owner tools/list exposed an operator-only tool: %s", listed.Body.String())
	}
	readList := httptest.NewRecorder()
	readRequest := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":4,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`))
	readRequest.Header.Set("Authorization", "Bearer "+readToken)
	readRequest.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	readRequest.Header.Set("Mcp-Method", "tools/list")
	mcp.ServeHTTP(readList, readRequest)
	if readList.Code != http.StatusOK || !strings.Contains(readList.Body.String(), "getServerHealthz") || strings.Contains(readList.Body.String(), "postContact") {
		t.Fatalf("read-only tool list = %d: %s", readList.Code, readList.Body.String())
	}
	readWriteCall := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"postContact","arguments":{}},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`))
	readWriteCall.Header.Set("Authorization", "Bearer "+readToken)
	readWriteCall.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	readWriteCall.Header.Set("Mcp-Method", "tools/call")
	readWriteCall.Header.Set("Mcp-Name", "postContact")
	readWriteResponse := httptest.NewRecorder()
	mcp.ServeHTTP(readWriteResponse, readWriteCall)
	if readWriteResponse.Code != http.StatusForbidden || readWriteResponse.Header().Get("WWW-Authenticate") != `Bearer error="insufficient_scope"` || !strings.Contains(readWriteResponse.Body.String(), "Permission denied.") {
		t.Fatalf("read-only write tool call = %d: %s", readWriteResponse.Code, readWriteResponse.Body.String())
	}
	operatorListRequest := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":5,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`))
	operatorListRequest.Header.Set("Authorization", "Bearer operator-secret")
	operatorListRequest.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	operatorListRequest.Header.Set("Mcp-Method", "tools/list")
	operatorListResponse := httptest.NewRecorder()
	mcp.ServeHTTP(operatorListResponse, operatorListRequest)
	if operatorListResponse.Code != http.StatusOK || !strings.Contains(operatorListResponse.Body.String(), "reindexCatalog") {
		t.Fatalf("operator tools/list = %d: %s", operatorListResponse.Code, operatorListResponse.Body.String())
	}

	callBody := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"getServerHealthz","arguments":{}},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(callBody))
	r.RemoteAddr = "203.0.113.42:4567"
	r = r.WithContext(requestinfo.WithOriginalPeer(r.Context(), "192.0.2.10:8443"))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	r.Header.Set("Mcp-Method", "tools/call")
	r.Header.Set("Mcp-Name", "getServerHealthz")
	r.Header.Set("Mcp-Session-Id", "legacy-session")
	w := httptest.NewRecorder()
	mcp.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !called || !strings.Contains(w.Body.String(), `"isError":false`) || w.Header().Get("Mcp-Session-Id") != "" {
		t.Fatalf("tools/call response = %d, called=%v: %s", w.Code, called, w.Body.String())
	}
	var response map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response["id"].(float64) != 4 {
		t.Fatalf("response id = %#v", response["id"])
	}
	operatorCallBody := `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"reindexCatalog","arguments":{}},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`
	operatorCall := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(operatorCallBody))
	operatorCall.Header.Set("Authorization", "Bearer "+token)
	operatorCall.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	operatorCall.Header.Set("Mcp-Method", "tools/call")
	operatorCall.Header.Set("Mcp-Name", "reindexCatalog")
	operatorCallResponse := httptest.NewRecorder()
	mcp.ServeHTTP(operatorCallResponse, operatorCall)
	if operatorCallResponse.Code != http.StatusOK || !strings.Contains(operatorCallResponse.Body.String(), "Unknown tool") {
		t.Fatalf("owner operator-only tool call = %d: %s", operatorCallResponse.Code, operatorCallResponse.Body.String())
	}

	unauthorizedGet := httptest.NewRecorder()
	mcp.ServeHTTP(unauthorizedGet, httptest.NewRequest(http.MethodGet, "/mcp", nil))
	if unauthorizedGet.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET response = %d: %s", unauthorizedGet.Code, unauthorizedGet.Body.String())
	}
	get := httptest.NewRecorder()
	getRequest := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	getRequest.Header.Set("Authorization", "Bearer "+token)
	mcp.ServeHTTP(get, getRequest)
	if get.Code != http.StatusMethodNotAllowed || !strings.Contains(get.Header().Get("Content-Type"), "application/json") || !strings.Contains(get.Body.String(), `"error": "METHOD_NOT_ALLOWED"`) || strings.Contains(get.Body.String(), `"jsonrpc"`) {
		t.Fatalf("GET response = %d %q", get.Code, get.Header().Get("Content-Type"))
	}
	deleteRequest := httptest.NewRequest(http.MethodDelete, "/mcp", nil)
	deleteRequest.Header.Set("Authorization", "Bearer "+token)
	deleteResponse := httptest.NewRecorder()
	mcp.ServeHTTP(deleteResponse, deleteRequest)
	if deleteResponse.Code != http.StatusMethodNotAllowed || !strings.Contains(deleteResponse.Header().Get("Content-Type"), "application/json") || deleteResponse.Header().Get("Mcp-Session-Id") != "" {
		t.Fatalf("DELETE response = %d, content type %q", deleteResponse.Code, deleteResponse.Header().Get("Content-Type"))
	}
}

func TestMCPToolsListLocalizesOperationAndParameterDescriptions(t *testing.T) {
	h := newTestHandlers(t)
	h.ConfigureOperatorToken("operator-secret")
	tools := swagger.New("v", "http://localhost").MCPTools()
	mcp := h.MCPHandler(tools, http.NotFoundHandler())
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"` + mcpProtocolVersion + `"}}`
	request := httptest.NewRequest(http.MethodPost, "/mcp?lang=es", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer operator-secret")
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	request.Header.Set("Mcp-Method", "tools/list")
	response := httptest.NewRecorder()
	mcp.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("localized tools/list status = %d: %s", response.Code, response.Body.String())
	}
	var result struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				InputSchema struct {
					Type       string `json:"type"`
					Properties map[string]struct {
						Type        string `json:"type"`
						Description string `json:"description"`
					} `json:"properties"`
					Required []string `json:"required"`
				} `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode localized tools/list: %v", err)
	}
	for _, tool := range result.Result.Tools {
		if tool.Name != "getSearch" {
			continue
		}
		if tool.Description != "Consulta de búsqueda" {
			t.Errorf("Spanish tool description = %q", tool.Description)
		}
		if tool.InputSchema.Type != "object" || len(tool.InputSchema.Required) != 1 || tool.InputSchema.Required[0] != "q" {
			t.Errorf("localized input schema shape changed: %#v", tool.InputSchema)
		}
		if got := tool.InputSchema.Properties["q"]; got.Type != "string" || got.Description != "Texto de búsqueda o sugerencia." {
			t.Errorf("Spanish query property = %#v", got)
		}
		return
	}
	t.Fatal("getSearch MCP tool was not listed")
}

func TestMCPToolDispatchKeepsPathArgumentsOutOfRequestBody(t *testing.T) {
	h := newTestHandlers(t)
	tool := swagger.MCPTool{Name: "patchToken", Method: http.MethodPatch, Path: "/api/v1/server/preferences/tokens/{id}", InputSchema: swagger.MCPInputSchema{Properties: map[string]map[string]any{"id": {"type": "string"}, "name": {"type": "string"}}, Required: []string{"id"}}}
	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	request.RemoteAddr = "192.0.2.1:1234"
	response := httptest.NewRecorder()
	called := false
	h.callMCPTool(response, request, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.URL.Path != "/api/v1/server/preferences/tokens/token-123" {
			t.Errorf("dispatched path = %q", r.URL.Path)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode dispatched body: %v", err)
		}
		if body["name"] != "rotated" || body["id"] != nil {
			t.Errorf("dispatched JSON body = %#v, want only non-path fields", body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}), tool, map[string]any{"id": "token-123", "name": "rotated"}, 1)
	if !called || response.Code != http.StatusOK {
		t.Fatalf("dispatch response = (%d, called=%t): %s", response.Code, called, response.Body.String())
	}
}

func TestEveryMCPToolDispatchCarriesMCPAuditSource(t *testing.T) {
	h := newTestHandlers(t)
	tools := swagger.New("v", "http://localhost").MCPTools()
	if len(tools) == 0 {
		t.Fatal("MCP operation registry is empty")
	}
	dispatched := make(map[string]bool, len(tools))
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if source := requestinfo.Source(r.Context()); source != "mcp" {
			t.Errorf("dispatch %s %s source = %q, want mcp", r.Method, r.URL.Path, source)
		}
		dispatched[r.Method+" "+r.URL.Path] = true
		w.WriteHeader(http.StatusOK)
	})
	for _, tool := range tools {
		arguments := make(map[string]any, len(tool.InputSchema.Required))
		for _, name := range tool.InputSchema.Required {
			arguments[name] = "test-value"
		}
		request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		response := httptest.NewRecorder()
		h.callMCPTool(response, request, api, tool, arguments, tool.Name)
		if response.Code != http.StatusOK {
			t.Errorf("dispatch %s %s response = %d: %s", tool.Method, tool.Path, response.Code, response.Body.String())
		}
	}
	if len(dispatched) != len(tools) {
		t.Fatalf("dispatched %d of %d MCP operations", len(dispatched), len(tools))
	}
}

func TestMCPToolArgumentsHonorAdvertisedSchema(t *testing.T) {
	schema := swagger.MCPInputSchema{
		Properties:        map[string]map[string]any{"q": {"type": "string"}},
		PatternProperties: map[string]swagger.Schema{"^[a-z]+$": {Type: "string"}},
		Required:          []string{"q"},
	}
	for _, test := range []struct {
		name      string
		arguments map[string]any
		wantError bool
	}{
		{name: "documented property and pattern", arguments: map[string]any{"q": "query", "prefs": "dark"}},
		{name: "missing required", arguments: map[string]any{"other": "value"}, wantError: true},
		{name: "unknown property", arguments: map[string]any{"q": "query", "extra-field": "value"}, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := validateMCPArguments(schema, test.arguments)
			if (got != "") != test.wantError {
				t.Fatalf("validateMCPArguments() = %q, want error=%t", got, test.wantError)
			}
		})
	}
}

func TestMCPRejectsOversizedRequestBodies(t *testing.T) {
	h := newTestHandlers(t)
	h.ConfigureOperatorToken("operator-secret")
	mcp := h.MCPHandler(nil, http.NotFoundHandler())
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}` + strings.Repeat(" ", maxMCPRequestBytes)
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer operator-secret")
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	request.Header.Set("Mcp-Method", "tools/list")
	response := httptest.NewRecorder()
	mcp.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge || !strings.Contains(response.Body.String(), `"error": "CONTENT_TOO_LARGE"`) {
		t.Fatalf("oversized MCP request = %d %s", response.Code, response.Body.String())
	}
}

func TestMCPDecodesNonASCIINameHeader(t *testing.T) {
	h := newTestHandlers(t)
	h.ConfigureOperatorToken("operator-secret")
	name := "getRésumé"
	called := false
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	tool := swagger.MCPTool{Name: name, Method: http.MethodGet, Path: "/api/v1/healthz"}
	mcp := h.MCPHandler([]swagger.MCPTool{tool}, api)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":{}},"_meta":{"io.modelcontextprotocol/protocolVersion":"` + mcpProtocolVersion + `"}}`
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer operator-secret")
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	request.Header.Set("Mcp-Method", "tools/call")
	request.Header.Set("Mcp-Name", "=?base64?"+base64.StdEncoding.EncodeToString([]byte(name))+"?=")
	response := httptest.NewRecorder()
	mcp.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !called {
		t.Fatalf("encoded non-ASCII tool name response = %d %s; dispatched=%t", response.Code, response.Body.String(), called)
	}
	request = httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer operator-secret")
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	request.Header.Set("Mcp-Method", "tools/call")
	request.Header.Set("Mcp-Name", "=?base64?%%%?=")
	response = httptest.NewRecorder()
	mcp.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"code":-32020`) {
		t.Fatalf("malformed encoded name response = %d %s", response.Code, response.Body.String())
	}
}

func TestMCPHeaderValidationUnknownMethodAndJSONMediaType(t *testing.T) {
	h := newTestHandlers(t)
	h.ConfigureOperatorToken("operator-secret")
	mcp := h.MCPHandler(nil, http.NotFoundHandler())
	tests := []struct {
		name          string
		body          string
		protocol      string
		method        string
		toolName      string
		wantStatus    int
		wantErrorCode string
		accept        string
	}{
		{
			name:          "method header mismatch",
			body:          `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`,
			protocol:      mcpProtocolVersion,
			method:        "tools/call",
			wantStatus:    http.StatusBadRequest,
			wantErrorCode: `"code":-32020`,
		},
		{
			name:          "body protocol mismatch",
			body:          `{"jsonrpc":"2.0","id":2,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}`,
			protocol:      mcpProtocolVersion,
			method:        "tools/list",
			wantStatus:    http.StatusBadRequest,
			wantErrorCode: `"code":-32020`,
		},
		{
			name:          "tool name mismatch",
			body:          `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"getHealthz","arguments":{}},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`,
			protocol:      mcpProtocolVersion,
			method:        "tools/call",
			toolName:      "other",
			wantStatus:    http.StatusBadRequest,
			wantErrorCode: `"code":-32020`,
		},
		{
			name:          "unknown method with browser accept",
			body:          `{"jsonrpc":"2.0","id":4,"method":"prompts/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`,
			protocol:      mcpProtocolVersion,
			method:        "prompts/list",
			wantStatus:    http.StatusNotFound,
			wantErrorCode: `"code":-32601`,
			accept:        "text/html",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(test.body))
			r.Header.Set("Authorization", "Bearer operator-secret")
			r.Header.Set("MCP-Protocol-Version", test.protocol)
			r.Header.Set("Mcp-Method", test.method)
			if test.toolName != "" {
				r.Header.Set("Mcp-Name", test.toolName)
			}
			if test.accept != "" {
				r.Header.Set("Accept", test.accept)
			}
			w := httptest.NewRecorder()
			mcp.ServeHTTP(w, r)
			if w.Code != test.wantStatus || !strings.Contains(w.Body.String(), test.wantErrorCode) {
				t.Fatalf("response = %d %s, want status %d and error %s", w.Code, w.Body.String(), test.wantStatus, test.wantErrorCode)
			}
			if !strings.Contains(w.Header().Get("Content-Type"), "application/json") {
				t.Fatalf("content type = %q, want application/json", w.Header().Get("Content-Type"))
			}
		})
	}
}

func TestMCPOriginValidationRunsBeforeAuthentication(t *testing.T) {
	h := newTestHandlers(t)
	h.cfg.Server.CORS.AllowedOrigins = []string{"*"}
	mcp := h.MCPHandler(nil, http.NotFoundHandler())
	r := httptest.NewRequest(http.MethodPost, "http://localhost/mcp", strings.NewReader("{}"))
	r.Header.Set("Origin", "https://untrusted.example")
	w := httptest.NewRecorder()
	mcp.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("Origin response = %d, want 403: %s", w.Code, w.Body.String())
	}
	r.Method = http.MethodGet
	w = httptest.NewRecorder()
	mcp.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("disallowed Origin must precede the method check: status = %d, want 403", w.Code)
	}
}

func TestMCPGraphQLGetEncodesVariablesAsJSON(t *testing.T) {
	h := newTestHandlers(t)
	var gotQuery, gotVariables, gotOperationName string
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query().Get("query")
		gotVariables = r.URL.Query().Get("variables")
		gotOperationName = r.URL.Query().Get("operationName")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":{}}`))
	})
	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	response := httptest.NewRecorder()
	tool := swagger.MCPTool{Method: http.MethodGet, Path: "/api/v1/server/graphql", InputSchema: swagger.MCPInputSchema{Properties: map[string]map[string]any{
		"query": {"type": "string"}, "variables": {"type": "string"}, "operationName": {"type": "string"},
	}, Required: []string{"query"}}}
	h.callMCPTool(response, request, api, tool, map[string]any{
		"query":         "query Lookup($name: String!) { search(query: $name) { total } }",
		"variables":     map[string]any{"name": "ls"},
		"operationName": "Lookup",
	}, 1)
	if gotQuery != "query Lookup($name: String!) { search(query: $name) { total } }" || gotVariables != `{"name":"ls"}` || gotOperationName != "Lookup" {
		t.Fatalf("GraphQL query arguments = (%q, %q, %q)", gotQuery, gotVariables, gotOperationName)
	}
}
