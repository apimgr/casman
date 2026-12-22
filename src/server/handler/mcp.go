package handler

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/requestinfo"
	"github.com/apimgr/casman/src/swagger"
)

const mcpProtocolVersion = "2026-07-28"
const maxMCPRequestBytes = 1 << 20

type mcpRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Method  string `json:"method"`
	Params  struct {
		Name      string         `json:"name"`
		URI       string         `json:"uri"`
		Arguments map[string]any `json:"arguments"`
	} `json:"params"`
	Meta map[string]any `json:"_meta"`
}

type mcpResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id"`
	Result  any       `json:"result,omitempty"`
	Error   *mcpError `json:"error,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// MCPHandler mounts the always-on MCP transport over the existing API router.
func (h *Handlers) MCPHandler(tools []swagger.MCPTool, api http.Handler) http.Handler {
	byName := make(map[string]swagger.MCPTool, len(tools))
	for _, tool := range tools {
		byName[tool.Name] = tool
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !h.mcpOriginAllowed(r) {
			mcpHTTPError(w, r, http.StatusForbidden, -32000, "errors.forbidden")
			return
		}
		credential, status := h.tokenFromBearer(r)
		if status != 0 {
			w.Header().Set("WWW-Authenticate", bearerChallenge(bearerToken(r.Header.Get("Authorization")) != ""))
			mcpHTTPError(w, r, http.StatusUnauthorized, -32000, "errors.unauthorized")
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			h.mcpCanonicalError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxMCPRequestBytes+1))
		if err != nil {
			h.mcpCanonicalError(w, r, http.StatusBadRequest, "BAD_REQUEST")
			return
		}
		if len(body) > maxMCPRequestBytes {
			h.mcpCanonicalError(w, r, http.StatusRequestEntityTooLarge, "CONTENT_TOO_LARGE")
			return
		}
		var request mcpRequest
		if err := json.Unmarshal(body, &request); err != nil || request.JSONRPC != "2.0" || request.Method == "" {
			h.mcpCanonicalError(w, r, http.StatusBadRequest, "BAD_REQUEST")
			return
		}
		protocolVersion, _ := request.Meta["io.modelcontextprotocol/protocolVersion"].(string)
		headerVersion := r.Header.Get("MCP-Protocol-Version")
		if request.Method == "initialize" {
			requested := headerVersion
			if requested == "" {
				requested = protocolVersion
			}
			if requested == "" {
				requested = "unspecified"
			}
			mcpUnsupportedProtocolVersion(w, r, request.ID, requested)
			return
		}
		if headerVersion == "" {
			mcpHTTPError(w, r, http.StatusBadRequest, -32020, "errors.header_mismatch")
			return
		}
		if headerVersion != mcpProtocolVersion {
			mcpUnsupportedProtocolVersion(w, r, request.ID, headerVersion)
			return
		}
		methodHeader := r.Header.Get("Mcp-Method")
		if protocolVersion != mcpProtocolVersion || methodHeader == "" || methodHeader != request.Method {
			mcpHTTPError(w, r, http.StatusBadRequest, -32020, "errors.header_mismatch")
			return
		}
		if request.Method == "tools/call" || request.Method == "resources/read" || request.Method == "prompts/get" {
			name := request.Params.Name
			if request.Method == "resources/read" {
				name = request.Params.URI
			}
			if name == "" || decodeMCPHeader(r.Header.Get("Mcp-Name")) != name {
				mcpHTTPError(w, r, http.StatusBadRequest, -32020, "errors.header_mismatch")
				return
			}
		}
		switch request.Method {
		case "tools/list":
			public := make([]map[string]any, 0, len(tools))
			language := i18n.LangFromRequest(r)
			for _, tool := range tools {
				if tool.OperatorOnly && credential.Kind != "operator" {
					continue
				}
				if credential.Scope == "read" && tool.Method != http.MethodGet {
					continue
				}
				localized := swagger.LocalizeMCPTool(language, tool)
				public = append(public, map[string]any{"name": localized.Name, "description": localized.Description, "inputSchema": localized.InputSchema, "annotations": localized.Annotations})
			}
			mcpWrite(w, http.StatusOK, mcpResponse{JSONRPC: "2.0", ID: request.ID, Result: map[string]any{"tools": public}})
		case "tools/call":
			tool, exists := byName[request.Params.Name]
			if exists && credential.Scope == "read" && tool.Method != http.MethodGet {
				w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
				mcpHTTPError(w, r, http.StatusForbidden, -32003, "errors.forbidden")
				return
			}
			if !exists || tool.OperatorOnly && credential.Kind != "operator" {
				mcpWrite(w, http.StatusOK, mcpResponse{JSONRPC: "2.0", ID: request.ID, Error: &mcpError{Code: -32602, Message: i18n.Translate(h.LanguageForRequest(r), "errors.unknown_tool")}})
				return
			}
			h.callMCPTool(w, r, api, tool, request.Params.Arguments, request.ID)
		default:
			mcpHTTPError(w, r, http.StatusNotFound, -32601, "errors.not_found")
		}
	})
}

func (h *Handlers) mcpCanonicalError(w http.ResponseWriter, r *http.Request, status int, code string) {
	h.apiError(w, r, status, code)
}

func (h *Handlers) mcpOriginAllowed(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.Path != "" && parsed.Path != "/" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	requestScheme := "http"
	if r.TLS != nil {
		requestScheme = "https"
	}
	requestOrigin := requestScheme + "://" + r.Host
	publicOrigin := strings.TrimRight(h.BaseURL(r), "/")
	if subtle.ConstantTimeCompare([]byte(origin), []byte(requestOrigin)) == 1 || subtle.ConstantTimeCompare([]byte(origin), []byte(publicOrigin)) == 1 {
		return true
	}
	for _, allowed := range h.ConfigSnapshot().Server.CORS.AllowedOrigins {
		if allowed != "" && allowed != "*" && subtle.ConstantTimeCompare([]byte(origin), []byte(strings.TrimRight(allowed, "/"))) == 1 {
			return true
		}
	}
	return false
}

func (h *Handlers) callMCPTool(w http.ResponseWriter, r *http.Request, api http.Handler, tool swagger.MCPTool, arguments map[string]any, id any) {
	if arguments == nil {
		arguments = map[string]any{}
	}
	if validateMCPArguments(tool.InputSchema, arguments) != "" {
		mcpWrite(w, http.StatusOK, mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpError{Code: -32602, Message: i18n.Translate(h.LanguageForRequest(r), "server_ui.mcp_errors.invalid_tool_arguments")}})
		return
	}
	path := tool.Path
	for key, value := range arguments {
		path = strings.ReplaceAll(path, "{"+key+"}", url.PathEscape(fmt.Sprint(value)))
	}
	query := url.Values{}
	if tool.Method == http.MethodGet || tool.Method == http.MethodDelete {
		for key, value := range arguments {
			if strings.Contains(tool.Path, "{"+key+"}") {
				continue
			}
			query.Set(key, mcpQueryValue(value))
		}
	}
	if strings.Contains(path, "{") {
		mcpWrite(w, http.StatusOK, mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpError{Code: -32602, Message: i18n.Translate(h.LanguageForRequest(r), "server_ui.mcp_errors.missing_path_argument")}})
		return
	}
	var body io.Reader
	if tool.Method != http.MethodGet && tool.Method != http.MethodDelete {
		bodyArguments := make(map[string]any, len(arguments))
		for key, value := range arguments {
			if !routeHasParameter(tool.Path, key) {
				bodyArguments[key] = value
			}
		}
		encoded, _ := json.Marshal(bodyArguments)
		body = bytes.NewReader(encoded)
	}
	ctx := requestinfo.WithSource(r.Context(), "mcp")
	request, _ := http.NewRequestWithContext(ctx, tool.Method, path+querySuffix(query), body)
	request.RemoteAddr = r.RemoteAddr
	request.Header.Set("Authorization", r.Header.Get("Authorization"))
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response := httptestResponse(api, request)
	isError := response.status >= 400
	result := map[string]any{"content": []map[string]string{{"type": "text", "text": string(response.body)}}, "isError": isError}
	mcpWrite(w, http.StatusOK, mcpResponse{JSONRPC: "2.0", ID: id, Result: result})
}

func validateMCPArguments(schema swagger.MCPInputSchema, arguments map[string]any) string {
	for name := range arguments {
		if _, ok := schema.Properties[name]; ok {
			continue
		}
		matched := false
		for pattern := range schema.PatternProperties {
			if ok, err := regexp.MatchString(pattern, name); err == nil && ok {
				matched = true
				break
			}
		}
		if !matched && !schema.AdditionalProperties {
			return "unknown argument"
		}
	}
	for _, name := range schema.Required {
		if _, ok := arguments[name]; !ok {
			return "missing required argument"
		}
	}
	return ""
}

func routeHasParameter(path, name string) bool {
	return name != "" && strings.Contains(path, "{"+name+"}")
}

func mcpQueryValue(value any) string {
	switch value.(type) {
	case map[string]any, []any:
		encoded, err := json.Marshal(value)
		if err == nil {
			return string(encoded)
		}
	}
	return fmt.Sprint(value)
}

type capturedResponse struct {
	status int
	body   []byte
}

func httptestResponse(api http.Handler, request *http.Request) capturedResponse {
	writer := &responseCapture{header: make(http.Header)}
	api.ServeHTTP(writer, request)
	return capturedResponse{status: writer.status, body: writer.body.Bytes()}
}

type responseCapture struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (w *responseCapture) Header() http.Header { return w.header }
func (w *responseCapture) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *responseCapture) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(body)
}

func querySuffix(query url.Values) string {
	encoded := query.Encode()
	if encoded == "" {
		return ""
	}
	return "?" + encoded
}

func decodeMCPHeader(value string) string {
	if !strings.HasPrefix(value, "=?base64?") || !strings.HasSuffix(value, "?=") {
		return value
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(value, "=?base64?"), "?="))
	if err != nil {
		return ""
	}
	return string(decoded)
}

func mcpHTTPError(w http.ResponseWriter, r *http.Request, status, code int, key string) {
	mcpWrite(w, status, mcpResponse{JSONRPC: "2.0", ID: nil, Error: &mcpError{Code: code, Message: i18n.Translate(i18n.LangFromRequest(r), key)}})
}

func mcpUnsupportedProtocolVersion(w http.ResponseWriter, r *http.Request, id any, requested string) {
	mcpWrite(w, http.StatusBadRequest, mcpResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &mcpError{
			Code:    -32022,
			Message: i18n.Translate(i18n.LangFromRequest(r), "errors.unsupported_protocol_version"),
			Data:    map[string]any{"supported": []string{mcpProtocolVersion}, "requested": requested},
		},
	})
}

func mcpWrite(w http.ResponseWriter, status int, response mcpResponse) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(response)
}
