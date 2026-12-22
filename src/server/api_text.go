package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/swagger"
)

type orderedField struct {
	name  string
	value any
}

type orderedObject struct {
	fields []orderedField
}

type apiTextResponseWriter struct {
	underlying http.ResponseWriter
	request    *http.Request
	route      *swagger.Route
	status     int
	body       bytes.Buffer
	passed     bool
}

func (w *apiTextResponseWriter) Header() http.Header { return w.underlying.Header() }

func (w *apiTextResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *apiTextResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.shouldPassThrough() {
		w.commit()
		return w.underlying.Write(body)
	}
	return w.body.Write(body)
}

func (w *apiTextResponseWriter) Flush() {
	w.commit()
	if flusher, ok := w.underlying.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *apiTextResponseWriter) Unwrap() http.ResponseWriter { return w.underlying }

func (w *apiTextResponseWriter) shouldPassThrough() bool {
	if w.status >= 400 {
		return false
	}
	if w.route != nil && w.route.Binary != "" {
		return true
	}
	contentType := strings.ToLower(w.Header().Get("Content-Type"))
	return contentType != "" && !strings.Contains(contentType, "application/json")
}

func (w *apiTextResponseWriter) commit() {
	if w.passed {
		return
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.passed = true
	w.underlying.WriteHeader(w.status)
	if w.body.Len() > 0 {
		_, _ = w.underlying.Write(w.body.Bytes())
		w.body.Reset()
	}
}

func (w *apiTextResponseWriter) finish() {
	if w.passed {
		return
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.shouldPassThrough() {
		w.commit()
		return
	}
	text := serializeAPITextWithRouteLanguage(w.body.Bytes(), w.status, w.request.Method, w.route, i18n.LangFromRequest(w.request))
	w.Header().Del("Content-Length")
	w.Header().Del("Content-Encoding")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.underlying.WriteHeader(w.status)
	if w.request.Method != http.MethodHead && w.status != http.StatusNoContent && w.status != http.StatusNotModified {
		_, _ = io.WriteString(w.underlying, text)
	}
	w.passed = true
}

func serializeAPIText(body []byte, status int, method string) string {
	return serializeAPITextWithRoute(body, status, method, nil)
}

func serializeAPITextWithRoute(body []byte, status int, method string, route *swagger.Route) string {
	return serializeAPITextWithRouteLanguage(body, status, method, route, "en")
}

func serializeAPITextWithRouteLanguage(body []byte, status int, method string, route *swagger.Route, language string) string {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	value, err := readOrderedJSON(decoder)
	if err != nil {
		text := strings.TrimSpace(string(body))
		if status >= 400 {
			if text == "" {
				text = localizedAPIStatusMessage(status, language)
			}
			return i18n.Translate(language, "api_text.error_label") + ": HTTP_ERROR: " + text + "\n"
		}
		return ensureOneNewline(text)
	}
	if route != nil && route.Response != nil {
		value = orderAPITextValue(value, reflect.TypeOf(route.Response))
	}
	if status >= 400 {
		return serializeAPIError(value, status, language)
	}
	if route != nil && route.Primary != "" {
		if primary, ok := primaryResponseValue(value, route.Primary); ok {
			if isAPITextScalar(primary) {
				return ensureOneNewline(scalarText(primary))
			}
		}
	}
	if object, ok := value.(orderedObject); ok {
		message := apiTextMessage(route, method, language)
		for _, field := range object.fields {
			if field.name == "message" {
				if value, ok := field.value.(string); ok && value != "" {
					message = value
				}
				break
			}
		}
		lines := []string{"OK: " + message}
		for _, field := range object.fields {
			if field.name == "message" || field.name == "ok" {
				continue
			}
			appendTextFields(&lines, field.name, field.value)
		}
		return strings.Join(lines, "\n") + "\n"
	}
	if values, ok := value.([]any); ok {
		count := i18n.FormatInteger(len(values), language)
		message := i18n.TranslateFormat(language, "api_text.messages.items_found", map[string]string{"count": count})
		lines := []string{"OK: " + message}
		previousWasObject := false
		for _, item := range values {
			if object, ok := item.(orderedObject); ok {
				if previousWasObject {
					lines = append(lines, "")
				}
				var fields []string
				for _, field := range object.fields {
					appendTextFields(&fields, field.name, field.value)
				}
				lines = append(lines, strings.Join(fields, "\n"))
				previousWasObject = true
			} else {
				lines = append(lines, scalarText(item))
				previousWasObject = false
			}
		}
		return strings.Join(lines, "\n") + "\n"
	}
	if value == nil {
		return "OK: " + apiTextMessage(route, method, language) + "\n"
	}
	return "OK: " + apiTextMessage(route, method, language) + "\nvalue: " + scalarText(value) + "\n"
}

func isAPITextScalar(value any) bool {
	switch value.(type) {
	case nil, string, bool, json.Number:
		return true
	default:
		return false
	}
}

func apiTextMessage(route *swagger.Route, method, language string) string {
	if route != nil && route.Message != "" {
		if route.OperationID != "" {
			key := "swagger.operations." + route.OperationID + ".message"
			return i18n.Translate(language, key)
		}
		return route.Message
	}
	return defaultAPIMessage(method, language)
}

func orderAPITextValue(value any, model reflect.Type) any {
	if model == nil || value == nil {
		return value
	}
	for model.Kind() == reflect.Pointer {
		model = model.Elem()
	}
	switch model.Kind() {
	case reflect.Slice, reflect.Array:
		values, ok := value.([]any)
		if !ok {
			return value
		}
		ordered := make([]any, len(values))
		for index, item := range values {
			ordered[index] = orderAPITextValue(item, model.Elem())
		}
		return ordered
	case reflect.Struct:
		object, ok := value.(orderedObject)
		if !ok {
			return value
		}
		byName := make(map[string]any, len(object.fields))
		for _, field := range object.fields {
			byName[field.name] = field.value
		}
		ordered := orderedObject{fields: make([]orderedField, 0, len(object.fields))}
		used := make(map[string]bool, len(object.fields))
		for index := 0; index < model.NumField(); index++ {
			field := model.Field(index)
			if field.PkgPath != "" {
				continue
			}
			name := strings.Split(field.Tag.Get("json"), ",")[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = field.Name
			}
			value, exists := byName[name]
			if !exists {
				continue
			}
			ordered.fields = append(ordered.fields, orderedField{name: name, value: orderAPITextValue(value, field.Type)})
			used[name] = true
		}
		for _, field := range object.fields {
			if !used[field.name] {
				ordered.fields = append(ordered.fields, field)
			}
		}
		return ordered
	default:
		return value
	}
}

func primaryResponseValue(value any, primary string) (any, bool) {
	object, ok := value.(orderedObject)
	if !ok {
		return nil, false
	}
	for _, field := range object.fields {
		if field.name == primary {
			return field.value, true
		}
	}
	parts := strings.Split(primary, ".")
	current := value
	for _, part := range parts {
		object, ok := current.(orderedObject)
		if !ok {
			return nil, false
		}
		found := false
		for _, field := range object.fields {
			if field.name == part {
				current, found = field.value, true
				break
			}
		}
		if !found {
			return nil, false
		}
	}
	return current, true
}

func readOrderedJSON(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		return token, nil
	}
	switch delim {
	case '{':
		object := orderedObject{}
		for decoder.More() {
			nameToken, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			name, ok := nameToken.(string)
			if !ok {
				return nil, fmt.Errorf("invalid JSON object key")
			}
			value, err := readOrderedJSON(decoder)
			if err != nil {
				return nil, err
			}
			object.fields = append(object.fields, orderedField{name: name, value: value})
		}
		_, err := decoder.Token()
		return object, err
	case '[':
		var values []any
		for decoder.More() {
			value, err := readOrderedJSON(decoder)
			if err != nil {
				return nil, err
			}
			values = append(values, value)
		}
		_, err := decoder.Token()
		return values, err
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func appendTextFields(lines *[]string, prefix string, value any) {
	switch typed := value.(type) {
	case orderedObject:
		for _, field := range typed.fields {
			key := field.name
			if prefix != "" {
				key = prefix + "." + key
			}
			appendTextFields(lines, key, field.value)
		}
	case []any:
		allScalars := true
		for _, item := range typed {
			if _, ok := item.(orderedObject); ok {
				allScalars = false
				break
			}
		}
		if allScalars {
			items := make([]string, len(typed))
			for index, item := range typed {
				items[index] = scalarText(item)
			}
			*lines = append(*lines, prefix+": "+strings.Join(items, ", "))
			return
		}
		for index, item := range typed {
			if object, ok := item.(orderedObject); ok {
				if index > 0 {
					*lines = append(*lines, "")
				}
				appendTextFields(lines, fmt.Sprintf("%s[%d]", prefix, index), object)
			} else {
				appendTextFields(lines, fmt.Sprintf("%s[%d]", prefix, index), item)
			}
		}
	default:
		*lines = append(*lines, prefix+": "+scalarText(value))
	}
}

func serializeAPIError(value any, status int, language string) string {
	code, message := "HTTP_ERROR", localizedAPIStatusMessage(status, language)
	if object, ok := value.(orderedObject); ok {
		for _, field := range object.fields {
			switch field.name {
			case "error":
				if text, ok := field.value.(string); ok && text != "" {
					code = normalizeErrorCode(text)
				} else if nested, ok := field.value.(orderedObject); ok {
					for _, part := range nested.fields {
						if part.name == "code" {
							code = normalizeErrorCode(scalarText(part.value))
						}
						if part.name == "message" {
							message = scalarText(part.value)
						}
					}
				}
			case "code":
				code = normalizeErrorCode(scalarText(field.value))
			case "message":
				message = scalarText(field.value)
			}
		}
	}
	return i18n.Translate(language, "api_text.error_label") + ": " + code + ": " + message + "\n"
}

func normalizeErrorCode(code string) string {
	return strings.ToUpper(strings.Join(strings.Fields(code), "_"))
}

func defaultAPIMessage(method, language string) string {
	key := "api_text.messages.ok"
	switch method {
	case http.MethodGet, http.MethodHead:
		key = "api_text.messages.retrieved_successfully"
	case http.MethodPost:
		key = "api_text.messages.created_successfully"
	case http.MethodPut, http.MethodPatch:
		key = "api_text.messages.updated_successfully"
	case http.MethodDelete:
		key = "api_text.messages.deleted_successfully"
	}
	return i18n.Translate(language, key)
}

func localizedAPIStatusMessage(status int, language string) string {
	key := "api_text.messages.http_error"
	switch status {
	case http.StatusBadRequest:
		key = "errors.bad_request"
	case http.StatusUnauthorized:
		key = "errors.unauthorized"
	case http.StatusForbidden:
		key = "errors.forbidden"
	case http.StatusNotFound:
		key = "errors.not_found"
	case http.StatusMethodNotAllowed:
		key = "errors.method_not_allowed"
	case http.StatusRequestEntityTooLarge:
		key = "errors.payload_too_large"
	case http.StatusUnsupportedMediaType:
		key = "errors.unsupported_media_type"
	case http.StatusTooManyRequests:
		key = "errors.rate_limited"
	case http.StatusServiceUnavailable:
		key = "errors.service_unavailable"
	case http.StatusRequestTimeout:
		key = "api_text.messages.request_timeout"
	case http.StatusBadGateway, http.StatusInternalServerError, http.StatusGatewayTimeout:
		key = "errors.server_error"
	}
	if key == "api_text.messages.http_error" || key == "api_text.messages.request_timeout" {
		return i18n.TranslateFormat(language, "api_text.messages.http_error", map[string]string{"status": strconv.Itoa(status)})
	}
	return i18n.Translate(language, key)
}

func scalarText(value any) string {
	switch typed := value.(type) {
	case nil:
		return "null"
	case string:
		return typed
	case json.Number:
		return typed.String()
	case bool:
		return strconv.FormatBool(typed)
	default:
		return fmt.Sprint(typed)
	}
}

func ensureOneNewline(text string) string {
	return strings.TrimRight(text, "\n") + "\n"
}
