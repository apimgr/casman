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
	text := serializeAPITextWithRoute(w.body.Bytes(), w.status, w.request.Method, w.route)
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
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	value, err := readOrderedJSON(decoder)
	if err != nil {
		text := strings.TrimSpace(string(body))
		if status >= 400 {
			if text == "" {
				text = http.StatusText(status)
			}
			return "ERROR: HTTP_ERROR: " + text + "\n"
		}
		return ensureOneNewline(text)
	}
	if route != nil && route.Response != nil {
		value = orderAPITextValue(value, reflect.TypeOf(route.Response))
	}
	if status >= 400 {
		return serializeAPIError(value, status)
	}
	if route != nil && route.Primary != "" {
		if primary, ok := primaryResponseValue(value, route.Primary); ok {
			if isAPITextScalar(primary) {
				return ensureOneNewline(scalarText(primary))
			}
		}
	}
	if object, ok := value.(orderedObject); ok {
		message := apiTextMessage(route, method)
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
		lines := []string{fmt.Sprintf("OK: %d items found", len(values))}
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
		return "OK: " + apiTextMessage(route, method) + "\n"
	}
	return "OK: " + apiTextMessage(route, method) + "\nvalue: " + scalarText(value) + "\n"
}

func isAPITextScalar(value any) bool {
	switch value.(type) {
	case nil, string, bool, json.Number:
		return true
	default:
		return false
	}
}

func apiTextMessage(route *swagger.Route, method string) string {
	if route != nil && route.Message != "" {
		return route.Message
	}
	return defaultAPIMessage(method)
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

func serializeAPIError(value any, status int) string {
	code, message := "HTTP_ERROR", http.StatusText(status)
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
	return "ERROR: " + code + ": " + message + "\n"
}

func normalizeErrorCode(code string) string {
	return strings.ToUpper(strings.Join(strings.Fields(code), "_"))
}

func defaultAPIMessage(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead:
		return "Retrieved successfully"
	case http.MethodPost:
		return "Created successfully"
	case http.MethodPut, http.MethodPatch:
		return "Updated successfully"
	case http.MethodDelete:
		return "Deleted successfully"
	default:
		return "OK"
	}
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
