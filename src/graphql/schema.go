package graphql

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	gql "github.com/graphql-go/graphql"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/swagger"
)

//go:generate go run ./internal/schema-snapshot

type schemaBuilder struct {
	language   string
	objects    map[reflect.Type]*gql.Object
	mapTypes   map[reflect.Type]*gql.Object
	int64Type  *gql.Scalar
	uint64Type *gql.Scalar
	err        error
}

func buildSchema(version, apiVersion, language string) (gql.Schema, error) {
	registry := swagger.NewWithAPIVersion(version, "", apiVersion).Registry()
	builder := newSchemaBuilder(language)
	fields := gql.Fields{}
	for _, route := range registry.Routes() {
		if route.GraphQLField == "" || route.Method != "GET" {
			continue
		}
		if route.GraphQLField == "health" && route.Path != "/api/"+apiVersion+"/server/healthz" {
			continue
		}
		if _, exists := fields[route.GraphQLField]; exists {
			continue
		}
		responseType, err := responsePayloadType(route.Response)
		if err != nil {
			return gql.Schema{}, fmt.Errorf("GraphQL field %s: %w", route.GraphQLField, err)
		}
		var resultType gql.Type
		if route.GraphQLField == "health" {
			resultType, err = builder.healthType(responseType)
		} else {
			resultType, err = builder.outputType(responseType, false)
		}
		if err != nil {
			return gql.Schema{}, fmt.Errorf("GraphQL field %s: %w", route.GraphQLField, err)
		}
		args, err := builder.routeArguments(route)
		if err != nil {
			return gql.Schema{}, fmt.Errorf("GraphQL field %s arguments: %w", route.GraphQLField, err)
		}
		fieldName := route.GraphQLField
		fields[fieldName] = &gql.Field{
			Type:        resultType,
			Args:        args,
			Description: builder.fieldDescription(fieldName),
			Resolve: func(params gql.ResolveParams) (interface{}, error) {
				return resolvePublicRead(params, fieldName)
			},
		}
	}
	if len(fields) == 0 {
		return gql.Schema{}, fmt.Errorf("GraphQL schema has no public read fields")
	}
	query := builder.object("Query", fields)
	schema, err := gql.NewSchema(gql.SchemaConfig{Query: query})
	if err != nil {
		return gql.Schema{}, err
	}
	if builder.err != nil {
		return gql.Schema{}, builder.err
	}
	return schema, nil
}

// GenerateSchemaSDL returns the canonical English SDL snapshot for the public
// reads derived from the API route registry.
func GenerateSchemaSDL(version, apiVersion string) (string, error) {
	schema, err := buildSchema(version, apiVersion, "en")
	if err != nil {
		return "", err
	}
	typeMap := schema.TypeMap()
	names := make([]string, 0, len(typeMap))
	for name, graphType := range typeMap {
		if strings.HasPrefix(name, "__") || name == "String" || name == "Boolean" || name == "Int" || name == "Float" || name == "ID" {
			continue
		}
		switch graphType.(type) {
		case *gql.Object, *gql.Scalar:
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var output strings.Builder
	for _, name := range names {
		switch graphType := typeMap[name].(type) {
		case *gql.Scalar:
			writeSDLDescription(&output, graphType.Description(), "")
			output.WriteString("scalar " + graphType.Name() + "\n\n")
		case *gql.Object:
			writeSDLDescription(&output, graphType.Description(), "")
			output.WriteString("type " + graphType.Name() + " {\n")
			fieldNames := make([]string, 0, len(graphType.Fields()))
			for fieldName := range graphType.Fields() {
				fieldNames = append(fieldNames, fieldName)
			}
			sort.Strings(fieldNames)
			for _, fieldName := range fieldNames {
				field := graphType.Fields()[fieldName]
				writeSDLDescription(&output, field.Description, "  ")
				output.WriteString("  " + fieldName)
				if len(field.Args) > 0 {
					arguments := append([]*gql.Argument(nil), field.Args...)
					sort.Slice(arguments, func(i, j int) bool { return arguments[i].Name() < arguments[j].Name() })
					output.WriteByte('(')
					for index, argument := range arguments {
						if index > 0 {
							output.WriteString(", ")
						}
						output.WriteString(argument.Name() + ": " + sdlTypeName(argument.Type))
					}
					output.WriteByte(')')
				}
				output.WriteString(": " + sdlTypeName(field.Type) + "\n")
			}
			output.WriteString("}\n\n")
		}
	}
	return output.String(), nil
}

func sdlTypeName(graphType gql.Type) string {
	switch graphType := graphType.(type) {
	case *gql.NonNull:
		return sdlTypeName(graphType.OfType) + "!"
	case *gql.List:
		return "[" + sdlTypeName(graphType.OfType) + "]"
	default:
		return graphType.Name()
	}
}

func writeSDLDescription(output *strings.Builder, description, indent string) {
	if description == "" {
		return
	}
	output.WriteString(indent + "\"\"\"" + strings.ReplaceAll(description, "\"\"\"", "\\\"\\\"\\\"") + "\"\"\"\n")
}

func newSchemaBuilder(language string) *schemaBuilder {
	return &schemaBuilder{
		language: language,
		objects:  make(map[reflect.Type]*gql.Object),
		mapTypes: make(map[reflect.Type]*gql.Object),
		int64Type: gql.NewScalar(gql.ScalarConfig{
			Name: "Int64", Description: i18n.Translate(language, "graphql.int64_description"),
			Serialize: func(value interface{}) interface{} {
				switch number := value.(type) {
				case int64:
					return json.Number(strconv.FormatInt(number, 10))
				case float64:
					return json.Number(strconv.FormatFloat(number, 'f', 0, 64))
				default:
					return value
				}
			},
		}),
		uint64Type: gql.NewScalar(gql.ScalarConfig{
			Name: "UInt64", Description: i18n.Translate(language, "graphql.uint64_description"),
			Serialize: func(value interface{}) interface{} {
				switch number := value.(type) {
				case uint64:
					return json.Number(strconv.FormatUint(number, 10))
				case float64:
					return json.Number(strconv.FormatFloat(number, 'f', 0, 64))
				default:
					return value
				}
			},
		}),
	}
}

func (b *schemaBuilder) outputType(valueType reflect.Type, required bool) (gql.Type, error) {
	if valueType == nil {
		return nil, fmt.Errorf("response contains a nil type")
	}
	if valueType.Kind() == reflect.Pointer {
		return b.outputType(valueType.Elem(), false)
	}
	var result gql.Type
	switch valueType.Kind() {
	case reflect.String:
		result = gql.String
	case reflect.Bool:
		result = gql.Boolean
	case reflect.Int64:
		result = b.int64Type
	case reflect.Uint64:
		result = b.uint64Type
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32:
		result = gql.Int
	case reflect.Float32, reflect.Float64:
		result = gql.Float
	case reflect.Slice, reflect.Array:
		itemType, err := b.outputType(valueType.Elem(), valueType.Elem().Kind() != reflect.Pointer)
		if err != nil {
			return nil, err
		}
		result = gql.NewList(itemType)
	case reflect.Map:
		if valueType.Key().Kind() != reflect.String {
			return nil, fmt.Errorf("map keys must be strings, got %s", valueType.Key())
		}
		entryType, err := b.mapEntryType(valueType)
		if err != nil {
			return nil, err
		}
		result = entryType
	case reflect.Struct:
		if valueType == reflect.TypeOf(time.Time{}) {
			result = gql.String
		} else {
			result = b.objectFor(valueType, nil)
		}
	default:
		return nil, fmt.Errorf("unsupported response type %s", valueType)
	}
	if required {
		return gql.NewNonNull(result), nil
	}
	return result, nil
}

func (b *schemaBuilder) objectFor(valueType reflect.Type, overrides gql.Fields) *gql.Object {
	if object, exists := b.objects[valueType]; exists {
		return object
	}
	name := graphQLTypeName(valueType)
	object := gql.NewObject(gql.ObjectConfig{
		Name:        name,
		Description: i18n.TranslateFormat(b.language, "graphql.type_description", map[string]string{"type": name}),
		Fields: gql.FieldsThunk(func() gql.Fields {
			fields := gql.Fields{}
			for index := 0; index < valueType.NumField(); index++ {
				structField := valueType.Field(index)
				if !structField.IsExported() {
					continue
				}
				jsonName, options := jsonFieldName(structField)
				if jsonName == "-" {
					continue
				}
				fieldName := lowerCamelName(jsonName)
				if override, exists := overrides[fieldName]; exists {
					fields[fieldName] = override
					continue
				}
				fieldType, err := b.outputType(structField.Type, !options["omitempty"] && structField.Type.Kind() != reflect.Pointer)
				if err != nil {
					b.err = fmt.Errorf("%s.%s: %w", valueType, structField.Name, err)
					continue
				}
				fields[fieldName] = &gql.Field{
					Type:        fieldType,
					Description: b.fieldDescription(fieldName),
					Resolve:     resolveJSONField(jsonName, structField.Type.Kind() == reflect.Map),
				}
			}
			for fieldName, override := range overrides {
				if _, exists := fields[fieldName]; !exists {
					fields[fieldName] = override
				}
			}
			return fields
		}),
	})
	b.objects[valueType] = object
	return object
}

func (b *schemaBuilder) fieldDescription(fieldName string) string {
	return i18n.TranslateFormat(b.language, "graphql.field_description", map[string]string{"field": fieldName})
}

func (b *schemaBuilder) object(name string, fields gql.Fields) *gql.Object {
	return gql.NewObject(gql.ObjectConfig{
		Name:        name,
		Description: i18n.TranslateFormat(b.language, "graphql.type_description", map[string]string{"type": name}),
		Fields:      fields,
	})
}

func (b *schemaBuilder) mapEntryType(valueType reflect.Type) (gql.Type, error) {
	if object, exists := b.mapTypes[valueType]; exists {
		return gql.NewList(gql.NewNonNull(object)), nil
	}
	entryName := "MapEntry" + graphQLTypeName(valueType.Elem())
	valueGraphType, err := b.outputType(valueType.Elem(), false)
	if err != nil {
		return nil, err
	}
	entry := b.object(entryName, gql.Fields{
		"key":   {Type: gql.NewNonNull(gql.String), Description: b.fieldDescription("key")},
		"value": {Type: valueGraphType, Description: b.fieldDescription("value")},
	})
	b.mapTypes[valueType] = entry
	return gql.NewList(gql.NewNonNull(entry)), nil
}

func (b *schemaBuilder) healthType(valueType reflect.Type) (gql.Type, error) {
	checks := b.object("HealthCheckEntry", gql.Fields{
		"name":    {Type: gql.NewNonNull(gql.String), Description: b.fieldDescription("name")},
		"status":  {Type: gql.NewNonNull(gql.String), Description: b.fieldDescription("status")},
		"message": {Type: gql.NewNonNull(gql.String), Description: b.fieldDescription("message")},
	})
	stats := b.object("HealthStatEntry", gql.Fields{
		"name":  {Type: gql.NewNonNull(gql.String), Description: b.fieldDescription("name")},
		"value": {Type: b.int64Type, Description: b.fieldDescription("value")},
	})
	overrides := gql.Fields{
		"checks": {Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(checks))), Description: b.fieldDescription("checks"), Resolve: func(params gql.ResolveParams) (interface{}, error) {
			return healthCheckEntries(jsonObjectField(params.Source, "checks")), nil
		}},
		"stats": {Type: gql.NewNonNull(gql.NewList(gql.NewNonNull(stats))), Description: b.fieldDescription("stats"), Resolve: func(params gql.ResolveParams) (interface{}, error) {
			return healthStatEntries(jsonObjectField(params.Source, "stats")), nil
		}},
	}
	return b.objectFor(valueType, overrides), nil
}

func (b *schemaBuilder) routeArguments(route swagger.Route) (gql.FieldConfigArgument, error) {
	arguments := gql.FieldConfigArgument{}
	pathNames := make([]string, 0, len(route.PathParams))
	for name := range route.PathParams {
		pathNames = append(pathNames, name)
	}
	sort.Strings(pathNames)
	for _, name := range pathNames {
		parameter := route.PathParams[name]
		argType, err := b.parameterType(parameter)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		argumentName := lowerCamelName(name)
		arguments[argumentName] = &gql.ArgumentConfig{
			Type:        gql.NewNonNull(argType),
			Description: i18n.TranslateFormat(b.language, "graphql.argument_description", map[string]string{"argument": argumentName}),
		}
	}
	for _, parameter := range route.Parameters {
		argType, err := b.parameterType(parameter)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", parameter.Name, err)
		}
		name := lowerCamelName(parameter.Name)
		if parameter.Required {
			argType = gql.NewNonNull(argType)
		}
		arguments[name] = &gql.ArgumentConfig{
			Type:        argType,
			Description: i18n.TranslateFormat(b.language, "graphql.argument_description", map[string]string{"argument": name}),
		}
	}
	return arguments, nil
}

func (b *schemaBuilder) parameterType(parameter swagger.Parameter) (gql.Type, error) {
	return b.inputType(parameter.Schema)
}

func (b *schemaBuilder) inputType(schema swagger.Schema) (gql.Type, error) {
	switch schema.Type {
	case "string":
		return gql.String, nil
	case "integer":
		if schema.Format == "int64" || schema.Format == "uint64" {
			return nil, fmt.Errorf("%s arguments require an output-only 64-bit scalar", schema.Format)
		}
		return gql.Int, nil
	case "number":
		return gql.Float, nil
	case "boolean":
		return gql.Boolean, nil
	case "array":
		if schema.Items == nil {
			return nil, fmt.Errorf("array argument is missing an item schema")
		}
		itemType, err := b.inputType(*schema.Items)
		if err != nil {
			return nil, err
		}
		return gql.NewList(itemType), nil
	default:
		return nil, fmt.Errorf("unsupported argument schema type %q", schema.Type)
	}
}

func resolvePublicRead(params gql.ResolveParams, field string) (interface{}, error) {
	resolver := publicReadFromContext(params.Context, field)
	request, _ := params.Context.Value(graphqlRequestKey{}).(*http.Request)
	if resolver == nil || request == nil {
		return nil, fmt.Errorf("%s", i18n.Translate(i18n.LangFromRequest(request), "errors.server_error"))
	}
	requestCopy := request.Clone(request.Context())
	urlCopy := *request.URL
	query := url.Values{}
	for name, value := range params.Args {
		if values, ok := value.([]interface{}); ok {
			for _, item := range values {
				query.Add(name, fmt.Sprint(item))
			}
			continue
		}
		query.Set(name, fmt.Sprint(value))
	}
	urlCopy.RawQuery = query.Encode()
	requestCopy.URL = &urlCopy
	return resolver(requestCopy)
}

func responsePayloadType(value interface{}) (reflect.Type, error) {
	if value == nil {
		return nil, fmt.Errorf("response model is missing")
	}
	valueType := reflect.TypeOf(value)
	for valueType.Kind() == reflect.Pointer {
		valueType = valueType.Elem()
	}
	if valueType.Kind() == reflect.Struct {
		okField, hasOK := valueType.FieldByName("OK")
		dataField, hasData := valueType.FieldByName("Data")
		if hasOK && hasData && okField.Type.Kind() == reflect.Bool {
			valueType = dataField.Type
		}
	}
	return valueType, nil
}

func resolveJSONField(name string, mapValue bool) gql.FieldResolveFn {
	return func(params gql.ResolveParams) (interface{}, error) {
		value := jsonObjectField(params.Source, name)
		if !mapValue || value == nil {
			return value, nil
		}
		return dynamicMapEntries(value), nil
	}
}

func jsonObjectField(source interface{}, name string) interface{} {
	if object, ok := source.(map[string]interface{}); ok {
		return object[name]
	}
	return nil
}

func dynamicMapEntries(value interface{}) []map[string]interface{} {
	values, ok := value.(map[string]interface{})
	if !ok {
		return []map[string]interface{}{}
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	entries := make([]map[string]interface{}, 0, len(keys))
	for _, key := range keys {
		entries = append(entries, map[string]interface{}{"key": key, "value": values[key]})
	}
	return entries
}

func healthCheckEntries(value interface{}) []map[string]interface{} {
	checks, ok := value.(map[string]interface{})
	if !ok {
		return []map[string]interface{}{}
	}
	keys := make([]string, 0, len(checks))
	for key := range checks {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	entries := make([]map[string]interface{}, 0, len(keys))
	for _, key := range keys {
		status, message := "", ""
		if check, ok := checks[key].(map[string]interface{}); ok {
			status, _ = check["status"].(string)
			message, _ = check["message"].(string)
		} else {
			status = fmt.Sprint(checks[key])
		}
		entries = append(entries, map[string]interface{}{"name": key, "status": status, "message": message})
	}
	return entries
}

func healthStatEntries(value interface{}) []map[string]interface{} {
	stats, ok := value.(map[string]interface{})
	if !ok {
		return []map[string]interface{}{}
	}
	keys := make([]string, 0, len(stats))
	for key := range stats {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	entries := make([]map[string]interface{}, 0, len(keys))
	for _, key := range keys {
		entries = append(entries, map[string]interface{}{"name": key, "value": stats[key]})
	}
	return entries
}

func jsonFieldName(field reflect.StructField) (string, map[string]bool) {
	parts := strings.Split(field.Tag.Get("json"), ",")
	name := parts[0]
	if name == "" {
		name = field.Name
	}
	options := make(map[string]bool, len(parts))
	for _, option := range parts[1:] {
		options[option] = true
	}
	return name, options
}

func lowerCamelName(name string) string {
	parts := strings.Split(name, "_")
	for index := 1; index < len(parts); index++ {
		if parts[index] != "" {
			parts[index] = strings.ToUpper(parts[index][:1]) + parts[index][1:]
		}
	}
	joined := strings.Join(parts, "")
	if joined == "" {
		return ""
	}
	return strings.ToLower(joined[:1]) + joined[1:]
}

func graphQLTypeName(valueType reflect.Type) string {
	for valueType.Kind() == reflect.Pointer || valueType.Kind() == reflect.Slice || valueType.Kind() == reflect.Array || valueType.Kind() == reflect.Map {
		valueType = valueType.Elem()
	}
	name := valueType.Name()
	if name == "" {
		switch valueType.Kind() {
		case reflect.Bool:
			return "Boolean"
		case reflect.Int:
			return "Int"
		case reflect.Int8:
			return "Int8"
		case reflect.Int16:
			return "Int16"
		case reflect.Int32:
			return "Int32"
		case reflect.Int64:
			return "Int64"
		case reflect.Uint:
			return "UInt"
		case reflect.Uint8:
			return "UInt8"
		case reflect.Uint16:
			return "UInt16"
		case reflect.Uint32:
			return "UInt32"
		case reflect.Uint64:
			return "UInt64"
		case reflect.Float32:
			return "Float32"
		case reflect.Float64:
			return "Float64"
		case reflect.String:
			return "String"
		default:
			return "Value"
		}
	}
	for _, prefix := range []string{"API"} {
		if strings.HasPrefix(name, prefix) && len(name) > len(prefix) {
			name = name[len(prefix):]
			break
		}
	}
	if name == "" {
		return "Value"
	}
	return name
}
