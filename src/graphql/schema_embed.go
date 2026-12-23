package graphql

import _ "embed"

//go:embed schema.graphql
var embeddedSchemaSDL string

// EmbeddedSchemaSDL returns the committed GraphQL schema snapshot.
func EmbeddedSchemaSDL() string {
	return embeddedSchemaSDL
}
