// Package graphql provides the read-only GraphQL API for casman.
package graphql

import (
	gql "github.com/graphql-go/graphql"

	"github.com/apimgr/casman/src/server/store"
)

// Schema returns the executable schema defined by the API's resolver types.
func Schema(version string, db *store.DB) (gql.Schema, error) {
	return buildSchema(version, db, "en")
}
