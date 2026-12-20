// Package graphql provides the read-only GraphQL API for casman.
package graphql

import (
	gql "github.com/graphql-go/graphql"

	"github.com/apimgr/casman/src/server/model"
)

func argString(p gql.ResolveParams, key string) string {
	value, _ := p.Args[key].(string)
	return value
}

func argInt(p gql.ResolveParams, key string, fallback int) int {
	if value, ok := p.Args[key].(int); ok && value > 0 {
		return value
	}
	return fallback
}

func statsForGraphQL(value model.Stats) map[string]interface{} {
	sections := make([]map[string]interface{}, 0, len(value.BySection))
	for name, count := range value.BySection {
		sections = append(sections, map[string]interface{}{"section": name, "count": count})
	}
	platforms := make([]map[string]interface{}, 0, len(value.ByPlatform))
	for name, count := range value.ByPlatform {
		platforms = append(platforms, map[string]interface{}{"platform": name, "count": count})
	}
	return map[string]interface{}{
		"totalPages": value.TotalPages, "totalSections": value.TotalSections,
		"totalPlatforms": value.TotalPlatforms, "totalLanguages": value.TotalLanguages,
		"bySection": sections, "byPlatform": platforms,
		"lastUpdated": value.LastUpdated.UTC().Format("2006-01-02T15:04:05Z"),
	}
}
