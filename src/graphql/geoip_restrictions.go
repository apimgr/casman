package graphql

import (
	"context"

	"github.com/apimgr/casman/src/common/requestinfo"
	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/store"
)

func geoContentDenied(ctx context.Context, id string) bool {
	_, denied := requestinfo.GeoIPContentRestrictions(ctx)[id]
	return denied
}

func filterPageSummaries(ctx context.Context, pages []model.ManPageSummary) []model.ManPageSummary {
	if len(requestinfo.GeoIPContentRestrictions(ctx)) == 0 {
		return pages
	}
	filtered := make([]model.ManPageSummary, 0, len(pages))
	for _, page := range pages {
		if !geoContentDenied(ctx, page.ContentID) {
			filtered = append(filtered, page)
		}
	}
	return filtered
}

func filterSearchResults(ctx context.Context, results []model.SearchResult) []model.SearchResult {
	if len(requestinfo.GeoIPContentRestrictions(ctx)) == 0 {
		return results
	}
	filtered := make([]model.SearchResult, 0, len(results))
	for _, result := range results {
		if !geoContentDenied(ctx, result.ContentID) {
			filtered = append(filtered, result)
		}
	}
	return filtered
}

func filterCompareResult(ctx context.Context, result *model.CompareResult) *model.CompareResult {
	if result == nil || len(requestinfo.GeoIPContentRestrictions(ctx)) == 0 {
		return result
	}
	filtered := make([]model.ComparePlatform, 0, len(result.Platforms))
	for _, platform := range result.Platforms {
		if !geoContentDenied(ctx, platform.ContentID) {
			filtered = append(filtered, platform)
		}
	}
	if len(filtered) == 0 {
		return nil
	}
	result.Platforms = filtered
	return result
}

func visibleBrowse(ctx context.Context, db *store.DB, section, platform string, page, limit int) ([]model.ManPageSummary, int, error) {
	if len(requestinfo.GeoIPContentRestrictions(ctx)) == 0 {
		return db.Browse(section, platform, page, limit)
	}
	pages, _, err := db.Browse(section, platform, 1, int(^uint(0)>>1))
	if err != nil {
		return nil, 0, err
	}
	pages = filterPageSummaries(ctx, pages)
	total := len(pages)
	start := (page - 1) * limit
	if start >= total {
		return []model.ManPageSummary{}, total, nil
	}
	end := start + limit
	if end > total {
		end = total
	}
	return pages[start:end], total, nil
}

func visibleSearch(ctx context.Context, db *store.DB, query, section, platform string, page, limit int) ([]model.SearchResult, int, error) {
	if len(requestinfo.GeoIPContentRestrictions(ctx)) == 0 {
		return db.Search(query, section, platform, page, limit)
	}
	results, _, err := db.Search(query, section, platform, 1, int(^uint(0)>>1))
	if err != nil {
		return nil, 0, err
	}
	results = filterSearchResults(ctx, results)
	total := len(results)
	start := (page - 1) * limit
	if start >= total {
		return []model.SearchResult{}, total, nil
	}
	end := start + limit
	if end > total {
		end = total
	}
	return results[start:end], total, nil
}

func visibleAutocomplete(ctx context.Context, db *store.DB, query string, limit int) ([]model.ManPageSummary, error) {
	requested := limit
	if len(requestinfo.GeoIPContentRestrictions(ctx)) != 0 {
		requested = int(^uint(0) >> 1)
	}
	results, err := db.Autocomplete(query, requested)
	if err != nil {
		return nil, err
	}
	results = filterPageSummaries(ctx, results)
	if len(results) > limit {
		results = results[:limit]
	}
	return results, nil
}

func visiblePopular(ctx context.Context, db *store.DB, limit int) ([]model.ManPageSummary, error) {
	requested := limit
	if len(requestinfo.GeoIPContentRestrictions(ctx)) != 0 {
		requested = int(^uint(0) >> 1)
	}
	results, err := db.GetPopular(requested)
	if err != nil {
		return nil, err
	}
	results = filterPageSummaries(ctx, results)
	if len(results) > limit {
		results = results[:limit]
	}
	return results, nil
}
