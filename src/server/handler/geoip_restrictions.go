package handler

import (
	"net/http"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/common/requestinfo"
	"github.com/apimgr/casman/src/server/model"
)

type geoRestrictedCatalog interface {
	Browse(string, string, int, int) ([]model.ManPageSummary, int, error)
	Search(string, string, string, int, int) ([]model.SearchResult, int, error)
	GetCatalogMetadata(map[string]struct{}) (model.Stats, []model.Section, []model.Platform, []model.LanguageCoverage, error)
}

type geoRestrictedSuggestions interface {
	Autocomplete(string, int) ([]model.ManPageSummary, error)
	GetPopular(int) ([]model.ManPageSummary, error)
}

func geoIPContentDenied(r *http.Request, id string) bool {
	if r == nil || id == "" {
		return false
	}
	_, denied := requestinfo.GeoIPContentRestrictions(r.Context())[id]
	return denied
}

func visibleCatalogMetadata(r *http.Request, db geoRestrictedCatalog) (model.Stats, []model.Section, []model.Platform, []model.LanguageCoverage, error) {
	stats, sections, platforms, languages, err := db.GetCatalogMetadata(requestinfo.GeoIPContentRestrictions(r.Context()))
	if err != nil {
		return stats, sections, platforms, languages, err
	}
	language := i18n.LangFromRequest(r)
	return stats, model.LocalizeSections(language, sections), model.LocalizePlatforms(language, platforms), languages, nil
}

func filterManPageSummaries(r *http.Request, pages []model.ManPageSummary) []model.ManPageSummary {
	if len(pages) == 0 {
		return pages
	}
	filtered := make([]model.ManPageSummary, 0, len(pages))
	for _, page := range pages {
		if !geoIPContentDenied(r, page.ContentID) {
			filtered = append(filtered, page)
		}
	}
	return filtered
}

func visibleFeedEntries(r *http.Request, entries []model.FeedEntry, limit int) []model.FeedEntry {
	if len(requestinfo.GeoIPContentRestrictions(r.Context())) != 0 {
		filtered := make([]model.FeedEntry, 0, len(entries))
		for _, entry := range entries {
			if !geoIPContentDenied(r, entry.ContentID) {
				filtered = append(filtered, entry)
			}
		}
		entries = filtered
	}
	if len(entries) > limit {
		entries = entries[:limit]
	}
	return entries
}

func visibleBrowse(r *http.Request, db geoRestrictedCatalog, section, platform string, page, limit int) ([]model.ManPageSummary, int, error) {
	if len(requestinfo.GeoIPContentRestrictions(r.Context())) == 0 {
		return db.Browse(section, platform, page, limit)
	}
	pages, _, err := db.Browse(section, platform, 1, int(^uint(0)>>1))
	if err != nil {
		return nil, 0, err
	}
	pages = filterManPageSummaries(r, pages)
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

func visibleAutocomplete(r *http.Request, db geoRestrictedSuggestions, query string, limit int) ([]model.ManPageSummary, error) {
	maxResults := limit
	if len(requestinfo.GeoIPContentRestrictions(r.Context())) != 0 {
		maxResults = int(^uint(0) >> 1)
	}
	results, err := db.Autocomplete(query, maxResults)
	if err != nil {
		return nil, err
	}
	results = filterManPageSummaries(r, results)
	if len(results) > limit {
		results = results[:limit]
	}
	return results, nil
}

func visiblePopular(r *http.Request, db geoRestrictedSuggestions, limit int) ([]model.ManPageSummary, error) {
	maxResults := limit
	if len(requestinfo.GeoIPContentRestrictions(r.Context())) != 0 {
		maxResults = int(^uint(0) >> 1)
	}
	results, err := db.GetPopular(maxResults)
	if err != nil {
		return nil, err
	}
	results = filterManPageSummaries(r, results)
	if len(results) > limit {
		results = results[:limit]
	}
	return results, nil
}

func filterSearchResults(r *http.Request, results []model.SearchResult) []model.SearchResult {
	if len(results) == 0 {
		return results
	}
	filtered := make([]model.SearchResult, 0, len(results))
	for _, result := range results {
		if !geoIPContentDenied(r, result.ContentID) {
			filtered = append(filtered, result)
		}
	}
	return filtered
}

func visibleSearch(r *http.Request, db geoRestrictedCatalog, query, section, platform string, page, limit int) ([]model.SearchResult, int, error) {
	if len(requestinfo.GeoIPContentRestrictions(r.Context())) == 0 {
		return db.Search(query, section, platform, page, limit)
	}
	results, _, err := db.Search(query, section, platform, 1, int(^uint(0)>>1))
	if err != nil {
		return nil, 0, err
	}
	results = filterSearchResults(r, results)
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

func filterCompareResult(r *http.Request, result *model.CompareResult) *model.CompareResult {
	if result == nil {
		return nil
	}
	platforms := make([]model.ComparePlatform, 0, len(result.Platforms))
	for _, platform := range result.Platforms {
		if !geoIPContentDenied(r, platform.ContentID) {
			platforms = append(platforms, platform)
		}
	}
	if len(platforms) == 0 {
		return nil
	}
	result.Platforms = platforms
	return result
}

func filterManPages(r *http.Request, pages []*model.ManPage) []*model.ManPage {
	if len(pages) == 0 {
		return pages
	}
	filtered := make([]*model.ManPage, 0, len(pages))
	for _, page := range pages {
		if page != nil && !geoIPContentDenied(r, page.GeoIPContentID()) {
			filtered = append(filtered, page)
		}
	}
	return filtered
}
