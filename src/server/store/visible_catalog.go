package store

import (
	"sort"

	"github.com/apimgr/casman/src/server/model"
)

// GetCatalogMetadata applies per-content restrictions to every public catalog
// count so aggregate responses cannot reveal hidden records.
func (db *DB) GetCatalogMetadata(restricted map[string]struct{}) (model.Stats, []model.Section, []model.Platform, []model.LanguageCoverage, error) {
	if len(restricted) == 0 {
		stats, err := db.GetStats()
		if err != nil {
			return stats, nil, nil, nil, err
		}
		sections, err := db.GetSections()
		if err != nil {
			return stats, nil, nil, nil, err
		}
		platforms, err := db.GetPlatforms()
		if err != nil {
			return stats, nil, nil, nil, err
		}
		languages, err := db.GetLanguages()
		return stats, sections, platforms, languages, err
	}

	pages, _, err := db.Browse("", "", 1, int(^uint(0)>>1))
	if err != nil {
		return model.Stats{}, nil, nil, nil, err
	}
	stats := model.Stats{BySection: map[string]int{}, ByPlatform: map[string]int{}}
	sectionCounts := map[string]int{}
	platformCounts := map[string]int{}
	languageCounts := map[string]int{}
	sectionsSeen := map[string]struct{}{}
	platformsSeen := map[string]struct{}{}
	for _, page := range pages {
		if _, denied := restricted[page.ContentID]; denied {
			continue
		}
		stats.TotalPages++
		stats.BySection[page.Section]++
		stats.ByPlatform[page.Platform]++
		sectionCounts[page.Section]++
		platformCounts[page.Platform]++
		languageCounts[page.Language]++
		sectionsSeen[page.Section] = struct{}{}
		platformsSeen[page.Platform] = struct{}{}
		if page.LastModified.After(stats.LastUpdated) {
			stats.LastUpdated = page.LastModified
		}
	}
	stats.TotalSections = len(sectionsSeen)
	stats.TotalPlatforms = len(platformsSeen)
	stats.TotalLanguages = len(languageCounts)

	sections := make([]model.Section, len(model.Sections))
	for i, section := range model.Sections {
		sections[i] = section
		sections[i].Count = sectionCounts[section.ID]
	}
	platforms := make([]model.Platform, len(model.Platforms))
	for i, platform := range model.Platforms {
		platforms[i] = platform
		platforms[i].Count = platformCounts[platform.ID]
	}
	sort.SliceStable(platforms, func(i, j int) bool {
		return platforms[i].Count > platforms[j].Count
	})
	languages := make([]model.LanguageCoverage, 0, len(languageCounts))
	for code, count := range languageCounts {
		languages = append(languages, model.LanguageCoverage{Code: code, PageCount: count})
	}
	sort.Slice(languages, func(i, j int) bool { return languages[i].Code < languages[j].Code })
	return stats, sections, platforms, languages, nil
}
