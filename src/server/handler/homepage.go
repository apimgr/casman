package handler

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/template"
)

func homepageData(language string) (model.HomepageData, error) {
	data := model.HomepageData{
		Title:       i18n.TranslateFormat(language, "homepage.title", map[string]string{"project_name": config.ProjectName}),
		Description: i18n.Translate(language, "homepage.description"),
		Actions:     []model.HomepageAction{},
		Sections: []model.HomepageSection{{
			ID:        "search",
			Component: "search-form",
		}},
	}
	if err := validateHomepageData(data); err != nil {
		return model.HomepageData{}, err
	}
	return data, nil
}

func validateHomepageData(data model.HomepageData) error {
	if len(data.Actions) > 2 {
		return fmt.Errorf("homepage may contain at most two actions")
	}
	actionIDs := make(map[string]struct{}, len(data.Actions))
	for index, action := range data.Actions {
		if !validHomepageSlug(action.ID) || action.Label == "" || !validHomepageURL(action.URL) || action.Primary && index != 0 {
			return fmt.Errorf("invalid homepage action %q", action.ID)
		}
		if _, exists := actionIDs[action.ID]; exists {
			return fmt.Errorf("duplicate homepage action ID %q", action.ID)
		}
		actionIDs[action.ID] = struct{}{}
	}
	return validateHomepageSections(data.Sections)
}

func validateHomepageSections(sections []model.HomepageSection) error {
	sectionIDs := make(map[string]struct{}, len(sections))
	for _, section := range sections {
		if !validHomepageSlug(section.ID) {
			return fmt.Errorf("invalid homepage section ID %q", section.ID)
		}
		if _, exists := sectionIDs[section.ID]; exists {
			return fmt.Errorf("duplicate homepage section ID %q", section.ID)
		}
		sectionIDs[section.ID] = struct{}{}
		if section.Component != "" {
			if section.Component != "search-form" || len(section.Items) != 0 {
				return fmt.Errorf("invalid homepage component %q", section.Component)
			}
		}
		itemIDs := make(map[string]struct{}, len(section.Items))
		for _, item := range section.Items {
			if !validHomepageSlug(item.ID) {
				return fmt.Errorf("invalid homepage item ID %q in section %q", item.ID, section.ID)
			}
			if _, exists := itemIDs[item.ID]; exists {
				return fmt.Errorf("duplicate homepage item ID %q in section %q", item.ID, section.ID)
			}
			itemIDs[item.ID] = struct{}{}
			if item.Label == "" || !validHomepageURL(item.URL) {
				return fmt.Errorf("invalid homepage URL %q in section %q", item.URL, section.ID)
			}
		}
	}
	return nil
}

func validHomepageSlug(value string) bool {
	if value == "" || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, char := range value[1:] {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
			return false
		}
	}
	return value[len(value)-1] != '-'
}

func validHomepageURL(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	if parsed.Scheme == "https" {
		return parsed.Host != "" && parsed.Opaque == ""
	}
	return parsed.Scheme == "" && parsed.Host == "" && parsed.Opaque == "" &&
		strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//") && !strings.Contains(value, "\\")
}

func searchPageLinks(query url.Values, current, total int) []template.PageLink {
	const maxLinks = 7
	if total < 1 {
		return nil
	}
	current = min(max(current, 1), total)
	pages := make([]int, 0, maxLinks)
	switch {
	case total <= maxLinks:
		for page := 1; page <= total; page++ {
			pages = append(pages, page)
		}
	case current <= 4:
		for page := 1; page <= maxLinks-1; page++ {
			pages = append(pages, page)
		}
		pages = append(pages, total)
	case current >= total-3:
		pages = append(pages, 1)
		for page := total - maxLinks + 2; page <= total; page++ {
			pages = append(pages, page)
		}
	default:
		pages = append(pages, 1)
		for page := current - 2; page <= current+2; page++ {
			pages = append(pages, page)
		}
		pages = append(pages, total)
	}
	links := make([]template.PageLink, 0, len(pages))
	for index, page := range pages {
		links = append(links, template.PageLink{
			Page: page, URL: searchPageURL(query, page), Current: page == current,
			GapAfter: index+1 < len(pages) && pages[index+1]-page > 1,
		})
	}
	return links
}

func searchPageURL(query url.Values, page int) string {
	values := make(url.Values, len(query)+1)
	for key, items := range query {
		values[key] = append([]string(nil), items...)
	}
	values.Set("page", strconv.Itoa(page))
	return "/search?" + values.Encode()
}

// APIHomepage returns the validated localized data rendered by the home page.
func (h *Handlers) APIHomepage(w http.ResponseWriter, r *http.Request) {
	data, err := homepageData(h.LanguageForRequest(r))
	if err != nil {
		h.apiError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR")
		return
	}
	h.jsonResponse(w, model.APIHomepageResponse{OK: true, Data: data}, http.StatusOK)
}
