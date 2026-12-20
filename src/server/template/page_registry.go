package template

import (
	"sort"
	"strings"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
)

// HubPage is one registered page linked from a server hub.
type HubPage struct {
	Path        string `json:"path"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Order       int    `json:"order"`
}

type pageRegistration struct {
	path, hub, titleKey, descriptionKey string
	order                               int
	enabled                             func(*config.Config) bool
	inSitemap                           bool
}

var serverPageRegistry = []pageRegistration{
	{path: "/server/preferences/sync", hub: "/server/preferences", titleKey: "hub.sync.title", descriptionKey: "hub.sync.description", order: 1, enabled: func(*config.Config) bool { return true }},
	{path: "/server/preferences/tokens", hub: "/server/preferences", titleKey: "hub.tokens.title", descriptionKey: "hub.tokens.description", order: 2, enabled: func(*config.Config) bool { return true }},
	{path: "/server/preferences/bookmarks", hub: "/server/preferences", titleKey: "hub.bookmarks.title", descriptionKey: "hub.bookmarks.description", order: 3, enabled: func(*config.Config) bool { return true }},
	{path: "/server/help/mcp", hub: "/server/help", titleKey: "hub.mcp.title", descriptionKey: "hub.mcp.description", order: 1, enabled: func(*config.Config) bool { return true }, inSitemap: true},
}

// RegisteredHubPages returns enabled, localized direct children of a server hub.
func RegisteredHubPages(hub, language string, cfg *config.Config) []HubPage {
	pages := make([]HubPage, 0)
	for _, page := range serverPageRegistry {
		if page.hub == hub && page.enabled(cfg) {
			pages = append(pages, HubPage{
				Path: page.path, Title: i18n.Translate(language, page.titleKey),
				Description: i18n.Translate(language, page.descriptionKey), Order: page.order,
			})
		}
	}
	sort.SliceStable(pages, func(i, j int) bool { return pages[i].Order < pages[j].Order })
	return pages
}

// RegisteredSitemapPaths returns registered pages explicitly included in the sitemap.
func RegisteredSitemapPaths(cfg *config.Config) []string {
	var paths []string
	for _, page := range serverPageRegistry {
		if page.enabled(cfg) && page.inSitemap {
			paths = append(paths, page.path)
		}
	}
	return paths
}

// RegisteredHubPath returns the canonical route for a server hub.
func RegisteredHubPath(hub string) string {
	for _, page := range serverPageRegistry {
		if page.hub == hub {
			return page.hub
		}
	}
	return ""
}

// IsPublicIndexablePath identifies routes that are explicitly public for SEO.
func IsPublicIndexablePath(path string, cfg *config.Config) bool {
	switch path {
	case "/", "/browse", "/search", "/compare", "/whatis", "/apropos",
		"/server/about", "/server/privacy", "/server/terms", "/server/help",
		"/server/security", "/server/security/policy", "/server/security/thanks", "/server/dpo",
		"/server/docs/swagger", "/server/docs/graphql":
		return true
	}
	if strings.HasPrefix(path, "/man/") {
		return true
	}
	for _, prefix := range []string{"/browse/", "/compare/", "/whatis/"} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	for _, page := range RegisteredHubPages("/server/help", "en", cfg) {
		if path == page.Path {
			return true
		}
	}
	return false
}
