// Export handlers: per-page download (.pdf/.epub/.html alongside the existing
// .txt/.md/.raw extensions) plus bulk export by section or platform. See
// AI.md PART 16 and IDEA.md "Export (PDF/EPUB)".

package handler

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/export"
	"github.com/apimgr/casman/src/server/model"
)

// APIExportFormats handles GET /api/v1/export/formats and lists the bundles
// the export package can produce.
func (h *Handlers) APIExportFormats(w http.ResponseWriter, r *http.Request) {
	h.jsonResponse(w, map[string]interface{}{
		"formats": export.CatalogForLanguage(h.LanguageForRequest(r)),
	}, http.StatusOK)
}

// servePageExport writes a single-page export bundle to the response. The
// caller is expected to have already validated the format. The downloaded
// file name follows {name}.{section}.{ext} so multiple downloads do not
// collide.
func (h *Handlers) servePageExport(w http.ResponseWriter, r *http.Request, page *model.ManPage, format export.Format) {
	options, err := parseExportOptions(r.URL.Query())
	if err != nil {
		h.renderError(w, r, http.StatusBadRequest, i18n.Translate(h.LanguageForRequest(r), "errors.bad_request"))
		return
	}
	if selected := r.URL.Query().Get("format"); selected != "" {
		format, err = export.ParseFormat(selected)
		if err != nil {
			h.renderError(w, r, http.StatusBadRequest, i18n.Translate(h.LanguageForRequest(r), "errors.bad_request"))
			return
		}
	}
	language := options.Language
	if language == "" {
		language = page.Language
		if language == "" {
			language = "en"
		}
	}
	if !h.exportLanguageAvailable(language) {
		h.renderError(w, r, http.StatusBadRequest, i18n.Translate(h.LanguageForRequest(r), "errors.validation_failed"))
		return
	}
	if page.Language != language {
		translated, lookupErr := h.getExportPage(language, page.Platform, page.Section, page.Name)
		if lookupErr != nil || translated == nil {
			h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
			return
		}
		page = translated
	}
	if page.Language == "" && language == "en" {
		page.Language = "en"
	}
	pages := []*model.ManPage{page}
	seen := map[string]struct{}{exportPageKey(page): {}}
	appendPage := func(candidate *model.ManPage) {
		if candidate == nil || geoIPContentDenied(r, candidate.GeoIPContentID()) || len(pages) >= 25 {
			return
		}
		key := exportPageKey(candidate)
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		pages = append(pages, candidate)
	}
	if options.IncludeSeeAlso {
		for _, related := range page.SeeAlso {
			section := related.Section
			if section == "" {
				section = page.Section
			}
			candidate, lookupErr := h.getExportPage(language, page.Platform, section, related.Name)
			if lookupErr == nil {
				appendPage(candidate)
			}
		}
	}
	if options.AllPlatforms {
		platforms, lookupErr := h.Database().GetOtherPlatforms(page.Name, page.Section, page.Platform)
		if lookupErr == nil {
			for _, platform := range platforms {
				candidate, pageErr := h.getExportPage(language, platform, page.Section, page.Name)
				if pageErr == nil {
					appendPage(candidate)
				}
			}
		}
	}
	doc := &export.Document{
		Title:       fmt.Sprintf("%s(%s)", page.Name, page.Section),
		Subtitle:    page.Title,
		Language:    language,
		IncludeTOC:  options.IncludeTOC,
		IncludeTLDR: options.IncludeTLDR,
		Pages:       pages,
	}
	body, contentType, err := export.Build(doc, format)
	if err != nil {
		h.appLogger().Error("man page export failed", "format", format, "error", err)
		h.renderError(w, r, http.StatusInternalServerError, i18n.Translate(h.LanguageForRequest(r), "errors.server_error"))
		return
	}
	filename := fmt.Sprintf("%s.%s%s", page.Name, page.Section, format.Extension())
	w.Header().Set("Content-Type", contentType)
	setAttachmentDisposition(w, filename)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (h *Handlers) exportLanguageAvailable(language string) bool {
	cfg := h.ConfigSnapshot()
	if cfg != nil && len(cfg.Server.I18N.AvailableLanguages) > 0 {
		configured := false
		for _, available := range cfg.Server.I18N.AvailableLanguages {
			if available == language {
				configured = true
				break
			}
		}
		if !configured {
			return false
		}
	}
	languages, err := h.Database().GetLanguages()
	if err != nil {
		return false
	}
	for _, available := range languages {
		if available.Code == language || (language == "en" && available.Code == "") {
			return true
		}
	}
	return false
}

func (h *Handlers) exportLanguages() []model.LanguageCoverage {
	languages, err := h.Database().GetLanguages()
	if err != nil {
		return nil
	}
	cfg := h.ConfigSnapshot()
	if cfg == nil || len(cfg.Server.I18N.AvailableLanguages) == 0 {
		for i := range languages {
			if languages[i].Code == "" {
				languages[i].Code = "en"
			}
		}
		return languages
	}
	available := make(map[string]struct{}, len(cfg.Server.I18N.AvailableLanguages))
	for _, language := range cfg.Server.I18N.AvailableLanguages {
		available[language] = struct{}{}
	}
	filtered := make([]model.LanguageCoverage, 0, len(languages))
	seen := make(map[string]struct{}, len(languages))
	for _, language := range languages {
		if language.Code == "" {
			language.Code = "en"
		}
		if _, exists := seen[language.Code]; exists {
			continue
		}
		if _, exists := available[language.Code]; exists {
			filtered = append(filtered, language)
			seen[language.Code] = struct{}{}
		}
	}
	return filtered
}

func (h *Handlers) getExportPage(language, platform, section, name string) (*model.ManPage, error) {
	page, err := h.Database().GetManPageLanguage(language, platform, section, name)
	if err == nil && page != nil {
		return page, nil
	}
	if language != "en" {
		return nil, err
	}
	page, err = h.Database().GetManPage(platform, section, name)
	if err != nil || page == nil || (page.Language != "" && page.Language != "en") {
		return nil, err
	}
	page.Language = "en"
	return page, nil
}

type exportOptions struct {
	Language       string
	IncludeTOC     bool
	IncludeTLDR    bool
	IncludeSeeAlso bool
	AllPlatforms   bool
}

func parseExportOptions(query url.Values) (exportOptions, error) {
	options := exportOptions{Language: strings.TrimSpace(query.Get("lang"))}
	for name, target := range map[string]*bool{
		"toc":           &options.IncludeTOC,
		"tldr":          &options.IncludeTLDR,
		"see_also":      &options.IncludeSeeAlso,
		"all_platforms": &options.AllPlatforms,
	} {
		values, exists := query[name]
		if !exists {
			continue
		}
		if len(values) != 1 || (values[0] != "1" && values[0] != "true" && values[0] != "on") {
			return exportOptions{}, fmt.Errorf("invalid export option %q", name)
		}
		*target = true
	}
	return options, nil
}

func exportPageKey(page *model.ManPage) string {
	return strings.Join([]string{page.Name, page.Section, page.Platform, page.Language}, "\x00")
}

// servePagePrint renders the standalone HTML representation inline for the
// browser's print flow instead of forcing it into a download.
func (h *Handlers) servePagePrint(w http.ResponseWriter, r *http.Request, page *model.ManPage) {
	doc := &export.Document{
		Title:    fmt.Sprintf("%s(%s)", page.Name, page.Section),
		Subtitle: page.Title,
		Pages:    []*model.ManPage{page},
	}
	body, contentType, err := export.Build(doc, export.FormatHTML)
	if err != nil {
		h.renderError(w, r, http.StatusInternalServerError, i18n.Translate(h.LanguageForRequest(r), "errors.server_error"))
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// ExportSection handles /export/section/{section}.{ext}, bundling every page
// in that section into a single document.
func (h *Handlers) ExportSection(w http.ResponseWriter, r *http.Request) {
	rawSection := chi.URLParam(r, "section")
	sectionID, ext := splitExt(rawSection)
	format, err := export.ParseFormat(ext)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	if h.Database() == nil {
		h.renderError(w, r, http.StatusServiceUnavailable, i18n.Translate(h.LanguageForRequest(r), "errors.service_unavailable"))
		return
	}
	pages, err := h.collectBulkPages("", sectionID)
	pages = filterManPages(r, pages)
	if err != nil || len(pages) == 0 {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	h.serveBulkExport(w, r, pages, format,
		fmt.Sprintf("section-%s%s", sectionID, format.Extension()),
		i18n.TranslateFormat(h.LanguageForRequest(r), "export.section_title", map[string]string{"section": sectionID}),
		i18n.TranslateFormat(h.LanguageForRequest(r), "export.section_subtitle", map[string]string{"count": fmt.Sprint(len(pages)), "section": sectionID}),
	)
}

// ExportPlatform handles /export/platform/{platform}.{ext}, bundling every
// page for that platform.
func (h *Handlers) ExportPlatform(w http.ResponseWriter, r *http.Request) {
	rawPlatform := chi.URLParam(r, "platform")
	platformID, ext := splitExt(rawPlatform)
	format, err := export.ParseFormat(ext)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	if h.Database() == nil {
		h.renderError(w, r, http.StatusServiceUnavailable, i18n.Translate(h.LanguageForRequest(r), "errors.service_unavailable"))
		return
	}
	pages, err := h.collectBulkPages(platformID, "")
	pages = filterManPages(r, pages)
	if err != nil || len(pages) == 0 {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	h.serveBulkExport(w, r, pages, format,
		fmt.Sprintf("platform-%s%s", platformID, format.Extension()),
		i18n.TranslateFormat(h.LanguageForRequest(r), "export.platform_title", map[string]string{"platform": platformID}),
		i18n.TranslateFormat(h.LanguageForRequest(r), "export.platform_subtitle", map[string]string{"count": fmt.Sprint(len(pages)), "platform": platformID}),
	)
}

func (h *Handlers) serveBulkExport(w http.ResponseWriter, r *http.Request, pages []*model.ManPage, format export.Format, filename, title, subtitle string) {
	doc := &export.Document{Title: title, Subtitle: subtitle, Pages: pages}
	body, contentType, err := export.Build(doc, format)
	if err != nil {
		h.renderError(w, r, http.StatusInternalServerError, i18n.Translate(h.LanguageForRequest(r), "errors.server_error"))
		return
	}
	w.Header().Set("Content-Type", contentType)
	setAttachmentDisposition(w, filename)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// collectBulkPages walks the Browse() listing and resolves each summary into
// a full ManPage. Bulk export is rare and not on the hot path, so the simple
// page-by-page fetch is adequate.
func (h *Handlers) collectBulkPages(platform, section string) ([]*model.ManPage, error) {
	const pageSize = 200
	const safetyCap = 5000

	var out []*model.ManPage
	for page := 1; ; page++ {
		summaries, _, err := h.Database().Browse(section, platform, page, pageSize)
		if err != nil {
			return nil, err
		}
		if len(summaries) == 0 {
			break
		}
		for _, s := range summaries {
			full, err := h.Database().GetManPage(s.Platform, s.Section, s.Name)
			if err == nil && full != nil {
				out = append(out, full)
				if len(out) >= safetyCap {
					return out, nil
				}
			}
		}
		if len(summaries) < pageSize {
			break
		}
	}
	return out, nil
}

// splitExt separates `name.ext` into ("name", "ext"). Returns the original
// string and "" when there is no dot.
func splitExt(s string) (string, string) {
	if i := strings.LastIndexByte(s, '.'); i > 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}
