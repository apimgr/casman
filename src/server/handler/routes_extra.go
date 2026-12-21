// Additional route handlers added in the second pass: i18n man page API,
// compare-within-section API, per-platform sitemap, and combined per-platform/
// per-section feed. The matching template/feed/sitemap helpers were already
// present in handler.go so this file just adds thin wrappers and the routes
// they back. See AI.md PART 14 (API), PART 16 (web), PART 31 (i18n).

package handler

import (
	htmltemplate "html/template"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/template"
)

// APIManPageLang handles /api/v1/man/{lang}/{os}/{section}/{name}.
func (h *Handlers) APIManPageLang(w http.ResponseWriter, r *http.Request) {
	lang := chi.URLParam(r, "lang")
	osParam := chi.URLParam(r, "os")
	section := chi.URLParam(r, "section")
	name := chi.URLParam(r, "name")
	if h.Database() == nil {
		h.apiError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE")
		return
	}
	page, err := h.Database().GetManPageLanguage(lang, osParam, section, name)
	if err != nil || page == nil {
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
		h.apiError(w, r, http.StatusNotFound, "NOT_FOUND")
		return
	}
	if geoIPContentDenied(r, page.GeoIPContentID()) {
		h.apiError(w, r, http.StatusNotFound, "NOT_FOUND")
		return
	}
	w.Header().Set("X-Content-Language", page.Language)
	h.jsonResponse(w, page, http.StatusOK)
}

// ManPageLang renders an exact stored translation for the requested locale.
func (h *Handlers) ManPageLang(w http.ResponseWriter, r *http.Request) {
	lang := chi.URLParam(r, "lang")
	platform := chi.URLParam(r, "os")
	section := chi.URLParam(r, "section")
	name := chi.URLParam(r, "name")
	if h.Database() == nil {
		h.renderError(w, r, http.StatusServiceUnavailable, i18n.Translate(h.LanguageForRequest(r), "errors.service_unavailable"))
		return
	}
	page, err := h.Database().GetManPageLanguage(lang, platform, section, name)
	if err != nil || page == nil {
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	if geoIPContentDenied(r, page.GeoIPContentID()) {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	w.Header().Set("X-Content-Language", page.Language)
	otherPlatforms, _ := h.Database().GetOtherPlatforms(name, section, platform)
	visiblePlatforms := otherPlatforms[:0]
	for _, otherPlatform := range otherPlatforms {
		otherPage, lookupErr := h.Database().GetManPage(otherPlatform, section, name)
		if lookupErr == nil && otherPage != nil && !geoIPContentDenied(r, otherPage.GeoIPContentID()) {
			visiblePlatforms = append(visiblePlatforms, otherPlatform)
		}
	}
	otherPlatforms = visiblePlatforms
	tldr, _ := h.Database().GetTLDRForLanguage(page.Name, page.Section, h.LanguageForRequest(r))
	if tldr != nil && geoIPContentDenied(r, tldr.ContentID) {
		tldr = nil
	}
	h.renderTemplate(w, r, "manpage.html", template.ManPageData{
		Lang:                lang,
		Title:               page.Name + "(" + page.Section + ") - casman",
		Name:                page.Name,
		Section:             page.Section,
		Platform:            page.Platform,
		Version:             page.Version,
		SourceID:            page.SourceID,
		SourceNoticeID:      page.SourceNoticeID,
		SourcePublisher:     page.SourcePublisher,
		SourceURL:           page.SourceURL,
		SourceVersion:       page.SourceVersion,
		SourceRevision:      page.SourceRevision,
		SourceLicense:       page.SourceLicense,
		SourceLicenseURL:    page.SourceLicenseURL,
		SourceLicenseBasis:  page.SourceLicenseBasis,
		SourceRetrievedAt:   page.SourceRetrievedAt,
		SourceModifications: page.SourceModifications,
		PageTitle:           page.Title,
		Synopsis:            page.Synopsis,
		ContentHTML:         htmltemplate.HTML(page.ContentHTML),
		OtherPlatforms:      otherPlatforms,
		SeeAlso:             page.SeeAlso,
		TLDR:                tldr,
	}, http.StatusOK)
}

// APICompareSection handles /api/v1/compare/{section}/{name}, mirroring the
// existing /api/v1/compare/{name} route but scoped to a section.
func (h *Handlers) APICompareSection(w http.ResponseWriter, r *http.Request) {
	section := chi.URLParam(r, "section")
	name := chi.URLParam(r, "name")
	if h.Database() == nil {
		h.apiError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE")
		return
	}
	result, err := h.Database().Compare(name, section)
	result = filterCompareResult(r, result)
	if err != nil || result == nil {
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
		h.apiError(w, r, http.StatusNotFound, "NOT_FOUND")
		return
	}
	h.jsonResponse(w, result, http.StatusOK)
}

// FeedCombined handles /feed/{platform}/{section}.xml — a per-platform,
// per-section subscription feed. The .xml suffix on the {section} parameter
// is stripped because chi's path matching treats the dot as part of the
// parameter value.
func (h *Handlers) FeedCombined(w http.ResponseWriter, r *http.Request) {
	platform := chi.URLParam(r, "platform")
	section := strings.TrimSuffix(chi.URLParam(r, "section"), ".xml")
	h.serveFeed(w, r, platform, section)
}

// SitemapPlatforms handles /sitemap-platforms.xml — a per-platform sitemap
// listing the canonical platform browse URLs. Provides per-platform entries
// independent of the section sitemap so search engines can crawl them.
func (h *Handlers) SitemapPlatforms(w http.ResponseWriter, r *http.Request) {
	baseURL := h.siteBaseURL(r)

	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
`)
	for _, p := range model.Platforms {
		page := "/browse/os/" + p.ID
		if !h.robotsAllows(page) {
			continue
		}
		sb.WriteString("  <url>\n")
		sb.WriteString("    <loc>" + escapeXML(baseURL+page) + "</loc>\n")
		sb.WriteString("    <changefreq>weekly</changefreq>\n")
		sb.WriteString("    <priority>0.7</priority>\n")
		sb.WriteString("  </url>\n")
	}
	sb.WriteString("</urlset>\n")

	h.writeCacheable(w, r, "application/xml; charset=utf-8", []byte(sb.String()))
}
