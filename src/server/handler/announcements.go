package handler

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/template"
)

const announcementCookie = "dismissed_announcements"

func activeAnnouncementBanners(r *http.Request, cfg *config.Config) []template.AnnouncementBanner {
	if r == nil || cfg == nil || !cfg.Web.Announcements.Enabled {
		return nil
	}
	dismissed := map[string]bool{}
	if cookie, err := r.Cookie(announcementCookie); err == nil {
		for _, id := range strings.Split(cookie.Value, ",") {
			dismissed[strings.TrimSpace(id)] = true
		}
	}
	showDismiss := r.URL.Path != "/server/preferences"
	now := time.Now().UTC()
	banners := make([]template.AnnouncementBanner, 0, len(cfg.Web.Announcements.Messages))
	for _, item := range cfg.Web.Announcements.Messages {
		if item.ID == "" || item.Message == "" || dismissed[item.ID] || !validAnnouncementType(item.Type) {
			continue
		}
		if item.Type == "" {
			item.Type = "info"
		}
		if item.Start != "" {
			start, err := time.Parse(time.RFC3339, item.Start)
			if err != nil || now.Before(start) {
				continue
			}
		}
		if item.End != "" {
			end, err := time.Parse(time.RFC3339, item.End)
			if err != nil || !now.Before(end) {
				continue
			}
		}
		role, icon := "status", "ℹ"
		switch item.Type {
		case "warning":
			role, icon = "alert", "⚠"
		case "error":
			role, icon = "alert", "✖"
		case "success":
			icon = "✓"
		}
		banners = append(banners, template.AnnouncementBanner{
			ID: item.ID, Type: item.Type, Title: item.Title, Message: item.Message,
			Role: role, Icon: icon, Dismissible: item.Dismissible,
			ShowDismiss: item.Dismissible && showDismiss, CSRFToken: r.Header.Get("X-CSRF-Token"),
			ReturnTo: r.URL.RequestURI(),
		})
	}
	return banners
}

func validAnnouncementType(value string) bool {
	switch value {
	case "", "info", "warning", "error", "success":
		return true
	default:
		return false
	}
}

func (h *Handlers) DismissAnnouncement(w http.ResponseWriter, r *http.Request) {
	cfg := h.ConfigSnapshot()
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Translate(i18n.LangFromRequest(r), "server_ui.http_errors.announcement_invalid_form"), http.StatusBadRequest)
		return
	}
	id := r.Form.Get("id")
	validID := false
	for _, item := range cfg.Web.Announcements.Messages {
		if item.ID == id && id != "" {
			validID = true
			break
		}
	}
	if !validID {
		http.Error(w, i18n.Translate(i18n.LangFromRequest(r), "server_ui.http_errors.announcement_unknown"), http.StatusBadRequest)
		return
	}
	ids := make([]string, 0)
	seen := map[string]bool{}
	if cookie, err := r.Cookie(announcementCookie); err == nil {
		for _, current := range strings.Split(cookie.Value, ",") {
			current = strings.TrimSpace(current)
			if current != "" && !seen[current] {
				seen[current] = true
				ids = append(ids, current)
			}
		}
	}
	if !seen[id] {
		ids = append(ids, id)
	}
	http.SetCookie(w, &http.Cookie{Name: announcementCookie, Value: strings.Join(ids, ","), Path: "/", MaxAge: preferenceCookieAge, SameSite: http.SameSiteLaxMode, Secure: secureCookieRequest(r)})
	target := safeAnnouncementReturnTo(r.Form.Get("return_to"))
	h.redirect(w, r, target, http.StatusSeeOther)
}

func safeAnnouncementReturnTo(value string) string {
	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(parsed.Path, "//") || strings.Contains(value, "\\") {
		return "/"
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return "/"
		}
	}
	return value
}
