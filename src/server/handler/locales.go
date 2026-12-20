package handler

import (
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/apimgr/casman/src/common/i18n"
)

// LocaleFile serves a translation catalogue embedded in the server binary.
func (h *Handlers) LocaleFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	name := path.Base(r.URL.Path)
	if !strings.HasSuffix(name, ".json") {
		http.NotFound(w, r)
		return
	}
	lang := strings.TrimSuffix(name, ".json")
	available := false
	for _, locale := range i18n.LanguagesFor(h.availableLanguages()) {
		if strings.EqualFold(locale.Code, lang) {
			available = true
			break
		}
	}
	if !available {
		http.NotFound(w, r)
		return
	}
	data, ok := i18n.LocaleJSON(lang)
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}
