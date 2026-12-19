package handler

import (
	"net/http"
	"strings"

	"github.com/casapps/casman/src/config"
	"github.com/casapps/casman/src/i2p"
)

func (h *Handlers) versionPurge(w http.ResponseWriter, r *http.Request, status int) {
	if h == nil || r == nil || r.Method != http.MethodGet || status < http.StatusOK || status >= http.StatusMultipleChoices {
		return
	}
	destination := strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest"))
	mode := strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode"))
	if (destination != "" || mode != "") && (!strings.EqualFold(destination, "document") || !strings.EqualFold(mode, "navigate")) {
		return
	}
	stamp := h.assetStamp()
	if previous, err := r.Cookie(config.ProjectName + "_build"); err == nil && previous.Value != stamp {
		w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     config.ProjectName + "_build",
		Value:    stamp,
		Path:     "/",
		MaxAge:   preferenceCookieAge,
		Secure:   !i2p.IsI2PRequest(r),
		SameSite: http.SameSiteLaxMode,
	})
}
