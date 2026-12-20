package handler

import (
	"net/http"
	"strings"

	"github.com/apimgr/casman/src/config"
)

func clearSiteDataForTokenRevocation(h *Handlers, w http.ResponseWriter) {
	cfg := clearSiteDataConfig(h)
	if !cfg.OnTokenRevocation {
		return
	}
	setClearSiteData(w, cfg)
}

func clearSiteDataForConsentWithdrawal(h *Handlers, w http.ResponseWriter) {
	cfg := clearSiteDataConfig(h)
	if !cfg.OnConsentWithdrawal {
		return
	}
	setClearSiteData(w, cfg)
}

func clearSiteDataConfig(h *Handlers) config.ClearSiteDataConfig {
	defaults := config.ClearSiteDataConfig{OnTokenRevocation: true, OnConsentWithdrawal: true}
	if h == nil {
		return defaults
	}
	if current := h.ConfigSnapshot(); current != nil && current.Sources != nil {
		return current.Web.Headers.ClearSiteData
	}
	return defaults
}

func setClearSiteData(w http.ResponseWriter, cfg config.ClearSiteDataConfig) {
	directives := []string{`"cache"`, `"storage"`}
	if cfg.ExecutionContexts {
		directives = append(directives, `"executionContexts"`)
	}
	w.Header().Set("Clear-Site-Data", strings.Join(directives, ", "))
}
