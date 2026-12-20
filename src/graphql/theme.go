// Package graphql provides the read-only GraphQL API for casman.
package graphql

import (
	"net/http"

	"github.com/apimgr/casman/src/server/requestinfo"
)

func themeForRequest(r *http.Request) string {
	if requestinfo.PrivacyOptOut(r.Context()) {
		return "dark"
	}
	if cookie, err := r.Cookie("theme"); err == nil {
		switch cookie.Value {
		case "light", "auto":
			return cookie.Value
		}
	}
	return "dark"
}
