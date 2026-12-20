package server

import (
	"net/http"
	"strings"

	"github.com/apimgr/casman/src/server/requestinfo"
)

// RedactSecurityQueryMiddleware removes one-shot report credentials before request logging.
func RedactSecurityQueryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		ctx := r.Context()
		if r.URL.Path == "/server/contact" || strings.HasPrefix(r.URL.Path, "/api/") && strings.HasSuffix(r.URL.Path, "/server/contact") {
			if value := query.Get("security_id"); value != "" {
				ctx = requestinfo.WithSecurityID(ctx, value)
				query.Del("security_id")
			}
		}
		if strings.HasPrefix(r.URL.Path, "/server/security/report/") {
			if value := query.Get("token"); value != "" {
				ctx = requestinfo.WithSecurityStatusToken(ctx, value)
				query.Del("token")
			}
		}
		if ctx != r.Context() {
			request := r.Clone(ctx)
			urlCopy := *r.URL
			urlCopy.RawQuery = query.Encode()
			request.URL = &urlCopy
			request.RequestURI = request.URL.RequestURI()
			r = request
		}
		next.ServeHTTP(w, r)
	})
}
