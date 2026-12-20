// Package httputil classifies HTTP clients and parses response negotiation headers.
package httputil

import (
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/apimgr/casman/src/paths"
)

// AcceptsMediaType reports whether Accept explicitly allows an exact media type.
func AcceptsMediaType(accept, expected string) bool {
	for _, value := range strings.Split(accept, ",") {
		mediaType, parameters, err := mime.ParseMediaType(strings.TrimSpace(value))
		if err != nil || !strings.EqualFold(mediaType, expected) {
			continue
		}
		if quality, exists := parameters["q"]; exists {
			parsed, err := strconv.ParseFloat(quality, 64)
			if err != nil || parsed <= 0 || parsed > 1 {
				continue
			}
		}
		return true
	}
	return false
}

// RequestAcceptsMediaType checks every Accept field value on a request.
func RequestAcceptsMediaType(request *http.Request, expected string) bool {
	if request == nil {
		return false
	}
	return AcceptsMediaType(strings.Join(request.Header.Values("Accept"), ","), expected)
}

// IsOurCLIClient reports whether the request came from the interactive CLI.
func IsOurCLIClient(request *http.Request) bool {
	if request == nil {
		return false
	}
	return strings.HasPrefix(strings.ToLower(request.UserAgent()), strings.ToLower(paths.ProjectName)+"-cli/")
}

// IsTextBrowser reports whether the request came from an interactive text browser.
func IsTextBrowser(request *http.Request) bool {
	if request == nil {
		return false
	}
	userAgent := strings.ToLower(request.UserAgent())
	for _, browser := range []string{"lynx/", "w3m/", "links ", "links/", "elinks/", "browsh/", "carbonyl/", "netsurf"} {
		if strings.Contains(userAgent, browser) {
			return true
		}
	}
	return false
}

// IsHTTPTool reports whether the request came from a non-interactive HTTP client.
func IsHTTPTool(request *http.Request) bool {
	if request == nil {
		return false
	}
	userAgent := strings.ToLower(request.UserAgent())
	for _, tool := range []string{
		"curl/", "wget/", "httpie/", "xh/", "hurl/", "libcurl/",
		"python-requests/", "python-urllib/", "python-httpx/", "aiohttp/", "urllib3/",
		"go-http-client/", "go-resty/", "fasthttp", "reqwest/", "ureq/", "hyper/",
		"axios/", "node-fetch/", "undici", "superagent/", "deno/", "bun/",
		"okhttp/", "apache-httpclient/", "java/", "guzzlehttp/", "libwww-perl/", "lwp-trivial/", "faraday", "dart/", "windowspowershell/",
		"postmanruntime/", "insomnia/", "bruno-runtime/", "k6/",
	} {
		if strings.Contains(userAgent, tool) {
			return true
		}
	}
	return false
}

// IsNonInteractiveClient reports whether a request needs a preformatted response.
func IsNonInteractiveClient(request *http.Request) bool {
	return !IsOurCLIClient(request) && !IsTextBrowser(request) && IsHTTPTool(request)
}
