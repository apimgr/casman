package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/casapps/casman/src/config"
)

func TestVersionPurgeSetsAndRefreshesBuildStamp(t *testing.T) {
	h := newTestHandlers(t)
	first := httptest.NewRecorder()
	h.Home(first, httptest.NewRequest(http.MethodGet, "/", nil))
	if first.Code != http.StatusOK || first.Header().Get("Clear-Site-Data") != "" {
		t.Fatalf("first document response = %d, Clear-Site-Data=%q", first.Code, first.Header().Get("Clear-Site-Data"))
	}
	firstCookie := findCookie(first.Result().Cookies(), config.ProjectName+"_build")
	if firstCookie == nil || firstCookie.Value != h.assetStamp() || firstCookie.Path != "/" || firstCookie.MaxAge != preferenceCookieAge || firstCookie.SameSite != http.SameSiteLaxMode || !firstCookie.Secure || firstCookie.HttpOnly {
		t.Fatalf("first build stamp cookie = %#v", firstCookie)
	}

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(&http.Cookie{Name: config.ProjectName + "_build", Value: "old-build"})
	refreshed := httptest.NewRecorder()
	h.Home(refreshed, request)
	if got := refreshed.Header().Get("Clear-Site-Data"); got != `"cache", "storage"` {
		t.Fatalf("mismatch purge header = %q", got)
	}
	refreshedCookie := findCookie(refreshed.Result().Cookies(), config.ProjectName+"_build")
	if refreshedCookie == nil || refreshedCookie.Value != h.assetStamp() {
		t.Fatalf("refreshed build stamp cookie = %#v", refreshedCookie)
	}
}

func TestVersionPurgeSkipsNonDocumentAndErrorResponses(t *testing.T) {
	h := newTestHandlers(t)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Sec-Fetch-Dest", "image")
	request.Header.Set("Sec-Fetch-Mode", "no-cors")
	subresource := httptest.NewRecorder()
	h.Home(subresource, request)
	if findCookie(subresource.Result().Cookies(), config.ProjectName+"_build") != nil {
		t.Fatal("subresource response set a build stamp cookie")
	}

	errorResponse := httptest.NewRecorder()
	h.NotFound(errorResponse, httptest.NewRequest(http.MethodGet, "/missing", nil))
	if errorResponse.Code != http.StatusNotFound || findCookie(errorResponse.Result().Cookies(), config.ProjectName+"_build") != nil {
		t.Fatalf("error response = %d, cookies=%v", errorResponse.Code, errorResponse.Result().Cookies())
	}

	headResponse := httptest.NewRecorder()
	h.Home(headResponse, httptest.NewRequest(http.MethodHead, "/", nil))
	if findCookie(headResponse.Result().Cookies(), config.ProjectName+"_build") != nil {
		t.Fatal("HEAD response set a build stamp cookie")
	}
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}
