package handler

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/server/model"
)

const bookmarkManagerPath = "/server/preferences/bookmarks/manage"

func postBookmarkForm(h *Handlers, values url.Values) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, bookmarkManagerPath, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.ManageBookmarks(response, request)
	return response
}

func assertBookmarkHTML(t *testing.T, response *httptest.ResponseRecorder, names ...string) {
	t.Helper()
	if response.Code != http.StatusOK {
		t.Fatalf("bookmark manager status = %d, want 200: %s", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("bookmark manager Cache-Control = %q, want no-store", response.Header().Get("Cache-Control"))
	}
	body := response.Body.String()
	if !strings.Contains(body, `name="bookmarks"`) {
		t.Errorf("bookmark manager response omitted hidden bookmark state")
	}
	for _, name := range names {
		if !strings.Contains(body, `href="/man/linux/1/`+name+`">`+name+`(1) · linux</a>`) {
			t.Errorf("bookmark manager response omitted row for %q", name)
		}
	}
}

func TestManageBookmarksUploadRendersStateWithoutServerPersistence(t *testing.T) {
	h := newTestHandlers(t)
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("action", "upload"); err != nil {
		t.Fatal(err)
	}
	file, err := writer.CreateFormFile("file", "bookmarks.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte(`[{"name":"ls","section":"1","platform":"linux","added":1736937000000}]`)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, bookmarkManagerPath, &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	response := httptest.NewRecorder()
	h.ManageBookmarks(response, request)
	assertBookmarkHTML(t, response, "ls")

	// A fresh page request must not recover the prior request's bookmark state.
	page := httptest.NewRecorder()
	h.Bookmarks(page, httptest.NewRequest(http.MethodGet, "/server/preferences/bookmarks", nil))
	if strings.Contains(page.Body.String(), `href="/man/linux/1/ls">ls(1) · linux</a>`) {
		t.Fatal("bookmark manager retained imported state across requests")
	}
}

func TestManageBookmarksRemoveAddAndClear(t *testing.T) {
	h := newTestHandlers(t)
	state := `[{"name":"ls","section":"1","platform":"linux","added":1736937000000},{"name":"cat","section":"1","platform":"linux","added":1736937000000}]`

	t.Run("remove one", func(t *testing.T) {
		response := postBookmarkForm(h, url.Values{"action": {"remove"}, "key": {"linux/1/ls"}, "bookmarks": {state}})
		assertBookmarkHTML(t, response, "cat")
		if strings.Contains(response.Body.String(), `href="/man/linux/1/ls">ls(1) · linux</a>`) {
			t.Errorf("removed bookmark remained in response: %s", response.Body.String())
		}
	})

	t.Run("add", func(t *testing.T) {
		response := postBookmarkForm(h, url.Values{"action": {"add"}, "name": {"grep"}, "section": {"1"}, "platform": {"linux"}, "bookmarks": {state}})
		assertBookmarkHTML(t, response, "grep", "ls", "cat")
	})

	t.Run("clear", func(t *testing.T) {
		response := postBookmarkForm(h, url.Values{"action": {"clear"}, "bookmarks": {state}})
		assertBookmarkHTML(t, response)
		if strings.Contains(response.Body.String(), `href="/man/linux/1/ls">ls(1) · linux</a>`) || strings.Contains(response.Body.String(), `href="/man/linux/1/cat">cat(1) · linux</a>`) {
			t.Errorf("cleared bookmark state remained in response")
		}
		for _, expected := range []string{
			`id="bookmark-file-clear-confirm" popover="auto" role="dialog"`,
			`method="post" action="/server/preferences/bookmarks/manage"`,
			`<input type="hidden" name="action" value="clear">`,
			`type="submit" popovertarget="bookmark-file-clear-confirm" popovertargetaction="hide"`,
		} {
			if !strings.Contains(response.Body.String(), expected) {
				t.Errorf("cleared bookmark working copy omitted native confirmation control %q", expected)
			}
		}
	})
}

func TestManageBookmarksExportReturnsNormalizedJSON(t *testing.T) {
	h := newTestHandlers(t)
	state := `[{"name":"ls","section":"1","platform":"linux","added":1736937000000,"tags":[" shell ","shell"]}]`
	response := postBookmarkForm(h, url.Values{"action": {"export"}, "bookmarks": {state}})
	if response.Code != http.StatusOK {
		t.Fatalf("bookmark export status = %d, want 200: %s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Errorf("bookmark export Content-Type = %q", got)
	}
	if got := response.Header().Get("Content-Disposition"); !strings.Contains(got, "attachment") {
		t.Errorf("bookmark export Content-Disposition = %q, want attachment", got)
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("bookmark export Cache-Control = %q, want no-store", response.Header().Get("Cache-Control"))
	}
	var records []bookmarkRecord
	if err := json.Unmarshal(response.Body.Bytes(), &records); err != nil {
		t.Fatalf("decode bookmark export: %v", err)
	}
	if len(records) != 1 || records[0].Name != "ls" || len(records[0].Tags) != 2 || records[0].Tags[0] != "shell" {
		t.Fatalf("bookmark export was not normalized: %+v", records)
	}
}

func TestManageBookmarksRejectsMalformedAndOversizedState(t *testing.T) {
	h := newTestHandlers(t)
	t.Run("malformed JSON", func(t *testing.T) {
		response := postBookmarkForm(h, url.Values{"action": {"clear"}, "bookmarks": {`[{"name":`}})
		if response.Code != http.StatusBadRequest {
			t.Fatalf("malformed bookmark state status = %d, want 400", response.Code)
		}
	})
	t.Run("oversized state", func(t *testing.T) {
		response := postBookmarkForm(h, url.Values{"action": {"clear"}, "bookmarks": {strings.Repeat("x", MaxBookmarkTransferBytes+1)}})
		if response.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized bookmark state status = %d, want 413", response.Code)
		}
	})
}

func TestBookmarkManagerPageProvidesNativeTransferForms(t *testing.T) {
	h := newTestHandlers(t)
	response := httptest.NewRecorder()
	h.Bookmarks(response, httptest.NewRequest(http.MethodGet, "/server/preferences/bookmarks", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("bookmark page status = %d, want 200: %s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("X-Robots-Tag"); got != "noindex, nofollow" {
		t.Errorf("bookmark manager robots policy = %q, want noindex, nofollow", got)
	}
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("bookmark manager transfer headers = %v", response.Header())
	}
	for _, expected := range []string{
		`data-js-bookmark-manager`,
		`data-js-bookmarks-export hidden`,
		`data-js-bookmarks-bundle hidden`,
		`<noscript>`,
		`method="post" action="/server/preferences/bookmarks/import" enctype="multipart/form-data"`,
		`type="file" name="file"`,
		`data-js-bookmarks-clear popovertarget="bookmark-clear-confirm" hidden`,
		`id="bookmark-clear-confirm" popover="auto" role="dialog"`,
		`popovertargetaction="hide"`,
		`data-js-bookmark-clear-action`,
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("bookmark page omitted native control %q", expected)
		}
	}
	if strings.Contains(response.Body.String(), `/server/preferences/bookmarks/export`) {
		t.Fatal("browser-local bookmark data must not be submitted to a server export endpoint")
	}
	home := httptest.NewRecorder()
	h.Home(home, httptest.NewRequest(http.MethodGet, "/", nil))
	for _, expected := range []string{
		`href="/server/preferences"`,
		`aria-label="Preferences"`,
	} {
		if !strings.Contains(home.Body.String(), expected) {
			t.Errorf("shared header omitted preferences control %q", expected)
		}
	}
}

func TestAPIBookmarksDescribesBrowserLocalStorageAndTransferForms(t *testing.T) {
	h := newTestHandlers(t)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/bookmarks", nil)
	response := httptest.NewRecorder()
	h.APIBookmarks(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("API bookmark response = (%d, %v)", response.Code, response.Header())
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			Title            string `json:"title"`
			Lead             string `json:"lead"`
			Storage          string `json:"storage"`
			ImportPath       string `json:"import_path"`
			ManagePath       string `json:"manage_path"`
			MaxTransferBytes int    `json:"max_transfer_bytes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode bookmark page response: %v", err)
	}
	if !body.OK || body.Data.Title == "" || body.Data.Lead == "" || body.Data.Storage != "browser-local" || body.Data.ImportPath != "/api/v1/server/preferences/bookmarks/import" || body.Data.ManagePath != "/api/v1/server/preferences/bookmarks/manage" || body.Data.MaxTransferBytes != MaxBookmarkTransferBytes {
		t.Fatalf("bookmark page data = %#v", body)
	}
}

func TestAPIBookmarkImportReturnsNormalizedWorkingCopy(t *testing.T) {
	h := newTestHandlers(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/bookmarks/import", strings.NewReader(`{"bookmarks":[{"name":"ls","section":"1","platform":"linux","added":1736937000000}]}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIImportBookmarks(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("bookmark API import = (%d, %v, %s)", response.Code, response.Header(), response.Body.String())
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			Action    string `json:"action"`
			Bookmarks []struct {
				Name string `json:"name"`
			} `json:"bookmarks"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode bookmark API import: %v", err)
	}
	if !body.OK || body.Data.Action != "import" || len(body.Data.Bookmarks) != 1 || body.Data.Bookmarks[0].Name != "ls" {
		t.Fatalf("bookmark API import response = %#v", body)
	}
}

func TestAPIBookmarkManageChangesOnlySubmittedWorkingCopy(t *testing.T) {
	h := newTestHandlers(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/bookmarks/manage", strings.NewReader(`{"action":"add","bookmarks":[{"name":"ls","section":"1","platform":"linux","added":1736937000000}],"name":"grep","section":"1","platform":"linux"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIManageBookmarks(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("bookmark API manage = (%d, %v, %s)", response.Code, response.Header(), response.Body.String())
	}
	var body model.APIBookmarkTransferResponse
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode bookmark API manage: %v", err)
	}
	if !body.OK || body.Data.Action != "add" || len(body.Data.Bookmarks) != 2 || body.Data.Bookmarks[0].Name != "ls" || body.Data.Bookmarks[1].Name != "grep" {
		t.Fatalf("bookmark API manage response = %#v", body)
	}
}

func TestBookmarkMethodErrorUsesResolvedLanguage(t *testing.T) {
	h := newTestHandlers(t)
	request := httptest.NewRequest(http.MethodPost, "/server/preferences/bookmarks", nil)
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	h.Bookmarks(response, request)
	if response.Code != http.StatusMethodNotAllowed || !strings.Contains(response.Body.String(), "Méthode non autorisée") {
		t.Fatalf("bookmark method error = (%d, %q)", response.Code, response.Body.String())
	}
}

func TestDecodeBookmarksRejectsTimestampOutsideJSONRange(t *testing.T) {
	data := []byte(`[{"name":"ls","section":"1","platform":"linux","added":9223372036854775807}]`)
	if _, err := decodeBookmarks(data); err == nil {
		t.Fatal("out-of-range timestamp was accepted")
	}
}

func TestImportBookmarksAcceptsLegacyMapAndRejectsInvalidJSON(t *testing.T) {
	h := newTestHandlers(t)
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	file, err := writer.CreateFormFile("file", "bookmarks.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte(`{"linux/1/ls":{"name":"ls","section":"1","platform":"linux","added":1736937000000,"tags":[]}}`)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences/bookmarks/import", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	response := httptest.NewRecorder()
	h.ImportBookmarks(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("import status = %d, want 200: %s", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("bookmark import transfer headers = %v", response.Header())
	}
	var records []bookmarkRecord
	if err := json.Unmarshal(response.Body.Bytes(), &records); err != nil || len(records) != 1 || records[0].Name != "ls" {
		t.Fatalf("legacy import result = %+v, err=%v, body=%s", records, err, response.Body.String())
	}

	body.Reset()
	writer = multipart.NewWriter(&body)
	file, err = writer.CreateFormFile("file", "invalid.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte(`{"unexpected":true}`)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/server/preferences/bookmarks/import", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	response = httptest.NewRecorder()
	h.ImportBookmarks(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid import status = %d, want 400", response.Code)
	}
}
