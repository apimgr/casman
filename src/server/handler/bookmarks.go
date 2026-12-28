package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/template"
)

// MaxBookmarkTransferBytes caps the imported bookmark file and request body.
const MaxBookmarkTransferBytes = 1 << 20
const maxBookmarkRequestBytes = MaxBookmarkTransferBytes + (64 << 10)

var errInvalidBookmarkPayload = errors.New("invalid bookmark payload")
var errBookmarkPayloadTooLarge = errors.New("bookmark payload exceeds the transfer limit")

type bookmarkRecord struct {
	Name     string    `json:"name"`
	Section  string    `json:"section"`
	Platform string    `json:"platform"`
	Added    time.Time `json:"added"`
	Tags     []string  `json:"tags,omitempty"`
}

type bookmarkInput struct {
	Name     string          `json:"name"`
	Section  string          `json:"section"`
	Platform string          `json:"platform"`
	Added    json.RawMessage `json:"added"`
	Tags     []string        `json:"tags"`
}

// Bookmarks renders the native browser-local bookmark transfer forms.
func (h *Handlers) Bookmarks(w http.ResponseWriter, r *http.Request) {
	setBookmarkTransferHeaders(w)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	h.renderBookmarkTransfer(w, r, "", http.StatusOK)
}

// APIBookmarks returns the browser-local bookmark manager description.
func (h *Handlers) APIBookmarks(w http.ResponseWriter, r *http.Request) {
	setBookmarkTransferHeaders(w)
	_, language := h.currentPreferences(r)
	h.jsonResponse(w, model.APIBookmarksResponse{
		OK: true,
		Data: model.APIBookmarksData{
			Title:            i18n.Translate(language, "server_ui.bookmarks_title") + " - casman",
			Lead:             i18n.Translate(language, "server_ui.bookmarks_lead"),
			Storage:          "browser-local",
			ImportPath:       "/api/v1/server/preferences/bookmarks/import",
			ManagePath:       "/api/v1/server/preferences/bookmarks/manage",
			MaxTransferBytes: MaxBookmarkTransferBytes,
		},
	}, http.StatusOK)
}

// APIImportBookmarks normalizes a submitted browser-owned bookmark document.
func (h *Handlers) APIImportBookmarks(w http.ResponseWriter, r *http.Request) {
	setBookmarkTransferHeaders(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		h.apiError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
		return
	}
	bookmarks, err := readBookmarkImportDocument(w, r)
	if err != nil {
		h.writeBookmarkAPIError(w, r, err)
		return
	}
	h.writeBookmarkAPIResponse(w, "import", bookmarks)
}

// APIManageBookmarks applies an action to one submitted bookmark working copy.
func (h *Handlers) APIManageBookmarks(w http.ResponseWriter, r *http.Request) {
	setBookmarkTransferHeaders(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		h.apiError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
		return
	}
	var action string
	var bookmarks []bookmarkRecord
	var hasUpload bool
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	r.Body = http.MaxBytesReader(w, r.Body, maxBookmarkRequestBytes)
	if strings.HasPrefix(contentType, "application/json") {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			h.writeBookmarkAPIError(w, r, err)
			return
		}
		var input model.APIBookmarkManageRequest
		if err := json.Unmarshal(data, &input); err != nil || len(input.Bookmarks) == 0 {
			h.writeBookmarkAPIError(w, r, errInvalidBookmarkPayload)
			return
		}
		if len(input.Bookmarks) > MaxBookmarkTransferBytes {
			h.writeBookmarkAPIError(w, r, errBookmarkPayloadTooLarge)
			return
		}
		bookmarks, err = decodeBookmarks(input.Bookmarks)
		if err != nil {
			h.writeBookmarkAPIError(w, r, err)
			return
		}
		action = strings.TrimSpace(input.Action)
		switch action {
		case "upload", "export", "clear", "remove":
		case "add":
			record, normalizeErr := normalizeBookmark(bookmarkInput{Name: input.Name, Section: input.Section, Platform: input.Platform})
			if normalizeErr != nil {
				h.writeBookmarkAPIError(w, r, normalizeErr)
				return
			}
			bookmarks = upsertBookmark(bookmarks, record)
		default:
			h.writeBookmarkAPIError(w, r, errInvalidBookmarkPayload)
			return
		}
		if action == "remove" {
			bookmarks = removeBookmark(bookmarks, input.Key)
		}
		if action == "clear" {
			bookmarks = nil
		}
	} else {
		var err error
		if strings.HasPrefix(contentType, "multipart/form-data") {
			err = r.ParseMultipartForm(32 << 10)
			if r.MultipartForm != nil {
				defer func() { _ = r.MultipartForm.RemoveAll() }()
			}
		} else {
			err = r.ParseForm()
		}
		if err == nil {
			bookmarks, hasUpload, err = readManagedBookmarkState(r)
		}
		if err != nil {
			h.writeBookmarkAPIError(w, r, err)
			return
		}
		action = strings.TrimSpace(r.FormValue("action"))
		switch action {
		case "upload":
			if !hasUpload {
				h.writeBookmarkAPIError(w, r, errInvalidBookmarkPayload)
				return
			}
		case "add":
			record, normalizeErr := normalizeBookmark(bookmarkInput{Name: r.FormValue("name"), Section: r.FormValue("section"), Platform: r.FormValue("platform")})
			if normalizeErr != nil {
				h.writeBookmarkAPIError(w, r, normalizeErr)
				return
			}
			bookmarks = upsertBookmark(bookmarks, record)
		case "remove":
			bookmarks = removeBookmark(bookmarks, r.FormValue("key"))
		case "clear":
			bookmarks = nil
		case "export":
		default:
			h.writeBookmarkAPIError(w, r, errInvalidBookmarkPayload)
			return
		}
	}
	h.writeBookmarkAPIResponse(w, action, bookmarks)
}

func readBookmarkImportDocument(w http.ResponseWriter, r *http.Request) ([]bookmarkRecord, error) {
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(contentType, "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, MaxBookmarkTransferBytes)
		if err := r.ParseMultipartForm(32 << 10); err != nil {
			return nil, err
		}
		if r.MultipartForm != nil {
			defer func() { _ = r.MultipartForm.RemoveAll() }()
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			return nil, errInvalidBookmarkPayload
		}
		defer func() { _ = file.Close() }()
		data, err := io.ReadAll(io.LimitReader(file, MaxBookmarkTransferBytes+1))
		if err != nil || len(data) > MaxBookmarkTransferBytes {
			return nil, errBookmarkPayloadTooLarge
		}
		return decodeBookmarks(data)
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBookmarkRequestBytes)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	var input model.APIBookmarkImportRequest
	if err := json.Unmarshal(data, &input); err != nil || len(input.Bookmarks) == 0 {
		return nil, errInvalidBookmarkPayload
	}
	if len(input.Bookmarks) > MaxBookmarkTransferBytes {
		return nil, errBookmarkPayloadTooLarge
	}
	return decodeBookmarks(input.Bookmarks)
}

func removeBookmark(bookmarks []bookmarkRecord, key string) []bookmarkRecord {
	filtered := bookmarks[:0]
	for _, bookmark := range bookmarks {
		if bookmarkKey(bookmark.Platform, bookmark.Section, bookmark.Name) != key {
			filtered = append(filtered, bookmark)
		}
	}
	return filtered
}

func (h *Handlers) writeBookmarkAPIError(w http.ResponseWriter, r *http.Request, err error) {
	status := http.StatusBadRequest
	if isBookmarkMaxBytesError(err) || errors.Is(err, errBookmarkPayloadTooLarge) {
		status = http.StatusRequestEntityTooLarge
	}
	h.apiError(w, r, status, map[bool]string{true: "PAYLOAD_TOO_LARGE", false: "INVALID_REQUEST"}[status == http.StatusRequestEntityTooLarge])
}

func (h *Handlers) writeBookmarkAPIResponse(w http.ResponseWriter, action string, bookmarks []bookmarkRecord) {
	result := make([]model.APIBookmark, 0, len(bookmarks))
	for _, bookmark := range bookmarks {
		result = append(result, model.APIBookmark{
			Name: bookmark.Name, Section: bookmark.Section, Platform: bookmark.Platform,
			Added: bookmark.Added.UTC().Format(time.RFC3339Nano), Tags: bookmark.Tags,
		})
	}
	h.jsonResponse(w, model.APIBookmarkTransferResponse{OK: true, Data: model.APIBookmarkTransferData{Action: action, Bookmarks: result}}, http.StatusOK)
}

// ImportBookmarks validates a native multipart upload and returns normalized JSON.
func (h *Handlers) ImportBookmarks(w http.ResponseWriter, r *http.Request) {
	setBookmarkTransferHeaders(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxBookmarkTransferBytes)
	err := r.ParseMultipartForm(32 << 10)
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	if err != nil {
		status := http.StatusBadRequest
		if isBookmarkMaxBytesError(err) || errors.Is(err, errBookmarkPayloadTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		h.renderBookmarkTransfer(w, r, "server_ui.bookmarks_invalid", status)
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		h.renderBookmarkTransfer(w, r, "server_ui.bookmarks_invalid", http.StatusBadRequest)
		return
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, MaxBookmarkTransferBytes+1))
	if err != nil || len(data) > MaxBookmarkTransferBytes {
		h.renderBookmarkTransfer(w, r, "server_ui.bookmarks_invalid", http.StatusRequestEntityTooLarge)
		return
	}
	bookmarks, err := decodeBookmarks(data)
	if err != nil {
		h.renderBookmarkTransfer(w, r, "server_ui.bookmarks_invalid", http.StatusBadRequest)
		return
	}
	h.writeImportedBookmarks(w, r, bookmarks)
}

// ManageBookmarks edits a client-supplied bookmark file without retaining its contents.
func (h *Handlers) ManageBookmarks(w http.ResponseWriter, r *http.Request) {
	setBookmarkTransferHeaders(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		h.renderBookmarkTransfer(w, r, "server_ui.http_errors.method_not_allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBookmarkRequestBytes)
	var err error
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		err = r.ParseMultipartForm(32 << 10)
		if r.MultipartForm != nil {
			defer func() { _ = r.MultipartForm.RemoveAll() }()
		}
	} else {
		err = r.ParseForm()
	}
	if err != nil {
		status := http.StatusBadRequest
		if isBookmarkMaxBytesError(err) || errors.Is(err, errBookmarkPayloadTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		h.renderBookmarkTransfer(w, r, "server_ui.bookmarks_invalid", status)
		return
	}

	action := strings.TrimSpace(r.FormValue("action"))
	bookmarks, hasUpload, err := readManagedBookmarkState(r)
	if err != nil {
		status := http.StatusBadRequest
		if isBookmarkMaxBytesError(err) || errors.Is(err, errBookmarkPayloadTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		h.renderBookmarkTransfer(w, r, "server_ui.bookmarks_invalid", status)
		return
	}
	switch action {
	case "upload":
		if !hasUpload {
			h.renderBookmarkTransfer(w, r, "server_ui.bookmarks_invalid", http.StatusBadRequest)
			return
		}
	case "add":
		input := bookmarkInput{Name: r.FormValue("name"), Section: r.FormValue("section"), Platform: r.FormValue("platform")}
		record, normalizeErr := normalizeBookmark(input)
		if normalizeErr != nil {
			h.renderBookmarkTransfer(w, r, "server_ui.bookmarks_invalid", http.StatusBadRequest)
			return
		}
		bookmarks = upsertBookmark(bookmarks, record)
	case "remove":
		key := r.FormValue("key")
		filtered := bookmarks[:0]
		for _, bookmark := range bookmarks {
			if bookmarkKey(bookmark.Platform, bookmark.Section, bookmark.Name) != key {
				filtered = append(filtered, bookmark)
			}
		}
		bookmarks = filtered
	case "clear":
		bookmarks = nil
	case "export":
		h.writeImportedBookmarks(w, r, bookmarks)
		return
	default:
		h.renderBookmarkTransfer(w, r, "server_ui.bookmarks_invalid", http.StatusBadRequest)
		return
	}
	statusKey := map[string]string{
		"upload": "server_ui.bookmarks_file_loaded",
		"add":    "server_ui.bookmark_added",
		"remove": "server_ui.bookmark_removed",
		"clear":  "server_ui.bookmarks_cleared",
	}[action]
	h.renderManagedBookmarks(w, r, bookmarks, statusKey)
}

func readManagedBookmarkState(r *http.Request) ([]bookmarkRecord, bool, error) {
	file, _, err := r.FormFile("file")
	if err == nil {
		defer func() { _ = file.Close() }()
		data, readErr := io.ReadAll(io.LimitReader(file, MaxBookmarkTransferBytes+1))
		if readErr != nil {
			return nil, true, readErr
		}
		if len(data) > MaxBookmarkTransferBytes {
			return nil, true, errBookmarkPayloadTooLarge
		}
		bookmarks, decodeErr := decodeBookmarks(data)
		return bookmarks, true, decodeErr
	}
	if !errors.Is(err, http.ErrMissingFile) && !errors.Is(err, http.ErrNotMultipart) {
		return nil, false, err
	}
	state := strings.TrimSpace(r.FormValue("bookmarks"))
	if state == "" {
		return nil, false, errInvalidBookmarkPayload
	}
	if len(state) > MaxBookmarkTransferBytes {
		return nil, false, errBookmarkPayloadTooLarge
	}
	bookmarks, err := decodeBookmarks([]byte(state))
	return bookmarks, false, err
}

func upsertBookmark(bookmarks []bookmarkRecord, record bookmarkRecord) []bookmarkRecord {
	key := bookmarkKey(record.Platform, record.Section, record.Name)
	for index, existing := range bookmarks {
		if bookmarkKey(existing.Platform, existing.Section, existing.Name) == key {
			bookmarks[index] = record
			return bookmarks
		}
	}
	return append(bookmarks, record)
}

func (h *Handlers) renderManagedBookmarks(w http.ResponseWriter, r *http.Request, bookmarks []bookmarkRecord, statusKey string) {
	state, err := json.Marshal(bookmarks)
	if err != nil || len(state) > MaxBookmarkTransferBytes {
		h.renderBookmarkTransfer(w, r, "server_ui.bookmarks_invalid", http.StatusRequestEntityTooLarge)
		return
	}
	_, lang := h.currentPreferences(r)
	entries := make([]template.BookmarkEntry, 0, len(bookmarks))
	for _, bookmark := range bookmarks {
		entries = append(entries, template.BookmarkEntry{
			Name: bookmark.Name, Section: bookmark.Section, Platform: bookmark.Platform,
			Key:  bookmarkKey(bookmark.Platform, bookmark.Section, bookmark.Name),
			Path: "/man/" + url.PathEscape(bookmark.Platform) + "/" + url.PathEscape(bookmark.Section) + "/" + url.PathEscape(bookmark.Name),
			Tags: strings.Join(bookmark.Tags, ", "),
		})
	}
	setBookmarkTransferHeaders(w)
	h.renderTemplate(w, r, "bookmarks.html", template.BookmarkData{
		Title: i18n.Translate(lang, "server_ui.bookmarks_title") + " - casman", StatusKey: statusKey,
		BookmarkStateJSON: string(state), ManagedBookmarks: entries, BookmarkFileLoaded: true,
	}, http.StatusOK)
}

func isBookmarkMaxBytesError(err error) bool {
	var maxBytesError *http.MaxBytesError
	return errors.As(err, &maxBytesError)
}

func (h *Handlers) renderBookmarkTransfer(w http.ResponseWriter, r *http.Request, statusKey string, status int) {
	setBookmarkTransferHeaders(w)
	_, lang := h.currentPreferences(r)
	h.renderTemplate(w, r, "bookmarks.html", template.BookmarkData{
		Title: i18n.Translate(lang, "server_ui.bookmarks_title") + " - casman", StatusKey: statusKey,
		BookmarkStateJSON: "[]",
	}, status)
}

// writeImportedBookmarks returns a normalized attachment after a native import.
func (h *Handlers) writeImportedBookmarks(w http.ResponseWriter, r *http.Request, bookmarks []bookmarkRecord) {
	data, err := json.MarshalIndent(bookmarks, "", "  ")
	if err != nil {
		http.Error(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.bookmark_encoding_failed"), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="casman-bookmarks.json"`)
	setBookmarkTransferHeaders(w)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func setBookmarkTransferHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func decodeBookmarks(data []byte) ([]bookmarkRecord, error) {
	if len(data) > MaxBookmarkTransferBytes {
		return nil, errInvalidBookmarkPayload
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	var raw json.RawMessage
	if err := decoder.Decode(&raw); err != nil {
		return nil, err
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, errInvalidBookmarkPayload
	}
	var records []bookmarkInput
	switch {
	case len(raw) > 0 && raw[0] == '[':
		if err := json.Unmarshal(raw, &records); err != nil {
			return nil, err
		}
	case len(raw) > 0 && raw[0] == '{':
		var keyed map[string]bookmarkInput
		if err := json.Unmarshal(raw, &keyed); err != nil {
			return nil, err
		}
		keys := make([]string, 0, len(keyed))
		for key := range keyed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			record := keyed[key]
			if key != bookmarkKey(record.Platform, record.Section, record.Name) {
				return nil, errInvalidBookmarkPayload
			}
			records = append(records, record)
		}
	default:
		return nil, errInvalidBookmarkPayload
	}
	byKey := make(map[string]bookmarkRecord, len(records))
	for _, input := range records {
		record, err := normalizeBookmark(input)
		if err != nil {
			return nil, err
		}
		byKey[bookmarkKey(record.Platform, record.Section, record.Name)] = record
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	normalized := make([]bookmarkRecord, 0, len(keys))
	for _, key := range keys {
		normalized = append(normalized, byKey[key])
	}
	return normalized, nil
}

func normalizeBookmark(input bookmarkInput) (bookmarkRecord, error) {
	for _, value := range []string{input.Name, input.Section, input.Platform} {
		if strings.TrimSpace(value) == "" || value == "." || value == ".." || len(value) > 256 || !utf8.ValidString(value) || strings.ContainsAny(value, "/\\\x00\r\n") {
			return bookmarkRecord{}, errInvalidBookmarkPayload
		}
	}
	added := time.Now().UTC()
	addedValue := bytes.TrimSpace(input.Added)
	if len(addedValue) > 0 && string(addedValue) != "null" {
		if addedValue[0] == '"' {
			var value string
			if err := json.Unmarshal(addedValue, &value); err != nil {
				return bookmarkRecord{}, err
			}
			parsed, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				return bookmarkRecord{}, err
			}
			added = parsed.UTC()
		} else {
			var milliseconds int64
			if err := json.Unmarshal(addedValue, &milliseconds); err != nil || milliseconds < 0 {
				return bookmarkRecord{}, errInvalidBookmarkPayload
			}
			added = time.UnixMilli(milliseconds).UTC()
			if added.Year() < 0 || added.Year() > 9999 {
				return bookmarkRecord{}, errInvalidBookmarkPayload
			}
		}
	}
	tags := make([]string, 0, len(input.Tags))
	for _, tag := range input.Tags {
		tag = strings.TrimSpace(tag)
		if tag == "" || len(tag) > 128 || !utf8.ValidString(tag) || strings.ContainsAny(tag, "\x00\r\n") {
			return bookmarkRecord{}, errInvalidBookmarkPayload
		}
		tags = append(tags, tag)
	}
	return bookmarkRecord{Name: input.Name, Section: input.Section, Platform: input.Platform, Added: added, Tags: tags}, nil
}

func bookmarkKey(platform, section, name string) string {
	return platform + "/" + section + "/" + name
}
