package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/handler"
)

const (
	submitRetention      = 5 * time.Second
	submitMaxEntries     = 65536
	submitMaxStoredBytes = 128 << 20
	submitMaxResponse    = 4 << 20
)

type submitResult struct {
	header http.Header
	status int
	body   []byte
}

type submitEntry struct {
	done    chan struct{}
	result  submitResult
	expires time.Time
}

type submitRegistry struct {
	mu            sync.Mutex
	entries       map[string]*submitEntry
	storedBytes   int64
	reservedBytes int64
}

func newSubmitRegistry() *submitRegistry {
	return &submitRegistry{entries: make(map[string]*submitEntry)}
}

func (s *submitRegistry) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s == nil || r.Method != http.MethodPost || !isHTMLFormRequest(r) {
			next.ServeHTTP(w, r)
			return
		}

		limit := int64(2 << 20)
		if isBookmarkImportRequest(r) {
			limit = int64(handler.MaxBookmarkTransferBytes)
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			status, key := http.StatusBadRequest, "errors.bad_request"
			var maxBytesError *http.MaxBytesError
			if errors.As(err, &maxBytesError) {
				status, key = http.StatusRequestEntityTooLarge, "errors.payload_too_large"
			}
			writeSubmitError(w, r, status, key)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
			if err := r.ParseMultipartForm(32 << 20); err != nil {
				status, key := http.StatusBadRequest, "errors.bad_request"
				var maxBytesError *http.MaxBytesError
				if errors.As(err, &maxBytesError) {
					status, key = http.StatusRequestEntityTooLarge, "errors.payload_too_large"
				}
				writeSubmitError(w, r, status, key)
				return
			}
		} else if err := r.ParseForm(); err != nil {
			writeSubmitError(w, r, http.StatusBadRequest, "errors.bad_request")
			return
		}
		if r.MultipartForm != nil {
			defer func() {
				if err := r.MultipartForm.RemoveAll(); err != nil {
					log.Printf("form upload temporary files could not be removed: %v", err)
				}
			}()
		}

		key := formSubmissionKey(r, body)
		entry, owner, full := s.reserve(key, time.Now())
		if full {
			writeSubmitError(w, r, http.StatusServiceUnavailable, "errors.service_unavailable")
			return
		}
		if !owner {
			select {
			case <-entry.done:
				writeSubmitResult(w, entry.result)
			case <-r.Context().Done():
				return
			}
			return
		}

		captured := &submitResponseWriter{header: make(http.Header), maxBytes: submitMaxResponse}
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					log.Printf("form submission panic: %v", recovered)
					captured.header = make(http.Header)
					captured.status = 0
					captured.body.Reset()
					writeRequestError(captured, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal Server Error")
				}
				if captured.overflow {
					captured.header = make(http.Header)
					captured.status = 0
					captured.body.Reset()
					writeSubmitError(captured, r, http.StatusServiceUnavailable, "errors.service_unavailable")
				}
				s.complete(key, entry, captured.result(), time.Now())
			}()
			next.ServeHTTP(captured, r)
		}()
		writeSubmitResult(w, entry.result)
	})
}

func formSubmissionKey(r *http.Request, body []byte) string {
	identity := ""
	if cookie, err := r.Cookie("csrf_token"); err == nil {
		identity = "session:" + cookie.Value
	}
	if identity == "" {
		identity = GetCSRFToken(r)
	}
	if identity == "" {
		if cookie, err := r.Cookie(handler.OwnerTokenCookieName); err == nil {
			identity = "owner:" + cookie.Value
		}
	}
	if identity == "" {
		identity = "address:" + clientIP(r)
	}
	bodyHash := sha256.Sum256(body)
	material := identity + "\x00" + r.Method + "\x00" + r.URL.Path + "\x00" + hex.EncodeToString(bodyHash[:])
	key := sha256.Sum256([]byte(material))
	return hex.EncodeToString(key[:])
}

func (s *submitRegistry) reserve(key string, now time.Time) (*submitEntry, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, entry := range s.entries {
		if !entry.expires.IsZero() && !now.Before(entry.expires) {
			s.storedBytes -= int64(len(entry.result.body))
			delete(s.entries, id)
		}
	}
	if entry, exists := s.entries[key]; exists {
		return entry, false, false
	}
	if len(s.entries) >= submitMaxEntries || s.storedBytes+s.reservedBytes+submitMaxResponse > submitMaxStoredBytes {
		return nil, false, true
	}
	entry := &submitEntry{done: make(chan struct{})}
	s.entries[key] = entry
	s.reservedBytes += submitMaxResponse
	return entry, true, false
}

func (s *submitRegistry) complete(key string, entry *submitEntry, result submitResult, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry.result = result
	entry.expires = now.Add(submitRetention)
	s.reservedBytes -= submitMaxResponse
	s.storedBytes += int64(len(result.body))
	close(entry.done)
}

type submitResponseWriter struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	maxBytes int
	overflow bool
}

func (w *submitResponseWriter) Header() http.Header { return w.header }

func (w *submitResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *submitResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.body.Len()+len(body) > w.maxBytes {
		w.overflow = true
		return 0, http.ErrContentLength
	}
	return w.body.Write(body)
}

func (w *submitResponseWriter) result() submitResult {
	status := w.status
	if status == 0 {
		status = http.StatusOK
	}
	return submitResult{header: w.header.Clone(), status: status, body: append([]byte(nil), w.body.Bytes()...)}
}

func writeSubmitResult(w http.ResponseWriter, result submitResult) {
	for name, values := range result.header {
		w.Header()[http.CanonicalHeaderKey(name)] = append([]string(nil), values...)
	}
	w.WriteHeader(result.status)
	_, _ = w.Write(result.body)
}

func writeSubmitError(w http.ResponseWriter, r *http.Request, status int, key string) {
	message := i18n.Translate(i18n.LangFromRequest(r), key)
	http.Error(w, message, status)
}

func isBookmarkImportRequest(r *http.Request) bool {
	return strings.HasSuffix(r.URL.Path, "/server/preferences/bookmarks/import")
}

func isHTMLFormRequest(r *http.Request) bool {
	mediaType := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
	return mediaType == "application/x-www-form-urlencoded" || mediaType == "multipart/form-data"
}
