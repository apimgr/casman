package server

import (
	"bytes"
	"io"
	"net/http"
	"strings"

	"github.com/apimgr/casman/src/common/httputil"
)

type frontendTextResponseWriter struct {
	underlying http.ResponseWriter
	request    *http.Request
	status     int
	body       bytes.Buffer
	committed  bool
}

func (w *frontendTextResponseWriter) Header() http.Header {
	return w.underlying.Header()
}

func (w *frontendTextResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *frontendTextResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.committed {
		return w.underlying.Write(body)
	}
	return w.body.Write(body)
}

func (w *frontendTextResponseWriter) Flush() {
	w.commit()
	if flusher, ok := w.underlying.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *frontendTextResponseWriter) Unwrap() http.ResponseWriter {
	return w.underlying
}

func (w *frontendTextResponseWriter) commit() {
	if w.committed {
		return
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.committed = true
	w.underlying.WriteHeader(w.status)
	if w.body.Len() > 0 {
		_, _ = w.underlying.Write(w.body.Bytes())
		w.body.Reset()
	}
}

func (w *frontendTextResponseWriter) finish() {
	if w.committed {
		return
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	contentType := strings.ToLower(w.Header().Get("Content-Type"))
	if !strings.Contains(contentType, "text/html") {
		w.commit()
		return
	}
	w.Header().Del("Content-Length")
	w.Header().Del("Content-Encoding")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.underlying.WriteHeader(w.status)
	if w.request.Method != http.MethodHead && w.status != http.StatusNoContent && w.status != http.StatusNotModified {
		text := httputil.HTML2TextConverter(w.body.String(), 80)
		_, _ = io.WriteString(w.underlying, text)
	}
	w.committed = true
}
