package server

import (
	"bytes"
	"net/http"
	"strings"

	"github.com/apimgr/casman/src/common/httputil"
)

type frontendNoJSResponseWriter struct {
	underlying http.ResponseWriter
	request    *http.Request
	status     int
	body       bytes.Buffer
	committed  bool
}

func (w *frontendNoJSResponseWriter) Header() http.Header {
	return w.underlying.Header()
}

func (w *frontendNoJSResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *frontendNoJSResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.committed {
		return w.underlying.Write(body)
	}
	return w.body.Write(body)
}

func (w *frontendNoJSResponseWriter) Flush() {
	w.commit()
	if flusher, ok := w.underlying.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *frontendNoJSResponseWriter) Unwrap() http.ResponseWriter {
	return w.underlying
}

func (w *frontendNoJSResponseWriter) commit() {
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

func (w *frontendNoJSResponseWriter) finish() {
	if w.committed {
		return
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if !strings.Contains(strings.ToLower(w.Header().Get("Content-Type")), "text/html") {
		w.commit()
		return
	}
	w.Header().Del("Content-Length")
	w.Header().Del("Content-Encoding")
	w.underlying.WriteHeader(w.status)
	if w.request.Method != http.MethodHead && w.status != http.StatusNoContent && w.status != http.StatusNotModified {
		_, _ = w.underlying.Write([]byte(httputil.RenderNoJSHTML(w.body.String())))
	}
	w.committed = true
}
