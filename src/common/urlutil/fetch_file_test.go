package urlutil

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestFetchRemoteFileReadsGzipWithinTransferAndExpansionLimits(t *testing.T) {
	content := []byte(strings.Repeat("203.0.113.7\n", 20))
	server, roots := newImageTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		var encoded bytes.Buffer
		writer := gzip.NewWriter(&encoded)
		if _, err := writer.Write(content); err != nil {
			t.Errorf("compress test content: %v", err)
			return
		}
		if err := writer.Close(); err != nil {
			t.Errorf("finish compressed test content: %v", err)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(encoded.Bytes())
	}))
	resolver, dial, tlsConfig := testFetcher(server, roots)
	got, err := fetchRemoteFile(context.Background(), "https://images.example/list", 1024, 1024, time.Second, nil, resolver, dial, tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("fetched bytes = %d bytes, want %d", len(got), len(content))
	}
}

func TestFetchRemoteFilePreservesHTTPStatus(t *testing.T) {
	server, roots := newImageTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "gone", http.StatusGone)
	}))
	resolver, dial, tlsConfig := testFetcher(server, roots)
	_, err := fetchRemoteFile(context.Background(), "https://images.example/missing", 1024, 1024, time.Second, nil, resolver, dial, tlsConfig)
	var statusErr *HTTPStatusError
	if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusGone || statusErr.URL != "https://images.example/missing" {
		t.Fatalf("HTTP status error = %#v, %v; want 410 and the requested URL", statusErr, err)
	}
}

func TestFetchRemoteFileEnforcesTransferAndExpandedLimits(t *testing.T) {
	server, roots := newImageTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		var encoded bytes.Buffer
		writer := gzip.NewWriter(&encoded)
		_, _ = writer.Write([]byte(strings.Repeat("x", 1024)))
		_ = writer.Close()
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(encoded.Bytes())
	}))
	resolver, dial, tlsConfig := testFetcher(server, roots)
	if _, err := fetchRemoteFile(context.Background(), "https://images.example/list", 4, 2048, time.Second, nil, resolver, dial, tlsConfig); err == nil {
		t.Fatal("oversized transfer was accepted")
	}
	if _, err := fetchRemoteFile(context.Background(), "https://images.example/list", 1024, 10, time.Second, nil, resolver, dial, tlsConfig); err == nil {
		t.Fatal("oversized expanded file was accepted")
	}
}

type fetchRoundTripper func(*http.Request) (*http.Response, error)

func (f fetchRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestFetchRemoteFileWithClientLeavesDNSToProxy(t *testing.T) {
	client := &http.Client{Transport: fetchRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "source.example.test" {
			t.Errorf("request host = %q, want source.example.test", request.URL.Host)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("203.0.113.1\n")),
			Request:    request,
		}, nil
	})}
	got, err := FetchRemoteFileWithClient(context.Background(), "https://source.example.test/list", 1024, 1024, time.Second, client)
	if err != nil || string(got) != "203.0.113.1\n" {
		t.Fatalf("FetchRemoteFileWithClient() = %q, %v", got, err)
	}
}
