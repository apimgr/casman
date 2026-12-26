package urlutil

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// HTTPStatusError preserves the status and source URL from a remote-file
// response so callers can distinguish retired sources from transient failures.
type HTTPStatusError struct {
	URL        string
	StatusCode int
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("remote file %s returned HTTP %d", e.URL, e.StatusCode)
}

func FetchRemoteFile(ctx context.Context, rawURL string, maxTransferred, maxExpanded int64, timeout time.Duration) ([]byte, error) {
	return fetchRemoteFile(ctx, rawURL, maxTransferred, maxExpanded, timeout, nil, net.DefaultResolver, (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext, nil)
}

// FetchRemoteFileWithClient fetches a configured source through client while
// leaving DNS resolution to that client's proxy.
func FetchRemoteFileWithClient(ctx context.Context, rawURL string, maxTransferred, maxExpanded int64, timeout time.Duration, client *http.Client) ([]byte, error) {
	if client == nil {
		return nil, fmt.Errorf("remote file HTTP client is required")
	}
	proxyClient := *client
	proxyClient.Timeout = timeout
	proxyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return fetchRemoteFile(ctx, rawURL, maxTransferred, maxExpanded, timeout, &proxyClient, nil, nil, nil)
}

func fetchRemoteFile(ctx context.Context, rawURL string, maxTransferred, maxExpanded int64, timeout time.Duration, client *http.Client, resolver imageResolver, dial imageDialContext, tlsConfig *tls.Config) ([]byte, error) {
	if ctx == nil || (client == nil && (resolver == nil || dial == nil)) {
		return nil, fmt.Errorf("remote file fetch dependencies are unavailable")
	}
	if maxTransferred < 1 || maxExpanded < 1 || timeout <= 0 {
		return nil, fmt.Errorf("remote file fetch limits are invalid")
	}
	parsed, err := parseRemoteImageURL(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid remote file URL: %w", err)
	}
	var transport *http.Transport
	if client == nil {
		if _, err := resolvePublicAddresses(ctx, parsed.Hostname(), resolver); err != nil {
			return nil, fmt.Errorf("remote file destination rejected: %w", err)
		}
		transport = &http.Transport{
			Proxy:                 nil,
			TLSClientConfig:       tlsConfig,
			DisableCompression:    true,
			TLSHandshakeTimeout:   min(timeout, 30*time.Second),
			ResponseHeaderTimeout: timeout,
			DisableKeepAlives:     true,
			DialContext: func(dialCtx context.Context, network, address string) (net.Conn, error) {
				host, port, splitErr := net.SplitHostPort(address)
				if splitErr != nil {
					return nil, fmt.Errorf("invalid remote file destination: %w", splitErr)
				}
				addresses, resolveErr := resolvePublicAddresses(dialCtx, host, resolver)
				if resolveErr != nil {
					return nil, resolveErr
				}
				var lastErr error
				for _, ip := range addresses {
					conn, dialErr := dial(dialCtx, network, net.JoinHostPort(ip.String(), port))
					if dialErr == nil {
						return conn, nil
					}
					lastErr = dialErr
				}
				return nil, fmt.Errorf("connecting to remote file host: %w", lastErr)
			},
		}
		client = &http.Client{Transport: transport, Timeout: timeout}
		client.CheckRedirect = func(request *http.Request, via []*http.Request) error {
			if len(via) > maxImageRedirects {
				return fmt.Errorf("remote file has too many redirects")
			}
			if _, redirectErr := parseRemoteImageURL(request.URL.String()); redirectErr != nil {
				return fmt.Errorf("remote file redirect rejected: %w", redirectErr)
			}
			if _, redirectErr := resolvePublicAddresses(request.Context(), request.URL.Hostname(), resolver); redirectErr != nil {
				return fmt.Errorf("remote file redirect rejected: %w", redirectErr)
			}
			return nil
		}
	}
	requestContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestContext, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("create remote file request: %w", err)
	}
	request.Header.Set("Accept-Encoding", "gzip")
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("fetch remote file: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, &HTTPStatusError{URL: parsed.String(), StatusCode: response.StatusCode}
	}
	if response.ContentLength > maxTransferred {
		return nil, fmt.Errorf("remote file exceeds transfer limit")
	}
	transferred, err := io.ReadAll(io.LimitReader(response.Body, maxTransferred+1))
	if err != nil {
		return nil, fmt.Errorf("read remote file: %w", err)
	}
	if int64(len(transferred)) > maxTransferred {
		return nil, fmt.Errorf("remote file exceeds transfer limit")
	}
	switch strings.ToLower(strings.TrimSpace(response.Header.Get("Content-Encoding"))) {
	case "", "identity":
		if int64(len(transferred)) > maxExpanded {
			return nil, fmt.Errorf("remote file exceeds expanded limit")
		}
		return transferred, nil
	case "gzip":
		reader, err := gzip.NewReader(bytes.NewReader(transferred))
		if err != nil {
			return nil, fmt.Errorf("invalid compressed remote file: %w", err)
		}
		defer func() { _ = reader.Close() }()
		expanded, err := io.ReadAll(io.LimitReader(reader, maxExpanded+1))
		if err != nil {
			return nil, fmt.Errorf("expand remote file: %w", err)
		}
		if int64(len(expanded)) > maxExpanded {
			return nil, fmt.Errorf("remote file exceeds expanded limit")
		}
		return expanded, nil
	default:
		return nil, fmt.Errorf("unsupported remote file content encoding")
	}
}
