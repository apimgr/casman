// Package api provides the HTTP client for communicating with the casman server.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/paths"
)

// Client represents an API client for the casman server.
type Client struct {
	ServerURL   string
	Token       string
	Language    string
	APIVersion  string
	Retry       int
	RetryDelay  time.Duration
	SearchLimit int
	HTTPClient  *http.Client
	cache       *responseCache
}

// ResponseError carries the server status and standard error code for CLI mapping.
type ResponseError struct {
	StatusCode  int
	Code        string
	Message     string
	statusError *HTTPStatusError
}

// HTTPStatusError carries the HTTP status and server-requested retry delay.
type HTTPStatusError struct {
	Status        int
	RetryAfter    time.Duration
	hasRetryAfter bool
}

func (e *HTTPStatusError) Error() string { return fmt.Sprintf("http status %d", e.Status) }

func (e *ResponseError) Unwrap() error { return e.statusError }

func (e *ResponseError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Code != "" {
		return e.Code
	}
	return fmt.Sprintf("server returned HTTP %d", e.StatusCode)
}

// ManPage represents a man page from the API.
type ManPage struct {
	ID                  int64          `json:"id"`
	Name                string         `json:"name"`
	Section             string         `json:"section"`
	Title               string         `json:"title"`
	Platform            string         `json:"platform"`
	Distro              string         `json:"distro,omitempty"`
	Version             string         `json:"version,omitempty"`
	Language            string         `json:"language"`
	SourceFormat        string         `json:"source_format,omitempty"`
	SourceID            string         `json:"source_id,omitempty"`
	SourceNoticeID      string         `json:"source_notice_id,omitempty"`
	SourcePublisher     string         `json:"source_publisher,omitempty"`
	SourceURL           string         `json:"source_url,omitempty"`
	SourceVersion       string         `json:"source_version,omitempty"`
	SourceRevision      string         `json:"source_revision,omitempty"`
	SourceLicense       string         `json:"source_license,omitempty"`
	SourceLicenseURL    string         `json:"source_license_url,omitempty"`
	SourceLicenseBasis  string         `json:"source_license_basis,omitempty"`
	SourceRetrievedAt   string         `json:"source_retrieved_at,omitempty"`
	SourceModifications string         `json:"source_modifications,omitempty"`
	ContentHTML         string         `json:"content_html,omitempty"`
	ContentText         string         `json:"content_text,omitempty"`
	ContentMarkdown     string         `json:"content_markdown,omitempty"`
	ContentRaw          string         `json:"content_raw,omitempty"`
	Synopsis            string         `json:"synopsis,omitempty"`
	Description         string         `json:"description,omitempty"`
	SeeAlso             []SeeAlsoEntry `json:"see_also,omitempty"`
}

// SeeAlsoEntry represents a reference to another man page.
type SeeAlsoEntry struct {
	Name    string `json:"name"`
	Section string `json:"section,omitempty"`
	URL     string `json:"url,omitempty"`
}

// SearchResult represents a search result.
type SearchResult struct {
	Name     string  `json:"name"`
	Section  string  `json:"section"`
	Title    string  `json:"title"`
	Platform string  `json:"platform"`
	Snippet  string  `json:"snippet,omitempty"`
	Score    float64 `json:"score,omitempty"`
	URL      string  `json:"url"`
}

// SearchResponse represents the API search response.
type SearchResponse struct {
	Query   string         `json:"query"`
	Total   int            `json:"total"`
	Page    int            `json:"page"`
	Limit   int            `json:"limit"`
	Results []SearchResult `json:"results"`
}

// BrowseResponse is one paginated catalog page from the browse API.
type BrowseResponse struct {
	Pages   []ManPageSummary `json:"pages"`
	Total   int              `json:"total"`
	Page    int              `json:"page"`
	Limit   int              `json:"limit"`
	HasMore bool             `json:"has_more"`
}

// ManPageSummary is a lightweight catalog entry returned by browse endpoints.
type ManPageSummary struct {
	Name     string `json:"name"`
	Section  string `json:"section"`
	Title    string `json:"title"`
	Platform string `json:"platform"`
	URL      string `json:"url"`
}

// Stats represents database statistics.
type Stats struct {
	TotalPages     int            `json:"total_pages"`
	TotalSections  int            `json:"total_sections"`
	TotalPlatforms int            `json:"total_platforms"`
	TotalLanguages int            `json:"total_languages"`
	BySection      map[string]int `json:"by_section"`
	ByPlatform     map[string]int `json:"by_platform"`
}

// Section represents a man page section.
type Section struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Count       int    `json:"count"`
}

// Platform represents an OS platform.
type Platform struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Count       int    `json:"count"`
}

// New creates a new API client.
func New(serverURL, token string) *Client {
	return NewConfigured(serverURL, token, "v1", 30*time.Second, 3, time.Second)
}

// NewConfigured creates a client using the connection settings from cli.yml.
func NewConfigured(serverURL, token, apiVersion string, timeout time.Duration, retries int, retryDelay time.Duration) *Client {
	if apiVersion == "" {
		apiVersion = "v1"
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if retries < 0 {
		retries = 0
	}
	if retryDelay < 0 {
		retryDelay = 0
	}
	return &Client{
		ServerURL:   serverURL,
		Token:       token,
		APIVersion:  apiVersion,
		Retry:       retries,
		RetryDelay:  retryDelay,
		SearchLimit: 20,
		HTTPClient: &http.Client{
			Timeout: timeout,
		},
	}
}

func (c *Client) endpoint(path string) string {
	version := c.APIVersion
	if version == "" {
		version = "v1"
	}
	return fmt.Sprintf("%s/api/%s/%s", c.ServerURL, version, strings.TrimLeft(path, "/"))
}

// GetManPage retrieves a man page by name.
func (c *Client) GetManPage(name string) (*ManPage, error) {
	return c.getManPageFromURL(c.endpoint("man/" + url.PathEscape(name)))
}

// GetManPageSection retrieves a man page by section and name.
func (c *Client) GetManPageSection(section, name string) (*ManPage, error) {
	return c.getManPageFromURL(c.endpoint("man/" + url.PathEscape(section) + "/" + url.PathEscape(name)))
}

// GetManPagePlatform retrieves a man page by platform, section, and name.
func (c *Client) GetManPagePlatform(platform, section, name string) (*ManPage, error) {
	return c.getManPageFromURL(c.endpoint("man/" + url.PathEscape(platform) + "/" + url.PathEscape(section) + "/" + url.PathEscape(name)))
}

func (c *Client) getManPageFromURL(url string) (*ManPage, error) {
	body, err := c.doRequest("GET", url)
	if err != nil {
		return nil, err
	}

	var page ManPage
	if err := json.Unmarshal(body, &page); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}

	return &page, nil
}

// Search searches for man pages.
func (c *Client) Search(query string, section, platform string, page int) (*SearchResponse, error) {
	params := url.Values{}
	params.Set("q", query)
	limit := c.SearchLimit
	if limit <= 0 {
		limit = 20
	}
	params.Set("limit", fmt.Sprintf("%d", limit))
	if section != "" {
		params.Set("section", section)
	}
	if platform != "" {
		params.Set("platform", platform)
	}
	if page > 1 {
		params.Set("page", fmt.Sprintf("%d", page))
	}

	url := c.endpoint("search") + "?" + params.Encode()
	body, err := c.doRequest("GET", url)
	if err != nil {
		return nil, err
	}

	var resp SearchResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}

	return &resp, nil
}

// Whatis retrieves whatis information for a name.
func (c *Client) Whatis(name string) ([]SearchResult, error) {
	url := c.endpoint("whatis/" + url.PathEscape(name))
	body, err := c.doRequest("GET", url)
	if err != nil {
		return nil, err
	}

	var results []SearchResult
	if err := json.Unmarshal(body, &results); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}

	return results, nil
}

// Apropos searches descriptions for a keyword.
func (c *Client) Apropos(query string) ([]SearchResult, error) {
	params := url.Values{}
	params.Set("q", query)

	url := c.endpoint("apropos") + "?" + params.Encode()
	body, err := c.doRequest("GET", url)
	if err != nil {
		return nil, err
	}

	var resp struct {
		Query   string         `json:"query"`
		Results []SearchResult `json:"results"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}

	return resp.Results, nil
}

// GetStats retrieves database statistics.
func (c *Client) GetStats() (*Stats, error) {
	url := c.endpoint("stats")
	body, err := c.doRequest("GET", url)
	if err != nil {
		return nil, err
	}

	var stats Stats
	if err := json.Unmarshal(body, &stats); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}

	return &stats, nil
}

// Browse retrieves one page of catalog entries.
func (c *Client) Browse(page int) (*BrowseResponse, error) {
	if page < 1 {
		page = 1
	}
	params := url.Values{}
	params.Set("page", fmt.Sprintf("%d", page))
	body, err := c.doRequest("GET", c.endpoint("browse")+"?"+params.Encode())
	if err != nil {
		return nil, err
	}
	var response BrowseResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}
	return &response, nil
}

// GetSections retrieves all sections.
func (c *Client) GetSections() ([]Section, error) {
	url := c.endpoint("sections")
	body, err := c.doRequest("GET", url)
	if err != nil {
		return nil, err
	}

	var sections []Section
	if err := json.Unmarshal(body, &sections); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}

	return sections, nil
}

// GetPlatforms retrieves all platforms.
func (c *Client) GetPlatforms() ([]Platform, error) {
	url := c.endpoint("platforms")
	body, err := c.doRequest("GET", url)
	if err != nil {
		return nil, err
	}

	var platforms []Platform
	if err := json.Unmarshal(body, &platforms); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}

	return platforms, nil
}

// HealthCheck checks if the server is healthy.
func (c *Client) HealthCheck() (bool, error) {
	url := c.endpoint("server/healthz")
	body, err := c.doRequest("GET", url)
	if err != nil {
		return false, err
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(body, &resp); err != nil {
		return false, fmt.Errorf("parsing response: %w", err)
	}

	status, ok := resp["status"].(string)
	return ok && status == "healthy", nil
}

// AuthCheck verifies the configured bearer token with the server.
func (c *Client) AuthCheck() error {
	_, err := c.doRequest("GET", c.endpoint("server/auth/check"))
	return err
}

// AutodiscoverCheck confirms the server identifies itself as this project.
func (c *Client) AutodiscoverCheck() error {
	base, err := url.Parse(strings.TrimSpace(c.ServerURL))
	if err != nil || base.Host == "" || base.User != nil {
		return errors.New(i18n.Translate(c.Language, "cli.setup.invalid_url"))
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/api/autodiscover"
	base.RawPath, base.RawQuery, base.Fragment = "", "", ""
	body, err := c.doRequest(http.MethodGet, base.String())
	if err != nil {
		return err
	}
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return i18n.NewLocalizedError(i18n.Translate(c.Language, "cli.client_config.invalid_autodiscovery_response"), err)
	}
	if !response.OK || response.Data.Name != paths.ProjectName {
		return errors.New(i18n.TranslateFormat(c.Language, "cli.client_config.autodiscovery_identity_failed", map[string]string{"project": paths.ProjectName}))
	}
	return nil
}

func (c *Client) doRequest(method, url string) ([]byte, error) {
	key := cacheKey{Method: method, URL: url, Accept: "application/json", AcceptLanguage: c.Language, TokenHash: tokenDigest(c.Token)}
	var cached cachedResponse
	cacheFound := false
	if method == http.MethodGet && c.cache != nil {
		cached, cacheFound = c.cache.Get(key)
		if cacheFound && time.Now().Before(cached.ExpiresAt) {
			return append([]byte(nil), cached.Body...), nil
		}
	}
	ctx := context.Background()
	if c.HTTPClient != nil && c.HTTPClient.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.HTTPClient.Timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", paths.ProjectName+"-cli/1")
	if c.Language != "" {
		req.Header.Set("Accept-Language", c.Language)
	}

	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if cacheFound && cached.ETag != "" {
		req.Header.Set("If-None-Match", cached.ETag)
	} else if cacheFound && cached.Modified != "" {
		req.Header.Set("If-Modified-Since", cached.Modified)
	}

	var body []byte
	var responseStatus int
	var responseHeader http.Header
	err = withRetry(ctx, c.Retry, c.RetryDelay, func() error {
		resp, requestErr := c.HTTPClient.Do(req)
		if requestErr != nil {
			return fmt.Errorf("making request: %w", requestErr)
		}
		var readErr error
		body, readErr = io.ReadAll(resp.Body)
		closeErr := resp.Body.Close()
		if readErr == nil {
			readErr = closeErr
		}
		if readErr != nil {
			return fmt.Errorf("reading response: %w", readErr)
		}
		responseStatus = resp.StatusCode
		responseHeader = resp.Header.Clone()
		if resp.StatusCode >= 400 {
			var errResp struct {
				Code    string `json:"error"`
				Message string `json:"message"`
			}
			_ = json.Unmarshal(body, &errResp)
			retryAfter, hasRetryAfter := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
			return &ResponseError{StatusCode: resp.StatusCode, Code: errResp.Code, Message: errResp.Message, statusError: &HTTPStatusError{Status: resp.StatusCode, RetryAfter: retryAfter, hasRetryAfter: hasRetryAfter}}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if method == http.MethodGet && c.cache != nil {
		if responseStatus == http.StatusNotModified && cacheFound {
			body = append([]byte(nil), cached.Body...)
			lifetime, storable := responseLifetime(responseHeader, c.cache.ttl, time.Now())
			if storable {
				if etag := responseHeader.Get("ETag"); etag != "" {
					cached.ETag = etag
				}
				if modified := responseHeader.Get("Last-Modified"); modified != "" {
					cached.Modified = modified
				}
				cached.ExpiresAt = time.Now().Add(lifetime)
				c.cache.Put(cached)
			} else {
				c.cache.Delete(key)
			}
		} else if responseStatus == http.StatusOK {
			if lifetime, storable := responseLifetime(responseHeader, c.cache.ttl, time.Now()); storable {
				c.cache.Put(cachedResponse{Key: key, ExpiresAt: time.Now().Add(lifetime), Body: body, ETag: responseHeader.Get("ETag"), Modified: responseHeader.Get("Last-Modified")})
			} else {
				c.cache.Delete(key)
			}
		}
	} else if method != http.MethodHead && responseStatus >= 200 && responseStatus < 300 && c.cache != nil {
		c.cache.DeleteServerToken(serverForURL(url), key.TokenHash)
	}
	return body, nil
}

func parseRetryAfter(value string, now time.Time) (time.Duration, bool) {
	if seconds, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && seconds >= 0 {
		maxSeconds := (1<<63 - 1) / int64(time.Second)
		if int64(seconds) > maxSeconds {
			return time.Duration(1<<63 - 1), true
		}
		return time.Duration(seconds) * time.Second, true
	}
	if date, err := http.ParseTime(value); err == nil {
		if date.After(now) {
			return date.Sub(now), true
		}
		return 0, true
	}
	return 0, false
}

func isRetryable(err error) (bool, time.Duration) {
	var statusErr *HTTPStatusError
	if errors.As(err, &statusErr) {
		switch statusErr.Status {
		case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return true, statusErr.RetryAfter
		}
		return false, 0
	}
	var networkErr net.Error
	return errors.As(err, &networkErr) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET), 0
}

func withRetry(ctx context.Context, retries int, delay time.Duration, fn func() error) error {
	if retries < 0 {
		retries = 0
	}
	for attempt := 0; ; attempt++ {
		err := fn()
		if err == nil {
			return nil
		}
		retry, retryAfter := isRetryable(err)
		if !retry || attempt >= retries {
			return err
		}
		wait := delay
		for n := 0; n < attempt && wait < 30*time.Second; n++ {
			wait *= 2
		}
		if wait > 30*time.Second {
			wait = 30 * time.Second
		}
		if wait > 0 {
			wait = wait/2 + time.Duration(rand.Int64N(int64(wait/2)+1))
		}
		var statusErr *HTTPStatusError
		if errors.As(err, &statusErr) && statusErr.hasRetryAfter {
			wait = retryAfter
		} else if retryAfter > 0 {
			wait = retryAfter
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < wait {
			return err
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// ConfigureResponseCache enables a private, bounded cache for successful GET responses.
func (c *Client) ConfigureResponseCache(directory string, enabled bool, ttl time.Duration, maxBytes int64) error {
	if c == nil {
		return fmt.Errorf("API client is required")
	}
	if !enabled {
		c.cache = nil
		return nil
	}
	cache, err := newResponseCache(directory, c.Language, ttl, maxBytes)
	if err != nil {
		return err
	}
	c.cache = cache
	return nil
}
