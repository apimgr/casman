package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/casman/src/client/permissions"
	"github.com/apimgr/casman/src/common/i18n"
)

type responseCache struct {
	directory string
	ttl       time.Duration
	maxBytes  int64
	mu        sync.Mutex
}

type cacheKey struct {
	Method          string `json:"method"`
	URL             string `json:"url"`
	Accept          string `json:"accept"`
	AcceptLanguage  string `json:"accept_language"`
	TokenHash       string `json:"token_hash"`
}

type cachedResponse struct {
	Key        cacheKey   `json:"key"`
	ExpiresAt  time.Time  `json:"expires_at"`
	Body       []byte     `json:"body"`
	ETag       string     `json:"etag,omitempty"`
	Modified   string     `json:"last_modified,omitempty"`
}

func newResponseCache(directory, language string, ttl time.Duration, maxBytes int64) (*responseCache, error) {
	if strings.TrimSpace(directory) == "" {
		return nil, errors.New(i18n.Translate(language, "cli.client_config.response_cache_directory_empty"))
	}
	if ttl <= 0 {
		return nil, errors.New(i18n.Translate(language, "cli.client_config.response_cache_ttl_invalid"))
	}
	if maxBytes <= 0 {
		return nil, errors.New(i18n.Translate(language, "cli.client_config.response_cache_size_invalid"))
	}
	directory = filepath.Join(directory, "http")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, i18n.NewLocalizedError(i18n.Translate(language, "cli.client_config.response_cache_directory_create_failed"), err)
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, i18n.NewLocalizedError(i18n.Translate(language, "cli.client_config.response_cache_directory_inspect_failed"), err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New(i18n.Translate(language, "cli.client_config.response_cache_path_invalid"))
	}
	if err := permissions.VerifyOwner(directory); err != nil {
		return nil, i18n.NewLocalizedError(i18n.Translate(language, "cli.client_config.response_cache_directory_owner_failed"), err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return nil, i18n.NewLocalizedError(i18n.Translate(language, "cli.client_config.response_cache_directory_secure_failed"), err)
	}
	return &responseCache{directory: directory, ttl: ttl, maxBytes: maxBytes}, nil
}

func tokenDigest(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

func (c *responseCache) Get(key cacheKey) (cachedResponse, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	path := c.path(key)
	info, err := os.Lstat(path)
	if err != nil {
		return cachedResponse{}, false
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || permissions.VerifyOwner(path) != nil {
		_ = os.Remove(path)
		return cachedResponse{}, false
	}
	data, err := os.ReadFile(path)
	var response cachedResponse
	if err != nil || json.Unmarshal(data, &response) != nil || response.Key != key {
		_ = os.Remove(path)
		return cachedResponse{}, false
	}
	if err := os.Chtimes(path, time.Now(), time.Now()); err != nil {
		_ = os.Remove(path)
		return cachedResponse{}, false
	}
	return response, true
}

func (c *responseCache) Put(response cachedResponse) {
	if int64(len(response.Body)) > c.maxBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	data, err := json.Marshal(response)
	if err != nil || int64(len(data)) > c.maxBytes {
		return
	}
	temp, err := os.CreateTemp(c.directory, ".response-*.tmp")
	if err != nil {
		return
	}
	tempPath := temp.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err = temp.Chmod(0o600); err == nil {
		_, err = temp.Write(data)
	}
	if err == nil {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return
	}
	path := c.path(response.Key)
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || permissions.VerifyOwner(path) != nil {
			_ = os.Remove(path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return
	}
	if err := os.Rename(tempPath, path); err != nil {
		return
	}
	c.prune()
}

func (c *responseCache) DeleteServerToken(server, tokenHash string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entries, err := os.ReadDir(c.directory)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || !isCacheFilename(entry.Name()) {
			continue
		}
		path := filepath.Join(c.directory, entry.Name())
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || permissions.VerifyOwner(path) != nil {
			continue
		}
		data, err := os.ReadFile(path)
		var response cachedResponse
		if err != nil || json.Unmarshal(data, &response) != nil || !response.Key.belongsTo(server, tokenHash) {
			continue
		}
		_ = os.Remove(path)
	}
}

func isCacheFilename(name string) bool {
	if len(name) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(name)
	return err == nil
}

func (c *responseCache) Delete(key cacheKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = os.Remove(c.path(key))
}

func (k cacheKey) belongsTo(server, tokenHash string) bool {
	return k.TokenHash == tokenHash && serverForURL(k.URL) == server
}

func serverForURL(rawURL string) string {
	requestURL, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil || requestURL.URL == nil {
		return ""
	}
	return strings.ToLower(requestURL.URL.Scheme) + "://" + strings.ToLower(requestURL.URL.Host)
}

func (c *responseCache) path(key cacheKey) string {
	encoded, _ := json.Marshal(key)
	digest := sha256.Sum256(encoded)
	return filepath.Join(c.directory, hex.EncodeToString(digest[:]))
}

func (c *responseCache) prune() {
	entries, err := os.ReadDir(c.directory)
	if err != nil {
		return
	}
	type cacheFile struct {
		path    string
		modTime time.Time
		size    int64
	}
	var files []cacheFile
	var total int64
	for _, entry := range entries {
		if entry.IsDir() || !isCacheFilename(entry.Name()) {
			continue
		}
		path := filepath.Join(c.directory, entry.Name())
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || permissions.VerifyOwner(path) != nil {
			continue
		}
		files = append(files, cacheFile{path: path, modTime: info.ModTime(), size: info.Size()})
		total += info.Size()
	}
	if total <= c.maxBytes {
		return
	}
	sort.Slice(files, func(i, j int) bool { return files[i].modTime.Before(files[j].modTime) })
	for _, file := range files {
		if total <= c.maxBytes {
			break
		}
		if os.Remove(file.path) == nil {
			total -= file.size
		}
	}
}

func responseLifetime(header http.Header, fallback time.Duration, now time.Time) (time.Duration, bool) {
	noCache := false
	maxAge := time.Duration(-1)
	for _, directive := range strings.Split(header.Get("Cache-Control"), ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(directive), "=")
		name = strings.TrimSpace(name)
		if strings.EqualFold(name, "no-store") {
			return 0, false
		}
		if strings.EqualFold(name, "no-cache") {
			noCache = true
		}
		if strings.EqualFold(name, "max-age") {
			seconds, err := time.ParseDuration(strings.Trim(strings.TrimSpace(value), `"`) + "s")
			if err == nil && seconds >= 0 {
				maxAge = seconds
			}
		}
	}
	if noCache {
		return 0, true
	}
	if maxAge >= 0 {
		if age, err := time.ParseDuration(strings.TrimSpace(header.Get("Age")) + "s"); err == nil && age > 0 {
			maxAge -= age
			if maxAge < 0 {
				maxAge = 0
			}
		}
		return maxAge, true
	}
	if expires, err := http.ParseTime(header.Get("Expires")); err == nil {
		base := now
		if date, dateErr := http.ParseTime(header.Get("Date")); dateErr == nil {
			base = date
		}
		if expires.After(base) {
			lifetime := expires.Sub(base)
			if age, err := time.ParseDuration(strings.TrimSpace(header.Get("Age")) + "s"); err == nil && age > 0 {
				lifetime -= age
				if lifetime < 0 {
					lifetime = 0
				}
			}
			return lifetime, true
		}
		return 0, true
	}
	return fallback, true
}
