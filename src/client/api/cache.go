package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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

type cachedResponse struct {
	ExpiresAt time.Time `json:"expires_at"`
	Body      []byte    `json:"body"`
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
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, &localizedCauseError{message: i18n.Translate(language, "cli.client_config.response_cache_directory_create_failed"), cause: err}
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, &localizedCauseError{message: i18n.Translate(language, "cli.client_config.response_cache_directory_inspect_failed"), cause: err}
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New(i18n.Translate(language, "cli.client_config.response_cache_path_invalid"))
	}
	if err := permissions.VerifyOwner(directory); err != nil {
		return nil, &localizedCauseError{message: i18n.Translate(language, "cli.client_config.response_cache_directory_owner_failed"), cause: err}
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return nil, &localizedCauseError{message: i18n.Translate(language, "cli.client_config.response_cache_directory_secure_failed"), cause: err}
	}
	return &responseCache{directory: directory, ttl: ttl, maxBytes: maxBytes}, nil
}

func (c *responseCache) Get(requestURL, token string) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	path := c.path(requestURL, token)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, false
	}
	if permissions.VerifyOwner(path) != nil {
		return nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var response cachedResponse
	if json.Unmarshal(data, &response) != nil || time.Now().After(response.ExpiresAt) {
		_ = os.Remove(path)
		return nil, false
	}
	return append([]byte(nil), response.Body...), true
}

func (c *responseCache) Put(requestURL, token string, body []byte) {
	if int64(len(body)) > c.maxBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	data, err := json.Marshal(cachedResponse{ExpiresAt: time.Now().Add(c.ttl), Body: body})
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
	path := c.path(requestURL, token)
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || permissions.VerifyOwner(path) != nil {
			return
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return
	}
	if err := os.Rename(tempPath, path); err != nil {
		_ = os.Remove(path)
		if os.Rename(tempPath, path) != nil {
			return
		}
	}
	c.prune()
}

func (c *responseCache) path(requestURL, token string) string {
	digest := sha256.Sum256([]byte(requestURL + "\x00" + token))
	return filepath.Join(c.directory, hex.EncodeToString(digest[:])+".json")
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
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || permissions.VerifyOwner(filepath.Join(c.directory, entry.Name())) != nil {
			continue
		}
		files = append(files, cacheFile{path: filepath.Join(c.directory, entry.Name()), modTime: info.ModTime(), size: info.Size()})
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
