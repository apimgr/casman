// Package cache provides the configured application cache and shared rate-limit storage.
package cache

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/casman/src/config"
	"github.com/redis/go-redis/v9"
)

type rateLimitStore interface {
	AllowRateLimit(string, int, time.Duration, time.Time) (bool, int, time.Time, error)
	RateLimitExceeded(string, int, time.Duration, time.Time) (bool, time.Time, error)
	CleanupRateLimits(time.Time) error
}

// Cache is a cache client. Memory caches application values only; rate limits
// are stored in Redis/Valkey or the persistent database fallback.
type Cache struct {
	typeName string
	prefix   string
	ttl      time.Duration
	timeout  time.Duration
	client   *redis.Client
	fallback rateLimitStore
	mu       sync.RWMutex
	values   map[string]memoryValue
	degraded bool
	warnOnce sync.Once
	observer func(string, int, int64)
	debugLog func(string, string, bool, time.Duration, bool)
}

// SetObserver supplies cache operation and size metrics.
func (c *Cache) SetObserver(observer func(string, int, int64)) {
	c.mu.Lock()
	c.observer = observer
	items, bytes := c.memorySizeLocked()
	c.mu.Unlock()
	c.observe("size", items, bytes)
}

// SetDebugLogger enables per-operation logging when debug diagnostics are on.
func (c *Cache) SetDebugLogger(logger func(string, string, bool, time.Duration, bool)) {
	c.mu.Lock()
	c.debugLog = logger
	c.mu.Unlock()
}

func (c *Cache) logDebug(operation, key string, hit bool, started time.Time, failed bool) {
	c.mu.RLock()
	logger := c.debugLog
	c.mu.RUnlock()
	if logger != nil {
		logger(operation, key, hit, time.Since(started), failed)
	}
}

func (c *Cache) observe(event string, items int, bytes int64) {
	c.mu.RLock()
	observer := c.observer
	c.mu.RUnlock()
	if observer != nil {
		observer(event, items, bytes)
	}
}

func (c *Cache) memorySizeLocked() (int, int64) {
	items := len(c.values)
	var bytes int64
	for key, value := range c.values {
		bytes += int64(len(key) + len(value.value))
	}
	return items, bytes
}

type memoryValue struct {
	value     string
	expiresAt time.Time
}

// Diagnostics returns non-sensitive cache health and in-memory size counters.
func (c *Cache) Diagnostics() map[string]any {
	if c == nil {
		return map[string]any{"available": false}
	}
	c.mu.RLock()
	items, bytes := c.memorySizeLocked()
	degraded := c.degraded
	c.mu.RUnlock()
	return map[string]any{"available": true, "type": c.typeName, "items": items, "bytes": bytes, "degraded": degraded}
}

// New creates a cache from validated project configuration.
func New(cfg config.CacheConfig, configDir string, fallback rateLimitStore) (*Cache, error) {
	ttl, err := time.ParseDuration(cfg.TTL)
	if err != nil || ttl <= 0 {
		return nil, fmt.Errorf("invalid cache TTL")
	}
	timeout, err := time.ParseDuration(cfg.Timeout)
	if err != nil || timeout <= 0 {
		return nil, fmt.Errorf("invalid cache timeout")
	}
	c := &Cache{typeName: cfg.Type, prefix: cfg.Prefix, ttl: ttl, timeout: timeout, fallback: fallback, values: make(map[string]memoryValue)}
	if cfg.TLSInvalid {
		c.degraded = true
		return c, nil
	}
	if cfg.Type != "redis" && cfg.Type != "valkey" {
		return c, nil
	}
	opts, err := redisOptions(cfg, configDir)
	if err != nil {
		c.degraded = true
		c.warnOnce.Do(func() {
			log.Printf("WARN external cache configuration is unavailable; in-process values and persistent counter fallback are active")
		})
		return c, nil
	}
	c.client = redis.NewClient(opts)
	return c, nil
}

func redisOptions(cfg config.CacheConfig, configDir string) (*redis.Options, error) {
	if cfg.TLSInvalid {
		return nil, fmt.Errorf("cache TLS configuration is invalid")
	}
	var opts *redis.Options
	urlTLSMode := ""
	if strings.TrimSpace(cfg.URL) != "" {
		endpoint := strings.TrimSpace(cfg.URL)
		if socketOptions, isSocket, err := unixSocketURLOptions(endpoint); isSocket {
			if err != nil {
				return nil, err
			}
			opts = socketOptions
		} else {
			endpoint = strings.Replace(endpoint, "valkeys://", "rediss://", 1)
			endpoint = strings.Replace(endpoint, "valkey://", "redis://", 1)
			parsed, err := url.Parse(endpoint)
			if err != nil {
				return nil, fmt.Errorf("parse cache URL: %w", err)
			}
			if parsed.Scheme == "rediss" {
				urlTLSMode = "require"
			}
			query := parsed.Query()
			if values, exists := query["tls"]; exists {
				if len(values) == 0 || !strings.EqualFold(strings.TrimSpace(values[len(values)-1]), "true") {
					return nil, fmt.Errorf("cache TLS URL option is invalid")
				}
				urlTLSMode = "require"
				query.Del("tls")
				parsed.RawQuery = query.Encode()
			}
			opts, err = redis.ParseURL(parsed.String())
			if err != nil {
				return nil, fmt.Errorf("parse cache URL: %w", err)
			}
		}
	} else {
		if socket, ok := unixSocketPath(cfg.Host); ok {
			opts = &redis.Options{Network: "unix", Addr: socket, Username: cfg.Username, Password: cfg.Password, DB: cfg.DB}
		} else {
			opts = &redis.Options{Addr: net.JoinHostPort(cfg.Host, fmt.Sprint(cfg.Port)), Username: cfg.Username, Password: cfg.Password, DB: cfg.DB}
		}
	}
	opts.PoolSize = cfg.PoolSize
	opts.MinIdleConns = cfg.MinIdle
	timeout, _ := time.ParseDuration(cfg.Timeout)
	opts.DialTimeout, opts.ReadTimeout, opts.WriteTimeout = timeout, timeout, timeout
	effectiveMode := strings.ToLower(strings.TrimSpace(cfg.TLSConfig.Mode))
	if urlTLSMode != "" {
		effectiveMode = urlTLSMode
	}
	if opts.Network != "unix" && (cfg.TLS || urlTLSMode != "" || cfg.TLSCA != "" || cfg.TLSCert != "") {
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: effectiveMode == "require" || (effectiveMode == "" && cfg.TLSSkipVerify)}
		if cfg.TLSCA != "" {
			pem, err := os.ReadFile(filepath.Join(configDir, "ssl", cfg.TLSCA))
			if err != nil {
				return nil, fmt.Errorf("read cache CA: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("cache CA file contains no certificates")
			}
			tlsConfig.RootCAs = pool
		}
		if effectiveMode == "verify-ca" {
			tlsConfig.InsecureSkipVerify = true
			tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
				if len(state.PeerCertificates) == 0 {
					return fmt.Errorf("cache server did not present a certificate")
				}
				intermediates := x509.NewCertPool()
				for _, certificate := range state.PeerCertificates[1:] {
					intermediates.AddCert(certificate)
				}
				_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: tlsConfig.RootCAs, Intermediates: intermediates})
				return err
			}
		}
		if cfg.TLSCert != "" {
			cert, err := tls.LoadX509KeyPair(filepath.Join(configDir, "ssl", cfg.TLSCert), filepath.Join(configDir, "ssl", cfg.TLSKey))
			if err != nil {
				return nil, fmt.Errorf("load cache client certificate: %w", err)
			}
			tlsConfig.Certificates = []tls.Certificate{cert}
		}
		opts.TLSConfig = tlsConfig
	}
	return opts, nil
}

func unixSocketPath(value string) (string, bool) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Scheme != "unix" || parsed.Host != "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || !filepath.IsAbs(parsed.Path) {
		return "", false
	}
	return filepath.Clean(parsed.Path), true
}

func unixSocketURLOptions(value string) (*redis.Options, bool, error) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Scheme != "unix" {
		return nil, false, nil
	}
	if parsed.Host != "" || parsed.Fragment != "" || !filepath.IsAbs(parsed.Path) {
		return nil, true, fmt.Errorf("invalid Unix socket cache URL")
	}
	username, password := "", ""
	if parsed.User != nil {
		username = parsed.User.Username()
		var hasPassword bool
		password, hasPassword = parsed.User.Password()
		if username != "" || !hasPassword {
			return nil, true, fmt.Errorf("invalid Unix socket cache credentials")
		}
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return nil, true, fmt.Errorf("invalid Unix socket cache options")
	}
	database := 0
	for key, values := range query {
		if key != "db" || len(values) != 1 {
			return nil, true, fmt.Errorf("unsupported Unix socket cache option")
		}
		database, err = strconv.Atoi(values[0])
		if err != nil || database < 0 {
			return nil, true, fmt.Errorf("invalid Unix socket cache database index")
		}
	}
	return &redis.Options{Network: "unix", Addr: filepath.Clean(parsed.Path), Username: username, Password: password, DB: database}, true, nil
}

// Get retrieves a string value and reports whether it exists.
func (c *Cache) Get(ctx context.Context, key string) (string, bool, error) {
	started := time.Now()
	hit, failed := false, false
	defer func() { c.logDebug("get", key, hit, started, failed) }()
	if c.typeName == "none" {
		return "", false, nil
	}
	if c.client != nil {
		value, err := c.client.Get(ctx, c.prefix+key).Result()
		if err == redis.Nil {
			c.observe("miss", 0, 0)
			return "", false, nil
		}
		if err != nil {
			failed = true
			c.markDegraded(err)
		} else {
			hit = err == nil
			c.observe("hit", 0, 0)
		}
		return value, err == nil, err
	}
	c.mu.RLock()
	value, ok := c.values[key]
	c.mu.RUnlock()
	if !ok || time.Now().After(value.expiresAt) {
		if ok {
			c.mu.Lock()
			if current, exists := c.values[key]; exists && current.expiresAt.Equal(value.expiresAt) {
				delete(c.values, key)
			}
			items, bytes := c.memorySizeLocked()
			c.mu.Unlock()
			c.observe("eviction", items, bytes)
			c.logDebug("eviction", key, false, started, false)
		} else {
			c.observe("miss", 0, 0)
		}
		return "", false, nil
	}
	hit = true
	c.observe("hit", 0, 0)
	return value.value, true, nil
}

// Set stores a string value for the configured default TTL.
func (c *Cache) Set(ctx context.Context, key, value string) error {
	started := time.Now()
	failed := false
	defer func() { c.logDebug("set", key, false, started, failed) }()
	if c.typeName == "none" {
		return nil
	}
	if c.client != nil {
		err := c.client.Set(ctx, c.prefix+key, value, c.ttl).Err()
		if err != nil {
			failed = true
			c.markDegraded(err)
		}
		return err
	}
	c.mu.Lock()
	c.values[key] = memoryValue{value: value, expiresAt: time.Now().Add(c.ttl)}
	items, bytes := c.memorySizeLocked()
	c.mu.Unlock()
	c.observe("size", items, bytes)
	return nil
}

// Delete removes a cached value.
func (c *Cache) Delete(ctx context.Context, key string) error {
	started := time.Now()
	failed := false
	defer func() { c.logDebug("delete", key, false, started, failed) }()
	if c.typeName == "none" {
		return nil
	}
	if c.client != nil {
		err := c.client.Del(ctx, c.prefix+key).Err()
		if err != nil {
			failed = true
			c.markDegraded(err)
		}
		return err
	}
	c.mu.Lock()
	delete(c.values, key)
	items, bytes := c.memorySizeLocked()
	c.mu.Unlock()
	c.observe("size", items, bytes)
	return nil
}

// Clear removes application keys under this cache's prefix.
func (c *Cache) Clear(ctx context.Context) error {
	if c == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if c.client == nil {
		c.mu.Lock()
		c.values = make(map[string]memoryValue)
		c.mu.Unlock()
		if c.typeName == "redis" || c.typeName == "valkey" {
			if c.Degraded() {
				return fmt.Errorf("external cache TLS configuration is invalid")
			}
		}
		return nil
	}
	var cursor uint64
	for {
		keys, next, err := c.client.Scan(ctx, cursor, c.prefix+"*", 500).Result()
		if err != nil {
			return err
		}
		if len(keys) > 0 {
			if err := c.client.Del(ctx, keys...).Err(); err != nil {
				return err
			}
		}
		cursor = next
		if cursor == 0 {
			return nil
		}
	}
}

// Ping checks backend availability and updates the degraded status.
func (c *Cache) Ping(ctx context.Context) error {
	if c.client == nil {
		if c.Degraded() {
			return fmt.Errorf("external cache TLS configuration is invalid")
		}
		return nil
	}
	err := c.client.Ping(ctx).Err()
	c.mu.Lock()
	c.degraded = err != nil
	c.mu.Unlock()
	if err != nil {
		c.warnOnce.Do(func() {
			log.Printf("WARN external cache unavailable; rate limits use persistent database fallback: %v", err)
		})
	}
	return err
}

// Degraded reports whether the external backend is unavailable.
func (c *Cache) Degraded() bool {
	c.mu.RLock()
	degraded := c.degraded
	c.mu.RUnlock()
	return degraded
}

// CounterFallback reports when an external cache failure is being handled by
// the persistent rate-limit store.
func (c *Cache) CounterFallback() bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	degraded := c.degraded
	fallback := c.fallback != nil
	c.mu.RUnlock()
	return degraded && fallback
}

// Close closes the external client.
func (c *Cache) Close() error {
	if c.client == nil {
		return nil
	}
	return c.client.Close()
}

var allowScript = redis.NewScript(`
local now = tonumber(ARGV[1]); local window = tonumber(ARGV[2]); local limit = tonumber(ARGV[3]); local ttl = tonumber(ARGV[4])
local start = tonumber(redis.call('HGET', KEYS[1], 'start') or '0')
local current = tonumber(redis.call('HGET', KEYS[1], 'current') or '0')
local previous = tonumber(redis.call('HGET', KEYS[1], 'previous') or '0')
if start == 0 then start = now - (now % window); current = 0; previous = 0
elseif now >= start + window then
  local steps = math.floor((now - start) / window)
  if steps == 1 then previous = current else previous = 0 end
  current = 0; start = start + steps * window
end
local elapsed = now - start
local effective = current + math.ceil(previous * (window - elapsed) / window)
current = current + 1
redis.call('HSET', KEYS[1], 'start', start, 'current', current, 'previous', previous)
redis.call('EXPIRE', KEYS[1], ttl)
return {effective < limit and 1 or 0, math.max(0, limit - effective - 1), start + window}
`)

var exceededScript = redis.NewScript(`
local now = tonumber(ARGV[1]); local window = tonumber(ARGV[2]); local limit = tonumber(ARGV[3])
local start = tonumber(redis.call('HGET', KEYS[1], 'start') or '0')
local current = tonumber(redis.call('HGET', KEYS[1], 'current') or '0')
local previous = tonumber(redis.call('HGET', KEYS[1], 'previous') or '0')
if start == 0 or now >= start + window then return {0, math.floor(now / window) * window + window} end
local effective = current + math.ceil(previous * (window - (now - start)) / window)
return {effective >= limit and 1 or 0, start + window}
`)

func safeKey(key string) string {
	hash := sha256.Sum256([]byte(key))
	return hex.EncodeToString(hash[:])
}

// AllowRateLimit atomically consumes a request in a shared sliding window.
func (c *Cache) AllowRateLimit(key string, limit int, window time.Duration, now time.Time) (bool, int, time.Time, error) {
	if c.client == nil {
		if c.fallback != nil {
			return c.fallback.AllowRateLimit(key, limit, window, now)
		}
		return false, 0, time.Time{}, fmt.Errorf("persistent rate-limit backend unavailable")
	}
	seconds := int64(window / time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	result, err := allowScript.Run(ctx, c.client, []string{c.prefix + "ratelimit:" + safeKey(key)}, now.Unix(), seconds, limit, seconds*2).Slice()
	if err != nil {
		c.markDegraded(err)
		if c.fallback != nil {
			return c.fallback.AllowRateLimit(key, limit, window, now)
		}
		return false, 0, time.Time{}, err
	}
	allowed := result[0].(int64) == 1
	remaining := int(result[1].(int64))
	reset := time.Unix(result[2].(int64), 0)
	if c.fallback != nil {
		persistentAllowed, persistentRemaining, persistentReset, persistErr := c.fallback.AllowRateLimit(key, limit, window, now)
		if persistErr != nil {
			return false, 0, time.Time{}, persistErr
		}
		allowed = allowed && persistentAllowed
		if persistentRemaining < remaining {
			remaining = persistentRemaining
		}
		if persistentReset.After(reset) {
			reset = persistentReset
		}
	}
	return allowed, remaining, reset, nil
}

// RateLimitExceeded checks a shared window without consuming a request.
func (c *Cache) RateLimitExceeded(key string, limit int, window time.Duration, now time.Time) (bool, time.Time, error) {
	if c.client == nil {
		if c.fallback != nil {
			return c.fallback.RateLimitExceeded(key, limit, window, now)
		}
		return false, time.Time{}, fmt.Errorf("persistent rate-limit backend unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	result, err := exceededScript.Run(ctx, c.client, []string{c.prefix + "ratelimit:" + safeKey(key)}, now.Unix(), int64(window/time.Second), limit).Slice()
	if err != nil {
		c.markDegraded(err)
		if c.fallback != nil {
			return c.fallback.RateLimitExceeded(key, limit, window, now)
		}
		return false, time.Time{}, err
	}
	exceeded := result[0].(int64) == 1
	reset := time.Unix(result[1].(int64), 0)
	if c.fallback != nil {
		persistentExceeded, persistentReset, persistErr := c.fallback.RateLimitExceeded(key, limit, window, now)
		if persistErr != nil {
			return false, time.Time{}, persistErr
		}
		if persistentExceeded && (!exceeded || persistentReset.After(reset)) {
			reset = persistentReset
		}
		exceeded = exceeded || persistentExceeded
	}
	return exceeded, reset, nil
}

// CleanupRateLimits delegates cleanup to the persistent fallback.
func (c *Cache) CleanupRateLimits(before time.Time) error {
	if c.fallback != nil {
		return c.fallback.CleanupRateLimits(before)
	}
	return nil
}

func (c *Cache) markDegraded(err error) {
	c.mu.Lock()
	c.degraded = true
	c.mu.Unlock()
	c.warnOnce.Do(func() {
		log.Printf("WARN external cache unavailable; rate limits use persistent database fallback: %v", err)
	})
}
