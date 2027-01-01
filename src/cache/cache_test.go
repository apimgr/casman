package cache

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/casman/src/config"
)

type fakeRateStore struct {
	allowed bool
	used    int
	err     error
}

type countingRateStore struct {
	mu      sync.Mutex
	count   int
	limit   int
	window  time.Duration
	started time.Time
}

func (f *countingRateStore) AllowRateLimit(_ string, limit int, window time.Duration, now time.Time) (bool, int, time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.started.IsZero() || now.Sub(f.started) >= window {
		f.started, f.count = now, 0
	}
	f.limit, f.window = limit, window
	f.count++
	return f.count <= limit, max(0, limit-f.count), f.started.Add(window), nil
}

func (f *countingRateStore) RateLimitExceeded(_ string, limit int, window time.Duration, now time.Time) (bool, time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.started.IsZero() || now.Sub(f.started) >= window {
		return false, now.Add(window), nil
	}
	return f.count >= limit, f.started.Add(window), nil
}
func (f *countingRateStore) CleanupRateLimits(time.Time) error { return nil }

func (f *fakeRateStore) AllowRateLimit(string, int, time.Duration, time.Time) (bool, int, time.Time, error) {
	return f.allowed, f.used, time.Now().Add(time.Minute), f.err
}

func (f *fakeRateStore) RateLimitExceeded(string, int, time.Duration, time.Time) (bool, time.Time, error) {
	return false, time.Time{}, f.err
}
func (f *fakeRateStore) CleanupRateLimits(time.Time) error { return f.err }

func TestMemoryCacheStoresValuesWithTTL(t *testing.T) {
	c, err := New(config.CacheConfig{Type: "memory", Prefix: "test:", TTL: "1h", Timeout: "5s"}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var events []string
	c.SetObserver(func(event string, _ int, _ int64) { events = append(events, event) })
	if err := c.Set(context.Background(), "key", "value"); err != nil {
		t.Fatal(err)
	}
	got, ok, err := c.Get(context.Background(), "key")
	if err != nil || !ok || got != "value" {
		t.Fatalf("Get() = (%q, %v, %v)", got, ok, err)
	}
	if err := c.Delete(context.Background(), "key"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := c.Get(context.Background(), "key"); ok {
		t.Fatal("deleted value remains")
	}
	if len(events) < 4 || events[1] != "size" || events[2] != "hit" || events[3] != "size" {
		t.Fatalf("cache observer events = %v", events)
	}
}

func TestMemoryCacheClearRemovesApplicationKeys(t *testing.T) {
	c, err := New(config.CacheConfig{Type: "memory", Prefix: "test:", TTL: "1h", Timeout: "5s"}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Set(context.Background(), "key", "value"); err != nil {
		t.Fatal(err)
	}
	if err := c.Clear(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := c.Get(context.Background(), "key"); err != nil || ok {
		t.Fatalf("Get after Clear() = (found %t, err %v)", ok, err)
	}
}

func TestInvalidRemoteCacheTLSKeepsInProcessCacheAvailable(t *testing.T) {
	c, err := New(config.CacheConfig{
		Type: "redis", Prefix: "test:", TTL: "1h", Timeout: "5s", TLSInvalid: true,
	}, t.TempDir(), &fakeRateStore{allowed: true})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if err := c.Set(context.Background(), "key", "value"); err != nil {
		t.Fatalf("local cache Set() error = %v", err)
	}
	if err := c.Ping(context.Background()); err == nil || !c.CounterFallback() {
		t.Fatalf("invalid TLS status = ping error %v, counter fallback %t", err, c.CounterFallback())
	}
	allowed, _, _, err := c.AllowRateLimit("visitor", 1, time.Minute, time.Now())
	if err != nil || !allowed {
		t.Fatalf("rate limit fallback = allowed %t, err %v", allowed, err)
	}
}

func TestDebugLoggerReportsCacheHitsMissesAndExpiration(t *testing.T) {
	c, err := New(config.CacheConfig{Type: "memory", Prefix: "test:", TTL: "1ms", Timeout: "5s"}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	type event struct {
		operation string
		key       string
		hit       bool
		failed    bool
	}
	var events []event
	c.SetDebugLogger(func(operation, key string, hit bool, _ time.Duration, failed bool) {
		events = append(events, event{operation: operation, key: key, hit: hit, failed: failed})
	})
	ctx := context.Background()
	if _, hit, err := c.Get(ctx, "missing"); err != nil || hit {
		t.Fatalf("missing Get() = (hit %t, err %v)", hit, err)
	}
	if err := c.Set(ctx, "short-lived", "value"); err != nil {
		t.Fatal(err)
	}
	if _, hit, err := c.Get(ctx, "short-lived"); err != nil || !hit {
		t.Fatalf("initial Get() = (hit %t, err %v)", hit, err)
	}
	time.Sleep(5 * time.Millisecond)
	if _, hit, err := c.Get(ctx, "short-lived"); err != nil || hit {
		t.Fatalf("expired Get() = (hit %t, err %v)", hit, err)
	}
	if len(events) != 5 {
		t.Fatalf("debug events = %#v, want get, set, get, get, eviction", events)
	}
	if events[0].operation != "get" || events[0].hit || events[1].operation != "set" || events[2].operation != "get" || !events[2].hit || events[3].operation != "eviction" || events[4].operation != "get" {
		t.Fatalf("debug events have unexpected order or hit values: %#v", events)
	}
	for _, current := range events {
		if current.failed {
			t.Errorf("successful cache operation marked failed: %#v", current)
		}
	}
}

func TestDisabledCacheIsNoop(t *testing.T) {
	c, err := New(config.CacheConfig{Type: "none", TTL: "1h", Timeout: "5s"}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Set(context.Background(), "key", "value"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := c.Get(context.Background(), "key"); err != nil || ok {
		t.Fatalf("Get() = (_, %v, %v), want miss", ok, err)
	}
}

func TestRedisAndValkeyURLParsing(t *testing.T) {
	for _, tc := range []struct {
		url    string
		want   string
		secure bool
	}{
		{"redis://user:pass@example.test:6380/2", "example.test:6380", false},
		{"valkey://example.test:6379/1", "example.test:6379", false},
		{"valkeys://example.test:6380/0", "example.test:6380", true},
	} {
		opts, err := redisOptions(config.CacheConfig{URL: tc.url, PoolSize: 8, MinIdle: 2, Timeout: "5s"}, t.TempDir())
		if err != nil {
			t.Fatalf("redisOptions(%s): %v", tc.url, err)
		}
		if opts.Addr != tc.want || (opts.TLSConfig != nil) != tc.secure {
			t.Fatalf("redisOptions(%s) = addr %q TLS %v", tc.url, opts.Addr, opts.TLSConfig != nil)
		}
	}
}

func TestRedisOptionsUseUnixSocketForURLAndHost(t *testing.T) {
	for _, test := range []struct {
		cfg      config.CacheConfig
		wantDB   int
		wantPass string
	}{
		{cfg: config.CacheConfig{Type: "valkey", URL: "unix:///run/valkey/valkey.sock?db=2", PoolSize: 8, MinIdle: 2, Timeout: "5s"}, wantDB: 2},
		{cfg: config.CacheConfig{Type: "valkey", URL: "unix://:cache-password@/run/valkey/valkey.sock?db=4", PoolSize: 8, MinIdle: 2, Timeout: "5s"}, wantDB: 4, wantPass: "cache-password"},
		{cfg: config.CacheConfig{Type: "valkey", Host: "unix:///run/valkey/valkey.sock", Port: 6380, Username: "cache-user", Password: "cache-password", DB: 2, PoolSize: 8, MinIdle: 2, Timeout: "5s"}, wantDB: 2, wantPass: "cache-password"},
	} {
		opts, err := redisOptions(test.cfg, t.TempDir())
		if err != nil {
			t.Fatalf("redisOptions(%+v): %v", test.cfg, err)
		}
		if opts.Network != "unix" || opts.Addr != "/run/valkey/valkey.sock" {
			t.Fatalf("redisOptions(%+v) = network %q, addr %q; want unix socket", test.cfg, opts.Network, opts.Addr)
		}
		if opts.DB != test.wantDB || opts.Password != test.wantPass {
			t.Fatalf("Unix socket options = db %d password %q; want db %d password %q", opts.DB, opts.Password, test.wantDB, test.wantPass)
		}
		if test.cfg.URL == "" && opts.Username != test.cfg.Username {
			t.Fatalf("separate Unix socket username = %q, want %q", opts.Username, test.cfg.Username)
		}
	}
}

func TestRedisRateLimitFallsBackToPersistentStore(t *testing.T) {
	fallback := &fakeRateStore{allowed: true, used: 3}
	c, err := New(config.CacheConfig{Type: "redis", URL: "redis://127.0.0.1:1", Prefix: "test:", TTL: "1h", Timeout: "100ms"}, t.TempDir(), fallback)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	allowed, remaining, reset, err := c.AllowRateLimit("safe-key", 10, time.Minute, time.Now())
	if err != nil || !allowed || remaining != 3 || reset.IsZero() || !c.Degraded() || !c.CounterFallback() {
		t.Fatalf("AllowRateLimit() = (%v, %d, %v, %v), degraded=%v fallback=%v", allowed, remaining, reset, err, c.Degraded(), c.CounterFallback())
	}
}

func TestRedisRateLimitFallbackPropagatesStoreError(t *testing.T) {
	fallback := &fakeRateStore{err: errors.New("database unavailable")}
	c, err := New(config.CacheConfig{Type: "redis", URL: "redis://127.0.0.1:1", Prefix: "test:", TTL: "1h", Timeout: "100ms"}, t.TempDir(), fallback)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, _, _, err := c.AllowRateLimit("safe-key", 10, time.Minute, time.Now()); err == nil {
		t.Fatal("expected persistent store error")
	}
}

func TestRedisRateLimitSharedWindowAndPersistentMirror(t *testing.T) {
	endpoint := os.Getenv("CASMAN_TEST_REDIS_URL")
	if endpoint == "" {
		t.Skip("CASMAN_TEST_REDIS_URL is not configured")
	}
	fallback := &countingRateStore{}
	cfg := config.CacheConfig{Type: "redis", URL: endpoint, Prefix: "casman-test:", TTL: "1h", Timeout: "2s"}
	first, err := New(cfg, t.TempDir(), fallback)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Close() }()
	key := "integration:" + time.Now().UTC().Format("20060102150405.000000000")
	for i := 0; i < 2; i++ {
		allowed, _, _, err := first.AllowRateLimit(key, 2, time.Minute, time.Now())
		if err != nil || !allowed {
			t.Fatalf("request %d: allowed=%v err=%v", i+1, allowed, err)
		}
	}
	second, err := New(cfg, t.TempDir(), fallback)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	allowed, _, _, err := second.AllowRateLimit(key, 2, time.Minute, time.Now())
	if err != nil || allowed {
		t.Fatalf("third shared request: allowed=%v err=%v, want rate limited", allowed, err)
	}
	exceeded, _, err := second.RateLimitExceeded(key, 2, time.Minute, time.Now())
	if err != nil || !exceeded {
		t.Fatalf("RateLimitExceeded() = %v, %v; want true", exceeded, err)
	}
	if err := first.client.FlushDB(context.Background()).Err(); err != nil {
		t.Fatal(err)
	}
	third, err := New(cfg, t.TempDir(), fallback)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = third.Close() }()
	allowed, _, _, err = third.AllowRateLimit(key, 2, time.Minute, time.Now())
	if err != nil || allowed {
		t.Fatalf("request after cache data loss: allowed=%v err=%v, want persistent mirror to deny", allowed, err)
	}
	fallback.mu.Lock()
	defer fallback.mu.Unlock()
	if fallback.count != 4 {
		t.Fatalf("persistent mirror consumed %d requests, want 4", fallback.count)
	}
}
