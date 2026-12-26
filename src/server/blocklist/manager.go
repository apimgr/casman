package blocklist

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/casman/src/common/urlutil"
)

const (
	FireholID          = "firehol_level1"
	FireholURL         = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
	MaxTransferBytes   = 64 << 20
	MaxExpandedBytes   = 256 << 20
	MaxSourceAge       = 72 * time.Hour
	UpdateInterval     = time.Hour
	SourceFetchTimeout = 5 * time.Minute
)

type Source struct {
	ID      string
	Type    SourceType
	URL     string
	Format  Format
	Enabled bool
}

type Config struct {
	Directory  string
	Enabled    bool
	AutoUpdate bool
	Sources    []Source
	Trusted    []netip.Prefix
	HTTPClient *http.Client
}

type sourceState struct {
	source      Source
	lastUpdated time.Time
	lastAttempt time.Time
	lastError   string
	goneWarnDay string
	entries     Entries
	loaded      bool
}

type fetchFunc func(context.Context, string) ([]byte, error)

type Manager struct {
	mu      sync.RWMutex
	update  sync.Mutex
	config  Config
	sources map[string]*sourceState
	fetch   fetchFunc
	clock   func() time.Time
}

func NewManager(cfg Config) *Manager {
	if cfg.Directory == "" {
		cfg.Directory = filepath.Join("security", "blocklists")
	}
	sources := []Source{{ID: FireholID, Type: SourceIP, URL: FireholURL, Format: FormatPlain, Enabled: true}}
	for _, source := range cfg.Sources {
		if source.ID == "" || source.ID == FireholID || !source.Enabled {
			continue
		}
		if source.Format == "" {
			source.Format = FormatAuto
		}
		sources = append(sources, source)
	}
	states := make(map[string]*sourceState, len(sources))
	for _, source := range sources {
		states[source.ID] = &sourceState{source: source}
	}
	manager := &Manager{config: cfg, sources: states, clock: time.Now}
	manager.fetch = func(ctx context.Context, rawURL string) ([]byte, error) {
		active := manager.configuration()
		if active.HTTPClient != nil {
			return urlutil.FetchRemoteFileWithClient(ctx, rawURL, MaxTransferBytes, MaxExpandedBytes, SourceFetchTimeout, active.HTTPClient)
		}
		return urlutil.FetchRemoteFile(ctx, rawURL, MaxTransferBytes, MaxExpandedBytes, SourceFetchTimeout)
	}
	return manager
}

func (m *Manager) Reconfigure(cfg Config) error {
	if m == nil {
		return nil
	}
	if cfg.Directory == "" {
		cfg.Directory = filepath.Join("security", "blocklists")
	}
	next := map[string]*sourceState{}
	if cfg.Enabled {
		configured := []Source{{ID: FireholID, Type: SourceIP, URL: FireholURL, Format: FormatPlain, Enabled: true}}
		for _, source := range cfg.Sources {
			if source.ID == "" || source.ID == FireholID || !source.Enabled {
				continue
			}
			if source.Format == "" {
				source.Format = FormatAuto
			}
			configured = append(configured, source)
		}
		m.mu.RLock()
		for _, source := range configured {
			state := &sourceState{source: source}
			if previous := m.sources[source.ID]; previous != nil && previous.source == source && m.config.Directory == cfg.Directory {
				state = previous
			}
			next[source.ID] = state
		}
		m.mu.RUnlock()
	}
	m.update.Lock()
	m.mu.Lock()
	m.config = cfg
	m.sources = next
	m.mu.Unlock()
	m.update.Unlock()
	return m.Initialize(context.Background())
}

func (m *Manager) Initialize(ctx context.Context) error {
	if m == nil || !m.enabled() {
		return nil
	}
	config := m.configuration()
	if err := os.MkdirAll(config.Directory, 0o750); err != nil {
		return fmt.Errorf("create blocklist directory: %w", err)
	}
	m.update.Lock()
	m.loadSources()
	m.update.Unlock()
	force := make([]string, 0)
	stale := make([]string, 0)
	now := m.clock().UTC()
	m.mu.Lock()
	for id, state := range m.sources {
		if !state.loaded {
			force = append(force, id)
		} else if config.AutoUpdate && now.Sub(state.lastUpdated) > MaxSourceAge {
			stale = append(stale, id)
		}
	}
	m.mu.Unlock()
	if len(force) > 0 {
		if err := m.updateSources(ctx, force, true); err != nil {
			log.Printf("WARNING: initial blocklist update degraded: %v", err)
		}
	}
	if len(stale) > 0 {
		if err := m.updateSources(ctx, stale, false); err != nil {
			log.Printf("WARNING: stale blocklist update degraded: %v", err)
		}
	}
	return nil
}

func (m *Manager) Update(ctx context.Context, force bool) error {
	if m == nil || !m.enabled() {
		return nil
	}
	return m.updateSources(ctx, nil, force)
}

func (m *Manager) updateSources(ctx context.Context, selected []string, force bool) error {
	if ctx == nil {
		return errors.New("blocklist update requires a context")
	}
	m.update.Lock()
	defer m.update.Unlock()
	selectedSet := make(map[string]struct{}, len(selected))
	for _, id := range selected {
		selectedSet[id] = struct{}{}
	}
	m.mu.RLock()
	ids := make([]string, 0, len(m.sources))
	for id := range m.sources {
		if len(selectedSet) == 0 {
			ids = append(ids, id)
		} else if _, ok := selectedSet[id]; ok {
			ids = append(ids, id)
		}
	}
	m.mu.RUnlock()
	sort.Strings(ids)
	var failures []error
	for _, id := range ids {
		if err := m.updateOne(ctx, id, force); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", id, err))
		}
	}
	return errors.Join(failures...)
}

func (m *Manager) updateOne(ctx context.Context, id string, force bool) error {
	now := m.clock().UTC()
	m.mu.Lock()
	state, exists := m.sources[id]
	if !exists {
		m.mu.Unlock()
		return fmt.Errorf("unknown source")
	}
	if !force && !state.lastAttempt.IsZero() && now.Sub(state.lastAttempt) < UpdateInterval {
		m.mu.Unlock()
		return nil
	}
	state.lastAttempt = now
	source := state.source
	m.mu.Unlock()
	data, err := m.fetch(ctx, source.URL)
	if err != nil {
		reason := "download_failed"
		var statusErr *urlutil.HTTPStatusError
		if errors.As(err, &statusErr) {
			reason = fmt.Sprintf("http_%d", statusErr.StatusCode)
			if statusErr.StatusCode == http.StatusNotFound || statusErr.StatusCode == http.StatusGone {
				m.markSourceGone(id, statusErr.StatusCode, source.URL, now)
				return err
			}
		}
		if strings.Contains(err.Error(), "exceeds transfer limit") || strings.Contains(err.Error(), "exceeds expanded limit") {
			reason = "too_large"
		}
		m.markFailure(id, reason)
		return err
	}
	entries, err := Parse(data, source.Type, source.Format, m.config.Trusted)
	if err != nil {
		m.markFailure(id, "invalid_data")
		return err
	}
	path := m.dataPath(id)
	previous, previousErr := os.ReadFile(path)
	if previousErr != nil && !os.IsNotExist(previousErr) {
		m.markFailure(id, "read_failed")
		return fmt.Errorf("read previous source file: %w", previousErr)
	}
	if err := writeAtomic(path, data, 0o644); err != nil {
		m.markFailure(id, "write_failed")
		return fmt.Errorf("replace source file: %w", err)
	}
	stamp := now.Format(time.RFC3339)
	if err := writeAtomic(m.markerPath(id), []byte(stamp+"\n"), 0o644); err != nil {
		if previousErr == nil {
			if restoreErr := writeAtomic(path, previous, 0o644); restoreErr != nil {
				log.Printf("ERROR: blocklist source rollback failed source=%s: %v", id, restoreErr)
			}
		} else if removeErr := os.Remove(path); removeErr != nil && !os.IsNotExist(removeErr) {
			log.Printf("ERROR: new blocklist source cleanup failed source=%s: %v", id, removeErr)
		}
		m.markFailure(id, "marker_failed")
		return fmt.Errorf("write freshness marker: %w", err)
	}
	m.mu.Lock()
	state = m.sources[id]
	state.entries = entries
	state.loaded = true
	state.lastUpdated = now
	state.lastError = ""
	m.mu.Unlock()
	log.Printf("INFO: blocklist updated source=%s rules=%d skipped=%d", id, len(entries.IPs)+len(entries.Domains), entries.Skipped)
	return nil
}

func (m *Manager) markSourceGone(id string, statusCode int, sourceURL string, now time.Time) {
	day := now.UTC().Format("2006-01-02")
	m.mu.Lock()
	state := m.sources[id]
	shouldLog := state != nil && state.goneWarnDay != day
	if state != nil {
		state.lastError = fmt.Sprintf("http_%d", statusCode)
		if shouldLog {
			state.goneWarnDay = day
		}
	}
	m.mu.Unlock()
	if shouldLog {
		log.Printf("WARN: Data source %s is gone: HTTP %d for %s", id, statusCode, sourceURL)
	}
}

func (m *Manager) loadSources() {
	m.mu.RLock()
	ids := make([]string, 0, len(m.sources))
	for id := range m.sources {
		ids = append(ids, id)
	}
	m.mu.RUnlock()
	for _, id := range ids {
		data, err := os.ReadFile(m.dataPath(id))
		if err != nil {
			continue
		}
		m.mu.RLock()
		source := m.sources[id].source
		m.mu.RUnlock()
		entries, parseErr := Parse(data, source.Type, source.Format, m.config.Trusted)
		if parseErr != nil {
			m.markFailure(id, "invalid_cached_data")
			continue
		}
		marker, markerErr := os.ReadFile(m.markerPath(id))
		if markerErr != nil {
			m.markFailure(id, "missing_freshness_marker")
			continue
		}
		updated, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(string(marker)))
		if parseErr != nil || updated.After(m.clock().UTC().Add(time.Minute)) {
			m.markFailure(id, "invalid_freshness_marker")
			continue
		}
		m.mu.Lock()
		state := m.sources[id]
		state.entries = entries
		state.loaded = true
		state.lastUpdated = updated.UTC()
		state.lastError = ""
		m.mu.Unlock()
	}
}

func (m *Manager) markFailure(id, reason string) {
	m.mu.Lock()
	if state := m.sources[id]; state != nil {
		state.lastError = reason
	}
	m.mu.Unlock()
}

func (m *Manager) HealthStatus() map[string]string {
	result := make(map[string]string)
	if m == nil || !m.enabled() {
		return result
	}
	now := m.clock().UTC()
	m.mu.RLock()
	defer m.mu.RUnlock()
	for id, state := range m.sources {
		status := "ok"
		if !state.loaded || state.lastError != "" || state.lastUpdated.IsZero() || now.Sub(state.lastUpdated) > MaxSourceAge {
			status = "degraded"
		}
		result["blocklist_"+id] = status
	}
	return result
}

func (m *Manager) MatchIP(ip netip.Addr) (string, bool) {
	if m == nil || !ip.IsValid() {
		return "", false
	}
	ip = ip.Unmap()
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.config.Enabled {
		return "", false
	}
	for id, state := range m.sources {
		for _, prefix := range state.entries.IPs {
			if prefix.Contains(ip) {
				return id, true
			}
		}
	}
	return "", false
}

func (m *Manager) MatchDomain(domain string) (string, bool) {
	if m == nil {
		return "", false
	}
	normalized, err := normalizeRequestDomain(domain)
	if err != nil {
		return "", false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.config.Enabled {
		return "", false
	}
	for id, state := range m.sources {
		for _, rule := range state.entries.Domains {
			if rule == normalized || strings.HasPrefix(rule, "*.") && strings.HasSuffix(normalized, rule[1:]) && normalized != rule[2:] {
				return id, true
			}
		}
	}
	return "", false
}

func (m *Manager) enabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config.Enabled
}

func (m *Manager) configuration() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config
}

func (m *Manager) dataPath(id string) string { return filepath.Join(m.config.Directory, id+".txt") }
func (m *Manager) markerPath(id string) string {
	return filepath.Join(m.config.Directory, id+".last_updated")
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".blocklist-*.tmp")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() { _ = os.Remove(temporary) }()
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return replaceBlocklistFile(temporary, path)
}
