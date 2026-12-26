package config

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"
)

const configReloadInterval = 5 * time.Second

// ConfigChange describes one source reload. The config pointer is immutable
// and may be retained by a callback for request-scoped reads.
type ConfigChange struct {
	// Previous is the active snapshot before this reload.
	Previous *Config
	// Config contains the active snapshot with deferred changes preserved.
	Config *Config
	// Candidate contains the full reloaded file configuration, including changes
	// that require restart and have not been applied to Config.
	Candidate       *Config
	Changed         []string
	HotReload       []string
	GracefulReload  []string
	RestartRequired []string
	Unclassified    []string
	AssetsChanged   bool
	AssetRevision   string
	Rejected        []ConfigRejection
}

type sourceDigests struct {
	config [32]byte
	assets [32]byte
}

// ConfigManager polls file-backed configuration and assets. Callbacks own
// applying supported service changes; the manager never mutates live config.
type ConfigManager struct {
	paths          PathConfig
	mu             sync.Mutex
	current        atomic.Pointer[Config]
	snapshots      *FileSnapshots
	digests        sourceDigests
	overrides      map[string]interface{}
	pendingRestart []string
}

// NewConfigManager loads the initial file-backed configuration and snapshots.
func NewConfigManager(paths PathConfig) (*ConfigManager, error) {
	return NewConfigManagerWithOverrides(paths, nil, nil)
}

// NewConfigManagerFromConfig preserves values supplied by higher-priority
// runtime inputs such as CLI flags when subsequent file reloads are merged.
func NewConfigManagerFromConfig(paths PathConfig, initial *Config) (*ConfigManager, error) {
	return NewConfigManagerWithOverrides(paths, initial, nil)
}

// NewConfigManagerWithOverrides preserves explicit higher-priority values,
// including flags whose value initially matches the file.
func NewConfigManagerWithOverrides(paths PathConfig, initial *Config, runtimeOverrides map[string]interface{}) (*ConfigManager, error) {
	cfg, snapshots, err := LoadWithSnapshots(paths, nil)
	if err != nil {
		return nil, err
	}
	digests, err := digestConfigSources(cfg.Paths)
	if err != nil {
		return nil, err
	}
	manager := &ConfigManager{paths: cfg.Paths, snapshots: snapshots, digests: digests}
	if initial != nil {
		manager.overrides, err = configOverrideValues(cfg, initial)
		if err != nil {
			return nil, err
		}
		cfg = initial
		for key, value := range initial.RuntimeOverrides {
			if manager.overrides == nil {
				manager.overrides = make(map[string]interface{})
			}
			manager.overrides[key] = value
		}
	}
	if len(runtimeOverrides) > 0 && manager.overrides == nil {
		manager.overrides = make(map[string]interface{}, len(runtimeOverrides))
	}
	for key, value := range runtimeOverrides {
		manager.overrides[key] = value
	}
	if len(runtimeOverrides) > 0 {
		cfg, err = applyConfigOverrides(cfg, runtimeOverrides)
		if err != nil {
			return nil, err
		}
	}
	manager.current.Store(cfg)
	return manager, nil
}

// Current returns the current immutable config snapshot. Callers must not
// mutate it; retain the returned pointer for the duration of one operation.
func (m *ConfigManager) Current() *Config {
	if m == nil {
		return nil
	}
	return m.current.Load()
}

// Run checks configuration files and assets every five seconds until ctx ends.
func (m *ConfigManager) Run(ctx context.Context, onChange func(ConfigChange)) error {
	if m == nil {
		return fmt.Errorf("config manager is required")
	}
	if ctx == nil {
		return fmt.Errorf("config manager context is required")
	}
	ticker := time.NewTicker(configReloadInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			change, changed, err := m.Reload()
			if err != nil {
				log.Printf("WARNING: configuration reload failed: %v", err)
				continue
			}
			if changed && onChange != nil {
				onChange(change)
			}
		}
	}
}

// Reload merges all current sources, retaining last-good YAML for malformed
// files. It returns false when neither config nor assets changed.
func (m *ConfigManager) Reload() (ConfigChange, bool, error) {
	if m == nil {
		return ConfigChange{}, false, fmt.Errorf("config manager is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	observed, err := digestConfigSources(m.paths)
	if err != nil {
		return ConfigChange{}, false, err
	}
	if observed == m.digests {
		return ConfigChange{}, false, nil
	}
	previous := m.current.Load()
	var next *Config
	var snapshots *FileSnapshots
	var afterLoad sourceDigests
	for attempt := 0; attempt < 2; attempt++ {
		next, snapshots, err = LoadWithSnapshots(m.paths, m.snapshots)
		if err != nil {
			return ConfigChange{}, false, err
		}
		if len(m.overrides) > 0 {
			next, err = applyConfigOverrides(next, m.overrides)
			if err != nil {
				return ConfigChange{}, false, fmt.Errorf("apply configuration overrides: %w", err)
			}
		}
		afterLoad, err = digestConfigSources(m.paths)
		if err != nil {
			return ConfigChange{}, false, err
		}
		if afterLoad == observed {
			break
		}
		if attempt == 1 {
			return ConfigChange{}, false, fmt.Errorf("configuration sources changed while reloading")
		}
		observed = afterLoad
	}
	changed := compareConfigSnapshots(previous, next)
	change := ConfigChange{
		Previous:      previous,
		Candidate:     next,
		Changed:       changed,
		AssetsChanged: observed.assets != m.digests.assets,
		Rejected:      snapshots.rejected,
	}
	if change.AssetsChanged {
		change.AssetRevision = assetRevision(observed.assets)
	}
	for _, key := range changed {
		changeClass := configChangeClass(key)
		switch changeClass {
		case "hot":
			change.HotReload = append(change.HotReload, key)
		case "graceful":
			change.GracefulReload = append(change.GracefulReload, key)
		case "restart":
			change.RestartRequired = append(change.RestartRequired, key)
		default:
			change.Unclassified = append(change.Unclassified, key)
		}
	}
	if len(change.RestartRequired) > 0 {
		m.pendingRestart = unionSorted(m.pendingRestart, change.RestartRequired)
		log.Printf("Restart required for configuration settings: %s", strings.Join(change.RestartRequired, ", "))
	}
	effective, err := configWithoutDeferredChanges(previous, next, append(change.RestartRequired, change.Unclassified...))
	if err != nil {
		return ConfigChange{}, false, fmt.Errorf("preserve deferred configuration values: %w", err)
	}
	change.Config = effective
	if len(change.HotReload) > 0 || len(change.GracefulReload) > 0 || change.AssetsChanged {
		m.current.Store(effective)
	}
	m.snapshots = snapshots
	m.digests = afterLoad
	return change, true, nil
}

// AssetRevision returns the current content revision for watched branding assets.
func (m *ConfigManager) AssetRevision() string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return assetRevision(m.digests.assets)
}

func assetRevision(digest [32]byte) string {
	return fmt.Sprintf("%x", digest[:8])
}

// PendingRestart reports whether any changed setting requires process restart.
func (m *ConfigManager) PendingRestart() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.pendingRestart) > 0
}

// RestartSettings returns a copy of all settings awaiting process restart.
func (m *ConfigManager) RestartSettings() []string {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.pendingRestart...)
}

// ClearPendingRestart clears restart-required settings after a restart.
func (m *ConfigManager) ClearPendingRestart() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pendingRestart = nil
}

func compareConfigSnapshots(previous, next *Config) []string {
	if previous == nil || next == nil {
		return nil
	}
	oldValues, oldErr := configMap(previous)
	newValues, newErr := configMap(next)
	if oldErr != nil || newErr != nil {
		return nil
	}
	oldLeaves := flattenConfig(oldValues)
	newLeaves := flattenConfig(newValues)
	all := make(map[string]struct{}, len(oldLeaves)+len(newLeaves))
	for key := range oldLeaves {
		all[key] = struct{}{}
	}
	for key := range newLeaves {
		all[key] = struct{}{}
	}
	changed := make([]string, 0)
	for key := range all {
		oldValue, oldOK := oldLeaves[key]
		newValue, newOK := newLeaves[key]
		if oldOK != newOK || !reflect.DeepEqual(oldValue, newValue) {
			changed = append(changed, key)
		}
	}
	sort.Strings(changed)
	return changed
}

func configWithoutDeferredChanges(previous, next *Config, deferred []string) (*Config, error) {
	if len(deferred) == 0 {
		return next, nil
	}
	previousValues, err := configMap(previous)
	if err != nil {
		return nil, err
	}
	nextValues, err := configMap(next)
	if err != nil {
		return nil, err
	}
	for _, key := range deferred {
		if value, exists := getConfigPath(previousValues, key); exists {
			setConfigPath(nextValues, key, value)
		} else {
			deleteConfigPath(nextValues, key)
		}
	}
	pruneEmptyConfigMaps(nextValues)
	data, err := yaml.Marshal(nextValues)
	if err != nil {
		return nil, err
	}
	effective := defaultConfig(next.Paths)
	if err := yaml.Unmarshal(data, effective); err != nil {
		return nil, err
	}
	effective.Server.Database = effective.Database
	effective.Paths = next.Paths
	effective.Build = next.Build
	effective.Sources = next.Sources
	effective.LegacyAppSecrets = next.LegacyAppSecrets
	effective.RuntimeOverrides = next.RuntimeOverrides
	return effective, nil
}

func configOverrideValues(base, desired *Config) (map[string]interface{}, error) {
	baseValues, err := configMap(base)
	if err != nil {
		return nil, err
	}
	desiredValues, err := configMap(desired)
	if err != nil {
		return nil, err
	}
	baseLeaves := flattenConfig(baseValues)
	desiredLeaves := flattenConfig(desiredValues)
	overrides := make(map[string]interface{})
	for key, value := range desiredLeaves {
		if baseValue, exists := baseLeaves[key]; !exists || !reflect.DeepEqual(value, baseValue) {
			overrides[key] = value
		}
	}
	return overrides, nil
}

func applyConfigOverrides(cfg *Config, overrides map[string]interface{}) (*Config, error) {
	values, err := configMap(cfg)
	if err != nil {
		return nil, err
	}
	for key, value := range overrides {
		if hasConfigPath(values, key) {
			setConfigPath(values, key, value)
		}
	}
	data, err := yaml.Marshal(values)
	if err != nil {
		return nil, err
	}
	result := defaultConfig(cfg.Paths)
	if err := yaml.Unmarshal(data, result); err != nil {
		return nil, err
	}
	result.Server.Database = result.Database
	result.Paths = cfg.Paths
	result.Build = cfg.Build
	result.Sources = make(map[string]string, len(cfg.Sources))
	for key, value := range cfg.Sources {
		result.Sources[key] = value
	}
	result.LegacyAppSecrets = cfg.LegacyAppSecrets
	result.RuntimeOverrides = make(map[string]interface{}, len(cfg.RuntimeOverrides))
	for key, value := range cfg.RuntimeOverrides {
		result.RuntimeOverrides[key] = value
	}
	for key := range overrides {
		result.Sources[key] = "runtime override"
	}
	for key, value := range overrides {
		result.RuntimeOverrides[key] = value
	}
	return result, nil
}

func flattenConfig(values map[string]interface{}) map[string]interface{} {
	flat := make(map[string]interface{})
	var walk func(map[string]interface{}, string)
	walk = func(current map[string]interface{}, prefix string) {
		for key, value := range current {
			path := key
			if prefix != "" {
				path = prefix + "." + key
			}
			if nested, ok := value.(map[string]interface{}); ok {
				walk(nested, path)
				continue
			}
			flat[path] = value
		}
	}
	walk(values, "")
	return flat
}

func configChangeClass(key string) string {
	if key == "server.port" || key == "server.address" || key == "server.daemonize" || key == "server.pid" || key == "server.mode" || key == "healthz.root.enabled" || strings.HasPrefix(key, "db.") || strings.HasPrefix(key, "ssl.") && !strings.HasPrefix(key, "ssl.letsencrypt.") {
		return "restart"
	}
	if key == "config.dir" || key == "data.dir" || key == "cache.dir" || key == "log.dir" || key == "backup.dir" || key == "log.audit.group" || key == "log.audit.file" {
		return "restart"
	}
	if strings.HasPrefix(key, "tor.") || strings.HasPrefix(key, "i2p.") || key == "limit.max_active_requests" || key == "limit.max_body_size" || key == "limit.read_timeout" || key == "limit.write_timeout" || key == "limit.idle_timeout" {
		return "graceful"
	}
	if key == "server.baseurl" || key == "log.level" || strings.HasPrefix(key, "ssl.letsencrypt.") {
		return "hot"
	}
	for _, prefix := range []string{"limit.", "web.cors", "web.csrf.", "security.", "branding.", "contact.", "seo.", "i18n.", "notify.", "proxy.", "web."} {
		if strings.HasPrefix(key, prefix) {
			return "hot"
		}
	}
	if strings.HasPrefix(key, "log.") {
		return "graceful"
	}
	return "unclassified"
}

func unionSorted(left, right []string) []string {
	set := make(map[string]struct{}, len(left)+len(right))
	for _, item := range left {
		set[item] = struct{}{}
	}
	for _, item := range right {
		set[item] = struct{}{}
	}
	result := make([]string, 0, len(set))
	for item := range set {
		result = append(result, item)
	}
	sort.Strings(result)
	return result
}

func digestConfigSources(paths PathConfig) (sourceDigests, error) {
	configFiles := []string{filepath.Join(paths.ConfigDir, "server.yml"), filepath.Join(paths.ConfigDir, "secrets.yml")}
	areaDir := ConfigAreaDir(paths.ConfigDir)
	entries, err := os.ReadDir(areaDir)
	if err != nil && !os.IsNotExist(err) {
		return sourceDigests{}, err
	}
	var areaRoot string
	if err == nil {
		areaRoot, err = filepath.EvalSymlinks(areaDir)
		if err != nil {
			return sourceDigests{}, err
		}
		areaRoot, err = filepath.Abs(areaRoot)
		if err != nil {
			return sourceDigests{}, err
		}
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, ".orig") || strings.HasSuffix(name, "~") {
			continue
		}
		ext := strings.ToLower(filepath.Ext(name))
		if ext == ".yaml" || ext == ".yml" {
			path := filepath.Join(areaDir, name)
			resolved, resolveErr := filepath.EvalSymlinks(path)
			if resolveErr != nil {
				continue
			}
			resolved, resolveErr = filepath.Abs(resolved)
			if resolveErr != nil || (resolved != areaRoot && !strings.HasPrefix(resolved, areaRoot+string(os.PathSeparator))) {
				continue
			}
			info, statErr := os.Stat(resolved)
			if statErr != nil || !info.Mode().IsRegular() {
				continue
			}
			configFiles = append(configFiles, resolved)
		}
	}
	assets := []string{}
	assetDir := filepath.Join(paths.DataDir, "assets")
	err = filepath.WalkDir(assetDir, func(path string, entry fs.DirEntry, walkErr error) error {
		if os.IsNotExist(walkErr) {
			return nil
		}
		if walkErr != nil {
			return walkErr
		}
		if entry.Type().IsRegular() {
			assets = append(assets, path)
		}
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		return sourceDigests{}, err
	}
	configDigest, err := digestFiles(configFiles)
	if err != nil {
		return sourceDigests{}, err
	}
	assetDigest, err := digestFiles(assets)
	if err != nil {
		return sourceDigests{}, err
	}
	return sourceDigests{config: configDigest, assets: assetDigest}, nil
}

func digestFiles(paths []string) ([32]byte, error) {
	sort.Strings(paths)
	hash := sha256.New()
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return [32]byte{}, err
		}
		_, _ = fmt.Fprintf(hash, "%s\x00", path)
		_, _ = hash.Write(data)
		_, _ = hash.Write([]byte{0})
	}
	var digest [32]byte
	copy(digest[:], hash.Sum(nil))
	return digest, nil
}
