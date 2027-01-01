package config

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/apimgr/casman/src/common/specversion"
	"gopkg.in/yaml.v3"
)

const AppReset = true
const AppResetCutoff = specversion.ResetCutoff
const AppResetFloor = ""

var SpecVersion = firstRunSpecVersion()

func firstRunSpecVersion() string {
	version := specversion.CASMAN_SPEC_VERSION
	if AppReset {
		cutoff := AppResetCutoff
		if cutoff <= time.Now().UTC().Format("200601021504") && cutoff > version {
			version = cutoff
		}
	}
	if AppResetFloor > version {
		version = AppResetFloor
	}
	return version
}

// TemplateResetState contains the read-only view and connection values needed
// to decide and repeat an interrupted template reset.
type TemplateResetState struct {
	Config             *Config
	ServerConnections  map[string]interface{}
	SecretConnections  map[string]interface{}
	NodeVersion        string
	NodeVersionPresent bool
}

// LoadForTemplateReset reads only current configuration files and does not
// create, rewrite, secure, or default any file on disk.
func LoadForTemplateReset(overrides PathConfig) (*TemplateResetState, error) {
	paths := resolvePaths(overrides)
	defaults := defaultConfig(paths)
	values, err := configMap(defaults)
	if err != nil {
		return nil, err
	}
	serverValues := make(map[string]interface{})
	sources := make(map[string]string)
	serverPath := filepath.Join(paths.ConfigDir, "server.yml")
	serverValues = mergeResetFile(serverPath, serverValues, sources)
	mergeConfigMaps(values, serverValues)
	areaDir := ConfigAreaDir(paths.ConfigDir)
	entries, err := os.ReadDir(areaDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read config drop-ins: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || (filepath.Ext(entry.Name()) != ".yml" && filepath.Ext(entry.Name()) != ".yaml") {
			continue
		}
		path := filepath.Join(areaDir, entry.Name())
		serverValues = mergeResetFile(path, serverValues, sources)
	}
	mergeConfigMaps(values, serverValues)
	secretsPath := filepath.Join(paths.ConfigDir, "secrets.yml")
	secretsValues := mergeResetSecretsFile(secretsPath, sources)
	mergeConfigMaps(values, secretsValues)
	for _, key := range configLeafPaths(serverValues, "") {
		sources[key] = "configuration"
	}
	for _, key := range configLeafPaths(secretsValues, "") {
		sources[key] = secretsPath
	}
	readValues := cloneConfigValue(values).(map[string]interface{})
	readSecrets := cloneConfigValue(secretsValues).(map[string]interface{})
	expandConfigEnvironment(readValues)
	encoded, err := yaml.Marshal(readValues)
	if err != nil {
		return nil, err
	}
	cfg := defaultConfig(paths)
	if err := yaml.Unmarshal(encoded, cfg); err != nil {
		return nil, err
	}
	cfg.Paths = paths
	cfg.Server.Database = cfg.Database
	if _, configured := sources["db.url"]; !configured && cfg.Server.Database.URL == "{data_dir}/db/server.db" {
		cfg.Server.Database.URL = filepath.Join(paths.DatabaseDir, "server.db")
	}
	cfg.Server.Database.URL = resolvePlaceholders(cfg.Server.Database.URL, paths)
	if cfg.Server.Database.URL != "" {
		cfg.Server.Database.Path = cfg.Server.Database.URL
	}
	cfg.Server.Database.Path = resolvePlaceholders(cfg.Server.Database.Path, paths)
	cfg.Server.Database.Driver = normalizeDatabaseDriver(cfg.Server.Database.Driver, cfg.Server.Database.URL)
	if cfg.Server.Database.Driver == "sqlite" && cfg.Server.Database.Path == "" {
		cfg.Server.Database.Path = filepath.Join(paths.DatabaseDir, "server.db")
	}
	seededServer := cloneConfigValue(readValues).(map[string]interface{})
	seededSecrets := cloneConfigValue(readSecrets).(map[string]interface{})
	seedDatabaseEnvironment(cfg, sources, seededServer, seededSecrets)
	cfg.Database = cfg.Server.Database
	for _, file := range []struct {
		path   string
		values map[string]interface{}
	}{{serverPath, serverValues}, {secretsPath, secretsValues}} {
		for _, key := range configLeafPaths(file.values, "") {
			if key == "server.spec_version" {
				value, ok := getConfigPath(file.values, key)
				if text, valid := value.(string); ok && valid {
					cfg.Server.SpecVersion = strings.TrimSpace(text)
				}
			}
		}
	}
	serverConnections := make(map[string]interface{})
	secretConnections := make(map[string]interface{})
	copyConnectionSettings(serverConnections, secretConnections, serverValues, cfg)
	copyConnectionSettings(serverConnections, secretConnections, secretsValues, cfg)
	copyEnvironmentConnections(serverConnections, secretConnections, sources, seededServer, seededSecrets, cfg)
	version, versionPresent := ReadRecordedSpecVersion(paths.ConfigDir)
	return &TemplateResetState{Config: cfg, ServerConnections: serverConnections, SecretConnections: secretConnections, NodeVersion: version, NodeVersionPresent: versionPresent}, nil
}

func mergeResetFile(path string, target map[string]interface{}, sources map[string]string) map[string]interface{} {
	values := readResetConfigFile(path)
	if values == nil {
		return target
	}
	for _, key := range configLeafPaths(values, "") {
		sources[key] = path
	}
	mergeConfigMaps(target, values)
	return target
}

func mergeResetSecretsFile(path string, sources map[string]string) map[string]interface{} {
	values := readResetConfigFile(path)
	for _, key := range configLeafPaths(values, "") {
		if !resetSecretConnectionKey(key) {
			deleteConfigPath(values, key)
			continue
		}
		sources[key] = path
	}
	return values
}

func resetSecretConnectionKey(key string) bool {
	switch key {
	case "db.url", "db.password", "db.token", "db.cache.url", "db.cache.password":
		return true
	default:
		return false
	}
}

func readResetConfigFile(path string) map[string]interface{} {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	values, _, err := decodeConfigYAML(data)
	if err != nil {
		return nil
	}
	return values
}

func HasApplicationData(dataDir string) bool {
	info, err := os.Lstat(dataDir)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	if !info.IsDir() {
		return true
	}
	entries, err := os.ReadDir(dataDir)
	return err == nil && len(entries) > 0
}

// IsAppOwnedPath reports whether a configured path lies inside a project data
// root that the application may clean during a destructive reset.
func IsAppOwnedPath(path string, roots ...string) bool {
	path = strings.TrimSpace(path)
	if path == "" || len(roots) == 0 {
		return false
	}
	if parsed, err := url.Parse(path); err == nil && strings.EqualFold(parsed.Scheme, "file") {
		path = parsed.Path
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	clean := filepath.Clean(absolute)
	for _, root := range roots {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		absoluteRoot, rootErr := filepath.Abs(root)
		if rootErr != nil {
			continue
		}
		root = filepath.Clean(absoluteRoot)
		if clean == root || strings.HasPrefix(clean, root+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func copyConnectionSettings(server, secrets, source map[string]interface{}, cfg *Config) {
	for _, key := range configLeafPaths(source, "") {
		if !strings.HasPrefix(key, "db.") {
			continue
		}
		value, exists := getConfigPath(source, key)
		if !exists {
			continue
		}
		if connectionPathIsSecret(key, cfg) {
			setConfigPath(secrets, key, cloneConfigValue(value))
		} else {
			setConfigPath(server, key, cloneConfigValue(value))
		}
	}
}

func copyEnvironmentConnections(server, secrets map[string]interface{}, sources map[string]string, serverValues, secretValues map[string]interface{}, cfg *Config) {
	for key, source := range sources {
		if !strings.HasPrefix(key, "db.") || !strings.HasPrefix(source, "environment ") {
			continue
		}
		value, exists := getConfigPath(serverValues, key)
		if !exists {
			value, exists = getConfigPath(secretValues, key)
		}
		if !exists {
			continue
		}
		if connectionPathIsSecret(key, cfg) {
			setConfigPath(secrets, key, cloneConfigValue(value))
		} else {
			setConfigPath(server, key, cloneConfigValue(value))
		}
	}
}

func connectionPathIsSecret(path string, cfg *Config) bool {
	switch path {
	case "db.password", "db.token", "db.cache.password":
		return true
	case "db.url":
		return configURLHasCredential(cfg.Server.Database.URL)
	case "db.cache.url":
		return configURLHasCredential(cfg.Database.CacheServer.URL)
	default:
		return false
	}
}

// WriteResetConnectionFiles preserves only database connection settings and
// marks the node stale until its last reset write completes.
func WriteResetConnectionFiles(configDir string, serverValues, secretValues map[string]interface{}) error {
	if info, err := os.Lstat(configDir); err == nil && info.Mode()&os.ModeSymlink != 0 {
		if err := os.Remove(configDir); err != nil {
			return fmt.Errorf("remove config directory link: %w", err)
		}
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return fmt.Errorf("create reset config directory: %w", err)
	}
	if err := os.Chmod(configDir, 0o700); err != nil {
		return fmt.Errorf("secure reset config directory: %w", err)
	}
	secretData, err := yaml.Marshal(secretValues)
	if err != nil {
		return err
	}
	if len(secretValues) == 0 {
		secretData = []byte("{}\n")
	}
	if err := writeConfigAtomically(filepath.Join(configDir, "secrets.yml"), secretData, 0o600); err != nil {
		return fmt.Errorf("write reset secrets: %w", err)
	}
	server := cloneConfigValue(serverValues).(map[string]interface{})
	setConfigPath(server, "server.spec_version", "0")
	serverData, err := yaml.Marshal(server)
	if err != nil {
		return err
	}
	return writeConfigAtomically(filepath.Join(configDir, "server.yml"), serverData, 0o600)
}

// RemoveRecordedSpecVersion removes the bootstrap record after a database
// has recorded the current specification version.
func RemoveRecordedSpecVersion(configDir string) error {
	path := filepath.Join(configDir, "server.yml")
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return err
	}
	if len(document.Content) == 0 || !removeSpecVersionNode(document.Content[0]) {
		return nil
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return err
	}
	return writeConfigAtomically(path, encoded, 0o600)
}

// ReadRecordedSpecVersion reads only the node record from the active
// server configuration file before the reset removes any symbolic link.
func ReadRecordedSpecVersion(configDir string) (string, bool) {
	path := filepath.Join(configDir, "server.yml")
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	values, _, err := decodeConfigYAML(data)
	if err != nil {
		return "", false
	}
	value, exists := getConfigPath(values, "server.spec_version")
	if !exists {
		return "", false
	}
	version, ok := value.(string)
	return strings.TrimSpace(version), ok
}

func removeSpecVersionNode(root *yaml.Node) bool {
	if root == nil || root.Kind != yaml.MappingNode {
		return false
	}
	for index := 0; index+1 < len(root.Content); index += 2 {
		if root.Content[index].Value != "server" || root.Content[index+1].Kind != yaml.MappingNode {
			continue
		}
		server := root.Content[index+1]
		for child := 0; child+1 < len(server.Content); child += 2 {
			if server.Content[child].Value != "spec_version" {
				continue
			}
			server.Content = append(server.Content[:child], server.Content[child+2:]...)
			return true
		}
	}
	return false
}
