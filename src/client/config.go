package main

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/apimgr/casman/src/client/permissions"
	"github.com/apimgr/casman/src/common/i18n"
	"gopkg.in/yaml.v3"
)

type clientConfigFile map[string]any

var clientConfigWarningPaths sync.Map

type clientEnvUnsetError string

func (err clientEnvUnsetError) Error() string { return string(err) + " is not set" }

type clientConfigNotRegularError string

func (err clientConfigNotRegularError) Error() string {
	return fmt.Sprintf("CLI config %s must be a regular file", string(err))
}

type clientConfigUnsafeFileError string

func (err clientConfigUnsafeFileError) Error() string {
	return fmt.Sprintf("CLI config %s must be a regular non-symlink file", string(err))
}

type clientConfigReadError struct {
	path  string
	cause error
}

func (err clientConfigReadError) Error() string {
	return fmt.Sprintf("read CLI config %s: %v", err.path, err.cause)
}

func (err clientConfigReadError) Unwrap() error { return err.cause }

type clientConfigWriteError struct {
	path  string
	cause error
}

func (err clientConfigWriteError) Error() string {
	return fmt.Sprintf("write CLI config %s: %v", err.path, err.cause)
}

func (err clientConfigWriteError) Unwrap() error { return err.cause }

func clientRequiredEnv(name string) (string, error) {
	root := os.Getenv(name)
	if root == "" {
		return "", clientEnvUnsetError(name)
	}
	return root, nil
}

func defaultClientConfig() clientConfigFile {
	return clientConfigFile{
		"server":   map[string]any{"url": "", "api_version": "v1", "timeout": "30s", "retry": 3, "retry_delay": "1s"},
		"auth":     map[string]any{"token": "", "token_file": ""},
		"output":   map[string]any{"format": "table", "quiet": false, "verbose": false},
		"terminal": map[string]any{"color": "auto", "pager": "auto"},
		"tui":      map[string]any{"enabled": true, "theme": "dark", "mouse": true, "unicode": true},
		"display":  map[string]any{"mode": "auto"},
		"logging": map[string]any{
			"level": "warn", "file": "", "rotate": "weekly,50MB", "retention": "none",
		},
		"cache":    map[string]any{"response_expiry": "5m", "max_size": "100MB"},
		"debug":    false,
		"defaults": map[string]any{"lang": "auto", "limit": 20},
		"update":   map[string]any{"auto_install": false},
	}
}

func defaultClientConfigPath() (string, error) {
	var root string
	if runtime.GOOS == "windows" {
		var err error
		root, err = clientRequiredEnv("APPDATA")
		if err != nil {
			return "", err
		}
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		root = filepath.Join(home, ".config")
	}
	return filepath.Join(root, "apimgr", "casman", "cli.yml"), nil
}

func defaultClientCacheDir() (string, error) {
	if runtime.GOOS == "windows" {
		root, err := clientRequiredEnv("LOCALAPPDATA")
		if err != nil {
			return "", err
		}
		return filepath.Join(root, "apimgr", "casman", "cache"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".cache", "apimgr", "casman"), nil
}

func defaultClientDataDir() (string, error) {
	if runtime.GOOS == "windows" {
		root, err := clientRequiredEnv("LOCALAPPDATA")
		if err != nil {
			return "", err
		}
		return filepath.Join(root, "apimgr", "casman", "data"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", "apimgr", "casman"), nil
}

func ensureClientRuntimeDirs(language string) error {
	resolveError := i18n.Translate(language, "cli.client_config.runtime_directories_resolve_failed")
	cacheDir, err := defaultClientCacheDir()
	if err != nil {
		return i18n.NewLocalizedError(resolveError, err)
	}
	dataDir, err := defaultClientDataDir()
	if err != nil {
		return i18n.NewLocalizedError(resolveError, err)
	}
	logFile, err := defaultClientLogFile()
	if err != nil {
		return i18n.NewLocalizedError(resolveError, err)
	}
	configDir, err := defaultClientConfigPath()
	if err != nil {
		return i18n.NewLocalizedError(resolveError, err)
	}
	directories := []string{filepath.Dir(configDir), dataDir, cacheDir, filepath.Dir(logFile)}
	for _, directory := range directories {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return i18n.NewLocalizedError(i18n.TranslateFormat(language, "cli.client_config.runtime_directory_create_failed", map[string]string{"path": directory}), err)
		}
		info, err := os.Lstat(directory)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			if err == nil {
				return errors.New(i18n.TranslateFormat(language, "cli.client_config.runtime_directory_invalid", map[string]string{"path": directory}))
			}
			return i18n.NewLocalizedError(i18n.TranslateFormat(language, "cli.client_config.runtime_directory_inspect_failed", map[string]string{"path": directory}), err)
		}
		if err := permissions.VerifyOwner(directory); err != nil {
			return i18n.NewLocalizedError(i18n.TranslateFormat(language, "cli.client_config.runtime_directory_owner_failed", map[string]string{"path": directory}), err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(directory, 0o700); err != nil {
				return i18n.NewLocalizedError(i18n.TranslateFormat(language, "cli.client_config.runtime_directory_secure_failed", map[string]string{"path": directory}), err)
			}
		}
	}
	return nil
}

func defaultClientLogFile() (string, error) {
	if runtime.GOOS == "windows" {
		root, err := clientRequiredEnv("LOCALAPPDATA")
		if err != nil {
			return "", err
		}
		return filepath.Join(root, "apimgr", "casman", "log", "cli.log"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "log", "apimgr", "casman", "cli.log"), nil
}

func resolveClientConfigPath(configFlag string) (string, error) {
	if configFlag == "" {
		return defaultClientConfigPath()
	}
	if configFlag == "~" || hasClientHomePrefix(configFlag, runtime.GOOS == "windows") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		if configFlag == "~" {
			configFlag = home
		} else {
			configFlag = filepath.Join(home, configFlag[2:])
		}
	}
	if filepath.IsAbs(configFlag) {
		return resolveYAMLExtension(configFlag)
	}
	base, err := defaultClientConfigPath()
	if err != nil {
		return "", err
	}
	return resolveYAMLExtension(filepath.Join(filepath.Dir(base), configFlag))
}

func hasClientHomePrefix(path string, windows bool) bool {
	return strings.HasPrefix(path, "~/") || windows && strings.HasPrefix(path, `~\`)
}

func resolveYAMLExtension(path string) (string, error) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".yml" || ext == ".yaml" {
		return path, nil
	}
	if ext != "" {
		// An explicit extension selects that exact file; extension inference only
		// applies to extensionless profile names.
		return path, nil
	}
	if _, err := os.Stat(path + ".yml"); err == nil {
		return path + ".yml", nil
	}
	if _, err := os.Stat(path + ".yaml"); err == nil {
		return path + ".yaml", nil
	}
	return path + ".yml", nil
}

func loadClientConfig(path string, languageOverride ...string) (clientConfigFile, error) {
	if path == "" {
		var err error
		path, err = defaultClientConfigPath()
		if err != nil {
			return clientConfigFile{}, err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return clientConfigFile{}, fmt.Errorf("read CLI config %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return clientConfigFile{}, clientConfigNotRegularError(path)
	}
	if err := permissions.VerifyOwner(path); err != nil {
		return clientConfigFile{}, fmt.Errorf("verify CLI config owner %s: %w", path, err)
	}
	file, err := os.Open(path)
	if err != nil {
		return clientConfigFile{}, fmt.Errorf("open CLI config %s: %w", path, err)
	}
	defer func() { _ = file.Close() }()
	openedInfo, err := file.Stat()
	if err != nil {
		return clientConfigFile{}, fmt.Errorf("inspect CLI config %s: %w", path, err)
	}
	if !os.SameFile(info, openedInfo) {
		return clientConfigFile{}, fmt.Errorf("CLI config %s changed while opening", path)
	}
	managed := isDefaultClientConfigDirectory(filepath.Dir(path))
	if !managed && runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return clientConfigFile{}, fmt.Errorf("CLI config %s is writable by group or others", path)
	}
	if managed {
		if err := file.Chmod(0o600); err != nil {
			return clientConfigFile{}, fmt.Errorf("secure CLI config %s: %w", path, err)
		}
	}
	if runtime.GOOS != "windows" && managed {
		if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
			return clientConfigFile{}, fmt.Errorf("secure CLI config directory: %w", err)
		}
	}
	data, err := io.ReadAll(file)
	if err != nil {
		return clientConfigFile{}, fmt.Errorf("read CLI config %s: %w", path, err)
	}
	if err := file.Close(); err != nil {
		return clientConfigFile{}, fmt.Errorf("close CLI config %s: %w", path, err)
	}
	config, normalized, changed, err := normalizeClientConfig(data)
	if err != nil {
		return clientConfigFile{}, fmt.Errorf("parse CLI config %s: %w", path, err)
	}
	if changed && (managed || runtime.GOOS == "windows" || info.Mode().Perm()&0o200 != 0) {
		if err := writeClientConfigBytes(path+".bak", data); err == nil {
			_ = writeClientConfigBytes(path, normalized)
		}
	}
	if !managed && runtime.GOOS != "windows" && info.Mode().Perm()&0o044 != 0 && containsSensitiveClientConfig(data) {
		if _, warned := clientConfigWarningPaths.LoadOrStore(path, struct{}{}); !warned {
			languageFlag := ""
			if len(languageOverride) > 0 {
				languageFlag = languageOverride[0]
			}
			language := resolveClientLanguage(config, languageFlag)
			message := i18n.TranslateFormat(language, "cli.client_config.credentials_permissions", map[string]string{"path": path})
			fmt.Fprintln(os.Stderr, message)
		}
	}
	return config, nil
}

func normalizeClientConfig(data []byte) (clientConfigFile, []byte, bool, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, nil, false, err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return clientConfigFile{}, data, false, nil
	}
	changed := pruneClientConfigMapping(document.Content[0], "")
	if !changed {
		config := clientConfigFile{}
		if err := yaml.Unmarshal(data, &config); err != nil {
			return nil, nil, false, err
		}
		if config == nil {
			config = clientConfigFile{}
		}
		return config, data, false, nil
	}
	normalized, err := yaml.Marshal(&document)
	if err != nil {
		return nil, nil, false, err
	}
	config := clientConfigFile{}
	if err := yaml.Unmarshal(normalized, &config); err != nil {
		return nil, nil, false, err
	}
	if config == nil {
		config = clientConfigFile{}
	}
	return config, normalized, true, nil
}

func pruneClientConfigMapping(mapping *yaml.Node, section string) bool {
	changed := false
	for index := 0; index+1 < len(mapping.Content); {
		key := mapping.Content[index]
		value := mapping.Content[index+1]
		if key.Kind != yaml.ScalarNode || !knownClientConfigKey(section, key.Value) {
			mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
			changed = true
			continue
		}
		if value.Kind == yaml.MappingNode && key.Value != "debug" {
			if pruneClientConfigMapping(value, key.Value) {
				changed = true
			}
		}
		index += 2
	}
	return changed
}

func knownClientConfigKey(section, key string) bool {
	if section == "" {
		switch key {
		case "server", "auth", "output", "terminal", "tui", "display", "logging", "cache", "update", "debug", "defaults":
			return true
		default:
			return false
		}
	}
	allowed := map[string]string{
		"server":   "url api_version timeout retry retry_delay",
		"auth":     "token token_file",
		"output":   "format quiet verbose",
		"terminal": "color emoji pager",
		"tui":      "enabled mouse unicode theme",
		"display":  "mode",
		"logging":  "level file rotate retention",
		"cache":    "response_expiry max_size",
		"update":   "auto_install",
		"defaults": "lang limit",
	}
	for _, allowedKey := range strings.Fields(allowed[section]) {
		if key == allowedKey {
			return true
		}
	}
	return false
}

func writeClientConfigBytes(path string, data []byte) (result error) {
	directory := filepath.Dir(path)
	directoryInfo, err := os.Lstat(directory)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		if err == nil {
			err = errors.New("path is not a real directory")
		}
		return fmt.Errorf("inspect CLI config directory: %w", err)
	}
	if err := permissions.VerifyOwner(directory); err != nil {
		return fmt.Errorf("verify CLI config directory owner: %w", err)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return clientConfigUnsafeFileError(path)
		}
		if err := permissions.VerifyOwner(path); err != nil {
			return fmt.Errorf("verify CLI config owner: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect CLI config: %w", err)
	}
	temp, err := os.CreateTemp(directory, ".cli-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary CLI config: %w", err)
	}
	tempName := temp.Name()
	defer func() { _ = os.Remove(tempName) }()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return fmt.Errorf("secure temporary CLI config: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write CLI config: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync CLI config: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close CLI config: %w", err)
	}
	if err := replaceClientConfig(tempName, path); err != nil {
		return fmt.Errorf("replace CLI config: %w", err)
	}
	return nil
}

func containsSensitiveClientConfig(data []byte) bool {
	text := strings.ToLower(string(data))
	return strings.Contains(text, "token:") || strings.Contains(text, "password:") || strings.Contains(text, "secret:")
}

func configValue(config clientConfigFile, section, key string) string {
	values := configSection(config, section)
	if values == nil {
		return ""
	}
	switch value := values[key].(type) {
	case string:
		return strings.TrimSpace(value)
	case int, int64, float64, bool:
		return fmt.Sprint(value)
	default:
		return ""
	}
}

func setConfigValue(config clientConfigFile, section, key, value string) {
	values := configSection(config, section)
	if values == nil {
		values = map[string]any{}
	}
	values[key] = value
	config[section] = values
}

func configSection(config clientConfigFile, section string) map[string]any {
	switch values := config[section].(type) {
	case map[string]any:
		return values
	case clientConfigFile:
		return map[string]any(values)
	default:
		return nil
	}
}

func saveClientConfig(path string, config clientConfigFile) (result error) {
	defer func() {
		if result != nil {
			result = clientConfigWriteError{path: path, cause: result}
		}
	}()
	if path == "" {
		return errors.New("CLI config path is empty")
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create CLI config directory: %w", err)
	}
	directoryInfo, err := os.Lstat(directory)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		if err == nil {
			err = errors.New("path is not a real directory")
		}
		return fmt.Errorf("inspect CLI config directory: %w", err)
	}
	if err := permissions.VerifyOwner(directory); err != nil {
		return fmt.Errorf("verify CLI config directory owner: %w", err)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return clientConfigUnsafeFileError(path)
		}
		if err := permissions.VerifyOwner(path); err != nil {
			return fmt.Errorf("verify CLI config owner: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect CLI config: %w", err)
	}
	if runtime.GOOS != "windows" && isDefaultClientConfigDirectory(directory) {
		if err := os.Chmod(directory, 0o700); err != nil {
			return fmt.Errorf("secure CLI config directory: %w", err)
		}
	}
	data, err := yaml.Marshal(config)
	if err != nil {
		return fmt.Errorf("encode CLI config: %w", err)
	}
	temp, err := os.CreateTemp(directory, ".cli-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary CLI config: %w", err)
	}
	tempName := temp.Name()
	defer func() { _ = os.Remove(tempName) }()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return fmt.Errorf("secure temporary CLI config: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write CLI config: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync CLI config: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close CLI config: %w", err)
	}
	if err := replaceClientConfig(tempName, path); err != nil {
		return fmt.Errorf("replace CLI config: %w", err)
	}
	return nil
}

func createClientConfig(path string, config clientConfigFile) (created bool, result error) {
	defer func() {
		if result != nil {
			result = clientConfigWriteError{path: path, cause: result}
		}
	}()
	if path == "" {
		return false, errors.New("CLI config path is empty")
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return false, fmt.Errorf("create CLI config directory: %w", err)
	}
	directoryInfo, err := os.Lstat(directory)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		if err == nil {
			err = errors.New("path is not a real directory")
		}
		return false, fmt.Errorf("inspect CLI config directory: %w", err)
	}
	if err := permissions.VerifyOwner(directory); err != nil {
		return false, fmt.Errorf("verify CLI config directory owner: %w", err)
	}
	if runtime.GOOS != "windows" && isDefaultClientConfigDirectory(directory) {
		if err := os.Chmod(directory, 0o700); err != nil {
			return false, fmt.Errorf("secure CLI config directory: %w", err)
		}
	}
	data, err := yaml.Marshal(config)
	if err != nil {
		return false, fmt.Errorf("encode CLI config: %w", err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("create CLI config: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return false, fmt.Errorf("inspect new CLI config: %w", err)
	}
	removeOnError := true
	defer func() {
		if removeOnError {
			if current, statErr := os.Lstat(path); statErr == nil && os.SameFile(info, current) {
				_ = os.Remove(path)
			}
		}
	}()
	if runtime.GOOS != "windows" {
		if err := file.Chmod(0o600); err != nil {
			_ = file.Close()
			return false, fmt.Errorf("secure new CLI config: %w", err)
		}
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return false, fmt.Errorf("write new CLI config: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return false, fmt.Errorf("sync new CLI config: %w", err)
	}
	if err := file.Close(); err != nil {
		return false, fmt.Errorf("close new CLI config: %w", err)
	}
	removeOnError = false
	return true, nil
}

func validServerURL(value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != "" && parsed.User == nil
}

func isDefaultClientConfigDirectory(directory string) bool {
	defaultPath, err := defaultClientConfigPath()
	if err != nil {
		return false
	}
	defaultDirectory, err := filepath.Abs(filepath.Dir(defaultPath))
	if err != nil {
		return false
	}
	actualDirectory, err := filepath.Abs(directory)
	return err == nil && actualDirectory == defaultDirectory
}
