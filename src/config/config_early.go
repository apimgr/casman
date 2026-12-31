package config

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// StartupSettings contains the small subset of configuration needed before
// full validation and server initialization.
type StartupSettings struct {
	Port          string
	Address       string
	Daemonize     bool
	PIDFile       bool
	UpdateBranch  string
	AuditGroup    string
	AuditFilename string
}

// PeekStartupSettings reads only server.yml and ordered server.d drop-ins. It
// may rename the legacy yaml.d directory before reading and never reads secrets.yml.
func PeekStartupSettings(overrides PathConfig, systemMode ...bool) StartupSettings {
	settings := StartupSettings{UpdateBranch: "stable"}
	isSystemMode := isPrivilegedContext()
	if len(systemMode) > 0 {
		isSystemMode = systemMode[0]
	}
	paths := resolvePaths(overrides)
	areaDir, err := prepareConfigAreaDir(paths.ConfigDir)
	if err != nil {
		log.Printf("WARNING: could not prepare config drop-in directory: %v", err)
		areaDir = ConfigAreaDir(paths.ConfigDir)
	}
	defaults := defaultConfig(paths)
	defaultMap, err := configMap(defaults)
	if err != nil {
		return settings
	}
	merged := cloneConfigValue(defaultMap).(map[string]interface{})
	files := []string{filepath.Join(paths.ConfigDir, "server.yml")}
	files = append(files, earlyAreaFiles(areaDir)...)
	for _, path := range files {
		data, err := readEarlyConfigFile(path)
		if err != nil {
			continue
		}
		values, invalid, err := decodeConfigYAML(data)
		if err != nil {
			continue
		}
		keys := []string{
			"server.port", "server.address", "server.daemonize", "server.pid_file",
			"update.branch", "server.update.branch",
		}
		if isSystemMode {
			keys = append(keys, "logging.audit_log.group", "logging.audit_log.file")
		}
		for _, key := range keys {
			value, exists := getConfigPath(values, key)
			if !exists {
				continue
			}
			fallback, _ := getConfigPath(defaultMap, key)
			if key == "server.update.branch" || key == "update.branch" {
				if text, ok := value.(string); ok {
					setConfigPath(merged, "update.branch", text)
				}
			} else if key == "logging.audit_log.group" || key == "logging.audit_log.file" {
				if text, ok := value.(string); ok {
					setConfigPath(merged, key, text)
				}
			} else if key == "server.port" && isIntegerConfigValue(value) {
				setConfigPath(merged, key, fmt.Sprint(value))
			} else if sameConfigType(value, fallback) {
				setConfigPath(merged, key, value)
			} else {
				resetConfigPath(merged, defaultMap, key)
			}
		}
		for _, item := range invalid {
			switch item.key {
			case "server.port", "server.address", "server.daemonize", "server.pid_file",
				"server.update.branch", "update.branch":
				resetConfigPath(merged, defaultMap, item.key)
			case "logging.audit_log.group", "logging.audit_log.file":
				if isSystemMode {
					resetConfigPath(merged, defaultMap, item.key)
				}
			}
		}
	}
	port, _ := getConfigPath(merged, "server.port")
	address, _ := getConfigPath(merged, "server.address")
	daemonize, _ := getConfigPath(merged, "server.daemonize")
	pidfile, _ := getConfigPath(merged, "server.pid_file")
	if value, ok := port.(string); ok {
		settings.Port = value
	} else if isIntegerConfigValue(port) {
		settings.Port = fmt.Sprint(port)
	}
	if value, ok := address.(string); ok {
		settings.Address = value
	}
	settings.Daemonize, _ = daemonize.(bool)
	settings.PIDFile, _ = pidfile.(bool)
	branch, ok := getConfigPath(merged, "update.branch")
	if !ok {
		branch, ok = getConfigPath(merged, "server.update.branch")
	}
	if ok {
		if value, isString := branch.(string); isString {
			if normalized, valid := normalizeUpdateBranch(value); valid {
				settings.UpdateBranch = normalized
			}
		}
	}
	if isSystemMode {
		auditGroup, _ := getConfigPath(merged, "logging.audit_log.group")
		auditFilename, _ := getConfigPath(merged, "logging.audit_log.file")
		settings.AuditGroup, _ = auditGroup.(string)
		settings.AuditFilename, _ = auditFilename.(string)
		settings.AuditFilename = strings.TrimSpace(settings.AuditFilename)
		if settings.AuditFilename == "" || settings.AuditFilename == "." || settings.AuditFilename == ".." || strings.ContainsAny(settings.AuditFilename, `/\\`) || strings.IndexFunc(settings.AuditFilename, func(char rune) bool { return char < 0x20 || char == 0x7f }) >= 0 {
			settings.AuditFilename = "audit.log"
		}
	}
	if settings.Port != "" && strings.TrimSpace(settings.Port) != "0" {
		if _, err := ParsePortSpec(settings.Port); err != nil {
			settings.Port = ""
		}
	}
	return settings
}

func readStartupDirectoryValues(configDir string) map[string]string {
	values := map[string]string{}
	files := []string{filepath.Join(configDir, "server.yml")}
	files = append(files, earlyAreaFiles(ConfigAreaDir(configDir))...)
	for _, path := range files {
		data, err := readEarlyConfigFile(path)
		if err != nil {
			continue
		}
		parsed, _, err := decodeConfigYAML(data)
		if err != nil {
			continue
		}
		expandConfigEnvironment(parsed)
		for _, key := range []string{"data.dir", "logging.dir", "cache.dir", "backup.dir"} {
			value, exists := getConfigPath(parsed, key)
			if !exists {
				continue
			}
			if directory, ok := value.(string); ok && strings.TrimSpace(directory) != "" {
				values[key] = directory
			}
		}
	}
	return values
}

func readEarlyConfigFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	return os.ReadFile(path)
}

func earlyAreaFiles(directory string) []string {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	files := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, ".orig") {
			continue
		}
		ext := strings.ToLower(filepath.Ext(name))
		if ext != ".yml" && ext != ".yaml" {
			continue
		}
		path := filepath.Join(directory, name)
		if _, err := filepath.EvalSymlinks(path); err != nil {
			continue
		}
		info, err := os.Stat(path)
		if err == nil && info.Mode().IsRegular() {
			files = append(files, path)
		}
	}
	return files
}
