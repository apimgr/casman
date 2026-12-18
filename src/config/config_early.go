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
func PeekStartupSettings(overrides PathConfig) StartupSettings {
	settings := StartupSettings{UpdateBranch: "stable"}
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
		for _, key := range []string{
			"server.port", "server.address", "server.daemonize", "server.pidfile",
			"server.update.branch",
			"server.logs.audit.group", "server.logs.audit.filename",
		} {
			value, exists := getConfigPath(values, key)
			if !exists {
				continue
			}
			fallback, _ := getConfigPath(defaultMap, key)
			if key == "server.port" && isIntegerConfigValue(value) {
				setConfigPath(merged, key, fmt.Sprint(value))
			} else if sameConfigType(value, fallback) {
				setConfigPath(merged, key, value)
			} else {
				resetConfigPath(merged, defaultMap, key)
			}
		}
		for _, item := range invalid {
			switch item.key {
			case "server.port", "server.address", "server.daemonize", "server.pidfile",
				"server.update.branch",
				"server.logs.audit.group", "server.logs.audit.filename":
				resetConfigPath(merged, defaultMap, item.key)
			}
		}
	}
	port, _ := getConfigPath(merged, "server.port")
	address, _ := getConfigPath(merged, "server.address")
	daemonize, _ := getConfigPath(merged, "server.daemonize")
	pidfile, _ := getConfigPath(merged, "server.pidfile")
	auditGroup, _ := getConfigPath(merged, "server.logs.audit.group")
	auditFilename, _ := getConfigPath(merged, "server.logs.audit.filename")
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
	if branch, ok := getConfigPath(merged, "server.update.branch"); ok {
		if value, isString := branch.(string); isString {
			if normalized, valid := normalizeUpdateBranch(value); valid {
				settings.UpdateBranch = normalized
			}
		}
	}
	settings.AuditGroup, _ = auditGroup.(string)
	settings.AuditFilename, _ = auditFilename.(string)
	settings.AuditFilename = strings.TrimSpace(settings.AuditFilename)
	if settings.AuditFilename == "" || settings.AuditFilename == "." || settings.AuditFilename == ".." || strings.ContainsAny(settings.AuditFilename, `/\\`) || strings.IndexFunc(settings.AuditFilename, func(char rune) bool { return char < 0x20 || char == 0x7f }) >= 0 {
		settings.AuditFilename = "audit.log"
	}
	if settings.Port != "" && strings.TrimSpace(settings.Port) != "0" {
		if _, err := ParsePortSpec(settings.Port); err != nil {
			settings.Port = ""
		}
	}
	return settings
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
