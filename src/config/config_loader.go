package config

import (
	"bytes"
	cryptorand "crypto/rand"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const serverConfigHeader = "# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\n"

func writeInitialServerSettings(serverPath string) error {
	data, err := os.ReadFile(serverPath)
	values := make(map[string]interface{})
	if err == nil {
		values, _, err = decodeConfigYAML(data)
		if err != nil {
			return nil
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	ids := []string{"geoip_update", "blocklist_update", "cve_update", "update_check"}
	changed := false
	if _, exists := getConfigPath(values, "server.spec_version"); !exists {
		setConfigPath(values, "server.spec_version", SpecVersion)
		changed = true
	}
	used := map[int]struct{}{0: {}, 60: {}, 120: {}}
	for _, id := range ids {
		path := "scheduler." + id
		taskValue, exists := getConfigPath(values, path)
		task, ok := taskValue.(map[string]interface{})
		if !exists || !ok {
			task = map[string]interface{}{}
			setConfigPath(values, path, task)
			changed = true
		}
		_, scheduleExists := task["schedule"]
		if scheduleExists {
			continue
		}
		minute, hour, randomErr := randomScheduleTime(used)
		if randomErr != nil {
			return fmt.Errorf("choose randomized %s schedule: %w", id, randomErr)
		}
		weekday := "*"
		if id == "geoip_update" {
			weekday = "0"
		}
		task["schedule"] = fmt.Sprintf("%d %d * * %s", minute, hour, weekday)
		changed = true
	}
	if !changed {
		return nil
	}
	encoded, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	if filepath.Base(serverPath) == "server.yml" {
		encoded = append([]byte(serverConfigHeader), encoded...)
	}
	return writeConfigAtomically(serverPath, encoded, 0o600)
}

func randomScheduleTime(used map[int]struct{}) (int, int, error) {
	available := make([]int, 0, 180)
	for minute := 0; minute < 180; minute++ {
		if _, exists := used[minute]; !exists {
			available = append(available, minute)
		}
	}
	if len(available) == 0 {
		return 0, 0, fmt.Errorf("no distinct schedule minute remains")
	}
	value, err := cryptorand.Int(cryptorand.Reader, big.NewInt(int64(len(available))))
	if err != nil {
		return 0, 0, err
	}
	minuteOfDay := available[value.Int64()]
	used[minuteOfDay] = struct{}{}
	return minuteOfDay % 60, 3 + minuteOfDay/60, nil
}

func pruneEmptyConfigMaps(values map[string]interface{}) {
	for key, value := range values {
		if nested, ok := value.(map[string]interface{}); ok {
			pruneEmptyConfigMaps(nested)
			if len(nested) == 0 {
				delete(values, key)
			}
		}
	}
}

func moveOperatorSecrets(configDir string) error {
	type sourceFile struct {
		path     string
		values   map[string]interface{}
		original []byte
	}
	files := []sourceFile{}
	serverPath := filepath.Join(configDir, "server.yml")
	paths := []string{serverPath}
	areaDir := ConfigAreaDir(configDir)
	entries, err := os.ReadDir(areaDir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || strings.HasSuffix(entry.Name(), ".bak") || strings.HasSuffix(entry.Name(), ".orig") || strings.HasSuffix(entry.Name(), "~") {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext == ".yml" || ext == ".yaml" {
			path := filepath.Join(areaDir, entry.Name())
			resolved, resolveErr := filepath.EvalSymlinks(path)
			if resolveErr != nil {
				continue
			}
			root, rootErr := filepath.EvalSymlinks(areaDir)
			if rootErr != nil {
				return rootErr
			}
			resolved, resolveErr = filepath.Abs(resolved)
			root, rootErr = filepath.Abs(root)
			if resolveErr != nil || rootErr != nil || (resolved != root && !strings.HasPrefix(resolved, root+string(os.PathSeparator))) {
				continue
			}
			info, statErr := os.Stat(resolved)
			if statErr != nil || !info.Mode().IsRegular() {
				continue
			}
			paths = append(paths, resolved)
		}
	}
	combined := make(map[string]interface{})
	existingToken := ""
	existingSecrets := make(map[string]interface{})
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if data, readErr := os.ReadFile(secretsPath); readErr == nil {
		current, _, decodeErr := decodeConfigYAML(data)
		if decodeErr == nil {
			existingSecrets = current
			if value, exists := getConfigPath(current, "db.token"); exists {
				existingToken = strings.TrimSpace(fmt.Sprint(value))
			}
		}
	} else if !os.IsNotExist(readErr) {
		return readErr
	}
	for _, path := range paths {
		data, readErr := os.ReadFile(path)
		if os.IsNotExist(readErr) {
			continue
		}
		if readErr != nil {
			return readErr
		}
		values, _, decodeErr := decodeConfigYAML(data)
		if decodeErr != nil {
			continue
		}
		normalizedURL := false
		if raw, exists := getConfigPath(values, "db.url"); exists {
			cleanURL, embeddedToken, changed := normalizeLibSQLURLToken(fmt.Sprint(raw))
			if changed {
				setConfigPath(values, "db.url", cleanURL)
				normalizedURL = true
				if embeddedToken != "" {
					if existingToken != "" && existingToken != embeddedToken {
						log.Printf("WARNING: db.token already exists in secrets.yml; dropping the libSQL URL token")
					} else {
						setConfigPath(values, "db.token", embeddedToken)
						existingToken = embeddedToken
					}
				}
			}
		}
		secrets := extractConfigSecrets(values)
		if len(secrets) > 0 || normalizedURL {
			mergeConfigMaps(combined, secrets)
			files = append(files, sourceFile{path: path, values: values, original: append([]byte(nil), data...)})
		}
	}
	if len(combined) == 0 && len(files) == 0 {
		return nil
	}
	mergeConfigMaps(combined, existingSecrets)
	encoded, err := yaml.Marshal(combined)
	if err != nil {
		return err
	}
	if err := writeConfigAtomically(secretsPath, encoded, 0o600); err != nil {
		return err
	}
	for _, file := range files {
		encoded, err := yaml.Marshal(file.values)
		if err != nil {
			return err
		}
		if file.path == serverPath {
			encoded = append([]byte(serverConfigHeader), encoded...)
		}
		if err := writeConfigAtomically(file.path+".bak", file.original, 0o600); err != nil {
			return err
		}
		if err := writeConfigAtomically(file.path, encoded, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func extractConfigSecrets(values map[string]interface{}) map[string]interface{} {
	secrets := make(map[string]interface{})
	for _, dotted := range configLeafPaths(values, "") {
		value, ok := getConfigPath(values, dotted)
		if !ok || !isConfigSecret(dotted, value) {
			continue
		}
		setConfigPath(secrets, dotted, value)
		deleteConfigPath(values, dotted)
	}
	return secrets
}

func configLeafPaths(values map[string]interface{}, parent string) []string {
	paths := make([]string, 0)
	for key, value := range values {
		path := key
		if parent != "" {
			path = parent + "." + key
		}
		if nested, ok := value.(map[string]interface{}); ok {
			paths = append(paths, configLeafPaths(nested, path)...)
		} else {
			paths = append(paths, path)
		}
	}
	return paths
}

func getConfigPath(values map[string]interface{}, dotted string) (interface{}, bool) {
	parts := strings.Split(dotted, ".")
	current := values
	for index, part := range parts {
		value, ok := current[part]
		if !ok {
			return nil, false
		}
		if index == len(parts)-1 {
			return value, true
		}
		current, ok = value.(map[string]interface{})
		if !ok {
			return nil, false
		}
	}
	return nil, false
}

func setConfigPath(values map[string]interface{}, dotted string, value interface{}) {
	parts := strings.Split(dotted, ".")
	current := values
	for _, part := range parts[:len(parts)-1] {
		next, ok := current[part].(map[string]interface{})
		if !ok {
			next = make(map[string]interface{})
			current[part] = next
		}
		current = next
	}
	current[parts[len(parts)-1]] = value
}

func hasConfigPath(values map[string]interface{}, dotted string) bool {
	parts := strings.Split(dotted, ".")
	current := values
	for _, part := range parts[:len(parts)-1] {
		next, ok := current[part].(map[string]interface{})
		if !ok {
			return false
		}
		current = next
	}
	_, ok := current[parts[len(parts)-1]]
	return ok
}

func deleteConfigPath(values map[string]interface{}, dotted string) {
	parts := strings.Split(dotted, ".")
	current := values
	for _, part := range parts[:len(parts)-1] {
		next, ok := current[part].(map[string]interface{})
		if !ok {
			return
		}
		current = next
	}
	delete(current, parts[len(parts)-1])
}

func isConfigSecret(path string, value interface{}) bool {
	switch path {
	case "server.operator_token", "security.encryption_key", "security.encryption_key_version",
		"notify.email.smtp.password", "db.password", "db.token", "db.cache.password",
		"page.contact.captcha.secret_key", "ssl.letsencrypt.dns.credentials",
		"backup.encryption.password",
		"metric.prometheus.token", "metric.grafana.token", "metric.loki.push_token", "metric.loki.status_token", "metric.loki.user", "metric.loki.password":
		return true
	}
	parts := strings.Split(path, ".")
	if len(parts) == 4 && parts[0] == "contact" && parts[2] == "webhooks" {
		transport := strings.TrimSuffix(parts[3], "_secret")
		return IsBuiltInWebhookTransport(transport)
	}
	if path == "db.url" || path == "db.cache.url" {
		return configURLHasCredential(fmt.Sprint(value))
	}
	return false
}

func configURLHasCredential(raw string) bool {
	parsed, err := parseDatabaseConfigURL(raw)
	if err != nil {
		return false
	}
	if parsed.User != nil {
		if _, hasPassword := parsed.User.Password(); hasPassword {
			return true
		}
	}
	for key, values := range parsed.Query() {
		switch strings.ToLower(key) {
		case "password", "pwd", "token", "authtoken", "auth_token", "jwt", "access_token":
			if len(values) > 0 && values[0] != "" {
				return true
			}
		}
	}
	return nativeConnectionStringHasPassword(raw)
}

func parseDatabaseConfigURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	separator := strings.Index(raw, "://")
	if separator <= 0 {
		return url.Parse(raw)
	}
	if parsed, err := url.Parse(raw); err == nil && parsed.Host != "" && parsed.User != nil && !strings.HasSuffix(parsed.Host, ":") && !strings.Contains(parsed.Fragment, "@") {
		return parsed, nil
	}
	scheme := raw[:separator]
	remainder := raw[separator+3:]
	lastAt := strings.LastIndex(remainder, "@")
	if lastAt < 0 {
		return url.Parse(raw)
	}
	userinfo := remainder[:lastAt]
	username, password, hasPassword := userinfo, "", false
	if colon := strings.IndexByte(userinfo, ':'); colon >= 0 {
		username, password, hasPassword = userinfo[:colon], userinfo[colon+1:], true
	}
	username = decodeDatabaseURLUserInfo(username)
	var encodedUser *url.Userinfo
	if hasPassword {
		encodedUser = url.UserPassword(username, decodeDatabaseURLUserInfo(password))
	} else {
		encodedUser = url.User(username)
	}
	return url.Parse(scheme + "://" + encodedUser.String() + "@" + remainder[lastAt+1:])
}

func decodeDatabaseURLUserInfo(value string) string {
	var decoded strings.Builder
	decoded.Grow(len(value))
	for index := 0; index < len(value); index++ {
		if value[index] == '%' && index+2 < len(value) {
			first, firstOK := databaseURLHex(value[index+1])
			second, secondOK := databaseURLHex(value[index+2])
			if firstOK && secondOK {
				decoded.WriteByte(first<<4 | second)
				index += 2
				continue
			}
		}
		decoded.WriteByte(value[index])
	}
	return decoded.String()
}

func databaseURLHex(value byte) (byte, bool) {
	switch {
	case value >= '0' && value <= '9':
		return value - '0', true
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10, true
	case value >= 'A' && value <= 'F':
		return value - 'A' + 10, true
	default:
		return 0, false
	}
}

func nativeConnectionStringHasPassword(raw string) bool {
	if strings.Contains(raw, ";") {
		start, inBraces := 0, false
		for index := 0; index <= len(raw); index++ {
			if index < len(raw) {
				switch raw[index] {
				case '{':
					inBraces = true
				case '}':
					inBraces = false
				case ';':
					if inBraces {
						continue
					}
				}
				if raw[index] != ';' || inBraces {
					continue
				}
			}
			segment := strings.TrimSpace(raw[start:index])
			start = index + 1
			key, value, found := strings.Cut(segment, "=")
			if found && nativePasswordKey(key) && strings.TrimSpace(value) != "" {
				return true
			}
			inBraces = false
		}
		return false
	}
	for index := 0; index < len(raw); {
		for index < len(raw) && (raw[index] == ' ' || raw[index] == '\t' || raw[index] == '\n' || raw[index] == '\r') {
			index++
		}
		start := index
		for index < len(raw) && raw[index] != '=' && raw[index] != ' ' && raw[index] != '\t' && raw[index] != '\n' && raw[index] != '\r' {
			index++
		}
		key := raw[start:index]
		if index >= len(raw) || raw[index] != '=' {
			for index < len(raw) && raw[index] != ' ' && raw[index] != '\t' && raw[index] != '\n' && raw[index] != '\r' {
				index++
			}
			continue
		}
		index++
		value := ""
		if index < len(raw) && raw[index] == '\'' {
			index++
			var decoded strings.Builder
			for index < len(raw) && raw[index] != '\'' {
				if raw[index] == '\\' && index+1 < len(raw) {
					index++
				}
				decoded.WriteByte(raw[index])
				index++
			}
			if index < len(raw) {
				index++
			}
			value = decoded.String()
		} else {
			start = index
			for index < len(raw) && raw[index] != ' ' && raw[index] != '\t' && raw[index] != '\n' && raw[index] != '\r' {
				index++
			}
			value = raw[start:index]
		}
		if nativePasswordKey(key) && value != "" {
			return true
		}
	}
	return false
}

func nativeConnectionStringHasKey(raw, expected string) bool {
	expected = strings.ToLower(strings.TrimSpace(expected))
	if strings.Contains(raw, ";") {
		start, inBraces := 0, false
		for index := 0; index <= len(raw); index++ {
			if index < len(raw) {
				switch raw[index] {
				case '{':
					inBraces = true
				case '}':
					inBraces = false
				case ';':
					if inBraces {
						continue
					}
				}
				if raw[index] != ';' || inBraces {
					continue
				}
			}
			segment := strings.TrimSpace(raw[start:index])
			start = index + 1
			key, _, found := strings.Cut(segment, "=")
			if found && strings.EqualFold(strings.TrimSpace(key), expected) {
				return true
			}
			inBraces = false
		}
		return false
	}
	for index := 0; index < len(raw); {
		for index < len(raw) && (raw[index] == ' ' || raw[index] == '\t' || raw[index] == '\n' || raw[index] == '\r') {
			index++
		}
		start := index
		for index < len(raw) && raw[index] != '=' && raw[index] != ' ' && raw[index] != '\t' && raw[index] != '\n' && raw[index] != '\r' {
			index++
		}
		key := raw[start:index]
		if index >= len(raw) || raw[index] != '=' {
			for index < len(raw) && raw[index] != ' ' && raw[index] != '\t' && raw[index] != '\n' && raw[index] != '\r' {
				index++
			}
			continue
		}
		index++
		if strings.EqualFold(key, expected) {
			return true
		}
		if index < len(raw) && raw[index] == '\'' {
			index++
			for index < len(raw) && raw[index] != '\'' {
				if raw[index] == '\\' && index+1 < len(raw) {
					index++
				}
				index++
			}
			if index < len(raw) {
				index++
			}
		} else {
			for index < len(raw) && raw[index] != ' ' && raw[index] != '\t' && raw[index] != '\n' && raw[index] != '\r' {
				index++
			}
		}
	}
	return false
}

func nativePasswordKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "password", "pwd":
		return true
	default:
		return false
	}
}

func normalizeLibSQLURLToken(raw string) (string, string, bool) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || normalizeDatabaseDriver("", raw) != "libsql" {
		return raw, "", false
	}
	query := parsed.Query()
	changed := false
	token := ""
	for _, key := range []string{"authToken", "auth_token", "jwt"} {
		values, exists := query[key]
		if !exists {
			continue
		}
		changed = true
		if token == "" && len(values) > 0 {
			token = values[0]
		}
		query.Del(key)
	}
	if !changed {
		return raw, "", false
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), token, true
}

func normalizeDatabaseDriver(driver, rawURL string) string {
	if rawURL != "" {
		if separator := strings.Index(rawURL, "://"); separator > 0 {
			switch strings.ToLower(rawURL[:separator]) {
			case "sqlite", "sqlite2", "sqlite3", "file":
				return "sqlite"
			case "libsql", "https", "http":
				return "libsql"
			case "postgres", "postgresql", "pgsql":
				return "postgres"
			case "mysql", "mariadb":
				return "mysql"
			case "mssql", "sqlserver":
				return "mssql"
			}
		}
		parsed, err := url.Parse(rawURL)
		if err == nil {
			switch strings.ToLower(parsed.Scheme) {
			case "sqlite", "sqlite2", "sqlite3", "file":
				return "sqlite"
			case "libsql", "https", "http":
				return "libsql"
			case "postgres", "postgresql", "pgsql":
				return "postgres"
			case "mysql", "mariadb":
				return "mysql"
			case "mssql", "sqlserver":
				return "mssql"
			}
		}
		if nativeConnectionStringHasKey(rawURL, "server") || nativeConnectionStringHasKey(rawURL, "data source") {
			return "mssql"
		}
		if nativeConnectionStringHasKey(rawURL, "dbname") || nativeConnectionStringHasKey(rawURL, "sslmode") {
			return "postgres"
		}
	}
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "sqlite", "sqlite2", "sqlite3":
		return "sqlite"
	case "libsql", "turso":
		return "libsql"
	case "postgres", "pgsql", "postgresql":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "mssql", "sqlserver":
		return "mssql"
	default:
		return strings.TrimSpace(driver)
	}
}

func seedInitialEnvironment(cfg *Config, sources map[string]string) {
	if cfg.Server.I2P == nil {
		cfg.Server.I2P = defaultConfig(cfg.Paths).Server.I2P
	}
	if strings.EqualFold(cfg.Server.Database.Driver, "libsql") {
		if _, hasURL := sources["db.url"]; !hasURL {
			cfg.Server.Database.URL = ""
		}
	}
	serverPath := filepath.Join(cfg.Paths.ConfigDir, "server.yml")
	secretsPath := filepath.Join(cfg.Paths.ConfigDir, "secrets.yml")
	serverValues := make(map[string]interface{})
	secretValues := make(map[string]interface{})
	changedServer, changedSecrets := false, false
	if _, saved := sources["page.help.mcp"]; !saved || strings.TrimSpace(cfg.Server.Pages.Help.MCP) == "" {
		cfg.Server.Pages.Help.MCP = DefaultMCPHelpContent
		sources["page.help.mcp"] = "built-in project help"
	}
	seedI2PEnvironment(cfg, sources, serverValues, os.Getenv("I2P_ENABLED"), &changedServer)
	databaseServerChanged, databaseSecretsChanged := seedDatabaseEnvironment(cfg, sources, serverValues, secretValues)
	changedServer = changedServer || databaseServerChanged
	changedSecrets = changedSecrets || databaseSecretsChanged
	cacheServerChanged, cacheSecretsChanged := seedCacheEnvironment(cfg, sources, serverValues, secretValues)
	changedServer = changedServer || cacheServerChanged
	changedSecrets = changedSecrets || cacheSecretsChanged
	smtpServerChanged, smtpSecretsChanged := seedSMTPEnvironment(cfg, sources, serverValues, secretValues)
	changedServer = changedServer || smtpServerChanged
	changedSecrets = changedSecrets || smtpSecretsChanged
	if _, saved := sources["branding.title"]; !saved {
		if value := os.Getenv("APPLICATION_NAME"); value != "" {
			cfg.Server.Branding.Title = value
			setConfigPath(serverValues, "branding.title", value)
			changedServer = true
			sources["branding.title"] = "environment APPLICATION_NAME"
		}
	} else if value := os.Getenv("APPLICATION_NAME"); value != "" && value != cfg.Server.Branding.Title {
		log.Printf("WARNING: APPLICATION_NAME differs from the saved setting; the saved value is used")
	}
	if _, saved := sources["branding.tagline"]; !saved {
		if value := os.Getenv("APPLICATION_TAGLINE"); value != "" {
			cfg.Server.Branding.Tagline = LocalizedText{Text: value}
			setConfigPath(serverValues, "branding.tagline", value)
			changedServer = true
			sources["branding.tagline"] = "environment APPLICATION_TAGLINE"
		}
	} else if value := os.Getenv("APPLICATION_TAGLINE"); value != "" && (len(cfg.Server.Branding.Tagline.Entries) != 0 || value != cfg.Server.Branding.Tagline.Text) {
		log.Printf("WARNING: APPLICATION_TAGLINE differs from the saved setting; the saved value is used")
	}
	if changedSecrets {
		if err := mergeAndWriteConfigFile(secretsPath, secretValues, ""); err != nil {
			log.Printf("WARNING: could not save init-only connection credentials to secrets.yml")
		}
	}
	if changedServer {
		if err := mergeAndWriteConfigFile(serverPath, serverValues, serverConfigHeader); err != nil {
			log.Printf("WARNING: could not save init-only connection settings to server.yml: %v", err)
		}
	}
}

func seedSMTPEnvironment(cfg *Config, sources map[string]string, serverValues, secretValues map[string]interface{}) (bool, bool) {
	serverChanged, secretChanged := false, false
	email := &cfg.Server.Notifications.Email
	for _, item := range []struct {
		name  string
		path  string
		value *string
	}{{"SMTP_HOST", "notify.email.smtp.host", &email.SMTP.Host},
		{"SMTP_USERNAME", "notify.email.smtp.user", &email.SMTP.Username},
		{"SMTP_TLS", "notify.email.smtp.tls.mode", &email.SMTP.TLS.Mode},
		{"SMTP_FROM_NAME", "notify.email.from.name", &email.From.Name},
		{"SMTP_FROM_EMAIL", "notify.email.from.address", &email.From.Email}} {
		raw := strings.TrimSpace(os.Getenv(item.name))
		if raw == "" {
			continue
		}
		if item.name == "SMTP_TLS" {
			raw = strings.ToLower(raw)
			if raw != "auto" && raw != "starttls" && raw != "tls" && raw != "none" {
				log.Printf("WARNING: invalid environment value SMTP_TLS; keeping the configured TLS mode")
				continue
			}
		}
		if _, saved := sources[item.path]; saved {
			if raw != *item.value {
				log.Printf("WARNING: %s differs from the saved setting; the saved value is used", item.name)
			}
			continue
		}
		*item.value = raw
		setConfigPath(serverValues, item.path, raw)
		sources[item.path] = "environment " + item.name
		serverChanged = true
	}
	if raw := strings.TrimSpace(os.Getenv("SMTP_PORT")); raw != "" {
		port, err := strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 {
			log.Printf("WARNING: invalid environment value SMTP_PORT; keeping the configured port")
		} else if _, saved := sources["notify.email.smtp.port"]; saved {
			if port != email.SMTP.Port {
				log.Printf("WARNING: SMTP_PORT differs from the saved setting; the saved value is used")
			}
		} else {
			email.SMTP.Port = port
			setConfigPath(serverValues, "notify.email.smtp.port", port)
			sources["notify.email.smtp.port"] = "environment SMTP_PORT"
			serverChanged = true
		}
	}
	if raw := os.Getenv("SMTP_PASSWORD"); raw != "" {
		path := "notify.email.smtp.password"
		if _, saved := sources[path]; saved {
			if raw != email.SMTP.Password {
				log.Printf("WARNING: SMTP_PASSWORD differs from the saved setting; the saved value is used")
			}
		} else {
			email.SMTP.Password = raw
			setConfigPath(secretValues, path, raw)
			sources[path] = "environment SMTP_PASSWORD"
			secretChanged = true
		}
	}
	return serverChanged, secretChanged
}

func seedI2PEnvironment(cfg *Config, sources map[string]string, serverValues map[string]interface{}, raw string, changed *bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	enabled, err := ParseBool(raw, false)
	if err != nil {
		log.Printf("WARNING: invalid environment value I2P_ENABLED; keeping configured I2P setting")
		return
	}
	if _, saved := sources["i2p.enabled"]; saved {
		if enabled != cfg.Server.I2P.Enabled {
			log.Printf("WARNING: I2P_ENABLED differs from the saved setting; the saved value is used")
		}
		return
	}
	cfg.Server.I2P.Enabled = enabled
	setConfigPath(serverValues, "i2p.enabled", enabled)
	sources["i2p.enabled"] = "environment I2P_ENABLED"
	*changed = true
}

func seedDatabaseEnvironment(cfg *Config, sources map[string]string, serverValues, secretValues map[string]interface{}) (bool, bool) {
	databaseURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	dbType := strings.TrimSpace(os.Getenv("DB_TYPE"))
	dbHost := strings.TrimSpace(os.Getenv("DB_HOST"))
	dbPort := strings.TrimSpace(os.Getenv("DB_PORT"))
	dbName := strings.TrimSpace(os.Getenv("DB_NAME"))
	dbUser := strings.TrimSpace(os.Getenv("DB_USER"))
	dbPassword := os.Getenv("DB_PASSWORD")
	dbToken := os.Getenv("DB_TOKEN")
	databaseSaved := databaseSettingSaved(sources)
	separateNames := setEnvironmentNames("DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN")
	if !databaseSaved {
		if databaseURL != "" && len(separateNames) > 0 {
			log.Printf("WARNING: DATABASE_URL is set; ignoring separate database variables: %s", strings.Join(separateNames, ", "))
		}
	}
	if databaseSaved {
		if ignored := databaseEnvironmentDifferences(cfg, databaseURL, dbType, dbHost, dbPort, dbName, dbUser, dbPassword, dbToken); len(ignored) > 0 {
			log.Printf("WARNING: init-only database environment variables differ from saved settings; saved values are used: %s", strings.Join(ignored, ", "))
		}
		return false, false
	}
	if databaseURL != "" {
		driverInput := dbType
		urlDriver := normalizeDatabaseDriver("", databaseURL)
		configuredDriver := normalizeDatabaseDriver(driverInput, "")
		cfg.Server.Database.Driver = normalizeDatabaseDriver(driverInput, databaseURL)
		if urlDriver != "" && configuredDriver != "" && urlDriver != configuredDriver {
			log.Printf("WARNING: DB_TYPE disagrees with database connection string; the connection string selects %s", urlDriver)
		}
		cleanURL, embeddedToken, normalized := normalizeLibSQLURLToken(databaseURL)
		if normalized {
			databaseURL = cleanURL
			if embeddedToken != "" {
				if cfg.Server.Database.Token != "" && cfg.Server.Database.Token != embeddedToken {
					log.Printf("WARNING: db.token already exists in secrets.yml; dropping the libSQL URL token")
				} else {
					cfg.Server.Database.Token = embeddedToken
					setConfigPath(secretValues, "db.token", embeddedToken)
				}
			}
		}
		cfg.Server.Database.URL = databaseURL
		if configURLHasCredential(databaseURL) {
			setConfigPath(secretValues, "db.url", databaseURL)
		} else {
			setConfigPath(serverValues, "db.url", databaseURL)
		}
		sources["db.url"] = "environment DATABASE_URL"
		if driverInput != "" {
			sources["db.driver"] = "environment DB_TYPE"
		}
		return !configURLHasCredential(databaseURL), configURLHasCredential(databaseURL) || (normalized && embeddedToken != "")
	}
	driverInput := dbType
	driver := normalizeDatabaseDriver(driverInput, "")
	if dbHost != "" {
		if driver == "" {
			if strings.HasPrefix(dbHost, "file:") || filepath.IsAbs(dbHost) {
				driver = "sqlite"
			} else {
				log.Printf("ERROR: DB_TYPE is required when DB_HOST is not a SQLite file path")
				cfg.Server.Database.Driver = "libsql"
				cfg.Server.Database.URL = ""
				return false, false
			}
		}
		switch driver {
		case "sqlite":
			if !filepath.IsAbs(dbHost) && !strings.HasPrefix(dbHost, "file:") {
				log.Printf("WARNING: invalid environment value DB_HOST for sqlite; expected an absolute path or file URL")
				return false, false
			}
			cfg.Server.Database.URL = dbHost
			setConfigPath(serverValues, "db.url", dbHost)
		case "libsql":
			parsed, err := url.Parse("libsql://" + dbHost)
			if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
				log.Printf("WARNING: invalid environment value DB_HOST for libsql")
				return false, false
			}
			cfg.Server.Database.URL = (&url.URL{Scheme: "libsql", Host: parsed.Host}).String()
			setConfigPath(serverValues, "db.url", cfg.Server.Database.URL)
		default:
			cfg.Server.Database.Host = dbHost
			setConfigPath(serverValues, "db.host", dbHost)
		}
		cfg.Server.Database.Driver = driver
		setConfigPath(serverValues, "db.driver", driver)
		if driver == "sqlite" || driver == "libsql" {
			sources["db.url"] = "environment DB_HOST"
		} else {
			sources["db.host"] = "environment DB_HOST"
		}
		if dbType != "" {
			sources["db.driver"] = "environment DB_TYPE"
		} else {
			sources["db.driver"] = "environment DB_HOST"
		}
	} else if driver != "" {
		cfg.Server.Database.Driver = driver
		setConfigPath(serverValues, "db.driver", driver)
		sources["db.driver"] = "environment DB_TYPE"
		if driver == "libsql" {
			cfg.Server.Database.URL = ""
		}
	}
	for _, item := range []struct {
		name, key, value string
	}{
		{"DB_PORT", "db.port", dbPort},
		{"DB_NAME", "db.name", dbName},
		{"DB_USER", "db.username", dbUser},
	} {
		if item.value != "" {
			setConfigPath(serverValues, item.key, item.value)
			sources[item.key] = "environment " + item.name
			switch item.key {
			case "db.port":
				cfg.Server.Database.Port = item.value
			case "db.name":
				cfg.Server.Database.Name = item.value
			case "db.username":
				cfg.Server.Database.Username = item.value
			}
		}
	}
	secretsChanged := false
	if dbPassword != "" {
		if cfg.Server.Database.Password != "" && cfg.Server.Database.Password != dbPassword {
			log.Printf("WARNING: db.password already exists in secrets.yml; DB_PASSWORD is ignored")
		} else {
			cfg.Server.Database.Password = dbPassword
			setConfigPath(secretValues, "db.password", dbPassword)
			secretsChanged = true
			sources["db.password"] = "environment DB_PASSWORD"
		}
	}
	if dbToken != "" {
		if cfg.Server.Database.Driver != "libsql" {
			log.Printf("WARNING: DB_TOKEN requires the libsql database driver; it is ignored")
		} else if cfg.Server.Database.Token != "" && cfg.Server.Database.Token != dbToken {
			log.Printf("WARNING: db.token already exists in secrets.yml; DB_TOKEN is ignored")
		} else {
			cfg.Server.Database.Token = dbToken
			setConfigPath(secretValues, "db.token", dbToken)
			secretsChanged = true
			sources["db.token"] = "environment DB_TOKEN"
		}
	}
	return len(serverValues) > 0, secretsChanged
}

func seedCacheEnvironment(cfg *Config, sources map[string]string, serverValues, secretValues map[string]interface{}) (bool, bool) {
	cacheURL := strings.TrimSpace(os.Getenv("CACHE_URL"))
	cacheType := strings.TrimSpace(os.Getenv("CACHE_TYPE"))
	cacheHost := strings.TrimSpace(os.Getenv("CACHE_HOST"))
	cachePort := strings.TrimSpace(os.Getenv("CACHE_PORT"))
	cacheDB := strings.TrimSpace(os.Getenv("CACHE_DB"))
	cacheUser := strings.TrimSpace(os.Getenv("CACHE_USER"))
	cachePassword := os.Getenv("CACHE_PASSWORD")
	separateNames := setEnvironmentNames("CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD")
	if cacheURL != "" && len(separateNames) > 0 {
		log.Printf("WARNING: CACHE_URL is set; ignoring %s", strings.Join(separateNames, ", "))
	}
	if cacheSettingSaved(sources) {
		if ignored := cacheEnvironmentDifferences(cfg, cacheURL, cacheType, cacheHost, cachePort, cacheDB, cacheUser, cachePassword); len(ignored) > 0 {
			log.Printf("WARNING: init-only cache environment variables differ from saved settings; saved values are used: %s", strings.Join(ignored, ", "))
		}
		return false, false
	}
	if cacheURL != "" {
		cfg.Server.Database.CacheServer.URL = cacheURL
		if cacheType := cacheTypeForURL(cacheURL); cacheType != "" {
			cfg.Server.Database.CacheServer.Type = cacheType
			setConfigPath(serverValues, "db.cache.type", cacheType)
		}
		if configURLHasCredential(cacheURL) {
			setConfigPath(secretValues, "db.cache.url", cacheURL)
			sources["db.cache.url"] = "environment CACHE_URL"
			return !configURLHasCredential(cacheURL), true
		}
		setConfigPath(serverValues, "db.cache.url", cacheURL)
		sources["db.cache.url"] = "environment CACHE_URL"
		return true, false
	}
	if len(separateNames) == 0 {
		return false, false
	}
	typeValue := strings.ToLower(cacheType)
	if typeValue == "" && cacheHost != "" {
		typeValue = "valkey"
	}
	if typeValue == "" {
		typeValue = cfg.Server.Database.CacheServer.Type
	}
	switch typeValue {
	case "memory", "none", "redis", "valkey":
	default:
		log.Printf("WARNING: invalid environment value CACHE_TYPE; keeping the configured cache type")
		return false, false
	}
	cfg.Server.Database.CacheServer.Type = typeValue
	setConfigPath(serverValues, "db.cache.type", typeValue)
	sources["db.cache.type"] = "environment CACHE_TYPE"
	if cacheHost != "" {
		cfg.Server.Database.CacheServer.Host = cacheHost
		setConfigPath(serverValues, "db.cache.host", cacheHost)
		sources["db.cache.host"] = "environment CACHE_HOST"
	}
	if cachePort != "" {
		value, err := strconv.Atoi(cachePort)
		if err != nil || value < 1 || value > 65535 {
			log.Printf("WARNING: invalid environment value CACHE_PORT; using the default port")
		} else {
			cfg.Server.Database.CacheServer.Port = value
			setConfigPath(serverValues, "db.cache.port", value)
			sources["db.cache.port"] = "environment CACHE_PORT"
		}
	}
	if cacheDB != "" {
		value, err := strconv.Atoi(cacheDB)
		if err != nil || value < 0 {
			log.Printf("WARNING: invalid environment value CACHE_DB; using the default database index")
		} else {
			cfg.Server.Database.CacheServer.DB = value
			setConfigPath(serverValues, "db.cache.db", value)
			sources["db.cache.db"] = "environment CACHE_DB"
		}
	}
	if cacheUser != "" {
		cfg.Server.Database.CacheServer.Username = cacheUser
		setConfigPath(serverValues, "db.cache.user", cacheUser)
		sources["db.cache.user"] = "environment CACHE_USER"
	}
	secretsChanged := false
	if cachePassword != "" {
		cfg.Server.Database.CacheServer.Password = cachePassword
		setConfigPath(secretValues, "db.cache.password", cachePassword)
		sources["db.cache.password"] = "environment CACHE_PASSWORD"
		secretsChanged = true
	}
	return true, secretsChanged
}

func databaseSettingSaved(sources map[string]string) bool {
	for _, key := range []string{"db.url", "db.driver", "db.token", "db.host", "db.port", "db.name", "db.username", "db.password", "db.tls.mode", "db.tls.ca", "db.tls.cert", "db.tls.key"} {
		if _, exists := sources[key]; exists {
			return true
		}
	}
	return false
}

func cacheSettingSaved(sources map[string]string) bool {
	for _, key := range []string{"db.cache.url", "db.cache.type", "db.cache.host", "db.cache.port", "db.cache.db", "db.cache.user", "db.cache.password", "db.cache.tls.mode", "db.cache.tls.ca", "db.cache.tls.cert", "db.cache.tls.key"} {
		if _, exists := sources[key]; exists {
			return true
		}
	}
	return false
}

func databaseEnvironmentDifferences(cfg *Config, databaseURL, dbType, dbHost, dbPort, dbName, dbUser, dbPassword, dbToken string) []string {
	var different []string
	if databaseURL != "" {
		cleanURL, urlToken, _ := normalizeLibSQLURLToken(databaseURL)
		if cleanURL != cfg.Server.Database.URL || (urlToken != "" && urlToken != cfg.Server.Database.Token) {
			different = append(different, "DATABASE_URL")
		}
	}
	if dbType != "" && normalizeDatabaseDriver(dbType, "") != cfg.Server.Database.Driver {
		different = append(different, "DB_TYPE")
	}
	if dbHost != "" {
		matches := false
		switch cfg.Server.Database.Driver {
		case "libsql":
			want := dbHost
			if !strings.Contains(want, "://") {
				want = (&url.URL{Scheme: "libsql", Host: want}).String()
			}
			matches = want == cfg.Server.Database.URL
		case "sqlite":
			matches = dbHost == cfg.Server.Database.URL
		default:
			matches = cfg.Server.Database.Host == dbHost
		}
		if !matches {
			different = append(different, "DB_HOST")
		}
	}
	if dbPort != "" && dbPort != cfg.Server.Database.Port {
		different = append(different, "DB_PORT")
	}
	if dbName != "" && dbName != cfg.Server.Database.Name {
		different = append(different, "DB_NAME")
	}
	if dbUser != "" && dbUser != cfg.Server.Database.Username {
		different = append(different, "DB_USER")
	}
	if dbPassword != "" && dbPassword != cfg.Server.Database.Password {
		different = append(different, "DB_PASSWORD")
	}
	if dbToken != "" && dbToken != cfg.Server.Database.Token {
		different = append(different, "DB_TOKEN")
	}
	return different
}

func cacheEnvironmentDifferences(cfg *Config, cacheURL, cacheType, cacheHost, cachePort, cacheDB, cacheUser, cachePassword string) []string {
	var different []string
	if cacheURL != "" && cacheURL != cfg.Server.Database.CacheServer.URL {
		different = append(different, "CACHE_URL")
	}
	if cacheType != "" && strings.ToLower(cacheType) != cfg.Server.Database.CacheServer.Type {
		different = append(different, "CACHE_TYPE")
	}
	if cacheHost != "" && cacheHost != cfg.Server.Database.CacheServer.Host {
		different = append(different, "CACHE_HOST")
	}
	if cachePort != "" {
		port, err := strconv.Atoi(cachePort)
		if err != nil || port != cfg.Server.Database.CacheServer.Port {
			different = append(different, "CACHE_PORT")
		}
	}
	if cacheDB != "" {
		database, err := strconv.Atoi(cacheDB)
		if err != nil || database != cfg.Server.Database.CacheServer.DB {
			different = append(different, "CACHE_DB")
		}
	}
	if cacheUser != "" && cacheUser != cfg.Server.Database.CacheServer.Username {
		different = append(different, "CACHE_USER")
	}
	if cachePassword != "" && cachePassword != cfg.Server.Database.CacheServer.Password {
		different = append(different, "CACHE_PASSWORD")
	}
	return different
}

func setEnvironmentNames(names ...string) []string {
	var set []string
	for _, name := range names {
		if os.Getenv(name) != "" {
			set = append(set, name)
		}
	}
	return set
}

func cacheTypeForURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	switch strings.ToLower(parsed.Scheme) {
	case "redis", "rediss":
		return "redis"
	case "valkey", "valkeys", "unix":
		return "valkey"
	default:
		return ""
	}
}

func mergeAndWriteConfigFile(path string, additions map[string]interface{}, header string) error {
	values := make(map[string]interface{})
	if data, err := os.ReadFile(path); err == nil {
		decoded, invalid, decodeErr := decodeConfigYAML(data)
		if decodeErr != nil || len(invalid) > 0 {
			return fmt.Errorf("refusing to replace invalid config file %s", path)
		}
		values = decoded
	} else if !os.IsNotExist(err) {
		return err
	}
	mergeConfigMaps(values, additions)
	data, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	if header != "" {
		data = append([]byte(header), data...)
	}
	return writeConfigAtomically(path, data, 0o600)
}

func writeConfigAtomically(path string, data []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	tmp, err := os.CreateTemp(directory, ".config-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := io.Copy(tmp, bytes.NewReader(data)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	dir, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	if err := dir.Sync(); err != nil && runtime.GOOS != "windows" {
		return err
	}
	return nil
}

type invalidConfigKey struct {
	line int
	key  string
}

func configMap(cfg *Config) (map[string]interface{}, error) {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshaling config defaults: %w", err)
	}
	var result map[string]interface{}
	if err := yaml.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("reading config defaults: %w", err)
	}
	return result, nil
}

var environmentReference = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(:-([^}]*))?\}`)

func expandConfigEnvironment(values map[string]interface{}) {
	var expand func(interface{}) interface{}
	expand = func(value interface{}) interface{} {
		switch typed := value.(type) {
		case string:
			return environmentReference.ReplaceAllStringFunc(typed, func(reference string) string {
				parts := environmentReference.FindStringSubmatch(reference)
				current, exists := os.LookupEnv(parts[1])
				if !exists || current == "" {
					if parts[2] != "" {
						return parts[3]
					}
					return ""
				}
				return current
			})
		case map[string]interface{}:
			for key, child := range typed {
				typed[key] = expand(child)
			}
			return typed
		case []interface{}:
			for index, child := range typed {
				typed[index] = expand(child)
			}
			return typed
		default:
			return value
		}
	}
	for key, value := range values {
		values[key] = expand(value)
	}
}

func applyConfigFile(path string, current, defaults map[string]interface{}, secret bool, sources map[string]string, previous, snapshots *FileSnapshots, unknownWarnings map[string]struct{}) map[string]interface{} {
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return current
	}
	if err != nil || !info.Mode().IsRegular() {
		log.Printf("WARNING: ignoring non-regular config file %s", path)
		return current
	}
	if info.Mode().Perm() != 0o600 {
		if err := os.Chmod(path, 0o600); err != nil {
			log.Printf("WARNING: ignoring config file %s with unsafe permissions: %v", path, err)
			return current
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		log.Printf("WARNING: ignoring unreadable config file %s: %v", path, err)
		return current
	}
	values, invalid, err := decodeConfigYAML(data)
	canRewriteUnknownKeys := true
	if err != nil {
		canRewriteUnknownKeys = false
		recordConfigRejection(snapshots, path, malformedConfigKeys(data))
		if previous != nil {
			if lastGood, exists := previous.files[path]; exists {
				data = append([]byte(nil), lastGood...)
				values, invalid, err = decodeConfigYAML(data)
				if err == nil {
					log.Printf("WARNING: config file %s is invalid; retaining its last good copy", path)
				}
			}
		}
		if err != nil {
			log.Printf("WARNING: ignoring invalid config file %s: %v", path, err)
			return current
		}
	}
	if audit, ok := getConfigPath(values, "logging.audit_log.compress"); ok && audit == "" {
		deleteConfigPath(values, "logging.audit_log.compress")
	}
	pruneEmptyConfigMaps(values)
	unknown := unknownConfigKeys(values, defaults, "")
	if !secret && len(unknown) > 0 {
		for _, key := range unknown {
			deleteConfigPath(values, key)
		}
		pruneEmptyConfigMaps(values)
		if canRewriteUnknownKeys {
			if rewritten, rewriteErr := rewriteConfigWithoutUnknownKeys(path, data, unknown); rewriteErr == nil && rewritten != nil {
				data = rewritten
			}
		}
	}
	snapshots.files[path] = append([]byte(nil), data...)
	invalid = append(invalid, validateConfigTypes(values, defaults, configValueLines(data))...)
	if len(invalid) > 0 {
		keys := make([]string, 0, len(invalid))
		for _, item := range invalid {
			keys = append(keys, item.key)
		}
		recordConfigRejection(snapshots, path, keys)
	}
	for _, key := range configLeafPaths(values, "") {
		if winner, exists := sources[key]; exists && winner != path {
			if IsTruthy(os.Getenv("DEBUG")) {
				log.Printf("DEBUG: config key %s from %s overrides %s", key, path, winner)
			}
		}
		sources[key] = path
	}
	mergeConfigMaps(current, values)
	for _, item := range invalid {
		resetConfigPath(current, defaults, item.key)
		delete(sources, item.key)
		log.Printf("WARNING: invalid config value in %s:%d for %s; using default", path, item.line, item.key)
	}
	if !secret {
		log.Printf("INFO: loaded config file %s", path)
	}
	return current
}

func unknownConfigKeys(values, defaults map[string]interface{}, parent string) []string {
	var unknown []string
	for key, value := range values {
		path := key
		if parent != "" {
			path = parent + "." + key
		}
		defaultValue, exists := defaults[key]
		if strings.HasSuffix(path, ".webhooks") {
			if webhooks, ok := value.(map[string]interface{}); ok {
				for transport := range webhooks {
					base := strings.TrimSuffix(transport, "_secret")
					if !IsBuiltInWebhookTransport(base) {
						unknown = append(unknown, path+"."+transport)
					}
				}
				continue
			}
		}
		if !exists {
			if !isConfigSecret(path, value) {
				unknown = append(unknown, path)
			}
			continue
		}
		valueMap, valueIsMap := value.(map[string]interface{})
		defaultMap, defaultIsMap := defaultValue.(map[string]interface{})
		if valueIsMap && defaultIsMap && len(defaultMap) > 0 {
			unknown = append(unknown, unknownConfigKeys(valueMap, defaultMap, path)...)
		}
	}
	sort.Strings(unknown)
	return unknown
}

func rewriteConfigWithoutUnknownKeys(path string, original []byte, keys []string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(original, &document); err != nil || len(document.Content) == 0 {
		if err == nil {
			err = fmt.Errorf("configuration document is empty")
		}
		return nil, err
	}
	for _, key := range keys {
		removeConfigNodePath(document.Content[0], strings.Split(key, "."))
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return nil, err
	}
	if err := writeConfigAtomically(path+".bak", original, 0o600); err != nil {
		return nil, err
	}
	if err := writeConfigAtomically(path, encoded, 0o600); err != nil {
		return nil, err
	}
	return encoded, nil
}

func removeConfigNodePath(node *yaml.Node, parts []string) bool {
	if node == nil || node.Kind != yaml.MappingNode || len(parts) == 0 {
		return false
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		keyNode := node.Content[index]
		if keyNode.Value != parts[0] {
			continue
		}
		if len(parts) > 1 {
			return removeConfigNodePath(node.Content[index+1], parts[1:])
		}
		removed := node.Content[index : index+2]
		if index+2 < len(node.Content) && removed[0].HeadComment != "" {
			node.Content[index+2].HeadComment = strings.TrimSpace(removed[0].HeadComment + "\n" + node.Content[index+2].HeadComment)
		}
		node.Content = append(node.Content[:index], node.Content[index+2:]...)
		return true
	}
	return false
}

func recordConfigRejection(snapshots *FileSnapshots, path string, keys []string) {
	if snapshots == nil {
		return
	}
	keys = append([]string(nil), keys...)
	sort.Strings(keys)
	unique := keys[:0]
	for _, key := range keys {
		if key == "" || (len(unique) > 0 && unique[len(unique)-1] == key) {
			continue
		}
		unique = append(unique, key)
	}
	snapshots.rejected = append(snapshots.rejected, ConfigRejection{SourceFile: filepath.Base(path), Keys: unique})
}

func malformedConfigKeys(data []byte) []string {
	type keyLevel struct {
		indent int
		path   string
	}
	var stack []keyLevel
	var keys []string
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "-") {
			continue
		}
		indent := len(line) - len(trimmed)
		colon := strings.IndexByte(trimmed, ':')
		if colon <= 0 {
			continue
		}
		key := strings.TrimSpace(strings.Trim(trimmed[:colon], "\"'"))
		if key == "" {
			continue
		}
		valid := true
		for _, char := range key {
			if char != '_' && char != '-' && (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		fullKey := key
		if len(stack) > 0 {
			fullKey = stack[len(stack)-1].path + "." + key
		}
		value := strings.TrimSpace(trimmed[colon+1:])
		if value == "" || strings.HasPrefix(value, "#") {
			stack = append(stack, keyLevel{indent: indent, path: fullKey})
			continue
		}
		keys = append(keys, fullKey)
	}
	sort.Strings(keys)
	unique := keys[:0]
	for _, key := range keys {
		if len(unique) == 0 || unique[len(unique)-1] != key {
			unique = append(unique, key)
		}
	}
	return unique
}

func configValueLines(data []byte) map[string]int {
	var document yaml.Node
	if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 {
		return nil
	}
	lines := make(map[string]int)
	var walk func(*yaml.Node, string)
	walk = func(node *yaml.Node, parent string) {
		if node.Kind == yaml.MappingNode {
			for index := 0; index+1 < len(node.Content); index += 2 {
				key, value := node.Content[index], node.Content[index+1]
				path := key.Value
				if parent != "" {
					path = parent + "." + path
				}
				lines[path] = value.Line
				walk(value, path)
			}
		}
	}
	walk(document.Content[0], "")
	return lines
}

func validateConfigTypes(values, defaults map[string]interface{}, lines map[string]int) []invalidConfigKey {
	invalid := make([]invalidConfigKey, 0)
	var walk func(interface{}, interface{}, string)
	walk = func(value, defaultValue interface{}, path string) {
		line := lines[path]
		if line == 0 {
			line = 1
		}
		if defaultValue == nil {
			return
		}
		switch expected := defaultValue.(type) {
		case map[string]interface{}:
			actual, ok := value.(map[string]interface{})
			if !ok {
				invalid = append(invalid, invalidConfigKey{line: line, key: path})
				return
			}
			for key, child := range actual {
				fallback, known := expected[key]
				if known {
					childPath := key
					if path != "" {
						childPath = path + "." + key
					}
					walk(child, fallback, childPath)
				}
			}
		case []interface{}:
			actual, ok := value.([]interface{})
			if !ok {
				invalid = append(invalid, invalidConfigKey{line: line, key: path})
				return
			}
			if len(expected) > 0 {
				for _, child := range actual {
					if !sameConfigType(child, expected[0]) {
						invalid = append(invalid, invalidConfigKey{line: line, key: path})
						return
					}
				}
			}
		default:
			if path == "web.cors" {
				switch value.(type) {
				case string, []interface{}, map[string]interface{}:
					return
				}
			}
			if path == "server.port" && isIntegerConfigValue(value) {
				return
			}
			if path == "server.csrf.secure" || path == "web.csrf.secure" {
				if _, ok := value.(bool); ok {
					return
				}
			}
			if !sameConfigType(value, defaultValue) {
				invalid = append(invalid, invalidConfigKey{line: line, key: path})
			}
		}
	}
	for key, value := range values {
		if fallback, known := defaults[key]; known {
			walk(value, fallback, key)
		}
	}
	sort.Slice(invalid, func(i, j int) bool { return invalid[i].key < invalid[j].key })
	return invalid
}

func isIntegerConfigValue(value interface{}) bool {
	switch value.(type) {
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return true
	default:
		return false
	}
}

func sameConfigType(value, defaultValue interface{}) bool {
	switch defaultValue.(type) {
	case bool:
		_, ok := value.(bool)
		return ok
	case int, int8, int16, int32, int64:
		_, ok := value.(int)
		return ok
	case uint, uint8, uint16, uint32, uint64:
		_, ok := value.(uint64)
		return ok
	case float32, float64:
		switch value.(type) {
		case int, float64:
			return true
		default:
			return false
		}
	case string:
		_, ok := value.(string)
		return ok
	default:
		return reflect.TypeOf(value) == reflect.TypeOf(defaultValue)
	}
}

func loadAreaFiles(configDir string, current, defaults map[string]interface{}, sources map[string]string, previous, snapshots *FileSnapshots, unknownWarnings map[string]struct{}) (map[string]interface{}, error) {
	areaDir := ConfigAreaDir(configDir)
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		log.Printf("WARNING: config area directory unavailable at %s: %v", areaDir, err)
		return current, nil
	}
	if err := os.Chmod(areaDir, 0o700); err != nil {
		log.Printf("WARNING: could not set %s mode to 0700: %v", areaDir, err)
	}
	entries, err := os.ReadDir(areaDir)
	if err != nil {
		log.Printf("WARNING: reading config area directory %s: %v", areaDir, err)
		return current, nil
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, ".orig") {
			continue
		}
		if ext := strings.ToLower(filepath.Ext(name)); ext != ".yml" && ext != ".yaml" {
			continue
		}
		path := filepath.Join(areaDir, name)
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			log.Printf("WARNING: ignoring config area file %s: %v", path, err)
			continue
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.Mode().IsRegular() {
			log.Printf("WARNING: ignoring non-regular config area file %s", path)
			continue
		}
		linkInfo, linkErr := os.Lstat(path)
		if linkErr != nil {
			log.Printf("WARNING: ignoring config area file %s: %v", path, linkErr)
			continue
		}
		if info.Mode().Perm() != 0o600 && linkInfo.Mode()&os.ModeSymlink != 0 {
			log.Printf("WARNING: ignoring symlinked config area file %s with unsafe permissions", path)
			continue
		}
		if info.Mode().Perm() != 0o600 && linkInfo.Mode()&os.ModeSymlink == 0 {
			if err := os.Chmod(resolved, 0o600); err != nil {
				if info.Mode().Perm()&0o022 != 0 {
					log.Printf("WARNING: ignoring config area file %s with unsafe permissions: %v", path, err)
					continue
				}
				log.Printf("WARNING: using read-only config area file %s: %v", path, err)
			}
		}
		current = applyConfigFile(path, current, defaults, false, sources, previous, snapshots, unknownWarnings)
	}
	return current, nil
}

func decodeConfigYAML(data []byte) (map[string]interface{}, []invalidConfigKey, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, nil, err
	}
	if len(document.Content) == 0 {
		return map[string]interface{}{}, nil, nil
	}
	root := document.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, nil, fmt.Errorf("configuration root must be a mapping at line %d", root.Line)
	}
	invalid := make(map[string]invalidConfigKey)
	value, err := decodeConfigNode(root, "", invalid)
	if err != nil {
		return nil, nil, err
	}
	result, ok := value.(map[string]interface{})
	if !ok {
		return nil, nil, fmt.Errorf("configuration root must be a mapping at line %d", root.Line)
	}
	invalidKeys := make([]invalidConfigKey, 0, len(invalid))
	for _, item := range invalid {
		invalidKeys = append(invalidKeys, item)
	}
	sort.Slice(invalidKeys, func(i, j int) bool { return invalidKeys[i].key < invalidKeys[j].key })
	return result, invalidKeys, nil
}

func decodeConfigNode(node *yaml.Node, parent string, invalid map[string]invalidConfigKey) (interface{}, error) {
	switch node.Kind {
	case yaml.MappingNode:
		result := make(map[string]interface{}, len(node.Content)/2)
		seen := make(map[string]bool, len(node.Content)/2)
		for index := 0; index+1 < len(node.Content); index += 2 {
			keyNode, valueNode := node.Content[index], node.Content[index+1]
			if keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" {
				return nil, fmt.Errorf("configuration key must be a string at line %d", keyNode.Line)
			}
			key := keyNode.Value
			path := key
			if parent != "" {
				path = parent + "." + key
			}
			if seen[key] {
				invalid[path] = invalidConfigKey{line: keyNode.Line, key: path}
				continue
			}
			seen[key] = true
			if valueNode.Tag == "!!null" {
				invalid[path] = invalidConfigKey{line: valueNode.Line, key: path}
				continue
			}
			value, err := decodeConfigNode(valueNode, path, invalid)
			if err != nil {
				return nil, err
			}
			result[key] = value
		}
		return result, nil
	case yaml.SequenceNode:
		result := make([]interface{}, 0, len(node.Content))
		for _, child := range node.Content {
			value, err := decodeConfigNode(child, parent, invalid)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		}
		return result, nil
	case yaml.AliasNode:
		if node.Alias == nil {
			return nil, fmt.Errorf("invalid alias at line %d", node.Line)
		}
		return decodeConfigNode(node.Alias, parent, invalid)
	case yaml.ScalarNode:
		var value interface{}
		if err := node.Decode(&value); err != nil {
			return nil, err
		}
		return value, nil
	default:
		return nil, fmt.Errorf("unsupported YAML node at line %d", node.Line)
	}
}

func mergeConfigMaps(dst, src map[string]interface{}) {
	for key, value := range src {
		if next, ok := value.(map[string]interface{}); ok {
			if current, ok := dst[key].(map[string]interface{}); ok {
				mergeConfigMaps(current, next)
				continue
			}
		}
		dst[key] = cloneConfigValue(value)
	}
}

func resetConfigPath(target, defaults map[string]interface{}, dotted string) {
	parts := strings.Split(dotted, ".")
	current, fallback := target, defaults
	for _, part := range parts[:len(parts)-1] {
		next, ok := current[part].(map[string]interface{})
		if !ok {
			next = make(map[string]interface{})
			current[part] = next
		}
		current = next
		defaultNext, ok := fallback[part].(map[string]interface{})
		if !ok {
			fallback = nil
		} else {
			fallback = defaultNext
		}
	}
	key := parts[len(parts)-1]
	if fallback != nil {
		if value, ok := fallback[key]; ok {
			current[key] = cloneConfigValue(value)
			return
		}
	}
	delete(current, key)
}

func cloneConfigValue(value interface{}) interface{} {
	switch typed := value.(type) {
	case map[string]interface{}:
		result := make(map[string]interface{}, len(typed))
		for key, child := range typed {
			result[key] = cloneConfigValue(child)
		}
		return result
	case []interface{}:
		result := make([]interface{}, len(typed))
		for index, child := range typed {
			result[index] = cloneConfigValue(child)
		}
		return result
	default:
		return value
	}
}

func removeNullConfigValues(values map[string]interface{}) {
	for key, value := range values {
		if value == nil {
			delete(values, key)
			continue
		}
		if nested, ok := value.(map[string]interface{}); ok {
			removeNullConfigValues(nested)
		}
	}
}
