package config

import (
	"bytes"
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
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
	"time"

	"github.com/apimgr/casman/src/scheduler"
	"github.com/apimgr/casman/src/secret"
	"github.com/apimgr/casman/src/ssl"
	"gopkg.in/yaml.v3"
)

const serverConfigHeader = "# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\n"

func migrateConfigLayout(configDir string) error {
	return migrateConfigLayoutWithSchedulePersistence(configDir, true)
}

func migrateConfigLayoutWithSchedulePersistence(configDir string, persistMissingSchedules bool) error {
	if _, err := prepareConfigAreaDir(configDir); err != nil {
		return err
	}
	serverPath := filepath.Join(configDir, "server.yml")
	legacyPath := filepath.Join(configDir, "server.yaml")
	if _, err := os.Stat(serverPath); os.IsNotExist(err) {
		if legacyInfo, legacyErr := os.Lstat(legacyPath); legacyErr == nil {
			if legacyInfo.Mode()&os.ModeSymlink != 0 || !legacyInfo.Mode().IsRegular() {
				return fmt.Errorf("legacy config path %s is not a regular file", legacyPath)
			}
			if err := os.Chmod(legacyPath, 0o600); err != nil {
				return err
			}
			if err := os.Rename(legacyPath, serverPath); err != nil {
				return err
			}
		} else if legacyErr != nil && !os.IsNotExist(legacyErr) {
			return legacyErr
		}
	}
	_, err := os.ReadFile(serverPath)
	if os.IsNotExist(err) {
		if persistMissingSchedules {
			if scheduleErr := ensureRandomizedTaskSchedules(serverPath); scheduleErr != nil {
				return scheduleErr
			}
		}
		if err := migrateLegacyGeoIPEnabledAreaFiles(configDir); err != nil {
			return err
		}
		return migrateLegacyAreaConfigKeys(configDir)
	}
	if err != nil {
		return err
	}
	data, err := os.ReadFile(serverPath)
	if err != nil {
		return err
	}
	preMigrationValues, _, decodeErr := decodeConfigYAML(data)
	if decodeErr == nil && hasLegacyEncryptedDNSValue(preMigrationValues) {
		if err := copyPrivateFile(serverPath, serverPath+".bak"); err != nil {
			return err
		}
		if _, err := migrateEncryptedLegacyDNSConfig(configDir, preMigrationValues); err != nil {
			return err
		}
	}
	if err := ensureRandomizedTaskSchedules(serverPath); err != nil {
		return err
	}
	data, err = os.ReadFile(serverPath)
	if err != nil {
		return err
	}
	values, _, err := decodeConfigYAML(data)
	if err != nil {
		return nil
	}
	if hasLegacyEncryptedDNSValue(values) {
		if err := copyPrivateFile(serverPath, serverPath+".bak"); err != nil {
			return err
		}
	}
	changed := normalizeLegacyDatabase(values)
	dnsChanged, err := migrateEncryptedLegacyDNSConfig(configDir, values)
	if err != nil {
		return err
	}
	changed = dnsChanged || changed
	changed = migrateLegacyConfigKeys(values) || changed
	if changed {
		if err := rewriteMigratedConfigFile(serverPath, values); err != nil {
			return err
		}
	}
	if err := migrateLegacyGeoIPEnabledAreaFiles(configDir); err != nil {
		return err
	}
	return migrateLegacyAreaConfigKeys(configDir)
}

func ensureRandomizedTaskSchedules(serverPath string) error {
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
	migrated := migrateLegacySchedulerSchedules(values)
	migrated = migrateSchedulerTasks(values) || migrated
	ids := []string{"geoip_update", "blocklist_update", "cve_update", "update_check"}
	legacy := map[string]string{"geoip_update": "0 3 * * 0", "blocklist_update": "0 4 * * *", "cve_update": "0 5 * * *", "update_check": "0 6 * * *"}
	used := map[int]struct{}{0: {}, 60: {}, 120: {}}
	changed := migrated
	for _, id := range ids {
		path := "scheduler." + id
		taskValue, exists := getConfigPath(values, path)
		task, ok := taskValue.(map[string]interface{})
		if !exists || !ok {
			task = map[string]interface{}{}
			setConfigPath(values, path, task)
			changed = true
		}
		rawSchedule, scheduleExists := task["schedule"]
		schedule, hasSchedule := rawSchedule.(string)
		if scheduleExists && (!hasSchedule || schedule != legacy[id]) {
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
	if migrated && err == nil {
		if err := copyPrivateFile(serverPath, serverPath+".bak"); err != nil {
			return fmt.Errorf("back up legacy scheduler settings: %w", err)
		}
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

func rewriteMigratedConfigFile(path string, values map[string]interface{}) error {
	if err := copyPrivateFile(path, path+".bak"); err != nil {
		return err
	}
	encoded, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	return writeConfigAtomically(path, encoded, 0o600)
}

func migrateLegacyAreaConfigKeys(configDir string) error {
	areaDir := ConfigAreaDir(configDir)
	entries, err := os.ReadDir(areaDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, ".orig") || strings.HasSuffix(name, "~") {
			continue
		}
		ext := strings.ToLower(filepath.Ext(name))
		if ext != ".yml" && ext != ".yaml" {
			continue
		}
		path := filepath.Join(areaDir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		values, _, err := decodeConfigYAML(data)
		if err != nil {
			continue
		}
		changed := normalizeLegacyDatabase(values)
		if migrateLegacyConfigKeys(values) {
			changed = true
		}
		if !changed {
			continue
		}
		if err := rewriteMigratedConfigFile(path, values); err != nil {
			if os.IsPermission(err) || strings.Contains(strings.ToLower(err.Error()), "read-only file system") {
				warnConfigAreaOnce(configDir+"\x00legacy-readonly", "WARNING: legacy configuration keys remain in read-only configuration files")
				continue
			}
			return err
		}
	}
	return nil
}

func migrateLegacyGeoIPEnabledAreaFiles(configDir string) error {
	areaDir := ConfigAreaDir(configDir)
	entries, err := os.ReadDir(areaDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	root, err := filepath.EvalSymlinks(areaDir)
	if err != nil {
		return err
	}
	root, err = filepath.Abs(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yml" && ext != ".yaml" {
			continue
		}
		path := filepath.Join(areaDir, entry.Name())
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			continue
		}
		resolved, err = filepath.Abs(resolved)
		if err != nil || (resolved != root && !strings.HasPrefix(resolved, root+string(os.PathSeparator))) {
			continue
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(resolved)
		if err != nil {
			return err
		}
		values, invalid, err := decodeConfigYAML(data)
		if err != nil || len(invalid) != 0 || !deleteConfigPathIfPresent(values, "server.geoip.enabled") {
			continue
		}
		if err := copyPrivateFile(resolved, resolved+".bak"); err != nil {
			return err
		}
		pruneEmptyConfigMaps(values)
		encoded, err := yaml.Marshal(values)
		if err != nil {
			return err
		}
		if err := writeConfigAtomically(resolved, encoded, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func hasLegacyEncryptedDNSValue(values map[string]interface{}) bool {
	for _, path := range []string{"server.ssl.dns01.credentials_encrypted", "server.ssl.letsencrypt.credentials_encrypted"} {
		if _, exists := getConfigPath(values, path); exists {
			return true
		}
	}
	return false
}

func migrateLegacyConfigKeys(values map[string]interface{}) bool {
	changed := migrateLegacyBackupEncryptionPassword(values)
	for _, item := range []struct{ old, new string }{
		{"server.pidfile", "server.pid"},
		{"server.title", "server.branding.title"},
		{"server.description", "server.branding.description"},
		{"server.admin.email", "server.contact.admin.email"},
		{"server.admin.path", ""},
		{"server.admin.password", ""},
		{"server.admin.token", ""},
		{"server.admin.username", ""},
		{"data.cve.api_key", ""},
		{"server.seo.opengraph.image", "server.seo.og_image"},
		{"server.seo.opengraph.description", ""},
		{"server.seo.twitter.site", "server.seo.twitter_handle"},
		{"server.branding.logo_url", "server.branding.logo"},
		{"server.branding.favicon_url", "server.branding.favicon"},
		{"server.branding.primary_color", "web.ui.accent"},
		{"server.branding.theme_color", ""},
		{"server.branding.source_code_url", ""},
		{"web.favicon_url", "server.branding.favicon"},
		{"web.ui.favicon", "server.branding.favicon"},
		{"web.ui.logo", "server.branding.logo"},
		{"server.admin.two_factor.enabled", ""},
		{"server.admin.two_factor.secret", ""},
		{"server.ssl.dns01.provider", "server.ssl.letsencrypt.dns_provider"},
		{"server.ssl.dns01.credentials", "server.ssl.letsencrypt.dns_credentials"},
		{"server.ssl.letsencrypt.provider", "server.ssl.letsencrypt.dns_provider"},
	} {
		if moveConfigPath(values, item.old, item.new, nil) {
			changed = true
		}
	}
	if moveConfigPathIfEmpty(values, "server.seo.default_title", "server.branding.title") {
		changed = true
	}
	if moveConfigPathIfEmpty(values, "server.seo.default_description", "server.branding.description") {
		changed = true
	}
	if migrateLegacyDNSConfig(values) {
		changed = true
	}
	for _, path := range []string{
		"server.seo.enabled", "server.seo.sitemap.enabled", "server.seo.feed.enabled",
		"server.ssl.letsencrypt.provider",
		"server.ssl.dns01.validated_at",
		"server.ssl.dns01.domain", "server.ssl.dns01.domains", "server.ssl.letsencrypt.validated_at",
		"server.ssl.letsencrypt.domain", "server.ssl.letsencrypt.domains", "server.admin.two_factor",
		"web.llms.enabled", "server.privacy.content", "server.mcp", "server.rate_limit.enabled",
		"server.rate_limit.requests", "server.rate_limit.window", "server.scheduler.enabled",
		"server.maintenance_mode", "server.i18n.auto_detect", "server.i18n.rtl_languages",
		"server.i18n.show_selector", "server.i18n.translations_dir", "server.geoip.dir",
		"server.geoip.databases", "server.geoip.country_mode", "server.geoip.enabled", "server.database.sqlite",
		"server.metrics.endpoint", "server.notifications.email_enabled", "server.notifications.webhook_enabled",
		"server.secret_key", "web.permissions_policy", "web.honor_dnt", "web.robots.ai_bots",
		"server.database.cache.enabled", "server.database.cache.offline_mode",
	} {
		if deleteConfigPathIfPresent(values, path) {
			changed = true
		}
	}
	if migrateLegacyLogConfigPaths(values) {
		changed = true
	}
	if migrateLegacySchedulerSchedules(values) {
		changed = true
	}
	if migrateLegacyPrefix(values, "server.schedule", "server.scheduler", true) {
		changed = true
	}
	for _, item := range []struct{ old, new string }{
		{"server.web.cookie_consent.message", "server.privacy.consent.message"},
		{"server.web.cookie_consent.policy_url", "server.privacy.consent.policy.url"},
	} {
		if moveConfigPath(values, item.old, item.new, nil) {
			changed = true
		}
	}
	if deleteConfigPathIfPresent(values, "server.web.cookie_consent.enabled") {
		changed = true
	}
	if migrateLegacyPrefix(values, "server.web", "web", false) {
		changed = true
	}
	if deleteConfigPathIfPresent(values, "server.admin") {
		changed = true
	}
	if migrateLegacyPrefix(values, "server.security.hsts", "web.hsts", false) {
		changed = true
	}
	if migrateLegacyPrefix(values, "server.security.nel", "web.headers.nel", false) {
		changed = true
	}
	if migrateLegacyPrefix(values, "server.security.headers.clear_site_data", "web.headers.clear_site_data", false) {
		changed = true
	}
	if deleteConfigPathIfPresent(values, "server.security.headers") {
		changed = true
	}
	if migrateLegacyPrefix(values, "server.security.csrf", "server.csrf", false) || migrateLegacyPrefix(values, "web.csrf", "server.csrf", false) {
		changed = true
	}
	if moveConfigPath(values, "server.security_headers.hsts", "web.hsts.enabled", nil) {
		changed = true
	}
	if moveConfigPath(values, "server.security_headers.hsts_max_age", "web.hsts.max_age_seconds", nil) {
		changed = true
	}
	if footer, ok := getConfigPath(values, "server.branding.footer_text"); ok {
		deleteConfigPath(values, "server.branding.footer_text")
		setConfigPath(values, "server.branding.content.footer", map[string]interface{}{"format": "html", "body": "<p>" + html.EscapeString(fmt.Sprint(footer)) + "</p>"})
		changed = true
	}
	if footer, ok := getConfigPath(values, "web.footer.custom_html"); ok {
		moveConfigPath(values, "web.footer.custom_html", "", nil)
		if _, exists := getConfigPath(values, "server.branding.content.footer"); !exists {
			setConfigPath(values, "server.branding.content.footer", map[string]interface{}{"format": "html", "body": fmt.Sprint(footer)})
		}
		changed = true
	}
	for _, page := range []string{"about", "privacy", "terms"} {
		old := "server.pages." + page + ".content"
		newPath := "server.branding.content." + page
		if moveConfigPath(values, old, newPath, nil) {
			if body, ok := getConfigPath(values, newPath); ok {
				setConfigPath(values, newPath, map[string]interface{}{"format": "md", "body": body})
			}
			changed = true
		}
	}
	if legacyHTTPS, exists := getConfigPath(values, "server.https_port"); exists {
		legacyPort, hasPort := getConfigPath(values, "server.port")
		portText, httpsText := fmt.Sprint(legacyPort), fmt.Sprint(legacyHTTPS)
		portNumber, portErr := strconv.Atoi(portText)
		httpsNumber, httpsErr := strconv.Atoi(httpsText)
		currentPorts, currentErr := ParsePortSpec(portText)
		if hasPort && currentErr == nil && len(currentPorts) == 1 && portErr == nil && portNumber > 0 && httpsErr == nil && httpsNumber > 0 {
			setConfigPath(values, "server.port", portText+","+httpsText)
		}
		deleteConfigPath(values, "server.https_port")
		changed = true
	}
	if deleteConfigPathIfPresent(values, "server.security_headers") || deleteConfigPathIfPresent(values, "server.branding.theme_color") {
		changed = true
	}
	if migrateSchedulerTasks(values) {
		changed = true
	}
	if migrateLegacyServerSections(values) {
		changed = true
	}
	if moveConfigPath(values, "metrics.auth.allow_unauthenticated", "metrics.allow_unauthenticated", nil) {
		changed = true
	}
	for _, item := range []struct{ old, canonical string }{
		{"metrics.auth.tokens.prometheus", "metrics.prometheus.token"},
		{"metrics.auth.tokens.grafana", "metrics.grafana.token"},
		{"metrics.auth.tokens.loki", "metrics.loki.token.pull"},
	} {
		if moveConfigPath(values, item.old, item.canonical, nil) {
			changed = true
		}
	}
	pruneEmptyConfigMaps(values)
	return changed
}

func migrateLegacyServerSections(values map[string]interface{}) bool {
	server, ok := values["server"].(map[string]interface{})
	if !ok {
		return false
	}
	identity := map[string]struct{}{
		"address": {}, "api_version": {}, "baseurl": {}, "daemonize": {}, "fqdn": {}, "mode": {},
		"pid": {}, "port": {}, "token": {},
	}
	changed := false
	sections := make([]string, 0, len(server))
	for section := range server {
		sections = append(sections, section)
	}
	sort.Strings(sections)
	for _, section := range sections {
		if _, keep := identity[section]; keep {
			continue
		}
		root := serverSectionRootNames[section]
		if root == "" {
			root = section
		}
		if section == "cors" || section == "csrf" {
			root = "web." + section
		}
		oldPath := "server." + section
		oldValue, exists := getConfigPath(values, oldPath)
		if !exists {
			continue
		}
		if _, isMap := oldValue.(map[string]interface{}); isMap {
			if migrateLegacyPrefix(values, oldPath, root, false) {
				changed = true
			}
			continue
		}
		if moveConfigPath(values, oldPath, root, nil) {
			changed = true
		}
	}
	return changed
}

func migrateLegacyBackupEncryptionPassword(values map[string]interface{}) bool {
	changed := moveConfigPath(values, "server.backup.encryption_password", "backup.encryption.password", nil)
	return moveConfigPath(values, "server.backup.encryption.password", "backup.encryption.password", nil) || changed
}

func migrateLegacySchedulerSchedules(values map[string]interface{}) bool {
	legacy, ok := getConfigPath(values, "server.schedule")
	if !ok {
		return false
	}
	entries, ok := legacy.(map[string]interface{})
	if !ok {
		return false
	}
	known := map[string]struct{}{
		"ssl_renewal": {}, "geoip_update": {}, "blocklist_update": {},
		"cve_update": {}, "update_check": {}, "token_cleanup": {},
		"keyserver_retry": {}, "log_rotation": {}, "backup_daily": {},
		"backup_hourly": {}, "healthcheck_self": {}, "public_ip_refresh": {}, "tor_health": {}, "i2p_health": {},
		"database_check": {}, "disk_check": {},
	}
	changed := false
	warned := false
	for id, raw := range entries {
		if _, isTaskMap := raw.(map[string]interface{}); isTaskMap {
			continue
		}
		changed = true
		schedule, isString := raw.(string)
		_, supported := known[id]
		if !supported || !isString || scheduler.ValidateSchedule(schedule) != nil {
			if !warned {
				log.Printf("WARNING: unknown or malformed legacy scheduler task settings remain in server.yml.bak")
				warned = true
			}
			delete(entries, id)
			continue
		}
		path := "scheduler." + id + ".schedule"
		if _, exists := getConfigPath(values, path); !exists {
			setConfigPath(values, path, schedule)
		}
		delete(entries, id)
	}
	if len(entries) == 0 {
		deleteConfigPath(values, "server.schedule")
	}
	return changed
}

func migrateSchedulerTasks(values map[string]interface{}) bool {
	changed := false
	schedulerValues, ok := values["scheduler"].(map[string]interface{})
	if !ok {
		schedulerValues = make(map[string]interface{})
	}
	legacyScheduler, hasLegacyScheduler := getConfigPath(values, "server.scheduler")
	if oldValues, valid := legacyScheduler.(map[string]interface{}); hasLegacyScheduler && valid {
		oldTasks, hasTasks := oldValues["tasks"].(map[string]interface{})
		if hasTasks {
			mergeSchedulerSettings(schedulerValues, oldTasks)
		}
		oldValuesCopy := make(map[string]interface{}, len(oldValues))
		for key, value := range oldValues {
			if key != "tasks" {
				oldValuesCopy[key] = value
			}
		}
		mergeSchedulerSettings(schedulerValues, oldValuesCopy)
		deleteConfigPath(values, "server.scheduler")
		changed = true
	}
	if oldTasks, hasTasks := schedulerValues["tasks"].(map[string]interface{}); hasTasks {
		mergeSchedulerSettings(schedulerValues, oldTasks)
		delete(schedulerValues, "tasks")
		changed = true
	}
	if len(schedulerValues) > 0 {
		values["scheduler"] = schedulerValues
	}
	taskMap := schedulerValues
	allowed := map[string]struct{}{"enabled": {}, "schedule": {}, "retry_on_fail": {}, "retry_delay": {}, "timeout": {}}
	defaults := defaultSchedulerSettings()
	for taskName, rawTask := range taskMap {
		if taskName == "timezone" || taskName == "catch_up_window" {
			continue
		}
		task, ok := rawTask.(map[string]interface{})
		if !ok {
			continue
		}
		for key := range task {
			if _, exists := allowed[key]; !exists {
				delete(task, key)
				changed = true
			}
		}
		if timeoutText, ok := task["timeout"].(string); ok {
			schedule, hasSchedule := task["schedule"].(string)
			if !hasSchedule {
				if rawDefaults, builtIn := defaults[taskName]; builtIn {
					taskDefaults, _ := rawDefaults.(map[string]interface{})
					schedule, _ = taskDefaults["schedule"].(string)
				}
			}
			if timeout, err := time.ParseDuration(strings.TrimSpace(timeoutText)); err == nil && timeout > 0 && schedule != "" && timeout == scheduler.DefaultTaskTimeout(schedule) {
				delete(task, "timeout")
				changed = true
			}
		}
		if rawDefaults, builtIn := defaults[taskName]; builtIn {
			taskDefaults, _ := rawDefaults.(map[string]interface{})
			isDefault := true
			for key, value := range task {
				defaultValue, exists := taskDefaults[key]
				if key == "schedule" && (taskName == "geoip_update" || taskName == "blocklist_update" || taskName == "cve_update" || taskName == "update_check") {
					isDefault = false
					break
				}
				if !exists || !reflect.DeepEqual(value, defaultValue) {
					isDefault = false
					break
				}
			}
			if isDefault {
				delete(taskMap, taskName)
				changed = true
			}
		}
	}
	if changed {
		pruneEmptyConfigMaps(values)
	}
	return changed
}

func mergeSchedulerSettings(destination, source map[string]interface{}) {
	for key, sourceValue := range source {
		destinationValue, exists := destination[key]
		if !exists {
			destination[key] = sourceValue
			continue
		}
		destinationMap, destinationIsMap := destinationValue.(map[string]interface{})
		sourceMap, sourceIsMap := sourceValue.(map[string]interface{})
		if destinationIsMap && sourceIsMap {
			mergeSchedulerSettings(destinationMap, sourceMap)
		}
	}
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

func migrateLegacyDNSConfig(values map[string]interface{}) bool {
	changed := false
	if old, ok := getConfigPath(values, "server.ssl.dns01"); ok {
		if settings, ok := old.(map[string]interface{}); ok {
			for key, value := range settings {
				switch key {
				case "provider":
					if _, exists := getConfigPath(values, "server.ssl.letsencrypt.dns_provider"); !exists {
						setConfigPath(values, "server.ssl.letsencrypt.dns_provider", value)
					}
				case "validated_at", "domain", "domains":
				case "credentials_encrypted":
					continue
				case "credentials":
					if credentials, ok := value.(map[string]interface{}); ok {
						for name, credential := range credentials {
							path := "server.ssl.letsencrypt.dns_credentials." + name
							if _, exists := getConfigPath(values, path); !exists {
								setConfigPath(values, path, credential)
							}
						}
					}
				default:
					path := "server.ssl.letsencrypt.dns_credentials." + key
					if _, exists := getConfigPath(values, path); !exists {
						setConfigPath(values, path, value)
					}
				}
			}
		}
		deleteConfigPath(values, "server.ssl.dns01")
		changed = true
	}
	for _, path := range []string{"server.ssl.letsencrypt.validated_at", "server.ssl.letsencrypt.domain", "server.ssl.letsencrypt.domains"} {
		if deleteConfigPathIfPresent(values, path) {
			changed = true
		}
	}
	return changed
}

func migrateEncryptedLegacyDNSConfig(configDir string, values map[string]interface{}) (bool, error) {
	legacyPaths := []string{
		"server.ssl.dns01.credentials_encrypted",
		"server.ssl.letsencrypt.credentials_encrypted",
	}
	var legacyValues []string
	for _, path := range legacyPaths {
		if value, exists := getConfigPath(values, path); exists {
			encoded, ok := value.(string)
			if !ok || !strings.HasPrefix(encoded, "enc:v1:") {
				return false, fmt.Errorf("legacy encrypted DNS credentials are invalid")
			}
			legacyValues = append(legacyValues, encoded)
		}
	}
	if len(legacyValues) == 0 {
		return false, nil
	}
	effective, err := legacyEffectiveConfig(configDir, values)
	if err != nil {
		return false, fmt.Errorf("legacy encrypted DNS credentials could not be migrated")
	}
	provider, _ := getConfigPath(effective, "server.ssl.letsencrypt.dns_provider")
	if provider == nil {
		provider, _ = getConfigPath(effective, "server.ssl.dns01.provider")
	}
	if provider == nil {
		provider, _ = getConfigPath(effective, "server.ssl.letsencrypt.provider")
	}
	providerName, ok := provider.(string)
	if !ok || strings.TrimSpace(providerName) == "" {
		return false, fmt.Errorf("legacy encrypted DNS credentials have no configured provider")
	}
	keyValue, _ := getConfigPath(effective, "server.security.encryption_key")
	var key []byte
	if encodedKey, ok := keyValue.(string); ok && encodedKey != "" {
		key, _ = hex.DecodeString(encodedKey)
	}
	if len(key) != 32 {
		var err error
		key, err = secret.ReadEncryptionKey(configDir)
		if err != nil {
			return false, fmt.Errorf("legacy encrypted DNS credentials cannot use the configured encryption key")
		}
	}
	vault, err := secret.NewVault(key)
	if err != nil {
		return false, fmt.Errorf("legacy encrypted DNS credentials cannot use the configured encryption key")
	}
	credentials := make(map[string]string)
	for _, value := range legacyValues {
		ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
		if err != nil {
			return false, fmt.Errorf("legacy encrypted DNS credentials could not be decoded")
		}
		plaintext, err := vault.Decrypt(ciphertext)
		if err != nil {
			return false, fmt.Errorf("legacy encrypted DNS credentials could not be decrypted")
		}
		var decoded map[string]string
		if err := json.Unmarshal(plaintext, &decoded); err != nil || len(decoded) == 0 {
			return false, fmt.Errorf("legacy encrypted DNS credentials are not a non-empty JSON string map")
		}
		for name, credential := range decoded {
			if name == "" || credential == "" {
				return false, fmt.Errorf("legacy encrypted DNS credentials contain an empty field")
			}
			if _, exists := credentials[name]; exists {
				return false, fmt.Errorf("legacy encrypted DNS credentials contain duplicate fields")
			}
			credentials[name] = credential
		}
	}
	if current, exists := getConfigPath(effective, "server.ssl.letsencrypt.dns_credentials"); exists {
		currentMap, ok := current.(map[string]interface{})
		if !ok {
			return false, fmt.Errorf("existing DNS credentials are not a flat map")
		}
		for name := range credentials {
			if _, collision := currentMap[name]; collision {
				return false, fmt.Errorf("legacy encrypted DNS credentials collide with an existing field")
			}
		}
	}
	if err := ssl.ValidateDNSCredentials(providerName, credentials); err != nil {
		return false, fmt.Errorf("legacy encrypted DNS credentials do not match their provider")
	}
	sealed := make(map[string]interface{}, len(credentials))
	for name, value := range credentials {
		ciphertext, err := vault.Encrypt([]byte(value))
		if err != nil {
			return false, fmt.Errorf("legacy encrypted DNS credentials could not be protected")
		}
		sealed[name] = "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
	}
	if existing, exists := getConfigPath(values, "server.ssl.letsencrypt.dns_credentials"); exists {
		mergeConfigMaps(sealed, existing.(map[string]interface{}))
	}
	setConfigPath(values, "server.ssl.letsencrypt.dns_provider", providerName)
	setConfigPath(values, "server.ssl.letsencrypt.dns_credentials", sealed)
	for _, path := range legacyPaths {
		deleteConfigPath(values, path)
	}
	return true, nil
}

func legacyEffectiveConfig(configDir string, serverValues map[string]interface{}) (map[string]interface{}, error) {
	effective := make(map[string]interface{})
	mergeConfigMaps(effective, serverValues)
	areaDir := ConfigAreaDir(configDir)
	entries, err := os.ReadDir(areaDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	paths := make([]string, 0, len(entries)+1)
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || strings.HasSuffix(entry.Name(), ".bak") || strings.HasSuffix(entry.Name(), ".orig") || strings.HasSuffix(entry.Name(), "~") {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext == ".yml" || ext == ".yaml" {
			paths = append(paths, filepath.Join(areaDir, entry.Name()))
		}
	}
	paths = append(paths, filepath.Join(configDir, "secrets.yml"))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		values, _, err := decodeConfigYAML(data)
		if err != nil {
			return nil, err
		}
		mergeConfigMaps(effective, values)
	}
	return effective, nil
}

func moveConfigPathIfEmpty(values map[string]interface{}, oldPath, newPath string) bool {
	value, exists := getConfigPath(values, oldPath)
	if !exists {
		return false
	}
	if current, found := getConfigPath(values, newPath); !found || current == "" {
		setConfigPath(values, newPath, value)
	}
	deleteConfigPath(values, oldPath)
	return true
}

func migrateLegacyPrefix(values map[string]interface{}, oldPrefix, newPrefix string, dropScalarChildren bool) bool {
	oldValue, ok := getConfigPath(values, oldPrefix)
	if !ok {
		return false
	}
	oldMap, isMap := oldValue.(map[string]interface{})
	if !isMap {
		deleteConfigPath(values, oldPrefix)
		return true
	}
	changed := false
	for _, leaf := range configLeafPaths(oldMap, "") {
		value, _ := getConfigPath(oldMap, leaf)
		if dropScalarChildren && !strings.Contains(leaf, ".") {
			deleteConfigPath(oldMap, leaf)
			changed = true
			continue
		}
		newPath := newPrefix + "." + leaf
		if _, exists := getConfigPath(values, newPath); !exists {
			setConfigPath(values, newPath, value)
		}
		deleteConfigPath(oldMap, leaf)
		changed = true
	}
	if len(oldMap) == 0 {
		deleteConfigPath(values, oldPrefix)
	}
	return changed
}

func moveConfigPath(values map[string]interface{}, oldPath, newPath string, transform func(interface{}) interface{}) bool {
	value, exists := getConfigPath(values, oldPath)
	if !exists {
		return false
	}
	if newPath != "" {
		if _, alreadySet := getConfigPath(values, newPath); !alreadySet {
			if transform != nil {
				value = transform(value)
			}
			setConfigPath(values, newPath, value)
		}
	}
	deleteConfigPath(values, oldPath)
	return true
}

func deleteConfigPathIfPresent(values map[string]interface{}, path string) bool {
	if _, exists := getConfigPath(values, path); !exists {
		return false
	}
	deleteConfigPath(values, path)
	return true
}

func migrateSecretValues(configDir string) error {
	type sourceFile struct {
		path   string
		values map[string]interface{}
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
	existingSecretsChanged := false
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if data, readErr := os.ReadFile(secretsPath); readErr == nil {
		current, _, decodeErr := decodeConfigYAML(data)
		if decodeErr == nil {
			existingSecretsChanged = normalizeLegacyDatabase(current)
			if migrateLegacyConfigKeys(current) {
				existingSecretsChanged = true
			}
			if migrateLegacyBackupEncryptionPassword(current) {
				existingSecretsChanged = true
			}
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
			files = append(files, sourceFile{path: path, values: values})
		}
	}
	if len(combined) == 0 && len(files) == 0 && !existingSecretsChanged {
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
	case "server.token", "security.encryption_key", "security.encryption_key_version", "server.security.encryption_key", "server.security.encryption_key_version",
		"notify.email.smtp_password", "server.notifications.email.smtp.password", "cache.password", "server.cache.password", "db.password", "db.token",
		"server.database.password", "server.database.token",
		"page.contact.captcha_secret_key", "server.pages.contact.captcha_secret_key", "ssl.letsencrypt.dns_credentials", "server.ssl.letsencrypt.dns_credentials",
		"backup.encryption.password", "server.backup.encryption.password", "server.backup.encryption_password",
		"metrics.loki.token.push", "metrics.loki.token.pull", "metrics.loki.username", "metrics.loki.password":
		return true
	}
	if strings.HasPrefix(path, "server.metrics.auth.tokens.") {
		return true
	}
	if strings.HasPrefix(path, "server.logs.remote.loki.auth.") {
		return true
	}
	if strings.HasPrefix(path, "server.ssl.letsencrypt.dns_credentials.") {
		return true
	}
	if strings.HasPrefix(path, "ssl.letsencrypt.dns_credentials.") {
		return true
	}
	if strings.Contains(path, ".webhooks.") || strings.Contains(path, ".webhooks_") {
		return true
	}
	if path == "db.url" || path == "server.database.url" || path == "server.cache.url" {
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
	}{{"SMTP_HOST", "notify.email.smtp_host", &email.SMTP.Host},
		{"SMTP_USERNAME", "notify.email.smtp_username", &email.SMTP.Username},
		{"SMTP_TLS", "notify.email.smtp_tls", &email.SMTP.TLS},
		{"SMTP_FROM_NAME", "notify.email.from_name", &email.From.Name},
		{"SMTP_FROM_EMAIL", "notify.email.from_email", &email.From.Email}} {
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
		} else if _, saved := sources["notify.email.smtp_port"]; saved {
			if port != email.SMTP.Port {
				log.Printf("WARNING: SMTP_PORT differs from the saved setting; the saved value is used")
			}
		} else {
			email.SMTP.Port = port
			setConfigPath(serverValues, "notify.email.smtp_port", port)
			sources["notify.email.smtp_port"] = "environment SMTP_PORT"
			serverChanged = true
		}
	}
	if raw := os.Getenv("SMTP_PASSWORD"); raw != "" {
		path := "notify.email.smtp_password"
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
	legacyDriver := strings.TrimSpace(os.Getenv("DATABASE_DRIVER"))
	dbHost := strings.TrimSpace(os.Getenv("DB_HOST"))
	dbPort := strings.TrimSpace(os.Getenv("DB_PORT"))
	dbName := strings.TrimSpace(os.Getenv("DB_NAME"))
	dbUser := strings.TrimSpace(os.Getenv("DB_USER"))
	dbPassword := os.Getenv("DB_PASSWORD")
	dbToken := os.Getenv("DB_TOKEN")
	databaseSaved := databaseSettingSaved(sources)
	separateNames := setEnvironmentNames("DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN", "DATABASE_DRIVER")
	if !databaseSaved {
		if databaseURL == "" && dbType != "" && legacyDriver != "" && !strings.EqualFold(dbType, legacyDriver) {
			log.Printf("WARNING: DB_TYPE and DATABASE_DRIVER differ; DB_TYPE is used")
		}
		if databaseURL != "" && len(separateNames) > 0 {
			log.Printf("WARNING: DATABASE_URL is set; ignoring separate database variables: %s", strings.Join(separateNames, ", "))
		}
	}
	if databaseSaved {
		if ignored := databaseEnvironmentDifferences(cfg, databaseURL, dbType, dbHost, dbPort, dbName, dbUser, dbPassword, dbToken, legacyDriver); len(ignored) > 0 {
			log.Printf("WARNING: init-only database environment variables differ from saved settings; saved values are used: %s", strings.Join(ignored, ", "))
		}
		return false, false
	}
	if databaseURL != "" {
		driverInput := dbType
		if driverInput == "" {
			driverInput = legacyDriver
		}
		urlDriver := normalizeDatabaseDriver("", databaseURL)
		configuredDriver := normalizeDatabaseDriver(driverInput, "")
		cfg.Server.Database.Driver = normalizeDatabaseDriver(driverInput, databaseURL)
		if urlDriver != "" && configuredDriver != "" && urlDriver != configuredDriver {
			variable := "DB_TYPE"
			if dbType == "" {
				variable = "DATABASE_DRIVER"
			}
			log.Printf("WARNING: %s disagrees with database connection string; the connection string selects %s", variable, urlDriver)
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
	if driverInput == "" {
		driverInput = legacyDriver
	}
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
		if dbType != "" || legacyDriver != "" {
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
		cfg.Server.Cache.URL = cacheURL
		if cacheType := cacheTypeForURL(cacheURL); cacheType != "" {
			cfg.Server.Cache.Type = cacheType
			setConfigPath(serverValues, "cache.type", cacheType)
		}
		if configURLHasCredential(cacheURL) {
			setConfigPath(secretValues, "cache.url", cacheURL)
			sources["cache.url"] = "environment CACHE_URL"
			return !configURLHasCredential(cacheURL), true
		}
		setConfigPath(serverValues, "cache.url", cacheURL)
		sources["cache.url"] = "environment CACHE_URL"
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
		typeValue = cfg.Server.Cache.Type
	}
	switch typeValue {
	case "memory", "none", "redis", "valkey":
	default:
		log.Printf("WARNING: invalid environment value CACHE_TYPE; keeping the configured cache type")
		return false, false
	}
	cfg.Server.Cache.Type = typeValue
	setConfigPath(serverValues, "cache.type", typeValue)
	sources["cache.type"] = "environment CACHE_TYPE"
	if cacheHost != "" {
		cfg.Server.Cache.Host = cacheHost
		setConfigPath(serverValues, "cache.host", cacheHost)
		sources["cache.host"] = "environment CACHE_HOST"
	}
	if cachePort != "" {
		value, err := strconv.Atoi(cachePort)
		if err != nil || value < 1 || value > 65535 {
			log.Printf("WARNING: invalid environment value CACHE_PORT; using the default port")
		} else {
			cfg.Server.Cache.Port = value
			setConfigPath(serverValues, "cache.port", value)
			sources["cache.port"] = "environment CACHE_PORT"
		}
	}
	if cacheDB != "" {
		value, err := strconv.Atoi(cacheDB)
		if err != nil || value < 0 {
			log.Printf("WARNING: invalid environment value CACHE_DB; using the default database index")
		} else {
			cfg.Server.Cache.DB = value
			setConfigPath(serverValues, "cache.db", value)
			sources["cache.db"] = "environment CACHE_DB"
		}
	}
	if cacheUser != "" {
		cfg.Server.Cache.Username = cacheUser
		setConfigPath(serverValues, "cache.username", cacheUser)
		sources["cache.username"] = "environment CACHE_USER"
	}
	secretsChanged := false
	if cachePassword != "" {
		cfg.Server.Cache.Password = cachePassword
		setConfigPath(secretValues, "cache.password", cachePassword)
		sources["cache.password"] = "environment CACHE_PASSWORD"
		secretsChanged = true
	}
	return true, secretsChanged
}

func databaseSettingSaved(sources map[string]string) bool {
	for _, key := range []string{"db.url", "db.driver", "db.token", "db.host", "db.port", "db.name", "db.username", "db.password", "db.sslmode", "db.ssl_ca", "db.ssl_cert", "db.ssl_key"} {
		if _, exists := sources[key]; exists {
			return true
		}
	}
	return false
}

func cacheSettingSaved(sources map[string]string) bool {
	for _, key := range []string{"cache.url", "cache.type", "cache.host", "cache.port", "cache.db", "cache.username", "cache.password"} {
		if _, exists := sources[key]; exists {
			return true
		}
	}
	return false
}

func databaseEnvironmentDifferences(cfg *Config, databaseURL, dbType, dbHost, dbPort, dbName, dbUser, dbPassword, dbToken, legacyDriver string) []string {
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
	if legacyDriver != "" && normalizeDatabaseDriver(legacyDriver, "") != cfg.Server.Database.Driver {
		different = append(different, "DATABASE_DRIVER")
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
	if cacheURL != "" && cacheURL != cfg.Server.Cache.URL {
		different = append(different, "CACHE_URL")
	}
	if cacheType != "" && strings.ToLower(cacheType) != cfg.Server.Cache.Type {
		different = append(different, "CACHE_TYPE")
	}
	if cacheHost != "" && cacheHost != cfg.Server.Cache.Host {
		different = append(different, "CACHE_HOST")
	}
	if cachePort != "" {
		port, err := strconv.Atoi(cachePort)
		if err != nil || port != cfg.Server.Cache.Port {
			different = append(different, "CACHE_PORT")
		}
	}
	if cacheDB != "" {
		database, err := strconv.Atoi(cacheDB)
		if err != nil || database != cfg.Server.Cache.DB {
			different = append(different, "CACHE_DB")
		}
	}
	if cacheUser != "" && cacheUser != cfg.Server.Cache.Username {
		different = append(different, "CACHE_USER")
	}
	if cachePassword != "" && cachePassword != cfg.Server.Cache.Password {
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

func copyPrivateFile(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { _ = input.Close() }()
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(output, input); err != nil {
		_ = output.Close()
		return err
	}
	if err := output.Sync(); err != nil {
		_ = output.Close()
		return err
	}
	return output.Close()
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
	if err != nil {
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
	normalizeLegacyDatabase(values)
	migrateLegacyBackupEncryptionPassword(values)
	migrateLegacyLogConfigPaths(values)
	if secret {
		migrateLegacyConfigKeys(values)
	}
	for _, key := range removeLegacyRemoteLogConfig(values) {
		warnUnknownConfigKeyOnce(unknownWarnings, key, path)
	}
	for _, key := range removeUndocumentedLegacyLogConfig(values) {
		warnUnknownConfigKeyOnce(unknownWarnings, key, path)
	}
	for _, key := range removeUndocumentedAuditConfig(values) {
		warnUnknownConfigKeyOnce(unknownWarnings, key, path)
	}
	pruneEmptyConfigMaps(values)
	for _, key := range removeUnsupportedWebhookTransports(values) {
		warnUnknownConfigKeyOnce(unknownWarnings, key, path)
	}
	schedulerMigrated := migrateSchedulerTasks(values)
	for _, key := range unknownConfigKeys(values, defaults, "") {
		warnUnknownConfigKeyOnce(unknownWarnings, key, path)
	}
	snapshots.files[path] = append([]byte(nil), data...)
	if schedulerMigrated {
		if err := copyPrivateFile(path, path+".bak"); err != nil {
			log.Printf("WARNING: scheduler task migration skipped for %s: %v", path, err)
		} else if encoded, marshalErr := yaml.Marshal(values); marshalErr != nil {
			log.Printf("WARNING: scheduler task migration skipped for %s: %v", path, marshalErr)
		} else {
			if filepath.Base(path) == "server.yml" {
				encoded = append([]byte(serverConfigHeader), encoded...)
			}
			if err := writeConfigAtomically(path, encoded, 0o600); err != nil {
				log.Printf("WARNING: scheduler task migration skipped for %s: %v", path, err)
			}
		}
	}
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

func removeUndocumentedAuditConfig(values map[string]interface{}) []string {
	var removed []string
	for _, prefix := range []string{"log.audit", "server.logs.audit"} {
		for _, field := range []string{"events", "token_usage"} {
			key := prefix + "." + field
			if deleteConfigPathIfPresent(values, key) {
				removed = append(removed, key)
			}
		}
	}
	return removed
}

func removeLegacyRemoteLogConfig(values map[string]interface{}) []string {
	legacyPath := "server.logs.remote"
	legacy, exists := getConfigPath(values, legacyPath)
	if !exists {
		legacyPath = "log.remote"
		legacy, exists = getConfigPath(values, legacyPath)
	}
	if !exists {
		return nil
	}
	keys := []string{legacyPath}
	if nested, ok := legacy.(map[string]interface{}); ok {
		keys = configLeafPaths(nested, legacyPath)
	}
	deleteConfigPath(values, legacyPath)
	sort.Strings(keys)
	return keys
}

func removeUndocumentedLegacyLogConfig(values map[string]interface{}) []string {
	var keys []string
	for _, prefix := range []string{"server.logs", "server.logging"} {
		legacy, exists := getConfigPath(values, prefix)
		if !exists {
			continue
		}
		current := []string{prefix}
		if nested, ok := legacy.(map[string]interface{}); ok {
			if leaves := configLeafPaths(nested, prefix); len(leaves) > 0 {
				current = leaves
			}
		}
		keys = append(keys, current...)
		deleteConfigPath(values, prefix)
	}
	sort.Strings(keys)
	return keys
}

func migrateLegacyLogConfigPaths(values map[string]interface{}) bool {
	changed := false
	for _, prefix := range []string{"server.logs", "server.logging"} {
		for _, item := range []struct{ old, new string }{
			{"level", "log.level"},
			{"access_format", "log.access.type"},
			{"defaults.custom", "log.custom"},
			{"defaults.rotate", "log.rotate"},
			{"defaults.keep", "log.keep"},
			{"defaults.compress", "log.compress"},
			{"access.format", "log.access.type"},
			{"access.filename", "log.access.file"},
			{"access.rotate", "log.access.rotate"},
			{"access.keep", "log.access.keep"},
			{"access.custom", "log.access.custom"},
			{"server.format", "log.server.type"},
			{"server.rotate", "log.server.rotate"},
			{"server.keep", "log.server.keep"},
			{"error.format", "log.error.type"},
			{"error.filename", "log.error.file"},
			{"error.rotate", "log.error.rotate"},
			{"error.keep", "log.error.keep"},
			{"audit.enabled", "log.audit.enabled"},
			{"audit.format", "log.audit.type"},
			{"audit.filename", "log.audit.file"},
			{"audit.rotate", "log.audit.rotate"},
			{"audit.keep", "log.audit.keep"},
			{"audit.compress", "log.audit.compress"},
			{"audit.group", "log.audit.group"},
			{"security.format", "log.security.type"},
			{"security.rotate", "log.security.rotate"},
			{"security.keep", "log.security.keep"},
			{"debug.enabled", "log.debug.enabled"},
			{"debug.format", "log.debug.type"},
			{"debug.rotate", "log.debug.rotate"},
			{"debug.keep", "log.debug.keep"},
		} {
			if moveConfigPath(values, prefix+"."+item.old, item.new, nil) {
				changed = true
			}
		}
	}
	return changed
}

func normalizeRemoteLogConfig(values map[string]interface{}) {
	accessCustom, hasAccessCustom := getConfigPath(values, "log.access.custom")
	deleteConfigPath(values, "log.access.custom")
	if auditCompress, exists := getConfigPath(values, "log.audit.compress"); exists {
		if value, ok := auditCompress.(string); ok && strings.TrimSpace(value) == "" {
			deleteConfigPath(values, "log.audit.compress")
		}
	}
	for _, item := range []struct{ old, new string }{
		{"log.level", "server.logs.level"},
		{"log.access.type", "server.logs.access.format"},
		{"log.access.file", "server.logs.access.filename"},
		{"log.access.rotate", "server.logs.access.rotate"},
		{"log.error.type", "server.logs.error.format"},
		{"log.error.file", "server.logs.error.filename"},
		{"log.server.type", "server.logs.server.format"},
		{"log.audit.enabled", "server.logs.audit.enabled"},
		{"log.audit.type", "server.logs.audit.format"},
		{"log.audit.file", "server.logs.audit.filename"},
		{"log.audit.rotate", "server.logs.audit.rotate"},
		{"log.audit.keep", "server.logs.audit.keep"},
		{"log.audit.group", "server.logs.audit.group"},
		{"log.security.type", "server.logs.security.format"},
		{"log.debug.enabled", "server.logs.debug.enabled"},
		{"log.debug.type", "server.logs.debug.format"},
		{"log.custom", "server.logs.defaults.custom"},
		{"log.rotate", "server.logs.defaults.rotate"},
		{"log.keep", "server.logs.defaults.keep"},
		{"log.compress", "server.logs.defaults.compress"},
		{"log.audit.compress", "server.logs.audit.compress"},
		{"log.audit.include_user_agent", "server.logs.audit.include_user_agent"},
		{"log.syslog.enabled", "server.logs.remote.syslog.enabled"},
		{"log.syslog.forward_debug", "server.logs.remote.syslog.forward_debug"},
		{"log.syslog.address", "server.logs.remote.syslog.address"},
		{"log.syslog.transport", "server.logs.remote.syslog.transport"},
		{"log.syslog.app_name", "server.logs.remote.syslog.app_name"},
		{"log.syslog.facility", "server.logs.remote.syslog.facility"},
		{"log.syslog.tls_verify_peer", "server.logs.remote.syslog.tls.verify_peer"},
		{"log.syslog.tls_ca_file", "server.logs.remote.syslog.tls.ca_file"},
		{"log.syslog.tls_client_cert_file", "server.logs.remote.syslog.tls.client_cert_file"},
		{"log.syslog.tls_client_key_file", "server.logs.remote.syslog.tls.client_key_file"},
		{"metrics.loki.enabled", "server.logs.remote.loki.enabled"},
		{"metrics.loki.debug", "server.logs.remote.loki.forward_debug"},
		{"metrics.loki.url", "server.logs.remote.loki.push_url"},
		{"metrics.loki.tenant", "server.logs.remote.loki.tenant_id"},
		{"metrics.loki.token.push", "server.logs.remote.loki.auth.bearer_token"},
		{"metrics.loki.token.pull", "server.metrics.auth.tokens.loki"},
		{"metrics.loki.username", "server.logs.remote.loki.auth.username"},
		{"metrics.loki.password", "server.logs.remote.loki.auth.password"},
		{"metrics.loki.environment", "server.logs.remote.loki.labels.environment"},
	} {
		moveCanonicalConfigPath(values, item.old, item.new)
	}
	if hasAccessCustom && strings.TrimSpace(fmt.Sprint(accessCustom)) != "" {
		setConfigPath(values, "server.logs.defaults.custom", accessCustom)
	}
}

func moveCanonicalConfigPath(values map[string]interface{}, canonical, internal string) bool {
	value, exists := getConfigPath(values, canonical)
	if !exists {
		return false
	}
	setConfigPath(values, internal, value)
	deleteConfigPath(values, canonical)
	return true
}

func warnUnknownConfigKeyOnce(warnings map[string]struct{}, key, path string) {
	if _, exists := warnings[key]; exists {
		return
	}
	warnings[key] = struct{}{}
	log.Printf("WARNING: unknown config key %q in %s; ignoring", key, path)
}

func unknownConfigKeys(values, defaults map[string]interface{}, parent string) []string {
	var unknown []string
	for key, value := range values {
		path := key
		if parent != "" {
			path = parent + "." + key
		}
		defaultValue, exists := defaults[key]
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

func removeUnsupportedWebhookTransports(values map[string]interface{}) []string {
	contact, _ := values["contact"].(map[string]interface{})
	contactRoot := "contact"
	if contact == nil {
		server, _ := values["server"].(map[string]interface{})
		contact, _ = server["contact"].(map[string]interface{})
		contactRoot = "server.contact"
	}
	var unknown []string
	for _, role := range []string{"admin", "security", "abuse", "general"} {
		roleValues, _ := contact[role].(map[string]interface{})
		if len(roleValues) == 0 {
			continue
		}
		if _, exists := roleValues["webhooks"]; exists {
			delete(roleValues, "webhooks")
			unknown = append(unknown, contactRoot+"."+role+".webhooks")
		}
		unsupported := make(map[string]struct{})
		for name := range roleValues {
			if !strings.HasPrefix(name, "webhooks_") {
				continue
			}
			transport := strings.TrimPrefix(name, "webhooks_")
			transport = strings.TrimSuffix(transport, "_secret")
			if IsBuiltInWebhookTransport(transport) {
				continue
			}
			unsupported[transport] = struct{}{}
			delete(roleValues, name)
		}
		for transport := range unsupported {
			unknown = append(unknown, contactRoot+"."+role+".webhooks_"+transport)
		}
	}
	sort.Strings(unknown)
	return unknown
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

func normalizeLegacyDatabase(values map[string]interface{}) bool {
	server, _ := values["server"].(map[string]interface{})
	legacyRoot, hasLegacyRoot := values["database"].(map[string]interface{})
	legacyServer, hasLegacyServer := server["database"].(map[string]interface{})
	canonical, hasCanonical := values["db"].(map[string]interface{})
	if !hasLegacyRoot && !hasLegacyServer {
		return false
	}

	merged := make(map[string]interface{})
	mergeLegacy := func(source map[string]interface{}) {
		if source == nil {
			return
		}
		legacy := make(map[string]interface{}, len(source))
		for key, value := range source {
			legacy[key] = value
		}
		primary, _ := legacy["primary"].(map[string]interface{})
		delete(legacy, "primary")
		for key, value := range primary {
			if key == "type" {
				key = "driver"
			}
			if _, exists := legacy[key]; !exists {
				legacy[key] = value
			}
		}
		if value, exists := legacy["type"]; exists {
			delete(legacy, "type")
			if _, hasDriver := legacy["driver"]; !hasDriver {
				legacy["driver"] = value
			}
		}
		if _, hasURL := legacy["url"]; !hasURL {
			if value, exists := legacy["path"]; exists {
				legacy["url"] = value
				delete(legacy, "path")
			} else if value, exists := legacy["dsn"]; exists {
				legacy["url"] = value
				delete(legacy, "dsn")
			}
		}
		for key, value := range legacy {
			merged[key] = value
		}
	}
	mergeLegacy(legacyRoot)
	mergeLegacy(legacyServer)
	if hasCanonical {
		for key, value := range canonical {
			merged[key] = value
		}
	}
	delete(values, "database")
	if server != nil {
		delete(server, "database")
	}
	values["db"] = merged
	return true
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
