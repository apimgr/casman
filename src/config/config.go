// Package config handles configuration loading and management.
package config

import (
	"context"
	"encoding/base64"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/common/theme"
	"github.com/apimgr/casman/src/scheduler"
	"github.com/apimgr/casman/src/ssl"
	"gopkg.in/yaml.v3"
)

// Project constants
const (
	ProjectName = "casman"
	ProjectOrg  = "apimgr"
)

// Config holds the application configuration.
type Config struct {
	ConfigDirectory   DirectoryConfig        `yaml:"config" json:"-"`
	DataDirectory     DataDirectoryConfig    `yaml:"data" json:"-"`
	LogDirectory      DirectoryConfig        `yaml:"logging" json:"-"`
	CacheDirectory    DirectoryConfig        `yaml:"cache" json:"-"`
	BackupDirectory   DirectoryConfig        `yaml:"backup" json:"-"`
	Database          DatabaseConfig         `yaml:"db" json:"-"`
	Server            ServerConfig           `yaml:"server"`
	Scheduler         map[string]interface{} `yaml:"scheduler" json:"-"`
	URLDetection      URLDetectionConfig     `yaml:"url_detection"`
	Limit             RequestLimitConfig     `yaml:"limit"`
	Web               WebConfig              `yaml:"web"`
	CLI               *CLIConfig             `yaml:"cli"`
	Paths             PathConfig             `yaml:"-"`
	Build             BuildInfo              `yaml:"-"`
	Sources           map[string]string      `yaml:"-"`
	LegacyAppSecrets  map[string]string      `yaml:"-"`
	RuntimeOverrides  map[string]interface{} `yaml:"-"`
	MigrationDegraded bool                   `yaml:"-"`
}

type URLDetectionConfig struct {
	Learning     bool   `yaml:"learning"`
	MinSamples   int    `yaml:"min_samples"`
	SampleWindow string `yaml:"sample_window"`
	LogChanges   bool   `yaml:"log_changes"`
	LiveReload   bool   `yaml:"live_reload"`
}

var serverSectionRootNames = map[string]string{
	"backup": "backup", "branding": "branding", "cache": "cache", "compliance": "compliance",
	"contact": "contact", "database": "db", "debug": "debug",
	"geoip": "geoip", "healthz": "healthz", "i18n": "i18n", "i2p": "i2p", "logging": "logging", "logs": "logging",
	"maintenance": "maintenance", "metric": "metric", "metrics": "metric", "notifications": "notify", "pages": "page",
	"privacy": "privacy", "rate_limit": "limit", "limits": "limit", "restore": "restore",
	"scheduler": "scheduler", "security": "security", "seo": "seo", "ssl": "ssl", "tokens": "token",
	"tor": "tor", "trusted_proxies": "proxy", "update": "update", "web": "web",
}

// MarshalYAML emits the canonical root-level section layout while keeping
// ServerConfig as the runtime compatibility shape.
func (cfg Config) MarshalYAML() (interface{}, error) {
	type configAlias Config
	data, err := yaml.Marshal(configAlias(cfg))
	if err != nil {
		return nil, err
	}
	var values map[string]interface{}
	if err := yaml.Unmarshal(data, &values); err != nil {
		return nil, err
	}
	server, ok := values["server"].(map[string]interface{})
	if !ok {
		return values, nil
	}
	web, _ := values["web"].(map[string]interface{})
	if web == nil {
		web = make(map[string]interface{})
	}
	for section, key := range map[string]string{"cors": "cors", "csrf": "csrf"} {
		if value, exists := server[section]; exists {
			web[key] = value
			delete(server, section)
		}
	}
	if len(web) > 0 {
		values["web"] = web
	}
	for section, root := range serverSectionRootNames {
		value, exists := server[section]
		if !exists {
			continue
		}
		if current, isMap := values[root].(map[string]interface{}); isMap {
			if next, isMap := value.(map[string]interface{}); isMap {
				mergeConfigMaps(current, next)
			} else {
				values[root] = value
			}
		} else {
			values[root] = value
		}
		delete(server, section)
	}
	values["server"] = server
	canonicalizeNotifications(values)
	canonicalizeLogAndMetrics(values)
	return values, nil
}

func canonicalizeNotifications(values map[string]interface{}) {
	notify, _ := values["notify"].(map[string]interface{})
	email, _ := notify["email"].(map[string]interface{})
	if email == nil {
		return
	}
	for _, item := range []struct{ source, target string }{
		{"smtp.host", "email.smtp_host"}, {"smtp.port", "email.smtp_port"},
		{"smtp.username", "email.smtp_username"}, {"smtp.password", "email.smtp_password"},
		{"smtp.tls", "email.smtp_tls"}, {"from.name", "email.from_name"},
		{"from.email", "email.from_email"},
	} {
		if value, exists := getConfigPath(email, item.source); exists {
			setConfigPath(notify, item.target, value)
			deleteConfigPath(email, item.source)
		}
	}
	pruneEmptyConfigMaps(values)
}

// UnmarshalYAML maps canonical root sections back into ServerConfig for
// existing runtime consumers. Root values override legacy server sections.
func (cfg *Config) UnmarshalYAML(node *yaml.Node) error {
	var values map[string]interface{}
	if err := node.Decode(&values); err != nil {
		return err
	}
	if values == nil {
		values = make(map[string]interface{})
	}
	server, ok := values["server"].(map[string]interface{})
	if !ok {
		server = make(map[string]interface{})
	}
	delete(server, "logs")
	delete(server, "metrics")
	if web, exists := values["web"].(map[string]interface{}); exists {
		for section := range map[string]struct{}{"cors": {}, "csrf": {}} {
			if value, found := web[section]; found {
				server[section] = cloneConfigValue(value)
			}
		}
	}
	for section, root := range serverSectionRootNames {
		if section == "logs" || section == "logging" || section == "metrics" || section == "cors" || section == "csrf" || section == "web" {
			continue
		}
		value, exists := values[root]
		if !exists {
			continue
		}
		if current, isMap := server[section].(map[string]interface{}); isMap {
			if next, isMap := value.(map[string]interface{}); isMap {
				mergeConfigMaps(current, next)
			} else {
				server[section] = value
			}
		} else {
			server[section] = cloneConfigValue(value)
		}
	}
	moveCanonicalNotifications(values, server)
	values["server"] = server
	moveCanonicalLogAndMetrics(values, server)
	data, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	type configAlias Config
	var decoded configAlias
	if err := yaml.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*cfg = Config(decoded)
	cfg.Server.Database = cfg.Database
	cfg.Server.RateLimit = cfg.Limit.RateLimitConfig()
	if web, exists := values["web"].(map[string]interface{}); exists {
		if _, hasCORS := web["cors"]; hasCORS {
			cfg.Server.CORS = cfg.Web.CORS
		}
		if _, hasCSRF := web["csrf"]; hasCSRF {
			cfg.Server.CSRF = cfg.Web.CSRF
		}
	}
	return nil
}

func moveCanonicalNotifications(values, server map[string]interface{}) {
	notify, _ := values["notify"].(map[string]interface{})
	if notify == nil {
		return
	}
	internal, _ := server["notifications"].(map[string]interface{})
	if internal == nil {
		internal = make(map[string]interface{})
	}
	for _, item := range []struct{ source, target string }{
		{"email.smtp_host", "email.smtp.host"}, {"email.smtp_port", "email.smtp.port"},
		{"email.smtp_username", "email.smtp.username"}, {"email.smtp_password", "email.smtp.password"},
		{"email.smtp_tls", "email.smtp.tls"}, {"email.from_name", "email.from.name"},
		{"email.from_email", "email.from.email"},
	} {
		if value, exists := getConfigPath(notify, item.source); exists {
			setConfigPath(internal, item.target, cloneConfigValue(value))
		}
	}
	for _, path := range []string{"email.smtp_host", "email.smtp_port", "email.smtp_username", "email.smtp_password", "email.smtp_tls", "email.from_name", "email.from_email"} {
		deleteConfigPath(notify, path)
	}
	mergeConfigMaps(internal, notify)
	server["notifications"] = internal
}

func canonicalizeLogAndMetrics(values map[string]interface{}) {
	server, _ := values["server"].(map[string]interface{})
	logging, _ := values["logging"].(map[string]interface{})
	metric, _ := values["metric"].(map[string]interface{})
	if logging != nil {
		if defaults, ok := logging["defaults"].(map[string]interface{}); ok {
			for key, value := range defaults {
				if key == "keep" {
					key = "retention"
				}
				logging[key] = value
			}
			delete(logging, "defaults")
		}
		for _, pair := range []struct{ internal, canonical string }{
			{"access", "access_log"}, {"server", "server_log"}, {"error", "error_log"},
			{"audit", "audit_log"}, {"security", "security_log"}, {"debug", "debug_log"},
		} {
			if item, ok := logging[pair.internal].(map[string]interface{}); ok {
				if value, exists := item["filename"]; exists {
					item["file"] = value
					delete(item, "filename")
				}
				if value, exists := item["keep"]; exists {
					item["retention"] = value
					delete(item, "keep")
				}
				if pair.internal == "access" {
					if value, exists := item["custom"]; exists {
						item["pattern"] = value
						delete(item, "custom")
					}
				}
				logging[pair.canonical] = item
				delete(logging, pair.internal)
			}
		}
		if remote, ok := logging["remote"].(map[string]interface{}); ok {
			if syslog, exists := remote["syslog"]; exists {
				logging["syslog"] = canonicalSyslogMap(syslog)
			}
			if loki, exists := remote["loki"]; exists {
				if metric == nil {
					metric = make(map[string]interface{})
				}
				metric["loki"] = canonicalLokiMap(loki)
			}
			delete(logging, "remote")
		}
	}
	if metric != nil {
		if root, exists := getConfigPath(metric, "root.enabled"); exists {
			setConfigPath(metric, "root_alias", root)
			deleteConfigPath(metric, "root.enabled")
		}
		if auth, ok := metric["auth"].(map[string]interface{}); ok {
			if allow, exists := auth["allow_unauthenticated"]; exists {
				metric["allow_unauthenticated"] = allow
			}
			if tokens, ok := auth["tokens"].(map[string]interface{}); ok {
				for _, name := range []string{"prometheus", "grafana"} {
					if token, exists := tokens[name]; exists {
						setConfigPath(metric, name+".token", token)
					}
				}
				if token, exists := tokens["loki"]; exists {
					setConfigPath(metric, "loki.status_token", token)
				}
			}
			delete(metric, "auth")
		}
		values["metric"] = metric
	}
	if server != nil {
		delete(server, "logs")
		delete(server, "metrics")
	}
}

func canonicalSyslogMap(value interface{}) map[string]interface{} {
	result, _ := value.(map[string]interface{})
	result = cloneConfigMap(result)
	if result == nil {
		return map[string]interface{}{}
	}
	if debug, exists := result["forward_debug"]; exists {
		result["debug"] = debug
		delete(result, "forward_debug")
	}
	if tls, ok := result["tls"].(map[string]interface{}); ok {
		for source, target := range map[string]string{
			"verify_peer": "verify", "ca_file": "ca",
			"client_cert_file": "cert", "client_key_file": "key",
		} {
			if value, exists := tls[source]; exists {
				tls[target] = value
				delete(tls, source)
			}
		}
	}
	return result
}

func canonicalLokiMap(value interface{}) map[string]interface{} {
	loki, _ := value.(map[string]interface{})
	result := cloneConfigMap(loki)
	if result == nil {
		result = make(map[string]interface{})
	}
	for old, canonical := range map[string]string{
		"push_url": "url", "forward_debug": "debug", "tenant_id": "tenant",
	} {
		if item, exists := result[old]; exists {
			result[canonical] = item
			delete(result, old)
		}
	}
	if auth, ok := result["auth"].(map[string]interface{}); ok {
		if value, exists := auth["bearer_token"]; exists {
			result["push_token"] = value
		}
		if value, exists := auth["username"]; exists {
			result["user"] = value
		}
		if value, exists := auth["password"]; exists {
			result["password"] = value
		}
		delete(result, "auth")
	}
	if labels, ok := result["labels"].(map[string]interface{}); ok {
		if value, exists := labels["environment"]; exists {
			result["environment"] = value
		}
		delete(result, "labels")
	}
	return result
}

func moveCanonicalLogAndMetrics(values, server map[string]interface{}) {
	logSection, _ := values["logging"].(map[string]interface{})
	if logSection != nil {
		if audit, ok := logSection["audit"].(map[string]interface{}); ok {
			if compress, exists := audit["compress"].(string); exists && strings.TrimSpace(compress) == "" {
				delete(audit, "compress")
			}
		}
		if directory, exists := logSection["dir"]; exists {
			values["logging"] = map[string]interface{}{"dir": directory}
		}
		logs, _ := server["logs"].(map[string]interface{})
		if logs == nil {
			logs = make(map[string]interface{})
		}
		canonical := cloneConfigMap(logSection)
		logDefaults, _ := logs["defaults"].(map[string]interface{})
		if logDefaults == nil {
			logDefaults = make(map[string]interface{})
		}
		for source, target := range map[string]string{
			"custom": "custom", "rotate": "rotate", "retention": "keep", "compress": "compress",
		} {
			if value, exists := canonical[source]; exists {
				logDefaults[target] = value
				delete(canonical, source)
			}
		}
		if len(logDefaults) > 0 {
			logs["defaults"] = logDefaults
		}
		for _, pair := range []struct{ canonical, internal string }{
			{"access_log", "access"}, {"server_log", "server"}, {"error_log", "error"},
			{"audit_log", "audit"}, {"security_log", "security"}, {"debug_log", "debug"},
		} {
			if item, ok := canonical[pair.canonical].(map[string]interface{}); ok {
				if value, exists := item["file"]; exists {
					item["filename"] = value
					delete(item, "file")
				}
				if value, exists := item["pattern"]; exists {
					item["custom"] = value
					delete(item, "pattern")
				}
				canonical[pair.internal] = item
				delete(canonical, pair.canonical)
			}
		}
		for key, value := range canonical {
			if key != "dir" {
				logs[key] = cloneConfigValue(value)
			}
		}
		if syslog, exists := logs["syslog"]; exists {
			syslogConfig, _ := syslog.(map[string]interface{})
			if syslogConfig != nil {
				if debug, exists := syslogConfig["debug"]; exists {
					syslogConfig["forward_debug"] = debug
					delete(syslogConfig, "debug")
				}
				if tls, ok := syslogConfig["tls"].(map[string]interface{}); ok {
					for source, target := range map[string]string{
						"verify": "verify_peer", "ca": "ca_file", "cert": "client_cert_file", "key": "client_key_file",
					} {
						if value, exists := tls[source]; exists {
							tls[target] = value
							delete(tls, source)
						}
					}
				}
			}
			remote, _ := logs["remote"].(map[string]interface{})
			if remote == nil {
				remote = make(map[string]interface{})
			}
			remote["syslog"] = syslog
			logs["remote"] = remote
			delete(logs, "syslog")
		}
		server["logs"] = logs
	}
	metrics, _ := values["metric"].(map[string]interface{})
	if metrics == nil {
		return
	}
	internal := make(map[string]interface{})
	copyConfigPath(metrics, internal, "enabled", "enabled")
	copyConfigPath(metrics, internal, "root_alias", "root.enabled")
	copyConfigPath(metrics, internal, "allow_unauthenticated", "auth.allow_unauthenticated")
	copyConfigPath(metrics, internal, "include_system", "include_system")
	copyConfigPath(metrics, internal, "include_runtime", "include_runtime")
	copyConfigPath(metrics, internal, "prometheus.token", "auth.tokens.prometheus")
	copyConfigPath(metrics, internal, "grafana.token", "auth.tokens.grafana")
	copyConfigPath(metrics, internal, "loki.status_token", "auth.tokens.loki")
	loki, exists := metrics["loki"]
	if exists {
		internalLogs, _ := server["logs"].(map[string]interface{})
		remote, _ := internalLogs["remote"].(map[string]interface{})
		if remote == nil {
			remote = make(map[string]interface{})
		}
		remote["loki"] = internalLokiMap(loki)
		internalLogs["remote"] = remote
		server["logs"] = internalLogs
	}
	existing, _ := server["metrics"].(map[string]interface{})
	if existing == nil {
		existing = make(map[string]interface{})
	}
	mergeConfigMaps(existing, internal)
	server["metrics"] = existing
	delete(values, "metric")
}

func internalLokiMap(value interface{}) map[string]interface{} {
	result, _ := value.(map[string]interface{})
	result = cloneConfigMap(result)
	if result == nil {
		return map[string]interface{}{}
	}
	delete(result, "status_token")
	for canonical, internal := range map[string]string{
		"url": "push_url", "debug": "forward_debug", "tenant": "tenant_id",
	} {
		if item, exists := result[canonical]; exists {
			result[internal] = item
			delete(result, canonical)
		}
	}
	for source, target := range map[string]string{
		"push_token": "auth.bearer_token", "user": "auth.username", "password": "auth.password",
	} {
		if value, exists := result[source]; exists {
			setConfigPath(result, target, value)
			delete(result, source)
		}
	}
	if environment, exists := result["environment"]; exists {
		labels, _ := result["labels"].(map[string]interface{})
		if labels == nil {
			labels = make(map[string]interface{})
		}
		labels["environment"] = environment
		result["labels"] = labels
		delete(result, "environment")
	}
	return result
}

func copyConfigPath(source, destination map[string]interface{}, sourcePath, destinationPath string) {
	if value, exists := getConfigPath(source, sourcePath); exists {
		setConfigPath(destination, destinationPath, cloneConfigValue(value))
	}
}

func cloneConfigMap(value map[string]interface{}) map[string]interface{} {
	if value == nil {
		return nil
	}
	cloned := make(map[string]interface{}, len(value))
	for key, item := range value {
		cloned[key] = cloneConfigValue(item)
	}
	return cloned
}

type DirectoryConfig struct {
	Dir string `yaml:"dir" json:"-"`
}

// DataDirectoryConfig configures persistent datasets that live below data.dir.
type DataDirectoryConfig struct {
	Dir   string          `yaml:"dir" json:"-"`
	CVE   CVEDataConfig   `yaml:"cve"`
	Trivy TrivyDataConfig `yaml:"trivy"`
}

// CVEDataConfig selects the official NVD JSON 2.0 data feed base URL.
type CVEDataConfig struct {
	Source string `yaml:"source"`
}

// TrivyDataConfig controls the optional Trivy vulnerability database.
type TrivyDataConfig struct {
	Enabled bool   `yaml:"enabled"`
	Source  string `yaml:"source"`
}

// BuildInfo carries linker-provided metadata without persisting it to config files.
type BuildInfo struct {
	Version      string
	CommitID     string
	BuildDate    string
	BuildEpoch   string
	OfficialSite string
}

// WebConfig controls public web security, discovery, and reporting behavior.
type WebConfig struct {
	UI            WebUIConfig            `yaml:"ui"`
	CORS          CORSConfig             `yaml:"cors"`
	CSRF          CSRFConfig             `yaml:"csrf"`
	Robots        RobotsConfig           `yaml:"robots"`
	Security      WebSecurityConfig      `yaml:"security"`
	Reports       WebReportsConfig       `yaml:"reports"`
	HSTS          WebHSTSConfig          `yaml:"hsts"`
	CSP           WebCSPConfig           `yaml:"csp"`
	Headers       WebHeadersConfig       `yaml:"headers"`
	LLMs          LLMsConfig             `yaml:"llms"`
	Announcements WebAnnouncementsConfig `yaml:"announcements"`
}

type WebUIConfig struct {
	Theme  string `yaml:"theme"`
	Accent string `yaml:"accent"`
}

type WebAnnouncementsConfig struct {
	Enabled  bool                    `yaml:"enabled"`
	Messages []WebAnnouncementConfig `yaml:"messages"`
}

type WebAnnouncementConfig struct {
	ID          string `yaml:"id"`
	Type        string `yaml:"type"`
	Title       string `yaml:"title"`
	Message     string `yaml:"message"`
	Start       string `yaml:"start"`
	End         string `yaml:"end"`
	Dismissible bool   `yaml:"dismissible"`
}

type WebHSTSConfig struct {
	Enabled           bool  `yaml:"enabled"`
	MaxAgeSeconds     int64 `yaml:"max_age_seconds"`
	IncludeSubdomains bool  `yaml:"include_subdomains"`
	Preload           bool  `yaml:"preload"`
}

type WebCSPConfig struct {
	Enabled                bool    `yaml:"enabled"`
	Mode                   string  `yaml:"mode"`
	DefaultSrcExtra        string  `yaml:"default_src_extra"`
	ScriptSrcExtra         string  `yaml:"script_src_extra"`
	StyleSrcExtra          string  `yaml:"style_src_extra"`
	ImgSrcExtra            string  `yaml:"img_src_extra"`
	FontSrcExtra           string  `yaml:"font_src_extra"`
	ConnectSrcExtra        string  `yaml:"connect_src_extra"`
	MediaSrcExtra          string  `yaml:"media_src_extra"`
	WorkerSrcExtra         string  `yaml:"worker_src_extra"`
	ManifestSrcExtra       string  `yaml:"manifest_src_extra"`
	FrameSrcExtra          string  `yaml:"frame_src_extra"`
	FrameAncestorsExtra    string  `yaml:"frame_ancestors_extra"`
	BaseURISrcExtra        string  `yaml:"base_uri_extra"`
	FormActionExtra        string  `yaml:"form_action_extra"`
	ObjectSrcExtra         string  `yaml:"object_src_extra"`
	DefaultSrcOverride     string  `yaml:"default_src_override"`
	ScriptSrcOverride      string  `yaml:"script_src_override"`
	StyleSrcOverride       string  `yaml:"style_src_override"`
	ImgSrcOverride         string  `yaml:"img_src_override"`
	FontSrcOverride        string  `yaml:"font_src_override"`
	ConnectSrcOverride     string  `yaml:"connect_src_override"`
	MediaSrcOverride       string  `yaml:"media_src_override"`
	WorkerSrcOverride      string  `yaml:"worker_src_override"`
	ManifestSrcOverride    string  `yaml:"manifest_src_override"`
	FrameSrcOverride       string  `yaml:"frame_src_override"`
	FrameAncestorsOverride string  `yaml:"frame_ancestors_override"`
	BaseURIOverride        string  `yaml:"base_uri_override"`
	FormActionOverride     string  `yaml:"form_action_override"`
	ObjectSrcOverride      string  `yaml:"object_src_override"`
	ReportsEnabled         bool    `yaml:"reports_enabled"`
	ReportsSampleRate      float64 `yaml:"reports_sample_rate"`
}

type WebHeadersConfig struct {
	COOP                    string              `yaml:"coop"`
	COEP                    string              `yaml:"coep"`
	CORP                    string              `yaml:"corp"`
	OriginAgentCluster      bool                `yaml:"origin_agent_cluster"`
	CrossDomainPolicies     string              `yaml:"cross_domain_policies"`
	DNSPrefetchControl      string              `yaml:"dns_prefetch_control"`
	HonorSecGPC             bool                `yaml:"honor_sec_gpc"`
	HonorDNT                bool                `yaml:"honor_dnt"`
	SecFetchValidation      bool                `yaml:"sec_fetch_validation"`
	ServerTimingInDebugOnly bool                `yaml:"server_timing_in_debug_only"`
	ClearSiteData           ClearSiteDataConfig `yaml:"clear_site_data"`
	NEL                     WebNELConfig        `yaml:"nel"`
}

type ClearSiteDataConfig struct {
	OnTokenRevocation   bool `yaml:"on_token_revocation"`
	OnConsentWithdrawal bool `yaml:"on_consent_withdrawal"`
	ExecutionContexts   bool `yaml:"execution_contexts"`
}

type WebNELConfig struct {
	Enabled           bool    `yaml:"enabled"`
	MaxAgeSeconds     int64   `yaml:"max_age_seconds"`
	IncludeSubdomains bool    `yaml:"include_subdomains"`
	SampleRate        float64 `yaml:"sample_rate"`
}

// WebReportsConfig controls the public browser-report intake ceilings.
type WebReportsConfig struct {
	RateLimitPerMinute  int `yaml:"rate_limit_per_minute"`
	RateLimitPerIPBurst int `yaml:"rate_limit_per_ip_burst"`
}

type LLMsConfig struct {
	IncludeEndpoints *bool               `yaml:"include_endpoints"`
	IncludeSchemas   bool                `yaml:"include_schemas"`
	CustomSections   []LLMsCustomSection `yaml:"custom_sections"`
}

type LLMsCustomSection struct {
	Title   string `yaml:"title"`
	Content string `yaml:"content"`
}

// WebSecurityConfig controls the public security disclosure metadata.
type WebSecurityConfig struct {
	ReportURL  string   `yaml:"report_url"`
	Keyservers []string `yaml:"keyservers"`
	Expires    string   `yaml:"expires"`
	Policy     string   `yaml:"policy"`
}

// RobotsConfig contains the crawler paths emitted by robots.txt.
type RobotsConfig struct {
	Allow []string `yaml:"allow"`
	Deny  []string `yaml:"deny"`
}

// ServerConfig holds server-specific configuration.
type ServerConfig struct {
	Port             string               `yaml:"port"`
	BaseURL          string               `yaml:"base_path"`
	HTTPSPort        string               `yaml:"https_port"`
	HTTPRedirectPort string               `yaml:"http_redirect_port"`
	FQDN             string               `yaml:"fqdn"`
	Address          string               `yaml:"address"`
	TrustedProxies   TrustedProxiesConfig `yaml:"trusted_proxies"`
	Mode             string               `yaml:"mode"`
	I18N             I18NConfig           `yaml:"i18n"`
	Logs             LogsConfig           `yaml:"logs"`
	Notifications    NotificationsConfig  `yaml:"notifications"`
	Daemonize        bool                 `yaml:"daemonize"`
	PIDFile          bool                 `yaml:"pid_file"`
	APIVersion       string               `yaml:"api_version"`
	Database         DatabaseConfig       `yaml:"-" json:"-"`
	Healthz          HealthzConfig        `yaml:"healthz"`
	Update           *UpdateConfig        `yaml:"update"`
	Maintenance      MaintenanceConfig    `yaml:"maintenance"`

	Branding   BrandingConfig       `yaml:"branding"`
	SEO        SEOConfig            `yaml:"seo"`
	SSL        SSLConfig            `yaml:"ssl"`
	Metrics    *MetricsConfig       `yaml:"metrics"`
	GeoIP      *GeoIPConfig         `yaml:"geoip"`
	Backup     *BackupConfig        `yaml:"backup"`
	Restore    RestoreConfig        `yaml:"restore"`
	Tor        *TorConfig           `yaml:"tor"`
	I2P        *I2PConfig           `yaml:"i2p"`
	CORS       CORSConfig           `yaml:"cors"`
	Contact    ContactConfig        `yaml:"contact"`
	Pages      PagesConfig          `yaml:"pages"`
	Privacy    PrivacyConfig        `yaml:"privacy"`
	Compliance ComplianceConfig     `yaml:"compliance"`
	Security   ServerSecurityConfig `yaml:"security"`
	Tokens     TokensConfig         `yaml:"tokens"`
	CSRF       CSRFConfig           `yaml:"csrf"`
	Cache      CacheConfig          `yaml:"cache"`
	RateLimit  RateLimitConfig      `yaml:"rate_limit"`
	Debug      DebugConfig          `yaml:"debug"`
}

type TrustedProxiesConfig struct {
	Additional     []string `yaml:"additional"`
	ClientIPHeader string   `yaml:"client_ip_header"`
}

// HealthzConfig controls optional operational route aliases.
type HealthzConfig struct {
	RootAlias bool `yaml:"root_alias"`
}

// ComplianceConfig selects the standards whose controls apply at runtime.
type ComplianceConfig struct {
	GDPR     bool `yaml:"gdpr"`
	CCPA     bool `yaml:"ccpa"`
	HIPAA    bool `yaml:"hipaa"`
	SOC2     bool `yaml:"soc2"`
	PCIDSS   bool `yaml:"pci_dss"`
	ISO27001 bool `yaml:"iso27001"`
	FedRAMP  bool `yaml:"fedramp"`
	LGPD     bool `yaml:"lgpd"`
	PIPEDA   bool `yaml:"pipeda"`
	APPI     bool `yaml:"appi"`
	PDPA     bool `yaml:"pdpa"`
}

// NotificationsConfig controls outbound email notification settings.
type NotificationsConfig struct {
	WebUI         ToastWebUIConfig                `yaml:"webui"`
	Email         EmailNotificationsConfig        `yaml:"email"`
	DatabaseError DatabaseErrorNotificationConfig `yaml:"database_error"`
	DiskLow       DiskLowNotificationConfig       `yaml:"disk_low"`
}

// ToastWebUIConfig controls visitor-facing toast placement and dismissal timing.
type ToastWebUIConfig struct {
	Position        string `yaml:"position"`
	Duration        int    `yaml:"duration"`
	WarningDuration int    `yaml:"warning_duration"`
}

type DatabaseErrorNotificationConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Failures int    `yaml:"failures"`
	Repeat   string `yaml:"repeat"`
}

type DiskLowNotificationConfig struct {
	Enabled          bool    `yaml:"enabled"`
	ThresholdPercent float64 `yaml:"threshold_percent"`
	Repeat           string  `yaml:"repeat"`
}

// EmailNotificationsConfig controls SMTP, sender identity, and per-event delivery.
type EmailNotificationsConfig struct {
	SMTP    EmailSMTPConfig `yaml:"smtp"`
	From    EmailFromConfig `yaml:"from"`
	ReplyTo string          `yaml:"reply_to"`
	Events  map[string]bool `yaml:"events"`
}

// EmailSMTPConfig contains the outbound SMTP relay settings.
type EmailSMTPConfig struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	TLS      string `yaml:"tls"`
}

// EmailFromConfig contains the default RFC 5322 sender identity.
type EmailFromConfig struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

// UpdateConfig contains server self-update policy and CLI discovery settings.
type UpdateConfig struct {
	Branch        string `yaml:"branch"`
	AutoInstall   bool   `yaml:"auto_install"`
	DeferDays     int    `yaml:"defer_days"`
	CLIMinVersion string `yaml:"cli_min_version"`
}

// MaintenanceConfig controls automatic recovery from critical server failures.
type MaintenanceConfig struct {
	SelfHealing SelfHealingConfig        `yaml:"self_healing"`
	Cleanup     MaintenanceCleanupConfig `yaml:"cleanup"`
	Notify      MaintenanceNotifyConfig  `yaml:"notify"`
}

// MaintenanceCleanupConfig controls cleanup triggered by disk pressure.
type MaintenanceCleanupConfig struct {
	DiskThreshold    int `yaml:"disk_threshold"`
	LogRetentionDays int `yaml:"log_retention_days"`
}

// MaintenanceNotifyConfig controls notification delivery for maintenance transitions.
type MaintenanceNotifyConfig struct {
	OnEnter bool `yaml:"on_enter"`
	OnExit  bool `yaml:"on_exit"`
}

// SelfHealingConfig controls recovery retry pacing and the optional attempt cap.
type SelfHealingConfig struct {
	RetryInterval string `yaml:"retry_interval"`
	MaxAttempts   int    `yaml:"max_attempts"`
}

// CLIConfig contains server-published client distribution settings.
type CLIConfig struct {
	BinaryDownload CLIBinaryDownloadConfig `yaml:"binary_download"`
}

type CLIBinaryDownloadConfig struct {
	Dir         string `yaml:"dir"`
	RequireAuth bool   `yaml:"require_auth"`
}

// I18NConfig controls the supported interface languages and automatic fallback.
type I18NConfig struct {
	DefaultLanguage    string   `yaml:"default_language"`
	AvailableLanguages []string `yaml:"available_languages"`
}

// CSRFConfig controls frontend double-submit protection and explicit route exemptions.
type CSRFConfig struct {
	Enabled     bool     `yaml:"enabled"`
	Secure      CSRFMode `yaml:"secure"`
	ExemptPaths []string `yaml:"exempt_paths"`
}

// CSRFMode accepts YAML booleans as well as the "auto" string.
type CSRFMode string

func (mode *CSRFMode) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!bool" && node.Tag != "!!str" {
		return fmt.Errorf("csrf secure mode must be auto, true, or false")
	}
	*mode = CSRFMode(strings.ToLower(strings.TrimSpace(node.Value)))
	return nil
}

// LogsConfig controls application log levels, formats, and retention.
type LogsConfig struct {
	Level    string           `yaml:"level"`
	Defaults LogDefaults      `yaml:"defaults"`
	Remote   RemoteLogsConfig `yaml:"remote"`
	Access   LogKindConfig    `yaml:"access"`
	Server   LogKindConfig    `yaml:"server"`
	Error    LogKindConfig    `yaml:"error"`
	Audit    LogKindConfig    `yaml:"audit"`
	Security LogKindConfig    `yaml:"security"`
	DebugLog LogKindConfig    `yaml:"debug"`
}

type RemoteLogsConfig struct {
	Loki   RemoteLokiConfig   `yaml:"loki"`
	Syslog RemoteSyslogConfig `yaml:"syslog"`
}

type RemoteLokiConfig struct {
	Enabled       bool                 `yaml:"enabled"`
	ForwardDebug  bool                 `yaml:"forward_debug"`
	PushURL       string               `yaml:"push_url"`
	TenantID      string               `yaml:"tenant_id"`
	Auth          RemoteLokiAuthConfig `yaml:"auth"`
	Labels        map[string]string    `yaml:"labels"`
	BatchSize     int                  `yaml:"batch_size"`
	FlushInterval string               `yaml:"flush_interval"`
	QueueCapacity int                  `yaml:"queue_capacity"`
}

type RemoteLokiAuthConfig struct {
	Type        string `yaml:"type"`
	BearerToken string `yaml:"-" json:"-"`
	Username    string `yaml:"-" json:"-"`
	Password    string `yaml:"-" json:"-"`
}

type RemoteSyslogConfig struct {
	Enabled      bool                  `yaml:"enabled"`
	ForwardDebug bool                  `yaml:"forward_debug"`
	Address      string                `yaml:"address"`
	Transport    string                `yaml:"transport"`
	AppName      string                `yaml:"app_name"`
	Facility     string                `yaml:"facility"`
	TLS          RemoteSyslogTLSConfig `yaml:"tls"`
}

type RemoteSyslogTLSConfig struct {
	VerifyPeer     *bool  `yaml:"verify_peer"`
	CAFile         string `yaml:"ca_file"`
	ClientCertFile string `yaml:"client_cert_file"`
	ClientKeyFile  string `yaml:"client_key_file"`
}

type LogDefaults struct {
	Custom   string `yaml:"custom"`
	Rotate   string `yaml:"rotate"`
	Keep     string `yaml:"keep"`
	Compress bool   `yaml:"compress"`
}

type LogKindConfig struct {
	Enabled          *bool           `yaml:"enabled"`
	Filename         string          `yaml:"filename"`
	Format           string          `yaml:"format"`
	Rotate           string          `yaml:"rotate"`
	Keep             string          `yaml:"keep"`
	Compress         *bool           `yaml:"compress"`
	IncludeUserAgent *bool           `yaml:"include_user_agent"`
	Group            string          `yaml:"group"`
	Events           map[string]bool `yaml:"events"`
	TokenUsage       bool            `yaml:"token_usage"`
}

// AuditLogPath resolves the configured audit filename inside the log directory.
func (c *Config) AuditLogPath() string {
	if c == nil {
		return ""
	}
	filename := strings.TrimSpace(c.Server.Logs.Audit.Filename)
	if filename == "" {
		filename = "audit.log"
	}
	return filepath.Join(c.Paths.LogDir, filename)
}

// ServerSecurityConfig controls retention for coordinated-disclosure reports.
type ServerSecurityConfig struct {
	Reports        SecurityReportsConfig `yaml:"reports"`
	AbuseDetection AbuseDetectionConfig  `yaml:"abuse_detection"`
	Blocklists     BlocklistsConfig      `yaml:"blocklists"`
	Allowlist      []IPNetworkEntry      `yaml:"allowlist,omitempty"`
	BlockedIPs     []IPNetworkEntry      `yaml:"blocked_ips,omitempty"`
}

type BlocklistsConfig struct {
	Enabled       bool                    `yaml:"enabled"`
	AutoUpdate    bool                    `yaml:"auto_update"`
	Action        string                  `yaml:"action"`
	RejectMessage string                  `yaml:"reject_message"`
	LogBlocked    bool                    `yaml:"log_blocked"`
	ExtraSources  []BlocklistSourceConfig `yaml:"extra_sources"`
}

type BlocklistSourceConfig struct {
	ID      string `yaml:"id"`
	Type    string `yaml:"type"`
	URL     string `yaml:"url"`
	Format  string `yaml:"format"`
	Enabled *bool  `yaml:"enabled"`
}

type AbuseDetectionConfig struct {
	RequestFlood RequestFloodConfig `yaml:"request_flood"`
	AutoBlockIP  *bool              `yaml:"auto_block_ip"`
	AutoAlert    *bool              `yaml:"auto_alert"`
}

type RequestFloodConfig struct {
	Multiplier    int    `yaml:"multiplier"`
	Window        string `yaml:"window"`
	BlockDuration string `yaml:"block_duration"`
}

// IPNetworkEntry is a configured allowlist or permanent IP block entry.
type IPNetworkEntry struct {
	CIDR        string    `yaml:"cidr" json:"cidr"`
	Description string    `yaml:"description,omitempty" json:"description,omitempty"`
	AddedAt     time.Time `yaml:"-" json:"added_at,omitempty"`
	AddedBy     string    `yaml:"-" json:"added_by,omitempty"`
}

type SecurityReportsConfig struct {
	RetentionDays int `yaml:"retention_days"`
}

// DebugConfig controls diagnostic handlers and their sampling costs. The
// runtime debug flag gates every setting here, regardless of application mode.
type DebugConfig struct {
	PProf                bool   `yaml:"pprof"`
	LogQueries           bool   `yaml:"log_queries"`
	LogCache             bool   `yaml:"log_cache"`
	LogBodies            bool   `yaml:"log_bodies"`
	MaxBodyLogSize       string `yaml:"max_body_log_size"`
	BlockProfileRate     int    `yaml:"block_profile_rate"`
	MutexProfileFraction int    `yaml:"mutex_profile_fraction"`
	RuntimeEndpoints     bool   `yaml:"runtime_endpoints"`
}

// MaxBodyLogSizeBytes returns the validated cap for debug body previews.
func (c DebugConfig) MaxBodyLogSizeBytes() int64 {
	if size, err := parseSizeBytes(c.MaxBodyLogSize); err == nil && size > 0 {
		return size
	}
	return 10 * 1024
}

// RequestTimeoutConfig bounds the ordinary HTTP request and response phases.
type RequestTimeoutConfig struct {
	Read  string `yaml:"read"`
	Write string `yaml:"write"`
}

// RequestLimitConfig bounds HTTP request bodies and active work.
type RequestLimitConfig struct {
	MaxActiveRequests any                  `yaml:"max_active_requests"`
	MaxBodySize       string               `yaml:"max_body_size"`
	Timeout           RequestTimeoutConfig `yaml:"timeout"`
	Read              RateLimitWindow      `yaml:"read"`
	Write             RateLimitWindow      `yaml:"write"`
	Health            RateLimitWindow      `yaml:"health"`
	Strict            RateLimitWindow      `yaml:"strict"`
	AuthFailures      RateLimitWindow      `yaml:"auth_failures"`
	GlobalBurst       int                  `yaml:"global_burst"`
}

func (c RequestLimitConfig) TransferLimit() int {
	return 8
}

func (c RequestLimitConfig) RateLimitConfig() RateLimitConfig {
	return RateLimitConfig{
		Read: c.Read, Write: c.Write, Health: c.Health, Strict: c.Strict,
		AuthFailures: c.AuthFailures, GlobalBurst: c.GlobalBurst,
		PrefixRequests: c.AuthFailures.PrefixRequests, GlobalRequests: c.AuthFailures.GlobalRequests,
	}
}

// ActiveRequestLimit returns the override or the CPU-scaled default.
func (c RequestLimitConfig) ActiveRequestLimit() int {
	if value, ok := configuredActiveRequestLimit(c.MaxActiveRequests); ok {
		return value
	}
	count := runtime.NumCPU() * 64
	if count < 32 {
		return 32
	}
	if count > 4096 {
		return 4096
	}
	return count
}

func configuredActiveRequestLimit(raw any) (int, bool) {
	if raw == nil {
		return 0, false
	}
	value, err := strconv.Atoi(strings.TrimSpace(fmt.Sprint(raw)))
	return value, err == nil && value >= 1 && value <= 65536
}

// MaxBodySizeBytes returns the configured limit, falling back to the documented
// default when a caller uses an unvalidated configuration snapshot.
func (c RequestLimitConfig) MaxBodySizeBytes() int64 {
	if size, err := parseSizeBytes(c.MaxBodySize); err == nil && size > 0 {
		return size
	}
	return 10 * 1024 * 1024
}

// SEOConfig contains validated metadata emitted by public HTML pages.
type SEOConfig struct {
	Keywords       []string          `yaml:"keywords"`
	Author         string            `yaml:"author"`
	OGImage        string            `yaml:"og_image"`
	TwitterHandle  string            `yaml:"twitter_handle"`
	TitleSeparator string            `yaml:"title_separator"`
	MetaTags       map[string]string `yaml:"meta_tags"`
	Canonical      string            `yaml:"canonical"`
	NoIndex        bool              `yaml:"noindex"`
	OpenGraph      SEOOpenGraph      `yaml:"opengraph"`
	Twitter        SEOTwitter        `yaml:"twitter"`
	Verification   SEOVerification   `yaml:"verification"`
}

// SEOVerification contains built-in and custom search-provider verification tags.
type SEOVerification struct {
	Google    string             `yaml:"google"`
	Bing      string             `yaml:"bing"`
	Yandex    string             `yaml:"yandex"`
	Baidu     string             `yaml:"baidu"`
	Pinterest string             `yaml:"pinterest"`
	Facebook  string             `yaml:"facebook"`
	Custom    []SEOCustomMetaTag `yaml:"custom"`
}

// SEOCustomMetaTag is a validated custom verification meta element.
type SEOCustomMetaTag struct {
	Name     string `yaml:"name"`
	Property string `yaml:"property"`
	Content  string `yaml:"content"`
}

// SEOOpenGraph contains OpenGraph metadata settings.
type SEOOpenGraph struct {
	Enabled  bool   `yaml:"enabled"`
	Type     string `yaml:"type"`
	SiteName string `yaml:"site_name"`
}

// SEOTwitter contains Twitter card metadata settings.
type SEOTwitter struct {
	Enabled bool   `yaml:"enabled"`
	Card    string `yaml:"card"`
	Creator string `yaml:"creator"`
}

type CacheConfig struct {
	Type          string `yaml:"type"`
	URL           string `yaml:"url"`
	Host          string `yaml:"host"`
	Port          int    `yaml:"port"`
	Username      string `yaml:"username"`
	Password      string `yaml:"password"`
	DB            int    `yaml:"db"`
	TLS           bool   `yaml:"tls"`
	TLSSkipVerify bool   `yaml:"tls_skip_verify"`
	TLSCA         string `yaml:"tls_ca"`
	TLSCert       string `yaml:"tls_cert"`
	TLSKey        string `yaml:"tls_key"`
	PoolSize      int    `yaml:"pool_size"`
	MinIdle       int    `yaml:"min_idle"`
	Timeout       string `yaml:"timeout"`
	Prefix        string `yaml:"prefix"`
	TTL           string `yaml:"ttl"`
}

type RateLimitConfig struct {
	Read           RateLimitWindow `yaml:"read"`
	Write          RateLimitWindow `yaml:"write"`
	Health         RateLimitWindow `yaml:"health"`
	Strict         RateLimitWindow `yaml:"strict"`
	AuthFailures   RateLimitWindow `yaml:"auth_failures"`
	GlobalBurst    int             `yaml:"global_burst"`
	PrefixRequests int             `yaml:"-"`
	GlobalRequests int             `yaml:"-"`
}

type RateLimitWindow struct {
	Requests       int `yaml:"requests"`
	Window         int `yaml:"window"`
	PrefixRequests int `yaml:"prefix_requests,omitempty"`
	GlobalRequests int `yaml:"global_requests,omitempty"`
}

// TokensConfig controls owner-token limits and browser cookie lifetime.
type TokensConfig struct {
	MaxLinked     int    `yaml:"max_linked"`
	CookieMaxAge  string `yaml:"cookie_max_age"`
	IdlePurgeDays int    `yaml:"idle_purge_days"`
}

// CookieMaxAgeDuration resolves the owner-token lifetime notation.
func (c TokensConfig) CookieMaxAgeDuration() time.Duration {
	if c.CookieMaxAge == "1y" {
		return 365 * 24 * time.Hour
	}
	if strings.HasSuffix(c.CookieMaxAge, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(c.CookieMaxAge, "d"))
		if err == nil && days > 0 {
			return time.Duration(days) * 24 * time.Hour
		}
		return 0
	}
	duration, err := time.ParseDuration(c.CookieMaxAge)
	if err != nil || duration <= 0 {
		return 0
	}
	return duration
}

// ContactConfig defines private recipients for report delivery.
type ContactConfig struct {
	Admin      ContactRoleConfig    `yaml:"admin"`
	Security   ContactRoleConfig    `yaml:"security"`
	Abuse      ContactRoleConfig    `yaml:"abuse"`
	General    ContactRoleConfig    `yaml:"general"`
	Postmaster ContactMailboxConfig `yaml:"postmaster"`
	DPO        ContactDPOConfig     `yaml:"dpo"`
}

// ContactMailboxConfig defines a mail-only contact address.
type ContactMailboxConfig struct {
	Email string `yaml:"email"`
}

// ResolveContactDefaults replaces the built-in FQDN placeholders with the
// startup FQDN while preserving an explicitly empty optional role address.
func ResolveContactDefaults(contact ContactConfig, fqdn string) ContactConfig {
	fqdn = strings.TrimSuffix(strings.TrimSpace(fqdn), ".")
	resolve := func(address string) string {
		if fqdn == "" {
			return ""
		}
		return strings.ReplaceAll(address, "{fqdn}", fqdn)
	}
	if contact.Admin.Email == "" || contact.Admin.Email == "webmaster@{fqdn}" {
		contact.Admin.Email = resolve("webmaster@{fqdn}")
	}
	if contact.Security.Email == "security@{fqdn}" {
		contact.Security.Email = resolve(contact.Security.Email)
	}
	if contact.Abuse.Email == "abuse@{fqdn}" {
		contact.Abuse.Email = resolve(contact.Abuse.Email)
	}
	if contact.Postmaster.Email == "postmaster@{fqdn}" {
		contact.Postmaster.Email = resolve(contact.Postmaster.Email)
	}
	return contact
}

// ContactRoleConfig defines an email and optional webhook URLs for a role.
type ContactRoleConfig struct {
	Email    string            `yaml:"email"`
	Webhooks map[string]string `yaml:"-"`
}

// IsBuiltInWebhookTransport reports whether this project provides a webhook adapter.
func IsBuiltInWebhookTransport(name string) bool {
	switch name {
	case "telegram", "discord", "slack", "generic":
		return true
	default:
		return false
	}
}

func (c ContactRoleConfig) MarshalYAML() (interface{}, error) {
	values := map[string]string{"email": c.Email}
	for _, transport := range []string{"telegram", "discord", "slack", "generic"} {
		values["webhooks_"+transport] = c.Webhooks[transport]
		values["webhooks_"+transport+"_secret"] = c.Webhooks[transport+"_secret"]
	}
	for key, value := range c.Webhooks {
		values["webhooks_"+key] = value
	}
	return values, nil
}

func (c *ContactRoleConfig) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("contact role config must be a mapping")
	}
	decoded := ContactRoleConfig{Webhooks: make(map[string]string)}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index].Value, node.Content[index+1]
		switch {
		case key == "email":
			if err := value.Decode(&decoded.Email); err != nil {
				return err
			}
		case strings.HasPrefix(key, "webhooks_"):
			var target string
			if err := value.Decode(&target); err != nil {
				return err
			}
			decoded.Webhooks[strings.TrimPrefix(key, "webhooks_")] = target
		}
	}
	*c = decoded
	return nil
}

// ContactDPOConfig defines the public data-protection contact.
type ContactDPOConfig struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

// PublicDPOContact returns the public DPO identity without exposing the admin address.
func (c ContactConfig) PublicDPOContact() (string, string) {
	name := strings.TrimSpace(c.DPO.Name)
	email := strings.TrimSpace(c.DPO.Email)
	if email == "" {
		email = strings.TrimSpace(c.General.Email)
	}
	return name, email
}

// PagesConfig controls visitor-facing forms and content.
type PagesConfig struct {
	Contact PageContactConfig `yaml:"contact"`
	Help    PageHelpConfig    `yaml:"help"`
}

// PageHelpConfig contains project-specific help content stored in server.d/pages.yml.
type PageHelpConfig struct {
	Content any    `yaml:"content"`
	MCP     string `yaml:"mcp"`
}

// DefaultMCPHelpContent describes casman's actual catalog tools and data.
const DefaultMCPHelpContent = `### casman manual-page catalog

Use the registered catalog tools with real manual-page names:

- Find entries with **getSearch** using q=ls; narrow results with section 1 or a platform such as linux.
- Read a page with **getManName** using name=ls, or use **getManSectionName** with section=1 and name=ls when the section is known.
- Compare stored versions with **getCompareName** using name=ls, or **getCompareSectionName** with section=1 and name=ls.

Example requests: find the Linux and FreeBSD ls(1) pages, read the Linux page, then compare the available platform versions. Search pages through the page argument when more results are needed. A page or translation may be absent from the embedded catalog; compare results include only stored versions. The project exposes MCP tools, not separate MCP resources or prompts.`

// ContentFor selects localized help content, then its default, then no extension.
func (p PageHelpConfig) ContentFor(language string) string {
	switch content := p.Content.(type) {
	case string:
		return content
	case map[string]interface{}:
		if value, ok := content[language].(string); ok && strings.TrimSpace(value) != "" {
			return value
		}
		if value, ok := content["default"].(string); ok {
			return value
		}
	case map[interface{}]interface{}:
		if value, ok := content[language].(string); ok && strings.TrimSpace(value) != "" {
			return value
		}
		if value, ok := content["default"].(string); ok {
			return value
		}
	}
	return ""
}

// PageContentConfig is an operator-authored page extension or replacement.
type PageContentConfig struct {
	Format string `yaml:"format"`
	Body   any    `yaml:"body"`
}

// ContentFor selects a language-specific body, then its default, then a plain body.
func (p PageContentConfig) ContentFor(language string) string {
	switch body := p.Body.(type) {
	case string:
		return body
	case map[string]interface{}:
		if value, ok := body[language].(string); ok && strings.TrimSpace(value) != "" {
			return value
		}
		if value, ok := body["default"].(string); ok {
			return value
		}
	case map[interface{}]interface{}:
		if value, ok := body[language].(string); ok && strings.TrimSpace(value) != "" {
			return value
		}
		if value, ok := body["default"].(string); ok {
			return value
		}
	}
	return ""
}

// BrandingContentConfig contains operator-provided public page content.
type BrandingContentConfig struct {
	Header  PageContentConfig `yaml:"header"`
	Footer  PageContentConfig `yaml:"footer"`
	About   PageContentConfig `yaml:"about"`
	Privacy PageContentConfig `yaml:"privacy"`
	Terms   PageContentConfig `yaml:"terms"`
}

// PrivacyConfig contains the deployment facts shown on the privacy page.
type PrivacyConfig struct {
	Data       PrivacyDataConfig       `yaml:"data"`
	Consent    PrivacyConsentConfig    `yaml:"consent"`
	Cookies    PrivacyCookiesConfig    `yaml:"cookies"`
	Retention  PrivacyRetentionConfig  `yaml:"retention"`
	ThirdParty PrivacyThirdPartyConfig `yaml:"third_party"`
}

// GetAnalyticsDescription returns the localized description and disclosure suffix.
func (p PrivacyConfig) GetAnalyticsDescription(language string) string {
	suffix := "privacy.cookies.analytics_suffix_not_sold"
	if p.Data.Sold {
		suffix = "privacy.cookies.analytics_suffix_sold"
	}
	return i18n.Translate(language, "privacy.cookies.analytics") + " " + i18n.Translate(language, suffix)
}

type PrivacyConsentConfig struct {
	ShowUntilAcknowledged bool                  `yaml:"show_until_acknowledged"`
	Message               string                `yaml:"message"`
	MessageIfSold         string                `yaml:"message_if_sold"`
	Policy                PrivacyConsentPolicy  `yaml:"policy"`
	Buttons               PrivacyConsentButtons `yaml:"buttons"`
	ShowPreferences       bool                  `yaml:"show_preferences"`
	PreferencesText       string                `yaml:"preferences_text"`
}

type PrivacyConsentPolicy struct {
	Text    string `yaml:"text"`
	URL     string `yaml:"url"`
	Version string `yaml:"version"`
}

type PrivacyConsentButtons struct {
	Decline string `yaml:"decline"`
	Accept  string `yaml:"accept"`
}

// PrivacyDataConfig describes where data is stored and any sharing.
type PrivacyDataConfig struct {
	Sold           bool                   `yaml:"sold"`
	StoredOnServer bool                   `yaml:"stored_on_server"`
	Sharing        []PrivacySharingConfig `yaml:"sharing"`
}

// PrivacySharingConfig records a specific data-sharing condition.
type PrivacySharingConfig struct {
	Condition string `yaml:"condition"`
	When      string `yaml:"when"`
	Data      string `yaml:"data"`
}

// PrivacyCookiesConfig describes cookie categories.
type PrivacyCookiesConfig struct {
	PreferencesEnabled bool `yaml:"preferences_enabled"`
	AnalyticsEnabled   bool `yaml:"analytics_enabled"`
}

// PrivacyRetentionConfig describes retention and visitor data rights.
type PrivacyRetentionConfig struct {
	Period            string `yaml:"period"`
	ExportAvailable   bool   `yaml:"export_available"`
	DeletionAvailable bool   `yaml:"deletion_available"`
}

// PrivacyThirdPartyConfig lists external services that receive visitor data.
type PrivacyThirdPartyConfig struct {
	Services []PrivacyServiceConfig `yaml:"services"`
}

// PrivacyServiceConfig describes a third-party service and its data use.
type PrivacyServiceConfig struct {
	Name      string `yaml:"name"`
	Purpose   string `yaml:"purpose"`
	DataSent  string `yaml:"data_sent"`
	PolicyURL string `yaml:"policy_url"`
}

// PageContactConfig controls operator-configurable public report form settings.
type PageContactConfig struct {
	Enabled          bool   `yaml:"enabled"`
	Captcha          string `yaml:"captcha"`
	CaptchaSiteKey   string `yaml:"captcha_site_key"`
	CaptchaSecretKey string `yaml:"-" json:"-"`
	SuccessMessage   string `yaml:"success_message"`
}

// CORSConfig controls cross-origin requests according to AI.md PART 11.
type CORSConfig struct {
	AllowedOrigins   []string `yaml:"allowed_origins"`
	AllowCredentials bool     `yaml:"allow_credentials"`
	MaxAge           int      `yaml:"max_age"`
}

// UnmarshalYAML accepts AI.md's scalar or list origin policy and the internal
// map shape used by existing runtime snapshots.
func (cfg *CORSConfig) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.MappingNode {
		type configAlias CORSConfig
		var decoded configAlias
		if err := node.Decode(&decoded); err != nil {
			return err
		}
		*cfg = CORSConfig(decoded)
		return nil
	}
	var origins []string
	if node.Kind == yaml.SequenceNode {
		if err := node.Decode(&origins); err != nil {
			return err
		}
	} else if node.Kind == yaml.ScalarNode && node.Tag == "!!str" {
		if strings.TrimSpace(node.Value) == "" {
			cfg.AllowedOrigins = []string{""}
			return nil
		}
		for _, origin := range strings.Split(node.Value, ",") {
			if origin = strings.TrimSpace(origin); origin != "" {
				origins = append(origins, origin)
			}
		}
	} else {
		return fmt.Errorf("CORS policy must be a string, list, or mapping")
	}
	cfg.AllowedOrigins = origins
	cfg.AllowCredentials = false
	return nil
}

// MarshalYAML writes the canonical CORS origin policy defined by AI.md.
func (cfg CORSConfig) MarshalYAML() (interface{}, error) {
	if len(cfg.AllowedOrigins) == 0 {
		return "", nil
	}
	return strings.Join(cfg.AllowedOrigins, ","), nil
}

// TorConfig holds Tor hidden-service configuration per AI.md PART 32.
type TorConfig struct {
	Enabled bool `yaml:"enabled"`
	// Expose publishes the onion address on public discovery and help surfaces.
	Expose bool `yaml:"expose"`
	// Binary is the path to a tor executable; empty = auto-detect via PATH.
	Binary string `yaml:"binary"`
	// VirtualPort is the port advertised on the .onion (default 80).
	VirtualPort int `yaml:"virtual_port"`
	// BootstrapTimeout caps how long Start() waits for Tor to bootstrap.
	BootstrapTimeout string `yaml:"bootstrap_timeout"`
	// StartupTimeout caps how long the control-port file may take to become valid.
	StartupTimeout string `yaml:"startup_timeout"`
	// SafeLogging enables Tor's SafeLogging directive.
	SafeLogging *bool `yaml:"safe_logging"`
	// UseNetwork routes the server's outbound HTTP through the bundled
	// Tor SOCKS5 proxy. Per-user proxy selection is unavailable because casman
	// does not enable multi-user accounts.
	UseNetwork bool `yaml:"use_network"`
	// ContactEmail is shown on Tor responses when set; clearnet contact data is never reused.
	ContactEmail string `yaml:"contact_email"`
	// MaxCircuits bounds pending circuits.
	MaxCircuits int `yaml:"max_circuits"`
	// CircuitTimeout sets the fixed Tor circuit build timeout.
	CircuitTimeout string `yaml:"circuit_timeout"`
	// MaxStreamsPerCircuit limits streams on one rendezvous circuit.
	MaxStreamsPerCircuit int `yaml:"max_streams_per_circuit"`
	// CloseCircuitOnStreamLimit closes circuits that exceed the stream limit.
	CloseCircuitOnStreamLimit *bool `yaml:"close_circuit_on_stream_limit"`
	// BandwidthRate is the sustained Tor bandwidth limit.
	BandwidthRate string `yaml:"bandwidth_rate"`
	// BandwidthBurst is the Tor burst bandwidth limit.
	BandwidthBurst string `yaml:"bandwidth_burst"`
	// MaxMonthlyBandwidth is the Tor accounting limit.
	MaxMonthlyBandwidth string `yaml:"max_monthly_bandwidth"`
	// NumIntroPoints is the hidden service introduction point count.
	NumIntroPoints int `yaml:"num_intro_points"`
	// Debug enables Tor process stdout and stderr forwarding.
	Debug bool `yaml:"debug"`
}

// I2PConfig controls the server's optional I2P eepsite.
type I2PConfig struct {
	Enabled          bool   `yaml:"enabled"`
	Expose           bool   `yaml:"expose"`
	Binary           string `yaml:"binary"`
	SAMAddress       string `yaml:"sam_address"`
	VirtualPort      int    `yaml:"virtual_port"`
	InboundLength    int    `yaml:"inbound_length"`
	OutboundLength   int    `yaml:"outbound_length"`
	InboundQuantity  int    `yaml:"inbound_quantity"`
	OutboundQuantity int    `yaml:"outbound_quantity"`
	SignatureType    int    `yaml:"signature_type"`
	BootstrapTimeout string `yaml:"bootstrap_timeout"`
}

// MetricsConfig holds Prometheus metrics configuration per PART 21.
type MetricsConfig struct {
	Enabled        bool              `yaml:"enabled"`
	Root           MetricsRootConfig `yaml:"root"`
	Auth           MetricsAuthConfig `yaml:"auth"`
	IncludeSystem  bool              `yaml:"include_system"`
	IncludeRuntime bool              `yaml:"include_runtime"`
}

type MetricsRootConfig struct {
	Enabled *bool `yaml:"enabled"`
}
type MetricsAuthConfig struct {
	AllowUnauthenticated bool                `yaml:"allow_unauthenticated"`
	Tokens               MetricsTokensConfig `yaml:"tokens"`
}
type MetricsTokensConfig struct {
	Prometheus string `yaml:"prometheus"`
	Grafana    string `yaml:"grafana"`
	Loki       string `yaml:"loki"`
}

// GeoIPConfig holds GeoIP configuration per PART 19.
type GeoIPConfig struct {
	DenyCountries       []string            `yaml:"deny_countries"`
	AllowCountries      []string            `yaml:"allow_countries"`
	UnknownBehavior     string              `yaml:"unknown_behavior"`
	TorBehavior         string              `yaml:"tor_behavior"`
	Presets             map[string][]string `yaml:"presets"`
	ContentRestrictions map[string][]string `yaml:"content_restrictions"`
}

// BackupConfig holds backup configuration per PART 22.
type BackupConfig struct {
	Dir        string                `yaml:"dir"`
	Retention  BackupRetentionConfig `yaml:"retention"`
	Encryption struct {
		Enabled      bool   `yaml:"enabled"`
		Password     string `yaml:"password"`
		PasswordHint string `yaml:"password_hint"`
	} `yaml:"encryption"`
}

type BackupRetentionConfig struct {
	MaxBackups   int    `yaml:"max_backups"`
	KeepWeekly   int    `yaml:"keep_weekly"`
	KeepMonthly  int    `yaml:"keep_monthly"`
	KeepYearly   int    `yaml:"keep_yearly"`
	MaxTotalSize string `yaml:"max_total_size"`
}

type RestoreConfig struct {
	MaxArchiveSize  string `yaml:"max_archive_size"`
	MaxExpandedSize string `yaml:"max_expanded_size"`
	MaxFiles        int64  `yaml:"max_files"`
	MaxPathLength   int    `yaml:"max_path_length"`
}

// BrandingConfig holds branding settings.
type BrandingConfig struct {
	Title       string                `yaml:"title"`
	Tagline     LocalizedText         `yaml:"tagline"`
	Description LocalizedText         `yaml:"description"`
	Favicon     string                `yaml:"favicon"`
	Logo        string                `yaml:"logo"`
	Content     BrandingContentConfig `yaml:"content"`
}

// LocalizedText stores one literal value or ordered language-specific values.
type LocalizedText struct {
	Text    string
	Entries []LocalizedTextEntry
}

// LocalizedTextEntry is one ordered language and text pair.
type LocalizedTextEntry struct {
	Language string
	Text     string
}

// UnmarshalYAML accepts one string or a map of language tags to strings.
func (text *LocalizedText) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode && node.Tag == "!!str" {
		text.Text = node.Value
		text.Entries = nil
		return nil
	}
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("localized text must be a string or language map")
	}
	entries := make([]LocalizedTextEntry, 0, len(node.Content)/2)
	for index := 0; index < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || value.Kind != yaml.ScalarNode || (value.Tag != "!!str" && value.Tag != "!!null") {
			return fmt.Errorf("localized text map entries must be string keys and values")
		}
		entryText := value.Value
		if value.Tag == "!!null" {
			entryText = ""
		}
		entries = append(entries, LocalizedTextEntry{Language: key.Value, Text: entryText})
	}
	text.Text = ""
	text.Entries = entries
	return nil
}

// MarshalYAML preserves language-map order for the first-entry fallback.
func (text LocalizedText) MarshalYAML() (any, error) {
	if text.Entries == nil {
		return text.Text, nil
	}
	node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, entry := range text.Entries {
		node.Content = append(node.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: entry.Language},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: entry.Text},
		)
	}
	return node, nil
}

// Resolve selects request language, configured default, English, then first supported entry.
func (text LocalizedText) Resolve(field, language, defaultLanguage string, availableLanguages []string) string {
	if text.Entries == nil {
		return text.Text
	}
	available := make(map[string]struct{}, len(availableLanguages))
	for _, code := range availableLanguages {
		available[code] = struct{}{}
	}
	if len(available) == 0 {
		for _, code := range i18n.LanguageCodes() {
			available[code] = struct{}{}
		}
	}
	values := make(map[string]string, len(text.Entries))
	for _, entry := range text.Entries {
		if _, ok := available[entry.Language]; !ok {
			warningKey := "branding-language:" + field + ":" + entry.Language
			warnConfigAreaOnce(warningKey, fmt.Sprintf("WARNING: ignored unsupported language %q in branding.%s", entry.Language, field))
			continue
		}
		values[entry.Language] = entry.Text
	}
	for _, candidate := range []string{language, defaultLanguage, "en"} {
		if value := values[candidate]; strings.TrimSpace(value) != "" {
			return value
		}
	}
	for _, entry := range text.Entries {
		if _, ok := available[entry.Language]; ok && strings.TrimSpace(entry.Text) != "" {
			return entry.Text
		}
	}
	return ""
}

// SSLConfig holds SSL/TLS settings.
type SSLConfig struct {
	Enabled    bool   `yaml:"enabled"`
	Cert       string `yaml:"cert"`
	Key        string `yaml:"key"`
	MinVersion string `yaml:"min_version"`
	// DataDir is the on-disk root for ACME-issued certs and the account key.
	// Empty defaults to {data_dir}/ssl per AI.md PART 15.
	DataDir string `yaml:"data_dir"`

	LetsEncrypt LetsEncryptConfig `yaml:"letsencrypt"`
}

// LetsEncryptConfig holds Let's Encrypt settings.
type LetsEncryptConfig struct {
	Enabled        bool              `yaml:"enabled"`
	Email          string            `yaml:"email"`
	Challenge      string            `yaml:"challenge"`
	Staging        bool              `yaml:"staging"`
	DNSProvider    string            `yaml:"dns_provider"`
	DNSCredentials map[string]string `yaml:"dns_credentials"`
}

// DatabaseConfig holds database settings.
type DatabaseConfig struct {
	Driver   string              `yaml:"driver"`
	URL      string              `yaml:"url"`
	Token    string              `yaml:"token"`
	Host     string              `yaml:"host"`
	Port     string              `yaml:"port"`
	Name     string              `yaml:"name"`
	Username string              `yaml:"username"`
	Password string              `yaml:"password"`
	SSLMode  string              `yaml:"sslmode"`
	SSLCA    string              `yaml:"ssl_ca"`
	SSLCert  string              `yaml:"ssl_cert"`
	SSLKey   string              `yaml:"ssl_key"`
	Pool     DatabasePoolConfig  `yaml:"pool"`
	Cache    DatabaseCacheConfig `yaml:"cache"`
	Path     string              `yaml:"-"`
}

// DatabaseCacheConfig controls the SQLite mirror for remote libSQL.
type DatabaseCacheConfig struct {
	Path         string `yaml:"path"`
	SyncInterval string `yaml:"sync_interval"`
	MaxAge       string `yaml:"max_age"`
}

// DatabasePoolConfig controls database/sql connection pooling.
type DatabasePoolConfig struct {
	MaxOpen     int    `yaml:"max_open"`
	MaxIdle     int    `yaml:"max_idle"`
	MaxLifetime string `yaml:"max_lifetime"`
	MaxIdleTime string `yaml:"max_idle_time"`
}

// PathConfig holds resolved directory paths.
type PathConfig struct {
	ConfigDir   string
	DataDir     string
	DatabaseDir string
	CacheDir    string
	LogDir      string
	BackupDir   string
	PIDFile     string
}

// Save writes only this node's settings to server.yml atomically.
func (c *Config) Save() error {
	if c.Paths.ConfigDir == "" {
		return fmt.Errorf("config: empty ConfigDir")
	}
	configFile := filepath.Join(c.Paths.ConfigDir, "server.yml")
	serializable := *c
	serializable.Database = c.Server.Database
	values, err := configMap(&serializable)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	serverValues, _ := values["server"].(map[string]interface{})
	databaseValues, _ := values["db"].(map[string]interface{})
	for _, key := range []string{"password", "token"} {
		delete(databaseValues, key)
	}
	if raw, ok := databaseValues["url"].(string); ok && configURLHasCredential(raw) {
		delete(databaseValues, "url")
	}
	rootValues := values
	if cache, ok := rootValues["cache"].(map[string]interface{}); ok {
		if raw, ok := cache["url"].(string); ok && configURLHasCredential(raw) {
			delete(cache, "url")
		}
	}
	serverOnly := make(map[string]interface{})
	for _, key := range []string{"port", "address", "fqdn", "mode", "base_path", "daemonize", "pid_file", "api_version"} {
		if value, ok := serverValues[key]; ok {
			serverOnly[key] = value
		}
	}
	values = map[string]interface{}{"server": serverOnly, "db": databaseValues}
	for _, key := range []string{"cache", "debug", "ssl"} {
		if value, ok := rootValues[key]; ok {
			values[key] = value
		}
	}
	removeNullConfigValues(values)
	data, err := yaml.Marshal(values)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	tmp, err := os.CreateTemp(c.Paths.ConfigDir, "server.yml.*.tmp")
	if err != nil {
		return fmt.Errorf("temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := tmp.Write(append([]byte(serverConfigHeader), data...)); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp: %w", err)
	}
	if err := os.Rename(tmpPath, configFile); err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	dir, err := os.Open(c.Paths.ConfigDir)
	if err != nil {
		return fmt.Errorf("open config directory for sync: %w", err)
	}
	defer func() { _ = dir.Close() }()
	if err := dir.Sync(); err != nil && runtime.GOOS != "windows" {
		return fmt.Errorf("sync config directory: %w", err)
	}
	return nil
}

// Load loads configuration from the specified directories.
func Load(configDir, dataDir string) (*Config, error) {
	return LoadWithPathOverrides(PathConfig{ConfigDir: configDir, DataDir: dataDir})
}

// LoadWithPathOverrides applies directory flags before environment variables
// and platform defaults.
func LoadWithPathOverrides(overrides PathConfig) (*Config, error) {
	cfg, _, err := LoadWithSnapshots(overrides, nil)
	return cfg, err
}

// FileSnapshots retains the last syntactically valid YAML content for each
// configuration source so a reload can keep serving its last good copy.
type FileSnapshots struct {
	files    map[string][]byte
	rejected []ConfigRejection
}

// ConfigRejection describes invalid keys from a file-backed reload without
// retaining any configured values.
type ConfigRejection struct {
	SourceFile string
	Keys       []string
}

// LoadWithSnapshots loads configuration and returns fresh source snapshots.
// Malformed existing files reuse their prior snapshot when one is available.
func LoadWithSnapshots(overrides PathConfig, previous *FileSnapshots) (*Config, *FileSnapshots, error) {
	return loadWithSnapshots(overrides, previous, true, make(map[string]struct{}))
}

func loadWithSnapshots(overrides PathConfig, previous *FileSnapshots, migrate bool, unknownWarnings map[string]struct{}) (*Config, *FileSnapshots, error) {
	// Resolve paths
	paths := resolvePaths(overrides)
	snapshots := &FileSnapshots{files: make(map[string][]byte)}
	migrationDegraded := false

	// Ensure directories exist
	if err := ensureDirs(paths); err != nil {
		return nil, nil, err
	}
	if migrate {
		serverPath := filepath.Join(paths.ConfigDir, "server.yml")
		legacyPath := filepath.Join(paths.ConfigDir, "server.yaml")
		_, serverErr := os.Stat(serverPath)
		_, legacyErr := os.Stat(legacyPath)
		var migrationErr error
		if serverErr == nil || legacyErr == nil {
			migrationErr = migrateConfigLayoutWithSchedulePersistence(paths.ConfigDir, true)
		} else if os.IsNotExist(serverErr) && os.IsNotExist(legacyErr) {
			if _, migrationErr = prepareConfigAreaDir(paths.ConfigDir); migrationErr == nil {
				migrationErr = migrateLegacyGeoIPEnabledAreaFiles(paths.ConfigDir)
			}
			if migrationErr == nil {
				migrationErr = migrateLegacyAreaConfigKeys(paths.ConfigDir)
			}
		} else if serverErr != nil {
			migrationErr = serverErr
		} else {
			migrationErr = legacyErr
		}
		if migrationErr != nil {
			if strings.Contains(migrationErr.Error(), "legacy encrypted DNS credentials") {
				log.Printf("ERROR: configuration migration failed; legacy encrypted DNS credentials were preserved")
				migrationDegraded = true
			} else {
				return nil, nil, migrationErr
			}
		}
		if err := migrateBrandingAssets(paths.ConfigDir, paths.DataDir); err != nil {
			return nil, nil, err
		}
	}
	if err := enforcePrivate(paths); err != nil {
		return nil, nil, err
	}
	defaults := defaultConfig(paths)
	merged, err := configMap(defaults)
	if err != nil {
		return nil, nil, err
	}
	defaultValues, err := configMap(defaults)
	if err != nil {
		return nil, nil, err
	}
	sources := make(map[string]string)
	configFile := configFileForLoad(paths.ConfigDir)
	merged = applyConfigFile(configFile, merged, defaultValues, false, sources, previous, snapshots, unknownWarnings)
	merged, err = loadAreaFiles(paths.ConfigDir, merged, defaultValues, sources, previous, snapshots, unknownWarnings)
	if err != nil {
		return nil, nil, err
	}
	merged = applyConfigFile(filepath.Join(paths.ConfigDir, "secrets.yml"), merged, defaultValues, true, sources, previous, snapshots, unknownWarnings)
	expandConfigEnvironment(merged)
	sanitizeIPNetworkEntries(merged)
	cfg := defaultConfig(paths)
	mergedYAML, err := yaml.Marshal(merged)
	if err != nil {
		return nil, nil, fmt.Errorf("marshaling merged config: %w", err)
	}
	if err := yaml.Unmarshal(mergedYAML, cfg); err != nil {
		log.Printf("WARNING: invalid merged config; using defaults: %v", err)
		cfg = defaults
	}
	cfg.Server.Contact = ResolveContactDefaults(
		cfg.Server.Contact,
		ssl.GetFQDN(ProjectName, cfg.Server.Mode == "development" || cfg.Server.Mode == "debug"),
	)
	cfg.Server.Database = cfg.Database
	if secret, ok := getConfigPath(merged, "page.contact.captcha_secret_key"); ok {
		if value, isString := secret.(string); isString {
			cfg.Server.Pages.Contact.CaptchaSecretKey = value
		}
	}

	// Store resolved paths
	cfg.Paths = paths
	cfg.MigrationDegraded = migrationDegraded
	cfg.Sources = sources
	loadRemoteLokiAuthSecrets(cfg, merged, sources, paths.ConfigDir)
	switch {
	case cfg.Server.Logs.Remote.Loki.Auth.BearerToken != "":
		cfg.Server.Logs.Remote.Loki.Auth.Type = "bearer"
	case cfg.Server.Logs.Remote.Loki.Auth.Username != "" || cfg.Server.Logs.Remote.Loki.Auth.Password != "":
		cfg.Server.Logs.Remote.Loki.Auth.Type = "basic"
	}
	cfg.LegacyAppSecrets = collectLegacyAppSecrets(merged)
	seedInitialEnvironment(cfg, sources)
	if cfg.Server.Port != "" {
		if _, err := ParsePortSpec(cfg.Server.Port); err != nil {
			if strings.TrimSpace(cfg.Server.Port) != "0" {
				log.Printf("WARNING: invalid config value in %s for server.port; using a random port", configSource(sources, "server.port", configFile))
				cfg.Server.Port = ""
			}
		}
	}
	validateI2PConfig(cfg.Server.I2P, configSource(sources, "i2p", configFile))
	validateTrustedProxiesConfig(&cfg.Server.TrustedProxies, configSource(sources, "proxy", configFile))
	validateCORSConfig(&cfg.Server.CORS, configSource(sources, "cors", configFile))
	validateURLDetectionConfig(&cfg.URLDetection, configSource(sources, "url_detection", configFile))
	validateTokensConfig(&cfg.Server.Tokens, configSource(sources, "token", configFile))
	if cfg.Server.Backup != nil {
		cfg.Server.Backup.Encryption.Enabled = cfg.Server.Backup.Encryption.Password != ""
	}
	validateCSRFConfig(&cfg.Server.CSRF, configSource(sources, "csrf", configFile))
	validateSecurityReportsConfig(&cfg.Server.Security, configSource(sources, "security.reports", configFile))
	validateBlocklistsConfig(&cfg.Server.Security.Blocklists, configSource(sources, "security.blocklists", configFile))
	if cfg.Server.GeoIP == nil {
		cfg.Server.GeoIP = defaultConfig(paths).Server.GeoIP
	}
	validateGeoIPConfig(cfg.Server.GeoIP, configSource(sources, "geoip", configFile))
	validateAbuseDetectionConfig(&cfg.Server.Security.AbuseDetection, configSource(sources, "security.abuse_detection", configFile))
	validateContactCaptchaConfig(&cfg.Server.Pages.Contact, configSource(sources, "page.contact", configFile))
	validateAPIVersion(&cfg.Server.APIVersion, configSource(sources, "server.api_version", configFile))
	if baseURL, err := NormalizeBaseURL(cfg.Server.BaseURL); err != nil {
		log.Printf("WARNING: invalid config value in %s for server.base_path; using default /", configSource(sources, "server.base_path", configFile))
		cfg.Server.BaseURL = "/"
	} else {
		cfg.Server.BaseURL = baseURL
	}
	validateUpdateConfig(cfg.Server.Update, configSource(sources, "update", configFile))
	validateMaintenanceConfig(&cfg.Server.Maintenance, configSource(sources, "maintenance", configFile))
	validateRateLimitConfig(&cfg.Server.RateLimit, configSource(sources, "limit", configFile))
	validateCacheConfig(&cfg.Server.Cache, configSource(sources, "cache", configFile))
	validateEmailNotificationsConfig(&cfg.Server.Notifications.Email, configSource(sources, "notify.email", configFile))
	validateNotificationChecks(&cfg.Server.Notifications, configSource(sources, "notify", configFile))
	validateLLMsConfig(&cfg.Web.LLMs, configSource(sources, "web.llms", configFile))
	validateWebUIConfig(&cfg.Web.UI)
	validateWebReportsConfig(&cfg.Web.Reports, configSource(sources, "web.reports", configFile))
	validateWebHSTSConfig(&cfg.Web.HSTS, configSource(sources, "web.hsts", configFile))
	validateWebCSPConfig(&cfg.Web.CSP, configSource(sources, "web.csp", configFile))
	validateWebHeadersConfig(&cfg.Web.Headers, configSource(sources, "web.headers", configFile))
	validateWebSecurityConfig(&cfg.Web.Security, configSource(sources, "web.security", configFile))
	validateWebAnnouncementsConfig(&cfg.Web.Announcements, configSource(sources, "web.announcements", configFile))
	validateSEOConfig(&cfg.Server.SEO, configSource(sources, "seo", configFile))
	validateBrandingContent(&cfg.Server.Branding.Content, configSource(sources, "branding.content", configFile))
	validatePrivacyConsentConfig(&cfg.Server.Privacy.Consent, configSource(sources, "privacy.consent", configFile))
	validateI18NConfig(&cfg.Server.I18N, configSource(sources, "i18n", configFile))
	validateBrandingImages(&cfg.Server.Branding, &cfg.Server.SEO, paths.DataDir, configFile)
	validateRequestLimitConfig(&cfg.Limit, configSource(sources, "limit", configFile), sources)
	validateDebugConfig(&cfg.Server.Debug, configSource(sources, "debug", configFile))
	validateApplicationMode(&cfg.Server.Mode, configSource(sources, "server.mode", configFile))
	validateLogsConfig(&cfg.Server.Logs, cfg.Server.Mode, configSource(sources, "logging", configFile))

	// Resolve path variables in config
	if _, configured := sources["db.url"]; !configured && cfg.Server.Database.URL == "{data_dir}/db/server.db" {
		cfg.Server.Database.URL = filepath.Join(paths.DatabaseDir, "server.db")
	}
	cfg.Server.Database.URL = resolvePlaceholders(cfg.Server.Database.URL, paths)
	if cfg.Server.Database.URL != "" {
		cfg.Server.Database.Path = cfg.Server.Database.URL
	}
	cfg.Server.Database.Path = resolvePlaceholders(cfg.Server.Database.Path, paths)
	if cfg.Server.Database.Cache.Path == "" {
		cfg.Server.Database.Cache.Path = filepath.Join(paths.DatabaseDir, "cache.db")
	} else {
		cfg.Server.Database.Cache.Path = resolvePlaceholders(cfg.Server.Database.Cache.Path, paths)
	}
	cfg.Server.Database.Driver = normalizeDatabaseDriver(cfg.Server.Database.Driver, cfg.Server.Database.URL)
	validateDatabaseConfig(&cfg.Server.Database, configSource(sources, "db", configFile), paths.DatabaseDir)
	cfg.Database = cfg.Server.Database
	cfg.Server.Database.Path = cfg.Server.Database.URL

	if migrate {
		before := migrationConfigState(paths.ConfigDir)
		persistMissingSchedules := true
		if previous != nil {
			if _, hadPrimaryConfig := previous.files[configFile]; hadPrimaryConfig {
				if _, statErr := os.Stat(configFile); os.IsNotExist(statErr) {
					persistMissingSchedules = false
				}
			}
		}
		if err := migrateConfigLayoutWithSchedulePersistence(paths.ConfigDir, persistMissingSchedules); err != nil {
			log.Printf("ERROR: configuration migration failed; configuration health is degraded: %v", err)
			cfg.MigrationDegraded = true
		} else if err := migrateSecretValues(paths.ConfigDir); err != nil {
			log.Printf("ERROR: configuration secret migration failed; configuration health is degraded")
			cfg.MigrationDegraded = true
		}
		if !sameMigrationConfigState(before, migrationConfigState(paths.ConfigDir)) {
			updated, updatedSnapshots, loadErr := loadWithSnapshots(paths, snapshots, false, unknownWarnings)
			if updated != nil && cfg.MigrationDegraded {
				updated.MigrationDegraded = true
			}
			return updated, updatedSnapshots, loadErr
		}
	}

	return cfg, snapshots, nil
}

func validateURLDetectionConfig(cfg *URLDetectionConfig, configFile string) {
	if cfg.MinSamples < 1 || cfg.MinSamples > 1000 {
		log.Printf("WARNING: invalid config value in %s for url_detection.min_samples; using default 3", configFile)
		cfg.MinSamples = 3
	}
	window, err := time.ParseDuration(cfg.SampleWindow)
	if err != nil || window < time.Minute || window > 24*time.Hour {
		log.Printf("WARNING: invalid config value in %s for url_detection.sample_window; using default 5m", configFile)
		cfg.SampleWindow = "5m"
	}
}

func validateWebUIConfig(cfg *WebUIConfig) {
	if cfg.Theme == "" {
		cfg.Theme = "dark"
	} else if cfg.Theme != "dark" && cfg.Theme != "light" && cfg.Theme != "auto" {
		log.Printf("WARNING: invalid config value for web.ui.theme; using dark")
		cfg.Theme = "dark"
	}
	if cfg.Accent != "" && !theme.ValidAccent(cfg.Accent) {
		log.Printf("WARNING: invalid config value for web.ui.accent; using built-in accent")
		cfg.Accent = ""
	}
}

func loadRemoteLokiAuthSecrets(cfg *Config, values map[string]interface{}, sources map[string]string, configDir string) {
	if cfg == nil {
		return
	}
	secretsFile := filepath.Clean(filepath.Join(configDir, "secrets.yml"))
	for _, item := range []struct {
		key         string
		internalKey string
		set         func(string)
	}{
		{key: "metric.loki.push_token", internalKey: "metric.loki.push_token", set: func(value string) { cfg.Server.Logs.Remote.Loki.Auth.BearerToken = value }},
		{key: "metric.loki.user", internalKey: "metric.loki.user", set: func(value string) { cfg.Server.Logs.Remote.Loki.Auth.Username = value }},
		{key: "metric.loki.password", internalKey: "metric.loki.password", set: func(value string) { cfg.Server.Logs.Remote.Loki.Auth.Password = value }},
	} {
		lookupKey := item.key
		value, present := getConfigPath(values, lookupKey)
		if !present {
			lookupKey = item.internalKey
			value, present = getConfigPath(values, lookupKey)
		}
		if !present {
			continue
		}
		secret, ok := value.(string)
		if !ok || secret == "" {
			continue
		}
		if filepath.Clean(sources[lookupKey]) != secretsFile {
			log.Printf("WARNING: %s is secret material and must be stored in secrets.yml; ignoring configured value", item.key)
			continue
		}
		item.set(secret)
	}
}

func validateWebAnnouncementsConfig(cfg *WebAnnouncementsConfig, configFile string) {
	seen := make(map[string]struct{}, len(cfg.Messages))
	valid := make([]WebAnnouncementConfig, 0, len(cfg.Messages))
	for index, message := range cfg.Messages {
		position := index + 1
		if !validWebAnnouncementID(message.ID) {
			log.Printf("WARNING: ignoring web.announcements.messages[%d] with a missing or invalid id in %s", position, configFile)
			continue
		}
		if _, duplicate := seen[message.ID]; duplicate {
			log.Printf("WARNING: ignoring web.announcements.messages[%d] with a duplicate id in %s", position, configFile)
			continue
		}
		seen[message.ID] = struct{}{}
		if strings.TrimSpace(message.Message) == "" {
			log.Printf("WARNING: ignoring web.announcements.messages entry without a message in %s", configFile)
			continue
		}
		if message.Type == "" {
			message.Type = "info"
		}
		switch message.Type {
		case "info", "warning", "error", "success":
		default:
			log.Printf("WARNING: ignoring web.announcements.messages entry with an invalid type in %s", configFile)
			continue
		}
		start, validStart := parseAnnouncementTime(message.Start)
		end, validEnd := parseAnnouncementTime(message.End)
		if !validStart || !validEnd || !start.IsZero() && !end.IsZero() && !start.Before(end) {
			log.Printf("WARNING: ignoring web.announcements.messages entry with an invalid UTC window in %s", configFile)
			continue
		}
		valid = append(valid, message)
	}
	cfg.Messages = valid
}

func validWebAnnouncementID(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, character := range value {
		if character < 'a' || character > 'z' {
			if character < '0' || character > '9' {
				if character != '-' {
					return false
				}
			}
		}
	}
	return true
}

func parseAnnouncementTime(value string) (time.Time, bool) {
	if value == "" {
		return time.Time{}, true
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, false
	}
	_, offset := parsed.Zone()
	return parsed, offset == 0
}

func validateEmailNotificationsConfig(cfg *EmailNotificationsConfig, configFile string) {
	if cfg.SMTP.Port < 1 || cfg.SMTP.Port > 65535 {
		log.Printf("WARNING: invalid notify.email.smtp.port in %s; using 587", configFile)
		cfg.SMTP.Port = 587
	}
	cfg.SMTP.TLS = strings.ToLower(strings.TrimSpace(cfg.SMTP.TLS))
	switch cfg.SMTP.TLS {
	case "auto", "starttls", "tls", "none":
	default:
		log.Printf("WARNING: invalid notify.email.smtp.tls in %s; using auto", configFile)
		cfg.SMTP.TLS = "auto"
	}
	cfg.SMTP.Host = strings.TrimSpace(cfg.SMTP.Host)
	cfg.SMTP.Username = strings.TrimSpace(cfg.SMTP.Username)
	cfg.From.Name = strings.TrimSpace(cfg.From.Name)
	cfg.From.Email = strings.TrimSpace(cfg.From.Email)
	cfg.ReplyTo = strings.TrimSpace(cfg.ReplyTo)
}

func validateNotificationChecks(cfg *NotificationsConfig, source string) {
	defaults := defaultConfig(PathConfig{}).Server.Notifications
	switch cfg.WebUI.Position {
	case "top-right", "top-left", "bottom-right", "bottom-left":
	default:
		log.Printf("WARNING: invalid notify.webui.position in %s; using %s", source, defaults.WebUI.Position)
		cfg.WebUI.Position = defaults.WebUI.Position
	}
	if cfg.WebUI.Duration < 0 {
		log.Printf("WARNING: invalid notify.webui.duration in %s; using %d", source, defaults.WebUI.Duration)
		cfg.WebUI.Duration = defaults.WebUI.Duration
	}
	if cfg.WebUI.WarningDuration < 0 {
		log.Printf("WARNING: invalid notify.webui.warning_duration in %s; using %d", source, defaults.WebUI.WarningDuration)
		cfg.WebUI.WarningDuration = defaults.WebUI.WarningDuration
	}
	if cfg.DatabaseError.Failures < 1 || cfg.DatabaseError.Failures > 100 {
		log.Printf("WARNING: invalid notify.database_error.failures in %s; using %d", source, defaults.DatabaseError.Failures)
		cfg.DatabaseError.Failures = defaults.DatabaseError.Failures
	}
	if mustParsePositiveDuration(cfg.DatabaseError.Repeat) == 0 {
		log.Printf("WARNING: invalid notify.database_error.repeat in %s; using %s", source, defaults.DatabaseError.Repeat)
		cfg.DatabaseError.Repeat = defaults.DatabaseError.Repeat
	}
	if cfg.DiskLow.ThresholdPercent <= 0 || cfg.DiskLow.ThresholdPercent > 100 {
		log.Printf("WARNING: invalid notify.disk_low.threshold_percent in %s; using %.0f", source, defaults.DiskLow.ThresholdPercent)
		cfg.DiskLow.ThresholdPercent = defaults.DiskLow.ThresholdPercent
	}
	if mustParsePositiveDuration(cfg.DiskLow.Repeat) == 0 {
		log.Printf("WARNING: invalid notify.disk_low.repeat in %s; using %s", source, defaults.DiskLow.Repeat)
		cfg.DiskLow.Repeat = defaults.DiskLow.Repeat
	}
}

func mustParsePositiveDuration(value string) time.Duration {
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return 0
	}
	return duration
}

func validateGeoIPConfig(cfg *GeoIPConfig, source string) {
	if cfg == nil {
		return
	}
	if cfg.DenyCountries == nil {
		cfg.DenyCountries = []string{}
	}
	if cfg.AllowCountries == nil {
		cfg.AllowCountries = []string{}
	}
	if cfg.Presets == nil {
		cfg.Presets = map[string][]string{}
	}
	if cfg.ContentRestrictions == nil {
		cfg.ContentRestrictions = map[string][]string{}
	}
	for key, behavior := range map[string]*string{
		"geoip.unknown_behavior": &cfg.UnknownBehavior,
		"geoip.tor_behavior":     &cfg.TorBehavior,
	} {
		if *behavior == "" {
			*behavior = "allow"
		}
		if *behavior != "allow" && *behavior != "deny" {
			log.Printf("WARNING: invalid config value in %s for %s; using allow", source, key)
			*behavior = "allow"
		}
	}
	normalize := func(key string, values []string) ([]string, bool) {
		seen := make(map[string]bool, len(values))
		result := make([]string, 0, len(values))
		for _, value := range values {
			country := strings.ToUpper(strings.TrimSpace(value))
			if len(country) != 2 || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z' {
				log.Printf("WARNING: invalid config value in %s for %s; using an empty list", source, key)
				return []string{}, false
			}
			if !seen[country] {
				seen[country] = true
				result = append(result, country)
			}
		}
		return result, true
	}
	cfg.DenyCountries, _ = normalize("geoip.deny_countries", cfg.DenyCountries)
	cfg.AllowCountries, _ = normalize("geoip.allow_countries", cfg.AllowCountries)
	for name, codes := range cfg.Presets {
		if strings.TrimSpace(name) == "" {
			log.Printf("WARNING: invalid config value in %s for server.geoip.presets; removing empty preset name", source)
			delete(cfg.Presets, name)
			continue
		}
		if countries, valid := normalize("geoip.presets."+name, codes); valid {
			cfg.Presets[name] = countries
		} else {
			delete(cfg.Presets, name)
		}
	}
	for selector, ids := range cfg.ContentRestrictions {
		originalSelector := selector
		selector = strings.ToUpper(strings.TrimSpace(selector))
		if selector != "UNKNOWN" && selector != "TOR" && (len(selector) != 2 || selector[0] < 'A' || selector[0] > 'Z' || selector[1] < 'A' || selector[1] > 'Z') {
			log.Printf("WARNING: invalid config value in %s for server.geoip.content_restrictions; removing invalid selector", source)
			delete(cfg.ContentRestrictions, originalSelector)
			continue
		}
		validIDs := make([]string, 0, len(ids))
		for _, id := range ids {
			if !validGeoIPContentID(id) {
				log.Printf("WARNING: invalid config value in %s for server.geoip.content_restrictions.%s; ignoring invalid content ID", source, selector)
				continue
			}
			validIDs = append(validIDs, id)
		}
		delete(cfg.ContentRestrictions, originalSelector)
		cfg.ContentRestrictions[selector] = append(cfg.ContentRestrictions[selector], validIDs...)
	}
}

func validGeoIPContentID(id string) bool {
	parts := strings.SplitN(id, ":", 2)
	if len(parts) != 2 || parts[0] != "manpage" || parts[1] == "" {
		return false
	}
	for _, char := range parts[1] {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') &&
			(char < '0' || char > '9') && !strings.ContainsRune("-._~", char) {
			return false
		}
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != parts[1] {
		return false
	}
	identity := strings.Split(string(decoded), "\x00")
	if len(identity) != 4 {
		return false
	}
	for _, value := range identity {
		if value == "" || !utf8.ValidString(value) {
			return false
		}
	}
	return true
}

func validateI18NConfig(cfg *I18NConfig, source string) {
	defaults := defaultConfig(PathConfig{}).Server.I18N
	cfg.DefaultLanguage = strings.ToLower(strings.TrimSpace(cfg.DefaultLanguage))
	if !i18n.IsSupported(cfg.DefaultLanguage) {
		log.Printf("WARNING: invalid config value in %s for i18n.default_language; using default %s", source, defaults.DefaultLanguage)
		cfg.DefaultLanguage = defaults.DefaultLanguage
	}

	available := make(map[string]bool, len(i18n.Languages()))
	invalidAvailable := false
	for _, language := range cfg.AvailableLanguages {
		language = strings.ToLower(strings.TrimSpace(language))
		if !i18n.IsSupported(language) {
			invalidAvailable = true
			continue
		}
		if available[language] {
			continue
		}
		available[language] = true
	}
	if invalidAvailable {
		log.Printf("WARNING: invalid config value in %s for i18n.available_languages; unsupported languages were ignored", source)
	}
	if len(available) == 0 {
		cfg.AvailableLanguages = append([]string(nil), defaults.AvailableLanguages...)
		available = make(map[string]bool, len(cfg.AvailableLanguages))
		for _, language := range cfg.AvailableLanguages {
			available[language] = true
		}
	} else {
		for _, language := range i18n.Languages() {
			if language.Required {
				available[language.Code] = true
			}
		}
		cfg.AvailableLanguages = cfg.AvailableLanguages[:0]
		for _, language := range i18n.Languages() {
			if available[language.Code] {
				cfg.AvailableLanguages = append(cfg.AvailableLanguages, language.Code)
			}
		}
	}
	if !available["en"] {
		cfg.AvailableLanguages = append(cfg.AvailableLanguages, "en")
		available["en"] = true
	}
	if !available[cfg.DefaultLanguage] {
		log.Printf("WARNING: invalid config value in %s for i18n.default_language; language %s is not available, using default %s", source, cfg.DefaultLanguage, defaults.DefaultLanguage)
		cfg.DefaultLanguage = defaults.DefaultLanguage
	}
}

func validatePrivacyConsentConfig(cfg *PrivacyConsentConfig, source string) {
	if cfg.ShowUntilAcknowledged {
		return
	}
	log.Printf("WARNING: invalid config value in %s for server.privacy.consent.show_until_acknowledged; using true", source)
	cfg.ShowUntilAcknowledged = true
}

func validateBrandingContent(content *BrandingContentConfig, configFile string) {
	validatePageContent(&content.Header, "branding.content.header", configFile, "html", "html")
	validatePageContent(&content.Footer, "branding.content.footer", configFile, "html", "html")
	validatePageContent(&content.About, "branding.content.about", configFile, "markdown", "md", "markdown", "html", "txt")
	validatePageContent(&content.Privacy, "branding.content.privacy", configFile, "markdown", "md", "markdown", "html", "txt")
	validatePageContent(&content.Terms, "branding.content.terms", configFile, "markdown", "md", "markdown", "html", "txt")
}

func validatePageContent(page *PageContentConfig, key, configFile, defaultFormat string, allowedFormats ...string) {
	if page.Body == nil {
		return
	}
	format := strings.ToLower(strings.TrimSpace(page.Format))
	if format == "" {
		format = defaultFormat
	}
	validFormat := false
	for _, allowed := range allowedFormats {
		if format == allowed {
			validFormat = true
			break
		}
	}
	values, validBody := pageContentValues(page.Body)
	validSize := true
	for _, value := range values {
		if len(value) > 256*1024 {
			validSize = false
			break
		}
	}
	if !validFormat || !validBody || !validSize {
		log.Printf("WARNING: ignoring invalid %s in %s", key, configFile)
		page.Format = ""
		page.Body = nil
		return
	}
	page.Format = format
}

func pageContentValues(body interface{}) ([]string, bool) {
	switch value := body.(type) {
	case string:
		return []string{value}, true
	case map[string]interface{}:
		values := make([]string, 0, len(value))
		for _, content := range value {
			text, ok := content.(string)
			if !ok {
				return nil, false
			}
			values = append(values, text)
		}
		return values, true
	default:
		return nil, false
	}
}

func validateContactCaptchaConfig(cfg *PageContactConfig, configFile string) {
	provider := strings.ToLower(strings.TrimSpace(cfg.Captcha))
	if provider == "" {
		provider = "simple"
	}
	if provider != "simple" && provider != "recaptcha" && provider != "hcaptcha" {
		log.Printf("WARNING: invalid config value in %s for server.pages.contact.captcha; using simple", configFile)
		cfg.Captcha = "simple"
		cfg.CaptchaSiteKey = ""
		cfg.CaptchaSecretKey = ""
		return
	}
	if provider != "simple" && strings.TrimSpace(cfg.CaptchaSiteKey) == "" {
		log.Printf("WARNING: missing server.pages.contact.captcha_site_key in %s; using simple", configFile)
		cfg.Captcha = "simple"
		cfg.CaptchaSiteKey = ""
		cfg.CaptchaSecretKey = ""
		return
	}
	if provider != "simple" && strings.TrimSpace(cfg.CaptchaSecretKey) == "" {
		log.Printf("WARNING: missing server.pages.contact.captcha_secret_key in secrets.yml; using simple")
		cfg.Captcha = "simple"
		cfg.CaptchaSiteKey = ""
		cfg.CaptchaSecretKey = ""
		return
	}
	cfg.Captcha = provider
	if provider == "simple" {
		cfg.CaptchaSiteKey = ""
		cfg.CaptchaSecretKey = ""
	}
}

func validateSecurityReportsConfig(cfg *ServerSecurityConfig, configFile string) {
	if cfg.Reports.RetentionDays <= 0 {
		log.Printf("WARNING: invalid config value in %s for security.reports.retention_days; using default 365", configFile)
		cfg.Reports.RetentionDays = 365
	}
}

func validateBlocklistsConfig(cfg *BlocklistsConfig, configFile string) {
	if cfg.Action != "reject" && cfg.Action != "drop" {
		log.Printf("WARNING: invalid config value in %s for security.blocklists.action; using reject", configFile)
		cfg.Action = "reject"
	}
	seen := map[string]struct{}{"firehol_level1": {}}
	for index := range cfg.ExtraSources {
		source := &cfg.ExtraSources[index]
		valid := regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`).MatchString(source.ID)
		if !valid {
			log.Printf("WARNING: invalid blocklist source id at index %d in %s; source disabled", index, configFile)
			setBlocklistSourceEnabled(source, false)
			continue
		}
		if _, exists := seen[source.ID]; exists {
			log.Printf("WARNING: duplicate or reserved blocklist source id %q in %s; source disabled", source.ID, configFile)
			setBlocklistSourceEnabled(source, false)
			continue
		}
		seen[source.ID] = struct{}{}
		if source.Type != "ip" && source.Type != "domain" {
			log.Printf("WARNING: invalid blocklist source type for %s in %s; source disabled", source.ID, configFile)
			setBlocklistSourceEnabled(source, false)
		}
		if source.Format == "" {
			source.Format = "auto"
		}
		if source.Format != "auto" && source.Format != "plain" && source.Format != "cidr" && source.Format != "hosts" {
			log.Printf("WARNING: invalid blocklist source format for %s in %s; source disabled", source.ID, configFile)
			setBlocklistSourceEnabled(source, false)
		}
		if (source.Format == "cidr" || source.Format == "hosts") && source.Type != "ip" {
			log.Printf("WARNING: blocklist format %s requires type ip for %s in %s; source disabled", source.Format, source.ID, configFile)
			setBlocklistSourceEnabled(source, false)
		}
		parsed, err := url.Parse(strings.TrimSpace(source.URL))
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
			log.Printf("WARNING: invalid HTTPS blocklist URL for %s in %s; source disabled", source.ID, configFile)
			setBlocklistSourceEnabled(source, false)
		}
		if source.Enabled == nil {
			source.Enabled = boolPointer(true)
		}
	}
}

func validateTrustedProxiesConfig(cfg *TrustedProxiesConfig, configFile string) {
	validHeaders := map[string]string{
		"x-forwarded-for": "X-Forwarded-For", "forwarded": "Forwarded",
		"cf-connecting-ip": "CF-Connecting-IP", "true-client-ip": "True-Client-IP",
		"x-real-ip": "X-Real-IP", "x-client-ip": "X-Client-IP",
	}
	if strings.EqualFold(strings.TrimSpace(cfg.ClientIPHeader), "") {
		cfg.ClientIPHeader = "auto"
	} else if strings.EqualFold(strings.TrimSpace(cfg.ClientIPHeader), "auto") {
		cfg.ClientIPHeader = "auto"
	} else if header, ok := validHeaders[strings.ToLower(strings.TrimSpace(cfg.ClientIPHeader))]; ok {
		cfg.ClientIPHeader = header
	} else {
		log.Printf("WARNING: invalid server.trusted_proxies.client_ip_header in %s; using auto", configFile)
		cfg.ClientIPHeader = "auto"
	}
	validName := regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)
	seen := make(map[string]struct{}, len(cfg.Additional))
	additional := make([]string, 0, len(cfg.Additional))
	for _, raw := range cfg.Additional {
		value := strings.TrimSpace(raw)
		if addr, err := netip.ParseAddr(value); err == nil {
			addr = addr.WithZone("")
			value = netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()).String()
		} else if prefix, err := netip.ParsePrefix(value); err == nil {
			addr := prefix.Addr()
			if prefix.Bits() == 0 {
				log.Printf("WARNING: all-address trusted proxy prefix is not allowed in %s; skipping", configFile)
				continue
			}
			if addr.Is4In6() {
				if prefix.Bits() < 96 {
					log.Printf("WARNING: invalid mapped IPv4 trusted proxy prefix in %s; skipping", configFile)
					continue
				}
				addr = addr.Unmap()
				prefix = netip.PrefixFrom(addr, prefix.Bits()-96)
			}
			value = prefix.Masked().String()
		} else if validName.MatchString(value) && len(value) <= 253 && net.ParseIP(value) == nil {
			value = strings.ToLower(value)
		} else {
			log.Printf("WARNING: invalid server.trusted_proxies.additional entry in %s; skipping", configFile)
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		additional = append(additional, value)
	}
	cfg.Additional = additional
}

func setBlocklistSourceEnabled(source *BlocklistSourceConfig, enabled bool) {
	value := enabled
	source.Enabled = &value
}

func validateDatabaseConfig(cfg *DatabaseConfig, configFile, databaseDir string) {
	defaults := DatabasePoolConfig{MaxOpen: 25, MaxIdle: 5, MaxLifetime: "5m", MaxIdleTime: "1m"}
	cfg.Driver = normalizeDatabaseDriver(cfg.Driver, cfg.URL)
	if cfg.Host == "" {
		cfg.Host = "localhost"
	}
	if cfg.Name == "" {
		cfg.Name = ProjectName
	}
	if cfg.Username == "" {
		cfg.Username = ProjectName
	}
	switch cfg.Driver {
	case "sqlite", "libsql", "postgres", "mysql", "mssql":
	default:
		log.Printf("WARNING: invalid config value in %s for db.driver; using sqlite", configFile)
		cfg.Driver = "sqlite"
	}
	if cfg.Driver == "libsql" {
		parsed, err := url.Parse(strings.TrimSpace(cfg.URL))
		validScheme := err == nil && (parsed.Scheme == "libsql" || parsed.Scheme == "https" || parsed.Scheme == "http")
		validURL := validScheme && parsed.Hostname() != ""
		if !validURL {
			log.Printf("WARNING: invalid config value in %s for db.url; the database will remain unavailable until the URL is corrected", configFile)
		}
	}
	if cfg.Pool.MaxOpen < 1 || cfg.Pool.MaxOpen > 1000 {
		log.Printf("WARNING: invalid config value in %s for db.pool.max_open; using default %d", configFile, defaults.MaxOpen)
		cfg.Pool.MaxOpen = defaults.MaxOpen
	}
	if cfg.Pool.MaxIdle < 0 || cfg.Pool.MaxIdle > cfg.Pool.MaxOpen {
		maxIdle := defaults.MaxIdle
		if maxIdle > cfg.Pool.MaxOpen {
			maxIdle = cfg.Pool.MaxOpen
		}
		log.Printf("WARNING: invalid config value in %s for db.pool.max_idle; using default %d", configFile, maxIdle)
		cfg.Pool.MaxIdle = maxIdle
	}
	if duration, err := time.ParseDuration(strings.TrimSpace(cfg.Pool.MaxLifetime)); err != nil || duration <= 0 {
		log.Printf("WARNING: invalid config value in %s for db.pool.max_lifetime; using default %s", configFile, defaults.MaxLifetime)
		cfg.Pool.MaxLifetime = defaults.MaxLifetime
	}
	if duration, err := time.ParseDuration(strings.TrimSpace(cfg.Pool.MaxIdleTime)); err != nil || duration <= 0 {
		log.Printf("WARNING: invalid config value in %s for db.pool.max_idle_time; using default %s", configFile, defaults.MaxIdleTime)
		cfg.Pool.MaxIdleTime = defaults.MaxIdleTime
	}
	if cfg.Cache.Path == "" {
		cfg.Cache.Path = filepath.Join(databaseDir, "cache.db")
	}
	if duration, err := time.ParseDuration(strings.TrimSpace(cfg.Cache.SyncInterval)); err != nil || duration <= 0 {
		cfg.Cache.SyncInterval = "30s"
	}
	if duration, err := time.ParseDuration(strings.TrimSpace(cfg.Cache.MaxAge)); err != nil || duration <= 0 {
		cfg.Cache.MaxAge = "1h"
	}
}

func validateAbuseDetectionConfig(cfg *AbuseDetectionConfig, configFile string) {
	defaults := AbuseDetectionConfig{
		RequestFlood: RequestFloodConfig{Multiplier: 10, Window: "60s", BlockDuration: "1h"},
		AutoBlockIP:  boolPointer(true), AutoAlert: boolPointer(true),
	}
	if cfg.RequestFlood.Multiplier < 1 || cfg.RequestFlood.Multiplier > 1000 {
		log.Printf("WARNING: invalid config value in %s for security.abuse_detection.request_flood.multiplier; using default %d", configFile, defaults.RequestFlood.Multiplier)
		cfg.RequestFlood.Multiplier = defaults.RequestFlood.Multiplier
	}
	if duration, err := time.ParseDuration(cfg.RequestFlood.Window); err != nil || duration <= 0 {
		log.Printf("WARNING: invalid config value in %s for security.abuse_detection.request_flood.window; using default %s", configFile, defaults.RequestFlood.Window)
		cfg.RequestFlood.Window = defaults.RequestFlood.Window
	}
	if duration, err := time.ParseDuration(cfg.RequestFlood.BlockDuration); err != nil || duration <= 0 {
		log.Printf("WARNING: invalid config value in %s for security.abuse_detection.request_flood.block_duration; using default %s", configFile, defaults.RequestFlood.BlockDuration)
		cfg.RequestFlood.BlockDuration = defaults.RequestFlood.BlockDuration
	}
	if cfg.AutoBlockIP == nil {
		cfg.AutoBlockIP = defaults.AutoBlockIP
	}
	if cfg.AutoAlert == nil {
		cfg.AutoAlert = defaults.AutoAlert
	}
}

func sanitizeIPNetworkEntries(values map[string]interface{}) {
	security, _ := getConfigPath(values, "security")
	settings, ok := security.(map[string]interface{})
	if !ok {
		return
	}
	for _, field := range []string{"allowlist", "blocked_ips"} {
		raw, exists := settings[field]
		if !exists {
			continue
		}
		entries, ok := raw.([]interface{})
		if !ok {
			log.Printf("WARNING: invalid security.%s field entries; skipping", field)
			delete(settings, field)
			continue
		}
		valid := make([]interface{}, 0, len(entries))
		for index, value := range entries {
			entry, ok := value.(map[string]interface{})
			if !ok {
				log.Printf("WARNING: invalid security.%s entry index %d field entry; skipping", field, index)
				continue
			}
			cidr, ok := entry["cidr"].(string)
			if !ok {
				log.Printf("WARNING: invalid security.%s entry index %d field cidr; skipping", field, index)
				continue
			}
			normalized, err := normalizeIPNetwork(cidr)
			if err != nil {
				log.Printf("WARNING: invalid security.%s entry index %d field cidr; skipping", field, index)
				continue
			}
			if description, exists := entry["description"]; exists {
				if _, ok := description.(string); !ok {
					log.Printf("WARNING: invalid security.%s entry index %d field description; skipping", field, index)
					continue
				}
			}
			entry["cidr"] = normalized
			valid = append(valid, entry)
		}
		settings[field] = valid
	}
}

func normalizeIPNetwork(value string) (string, error) {
	value = strings.TrimSpace(value)
	if address, err := netip.ParseAddr(value); err == nil {
		if address.Is4In6() {
			address = address.Unmap()
		}
		prefix := netip.PrefixFrom(address, address.BitLen())
		return prefix.String(), nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return "", err
	}
	address := prefix.Addr()
	if address.Is4In6() {
		address = address.Unmap()
		if prefix.Bits() < 96 {
			return "", fmt.Errorf("mapped IPv4 prefix is broader than its address family")
		}
		prefix = netip.PrefixFrom(address, prefix.Bits()-96)
	}
	if address.Is4() && prefix.Bits() < 8 || address.Is6() && prefix.Bits() < 16 {
		return "", fmt.Errorf("prefix is too broad")
	}
	return prefix.Masked().String(), nil
}

func validateWebSecurityConfig(cfg *WebSecurityConfig, configFile string) {
	validHost := regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)
	seen := make(map[string]struct{}, len(cfg.Keyservers))
	valid := make([]string, 0, len(cfg.Keyservers))
	for _, host := range cfg.Keyservers {
		host = strings.TrimSpace(host)
		if len(host) > 253 || net.ParseIP(host) != nil || !validHost.MatchString(host) {
			log.Printf("WARNING: ignoring invalid web.security.keyservers host in %s", configFile)
			continue
		}
		host = strings.ToLower(host)
		if _, exists := seen[host]; exists {
			continue
		}
		seen[host] = struct{}{}
		valid = append(valid, host)
	}
	cfg.Keyservers = valid
}

func validateWebReportsConfig(cfg *WebReportsConfig, configFile string) {
	if cfg.RateLimitPerMinute < 1 || cfg.RateLimitPerMinute > 100000 {
		log.Printf("WARNING: invalid config value in %s for web.reports.rate_limit_per_minute; using default 60", configFile)
		cfg.RateLimitPerMinute = 60
	}
	if cfg.RateLimitPerIPBurst < 1 || cfg.RateLimitPerIPBurst > 100000 {
		log.Printf("WARNING: invalid config value in %s for web.reports.rate_limit_per_ip_burst; using default 10", configFile)
		cfg.RateLimitPerIPBurst = 10
	}
}

func validateWebHSTSConfig(cfg *WebHSTSConfig, configFile string) {
	if cfg.MaxAgeSeconds < 0 {
		log.Printf("WARNING: invalid config value in %s for web.hsts.max_age_seconds; using default 63072000", configFile)
		cfg.MaxAgeSeconds = 63072000
	}
	if cfg.Enabled && cfg.MaxAgeSeconds == 0 {
		log.Printf("WARNING: web.hsts.max_age_seconds is 0; HSTS is disabled despite web.hsts.enabled=true")
	}
}

func validateWebCSPConfig(cfg *WebCSPConfig, configFile string) {
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode != "enforce" && mode != "report-only" {
		log.Printf("WARNING: invalid config value in %s for web.csp.mode; using default enforce", configFile)
		cfg.Mode = "enforce"
	} else {
		cfg.Mode = mode
	}
	if cfg.ReportsSampleRate < 0 || cfg.ReportsSampleRate > 1 {
		log.Printf("WARNING: invalid config value in %s for web.csp.reports_sample_rate; using default 1.0", configFile)
		cfg.ReportsSampleRate = 1
	}
}

func validateWebHeadersConfig(cfg *WebHeadersConfig, configFile string) {
	validateHeaderEnum(&cfg.COOP, []string{"unsafe-none", "same-origin", "same-origin-allow-popups"}, "web.headers.coop", "unsafe-none", configFile)
	validateHeaderEnum(&cfg.COEP, []string{"unsafe-none", "require-corp", "credentialless"}, "web.headers.coep", "unsafe-none", configFile)
	validateHeaderEnum(&cfg.CORP, []string{"cross-origin", "same-site", "same-origin"}, "web.headers.corp", "cross-origin", configFile)
	validateHeaderEnum(&cfg.CrossDomainPolicies, []string{"none", "master-only", "by-content-type", "all"}, "web.headers.cross_domain_policies", "none", configFile)
	validateHeaderEnum(&cfg.DNSPrefetchControl, []string{"", "on", "off"}, "web.headers.dns_prefetch_control", "", configFile)
	if cfg.NEL.MaxAgeSeconds < 0 {
		log.Printf("WARNING: invalid config value in %s for web.headers.nel.max_age_seconds; using default 2592000", configFile)
		cfg.NEL.MaxAgeSeconds = 2592000
	}
	if cfg.NEL.SampleRate < 0 || cfg.NEL.SampleRate > 1 {
		log.Printf("WARNING: invalid config value in %s for web.headers.nel.sample_rate; using default 1.0", configFile)
		cfg.NEL.SampleRate = 1
	}
}

func validateHeaderEnum(value *string, allowed []string, key, fallback, configFile string) {
	for _, option := range allowed {
		if *value == option {
			return
		}
	}
	if *value != "" {
		log.Printf("WARNING: invalid config value in %s for %s; using default %s", configFile, key, fallback)
	}
	*value = fallback
}

func configFileForLoad(configDir string) string {
	serverPath := filepath.Join(configDir, "server.yml")
	if _, err := os.Lstat(serverPath); err == nil || !os.IsNotExist(err) {
		return serverPath
	}
	legacyPath := filepath.Join(configDir, "server.yaml")
	if info, err := os.Lstat(legacyPath); err == nil && info.Mode().IsRegular() {
		return legacyPath
	}
	return serverPath
}

func migrationConfigState(configDir string) map[string]string {
	state := make(map[string]string)
	paths := []string{
		filepath.Join(configDir, "server.yml"),
		filepath.Join(configDir, "server.yaml"),
		filepath.Join(configDir, "secrets.yml"),
	}
	areaDir := ConfigAreaDir(configDir)
	entries, err := os.ReadDir(areaDir)
	if err == nil {
		for _, entry := range entries {
			if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || strings.HasSuffix(entry.Name(), ".bak") || strings.HasSuffix(entry.Name(), ".orig") || strings.HasSuffix(entry.Name(), "~") {
				continue
			}
			ext := strings.ToLower(filepath.Ext(entry.Name()))
			if ext == ".yml" || ext == ".yaml" {
				paths = append(paths, filepath.Join(areaDir, entry.Name()))
			}
		}
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err == nil {
			state[path] = string(data)
		}
	}
	return state
}

func sameMigrationConfigState(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for path, data := range left {
		if right[path] != data {
			return false
		}
	}
	return true
}

func configSource(sources map[string]string, key, fallback string) string {
	if source, ok := sources[key]; ok {
		return source
	}
	for path, source := range sources {
		if strings.HasPrefix(path, key+".") {
			return source
		}
	}
	return fallback
}

var legacyAppSecretNames = map[string]string{
	"security.installation_secret":                  "installation_secret",
	"security.installation_secret_previous":         "installation_secret_previous",
	"security.installation_secret_previous_expires": "installation_secret_previous_until",
	"security.encryption_key_previous":              "encryption_key_previous",
	"security.encryption_key_previous_expires":      "encryption_key_previous_until",
}

func collectLegacyAppSecrets(values map[string]interface{}) map[string]string {
	secrets := make(map[string]string)
	for path, name := range legacyAppSecretNames {
		if value, ok := getConfigPath(values, path); ok {
			secrets[name] = fmt.Sprint(value)
		}
	}
	return secrets
}

// RemoveImportedLegacyAppSecrets removes migrated values after database
// persistence has succeeded.
func (c *Config) RemoveImportedLegacyAppSecrets() error {
	if c == nil || len(c.LegacyAppSecrets) == 0 {
		return nil
	}
	byFile := make(map[string][]string)
	for path, name := range legacyAppSecretNames {
		if _, exists := c.LegacyAppSecrets[name]; !exists {
			continue
		}
		if source := c.Sources[path]; source != "" {
			byFile[source] = append(byFile[source], path)
		}
	}
	for path, keys := range byFile {
		if path == filepath.Join(c.Paths.ConfigDir, "server.yml") {
			if err := copyPrivateFile(path, path+".bak"); err != nil {
				return err
			}
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		values, invalid, err := decodeConfigYAML(data)
		if err != nil || len(invalid) != 0 {
			return fmt.Errorf("refusing to remove imported app secrets from invalid config file %s", path)
		}
		for _, key := range keys {
			deleteConfigPath(values, key)
		}
		pruneEmptyConfigMaps(values)
		encoded, err := yaml.Marshal(values)
		if err != nil {
			return err
		}
		if path == filepath.Join(c.Paths.ConfigDir, "server.yml") {
			encoded = append([]byte(serverConfigHeader), encoded...)
		}
		if err := writeConfigAtomically(path, encoded, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func validateSEOConfig(cfg *SEOConfig, configFile string) {
	defaults := SEOConfig{TitleSeparator: " - ", OpenGraph: SEOOpenGraph{Enabled: true, Type: "website"}, Twitter: SEOTwitter{Enabled: true, Card: "summary_large_image"}}
	if utf8.RuneCountInString(cfg.TitleSeparator) > 8 {
		log.Printf("WARNING: invalid config value in %s for seo.title_separator; using default", configFile)
		cfg.TitleSeparator = defaults.TitleSeparator
	}
	if cfg.OpenGraph.Type != "website" && cfg.OpenGraph.Type != "article" {
		log.Printf("WARNING: invalid config value in %s for seo.opengraph.type; using default website", configFile)
		cfg.OpenGraph.Type = defaults.OpenGraph.Type
	}
	if cfg.Twitter.Card != "summary" && cfg.Twitter.Card != "summary_large_image" {
		log.Printf("WARNING: invalid config value in %s for seo.twitter.card; using default summary_large_image", configFile)
		cfg.Twitter.Card = defaults.Twitter.Card
	}
	if cfg.Canonical != "" {
		parsed, err := url.Parse(cfg.Canonical)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			log.Printf("WARNING: invalid config value in %s for seo.canonical; ignoring value", configFile)
			cfg.Canonical = ""
		}
	}
	if len(cfg.MetaTags) > 20 {
		log.Printf("WARNING: invalid config value in %s for seo.meta_tags; ignoring tags beyond 20", configFile)
		keys := make([]string, 0, len(cfg.MetaTags))
		for key := range cfg.MetaTags {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys[20:] {
			delete(cfg.MetaTags, key)
		}
	}
	for key := range cfg.MetaTags {
		valid := key != ""
		for _, char := range key {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && !strings.ContainsRune(":_.-", char) {
				valid = false
				break
			}
		}
		if !valid || key == "description" || key == "keywords" || key == "author" || key == "robots" || key == "viewport" {
			log.Printf("WARNING: invalid or reserved config value in %s for seo.meta_tags.%s; ignoring tag", configFile, key)
			delete(cfg.MetaTags, key)
		}
	}
	for _, provider := range []struct {
		key, pattern string
		max          int
		value        *string
	}{
		{"google", `^[A-Za-z0-9_-]+$`, 43, &cfg.Verification.Google},
		{"bing", `^[A-F0-9]+$`, 32, &cfg.Verification.Bing},
		{"yandex", `^[a-f0-9]+$`, 32, &cfg.Verification.Yandex},
		{"baidu", `^[A-Za-z0-9]+$`, 32, &cfg.Verification.Baidu},
		{"pinterest", `^[a-f0-9]+$`, 32, &cfg.Verification.Pinterest},
		{"facebook", `^[a-z0-9]+$`, 64, &cfg.Verification.Facebook},
	} {
		if *provider.value != "" && (len(*provider.value) > provider.max || !regexp.MustCompile(provider.pattern).MatchString(*provider.value)) {
			log.Printf("WARNING: invalid config value in %s for seo.verification.%s; ignoring value", configFile, provider.key)
			*provider.value = ""
		}
	}
	customName := regexp.MustCompile(`^[A-Za-z0-9_:-]+$`)
	for index := 0; index < len(cfg.Verification.Custom); {
		tag := cfg.Verification.Custom[index]
		validAttribute := (tag.Name == "") != (tag.Property == "")
		attribute := tag.Name
		if tag.Property != "" {
			attribute = tag.Property
		}
		if !validAttribute || !customName.MatchString(attribute) || tag.Content == "" || utf8.RuneCountInString(tag.Content) > 256 {
			log.Printf("WARNING: invalid config value in %s for seo.verification.custom[%d]; ignoring tag", configFile, index)
			cfg.Verification.Custom = append(cfg.Verification.Custom[:index], cfg.Verification.Custom[index+1:]...)
			continue
		}
		index++
	}
}

// validateBrandingImages accepts only bounded image data, HTTPS URLs, and
// regular files directly inside the private data assets directory.
func validateBrandingImages(branding *BrandingConfig, seo *SEOConfig, dataDir, configFile string) {
	validate := func(value *string, key string) {
		if *value == "" {
			return
		}
		invalid := func() {
			log.Printf("WARNING: invalid config value in %s for %s; using embedded default", configFile, key)
			*value = ""
		}
		if strings.HasPrefix(*value, "data:") {
			parts := strings.SplitN(strings.TrimPrefix(*value, "data:"), ",", 2)
			if len(parts) != 2 {
				invalid()
				return
			}
			mediaType := strings.TrimSuffix(parts[0], ";base64")
			switch mediaType {
			case "image/png", "image/jpeg", "image/webp", "image/x-icon", "image/svg+xml":
			default:
				invalid()
				return
			}
			var data []byte
			var err error
			if strings.HasSuffix(parts[0], ";base64") {
				data, err = base64.StdEncoding.DecodeString(parts[1])
			} else {
				var decoded string
				decoded, err = url.PathUnescape(parts[1])
				data = []byte(decoded)
			}
			if err != nil || len(data) > 256*1024 {
				invalid()
			}
			return
		}
		if parsed, err := url.Parse(*value); err == nil && parsed.Scheme != "" {
			if parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
				invalid()
			}
			return
		}
		name := *value
		if name == "." || filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) {
			invalid()
			return
		}
		ext := strings.ToLower(filepath.Ext(name))
		switch ext {
		case ".svg", ".png", ".ico", ".webp", ".jpg":
		default:
			invalid()
			return
		}
		assetPath := filepath.Join(dataDir, "assets", name)
		info, err := os.Lstat(assetPath)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 256*1024 {
			invalid()
		}
	}
	validate(&branding.Logo, "branding.logo")
	validate(&branding.Favicon, "branding.favicon")
	validate(&seo.OGImage, "seo.og_image")
}

func validateI2PConfig(cfg *I2PConfig, configFile string) {
	if cfg == nil {
		return
	}
	defaults := &I2PConfig{
		Enabled: isApplicationContainer(), VirtualPort: 80,
		InboundLength: 3, OutboundLength: 3, InboundQuantity: 5, OutboundQuantity: 5,
		SignatureType: 7, BootstrapTimeout: "300s",
	}
	if cfg.SAMAddress != "" {
		if host, port, err := net.SplitHostPort(cfg.SAMAddress); err != nil || host == "" || !validPort(port) {
			log.Printf("WARNING: invalid config value in %s for i2p.sam_address; using default %s", configFile, defaults.SAMAddress)
			cfg.SAMAddress = defaults.SAMAddress
		}
	}
	if cfg.VirtualPort < 1 || cfg.VirtualPort > 65535 {
		log.Printf("WARNING: invalid config value in %s for i2p.virtual_port; using default %d", configFile, defaults.VirtualPort)
		cfg.VirtualPort = defaults.VirtualPort
	}
	for _, item := range []struct {
		name  string
		value *int
	}{
		{"inbound_length", &cfg.InboundLength}, {"outbound_length", &cfg.OutboundLength},
	} {
		if *item.value < 0 || *item.value > 7 {
			log.Printf("WARNING: invalid config value in %s for i2p.%s; using default 3", configFile, item.name)
			*item.value = 3
		}
	}
	for _, item := range []struct {
		name  string
		value *int
	}{
		{"inbound_quantity", &cfg.InboundQuantity}, {"outbound_quantity", &cfg.OutboundQuantity},
	} {
		if *item.value < 1 || *item.value > 16 {
			log.Printf("WARNING: invalid config value in %s for i2p.%s; using default 5", configFile, item.name)
			*item.value = 5
		}
	}
	if cfg.SignatureType < 0 || cfg.SignatureType > 65535 {
		log.Printf("WARNING: invalid config value in %s for i2p.signature_type; using default %d", configFile, defaults.SignatureType)
		cfg.SignatureType = defaults.SignatureType
	}
	if timeout, err := time.ParseDuration(strings.TrimSpace(cfg.BootstrapTimeout)); err != nil || timeout < 30*time.Second || timeout > 600*time.Second {
		log.Printf("WARNING: invalid config value in %s for i2p.bootstrap_timeout; using default %s", configFile, defaults.BootstrapTimeout)
		cfg.BootstrapTimeout = defaults.BootstrapTimeout
	}
}

func validPort(raw string) bool {
	port, err := strconv.Atoi(raw)
	return err == nil && port > 0 && port <= 65535
}

// ParsePortSpec validates one port or an HTTP/HTTPS pair and returns zero for a disabled HTTP port.
func ParsePortSpec(raw string) ([]int, error) {
	raw = strings.TrimSpace(raw)
	separator := ","
	if strings.Contains(raw, ":") {
		if strings.Contains(raw, ",") {
			return nil, fmt.Errorf("port must use one separator between one or two ports")
		}
		separator = ":"
	}
	parts := strings.Split(raw, separator)
	if len(parts) < 1 || len(parts) > 2 {
		return nil, fmt.Errorf("port must contain one or two ports")
	}
	ports := make([]int, len(parts))
	for index, part := range parts {
		value := strings.TrimSpace(part)
		if index == 0 && len(parts) == 2 && IsFalsy(value) {
			continue
		}
		if !validPort(value) {
			return nil, fmt.Errorf("port %q must be an integer from 1 to 65535", value)
		}
		ports[index], _ = strconv.Atoi(value)
	}
	return ports, nil
}

func validateCacheConfig(cfg *CacheConfig, configFile string) {
	defaults := CacheConfig{Type: "memory", Host: "localhost", Port: 6379, TLSSkipVerify: true, PoolSize: 10, MinIdle: 2, Timeout: "5s", Prefix: ProjectName + ":", TTL: "1h"}
	switch strings.ToLower(strings.TrimSpace(cfg.Type)) {
	case "", "memory":
		cfg.Type = defaults.Type
	case "none", "valkey", "redis":
		cfg.Type = strings.ToLower(strings.TrimSpace(cfg.Type))
	default:
		log.Printf("WARNING: invalid config value in %s for server.cache.type; using default memory", configFile)
		cfg.Type = defaults.Type
	}
	if cfg.URL != "" {
		parsed, err := url.Parse(strings.TrimSpace(cfg.URL))
		validNetworkURL := err == nil && parsed.Hostname() != "" && (parsed.Scheme == "redis" || parsed.Scheme == "valkey" || parsed.Scheme == "rediss" || parsed.Scheme == "valkeys")
		validSocketURL := err == nil && parsed.Scheme == "unix" && parsed.Host == "" && parsed.Fragment == "" && filepath.IsAbs(parsed.Path)
		if validSocketURL && parsed.User != nil {
			_, hasPassword := parsed.User.Password()
			validSocketURL = parsed.User.Username() == "" && hasPassword
		}
		if validSocketURL {
			query, queryErr := url.ParseQuery(parsed.RawQuery)
			if queryErr != nil {
				validSocketURL = false
			} else {
				for name, values := range query {
					if name != "db" || len(values) != 1 {
						validSocketURL = false
						break
					}
					value, valueErr := strconv.Atoi(values[0])
					if valueErr != nil || value < 0 {
						validSocketURL = false
						break
					}
				}
			}
		}
		if !validNetworkURL && !validSocketURL {
			log.Printf("WARNING: invalid config value in %s for server.cache.url; ignoring URL", configFile)
			cfg.URL = ""
		} else {
			switch parsed.Scheme {
			case "redis", "rediss":
				cfg.Type = "redis"
			case "valkey", "valkeys", "unix":
				cfg.Type = "valkey"
			}
		}
	}
	if strings.TrimSpace(cfg.Host) == "" {
		cfg.Host = defaults.Host
	}
	if strings.HasPrefix(cfg.Host, "unix:") {
		parsed, err := url.Parse(cfg.Host)
		if err != nil || parsed.Scheme != "unix" || parsed.Host != "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || !filepath.IsAbs(parsed.Path) {
			log.Printf("WARNING: invalid config value in %s for server.cache.host; using default %s", configFile, defaults.Host)
			cfg.Host = defaults.Host
		}
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		log.Printf("WARNING: invalid config value in %s for server.cache.port; using default %d", configFile, defaults.Port)
		cfg.Port = defaults.Port
	}
	if cfg.DB < 0 {
		log.Printf("WARNING: invalid config value in %s for server.cache.db; using default 0", configFile)
		cfg.DB = 0
	}
	if cfg.PoolSize < 1 || cfg.PoolSize > 1000 {
		log.Printf("WARNING: invalid config value in %s for server.cache.pool_size; using default %d", configFile, defaults.PoolSize)
		cfg.PoolSize = defaults.PoolSize
	}
	if cfg.MinIdle < 0 || cfg.MinIdle > cfg.PoolSize {
		log.Printf("WARNING: invalid config value in %s for server.cache.min_idle; using default %d", configFile, defaults.MinIdle)
		cfg.MinIdle = defaults.MinIdle
	}
	if d, err := time.ParseDuration(cfg.Timeout); err != nil || d <= 0 {
		log.Printf("WARNING: invalid config value in %s for server.cache.timeout; using default %s", configFile, defaults.Timeout)
		cfg.Timeout = defaults.Timeout
	}
	if d, err := time.ParseDuration(cfg.TTL); err != nil || d <= 0 {
		log.Printf("WARNING: invalid config value in %s for server.cache.ttl; using default %s", configFile, defaults.TTL)
		cfg.TTL = defaults.TTL
	}
	if strings.TrimSpace(cfg.Prefix) == "" || len(cfg.Prefix) > 128 || strings.ContainsAny(cfg.Prefix, " \t\r\n") {
		log.Printf("WARNING: invalid config value in %s for server.cache.prefix; using default prefix", configFile)
		cfg.Prefix = defaults.Prefix
	}
	for label, path := range map[string]string{"tls_ca": cfg.TLSCA, "tls_cert": cfg.TLSCert, "tls_key": cfg.TLSKey} {
		if path != "" && (filepath.IsAbs(path) || filepath.Base(path) != path || strings.Contains(path, "..")) {
			log.Printf("WARNING: invalid config value in %s for server.cache.%s; ignoring path", configFile, label)
			switch label {
			case "tls_ca":
				cfg.TLSCA = ""
			case "tls_cert":
				cfg.TLSCert = ""
			case "tls_key":
				cfg.TLSKey = ""
			}
		}
	}
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		log.Printf("WARNING: incomplete TLS client certificate settings in %s; disabling client certificate", configFile)
		cfg.TLSCert, cfg.TLSKey = "", ""
	}
}

func validateRateLimitConfig(cfg *RateLimitConfig, configFile string) {
	defaults := RateLimitConfig{
		Read:         RateLimitWindow{Requests: 120, Window: 60},
		Write:        RateLimitWindow{Requests: 10, Window: 60},
		Health:       RateLimitWindow{Requests: 120, Window: 60},
		Strict:       RateLimitWindow{Requests: 10, Window: 900},
		AuthFailures: RateLimitWindow{Requests: 5, Window: 900, PrefixRequests: 20, GlobalRequests: 1000},
		GlobalBurst:  240, PrefixRequests: 20, GlobalRequests: 1000,
	}
	for name, pair := range map[string]*RateLimitWindow{
		"read": &cfg.Read, "write": &cfg.Write, "health": &cfg.Health,
		"strict": &cfg.Strict, "auth_failures": &cfg.AuthFailures,
	} {
		fallback := defaults.Read
		switch name {
		case "write":
			fallback = defaults.Write
		case "health":
			fallback = defaults.Health
		case "strict":
			fallback = defaults.Strict
		case "auth_failures":
			fallback = defaults.AuthFailures
		}
		if pair.Requests < 1 || pair.Requests > 100000 {
			log.Printf("WARNING: invalid config value in %s for limit.%s.requests; using default %d", configFile, name, fallback.Requests)
			pair.Requests = fallback.Requests
		}
		if pair.Window < 1 || pair.Window > 86400 {
			log.Printf("WARNING: invalid config value in %s for limit.%s.window; using default %d", configFile, name, fallback.Window)
			pair.Window = fallback.Window
		}
	}
	if cfg.GlobalBurst < 1 || cfg.GlobalBurst > 1000000 {
		log.Printf("WARNING: invalid config value in %s for limit.global_burst; using default %d", configFile, defaults.GlobalBurst)
		cfg.GlobalBurst = defaults.GlobalBurst
	}
	if cfg.AuthFailures.PrefixRequests < 1 || cfg.AuthFailures.PrefixRequests > 1000000 {
		log.Printf("WARNING: invalid config value in %s for limit.auth_failures.prefix_requests; using default %d", configFile, defaults.PrefixRequests)
		cfg.AuthFailures.PrefixRequests = defaults.AuthFailures.PrefixRequests
	}
	if cfg.AuthFailures.GlobalRequests < 1 || cfg.AuthFailures.GlobalRequests > 10000000 {
		log.Printf("WARNING: invalid config value in %s for limit.auth_failures.global_requests; using default %d", configFile, defaults.GlobalRequests)
		cfg.AuthFailures.GlobalRequests = defaults.AuthFailures.GlobalRequests
	}
	cfg.PrefixRequests = cfg.AuthFailures.PrefixRequests
	cfg.GlobalRequests = cfg.AuthFailures.GlobalRequests
}

func validateCSRFConfig(cfg *CSRFConfig, configFile string) {
	secure := strings.ToLower(strings.TrimSpace(string(cfg.Secure)))
	if secure != "auto" && secure != "true" && secure != "false" {
		log.Printf("WARNING: invalid config value in %s for web.csrf.secure; using auto", configFile)
		secure = "auto"
	}
	cfg.Secure = CSRFMode(secure)

	paths := make([]string, 0, len(cfg.ExemptPaths))
	seen := make(map[string]struct{}, len(cfg.ExemptPaths))
	for _, pattern := range cfg.ExemptPaths {
		pattern = strings.TrimSpace(pattern)
		_, duplicate := seen[pattern]
		if !strings.HasPrefix(pattern, "/") || strings.ContainsAny(pattern, "\\?#") || path.Clean(pattern) != pattern {
			log.Printf("WARNING: invalid config value in %s for web.csrf.exempt_paths; ignoring %q", configFile, pattern)
			continue
		}
		if _, err := path.Match(pattern, "/"); err != nil {
			log.Printf("WARNING: invalid config value in %s for web.csrf.exempt_paths; ignoring %q", configFile, pattern)
			continue
		}
		if duplicate {
			continue
		}
		seen[pattern] = struct{}{}
		paths = append(paths, pattern)
	}
	cfg.ExemptPaths = paths
}

func validateRequestLimitConfig(cfg *RequestLimitConfig, configFile string, sources map[string]string) {
	defaults := RequestLimitConfig{MaxBodySize: "10MB", Timeout: RequestTimeoutConfig{Read: "30s", Write: "30s"}}
	bodySize, bodyErr := parseSizeBytes(cfg.MaxBodySize)
	if _, configured := sources["limit.max_body_size"]; !configured || bodyErr != nil || bodySize <= 0 {
		if configured {
			log.Printf("WARNING: invalid config value in %s for limit.max_body_size; using default %s", configFile, defaults.MaxBodySize)
		}
		cfg.MaxBodySize = defaults.MaxBodySize
	}
	for _, item := range []struct {
		name     string
		value    *string
		fallback string
	}{
		{"timeout.read", &cfg.Timeout.Read, defaults.Timeout.Read},
		{"timeout.write", &cfg.Timeout.Write, defaults.Timeout.Write},
	} {
		duration, err := time.ParseDuration(strings.TrimSpace(*item.value))
		if _, configured := sources["limit."+item.name]; !configured || err != nil || duration <= 0 {
			if configured {
				log.Printf("WARNING: invalid config value in %s for limit.%s; using default %s", configFile, item.name, item.fallback)
			}
			*item.value = item.fallback
		}
	}
	if _, configured := sources["limit.max_active_requests"]; !configured {
		cfg.MaxActiveRequests = nil
		return
	}
	if _, valid := configuredActiveRequestLimit(cfg.MaxActiveRequests); !valid {
		log.Printf("WARNING: invalid config value in %s for limit.max_active_requests; using CPU-scaled default", configFile)
		cfg.MaxActiveRequests = nil
	}
}

func validateDebugConfig(cfg *DebugConfig, configFile string) {
	if size, err := parseSizeBytes(cfg.MaxBodyLogSize); err != nil || size <= 0 {
		log.Printf("WARNING: invalid config value in %s for debug.max_body_log_size; using default 10KB", configFile)
		cfg.MaxBodyLogSize = "10KB"
	}
	if cfg.BlockProfileRate < 0 {
		log.Printf("WARNING: invalid config value in %s for debug.block_profile_rate; using default 1", configFile)
		cfg.BlockProfileRate = 1
	}
	if cfg.MutexProfileFraction < 0 {
		log.Printf("WARNING: invalid config value in %s for debug.mutex_profile_fraction; using default 1", configFile)
		cfg.MutexProfileFraction = 1
	}
}

func validateLogsConfig(cfg *LogsConfig, mode, configFile string) {
	defaults := defaultConfig(PathConfig{}).Server.Logs
	validLevel := map[string]bool{"debug": true, "info": true, "warn": true, "error": true}
	cfg.Level = strings.ToLower(strings.TrimSpace(cfg.Level))
	if cfg.Level != "" && !validLevel[cfg.Level] {
		log.Printf("WARNING: invalid config value in %s for logging.level; using mode default", configFile)
		cfg.Level = ""
	}
	if cfg.Level == "" && (mode == "development" || mode == "debug") {
		cfg.Level = "debug"
	}
	if cfg.Level == "" {
		cfg.Level = "info"
	}
	if strings.TrimSpace(cfg.Defaults.Rotate) == "" {
		cfg.Defaults.Rotate = defaults.Defaults.Rotate
	}
	if strings.TrimSpace(cfg.Defaults.Keep) == "" {
		cfg.Defaults.Keep = defaults.Defaults.Keep
	}
	if !validLogRotation(cfg.Defaults.Rotate) {
		log.Printf("WARNING: invalid config value in %s for logging.rotate; using %s", configFile, defaults.Defaults.Rotate)
		cfg.Defaults.Rotate = defaults.Defaults.Rotate
	}
	if !validLogRetention(cfg.Defaults.Keep) {
		log.Printf("WARNING: invalid config value in %s for logging.retention; using none", configFile)
		cfg.Defaults.Keep = "none"
	}
	kinds := []struct {
		name     string
		value    *LogKindConfig
		formats  map[string]bool
		fallback LogKindConfig
	}{
		{"access", &cfg.Access, map[string]bool{"apache": true, "nginx": true, "json": true, "custom": true}, defaults.Access},
		{"server", &cfg.Server, map[string]bool{"text": true, "json": true}, defaults.Server},
		{"error", &cfg.Error, map[string]bool{"text": true, "json": true}, defaults.Error},
		{"audit", &cfg.Audit, map[string]bool{"json": true}, defaults.Audit},
		{"security", &cfg.Security, map[string]bool{"fail2ban": true, "syslog": true, "cef": true, "json": true, "text": true}, defaults.Security},
		{"debug", &cfg.DebugLog, map[string]bool{"text": true, "json": true}, defaults.DebugLog},
	}
	for _, kind := range kinds {
		if kind.name == "audit" {
			if cfg.Audit.Filename == "" {
				cfg.Audit.Filename = "audit.log"
			}
			if !validAuditLogFilename(cfg.Audit.Filename) {
				log.Printf("WARNING: invalid config value in %s for logging.audit_log.file; using audit.log", configFile)
				cfg.Audit.Filename = "audit.log"
			}
		}
		kind.value.Format = strings.ToLower(strings.TrimSpace(kind.value.Format))
		if kind.value.Format == "" {
			kind.value.Format = kind.fallback.Format
		}
		if !kind.formats[kind.value.Format] {
			log.Printf("WARNING: invalid config value in %s for logging.%s.format; using %s", configFile, kind.name+"_log", kind.fallback.Format)
			kind.value.Format = kind.fallback.Format
		}
		fallbackRotate := kind.fallback.Rotate
		if fallbackRotate == "" {
			fallbackRotate = cfg.Defaults.Rotate
		}
		if kind.value.Rotate == "" {
			kind.value.Rotate = fallbackRotate
		}
		if kind.value.Keep == "" {
			kind.value.Keep = cfg.Defaults.Keep
		}
		if !validLogRotation(kind.value.Rotate) {
			rotationKey := "logging.rotate"
			if kind.name == "access" || kind.name == "audit" {
				rotationKey = "logging." + kind.name + "_log.rotate"
			}
			log.Printf("WARNING: invalid config value in %s for %s; using %s", configFile, rotationKey, fallbackRotate)
			kind.value.Rotate = fallbackRotate
		}
		if !validLogRetention(kind.value.Keep) {
			retentionKey := "logging.retention"
			if kind.name == "audit" {
				retentionKey = "logging.audit_log.retention"
			}
			log.Printf("WARNING: invalid config value in %s for %s; using %s", configFile, retentionKey, cfg.Defaults.Keep)
			kind.value.Keep = cfg.Defaults.Keep
		}
	}
	if cfg.Access.Format == "custom" && strings.TrimSpace(cfg.Defaults.Custom) == "" {
		log.Printf("WARNING: invalid config value in %s for logging.access_log.pattern; using the apache access format", configFile)
		cfg.Access.Format = defaults.Access.Format
	}
	if cfg.Audit.Enabled == nil {
		enabled := true
		cfg.Audit.Enabled = &enabled
	}
	cfg.Audit.Group = strings.TrimSpace(cfg.Audit.Group)
	if cfg.DebugLog.Enabled == nil {
		enabled := false
		cfg.DebugLog.Enabled = &enabled
	}
	validateRemoteLoki(&cfg.Remote.Loki, configFile)
	validateRemoteSyslog(&cfg.Remote.Syslog, configFile)
}

func validAuditLogFilename(filename string) bool {
	if len(filename) < 1 || len(filename) > 64 || filename == "." || filename == ".." || strings.HasSuffix(strings.ToLower(filename), ".anchor") {
		return false
	}
	for _, reserved := range []string{"server.log", "access.log", "error.log", "security.log", "debug.log"} {
		if strings.EqualFold(filename, reserved) {
			return false
		}
	}
	for _, char := range filename {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '.' || char == '_' || char == '-' {
			continue
		}
		return false
	}
	return true
}

func validateRemoteLoki(cfg *RemoteLokiConfig, configFile string) {
	if cfg == nil {
		return
	}
	cfg.PushURL = strings.TrimSpace(cfg.PushURL)
	cfg.TenantID = strings.TrimSpace(cfg.TenantID)
	if strings.ContainsAny(cfg.TenantID, "\r\n\x00") {
		cfg.TenantID = ""
	}
	parsedURL, err := url.ParseRequestURI(cfg.PushURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" || parsedURL.User != nil || parsedURL.RawQuery != "" || parsedURL.Fragment != "" || !strings.HasSuffix(parsedURL.Path, "/loki/api/v1/push") {
		if cfg.Enabled {
			log.Printf("WARNING: metric.loki.url requires a credential-free HTTP(S) push URL ending in /loki/api/v1/push in %s; disabling Loki delivery", configFile)
		}
		cfg.Enabled = false
	}
	if cfg.Enabled && parsedURL.Scheme == "http" && !remoteLokiHTTPHostAllowed(parsedURL.Hostname(), func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}) {
		log.Printf("WARNING: metric.loki.url permits plain HTTP only for loopback or private-network hosts in %s; disabling Loki delivery", configFile)
		cfg.Enabled = false
	}
	cfg.Auth.Type = strings.ToLower(strings.TrimSpace(cfg.Auth.Type))
	if cfg.Auth.Type == "" {
		cfg.Auth.Type = "none"
	}
	if cfg.Auth.Type != "none" && cfg.Auth.Type != "bearer" && cfg.Auth.Type != "basic" {
		log.Printf("WARNING: invalid config value in %s for metric.loki authentication; using none", configFile)
		cfg.Auth = RemoteLokiAuthConfig{Type: "none"}
	}
	if cfg.Enabled && (cfg.Auth.Type == "bearer" && cfg.Auth.BearerToken == "" || cfg.Auth.Type == "basic" && (cfg.Auth.Username == "" || cfg.Auth.Password == "")) {
		log.Printf("WARNING: remote Loki authentication credentials must be stored in secrets.yml; disabling Loki delivery")
		cfg.Enabled = false
	}
	if cfg.BatchSize <= 0 || cfg.BatchSize > 5000 {
		cfg.BatchSize = 1000
	}
	if duration, err := time.ParseDuration(strings.TrimSpace(cfg.FlushInterval)); err != nil || duration < 100*time.Millisecond || duration > time.Minute {
		cfg.FlushInterval = "1s"
	}
	if cfg.QueueCapacity <= 0 || cfg.QueueCapacity > 1_000_000 {
		cfg.QueueCapacity = 10000
	}
	labels := map[string]string{}
	for name, value := range cfg.Labels {
		switch name {
		case "service", "environment":
			if validSyslogToken(value, 128) {
				labels[name] = value
			}
		}
	}
	if labels["service"] == "" {
		labels["service"] = ProjectName
	}
	if _, ok := labels["environment"]; !ok {
		labels["environment"] = ""
	}
	cfg.Labels = labels
}

func remoteLokiHTTPHostAllowed(host string, lookup func(context.Context, string) ([]netip.Addr, error)) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		address = address.Unmap()
		return address.IsLoopback() || address.IsPrivate()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addresses, err := lookup(ctx, host)
	if err != nil || len(addresses) == 0 {
		return false
	}
	for _, address := range addresses {
		address = address.Unmap()
		if !address.IsLoopback() && !address.IsPrivate() {
			return false
		}
	}
	return true
}

func validateRemoteSyslog(cfg *RemoteSyslogConfig, configFile string) {
	if cfg == nil {
		return
	}
	cfg.Transport = strings.ToLower(strings.TrimSpace(cfg.Transport))
	if cfg.Transport == "" {
		cfg.Transport = "udp"
	}
	if cfg.Transport != "udp" && cfg.Transport != "tcp" && cfg.Transport != "tls" {
		log.Printf("WARNING: invalid config value in %s for logging.syslog.transport; disabling remote syslog", configFile)
		cfg.Enabled = false
		cfg.Transport = "udp"
	}
	cfg.AppName = strings.TrimSpace(cfg.AppName)
	if cfg.AppName == "" {
		cfg.AppName = ProjectName
	}
	if !validSyslogToken(cfg.AppName, 48) {
		log.Printf("WARNING: invalid config value in %s for logging.syslog.app_name; using %s", configFile, ProjectName)
		cfg.AppName = ProjectName
	}
	cfg.Facility = strings.ToLower(strings.TrimSpace(cfg.Facility))
	if cfg.Facility == "" {
		cfg.Facility = "user"
	}
	if _, ok := syslogFacilities[cfg.Facility]; !ok {
		log.Printf("WARNING: invalid config value in %s for logging.syslog.facility; using user", configFile)
		cfg.Facility = "user"
	}
	if cfg.TLS.VerifyPeer == nil {
		cfg.TLS.VerifyPeer = boolPointer(true)
	}
	for _, file := range []*string{&cfg.TLS.CAFile, &cfg.TLS.ClientCertFile, &cfg.TLS.ClientKeyFile} {
		cleaned, ok := cleanRemoteTLSPath(*file)
		if !ok {
			log.Printf("WARNING: invalid config value in %s for logging.syslog TLS file path; ignoring unsafe path", configFile)
			*file = ""
		} else {
			*file = cleaned
		}
	}
	if (cfg.TLS.ClientCertFile == "") != (cfg.TLS.ClientKeyFile == "") {
		log.Printf("WARNING: remote syslog TLS client certificate and key must both be configured; disabling mutual TLS")
		cfg.TLS.ClientCertFile = ""
		cfg.TLS.ClientKeyFile = ""
	}
	if cfg.Address != "" {
		address, ok := normalizeSyslogAddress(cfg.Address, cfg.Transport)
		if !ok {
			log.Printf("WARNING: invalid config value in %s for logging.syslog.address; disabling remote syslog", configFile)
			cfg.Enabled = false
		} else {
			cfg.Address = address
		}
	}
	if cfg.Enabled && cfg.Address == "" {
		log.Printf("WARNING: logging.syslog.enabled requires an address in %s; disabling remote syslog", configFile)
		cfg.Enabled = false
	}
}

var syslogFacilities = map[string]int{
	"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5,
	"lpr": 6, "news": 7, "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11,
	"local0": 16, "local1": 17, "local2": 18, "local3": 19,
	"local4": 20, "local5": 21, "local6": 22, "local7": 23,
}

func validSyslogToken(value string, maxLength int) bool {
	if len(value) == 0 || len(value) > maxLength {
		return false
	}
	for _, char := range value {
		if char < 33 || char > 126 || strings.ContainsRune(`"[]=`, char) {
			return false
		}
	}
	return true
}

func cleanRemoteTLSPath(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", true
	}
	if filepath.IsAbs(value) || strings.ContainsAny(value, "\\\x00") {
		return "", false
	}
	cleaned := filepath.Clean(filepath.FromSlash(value))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", false
	}
	return filepath.ToSlash(cleaned), true
}

func normalizeSyslogAddress(value, transport string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", false
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		if strings.Contains(value, ":") {
			if net.ParseIP(value) == nil {
				return "", false
			}
			host = value
		} else {
			host = value
		}
		if transport == "tls" {
			port = "6514"
		} else {
			port = "514"
		}
	}
	if host == "" {
		return "", false
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return "", false
	}
	return net.JoinHostPort(host, strconv.Itoa(portNumber)), true
}

func validLogRotation(value string) bool {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(value)), ",")
	if len(parts) == 0 {
		return false
	}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		switch part {
		case "never", "daily", "weekly", "monthly", "yearly":
			continue
		}
		if _, err := parseSizeBytes(part); err != nil {
			return false
		}
	}
	return true
}

func validLogRetention(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "none" || value == "forever" {
		return true
	}
	if count, err := strconv.Atoi(value); err == nil {
		return count >= 0
	}
	if len(value) < 2 {
		return false
	}
	unit := value[len(value)-1:]
	if unit != "d" && unit != "w" && unit != "m" {
		return false
	}
	count, err := strconv.Atoi(value[:len(value)-1])
	return err == nil && count >= 0
}

func validateApplicationMode(mode *string, configFile string) {
	value := strings.ToLower(strings.TrimSpace(*mode))
	switch value {
	case "prod", "production":
		*mode = "production"
	case "dev", "devel", "development":
		*mode = "development"
	case "debug":
		*mode = "debug"
	default:
		log.Printf("WARNING: invalid config value in %s for server.mode; using default production", configFile)
		*mode = "production"
	}
}

var bodySizePattern = regexp.MustCompile(`(?i)^([0-9]+(?:\.[0-9]+)?)\s*(B|KB|MB|GB|TB)$`)

func parseSizeBytes(value string) (int64, error) {
	matches := bodySizePattern.FindStringSubmatch(strings.TrimSpace(value))
	if len(matches) != 3 {
		return 0, fmt.Errorf("size must include a supported unit")
	}
	number, err := strconv.ParseFloat(matches[1], 64)
	if err != nil || number <= 0 {
		return 0, fmt.Errorf("size must be positive")
	}
	multiplier := float64(1)
	switch strings.ToUpper(matches[2]) {
	case "KB":
		multiplier = 1024
	case "MB":
		multiplier = 1024 * 1024
	case "GB":
		multiplier = 1024 * 1024 * 1024
	case "TB":
		multiplier = 1024 * 1024 * 1024 * 1024
	}
	bytes := number * multiplier
	if bytes < 1 || bytes >= float64(int64(^uint64(0)>>1)) {
		return 0, fmt.Errorf("size is outside the supported range")
	}
	return int64(bytes), nil
}

func validateLLMsConfig(cfg *LLMsConfig, configFile string) {
	if cfg.IncludeEndpoints == nil {
		includeEndpoints := true
		cfg.IncludeEndpoints = &includeEndpoints
	}
	valid := make([]LLMsCustomSection, 0, len(cfg.CustomSections))
	warned := false
	for index, section := range cfg.CustomSections {
		if index >= 10 || utf8.RuneCountInString(strings.TrimSpace(section.Title)) < 1 || utf8.RuneCountInString(strings.TrimSpace(section.Title)) > 80 || utf8.RuneCountInString(section.Content) > 4096 {
			if !warned {
				log.Printf("WARNING: skipping invalid web.llms.custom_sections entries in %s", configFile)
				warned = true
			}
			continue
		}
		section.Title = strings.TrimSpace(section.Title)
		valid = append(valid, section)
	}
	cfg.CustomSections = valid
}

func validateAPIVersion(version *string, configFile string) {
	value := strings.TrimSpace(*version)
	if len(value) < 2 || value[0] != 'v' {
		value = ""
	} else {
		for _, char := range value[1:] {
			if char < '0' || char > '9' {
				value = ""
				break
			}
		}
	}
	if value == "" || strings.Trim(value[1:], "0") == "" {
		log.Printf("WARNING: invalid config value in %s for server.api_version; using default v1", configFile)
		*version = "v1"
		return
	}
	*version = value
}

// NormalizeBaseURL validates and canonicalizes a deployment path prefix.
func NormalizeBaseURL(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || value == "/" {
		return "/", nil
	}
	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, "?#\\") {
		return "", fmt.Errorf("must be an absolute URL path without query, fragment, or authority")
	}
	decoded, err := url.PathUnescape(value)
	if err != nil || strings.ContainsAny(decoded, "?#\\") || strings.HasPrefix(decoded, "//") || strings.Contains(strings.ToLower(value), "%2f") {
		return "", fmt.Errorf("contains invalid or unsafe URL escaping")
	}
	for _, segment := range strings.Split(decoded, "/") {
		if segment == "." || segment == ".." {
			return "", fmt.Errorf("must not contain dot segments")
		}
	}
	clean := path.Clean(value)
	if clean == "." || clean == "/" {
		return "/", nil
	}
	if clean != value && clean != strings.TrimSuffix(value, "/") {
		return "", fmt.Errorf("must be a normalized URL path")
	}
	return strings.TrimSuffix(clean, "/"), nil
}

func validateUpdateConfig(cfg *UpdateConfig, configFile string) {
	if cfg == nil {
		return
	}
	branch, valid := normalizeUpdateBranch(cfg.Branch)
	if !valid {
		log.Printf("WARNING: invalid config value in %s for server.update.branch; using default stable", configFile)
	}
	cfg.Branch = branch
	if cfg.DeferDays < 0 || cfg.DeferDays > 365 {
		log.Printf("WARNING: invalid config value in %s for server.update.defer_days; using default 0", configFile)
		cfg.DeferDays = 0
	}
	cfg.CLIMinVersion = strings.TrimSpace(cfg.CLIMinVersion)
}

func validateMaintenanceConfig(cfg *MaintenanceConfig, configFile string) {
	if cfg.SelfHealing.RetryInterval == "" {
		cfg.SelfHealing.RetryInterval = "30s"
	}
	interval, err := time.ParseDuration(cfg.SelfHealing.RetryInterval)
	if err != nil || interval <= 0 {
		log.Printf("WARNING: invalid config value in %s for maintenance.self_healing.retry_interval; using default 30s", configFile)
		cfg.SelfHealing.RetryInterval = "30s"
	}
	if cfg.SelfHealing.MaxAttempts < 0 {
		log.Printf("WARNING: invalid config value in %s for maintenance.self_healing.max_attempts; using default 0", configFile)
		cfg.SelfHealing.MaxAttempts = 0
	}
	if cfg.Cleanup.DiskThreshold < 1 || cfg.Cleanup.DiskThreshold > 100 {
		log.Printf("WARNING: invalid config value in %s for maintenance.cleanup.disk_threshold; using default 90", configFile)
		cfg.Cleanup.DiskThreshold = 90
	}
	if cfg.Cleanup.LogRetentionDays < 1 {
		log.Printf("WARNING: invalid config value in %s for maintenance.cleanup.log_retention_days; using default 7", configFile)
		cfg.Cleanup.LogRetentionDays = 7
	}
}

func validateTokensConfig(cfg *TokensConfig, configFile string) {
	if cfg.MaxLinked < 1 || cfg.MaxLinked > 2082 {
		log.Printf("WARNING: invalid config value in %s for tokens.max_linked; using default 25", configFile)
		cfg.MaxLinked = 25
	}
	if cfg.CookieMaxAgeDuration() <= 0 {
		log.Printf("WARNING: invalid config value in %s for tokens.cookie_max_age; using default 1y", configFile)
		cfg.CookieMaxAge = "1y"
	}
	if cfg.IdlePurgeDays < 0 {
		log.Printf("WARNING: invalid config value in %s for tokens.idle_purge_days; using default 0", configFile)
		cfg.IdlePurgeDays = 0
	}
}

func validateCORSConfig(cfg *CORSConfig, configFile string) {
	cfg.MaxAge = 86400
	if len(cfg.AllowedOrigins) == 0 {
		cfg.AllowedOrigins = []string{"*"}
		return
	}
	if len(cfg.AllowedOrigins) == 1 && (cfg.AllowedOrigins[0] == "" || cfg.AllowedOrigins[0] == "*") {
		return
	}
	for _, origin := range cfg.AllowedOrigins {
		parsed, err := url.Parse(origin)
		if err != nil || parsed == nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil || (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
			log.Printf("WARNING: invalid config value in %s for web.cors.allowed_origins; using default *", configFile)
			cfg.AllowedOrigins = []string{"*"}
			return
		}
	}
}

// resolvePaths determines the appropriate directories based on context.
func resolvePaths(overrides PathConfig) PathConfig {
	isRoot := isPrivilegedContext()
	isContainer := isApplicationContainer()

	paths := PathConfig{}
	choose := func(flagValue, envName, fallback string) string {
		if flagValue != "" {
			return flagValue
		}
		if value := os.Getenv(envName); value != "" {
			return value
		}
		return fallback
	}

	// Config directory
	configDefault := filepath.Join(userConfigDir(), ProjectOrg, ProjectName)
	dataDefault := filepath.Join(userDataDir(), ProjectOrg, ProjectName)
	cacheDefault := filepath.Join(userCacheDir(), ProjectOrg, ProjectName)
	var logDefault, backupDefault string
	if isContainer {
		configDefault = filepath.Join("/config", ProjectName)
		dataDefault = filepath.Join("/data", ProjectName)
		cacheDefault = filepath.Join(dataDefault, "cache")
		logDefault = filepath.Join("/data/log", ProjectName)
		backupDefault = filepath.Join("/data/backups", ProjectName)
	} else if isRoot {
		switch runtime.GOOS {
		case "darwin":
			base := filepath.Join(string(filepath.Separator), "Library", "Application Support", ProjectOrg, ProjectName)
			configDefault = base
			dataDefault = filepath.Join(base, "data")
			cacheDefault = filepath.Join(string(filepath.Separator), "Library", "Caches", ProjectOrg, ProjectName)
			logDefault = filepath.Join(string(filepath.Separator), "Library", "Logs", ProjectOrg, ProjectName)
			backupDefault = filepath.Join(string(filepath.Separator), "Library", "Backups", ProjectOrg, ProjectName)
		case "windows":
			programData := windowsProgramDataDir()
			base := filepath.Join(programData, ProjectOrg, ProjectName)
			configDefault = base
			dataDefault = filepath.Join(base, "data")
			cacheDefault = filepath.Join(base, "cache")
			logDefault = filepath.Join(base, "logs")
			backupDefault = filepath.Join(programData, "Backups", ProjectOrg, ProjectName)
		case "freebsd", "openbsd", "netbsd":
			configDefault = filepath.Join("/usr/local/etc", ProjectOrg, ProjectName)
			dataDefault = filepath.Join("/var/db", ProjectOrg, ProjectName)
			cacheDefault = filepath.Join("/var/cache", ProjectOrg, ProjectName)
			logDefault = filepath.Join("/var/log", ProjectOrg, ProjectName)
			backupDefault = filepath.Join("/var/backups", ProjectOrg, ProjectName)
		default:
			configDefault = filepath.Join("/etc", ProjectOrg, ProjectName)
			dataDefault = filepath.Join("/var/lib", ProjectOrg, ProjectName)
			cacheDefault = filepath.Join("/var/cache", ProjectOrg, ProjectName)
			logDefault = filepath.Join("/var/log", ProjectOrg, ProjectName)
			backupDefault = filepath.Join("/mnt/Backups", ProjectOrg, ProjectName)
		}
	} else {
		switch runtime.GOOS {
		case "darwin":
			logDefault = filepath.Join(os.Getenv("HOME"), "Library", "Logs", ProjectOrg, ProjectName)
			backupDefault = filepath.Join(os.Getenv("HOME"), "Library", "Backups", ProjectOrg, ProjectName)
		case "windows":
			logDefault = filepath.Join(userDataDir(), ProjectOrg, ProjectName, "logs")
			backupDefault = filepath.Join(userDataDir(), "Backups", ProjectOrg, ProjectName)
		default:
			logDefault = filepath.Join(os.Getenv("HOME"), ".local", "log", ProjectOrg, ProjectName)
			backupDefault = filepath.Join(os.Getenv("HOME"), ".local", "share", "Backups", ProjectOrg, ProjectName)
		}
	}
	paths.ConfigDir = choose(overrides.ConfigDir, "CONFIG_DIR", configDefault)
	directoryValues := readStartupDirectoryValues(paths.ConfigDir)

	// Data directory
	paths.DataDir = choose(overrides.DataDir, "DATA_DIR", choose(directoryValues["data.dir"], "", dataDefault))

	// Cache directory
	paths.CacheDir = choose(overrides.CacheDir, "CACHE_DIR", choose(directoryValues["cache.dir"], "", cacheDefault))

	// Log directory
	paths.LogDir = choose(overrides.LogDir, "LOG_DIR", choose(directoryValues["logging.dir"], "", logDefault))

	// Backup directory
	paths.BackupDir = choose(overrides.BackupDir, "BACKUP_DIR", choose(directoryValues["backup.dir"], "", backupDefault))
	if !isRunningInContainer() && runtime.GOOS != "windows" {
		pidDefault := filepath.Join(paths.DataDir, ProjectName+".pid")
		if isRoot {
			pidDefault = filepath.Join("/var/run", ProjectOrg, ProjectName, ProjectName+".pid")
		}
		paths.PIDFile = choose(overrides.PIDFile, "PID_FILE", pidDefault)
	}
	databaseDefault := filepath.Join(paths.DataDir, "db")
	if isRoot && runtime.GOOS == "darwin" && !isContainer {
		databaseDefault = filepath.Join(paths.ConfigDir, "db")
	}
	if isContainer && overrides.DataDir == "" {
		databaseDefault = "/data/db/sqlite"
	}
	paths.DatabaseDir = choose(overrides.DatabaseDir, "DATABASE_DIR", databaseDefault)

	return paths
}

// ResolvePaths freezes directory selection using the process identity and the
// same flag, environment, and platform precedence used by configuration load.
func ResolvePaths(overrides PathConfig) PathConfig { return resolvePaths(overrides) }

// NewDefaultConfigForPaths returns defaults without creating directories or
// loading files, for callers that must authorize first-run setup before IO.
func NewDefaultConfigForPaths(paths PathConfig) *Config {
	cfg := defaultConfig(paths)
	cfg.Paths = paths
	return cfg
}

func defaultSchedulerSettings() map[string]interface{} {
	task := func(enabled bool, schedule string, retry bool, retryDelay string) map[string]interface{} {
		settings := map[string]interface{}{
			"enabled": enabled, "schedule": schedule,
			"timeout": scheduler.DefaultTaskTimeout(schedule).String(),
		}
		if retry {
			settings["retry_on_fail"] = true
			settings["retry_delay"] = retryDelay
		}
		return settings
	}
	return map[string]interface{}{
		"timezone": "America/New_York", "catch_up_window": "1h",
		"ssl_renewal":           task(true, "0 3 * * *", false, ""),
		"geoip_update":          task(true, "0 3 * * 0", true, "1h"),
		"blocklist_update":      task(true, "0 4 * * *", true, "1h"),
		"security_cleanup":      task(true, "30 3 * * *", false, ""),
		"keyserver_retry":       task(true, "@every 15m", false, ""),
		"cve_update":            task(true, "0 5 * * *", true, "5m"),
		"cookie_key_rotation":   task(true, "20 3 * * *", false, ""),
		"update_check":          task(true, "0 6 * * *", false, ""),
		"token_cleanup":         task(true, "@every 15m", false, ""),
		"public_ip_refresh":     task(true, "@every 12h", false, ""),
		"ip_block_cleanup":      task(true, "@every 1m", false, ""),
		"log_rotation":          task(true, "0 0 * * *", false, ""),
		"backup_daily":          task(true, "0 2 * * *", false, ""),
		"backup_hourly":         task(false, "@hourly", false, ""),
		"disk_check":            task(true, "@every 5m", false, ""),
		"database_check":        task(true, "@every 1m", false, ""),
		"healthcheck_self":      task(true, "@every 5m", false, ""),
		"trusted_proxy_refresh": task(true, "*/5 * * * *", false, ""),
		"tor_health":            task(true, "@every 10m", false, ""),
		"i2p_health":            task(true, "@every 10m", false, ""),
	}
}

// defaultConfig returns a Config with sensible defaults.
func defaultConfig(paths PathConfig) *Config {
	hostname, _ := os.Hostname()
	if strings.EqualFold(hostname, "localhost") {
		hostname = ""
	} else if ip := net.ParseIP(hostname); ip != nil && ip.IsLoopback() {
		hostname = ""
	}

	cfg := &Config{
		ConfigDirectory: DirectoryConfig{Dir: paths.ConfigDir},
		DataDirectory: DataDirectoryConfig{
			Dir:   paths.DataDir,
			CVE:   CVEDataConfig{Source: "https://nvd.nist.gov/feeds/json/cve/2.0"},
			Trivy: TrivyDataConfig{Source: "ghcr.io/aquasecurity/trivy-db:2"},
		},
		LogDirectory:    DirectoryConfig{Dir: paths.LogDir},
		CacheDirectory:  DirectoryConfig{Dir: paths.CacheDir},
		BackupDirectory: DirectoryConfig{Dir: paths.BackupDir},
		Database: DatabaseConfig{
			Driver: "sqlite", URL: "{data_dir}/db/server.db", Path: "{data_dir}/db/server.db",
			Host: "localhost", Name: ProjectName, Username: ProjectName,
			Pool:  DatabasePoolConfig{MaxOpen: 25, MaxIdle: 5, MaxLifetime: "5m", MaxIdleTime: "1m"},
			Cache: DatabaseCacheConfig{Path: "{data_dir}/db/cache.db", SyncInterval: "30s", MaxAge: "1h"},
		},
		Limit: RequestLimitConfig{MaxBodySize: "10MB", Timeout: RequestTimeoutConfig{Read: "30s", Write: "30s"}},
		CLI:   &CLIConfig{},
		Web: WebConfig{
			UI:      WebUIConfig{Theme: "dark"},
			Robots:  RobotsConfig{Allow: []string{"/", "/api"}, Deny: []string{}},
			LLMs:    LLMsConfig{IncludeEndpoints: boolPointer(true)},
			Reports: WebReportsConfig{RateLimitPerMinute: 60, RateLimitPerIPBurst: 10},
			HSTS:    WebHSTSConfig{Enabled: true, MaxAgeSeconds: 63072000, IncludeSubdomains: true, Preload: true},
			CSP:     WebCSPConfig{Enabled: true, Mode: "enforce", ReportsEnabled: true, ReportsSampleRate: 1},
			Headers: WebHeadersConfig{
				COOP: "unsafe-none", COEP: "unsafe-none", CORP: "cross-origin",
				OriginAgentCluster: true, CrossDomainPolicies: "none", HonorSecGPC: true,
				SecFetchValidation: true, ServerTimingInDebugOnly: true,
				ClearSiteData: ClearSiteDataConfig{OnTokenRevocation: true, OnConsentWithdrawal: true},
				NEL:           WebNELConfig{Enabled: true, MaxAgeSeconds: 2592000, IncludeSubdomains: true, SampleRate: 1},
			},
			Security: WebSecurityConfig{
				ReportURL:  "https://github.com/apimgr/casman/security/advisories/new",
				Keyservers: []string{"keys.openpgp.org"},
			},
		},
		Scheduler:    defaultSchedulerSettings(),
		URLDetection: URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m", LogChanges: true, LiveReload: true},
		Server: ServerConfig{
			Port:             "",
			HTTPSPort:        "443",
			HTTPRedirectPort: "80",
			FQDN:             hostname,
			Address:          "[::]",
			TrustedProxies:   TrustedProxiesConfig{Additional: []string{}, ClientIPHeader: "auto"},
			Mode:             "production",
			Notifications: NotificationsConfig{
				WebUI:         ToastWebUIConfig{Position: "top-right", Duration: 3, WarningDuration: 5},
				DatabaseError: DatabaseErrorNotificationConfig{Enabled: true, Failures: 3, Repeat: "24h"},
				DiskLow:       DiskLowNotificationConfig{Enabled: true, ThresholdPercent: 85, Repeat: "24h"},
				Email: EmailNotificationsConfig{
					SMTP: EmailSMTPConfig{Port: 587, TLS: "auto"},
					Events: map[string]bool{
						"startup": false, "shutdown": false, "backup_complete": false,
						"backup_failed": true, "ssl_expiring": true, "ssl_renewed": false,
						"ssl_renewal_failed": true, "security_alert": true,
						"ip_blocked":      false,
						"scheduler_error": true, "update_available": false,
						"update_installed": true, "update_failed": true, "update_staged": true,
						"maintenance_recovered": true,
					},
				}},
			I18N: I18NConfig{
				DefaultLanguage:    "en",
				AvailableLanguages: i18n.LanguageCodes(),
			},
			Logs: LogsConfig{
				Defaults: LogDefaults{Rotate: "weekly,50MB", Keep: "none", Compress: false},
				Remote: RemoteLogsConfig{
					Loki: RemoteLokiConfig{
						Auth:      RemoteLokiAuthConfig{Type: "none"},
						Labels:    map[string]string{"service": ProjectName, "environment": ""},
						BatchSize: 1000, FlushInterval: "1s", QueueCapacity: 10000,
					},
					Syslog: RemoteSyslogConfig{
						Transport: "udp", AppName: ProjectName, Facility: "user",
						TLS: RemoteSyslogTLSConfig{VerifyPeer: boolPointer(true)},
					},
				},
				Access: LogKindConfig{Format: "apache", Rotate: "monthly"},
				Server: LogKindConfig{Format: "text"}, Error: LogKindConfig{Format: "text"},
				Audit: LogKindConfig{
					Enabled: boolPointer(true), Filename: "audit.log", Format: "json", Rotate: "daily", IncludeUserAgent: boolPointer(true),
					Events: map[string]bool{
						"configuration": true, "security": true, "backup": true, "server": true,
					},
				},
				Security: LogKindConfig{Format: "fail2ban"},
				DebugLog: LogKindConfig{Format: "text"},
			},
			Debug: DebugConfig{
				PProf: true, LogQueries: true, LogCache: true, MaxBodyLogSize: "10KB",
				BlockProfileRate: 1, MutexProfileFraction: 1, RuntimeEndpoints: true,
			},
			PIDFile: true,
			GeoIP: &GeoIPConfig{
				DenyCountries: []string{}, AllowCountries: []string{}, UnknownBehavior: "allow", TorBehavior: "allow",
				Presets: map[string][]string{}, ContentRestrictions: map[string][]string{},
			},
			Tor: &TorConfig{Enabled: true},
			I2P: &I2PConfig{
				Enabled:          isApplicationContainer(),
				VirtualPort:      80,
				InboundLength:    3,
				OutboundLength:   3,
				InboundQuantity:  5,
				OutboundQuantity: 5,
				SignatureType:    7,
				BootstrapTimeout: "300s",
			},
			Restore:    RestoreConfig{MaxArchiveSize: "20GB", MaxExpandedSize: "50GB", MaxFiles: 1_000_000, MaxPathLength: 4096},
			Backup:     &BackupConfig{Retention: BackupRetentionConfig{MaxBackups: 1, MaxTotalSize: "10%"}},
			APIVersion: "v1",
			BaseURL:    "/",
			Healthz:    HealthzConfig{RootAlias: false},
			Update:     &UpdateConfig{Branch: "stable"},
			Maintenance: MaintenanceConfig{
				SelfHealing: SelfHealingConfig{RetryInterval: "30s", MaxAttempts: 0},
				Cleanup:     MaintenanceCleanupConfig{DiskThreshold: 90, LogRetentionDays: 7},
				Notify:      MaintenanceNotifyConfig{OnEnter: true, OnExit: true},
			},
			Security: ServerSecurityConfig{
				Reports:    SecurityReportsConfig{RetentionDays: 365},
				Blocklists: BlocklistsConfig{Enabled: true, AutoUpdate: true, Action: "reject", LogBlocked: true},
				AbuseDetection: AbuseDetectionConfig{
					RequestFlood: RequestFloodConfig{Multiplier: 10, Window: "60s", BlockDuration: "1h"},
					AutoBlockIP:  boolPointer(true), AutoAlert: boolPointer(true),
				},
			},
			RateLimit: RateLimitConfig{
				Read:         RateLimitWindow{Requests: 120, Window: 60},
				Write:        RateLimitWindow{Requests: 10, Window: 60},
				Health:       RateLimitWindow{Requests: 120, Window: 60},
				Strict:       RateLimitWindow{Requests: 10, Window: 900},
				AuthFailures: RateLimitWindow{Requests: 5, Window: 900, PrefixRequests: 20, GlobalRequests: 1000},
				GlobalBurst:  240, PrefixRequests: 20, GlobalRequests: 1000,
			},
			CSRF:  CSRFConfig{Enabled: true, Secure: CSRFMode("auto"), ExemptPaths: []string{}},
			Cache: CacheConfig{Type: "memory", Host: "localhost", Port: 6379, TLSSkipVerify: true, PoolSize: 10, MinIdle: 2, Timeout: "5s", Prefix: ProjectName + ":", TTL: "1h"},
			Metrics: &MetricsConfig{
				Enabled:       true,
				Root:          MetricsRootConfig{Enabled: boolPointer(true)},
				IncludeSystem: true, IncludeRuntime: true,
			},
			Tokens: TokensConfig{MaxLinked: 25, CookieMaxAge: "1y", IdlePurgeDays: 0},
			Contact: ContactConfig{
				Admin:      ContactRoleConfig{Email: "webmaster@{fqdn}"},
				Security:   ContactRoleConfig{Email: "security@{fqdn}"},
				Abuse:      ContactRoleConfig{Email: "abuse@{fqdn}"},
				Postmaster: ContactMailboxConfig{Email: "postmaster@{fqdn}"},
			},
			Pages: PagesConfig{Contact: PageContactConfig{
				Enabled: true, Captcha: "simple",
				SuccessMessage: "Your report was sent to the configured recipient.",
			}, Help: PageHelpConfig{MCP: DefaultMCPHelpContent}},
			CORS: CORSConfig{AllowedOrigins: []string{"*"}, MaxAge: 86400},
			Branding: BrandingConfig{
				Title:       "casman",
				Tagline:     LocalizedText{Text: "Universal Man Pages"},
				Description: LocalizedText{Text: "Browse the verified Linux and DragonFly BSD manual page catalog."},
			},
			SEO: SEOConfig{TitleSeparator: " - ", OpenGraph: SEOOpenGraph{Enabled: true, Type: "website"}, Twitter: SEOTwitter{Enabled: true, Card: "summary_large_image"}},
			Privacy: PrivacyConfig{
				Consent: PrivacyConsentConfig{
					ShowUntilAcknowledged: true,
					Message:               "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold.",
					MessageIfSold:         "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy.",
					Policy:                PrivacyConsentPolicy{Text: "Privacy Policy", URL: "/server/privacy", Version: "1"},
					Buttons:               PrivacyConsentButtons{Decline: "Decline", Accept: "I Agree"},
					ShowPreferences:       true, PreferencesText: "Manage Preferences",
				},
				Data: PrivacyDataConfig{
					StoredOnServer: true,
					Sharing: []PrivacySharingConfig{{
						Condition: "security_and_abuse_prevention",
						When:      "A visitor submits a report or a request triggers abuse prevention",
						Data:      "The submitted report details or request metadata required to deliver or protect the service",
					}},
				},
				Cookies: PrivacyCookiesConfig{
					PreferencesEnabled: true,
					AnalyticsEnabled:   true,
				},
				Retention: PrivacyRetentionConfig{
					Period:            "Bookmarks, browsing history, and preferences remain in the visitor's browser. Operational logs and submitted reports are retained according to the deployment operator's configuration and policies.",
					ExportAvailable:   false,
					DeletionAvailable: false,
				},
				ThirdParty: PrivacyThirdPartyConfig{Services: []PrivacyServiceConfig{}},
			},
			SSL: SSLConfig{
				Enabled:    false,
				MinVersion: "TLS1.2",
				LetsEncrypt: LetsEncryptConfig{
					Challenge: "http-01",
				},
			},
		},
		Paths: paths,
	}
	cfg.Server.Database = cfg.Database
	cfg.Web.CORS = cfg.Server.CORS
	cfg.Web.CSRF = cfg.Server.CSRF
	return cfg
}

func boolPointer(value bool) *bool { return &value }

// ensureDirs creates required directories if they don't exist.
func ensureDirs(paths PathConfig) error {
	dirs := []string{
		paths.ConfigDir,
		paths.DataDir,
		paths.DatabaseDir,
		paths.CacheDir,
		paths.LogDir,
	}

	isRoot := isPrivilegedContext()
	perm := os.FileMode(0o700)
	if isRoot {
		perm = 0o755
	}

	for _, dir := range dirs {
		if err := os.MkdirAll(dir, perm); err != nil {
			return fmt.Errorf("creating directory %s: %w", dir, err)
		}
	}
	return nil
}

// resolvePlaceholders replaces path placeholders with actual values.
func resolvePlaceholders(path string, paths PathConfig) string {
	replacer := strings.NewReplacer(
		"{config_dir}", paths.ConfigDir,
		"{data_dir}", paths.DataDir,
		"{database_dir}", paths.DatabaseDir,
		"{cache_dir}", paths.CacheDir,
		"{log_dir}", paths.LogDir,
		"{backup_dir}", paths.BackupDir,
	)
	return replacer.Replace(path)
}

// isRunningInContainer checks if running inside a container.
func isRunningInContainer() bool {
	if serviceManager := detectInitServiceManager(); serviceManager == "systemd" || serviceManager == "openrc" {
		return false
	}
	for _, path := range []string{"/.dockerenv", "/run/.containerenv", "/dev/lxc"} {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	if os.Getenv("container") != "" || os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return true
	}
	for _, pid := range []int{os.Getppid(), 1} {
		if parent, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm")); err == nil {
			name := filepath.Base(strings.TrimSpace(string(parent)))
			switch name {
			case "tini", "dumb-init", "s6-svscan", "runsv", "runsvdir", "catatonit", ProjectName:
				return true
			}
		}
	}
	if cgroup, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		content := strings.ToLower(string(cgroup))
		for _, marker := range []string{"docker", "kubepods", "lxc"} {
			if strings.Contains(content, marker) {
				return true
			}
		}
	}
	return false
}

func detectInitServiceManager() string {
	if os.Getenv("INVOCATION_ID") != "" {
		return "systemd"
	}
	if os.Getenv("RC_SVCNAME") != "" {
		return "openrc"
	}
	if data, err := os.ReadFile("/proc/1/comm"); err == nil {
		pid1 := strings.TrimSpace(string(data))
		if pid1 == "systemd" {
			return "systemd"
		}
		if pid1 == "openrc-init" {
			return "openrc"
		}
		if pid1 == "init" {
			if _, err := os.Stat("/run/openrc"); err == nil {
				return "openrc"
			}
		}
	}
	return ""
}

// isApplicationContainer follows the startup's service-manager-first container detection.
func isApplicationContainer() bool {
	return isRunningInContainer()
}

// IsApplicationContainer reports whether the process runs in an application
// container rather than a system container with its own service manager.
func IsApplicationContainer() bool {
	return isApplicationContainer()
}

// IsManagedServiceStart reports whether a service manager launched this process.
func IsManagedServiceStart() bool {
	for _, name := range []string{"INVOCATION_ID", "RC_SVCNAME", "SVDIR", "S6_SERVICE_DIR", "LAUNCH_JOBKEY_LABEL", "XPC_SERVICE_NAME"} {
		if os.Getenv(name) != "" {
			return true
		}
	}
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(os.Getppid()), "comm"))
	if err != nil {
		return false
	}
	switch strings.TrimSpace(string(data)) {
	case "systemd", "launchd", "runsv", "s6-supervise", "start-stop-daemon", "init":
		return true
	default:
		return false
	}
}

// userConfigDir returns the user's config directory.
func userConfigDir() string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(os.Getenv("HOME"), "Library", "Application Support")
	case "windows":
		if path := os.Getenv("APPDATA"); path != "" {
			return path
		}
		home, _ := os.UserHomeDir()
		return filepath.Join(home, "AppData", "Roaming")
	default:
		if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
			return xdg
		}
		return filepath.Join(os.Getenv("HOME"), ".config")
	}
}

// userDataDir returns the user's data directory.
func userDataDir() string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(os.Getenv("HOME"), "Library", "Application Support")
	case "windows":
		if path := os.Getenv("LOCALAPPDATA"); path != "" {
			return path
		}
		home, _ := os.UserHomeDir()
		return filepath.Join(home, "AppData", "Local")
	default:
		if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
			return xdg
		}
		return filepath.Join(os.Getenv("HOME"), ".local", "share")
	}
}

// userCacheDir returns the user's cache directory.
func userCacheDir() string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(os.Getenv("HOME"), "Library", "Caches")
	case "windows":
		if path := os.Getenv("LOCALAPPDATA"); path != "" {
			return path
		}
		home, _ := os.UserHomeDir()
		return filepath.Join(home, "AppData", "Local")
	default:
		if xdg := os.Getenv("XDG_CACHE_HOME"); xdg != "" {
			return xdg
		}
		return filepath.Join(os.Getenv("HOME"), ".cache")
	}
}

func windowsProgramDataDir() string {
	if path := os.Getenv("PROGRAMDATA"); path != "" {
		return path
	}
	if drive := os.Getenv("SystemDrive"); drive != "" {
		return filepath.Join(drive+string(filepath.Separator), "ProgramData")
	}
	return filepath.Join("C:"+string(filepath.Separator), "ProgramData")
}
