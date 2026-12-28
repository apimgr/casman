package config

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/scheduler"
	"github.com/apimgr/casman/src/secret"
	"gopkg.in/yaml.v3"
)

func TestSanitizeIPNetworkEntries(t *testing.T) {
	settings := map[string]interface{}{
		"security": map[string]interface{}{
			"allowlist": []interface{}{
				map[string]interface{}{"cidr": "192.0.2.7", "description": "v4"},
				map[string]interface{}{"cidr": "2001:db8::1", "description": "v6"},
				map[string]interface{}{"cidr": "10.0.0.0/8"},
				map[string]interface{}{"cidr": "10.0.0.0/7"},
				map[string]interface{}{"cidr": "not-an-ip"},
				map[string]interface{}{"description": "missing CIDR"},
				map[string]interface{}{"cidr": "192.0.2.9", "description": 42},
			},
			"blocked_ips": []interface{}{
				map[string]interface{}{"cidr": "2001:db8:1::/48"},
				map[string]interface{}{"cidr": "::/15"},
			},
		},
	}
	var warnings bytes.Buffer
	previousOutput := log.Writer()
	log.SetOutput(&warnings)
	defer log.SetOutput(previousOutput)
	sanitizeIPNetworkEntries(settings)
	security := settings["security"].(map[string]interface{})
	allowlist := security["allowlist"].([]interface{})
	if len(allowlist) != 3 {
		t.Fatalf("allowlist valid entry count = %d, want 3", len(allowlist))
	}
	gotCIDRs := []string{
		allowlist[0].(map[string]interface{})["cidr"].(string),
		allowlist[1].(map[string]interface{})["cidr"].(string),
		allowlist[2].(map[string]interface{})["cidr"].(string),
	}
	if !reflect.DeepEqual(gotCIDRs, []string{"192.0.2.7/32", "2001:db8::1/128", "10.0.0.0/8"}) {
		t.Errorf("normalized allowlist CIDRs = %#v", gotCIDRs)
	}
	blocked := security["blocked_ips"].([]interface{})
	if len(blocked) != 1 || blocked[0].(map[string]interface{})["cidr"] != "2001:db8:1::/48" {
		t.Errorf("blocked IP entries = %#v, want broad range skipped", blocked)
	}
	for _, want := range []string{"allowlist entry index 3 field cidr", "allowlist entry index 4 field cidr", "allowlist entry index 5 field cidr", "allowlist entry index 6 field description", "blocked_ips entry index 1 field cidr"} {
		if !strings.Contains(warnings.String(), want) {
			t.Errorf("warnings %q do not include %q", warnings.String(), want)
		}
	}
}

func TestValidateMaintenanceSelfHealingConfig(t *testing.T) {
	cfg := MaintenanceConfig{
		SelfHealing: SelfHealingConfig{RetryInterval: "250ms", MaxAttempts: 4},
		Cleanup:     MaintenanceCleanupConfig{DiskThreshold: 85, LogRetentionDays: 14},
	}
	validateMaintenanceConfig(&cfg, "test.yml")
	if cfg.SelfHealing.RetryInterval != "250ms" || cfg.SelfHealing.MaxAttempts != 4 || cfg.Cleanup.DiskThreshold != 85 || cfg.Cleanup.LogRetentionDays != 14 {
		t.Fatalf("valid maintenance config changed: %#v", cfg)
	}
	cfg = MaintenanceConfig{
		SelfHealing: SelfHealingConfig{RetryInterval: "0s", MaxAttempts: -1},
		Cleanup:     MaintenanceCleanupConfig{DiskThreshold: 101, LogRetentionDays: 0},
	}
	validateMaintenanceConfig(&cfg, "test.yml")
	if cfg.SelfHealing.RetryInterval != "30s" || cfg.SelfHealing.MaxAttempts != 0 || cfg.Cleanup.DiskThreshold != 90 || cfg.Cleanup.LogRetentionDays != 7 {
		t.Fatalf("invalid maintenance config defaults = %#v", cfg)
	}
}

func TestNormalizeBaseURL(t *testing.T) {
	for input, want := range map[string]string{"": "/", "/": "/", "/manuals/": "/manuals", "/docs/v1": "/docs/v1"} {
		got, err := NormalizeBaseURL(input)
		if err != nil || got != want {
			t.Errorf("NormalizeBaseURL(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"manuals", "//host/path", "/docs?x=1", "/docs#part", "/a/../b", "/%2e%2e/private", "/bad\\path"} {
		if got, err := NormalizeBaseURL(input); err == nil {
			t.Errorf("NormalizeBaseURL(%q) = %q; want error", input, got)
		}
	}
}

func TestDefaultMaintenanceSettings(t *testing.T) {
	maintenance := defaultConfig(PathConfig{}).Server.Maintenance
	if maintenance.SelfHealing.RetryInterval != "30s" || maintenance.SelfHealing.MaxAttempts != 0 {
		t.Fatalf("self-healing defaults = %#v", maintenance.SelfHealing)
	}
	if !maintenance.Notify.OnEnter || !maintenance.Notify.OnExit {
		t.Fatalf("maintenance notification defaults = %#v", maintenance.Notify)
	}
	if !defaultConfig(PathConfig{}).Server.Notifications.Email.Events["maintenance_recovered"] {
		t.Fatal("maintenance recovery email is disabled by default")
	}
}

func TestToastConfigurationDefaultsAndValidation(t *testing.T) {
	notifications := defaultConfig(PathConfig{}).Server.Notifications
	if notifications.WebUI.Position != "top-right" || notifications.WebUI.Duration != 3 || notifications.WebUI.WarningDuration != 5 {
		t.Fatalf("toast defaults = %#v", notifications.WebUI)
	}
	notifications.WebUI = ToastWebUIConfig{Position: "center", Duration: -1, WarningDuration: -5}
	validateNotificationChecks(&notifications, "test.yml")
	if notifications.WebUI.Position != "top-right" || notifications.WebUI.Duration != 3 || notifications.WebUI.WarningDuration != 5 {
		t.Fatalf("invalid toast settings were not reset: %#v", notifications.WebUI)
	}
	notifications.WebUI = ToastWebUIConfig{Position: "bottom-left", Duration: 0, WarningDuration: 12}
	validateNotificationChecks(&notifications, "test.yml")
	if notifications.WebUI.Position != "bottom-left" || notifications.WebUI.Duration != 0 || notifications.WebUI.WarningDuration != 12 {
		t.Fatalf("valid toast settings changed: %#v", notifications.WebUI)
	}
}

func TestWebUIDefaultsAndValidation(t *testing.T) {
	if got := defaultConfig(PathConfig{}).Web.UI.Theme; got != "dark" {
		t.Fatalf("web.ui.theme default = %q, want dark", got)
	}
	valid := WebUIConfig{Theme: "auto", Accent: "#336699"}
	validateWebUIConfig(&valid)
	if valid.Theme != "auto" || valid.Accent != "#336699" {
		t.Fatalf("valid UI settings changed: %#v", valid)
	}
	invalid := WebUIConfig{Theme: "sepia", Accent: "blue"}
	validateWebUIConfig(&invalid)
	if invalid.Theme != "dark" || invalid.Accent != "" {
		t.Fatalf("invalid UI settings were not reset: %#v", invalid)
	}
}

func TestLoadNormalizesSecurityNetworksAndSkipsInvalidEntries(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	content := []byte(`server:
  security:
    allowlist:
      - cidr: 192.0.2.12
        description: monitor
      - cidr: "2001:db8::2"
      - cidr: 0.0.0.0/7
      - cidr: invalid
    blocked_ips:
      - cidr: "2001:db8:1::/48"
      - cidr: "::/15"
`)
	if err := os.WriteFile(filepath.Join(areaDir, "security.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("load config with invalid security network entries: %v", err)
	}
	if len(cfg.Server.Security.Allowlist) != 2 || cfg.Server.Security.Allowlist[0].CIDR != "192.0.2.12/32" || cfg.Server.Security.Allowlist[1].CIDR != "2001:db8::2/128" {
		t.Errorf("loaded allowlist = %#v", cfg.Server.Security.Allowlist)
	}
	if len(cfg.Server.Security.BlockedIPs) != 1 || cfg.Server.Security.BlockedIPs[0].CIDR != "2001:db8:1::/48" {
		t.Errorf("loaded blocked IPs = %#v", cfg.Server.Security.BlockedIPs)
	}
}

func TestSecurityNetworkChangesAreHotReloadable(t *testing.T) {
	for _, key := range []string{"security.allowlist", "security.blocked_ips"} {
		if got := configChangeClass(key); got != "hot" {
			t.Errorf("configChangeClass(%q) = %q, want hot", key, got)
		}
	}
}

func TestReloadClassifiesNotificationLoggingAndACMEChanges(t *testing.T) {
	for _, key := range []string{
		"server.baseurl",
		"notify.webhook.enabled",
		"notify.email.smtp_host",
		"log.level",
		"ssl.letsencrypt.challenge",
		"ssl.letsencrypt.dns_credentials.API_TOKEN",
	} {
		if got := configChangeClass(key); got != "hot" {
			t.Errorf("configChangeClass(%q) = %q, want hot", key, got)
		}
	}
	for _, key := range []string{"log.server.type", "log.access.rotate"} {
		if got := configChangeClass(key); got != "graceful" {
			t.Errorf("configChangeClass(%q) = %q, want graceful", key, got)
		}
	}
	if got := configChangeClass("ssl.cert"); got != "restart" {
		t.Errorf("configChangeClass(ssl.cert) = %q, want restart", got)
	}
	if got := configChangeClass("healthz.root.enabled"); got != "restart" {
		t.Errorf("configChangeClass(healthz.root.enabled) = %q, want restart", got)
	}
}

func TestReloadClassifiesCanonicalRootSections(t *testing.T) {
	for _, key := range []string{
		"limit.read.requests",
		"web.cors",
		"web.csrf.enabled",
		"security.allowlist",
		"branding.title",
		"contact.admin.email",
		"seo.og_image",
		"i18n.default_language",
		"notify.email.smtp_host",
		"proxy.trusted",
	} {
		if got := configChangeClass(key); got != "hot" {
			t.Errorf("configChangeClass(%q) = %q, want hot", key, got)
		}
	}
	for _, key := range []string{"tor.enabled", "i2p.enabled"} {
		if got := configChangeClass(key); got != "graceful" {
			t.Errorf("configChangeClass(%q) = %q, want graceful", key, got)
		}
	}
	for _, key := range []string{"config.dir", "data.dir", "cache.dir", "log.dir", "backup.dir", "log.audit.group", "log.audit.file"} {
		if got := configChangeClass(key); got != "restart" {
			t.Errorf("configChangeClass(%q) = %q, want restart", key, got)
		}
	}
}

func TestReloadClassifiesEveryTypedConfigKey(t *testing.T) {
	values, err := configMap(defaultConfig(PathConfig{}))
	if err != nil {
		t.Fatalf("configMap(defaultConfig()) error = %v", err)
	}
	for key := range flattenConfig(values) {
		if got := configChangeClass(key); got == "unclassified" {
			t.Errorf("configChangeClass(%q) = unclassified", key)
		}
	}
}

func TestReloadDefaultsUnlistedTypedCategoriesToHot(t *testing.T) {
	for _, key := range []string{
		"backup.retention.max_backups",
		"cache.url",
		"metrics.enabled",
		"privacy.data.sold",
		"scheduler.token_cleanup.schedule",
		"third_party.maps.proxy",
		"update.enabled",
	} {
		if got := configChangeClass(key); got != "hot" {
			t.Errorf("configChangeClass(%q) = %q, want hot", key, got)
		}
	}
}

func TestDefaultConfigDoesNotUseLocalhostAsFQDN(t *testing.T) {
	if got := defaultConfig(PathConfig{}).Server.FQDN; strings.EqualFold(got, "localhost") {
		t.Fatalf("default server FQDN = %q, want a detected hostname or empty value", got)
	}
}

func TestEmailNotificationSettingsLoadAndHotReload(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  notifications:\n    email:\n      smtp:\n        host: mail.example.test\n        port: 465\n        username: operator\n        tls: tls\n      from:\n        name: Operator\n        email: alerts@example.test\n      reply_to: support@example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("server:\n  notifications:\n    email:\n      smtp:\n        password: secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	email := cfg.Server.Notifications.Email
	if email.SMTP.Host != "mail.example.test" || email.SMTP.Port != 465 || email.SMTP.Username != "operator" || email.SMTP.Password != "secret" || email.SMTP.TLS != "tls" {
		t.Fatalf("SMTP config = %#v", email.SMTP)
	}
	if email.From.Name != "Operator" || email.From.Email != "alerts@example.test" || email.ReplyTo != "support@example.test" {
		t.Fatalf("email identity = %#v, reply_to = %q", email.From, email.ReplyTo)
	}
	for _, key := range []string{"notify.email.smtp_host", "notify.email.from_email", "notify.email.events.backup_failed"} {
		if got := configChangeClass(key); got != "hot" {
			t.Errorf("configChangeClass(%q) = %q, want hot", key, got)
		}
	}
}

func TestEmailNotificationMalformedSMTPValuesUseDefaults(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  notifications:\n    email:\n      smtp:\n        port: 70000\n        tls: implicit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got := cfg.Server.Notifications.Email.SMTP; got.Port != 587 || got.TLS != "auto" {
		t.Fatalf("malformed SMTP config = %#v, want port 587 and TLS auto", got)
	}
}

func TestDatabaseAndDiskNotificationSettingsDefaultAndValidate(t *testing.T) {
	dir := t.TempDir()
	defaults, err := Load(dir, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := defaults.Server.Notifications.DatabaseError; !got.Enabled || got.Failures != 3 || got.Repeat != "24h" {
		t.Fatalf("database notification defaults = %#v", got)
	}
	if got := defaults.Server.Notifications.DiskLow; !got.Enabled || got.ThresholdPercent != 85 || got.Repeat != "24h" {
		t.Fatalf("disk notification defaults = %#v", got)
	}
	if err := os.MkdirAll(filepath.Join(dir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.d", "notifications.yml"), []byte("server:\n  notifications:\n    database_error:\n      failures: 0\n      repeat: 0s\n    disk_low:\n      threshold_percent: 101\n      repeat: invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.Server.Notifications.DatabaseError.Failures != 3 || got.Server.Notifications.DatabaseError.Repeat != "24h" {
		t.Fatalf("invalid database notification values were not reset: %#v", got.Server.Notifications.DatabaseError)
	}
	if got.Server.Notifications.DiskLow.ThresholdPercent != 85 || got.Server.Notifications.DiskLow.Repeat != "24h" {
		t.Fatalf("invalid disk notification values were not reset: %#v", got.Server.Notifications.DiskLow)
	}
	if configChangeClass("notify.disk_low.threshold_percent") != "hot" {
		t.Fatal("disk notification config is not hot-reloaded")
	}
}

func TestSaveLoad_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("initial Load: %v", err)
	}
	cfg.Server.Port = "8080"
	cfg.Server.HTTPSPort = "8443"
	cfg.Server.APIVersion = "v2"
	cfg.Server.Daemonize = true
	cfg.Server.PIDFile = false
	cfg.Server.Debug.PProf = false
	cfg.Server.SSL.Enabled = true
	cfg.Server.SSL.LetsEncrypt.Email = "ops@example.com"
	cfg.Server.SSL.LetsEncrypt.Challenge = "dns-01"
	cfg.Server.Database.Password = "private-db-password"
	cfg.Server.Database.Token = "private-db-token"
	cfg.Server.CORS.AllowedOrigins = []string{"https://app.example.com"}
	cfg.Server.CORS.AllowCredentials = true
	cfg.Server.CORS.MaxAge = 900
	cfg.Server.Tokens.MaxLinked = 40
	cfg.Server.Tokens.CookieMaxAge = "30d"
	cfg.Server.Tokens.IdlePurgeDays = 21
	cfg.Web.Robots.Allow = []string{"/public"}
	cfg.Web.Robots.Deny = []string{"/public/private"}

	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	info, err := os.Stat(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("perm = %o, want 0600", perm)
	}

	got, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got.Server.Port != "8080" {
		t.Errorf("Port = %q, want 8080", got.Server.Port)
	}
	if got.Server.HTTPSPort != "443" {
		t.Errorf("HTTPSPort = %q, want default 443 because it is not server.yml-owned", got.Server.HTTPSPort)
	}
	if got.Server.APIVersion != "v2" {
		t.Errorf("APIVersion = %q, want v2", got.Server.APIVersion)
	}
	if !got.Server.Daemonize {
		t.Error("Daemonize should round-trip true")
	}
	if got.Server.PIDFile {
		t.Error("PIDFile should round-trip false")
	}
	if got.Server.Debug.PProf {
		t.Error("debug pprof setting should round-trip false")
	}
	if !got.Server.SSL.Enabled {
		t.Error("SSL.Enabled should round-trip true")
	}
	if got.Server.SSL.LetsEncrypt.Email != "ops@example.com" {
		t.Errorf("LE email = %q", got.Server.SSL.LetsEncrypt.Email)
	}
	if got.Server.SSL.LetsEncrypt.Challenge != "dns-01" {
		t.Errorf("LE challenge = %q", got.Server.SSL.LetsEncrypt.Challenge)
	}
	if got.Server.Tokens.MaxLinked != 25 || got.Server.CORS.MaxAge != 86400 || len(got.Web.Robots.Allow) == 0 {
		t.Errorf("Save wrote area settings into server.yml: tokens=%+v CORS=%+v robots=%+v", got.Server.Tokens, got.Server.CORS, got.Web.Robots)
	}
	data, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(data), serverConfigHeader) || strings.Contains(string(data), "tokens:") || strings.Contains(string(data), "cors:") || strings.Contains(string(data), "robots:") {
		t.Errorf("Save wrote a non-node setting or omitted the header: %s", data)
	}
	if !strings.Contains(string(data), "\ndb:") || strings.Contains(string(data), "database:") || strings.Contains(string(data), "private-db-password") || strings.Contains(string(data), "private-db-token") {
		t.Errorf("Save did not keep database settings under db or exposed a secret: %s", data)
	}
}

func TestResolvePathsUsesPlatformContract(t *testing.T) {
	t.Setenv("BACKUP_DIR", "")
	paths := resolvePaths(PathConfig{})
	if isApplicationContainer() {
		want := PathConfig{
			ConfigDir:   filepath.Join("/config", ProjectName),
			DataDir:     filepath.Join("/data", ProjectName),
			DatabaseDir: "/data/db/sqlite",
			CacheDir:    filepath.Join("/data", ProjectName, "cache"),
			LogDir:      filepath.Join("/data/log", ProjectName),
			BackupDir:   filepath.Join("/data/backups", ProjectName),
		}
		if paths != want {
			t.Fatalf("application-container paths = %+v, want %+v", paths, want)
		}
		return
	}
	if runtime.GOOS == "linux" && isPrivilegedContext() {
		want := PathConfig{
			ConfigDir:   filepath.Join("/etc", ProjectOrg, ProjectName),
			DataDir:     filepath.Join("/var/lib", ProjectOrg, ProjectName),
			CacheDir:    filepath.Join("/var/cache", ProjectOrg, ProjectName),
			LogDir:      filepath.Join("/var/log", ProjectOrg, ProjectName),
			BackupDir:   filepath.Join("/mnt/Backups", ProjectOrg, ProjectName),
			DatabaseDir: filepath.Join("/var/lib", ProjectOrg, ProjectName, "db"),
			PIDFile:     filepath.Join("/var/run", ProjectOrg, ProjectName, ProjectName+".pid"),
		}
		if paths.ConfigDir != want.ConfigDir || paths.DataDir != want.DataDir || paths.CacheDir != want.CacheDir || paths.LogDir != want.LogDir || paths.BackupDir != want.BackupDir || paths.DatabaseDir != want.DatabaseDir || paths.PIDFile != want.PIDFile {
			t.Fatalf("privileged Linux paths = %+v, want %+v", paths, want)
		}
	} else if runtime.GOOS != "windows" {
		want := filepath.Join(paths.DataDir, ProjectName+".pid")
		if paths.PIDFile != want {
			t.Fatalf("user PID file = %q, want %q", paths.PIDFile, want)
		}
	} else if paths.PIDFile != "" {
		t.Fatalf("Windows must use SCM instead of a PID file, got %q", paths.PIDFile)
	}
}

func TestEnforcePrivateTreeRepairsModesAndRejectsSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not Windows ACLs")
	}
	root := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "secret.yml")
	if err := os.WriteFile(file, []byte("secret: value\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := enforcePrivateTree(root); err != nil {
		t.Fatalf("enforcePrivateTree() error = %v", err)
	}
	for path, want := range map[string]os.FileMode{root: 0o700, file: 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s mode = %04o, want %04o", path, got, want)
		}
	}
	target := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(target, []byte("outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := enforcePrivateTree(root); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("enforcePrivateTree() error = %v, want symbolic-link refusal", err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o644 {
		t.Fatalf("outside target mode = %04o, want 0644", got)
	}
}

func TestMetricsDefaultsAndPartialOverride(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  metrics:\n    root:\n      enabled: false\n    auth:\n      allow_unauthenticated: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Metrics == nil || !cfg.Server.Metrics.Enabled {
		t.Fatal("metrics should remain enabled by default")
	}
	if cfg.Server.Metrics.Root.Enabled == nil || *cfg.Server.Metrics.Root.Enabled {
		t.Fatal("root alias override was not applied")
	}
	if !cfg.Server.Metrics.Auth.AllowUnauthenticated {
		t.Fatal("auth setting was not applied")
	}
}

func TestGeoIPDefaultsAndPartialOverride(t *testing.T) {
	dir := t.TempDir()
	content := []byte("server:\n  geoip:\n    deny_countries: [cn, RU, CN]\n    presets:\n      test: [us, ca]\n")
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.GeoIP == nil {
		t.Fatal("GeoIP defaults should be present when only country policy is configured")
	}
	if cfg.Server.GeoIP.UnknownBehavior != "allow" || cfg.Server.GeoIP.TorBehavior != "allow" {
		t.Fatalf("unknown/Tor behavior = %q/%q, want allow/allow", cfg.Server.GeoIP.UnknownBehavior, cfg.Server.GeoIP.TorBehavior)
	}
	if !reflect.DeepEqual(cfg.Server.GeoIP.DenyCountries, []string{"CN", "RU"}) {
		t.Errorf("deny countries = %#v", cfg.Server.GeoIP.DenyCountries)
	}
	if len(cfg.Server.GeoIP.AllowCountries) != 0 || !reflect.DeepEqual(cfg.Server.GeoIP.Presets["test"], []string{"US", "CA"}) {
		t.Errorf("allow countries/presets = %#v / %#v", cfg.Server.GeoIP.AllowCountries, cfg.Server.GeoIP.Presets)
	}
}

func TestGeoIPInvalidCountryListsResetIndependently(t *testing.T) {
	dir := t.TempDir()
	content := []byte("server:\n  geoip:\n    deny_countries: [CN, invalid]\n    allow_countries: [us]\n    presets:\n      valid: [GB]\n      invalid: [USA]\n")
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.GeoIP == nil || len(cfg.Server.GeoIP.DenyCountries) != 0 {
		t.Errorf("invalid deny list should reset independently: %#v", cfg.Server.GeoIP)
	}
	if !reflect.DeepEqual(cfg.Server.GeoIP.AllowCountries, []string{"US"}) || len(cfg.Server.GeoIP.Presets) != 1 || !reflect.DeepEqual(cfg.Server.GeoIP.Presets["valid"], []string{"GB"}) {
		t.Errorf("valid GeoIP policy was not preserved: %#v", cfg.Server.GeoIP)
	}
}

func TestLoad_UnsupportedWebhookTransportIsIgnoredWithOneWarning(t *testing.T) {
	var warnings bytes.Buffer
	previousOutput := log.Writer()
	log.SetOutput(&warnings)
	defer log.SetOutput(previousOutput)
	dir := t.TempDir()
	content := []byte("server:\n  contact:\n    admin:\n      webhooks_generic: https://hooks.example.invalid/generic\n      webhooks_generic_secret: generic-secret\n      webhooks_gotify: https://hooks.example.invalid/gotify\n      webhooks_gotify_secret: gotify-secret\n")
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load should ignore an unsupported webhook transport: %v", err)
	}
	got := cfg.Server.Contact.Admin.Webhooks
	if got["generic"] != "https://hooks.example.invalid/generic" || got["generic_secret"] != "generic-secret" {
		t.Fatalf("admin generic webhook = %#v, want configured URL and secret", got)
	}
	for _, key := range []string{"gotify", "gotify_secret"} {
		if _, exists := got[key]; exists {
			t.Errorf("unsupported webhook key %q was retained: %#v", key, got)
		}
	}
	if got := strings.Count(warnings.String(), "WARNING: unknown config key"); got != 1 {
		t.Fatalf("unknown webhook warning count = %d, want 1; output: %s", got, warnings.String())
	}
	if !strings.Contains(warnings.String(), `contact.admin.webhooks_gotify`) {
		t.Fatalf("unknown webhook warning does not name the key: %s", warnings.String())
	}
}

func TestGeoIPBehaviorAndContentRestrictionValidation(t *testing.T) {
	dir := t.TempDir()
	content := []byte("server:\n  geoip:\n    unknown_behavior: block\n    tor_behavior: deny\n    content_restrictions:\n      us: [manpage:bHMAMQBsaW51eABlbg, manpage:not-base64, invalid:id:extra]\n      ZZ: [manpage:bHMAMQBsaW51eABlbg]\n      BAD: [manpage:bHMAMQBsaW51eABlbg]\n")
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	geo := cfg.Server.GeoIP
	if geo.UnknownBehavior != "allow" || geo.TorBehavior != "deny" {
		t.Fatalf("unknown/Tor behaviors = %q/%q", geo.UnknownBehavior, geo.TorBehavior)
	}
	if !reflect.DeepEqual(geo.ContentRestrictions["US"], []string{"manpage:bHMAMQBsaW51eABlbg"}) || !reflect.DeepEqual(geo.ContentRestrictions["ZZ"], []string{"manpage:bHMAMQBsaW51eABlbg"}) {
		t.Fatalf("validated content restrictions = %#v", geo.ContentRestrictions)
	}
	if _, exists := geo.ContentRestrictions["BAD"]; exists {
		t.Fatalf("invalid content selector was retained: %#v", geo.ContentRestrictions)
	}
}

func TestLoad_InvalidYAMLUsesDefaults(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server: [invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load should retain defaults for invalid YAML: %v", err)
	}
	if cfg.Server.Mode != "production" || cfg.Server.CORS.MaxAge != 86400 || cfg.Server.Tokens.MaxLinked != 25 || cfg.Server.Tokens.CookieMaxAge != "1y" {
		t.Fatalf("defaults not retained: %+v", cfg.Server)
	}
}

func TestLoadPrivacyConsentDefaultsAndInvalidDisable(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  privacy:\n    consent:\n      show_until_acknowledged: false\n      policy:\n        version: '7'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	consent := cfg.Server.Privacy.Consent
	if !consent.ShowUntilAcknowledged || consent.Policy.Version != "7" || consent.Policy.URL != "/server/privacy" || consent.Buttons.Accept == "" {
		t.Fatalf("privacy consent settings = %+v", consent)
	}
	if !cfg.Server.Privacy.Cookies.AnalyticsEnabled {
		t.Fatal("analytics category should be offered by default, with execution still gated on configured tracking and consent")
	}
}

func TestLoadPrivacyCookieDefaultsWithPartialDropIn(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(areaDir, "privacy.yml")
	content := []byte("server:\n  privacy:\n    data:\n      sold: true\n")
	if err := os.WriteFile(configFile, content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Server.Privacy.Cookies.PreferencesEnabled || !cfg.Server.Privacy.Cookies.AnalyticsEnabled {
		t.Fatalf("partial privacy drop-in cleared category defaults: %+v", cfg.Server.Privacy.Cookies)
	}
}

func TestLoadPrivacyCookieCategorySwitches(t *testing.T) {
	dir := t.TempDir()
	content := []byte("server:\n  privacy:\n    cookies:\n      preferences_enabled: false\n      analytics_enabled: false\n")
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Privacy.Cookies.PreferencesEnabled || cfg.Server.Privacy.Cookies.AnalyticsEnabled {
		t.Fatalf("disabled privacy cookie categories were offered: %+v", cfg.Server.Privacy.Cookies)
	}
}

func TestLocalizedTextMapFallbackOrderAndWarnings(t *testing.T) {
	var localized LocalizedText
	if err := yaml.Unmarshal([]byte("fr: Français\nit: Italiano\n"), &localized); err != nil {
		t.Fatalf("unmarshal localized text: %v", err)
	}
	available := []string{"en", "fr", "it"}
	if got := localized.Resolve("tagline", "fr", "it", available); got != "Français" {
		t.Fatalf("request-language value = %q", got)
	}
	if got := localized.Resolve("tagline", "de", "it", available); got != "Italiano" {
		t.Fatalf("configured-default value = %q", got)
	}
	if got := localized.Resolve("tagline", "de", "es", available); got != "Français" {
		t.Fatalf("first-entry fallback = %q", got)
	}

	withEnglish := LocalizedText{Entries: []LocalizedTextEntry{{Language: "fr", Text: "Français"}, {Language: "en", Text: "English"}}}
	if got := withEnglish.Resolve("description", "de", "es", available); got != "English" {
		t.Fatalf("English fallback = %q", got)
	}
	if got := (LocalizedText{Text: "One value"}).Resolve("tagline", "fr", "de", available); got != "One value" {
		t.Fatalf("scalar value = %q", got)
	}

	previousWriter := log.Writer()
	var warnings bytes.Buffer
	log.SetOutput(&warnings)
	defer log.SetOutput(previousWriter)
	unknown := LocalizedText{Entries: []LocalizedTextEntry{{Language: "xx-branding-test", Text: "Ignored"}, {Language: "en", Text: "English"}}}
	unknown.Resolve("tagline", "xx-branding-test", "en", available)
	unknown.Resolve("tagline", "xx-branding-test", "en", available)
	if got := strings.Count(warnings.String(), "ignored unsupported language"); got != 1 {
		t.Fatalf("unsupported-language warning count = %d, want one: %s", got, warnings.String())
	}
}

func TestPrivacyAnalyticsDescriptionUsesLanguageAndDisclosureState(t *testing.T) {
	privacy := PrivacyConfig{}
	if got := privacy.GetAnalyticsDescription("en"); got != "We use analytics to understand how visitors use this service. Analytics data is never sold." {
		t.Fatalf("English analytics description = %q", got)
	}
	if got := privacy.GetAnalyticsDescription("es"); got != "Usamos análisis para entender cómo se utiliza este servicio. Los datos analíticos nunca se venden." {
		t.Fatalf("Spanish analytics description = %q", got)
	}
	privacy.Data.Sold = true
	if got := privacy.GetAnalyticsDescription("es"); got != "Usamos análisis para entender cómo se utiliza este servicio. Los datos analíticos pueden compartirse o venderse a terceros." {
		t.Fatalf("Spanish sold analytics description = %q", got)
	}
}

func TestLoad_UnknownConfigKeyIsIgnored(t *testing.T) {
	var warnings bytes.Buffer
	previousOutput := log.Writer()
	log.SetOutput(&warnings)
	defer log.SetOutput(previousOutput)
	dir := t.TempDir()
	content := []byte("server:\n  mode: development\n  unknown_option: true\n")
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	secrets := []byte("server:\n  token: operator-token\n  security:\n    encryption_key: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n    encryption_key_version: v1\n")
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), secrets, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load should ignore invalid configuration and use defaults: %v", err)
	}
	if cfg.Server.Mode != "development" {
		t.Fatalf("known values should load while the unknown key is ignored; mode = %q", cfg.Server.Mode)
	}
	if got := strings.Count(warnings.String(), "WARNING: unknown config key"); got != 1 {
		t.Fatalf("unknown-key warning count = %d, want 1; output: %s", got, warnings.String())
	}
	if !strings.Contains(warnings.String(), `unknown config key "unknown_option"`) {
		t.Fatalf("unknown-key warning does not name the key: %s", warnings.String())
	}
}

func TestLoadInvalidTypedKeyResetsOnlyThatKey(t *testing.T) {
	dir := t.TempDir()
	content := []byte("server:\n  port: true\n  mode: development\n")
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load invalid typed key: %v", err)
	}
	if cfg.Server.Port != "" || cfg.Server.Mode != "development" {
		t.Fatalf("invalid typed key should reset alone: port=%q mode=%q", cfg.Server.Port, cfg.Server.Mode)
	}
}

func TestLoadIntegerPortAsDecimalString(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  port: 8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Port != "8080" {
		t.Fatalf("integer server.port = %q, want decimal string 8080", cfg.Server.Port)
	}
}

func TestLoadWithSnapshotsRetainsLastGoodFileUntilRemoval(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MODE", "")
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  mode: development\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, snapshots, err := LoadWithSnapshots(PathConfig{ConfigDir: dir, DataDir: dir}, nil)
	if err != nil {
		t.Fatalf("initial load: %v", err)
	}
	if first.Server.Mode != "development" {
		t.Fatalf("initial mode = %q, want development", first.Server.Mode)
	}
	if err := os.WriteFile(path, []byte("server: [invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	second, snapshots, err := LoadWithSnapshots(PathConfig{ConfigDir: dir, DataDir: dir}, snapshots)
	if err != nil {
		t.Fatalf("reload malformed file: %v", err)
	}
	if second.Server.Mode != "development" {
		t.Fatalf("malformed source lost last good mode: got %q", second.Server.Mode)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	third, snapshots, err := LoadWithSnapshots(PathConfig{ConfigDir: dir, DataDir: dir}, snapshots)
	if err != nil {
		t.Fatalf("reload removed file: %v", err)
	}
	if third.Server.Mode != "production" {
		t.Fatalf("removed source retained stale mode: got %q, want production", third.Server.Mode)
	}
	if _, exists := snapshots.files[path]; exists {
		t.Fatal("removed source remains in last-good snapshots")
	}
}

func TestLoadWithSnapshotsRetainsMalformedAreaDropIn(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MODE", "")
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(areaDir, "branding.yml")
	if err := os.WriteFile(path, []byte("server:\n  branding:\n    title: Saved title\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, snapshots, err := LoadWithSnapshots(PathConfig{ConfigDir: dir, DataDir: dir}, nil)
	if err != nil {
		t.Fatalf("initial load: %v", err)
	}
	if first.Server.Branding.Title != "Saved title" {
		t.Fatalf("initial title = %q, want Saved title", first.Server.Branding.Title)
	}
	if err := os.WriteFile(path, []byte("server: [invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	second, _, err := LoadWithSnapshots(PathConfig{ConfigDir: dir, DataDir: dir}, snapshots)
	if err != nil {
		t.Fatalf("reload malformed drop-in: %v", err)
	}
	if second.Server.Branding.Title != "Saved title" {
		t.Fatalf("malformed drop-in lost last good title: got %q", second.Server.Branding.Title)
	}
}

func TestLoadMapsLegacyDatabaseKeys(t *testing.T) {
	var warnings bytes.Buffer
	previousOutput := log.Writer()
	log.SetOutput(&warnings)
	defer log.SetOutput(previousOutput)
	dir := t.TempDir()
	content := []byte("database:\n  type: sqlite3\n  primary:\n    path: '{data_dir}/legacy.db'\n")
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load legacy database config: %v", err)
	}
	if cfg.Server.Database.Driver != "sqlite" {
		t.Errorf("legacy database type = %q, want normalized sqlite", cfg.Server.Database.Driver)
	}
	if cfg.Server.Database.URL != filepath.Join(dir, "legacy.db") || cfg.Server.Database.Path != filepath.Join(dir, "legacy.db") {
		t.Errorf("legacy database URL/path = %q/%q", cfg.Server.Database.URL, cfg.Server.Database.Path)
	}
	if strings.Contains(warnings.String(), "unknown config key") {
		t.Errorf("accepted legacy database keys produced an unknown-key warning: %s", warnings.String())
	}
	data, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatalf("read migrated config: %v", err)
	}
	if !strings.Contains(string(data), "db:") || strings.Contains(string(data), "database:") {
		t.Fatalf("legacy database config was not written under db: %s", data)
	}
}

func TestLoadMigratesSchedulerTaskKeysAndBuiltInDefaults(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(areaDir, "maintenance.yml")
	content := []byte(`server:
  scheduler:
    tasks:
      backup_hourly:
        enabled: false
        schedule: '@hourly'
        retention: 4
      token_cleanup:
        enabled: false
        schedule: '@every 15m'
        timeout: '7m30s'
        retention: 4
      i2p_health:
        enabled: false
        schedule: '@every 5m'
        timeout: '4m'
`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir, dir); err != nil {
		t.Fatalf("Load scheduler config: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	values, invalid, err := decodeConfigYAML(data)
	if err != nil || len(invalid) != 0 {
		t.Fatalf("decode migrated scheduler config: invalid=%v err=%v", invalid, err)
	}
	if _, exists := getConfigPath(values, "scheduler.backup_hourly"); exists {
		t.Error("default-valued backup_hourly task was retained")
	}
	if _, exists := getConfigPath(values, "scheduler.token_cleanup.retention"); exists {
		t.Error("unsupported task retention key was retained")
	}
	if enabled, exists := getConfigPath(values, "scheduler.token_cleanup.enabled"); !exists || enabled != false {
		t.Errorf("token_cleanup enabled = %#v, exists=%v; want explicit false", enabled, exists)
	}
	if _, exists := getConfigPath(values, "scheduler.token_cleanup.timeout"); exists {
		t.Error("default-valued token_cleanup timeout was retained")
	}
	if enabled, exists := getConfigPath(values, "scheduler.i2p_health.enabled"); !exists || enabled != false {
		t.Errorf("i2p_health enabled = %#v, exists=%v; want explicit false", enabled, exists)
	}
	if schedule, exists := getConfigPath(values, "scheduler.i2p_health.schedule"); !exists || schedule != "@every 5m" {
		t.Errorf("i2p_health schedule = %#v, exists=%v; want @every 5m", schedule, exists)
	}
	if timeout, exists := getConfigPath(values, "scheduler.i2p_health.timeout"); !exists || timeout != "4m" {
		t.Errorf("i2p_health timeout = %#v, exists=%v; want explicit 4m", timeout, exists)
	}
	if _, err := os.Stat(path + ".bak"); err != nil {
		t.Errorf("scheduler migration backup missing: %v", err)
	}
}

func TestValidateWebSecurityKeyservers(t *testing.T) {
	cfg := WebSecurityConfig{Keyservers: []string{" keys.openpgp.org ", "KEYS.OPENPGP.ORG", "https://invalid.example", "127.0.0.1"}}
	validateWebSecurityConfig(&cfg, "test config")
	if !reflect.DeepEqual(cfg.Keyservers, []string{"keys.openpgp.org"}) {
		t.Fatalf("keyservers = %#v, want one normalized host", cfg.Keyservers)
	}
}

func TestValidateSecurityReportsRetentionDefaults(t *testing.T) {
	cfg := ServerSecurityConfig{Reports: SecurityReportsConfig{RetentionDays: 0}}
	validateSecurityReportsConfig(&cfg, "test config")
	if cfg.Reports.RetentionDays != 365 {
		t.Fatalf("retention days = %d, want 365", cfg.Reports.RetentionDays)
	}
}

func TestLoadImportsLegacyAppSecretValuesForDatabaseMigration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	content := []byte("server:\n  security:\n    installation_secret: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n    installation_secret_previous_expires: '2030-01-01T00:00:00Z'\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load legacy app secrets: %v", err)
	}
	want := map[string]string{
		"installation_secret":                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
		"installation_secret_previous_until": "2030-01-01T00:00:00Z",
	}
	if !reflect.DeepEqual(cfg.LegacyAppSecrets, want) {
		t.Fatalf("legacy app secrets = %#v, want %#v", cfg.LegacyAppSecrets, want)
	}
	if err := cfg.RemoveImportedLegacyAppSecrets(); err != nil {
		t.Fatalf("remove imported legacy app secrets: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	values, invalid, err := decodeConfigYAML(data)
	if err != nil || len(invalid) != 0 {
		t.Fatalf("decode migrated server.yml: invalid=%v err=%v", invalid, err)
	}
	if _, exists := getConfigPath(values, "server.security.installation_secret"); exists {
		t.Error("installation_secret remains in server.yml after import")
	}
	if _, exists := getConfigPath(values, "server.security.installation_secret_previous_expires"); exists {
		t.Error("installation_secret_previous_expires remains in server.yml after import")
	}
	if _, err := os.Stat(path + ".bak"); err != nil {
		t.Errorf("legacy config backup missing: %v", err)
	}
}

func TestLoadCanonicalDatabaseURL(t *testing.T) {
	dir := t.TempDir()
	content := []byte("db:\n  driver: sqlite\n  url: '{data_dir}/canonical.db'\n")
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load canonical database config: %v", err)
	}
	want := filepath.Join(dir, "canonical.db")
	if cfg.Server.Database.URL != want || cfg.Server.Database.Path != want {
		t.Errorf("canonical database URL/path = %q/%q, want %q", cfg.Server.Database.URL, cfg.Server.Database.Path, want)
	}
}

func TestLoadMigratesNestedDatabaseConfigToCanonicalRoot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	content := []byte("server:\n  database:\n    driver: sqlite\n    url: '{data_dir}/legacy-nested.db'\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load migrated database config: %v", err)
	}
	want := filepath.Join(dir, "legacy-nested.db")
	if cfg.Server.Database.URL != want {
		t.Fatalf("migrated database URL = %q, want %q", cfg.Server.Database.URL, want)
	}
	migrated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(migrated), "db:") || strings.Contains(string(migrated), "database:") {
		t.Fatalf("nested database config was not migrated to db root: %s", migrated)
	}
}

func TestLoadMigratesLegacyPIDFileConfigKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  pidfile: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load legacy PID file config: %v", err)
	}
	if cfg.Server.PIDFile {
		t.Fatal("legacy server.pidfile=false did not migrate to server.pid")
	}
	migrated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(migrated), "pid: false") || strings.Contains(string(migrated), "pidfile:") {
		t.Fatalf("legacy PID file key was not rewritten canonically: %s", migrated)
	}
}

func TestLoadMigratesLegacyFilenameWithoutMovingSettings(t *testing.T) {
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "server.yaml")
	contents := []byte("server:\n  port: '8088'\n  branding:\n    title: Legacy title\n  contact:\n    admin:\n      email: admin@example.test\nweb:\n  robots:\n    allow: ['/public']\n")
	if err := os.WriteFile(legacyPath, contents, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load migrated config: %v", err)
	}
	if cfg.Server.Port != "8088" || cfg.Server.Branding.Title != "Legacy title" || cfg.Server.Contact.Admin.Email != "admin@example.test" {
		t.Fatalf("migrated values were not loaded: server=%+v", cfg.Server)
	}
	if len(cfg.Web.Robots.Allow) != 1 || cfg.Web.Robots.Allow[0] != "/public" {
		t.Fatalf("migrated web values were not loaded: %+v", cfg.Web.Robots)
	}
	if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Fatalf("legacy server.yaml still exists: %v", err)
	}
	serverFile, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(serverFile), "branding:") || !strings.Contains(string(serverFile), "robots:") {
		t.Fatalf("server.yml did not retain its settings: %s", serverFile)
	}
}

func TestLoadMigratesLegacyConfigAreaDirectory(t *testing.T) {
	dir := t.TempDir()
	legacyDir := filepath.Join(dir, "yaml.d")
	if err := os.Mkdir(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyFile := filepath.Join(legacyDir, "branding.yml")
	if err := os.WriteFile(legacyFile, []byte("server:\n  title: Legacy drop-in title\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load migrated config area: %v", err)
	}
	if cfg.Server.Branding.Title != "Legacy drop-in title" {
		t.Fatalf("legacy drop-in title = %q", cfg.Server.Branding.Title)
	}
	if _, err := os.Stat(filepath.Join(dir, "yaml.d")); !os.IsNotExist(err) {
		t.Errorf("legacy yaml.d remains after migration: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.d", "branding.yml")); err != nil {
		t.Errorf("drop-in was not preserved by the directory rename: %v", err)
	}
}

func TestMigrateLegacyKeysInDropIn(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(areaDir, "branding.yml")
	contents := []byte("# keep this note\nserver:\n  title: Legacy title\n")
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := migrateConfigLayout(dir); err != nil {
		t.Fatalf("migrate drop-in legacy keys: %v", err)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || !bytes.Equal(backup, contents) {
		t.Fatalf("drop-in backup = %q, err=%v; want exact original", backup, err)
	}
	migrated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	values, _, err := decodeConfigYAML(migrated)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := getConfigPath(values, "branding.title"); !ok || got != "Legacy title" {
		t.Errorf("canonical branding title = %#v, exists=%v", got, ok)
	}
}

func TestLoadMigrationPreservesEarlierDropInPrecedence(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  branding:\n    title: Legacy title\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.d", "10-branding.yml"), []byte("server:\n  branding:\n    title: Drop-in title\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load migrated config: %v", err)
	}
	if cfg.Server.Branding.Title != "Drop-in title" {
		t.Fatalf("migration changed drop-in precedence: title = %q", cfg.Server.Branding.Title)
	}
	if got := cfg.Sources["branding.title"]; !strings.HasSuffix(got, filepath.Join("server.d", "10-branding.yml")) {
		t.Errorf("source for migrated branding title = %q, want the existing overriding drop-in", got)
	}
	serverFile, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil || !strings.Contains(string(serverFile), "Legacy title") {
		t.Errorf("migration moved settings out of server.yml: %v", err)
	}
}

func TestMigrateConfigLayoutRejectsLegacySymlink(t *testing.T) {
	configDir := t.TempDir()
	target := filepath.Join(t.TempDir(), "outside.yml")
	if err := os.WriteFile(target, []byte("server:\n  port: '8123'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(configDir, "server.yaml")
	if err := os.Symlink(target, legacy); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if err := migrateConfigLayout(configDir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("migrateConfigLayout() error = %v, want refusal of symlink", err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o644 {
		t.Fatalf("external config target mode = %04o, want 0644", got)
	}
}

func TestLoadMovesSecretsOutOfServerAndAreaFiles(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  token: generated-value\n  port: '8080'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(areaDir, "security.yml"), []byte("server:\n  cache:\n    password: area-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("server:\n  token: operator-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir, dir); err != nil {
		t.Fatalf("Load migrated secrets: %v", err)
	}
	serverData, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	areaData, err := os.ReadFile(filepath.Join(areaDir, "security.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "generated-value") || strings.Contains(string(areaData), "area-password") {
		t.Fatal("a migrated secret remains in its source file")
	}
	if !strings.Contains(string(secretData), "operator-value") || !strings.Contains(string(secretData), "area-password") {
		t.Fatalf("existing secrets did not win and area secret was not moved: %s", secretData)
	}
	if info, err := os.Stat(filepath.Join(dir, "secrets.yml")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("secrets.yml permissions = %v, err=%v", info, err)
	}
}

func TestMigrateLegacyConfigKeys(t *testing.T) {
	values, invalid, err := decodeConfigYAML([]byte(`server:
  port: 8080
  https_port: 8443
  title: Old title
  seo:
    default_title: Ignored title
  logging:
    level: warn
    access_format: json
  logs:
    audit:
      filename: events.jsonl
      keep: 7d
  geoip:
    enabled: false
  security_headers:
    hsts: true
    hsts_max_age: 31536000
    nosniff: false
  branding:
    footer_text: '<strong>Legacy</strong>'
  web:
    cookie_consent:
      message: Consent
      policy_url: https://example.test/policy
      enabled: true
  schedule:
    geoip_update: weekly
    tasks:
      cleanup:
        schedule: daily
  admin:
    email: admin@example.test
  database:
    cache:
      enabled: true
      offline_mode: false
`))
	if err != nil || len(invalid) != 0 {
		t.Fatalf("decode legacy config: invalid=%v err=%v", invalid, err)
	}
	if !migrateLegacyConfigKeys(values) {
		t.Fatal("legacy migration reported no changes")
	}
	for path, want := range map[string]interface{}{
		"server.port":                "8080,8443",
		"branding.title":             "Old title",
		"log.level":                  "warn",
		"log.access.type":            "json",
		"log.audit.file":             "events.jsonl",
		"log.audit.keep":             "7d",
		"web.hsts.enabled":           true,
		"web.hsts.max_age_seconds":   31536000,
		"branding.content.footer":    map[string]interface{}{"format": "html", "body": "<p>&lt;strong&gt;Legacy&lt;/strong&gt;</p>"},
		"privacy.consent.message":    "Consent",
		"privacy.consent.policy.url": "https://example.test/policy",
		"scheduler.cleanup.schedule": "daily",
		"contact.admin.email":        "admin@example.test",
	} {
		got, ok := getConfigPath(values, path)
		if !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %#v, want %#v", path, got, want)
		}
	}
	if _, exists := getConfigPath(values, "server.geoip.enabled"); exists {
		t.Fatal("legacy GeoIP enabled switch remains after migration")
	}
	for _, path := range []string{"server.https_port", "server.title", "server.seo.default_title", "server.security_headers", "server.schedule.geoip_update", "server.web.cookie_consent", "server.admin", "server.database.cache.enabled", "server.database.cache.offline_mode"} {
		if _, ok := getConfigPath(values, path); ok {
			t.Errorf("legacy key %s remains", path)
		}
	}
}

func TestMigrateLegacyGeoIPEnabledFromAreaFile(t *testing.T) {
	dir := t.TempDir()
	yamlDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(yamlDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(yamlDir, "security.yml")
	contents := []byte("server:\n  geoip:\n    enabled: false\n    deny_countries: [CN]\n")
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := migrateConfigLayout(dir); err != nil {
		t.Fatalf("migrateConfigLayout: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	values, invalid, err := decodeConfigYAML(data)
	if err != nil || len(invalid) != 0 {
		t.Fatalf("decode migrated area file: invalid=%v err=%v", invalid, err)
	}
	if _, exists := getConfigPath(values, "server.geoip.enabled"); exists {
		t.Fatal("legacy GeoIP enabled setting remains in the migrated area file")
	}
	if got, exists := getConfigPath(values, "geoip.deny_countries"); !exists || !reflect.DeepEqual(got, []interface{}{"CN"}) {
		t.Fatalf("country policy after migration = %#v, exists=%v", got, exists)
	}
	if _, err := os.Stat(path + ".bak"); err != nil {
		t.Fatalf("migration backup is missing: %v", err)
	}
}

func TestMigrateLegacySchedulerSchedules(t *testing.T) {
	dir := t.TempDir()
	content := []byte(`server:
  schedule:
    backup_hourly: " 0 4 * * * "
    cve_update: "@daily"
    unknown_task: "@hourly"
    geoip_update: malformed
scheduler:
  cve_update:
    schedule: "15 2 * * *"
`)
	serverPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(serverPath, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	var warnings bytes.Buffer
	previousOutput := log.Writer()
	log.SetOutput(&warnings)
	defer log.SetOutput(previousOutput)
	if err := migrateConfigLayout(dir); err != nil {
		t.Fatalf("migrate legacy schedules: %v", err)
	}
	if got := strings.Count(warnings.String(), "unknown or malformed legacy scheduler task settings"); got != 1 {
		t.Fatalf("legacy schedule warnings = %d (%q), want one warning", got, warnings.String())
	}
	backup, err := os.ReadFile(serverPath + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"unknown_task", "malformed"} {
		if !bytes.Contains(backup, []byte(value)) {
			t.Errorf("migration backup lost legacy value %q", value)
		}
	}
	serverData, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	area, invalid, err := decodeConfigYAML(serverData)
	if err != nil || len(invalid) != 0 {
		t.Fatalf("decode migrated scheduler area: invalid=%v err=%v", invalid, err)
	}
	for path, want := range map[string]interface{}{
		"scheduler.backup_hourly.schedule": " 0 4 * * * ",
		"scheduler.cve_update.schedule":    "15 2 * * *",
	} {
		got, exists := getConfigPath(area, path)
		if !exists || got != want {
			t.Errorf("%s = %#v, exists=%t; want %#v", path, got, exists, want)
		}
	}
	if _, exists := getConfigPath(area, "scheduler.unknown_task.schedule"); exists {
		t.Error("unknown legacy schedule was migrated")
	}
	if schedule, exists := getConfigPath(area, "scheduler.geoip_update.schedule"); !exists || scheduler.ValidateSchedule(fmt.Sprint(schedule)) != nil {
		t.Errorf("malformed legacy GeoIP schedule was not replaced by a valid randomized default: %#v, exists=%v", schedule, exists)
	}
}

func TestMigrateAreaSettingsPreservesEveryDropInOverride(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"server.yml": `server:
  branding:
    title: Server title
    description: Server description
    content:
      footer:
        format: html
        body: Server footer
`,
		"10-custom.yml": `server:
  branding:
    title: Early drop-in title
`,
		"90-custom.yml": `server:
  branding:
    description: Late drop-in description
`,
	}
	for name, contents := range files {
		path := filepath.Join(dir, name)
		if name != "server.yml" {
			path = filepath.Join(areaDir, name)
		}
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := migrateConfigLayout(dir); err != nil {
		t.Fatalf("migrate area settings: %v", err)
	}
	if _, err := os.Stat(filepath.Join(areaDir, "branding.yml")); !os.IsNotExist(err) {
		t.Fatalf("migration created a branding drop-in: %v", err)
	}
	serverData, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil || !bytes.Contains(serverData, []byte("Server title")) {
		t.Fatalf("migration moved settings out of server.yml: %v", err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("load migrated area configuration: %v", err)
	}
	if cfg.Server.Branding.Title != "Early drop-in title" {
		t.Errorf("effective title = %q, want earlier drop-in override", cfg.Server.Branding.Title)
	}
	if cfg.Server.Branding.Description.Text != "Late drop-in description" {
		t.Errorf("effective description = %q, want later drop-in override", cfg.Server.Branding.Description.Text)
	}
	if got := cfg.Server.Branding.Content.Footer.ContentFor("en"); got != "Server footer" {
		t.Errorf("unshadowed migrated footer = %q, want Server footer", got)
	}
}

func TestMigrateLegacyDNSSettings(t *testing.T) {
	values, invalid, err := decodeConfigYAML([]byte(`server:
  ssl:
    dns01:
      provider: cloudflare
      credentials:
        CF_DNS_API_TOKEN: secret-token
      validated_at: yesterday
      domain: example.test
`))
	if err != nil || len(invalid) != 0 {
		t.Fatalf("decode legacy DNS config: invalid=%v err=%v", invalid, err)
	}
	if !migrateLegacyConfigKeys(values) {
		t.Fatal("legacy DNS migration reported no changes")
	}
	for path, want := range map[string]interface{}{
		"ssl.letsencrypt.dns_provider":                     "cloudflare",
		"ssl.letsencrypt.dns_credentials.CF_DNS_API_TOKEN": "secret-token",
	} {
		got, ok := getConfigPath(values, path)
		if !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %#v, want %#v", path, got, want)
		}
	}
	for _, path := range []string{"server.ssl.dns01", "server.ssl.letsencrypt.validated_at", "server.ssl.letsencrypt.domain"} {
		if _, ok := getConfigPath(values, path); ok {
			t.Errorf("legacy DNS key %s remains", path)
		}
	}
}

func TestMigrateEncryptedLegacyDNSCredentialsProtectsAndPreservesFailures(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x42}, 32)
	vault, err := secret.NewVault(key)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := `{"CF_DNS_API_TOKEN":"legacy-provider-secret"}`
	ciphertext, err := vault.Encrypt([]byte(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	legacy := "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
	serverPath := filepath.Join(dir, "server.yml")
	serverYAML := "server:\n  security:\n    encryption_key: '" + hex.EncodeToString(key) + "'\n  ssl:\n    letsencrypt:\n      provider: cloudflare\n      credentials_encrypted: " + legacy + "\n"
	if err := os.WriteFile(serverPath, []byte(serverYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := migrateConfigLayout(dir); err != nil {
		t.Fatalf("migrate encrypted DNS credentials: %v", err)
	}
	if err := migrateSecretValues(dir); err != nil {
		t.Fatalf("move encrypted DNS credentials to secrets: %v", err)
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(secretData, []byte("legacy-provider-secret")) || !bytes.Contains(secretData, []byte("enc:v1:")) {
		t.Fatal("migrated DNS credentials were not encrypted at rest")
	}
	serverData, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(serverData, []byte("credentials_encrypted")) || bytes.Contains(serverData, []byte("CF_DNS_API_TOKEN")) {
		t.Fatal("migrated credential remains in server.yml")
	}

	badDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(badDir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(badDir, "server.yml")
	badYAML := "server:\n  ssl:\n    letsencrypt:\n      dns_provider: cloudflare\n      credentials_encrypted: enc:v1:invalid\n"
	if err := os.WriteFile(badPath, []byte(badYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := migrateConfigLayout(badDir); err == nil {
		t.Fatal("malformed encrypted DNS credentials migrated without an error")
	}
	original, err := os.ReadFile(badPath)
	if err != nil || !bytes.Equal(original, []byte(badYAML)) {
		t.Fatalf("failed migration changed its source: err=%v", err)
	}
	backup, err := os.ReadFile(badPath + ".bak")
	if err != nil || !bytes.Equal(backup, []byte(badYAML)) {
		t.Fatalf("failed migration did not retain its original backup: err=%v", err)
	}
	loaded, err := Load(badDir, badDir)
	if err != nil {
		t.Fatalf("load retained legacy DNS credentials: %v", err)
	}
	if !loaded.MigrationDegraded {
		t.Fatal("failed encrypted DNS migration did not mark configuration degraded")
	}
}

func TestLoadMergesBrandingAndPageAreaFiles(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"10-branding.yml": "server:\n  branding:\n    content:\n      header:\n        format: html\n        body:\n          en: '<span>Brand</span>'\n      footer:\n        format: html\n        body:\n          en: '<p>Footer</p>'\n      about:\n        format: md\n        body:\n          en: About body\n",
		"20-pages.yml":    "server:\n  pages:\n    help:\n      content:\n        es: Ayuda\n        default: Help body\n      mcp: MCP body\n",
	}
	for name, contents := range files {
		if err := os.WriteFile(filepath.Join(areaDir, name), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load config areas: %v", err)
	}
	if got := cfg.Server.Branding.Content.About.ContentFor("en"); got != "About body" {
		t.Errorf("about content = %q", got)
	}
	if got := cfg.Server.Branding.Content.Header.ContentFor("en"); got != "<span>Brand</span>" || cfg.Server.Branding.Content.Header.Format != "html" {
		t.Errorf("header content = (%q, %q)", got, cfg.Server.Branding.Content.Header.Format)
	}
	if got := cfg.Server.Branding.Content.Footer.ContentFor("en"); got != "<p>Footer</p>" || cfg.Server.Branding.Content.Footer.Format != "html" {
		t.Errorf("footer content = (%q, %q)", got, cfg.Server.Branding.Content.Footer.Format)
	}
	if cfg.Server.Pages.Help.ContentFor("en") != "Help body" || cfg.Server.Pages.Help.ContentFor("es") != "Ayuda" || cfg.Server.Pages.Help.MCP != "MCP body" {
		t.Errorf("help config = %+v", cfg.Server.Pages.Help)
	}
}

func TestLoadNullAndDuplicateKeysResetOnlyAffectedValues(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  mode: development\n  api_version: v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	contents := "server:\n  mode: staging\n  api_version: v3\n"
	if err := os.WriteFile(filepath.Join(areaDir, "10-values.yml"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	contents = "server:\n  mode: null\n  api_version: v4\n"
	if err := os.WriteFile(filepath.Join(areaDir, "20-null.yml"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	contents = "server:\n  api_version: v5\n  api_version: v6\n  address: 127.0.0.1\n"
	if err := os.WriteFile(filepath.Join(areaDir, "30-duplicate.yml"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load config areas: %v", err)
	}
	if cfg.Server.Mode != "production" {
		t.Errorf("null mode = %q, want default production", cfg.Server.Mode)
	}
	if cfg.Server.APIVersion != "v1" {
		t.Errorf("duplicate api_version should reset to default v1, got %q", cfg.Server.APIVersion)
	}
	if cfg.Server.Address != "127.0.0.1" {
		t.Errorf("unaffected duplicate-file setting = %q, want 127.0.0.1", cfg.Server.Address)
	}
}

func TestLoadSeedsMCPHelpAndPreservesOperatorOverride(t *testing.T) {
	dir := t.TempDir()
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("load fresh configuration: %v", err)
	}
	if cfg.Server.Pages.Help.MCP != DefaultMCPHelpContent {
		t.Fatalf("fresh MCP help = %q", cfg.Server.Pages.Help.MCP)
	}
	pagesPath := filepath.Join(dir, "server.d", "pages.yml")
	if _, err := os.Stat(pagesPath); !os.IsNotExist(err) {
		t.Fatalf("first run created a server.d file: %v", err)
	}
	if err := os.WriteFile(pagesPath, []byte("server:\n  pages:\n    help:\n      mcp: ''\n"), 0o600); err != nil {
		t.Fatalf("write empty MCP guidance: %v", err)
	}
	cfg, err = Load(dir, dir)
	if err != nil {
		t.Fatalf("load empty MCP guidance: %v", err)
	}
	if cfg.Server.Pages.Help.MCP != DefaultMCPHelpContent {
		t.Fatalf("empty MCP guidance did not get the project default: %q", cfg.Server.Pages.Help.MCP)
	}
	override := "server:\n  pages:\n    help:\n      content:\n        es: Ayuda\n        default: Help\n      mcp: 'Use getSearch to find ls(1).'\n"
	if err := os.WriteFile(pagesPath, []byte(override), 0o600); err != nil {
		t.Fatalf("write operator pages override: %v", err)
	}
	cfg, err = Load(dir, dir)
	if err != nil {
		t.Fatalf("load operator pages override: %v", err)
	}
	if cfg.Server.Pages.Help.MCP != "Use getSearch to find ls(1)." || cfg.Server.Pages.Help.ContentFor("es") != "Ayuda" {
		t.Fatalf("operator pages override was not preserved: %+v", cfg.Server.Pages.Help)
	}
}

func TestLoadSecretsFileOverridesAreaFiles(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(areaDir, "security.yml"), []byte("server:\n  cache:\n    password: area-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("server:\n  cache:\n    password: secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Cache.Password != "secret-value" {
		t.Fatalf("cache password = %q, want secrets.yml value", cfg.Server.Cache.Password)
	}
}

func TestBackupEncryptionPasswordUsesCanonicalSecretKeyAndDerivesEnabled(t *testing.T) {
	t.Run("secret password enables encryption", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  backup:\n    encryption:\n      enabled: false\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("server:\n  backup:\n    encryption:\n      password: private-backup-secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(dir, dir)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.Backup.Encryption.Password == "" || !cfg.Server.Backup.Encryption.Enabled {
			t.Fatal("canonical backup password was not loaded and derived as enabled")
		}
	})

	t.Run("read-only enabled flag cannot enable encryption", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  backup:\n    encryption:\n      enabled: true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(dir, dir)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.Backup.Encryption.Enabled {
			t.Fatal("backup encryption enabled without a password")
		}
	})

	t.Run("legacy secret key is migrated", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("server:\n  backup:\n    encryption_password: legacy-backup-secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(dir, dir)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.Backup.Encryption.Password == "" || !cfg.Server.Backup.Encryption.Enabled {
			t.Fatal("legacy backup password was not loaded and derived as enabled")
		}
		secrets, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
		if err != nil {
			t.Fatal(err)
		}
		values, _, err := decodeConfigYAML(secrets)
		if err != nil {
			t.Fatal(err)
		}
		_, hasLegacyKey := getConfigPath(values, "server.backup.encryption_password")
		if _, hasCanonicalKey := getConfigPath(values, "backup.encryption.password"); hasLegacyKey || !hasCanonicalKey {
			t.Fatal("legacy backup password key was not rewritten to the canonical nested key")
		}
	})
}

func TestLoadReadsContactCaptchaSecretOnlyFromSecretsFile(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(areaDir, "pages.yml"), []byte("server:\n  pages:\n    contact:\n      captcha: hcaptcha\n      captcha_site_key: public-site-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("server:\n  pages:\n    contact:\n      captcha_secret_key: private-secret-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Pages.Contact.Captcha != "hcaptcha" || cfg.Server.Pages.Contact.CaptchaSiteKey != "public-site-key" || cfg.Server.Pages.Contact.CaptchaSecretKey != "private-secret-key" {
		t.Fatalf("loaded CAPTCHA config = %+v", cfg.Server.Pages.Contact)
	}
}

func TestLoadRepairsPrivateConfigPermissions(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	paths := []string{
		filepath.Join(dir, "server.yml"),
		filepath.Join(dir, "secrets.yml"),
		filepath.Join(areaDir, "security.yml"),
	}
	contents := [][]byte{
		[]byte("server:\n  mode: development\n"),
		[]byte("server:\n  cache:\n    password: private\n"),
		[]byte("server:\n  tokens:\n    max_linked: 42\n"),
	}
	for index, path := range paths {
		if err := os.WriteFile(path, contents[index], 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Load(dir, dir); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 0600", path, info.Mode().Perm())
		}
	}
	info, err := os.Stat(areaDir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Errorf("server.d mode = %o, want 0700", info.Mode().Perm())
	}
}

func TestValidateSEOConfigAppliesSafeDefaultsAndRejectsInvalidValues(t *testing.T) {
	cfg := SEOConfig{
		TitleSeparator: "far too long",
		Canonical:      "http://example.test/path",
		MetaTags:       map[string]string{"description": "override", "valid-tag": "ok", "bad tag": "no"},
		Verification: SEOVerification{
			Google: "<script>", Bing: "AABB", Yandex: "abcdef0123456789abcdef0123456789",
			Custom: []SEOCustomMetaTag{
				{Name: "safe-tag", Content: "ok"},
				{Property: "bad property", Content: "no"},
				{Name: "empty", Content: ""},
				{Name: "unicode-limit", Content: strings.Repeat("é", 256)},
				{Name: "unicode-over-limit", Content: strings.Repeat("é", 257)},
			},
		},
	}
	validateSEOConfig(&cfg, "test.yml")
	if cfg.TitleSeparator != " - " || cfg.Canonical != "" {
		t.Fatalf("unsafe SEO fallback values: separator=%q canonical=%q", cfg.TitleSeparator, cfg.Canonical)
	}
	if len(cfg.MetaTags) != 1 || cfg.MetaTags["valid-tag"] != "ok" {
		t.Fatalf("meta tag validation result = %#v", cfg.MetaTags)
	}
	if cfg.Verification.Google != "" || cfg.Verification.Bing != "AABB" || cfg.Verification.Yandex == "" {
		t.Fatalf("provider verification validation = %+v", cfg.Verification)
	}
	if len(cfg.Verification.Custom) != 2 || cfg.Verification.Custom[0].Name != "safe-tag" || cfg.Verification.Custom[1].Name != "unicode-limit" {
		t.Fatalf("custom verification validation = %+v", cfg.Verification.Custom)
	}
}

func TestValidateBrandingImages(t *testing.T) {
	dataDir := t.TempDir()
	assetDir := filepath.Join(dataDir, "assets")
	if err := os.Mkdir(assetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetDir, "logo.svg"), []byte("<svg/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	branding := BrandingConfig{Logo: "logo.svg", Favicon: "../secret.svg"}
	seo := SEOConfig{OGImage: "data:image/png;base64,aW1hZ2U="}
	validateBrandingImages(&branding, &seo, dataDir, "branding.yml")
	if branding.Logo != "logo.svg" {
		t.Errorf("valid local logo = %q, want logo.svg", branding.Logo)
	}
	if branding.Favicon != "" {
		t.Errorf("path favicon = %q, want embedded default", branding.Favicon)
	}
	if seo.OGImage == "" {
		t.Error("valid bounded data URI was rejected")
	}
	branding.Logo = "data:image/html;base64,PGgxPm5vPC9oMT4="
	validateBrandingImages(&branding, &seo, dataDir, "branding.yml")
	if branding.Logo != "" {
		t.Errorf("unsupported image data URI = %q, want embedded default", branding.Logo)
	}
}

func TestValidateCORSConfig_UsesDefaultsForInvalidValues(t *testing.T) {
	cfg := &CORSConfig{AllowedOrigins: []string{"https://example.com/path"}, MaxAge: -1}
	validateCORSConfig(cfg, "server.yml")
	if len(cfg.AllowedOrigins) != 1 || cfg.AllowedOrigins[0] != "*" || cfg.MaxAge != 86400 {
		t.Fatalf("invalid CORS config did not fall back to defaults: %+v", cfg)
	}
}

func TestCORSConfigEmptyScalarDisablesAndUsesFixedMaxAge(t *testing.T) {
	var cfg CORSConfig
	if err := yaml.Unmarshal([]byte(`""`), &cfg); err != nil {
		t.Fatal(err)
	}
	validateCORSConfig(&cfg, "web.yml")
	if len(cfg.AllowedOrigins) != 1 || cfg.AllowedOrigins[0] != "" || cfg.MaxAge != 86400 {
		t.Fatalf("empty CORS policy = %+v, want disabled policy and fixed max age", cfg)
	}
}

func TestURLDetectionConfigInvalidValuesUseDefaults(t *testing.T) {
	cfg := URLDetectionConfig{MinSamples: 0, SampleWindow: "25h"}
	validateURLDetectionConfig(&cfg, "web.yml")
	if cfg.MinSamples != 3 || cfg.SampleWindow != "5m" {
		t.Fatalf("URL detection config = %+v, want min_samples=3 and sample_window=5m", cfg)
	}
}

func TestValidateAPIVersion(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{input: "v2", want: "v2"},
		{input: " v12 ", want: "v12"},
		{input: "", want: "v1"},
		{input: "v0", want: "v1"},
		{input: "v00", want: "v1"},
		{input: "latest", want: "v1"},
	} {
		value := test.input
		validateAPIVersion(&value, "server.yml")
		if value != test.want {
			t.Errorf("validateAPIVersion(%q) = %q, want %q", test.input, value, test.want)
		}
	}
}

func TestValidateLLMsConfig(t *testing.T) {
	cfg := &LLMsConfig{CustomSections: []LLMsCustomSection{
		{Title: "  Useful links ", Content: "[Docs](https://example.test)"},
		{Title: "", Content: "invalid"},
	}}
	validateLLMsConfig(cfg, "server.yml")
	if cfg.IncludeEndpoints == nil || !*cfg.IncludeEndpoints {
		t.Fatal("include_endpoints did not default to true")
	}
	if len(cfg.CustomSections) != 1 || cfg.CustomSections[0].Title != "Useful links" {
		t.Fatalf("validated custom sections = %#v", cfg.CustomSections)
	}
}

func TestValidateRateLimitConfig(t *testing.T) {
	cfg := &RateLimitConfig{
		Strict:      RateLimitWindow{Requests: 0, Window: 90000},
		Read:        RateLimitWindow{Requests: 100001, Window: 0},
		GlobalBurst: 1000001,
	}
	validateRateLimitConfig(cfg, "server.yml")
	if cfg.Strict.Requests != 10 || cfg.Strict.Window != 900 {
		t.Fatalf("strict rate limit defaults = %+v", cfg.Strict)
	}
	if cfg.Read.Requests != 120 || cfg.Read.Window != 60 || cfg.Write.Requests != 10 || cfg.Health.Requests != 120 {
		t.Fatalf("read/write/health rate limit defaults = %+v/%+v/%+v", cfg.Read, cfg.Write, cfg.Health)
	}
	if cfg.AuthFailures.Requests != 5 || cfg.AuthFailures.Window != 900 || cfg.GlobalBurst != 240 {
		t.Fatalf("auth/global rate limit defaults = %+v/%d", cfg.AuthFailures, cfg.GlobalBurst)
	}
}

func TestCSRFDefaultsAndValidation(t *testing.T) {
	defaults := defaultConfig(PathConfig{})
	if !defaults.Server.CSRF.Enabled || defaults.Server.CSRF.Secure != "auto" || len(defaults.Server.CSRF.ExemptPaths) != 0 {
		t.Fatalf("CSRF defaults = %+v", defaults.Server.CSRF)
	}

	cfg := CSRFConfig{Secure: "always", ExemptPaths: []string{"/callbacks/*", "/callbacks/*", "callbacks", "/invalid["}}
	validateCSRFConfig(&cfg, "security.yml")
	if cfg.Secure != "auto" {
		t.Fatalf("invalid secure mode normalized to %q, want auto", cfg.Secure)
	}
	if !reflect.DeepEqual(cfg.ExemptPaths, []string{"/callbacks/*"}) {
		t.Fatalf("validated exemptions = %#v", cfg.ExemptPaths)
	}
}

func TestLoadCSRFPolicyFromWebAreaFile(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	policy := "server:\n  csrf:\n    enabled: true\n    secure: false\n    exempt_paths:\n      - /callbacks/*\n"
	if err := os.WriteFile(filepath.Join(areaDir, "web.yml"), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Server.CSRF.Enabled || cfg.Server.CSRF.Secure != "false" || !reflect.DeepEqual(cfg.Server.CSRF.ExemptPaths, []string{"/callbacks/*"}) {
		t.Fatalf("loaded CSRF policy = %+v", cfg.Server.CSRF)
	}
}

func TestValidateCacheConfig(t *testing.T) {
	cfg := &CacheConfig{Type: "REDIS", Timeout: "0s", TTL: "-1s", PoolSize: 4, MinIdle: 5, Prefix: "bad prefix"}
	validateCacheConfig(cfg, "server.yml")
	if cfg.Type != "redis" || cfg.Timeout != "5s" || cfg.TTL != "1h" {
		t.Fatalf("cache defaults = %+v", cfg)
	}
	if cfg.PoolSize != 4 || cfg.MinIdle != 2 || cfg.Prefix != ProjectName+":" {
		t.Fatalf("cache pool/prefix defaults = %+v", cfg)
	}
}

func TestValidateCacheConfigInfersUnixSocketAsValkey(t *testing.T) {
	cfg := &CacheConfig{URL: "unix://:socket-password@/run/valkey/valkey.sock?db=2"}
	validateCacheConfig(cfg, "server.yml")
	if cfg.Type != "valkey" || cfg.URL != "unix://:socket-password@/run/valkey/valkey.sock?db=2" {
		t.Fatalf("Unix socket cache settings = type %q, URL %q", cfg.Type, cfg.URL)
	}
	cfg = &CacheConfig{Type: "valkey", Host: "unix:///run/valkey/valkey.sock", Port: 6379}
	validateCacheConfig(cfg, "server.yml")
	if cfg.Host != "unix:///run/valkey/valkey.sock" {
		t.Fatalf("Unix socket cache host = %q", cfg.Host)
	}
}

func TestSave_RejectsEmptyConfigDir(t *testing.T) {
	cfg := &Config{}
	if err := cfg.Save(); err == nil {
		t.Error("expected error when ConfigDir is empty")
	}
}

func TestDefaultConfig_HasHTTPSPorts(t *testing.T) {
	dir := t.TempDir()
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.HTTPSPort != "443" {
		t.Errorf("default HTTPSPort = %q, want 443", cfg.Server.HTTPSPort)
	}
	if cfg.Server.HTTPRedirectPort != "80" {
		t.Errorf("default HTTPRedirectPort = %q, want 80", cfg.Server.HTTPRedirectPort)
	}
	if cfg.Server.APIVersion != "v1" {
		t.Errorf("default APIVersion = %q, want v1", cfg.Server.APIVersion)
	}
	if cfg.Server.Notifications.Email.Events["ip_blocked"] {
		t.Error("IP block email notifications should be disabled by default")
	}
	if !cfg.Server.Debug.PProf || !cfg.Server.Debug.LogQueries || !cfg.Server.Debug.LogCache || !cfg.Server.Debug.RuntimeEndpoints || cfg.Server.Debug.MaxBodyLogSize != "10KB" {
		t.Errorf("default debug config = %+v", cfg.Server.Debug)
	}
	if !cfg.Server.PIDFile {
		t.Error("PID file should be enabled by default outside application containers")
	}
	if cfg.Server.RateLimit.Strict.Requests != 10 || cfg.Server.RateLimit.Strict.Window != 900 {
		t.Errorf("default strict rate limit = %+v", cfg.Server.RateLimit.Strict)
	}
	if cfg.Server.RateLimit.Read.Requests != 120 || cfg.Server.RateLimit.Write.Requests != 10 || cfg.Server.RateLimit.Health.Requests != 120 || cfg.Server.RateLimit.AuthFailures.Requests != 5 || cfg.Server.RateLimit.GlobalBurst != 240 {
		t.Errorf("default rate limit config = %+v", cfg.Server.RateLimit)
	}
	if len(cfg.Server.CORS.AllowedOrigins) != 1 || cfg.Server.CORS.AllowedOrigins[0] != "*" || cfg.Server.CORS.MaxAge != 86400 {
		t.Errorf("default CORS config = %+v", cfg.Server.CORS)
	}
	if cfg.Web.Reports.RateLimitPerMinute != 60 || cfg.Web.Reports.RateLimitPerIPBurst != 10 {
		t.Errorf("default web reports rate limits = %+v", cfg.Web.Reports)
	}
	if !cfg.Web.HSTS.Enabled || cfg.Web.HSTS.MaxAgeSeconds != 63072000 || !cfg.Web.HSTS.IncludeSubdomains || !cfg.Web.HSTS.Preload {
		t.Errorf("default HSTS config = %+v", cfg.Web.HSTS)
	}
	if !cfg.Web.CSP.Enabled || cfg.Web.CSP.Mode != "enforce" || !cfg.Web.CSP.ReportsEnabled || cfg.Web.CSP.ReportsSampleRate != 1 {
		t.Errorf("default CSP config = %+v", cfg.Web.CSP)
	}
	if cfg.Web.Headers.COOP != "unsafe-none" || cfg.Web.Headers.COEP != "unsafe-none" || cfg.Web.Headers.CORP != "cross-origin" || !cfg.Web.Headers.OriginAgentCluster || !cfg.Web.Headers.NEL.Enabled || cfg.Web.Headers.NEL.SampleRate != 1 {
		t.Errorf("default security header config = %+v", cfg.Web.Headers)
	}
}

func TestDefaultConfigUsesNVDFeedsAndOptionalTrivy(t *testing.T) {
	cfg := NewDefaultConfigForPaths(PathConfig{DataDir: "/data"})
	if cfg.DataDirectory.Dir != "/data" || cfg.DataDirectory.CVE.Source != "https://nvd.nist.gov/feeds/json/cve/2.0" {
		t.Fatalf("default data config = %+v", cfg.DataDirectory)
	}
	if cfg.DataDirectory.Trivy.Enabled || cfg.DataDirectory.Trivy.Source != "ghcr.io/aquasecurity/trivy-db:2" {
		t.Fatalf("default Trivy config = %+v", cfg.DataDirectory.Trivy)
	}
	values := map[string]interface{}{"data": map[string]interface{}{"cve": map[string]interface{}{"api_key": "legacy-secret"}}}
	if !migrateLegacyConfigKeys(values) {
		t.Fatal("legacy NVD API key was not removed")
	}
	if _, exists := getConfigPath(values, "data.cve.api_key"); exists {
		t.Fatal("legacy NVD API key remains in configuration")
	}
}

func TestConfigMapUsesCanonicalRootSections(t *testing.T) {
	values, err := configMap(defaultConfig(PathConfig{ConfigDir: "/config", DataDir: "/data"}))
	if err != nil {
		t.Fatalf("configMap: %v", err)
	}
	for _, key := range []string{"backup", "branding", "cache", "compliance", "contact", "data", "db", "debug", "geoip", "i18n", "i2p", "limit", "log", "maintenance", "metrics", "notify", "page", "privacy", "proxy", "restore", "scheduler", "security", "seo", "ssl", "token", "tor", "update", "web"} {
		if _, exists := values[key]; !exists {
			t.Errorf("canonical root section %q is missing", key)
		}
	}
	web, ok := values["web"].(map[string]interface{})
	if !ok || web["cors"] == nil || web["csrf"] == nil {
		t.Errorf("canonical web.cors/web.csrf settings are missing: %#v", values["web"])
	}
	server, ok := values["server"].(map[string]interface{})
	if !ok {
		t.Fatalf("server config has type %T", values["server"])
	}
	for _, key := range []string{"backup", "cache", "cors", "csrf", "geoip", "i2p", "logs", "maintenance", "metrics", "notifications", "pages", "privacy", "rate_limit", "security", "seo", "ssl", "tokens", "tor", "trusted_proxies", "update"} {
		if _, exists := server[key]; exists {
			t.Errorf("non-identity section server.%s remains in canonical config", key)
		}
	}
}

func TestCanonicalRootSectionsLoadIntoRuntimeConfig(t *testing.T) {
	dir := t.TempDir()
	config := []byte("tor:\n  enabled: false\n  expose: true\ni2p:\n  enabled: true\n  expose: true\nlimit:\n  read:\n    requests: 321\n    window: 45\n  health:\n    requests: 777\n    window: 75\n  auth_failures:\n    requests: 7\n    window: 600\n    prefix_requests: 22\n    global_requests: 3333\n  global_burst: 444\n  max_body_size: 12MB\ncache:\n  host: cache.example.test\nnotify:\n  webui:\n    position: bottom-left\nproxy:\n  additional:\n    - 192.0.2.0/24\n")
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), config, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Tor == nil || cfg.Server.Tor.Enabled || !cfg.Server.Tor.Expose {
		t.Errorf("root tor config = %#v", cfg.Server.Tor)
	}
	if cfg.Server.I2P == nil || !cfg.Server.I2P.Enabled || !cfg.Server.I2P.Expose {
		t.Errorf("root i2p config = %#v", cfg.Server.I2P)
	}
	if cfg.Limit.AuthFailures.Requests != 7 || cfg.Limit.AuthFailures.Window != 600 || cfg.Limit.AuthFailures.PrefixRequests != 22 || cfg.Limit.AuthFailures.GlobalRequests != 3333 {
		t.Errorf("nested root auth-failure limits = %#v", cfg.Limit.AuthFailures)
	}
	if cfg.Server.RateLimit.Read.Requests != 321 || cfg.Server.RateLimit.Read.Window != 45 || cfg.Server.RateLimit.Health.Requests != 777 || cfg.Server.RateLimit.GlobalBurst != 444 || cfg.Server.RateLimit.PrefixRequests != 22 || cfg.Server.RateLimit.GlobalRequests != 3333 {
		t.Errorf("root rate limit = %#v", cfg.Server.RateLimit)
	}
	if cfg.Limit.MaxBodySize != "12MB" || cfg.Server.Cache.Host != "cache.example.test" || cfg.Server.Notifications.WebUI.Position != "bottom-left" || len(cfg.Server.TrustedProxies.Additional) != 1 {
		t.Errorf("root config aliases: limit=%#v cache=%#v notify=%#v proxy=%#v", cfg.Limit, cfg.Server.Cache, cfg.Server.Notifications.WebUI, cfg.Server.TrustedProxies)
	}
}

func TestMigrateLegacyServerSectionsToCanonicalRoot(t *testing.T) {
	values := map[string]interface{}{
		"server": map[string]interface{}{
			"tor":           map[string]interface{}{"enabled": true, "binary": "/legacy/tor"},
			"i2p":           map[string]interface{}{"enabled": true, "binary": "/legacy/i2pd"},
			"rate_limit":    map[string]interface{}{"read": map[string]interface{}{"requests": 111, "window": 60}},
			"limits":        map[string]interface{}{"health": map[string]interface{}{"requests": 222, "window": 30}},
			"notifications": map[string]interface{}{"webui": map[string]interface{}{"position": "top-left"}},
			"cache":         map[string]interface{}{"host": "legacy-cache"},
		},
		"tor":   map[string]interface{}{"enabled": false, "binary": "/canonical/tor"},
		"limit": map[string]interface{}{"read": map[string]interface{}{"requests": 333}},
	}
	if !migrateLegacyConfigKeys(values) {
		t.Fatal("legacy root-section migration made no changes")
	}
	if got, _ := getConfigPath(values, "tor.binary"); got != "/canonical/tor" {
		t.Errorf("canonical tor binary = %#v", got)
	}
	if got, _ := getConfigPath(values, "tor.enabled"); got != false {
		t.Errorf("canonical tor enabled = %#v", got)
	}
	if got, _ := getConfigPath(values, "limit.read.requests"); got != 333 {
		t.Errorf("canonical limit read requests = %#v", got)
	}
	if got, _ := getConfigPath(values, "limit.read.window"); got != 60 {
		t.Errorf("legacy limit read window = %#v", got)
	}
	if got, _ := getConfigPath(values, "limit.health.requests"); got != 222 {
		t.Errorf("legacy limits health requests = %#v", got)
	}
	if got, _ := getConfigPath(values, "i2p.binary"); got != "/legacy/i2pd" {
		t.Errorf("migrated i2p binary = %#v", got)
	}
	if got, _ := getConfigPath(values, "notify.webui.position"); got != "top-left" {
		t.Errorf("migrated notification position = %#v", got)
	}
	if got, _ := getConfigPath(values, "cache.host"); got != "legacy-cache" {
		t.Errorf("migrated cache host = %#v", got)
	}
	if _, exists := getConfigPath(values, "server.tor"); exists {
		t.Fatal("legacy server.tor was not removed")
	}
}

func TestEnsureRandomizedTaskSchedulesPersistsDistinctDefaultsAndKeepsOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  scheduler:\n    tasks:\n      geoip_update:\n        schedule: '0 3 * * 0'\n      blocklist_update:\n        schedule: '17 4 * * *'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureRandomizedTaskSchedules(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	values, invalid, err := decodeConfigYAML(data)
	if err != nil || len(invalid) != 0 {
		t.Fatalf("decode schedules: invalid=%v err=%v", invalid, err)
	}
	seen := map[string]bool{}
	for _, id := range []string{"geoip_update", "blocklist_update", "cve_update", "update_check"} {
		raw, ok := getConfigPath(values, "scheduler."+id+".schedule")
		if !ok {
			t.Fatalf("missing %s schedule", id)
		}
		schedule := fmt.Sprint(raw)
		if id == "blocklist_update" && schedule != "17 4 * * *" {
			t.Fatalf("operator schedule changed: %q", schedule)
		}
		if id != "blocklist_update" {
			parts := strings.Fields(schedule)
			if len(parts) != 5 {
				t.Fatalf("invalid cron schedule %q", schedule)
			}
			minute, minuteErr := strconv.Atoi(parts[0])
			hour, hourErr := strconv.Atoi(parts[1])
			if minuteErr != nil || hourErr != nil || minute < 0 || minute > 59 || hour < 3 || hour > 5 {
				t.Fatalf("schedule outside random window: %q", schedule)
			}
			if id == "geoip_update" && parts[4] != "0" {
				t.Fatalf("GeoIP schedule is not weekly Sunday: %q", schedule)
			}
			if id != "geoip_update" && parts[4] != "*" {
				t.Fatalf("daily schedule is not daily: %q", schedule)
			}
			if seen[schedule] {
				t.Fatalf("duplicate generated schedule %q", schedule)
			}
			seen[schedule] = true
		}
	}
	if err := ensureRandomizedTaskSchedules(path); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != string(second) {
		t.Fatal("persisted randomized schedules changed on restart")
	}
}

func TestValidateWebReportsConfigRestoresInvalidLimits(t *testing.T) {
	cfg := WebReportsConfig{RateLimitPerMinute: 0, RateLimitPerIPBurst: -1}
	validateWebReportsConfig(&cfg, "test.yml")
	if cfg.RateLimitPerMinute != 60 || cfg.RateLimitPerIPBurst != 10 {
		t.Fatalf("validated web reports rate limits = %+v", cfg)
	}
}

func TestValidateWebAnnouncementsConfigFiltersInvalidEntries(t *testing.T) {
	cfg := WebAnnouncementsConfig{Enabled: true, Messages: []WebAnnouncementConfig{
		{ID: "notice", Message: "Active"},
		{ID: "notice", Message: "Duplicate"},
		{ID: "Uppercase", Message: "Invalid id"},
		{ID: "bad_id", Message: "Invalid id"},
		{ID: strings.Repeat("a", 65), Message: "Invalid id"},
		{ID: "outside-window", Type: "warning", Message: "Invalid time", Start: "2026-01-01T00:00:00-05:00"},
		{ID: "invalid-type", Type: "urgent", Message: "Invalid type"},
		{ID: "missing-message", Type: "info"},
	}}
	validateWebAnnouncementsConfig(&cfg, "server.yml")
	if len(cfg.Messages) != 1 || cfg.Messages[0].ID != "notice" || cfg.Messages[0].Type != "info" {
		t.Fatalf("validated announcements = %#v", cfg.Messages)
	}
}

func TestValidWebAnnouncementID(t *testing.T) {
	for _, test := range []struct {
		value string
		valid bool
	}{
		{value: "a", valid: true},
		{value: "maintenance-2026-12", valid: true},
		{value: strings.Repeat("a", 64), valid: true},
		{value: "", valid: false},
		{value: "A", valid: false},
		{value: "bad_id", valid: false},
		{value: "has space", valid: false},
		{value: strings.Repeat("a", 65), valid: false},
	} {
		if got := validWebAnnouncementID(test.value); got != test.valid {
			t.Errorf("validWebAnnouncementID(%q) = %t, want %t", test.value, got, test.valid)
		}
	}
}

func TestValidateWebHeaderSettingsRestoresInvalidValues(t *testing.T) {
	hsts := WebHSTSConfig{Enabled: true, MaxAgeSeconds: -1}
	validateWebHSTSConfig(&hsts, "test.yml")
	if hsts.MaxAgeSeconds != 63072000 {
		t.Fatalf("validated HSTS max age = %d, want default", hsts.MaxAgeSeconds)
	}
	hsts.MaxAgeSeconds = 70000000
	validateWebHSTSConfig(&hsts, "test.yml")
	if hsts.MaxAgeSeconds != 70000000 {
		t.Fatalf("valid custom HSTS max age = %d, want 70000000", hsts.MaxAgeSeconds)
	}

	csp := WebCSPConfig{Mode: "invalid", ReportsSampleRate: 2}
	validateWebCSPConfig(&csp, "test.yml")
	if csp.Mode != "enforce" || csp.ReportsSampleRate != 1 {
		t.Fatalf("validated CSP config = %+v", csp)
	}

	headers := WebHeadersConfig{
		COOP: "invalid", COEP: "invalid", CORP: "invalid", CrossDomainPolicies: "invalid",
		DNSPrefetchControl: "invalid", NEL: WebNELConfig{Enabled: true, MaxAgeSeconds: -1, SampleRate: -0.1},
	}
	validateWebHeadersConfig(&headers, "test.yml")
	if headers.COOP != "unsafe-none" || headers.COEP != "unsafe-none" || headers.CORP != "cross-origin" || headers.CrossDomainPolicies != "none" || headers.DNSPrefetchControl != "" {
		t.Errorf("validated header enum values = %+v", headers)
	}
	if headers.NEL.MaxAgeSeconds != 2592000 || headers.NEL.SampleRate != 1 {
		t.Errorf("validated NEL config = %+v", headers.NEL)
	}
}

func TestValidateContactCaptchaConfigFallsBackWhenProviderKeysAreMissing(t *testing.T) {
	for _, test := range []struct {
		name string
		cfg  PageContactConfig
	}{
		{name: "unknown provider", cfg: PageContactConfig{Captcha: "unknown", CaptchaSiteKey: "site", CaptchaSecretKey: "secret"}},
		{name: "missing site key", cfg: PageContactConfig{Captcha: "recaptcha", CaptchaSecretKey: "secret"}},
		{name: "missing secret key", cfg: PageContactConfig{Captcha: "hcaptcha", CaptchaSiteKey: "site"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			validateContactCaptchaConfig(&test.cfg, "test.yml")
			if test.cfg.Captcha != "simple" || test.cfg.CaptchaSiteKey != "" || test.cfg.CaptchaSecretKey != "" {
				t.Fatalf("invalid provider config was not reset to simple: %+v", test.cfg)
			}
		})
	}
}

func TestValidateContactCaptchaConfigPreservesValidProvider(t *testing.T) {
	cfg := PageContactConfig{Captcha: "hcaptcha", CaptchaSiteKey: "public", CaptchaSecretKey: "private"}
	validateContactCaptchaConfig(&cfg, "test.yml")
	if cfg.Captcha != "hcaptcha" || cfg.CaptchaSiteKey != "public" || cfg.CaptchaSecretKey != "private" {
		t.Fatalf("valid provider config = %+v", cfg)
	}
}

func TestContactCaptchaSecretIsNeverSerialized(t *testing.T) {
	contact := PageContactConfig{Captcha: "recaptcha", CaptchaSiteKey: "public", CaptchaSecretKey: "must-not-escape"}
	data, err := json.Marshal(contact)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "must-not-escape") || strings.Contains(string(data), "CaptchaSecretKey") {
		t.Fatalf("CAPTCHA secret appeared in JSON: %s", data)
	}
}

func TestValidateBrandingContentFormatsAndLimits(t *testing.T) {
	content := BrandingContentConfig{
		Header: PageContentConfig{Body: map[string]interface{}{"en": `<span>Brand</span>`, "default": `<span>Brand</span>`}},
		Footer: PageContentConfig{Format: "markdown", Body: "invalid for footer"},
		About:  PageContentConfig{Format: "markdown", Body: strings.Repeat("x", 256*1024+1)},
	}
	validateBrandingContent(&content, "branding.yml")
	if content.Header.Format != "html" || content.Header.ContentFor("en") != `<span>Brand</span>` {
		t.Fatalf("header content did not default to HTML: %+v", content.Header)
	}
	if content.Footer.Body != nil || content.About.Body != nil {
		t.Fatalf("invalid footer format or oversized body was retained: footer=%+v about=%+v", content.Footer, content.About)
	}
}

func TestLoadNormalizesAndValidatesApplicationMode(t *testing.T) {
	for input, want := range map[string]string{"prod": "production", "devel": "development", "debug": "debug", "invalid": "production"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  mode: "+input+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(dir, dir)
		if err != nil {
			t.Fatalf("Load mode %q: %v", input, err)
		}
		if cfg.Server.Mode != want {
			t.Errorf("mode %q normalized to %q, want %q", input, cfg.Server.Mode, want)
		}
	}
}

func TestParsePortSpec(t *testing.T) {
	tests := []struct {
		input string
		want  []int
		valid bool
	}{
		{input: "8080", want: []int{8080}, valid: true},
		{input: "80, 443", want: []int{80, 443}, valid: true},
		{input: "80:443", want: []int{80, 443}, valid: true},
		{input: "0:8443", want: []int{0, 8443}, valid: true},
		{input: "none:8443", want: []int{0, 8443}, valid: true},
		{input: "NEVER:8443", want: []int{0, 8443}, valid: true},
		{input: "0"},
		{input: "none"},
		{input: "65536"},
		{input: "abc"},
		{input: "80,"},
		{input: "80,443,8443"},
		{input: "80:443:8443"},
		{input: "80,443:8443"},
		{input: "80:true"},
		{input: "none:0"},
	}
	for _, test := range tests {
		got, err := ParsePortSpec(test.input)
		if test.valid {
			if err != nil {
				t.Errorf("ParsePortSpec(%q): %v", test.input, err)
				continue
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("ParsePortSpec(%q) = %v, want %v", test.input, got, test.want)
			}
		} else if err == nil {
			t.Errorf("ParsePortSpec(%q) = %v, want error", test.input, got)
		}
	}
}

func TestLoadInvalidPortFallsBackToGeneratedDefault(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  port: 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Port != "0" {
		t.Fatalf("server.port = %q, want zero retained for startup's random-port fallback", cfg.Server.Port)
	}
}

func TestLoadPathOverridesUseFlagThenEnvironment(t *testing.T) {
	root := t.TempDir()
	envConfig := filepath.Join(root, "env-config")
	envData := filepath.Join(root, "env-data")
	envCache := filepath.Join(root, "env-cache")
	envLog := filepath.Join(root, "env-log")
	envBackup := filepath.Join(root, "env-backup")
	t.Setenv("CONFIG_DIR", envConfig)
	t.Setenv("DATA_DIR", envData)
	t.Setenv("CACHE_DIR", envCache)
	t.Setenv("LOG_DIR", envLog)
	t.Setenv("BACKUP_DIR", envBackup)
	cfg, err := LoadWithPathOverrides(PathConfig{DataDir: filepath.Join(root, "flag-data")})
	if err != nil {
		t.Fatalf("LoadWithPathOverrides: %v", err)
	}
	if cfg.Paths.ConfigDir != envConfig || cfg.Paths.DataDir != filepath.Join(root, "flag-data") || cfg.Paths.CacheDir != envCache || cfg.Paths.LogDir != envLog || cfg.Paths.BackupDir != envBackup {
		t.Fatalf("resolved paths do not follow flag/environment precedence: %+v", cfg.Paths)
	}
}

func TestDatabaseDirectoryEnvironmentMovesDefaultSQLitePath(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	databaseDir := filepath.Join(root, "sqlite")
	t.Setenv("DATABASE_DIR", databaseDir)
	cfg, err := LoadWithPathOverrides(PathConfig{ConfigDir: filepath.Join(root, "config"), DataDir: dataDir})
	if err != nil {
		t.Fatalf("LoadWithPathOverrides: %v", err)
	}
	want := filepath.Join(databaseDir, "server.db")
	if cfg.Server.Database.URL != want || cfg.Server.Database.Path != want || cfg.Paths.DatabaseDir != databaseDir {
		t.Fatalf("database path/url/dir = %q/%q/%q, want %q", cfg.Server.Database.Path, cfg.Server.Database.URL, cfg.Paths.DatabaseDir, want)
	}
}

func TestLoadSeedsInitialConnectionAndBrandingEnvironmentOnce(t *testing.T) {
	root := t.TempDir()
	configDir, dataDir := filepath.Join(root, "config"), filepath.Join(root, "data")
	t.Setenv("DATABASE_URL", "libsql://db.example.test?authToken=first-db-secret")
	t.Setenv("DATABASE_DRIVER", "sqlite")
	t.Setenv("CACHE_URL", "rediss://:first-cache-secret@cache.example.test:6379/0")
	t.Setenv("APPLICATION_NAME", "First Run Name")
	t.Setenv("APPLICATION_TAGLINE", "First Run Tagline")
	cfg, err := Load(configDir, dataDir)
	if err != nil {
		t.Fatalf("first Load: %v", err)
	}
	if cfg.Server.Database.Driver != "libsql" || cfg.Server.Database.URL != "libsql://db.example.test" || cfg.Server.Database.Token != "first-db-secret" {
		t.Fatalf("database environment seed = %+v", cfg.Server.Database)
	}
	if cfg.Server.Cache.Type != "redis" || cfg.Server.Cache.URL != "rediss://:first-cache-secret@cache.example.test:6379/0" {
		t.Fatalf("cache environment seed = %+v", cfg.Server.Cache)
	}
	if cfg.Server.Branding.Title != "First Run Name" || cfg.Server.Branding.Tagline.Text != "First Run Tagline" {
		t.Fatalf("branding environment seed = %+v", cfg.Server.Branding)
	}
	serverData, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "first-db-secret") || strings.Contains(string(serverData), "first-cache-secret") {
		t.Fatal("credential-bearing connection string was written to server.yml")
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretData), "first-db-secret") || !strings.Contains(string(secretData), "first-cache-secret") || strings.Contains(string(secretData), "authToken") {
		t.Fatal("credential-bearing connection strings were not stored in secrets.yml")
	}
	if !strings.Contains(string(serverData), "First Run Name") || !strings.Contains(string(serverData), "First Run Tagline") {
		t.Fatal("init-only branding values were not stored in server.yml")
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.d", "branding.yml")); !os.IsNotExist(err) {
		t.Fatalf("first run created a branding drop-in: %v", err)
	}
	t.Setenv("DATABASE_URL", "libsql://other.example.test?authToken=changed")
	t.Setenv("CACHE_URL", "redis://other.example.test:6379/1")
	second, err := Load(configDir, dataDir)
	if err != nil {
		t.Fatalf("second Load: %v", err)
	}
	if second.Server.Database.URL != cfg.Server.Database.URL || second.Server.Cache.URL != cfg.Server.Cache.URL {
		t.Fatal("init-only environment connections replaced the saved values")
	}
}

func TestLoadSeedsSeparateDatabaseAndCacheSettingsOnce(t *testing.T) {
	root := t.TempDir()
	configDir, dataDir := filepath.Join(root, "config"), filepath.Join(root, "data")
	for name, value := range map[string]string{
		"DATABASE_URL": "", "DATABASE_DRIVER": "", "DB_TYPE": "libsql",
		"DB_HOST": "db.example.test", "DB_TOKEN": "first-db-token",
		"DB_PORT": "", "DB_NAME": "", "DB_USER": "", "DB_PASSWORD": "",
		"CACHE_URL": "", "CACHE_TYPE": "valkey", "CACHE_HOST": "cache.example.test",
		"CACHE_PORT": "6380", "CACHE_DB": "2", "CACHE_USER": "cache-user",
		"CACHE_PASSWORD": "first-cache-password", "I2P_ENABLED": "true",
	} {
		t.Setenv(name, value)
	}
	cfg, err := Load(configDir, dataDir)
	if err != nil {
		t.Fatalf("first Load: %v", err)
	}
	if cfg.Server.Database.Driver != "libsql" || cfg.Server.Database.URL != "libsql://db.example.test" || cfg.Server.Database.Token != "first-db-token" {
		t.Fatalf("database settings = driver %q, URL %q, token %q", cfg.Server.Database.Driver, cfg.Server.Database.URL, cfg.Server.Database.Token)
	}
	if cfg.Server.Cache.Type != "valkey" || cfg.Server.Cache.Host != "cache.example.test" || cfg.Server.Cache.Port != 6380 || cfg.Server.Cache.DB != 2 || cfg.Server.Cache.Username != "cache-user" || cfg.Server.Cache.Password != "first-cache-password" {
		t.Fatalf("cache settings were not seeded: %+v", cfg.Server.Cache)
	}
	if !cfg.Server.I2P.Enabled {
		t.Fatal("I2P_ENABLED did not seed server.i2p.enabled")
	}
	serverData, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "first-db-token") || strings.Contains(string(serverData), "first-cache-password") {
		t.Fatal("database or cache credentials were written to server.yml")
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretData), "first-db-token") || !strings.Contains(string(secretData), "first-cache-password") {
		t.Fatal("separate credentials were not saved to secrets.yml")
	}
	t.Setenv("DB_HOST", "changed.example.test")
	t.Setenv("DB_TOKEN", "changed-db-token")
	t.Setenv("CACHE_HOST", "changed-cache.example.test")
	t.Setenv("CACHE_PASSWORD", "changed-cache-password")
	t.Setenv("I2P_ENABLED", "false")
	second, err := Load(configDir, dataDir)
	if err != nil {
		t.Fatalf("second Load: %v", err)
	}
	if second.Server.Database.URL != cfg.Server.Database.URL || second.Server.Database.Token != cfg.Server.Database.Token || second.Server.Cache.Host != cfg.Server.Cache.Host || second.Server.Cache.Password != cfg.Server.Cache.Password || second.Server.I2P.Enabled != cfg.Server.I2P.Enabled {
		t.Fatal("changed init-only environment values replaced saved settings")
	}
}

func TestLoadSeedsSeparateSQLDatabaseFieldsAndKeepsPasswordSecret(t *testing.T) {
	root := t.TempDir()
	for name, value := range map[string]string{
		"DATABASE_URL": "", "DATABASE_DRIVER": "", "DB_TYPE": "postgres",
		"DB_HOST": "db.example.test", "DB_PORT": "5433", "DB_NAME": "appdb",
		"DB_USER": "appuser", "DB_PASSWORD": "first-db-password", "DB_TOKEN": "",
		"CACHE_URL": "", "CACHE_TYPE": "", "CACHE_HOST": "", "CACHE_PORT": "",
		"CACHE_DB": "", "CACHE_USER": "", "CACHE_PASSWORD": "", "I2P_ENABLED": "",
	} {
		t.Setenv(name, value)
	}
	configDir := filepath.Join(root, "config")
	cfg, err := Load(configDir, filepath.Join(root, "data"))
	if err != nil {
		t.Fatalf("first Load: %v", err)
	}
	db := cfg.Server.Database
	if db.Driver != "postgres" || db.Host != "db.example.test" || db.Port != "5433" || db.Name != "appdb" || db.Username != "appuser" || db.Password != "first-db-password" {
		t.Fatalf("separate SQL fields were not seeded: %+v", db)
	}
	serverData, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "first-db-password") {
		t.Fatal("database password was written to server.yml")
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretData), "first-db-password") {
		t.Fatal("database password was not saved to secrets.yml")
	}
	t.Setenv("DB_PORT", "6543")
	t.Setenv("DB_PASSWORD", "changed-db-password")
	second, err := Load(configDir, filepath.Join(root, "data"))
	if err != nil {
		t.Fatalf("second Load: %v", err)
	}
	if second.Server.Database.Port != "5433" || second.Server.Database.Password != "first-db-password" {
		t.Fatal("changed init-only database variables replaced saved settings")
	}
}

func TestLoadSeedsSMTPEnvironmentOnceAndKeepsPasswordSecret(t *testing.T) {
	root := t.TempDir()
	configDir, dataDir := filepath.Join(root, "config"), filepath.Join(root, "data")
	for name, value := range map[string]string{
		"SMTP_HOST": "mail.example.test", "SMTP_PORT": "2525", "SMTP_USERNAME": "mailer",
		"SMTP_PASSWORD": "first-smtp-secret", "SMTP_TLS": "starttls",
		"SMTP_FROM_NAME": "Example Mail", "SMTP_FROM_EMAIL": "mail@example.test",
	} {
		t.Setenv(name, value)
	}
	first, err := Load(configDir, dataDir)
	if err != nil {
		t.Fatalf("first Load: %v", err)
	}
	smtp := first.Server.Notifications.Email.SMTP
	if smtp.Host != "mail.example.test" || smtp.Port != 2525 || smtp.Username != "mailer" || smtp.Password != "first-smtp-secret" || smtp.TLS != "starttls" {
		t.Fatalf("SMTP settings were not seeded: %+v", smtp)
	}
	if first.Server.Notifications.Email.From.Name != "Example Mail" || first.Server.Notifications.Email.From.Email != "mail@example.test" {
		t.Fatalf("SMTP sender settings were not seeded: %+v", first.Server.Notifications.Email.From)
	}
	serverData, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "first-smtp-secret") {
		t.Fatal("SMTP password was written to server.yml")
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretData), "first-smtp-secret") {
		t.Fatal("SMTP password was not written to secrets.yml")
	}
	t.Setenv("SMTP_PASSWORD", "changed-smtp-secret")
	second, err := Load(configDir, dataDir)
	if err != nil {
		t.Fatalf("second Load: %v", err)
	}
	if second.Server.Notifications.Email.SMTP.Password != "first-smtp-secret" {
		t.Fatal("changed init-only SMTP password replaced the saved value")
	}
}

func TestLoadWithoutConnectionEnvironmentDoesNotSeedDefaultDatabaseURL(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"DATABASE_URL", "DATABASE_DRIVER", "DB_TYPE", "DB_HOST", "DB_TOKEN", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "CACHE_URL", "CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD", "I2P_ENABLED"} {
		t.Setenv(name, "")
	}
	configDir := filepath.Join(root, "config")
	if _, err := Load(configDir, filepath.Join(root, "data")); err != nil {
		t.Fatalf("Load: %v", err)
	}
	serverData, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "db:") || strings.Contains(string(serverData), "database:") || strings.Contains(string(serverData), "cache:") {
		t.Fatalf("default connection settings were unnecessarily seeded: %s", serverData)
	}
}

func TestDatabaseURLPrecedenceEmitsOneWarningForSeparateEnvironmentValues(t *testing.T) {
	for name, value := range map[string]string{
		"DATABASE_URL": "libsql://db.example.test", "DATABASE_DRIVER": "sqlite", "DB_TYPE": "sqlite",
		"DB_HOST": "other.example.test", "DB_TOKEN": "ignored-db-token", "DB_PORT": "", "DB_NAME": "",
		"DB_USER": "", "DB_PASSWORD": "", "CACHE_URL": "", "CACHE_TYPE": "", "CACHE_HOST": "",
		"CACHE_PORT": "", "CACHE_DB": "", "CACHE_USER": "", "CACHE_PASSWORD": "", "I2P_ENABLED": "",
	} {
		t.Setenv(name, value)
	}
	var output bytes.Buffer
	previousOutput := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(previousOutput)
	root := t.TempDir()
	cfg, err := Load(filepath.Join(root, "config"), filepath.Join(root, "data"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Database.Driver != "libsql" || cfg.Server.Database.URL != "libsql://db.example.test" || cfg.Server.Database.Token != "" {
		t.Fatalf("DATABASE_URL did not win over separate inputs: %+v", cfg.Server.Database)
	}
	if got := strings.Count(output.String(), "DATABASE_URL is set; ignoring separate database variables"); got != 1 {
		t.Fatalf("DATABASE_URL precedence warning count = %d: %s", got, output.String())
	}
	if strings.Contains(output.String(), "ignored-db-token") {
		t.Fatal("database environment warning exposed a secret value")
	}
}

func TestDBTokenIsIgnoredWithoutLibSQLAndLibSQLTypeDoesNotUseSQLiteDefault(t *testing.T) {
	for name, value := range map[string]string{
		"DATABASE_URL": "", "DATABASE_DRIVER": "", "DB_TYPE": "", "DB_HOST": "", "DB_TOKEN": "sqlite-token",
		"DB_PORT": "", "DB_NAME": "", "DB_USER": "", "DB_PASSWORD": "", "CACHE_URL": "", "CACHE_TYPE": "",
		"CACHE_HOST": "", "CACHE_PORT": "", "CACHE_DB": "", "CACHE_USER": "", "CACHE_PASSWORD": "", "I2P_ENABLED": "",
	} {
		t.Setenv(name, value)
	}
	root := t.TempDir()
	cfg, err := Load(filepath.Join(root, "token-config"), filepath.Join(root, "token-data"))
	if err != nil {
		t.Fatalf("Load with SQLite default: %v", err)
	}
	if cfg.Server.Database.Token != "" {
		t.Fatal("DB_TOKEN was stored for SQLite")
	}
	t.Setenv("DB_TOKEN", "")
	t.Setenv("DB_TYPE", "libsql")
	cfg, err = Load(filepath.Join(root, "libsql-config"), filepath.Join(root, "libsql-data"))
	if err != nil {
		t.Fatalf("Load with libSQL type only: %v", err)
	}
	if cfg.Server.Database.Driver != "libsql" || cfg.Server.Database.URL != "" {
		t.Fatalf("DB_TYPE=libsql without DB_HOST fell back to a local database: driver=%q URL=%q", cfg.Server.Database.Driver, cfg.Server.Database.URL)
	}
	t.Setenv("DB_TYPE", "")
	cfg, err = Load(filepath.Join(root, "libsql-config"), filepath.Join(root, "libsql-data"))
	if err != nil {
		t.Fatalf("reload saved libSQL type without URL: %v", err)
	}
	if cfg.Server.Database.Driver != "libsql" || cfg.Server.Database.URL != "" {
		t.Fatalf("saved libSQL driver fell back to SQLite on reload: driver=%q URL=%q", cfg.Server.Database.Driver, cfg.Server.Database.URL)
	}
}

func TestLoadMovesLegacyLibSQLURLTokenToSecrets(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	t.Setenv("DATABASE_DRIVER", "")
	for _, test := range []struct {
		name        string
		secrets     string
		wantToken   string
		wantWarning bool
	}{
		{name: "extract token", wantToken: "legacy-secret"},
		{name: "existing secret wins", secrets: "server:\n  database:\n    token: saved-secret\n", wantToken: "saved-secret", wantWarning: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  database:\n    driver: libsql\n    url: libsql://db.example.test?authToken=legacy-secret\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if test.secrets != "" {
				if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte(test.secrets), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var warnings bytes.Buffer
			previousOutput := log.Writer()
			log.SetOutput(&warnings)
			defer log.SetOutput(previousOutput)
			cfg, err := Load(dir, filepath.Join(dir, "data"))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Server.Database.URL != "libsql://db.example.test" || cfg.Server.Database.Token != test.wantToken {
				t.Fatalf("normalized database = (%q, %q), want clean URL and token %q", cfg.Server.Database.URL, cfg.Server.Database.Token, test.wantToken)
			}
			serverData, err := os.ReadFile(filepath.Join(dir, "server.yml"))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(serverData), "legacy-secret") || strings.Contains(string(serverData), "authToken") {
				t.Fatalf("legacy URL credential remains in server.yml: %s", serverData)
			}
			secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(secretData), test.wantToken) || strings.Contains(string(secretData), "authToken") {
				t.Fatalf("token was not stored separately in secrets.yml: %s", secretData)
			}
			if strings.Contains(warnings.String(), "legacy-secret") || strings.Contains(warnings.String(), "saved-secret") {
				t.Fatalf("warning exposed a database token: %s", warnings.String())
			}
			if got := strings.Contains(warnings.String(), "db.token already exists in secrets.yml"); got != test.wantWarning {
				t.Fatalf("token conflict warning presence = %t, want %t: %s", got, test.wantWarning, warnings.String())
			}
		})
	}
}

func TestLoadParsesI2PEnvironmentWithProjectBooleanValues(t *testing.T) {
	t.Setenv("I2P_ENABLED", "nah")
	cfg, err := Load(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.I2P.Enabled {
		t.Fatal("I2P_ENABLED=nah should disable I2P using the shared boolean parser")
	}
}

func TestLoadExpandsEnvironmentReferencesAfterMerge(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PUBLIC_HOST", "manuals.example.test")
	t.Setenv("OPTIONAL_LABEL", "")
	contents := []byte("server:\n  fqdn: '${PUBLIC_HOST}'\n  branding:\n    title: '${APP_TITLE:-Manuals}'\n    tagline: '${OPTIONAL_LABEL:-Reference Library}'\n")
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), contents, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.FQDN != "manuals.example.test" || cfg.Server.Branding.Title != "Manuals" || cfg.Server.Branding.Tagline.Text != "Reference Library" {
		t.Fatalf("expanded config = fqdn %q branding %+v", cfg.Server.FQDN, cfg.Server.Branding)
	}
}

func TestIsRunningInContainer_EnvVar(t *testing.T) {
	t.Setenv("container", "docker")
	if !isRunningInContainer() {
		t.Error("expected true when container env var is set")
	}
}

func TestContainerDetectionUsesServiceManagerPrecedence(t *testing.T) {
	t.Setenv("INVOCATION_ID", "")
	t.Setenv("SYSTEMD_EXEC_PID", "")
	t.Setenv("RC_SVCNAME", "")
	t.Setenv("container", "incus")
	if !isApplicationContainer() || !defaultConfig(PathConfig{}).Server.I2P.Enabled {
		t.Fatal("unmanaged system container must use container defaults")
	}
	t.Setenv("INVOCATION_ID", "systemd-invocation")
	if isApplicationContainer() || defaultConfig(PathConfig{}).Server.I2P.Enabled {
		t.Fatal("systemd-managed system container must use host defaults")
	}
	t.Setenv("INVOCATION_ID", "")
	t.Setenv("RC_SVCNAME", "casman")
	if isApplicationContainer() || defaultConfig(PathConfig{}).Server.I2P.Enabled {
		t.Fatal("OpenRC-managed system container must use host defaults")
	}
}

func TestI2PSAMAddressDefaultsEmpty(t *testing.T) {
	t.Setenv("container", "")
	cfg := defaultConfig(PathConfig{})
	if cfg.Server.I2P.SAMAddress != "" {
		t.Fatalf("default I2P SAM address = %q, want empty", cfg.Server.I2P.SAMAddress)
	}
}

func TestUserConfigDir_NoPanic(t *testing.T) {
	if got := userConfigDir(); got == "" {
		t.Error("userConfigDir returned empty string")
	}
}

func TestUserDataDir_NoPanic(t *testing.T) {
	if got := userDataDir(); got == "" {
		t.Error("userDataDir returned empty string")
	}
}

func TestUserCacheDir_NoPanic(t *testing.T) {
	if got := userCacheDir(); got == "" {
		t.Error("userCacheDir returned empty string")
	}
}

func TestUserConfigDir_XDG(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/xdg/config")
	if got := userConfigDir(); runtime.GOOS != "darwin" && runtime.GOOS != "windows" && got != "/xdg/config" {
		t.Errorf("userConfigDir() = %q, want /xdg/config", got)
	}
}

func TestConfigManagerHotReloadKeepsRestartSettingsPending(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MODE", "")
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	serverPath := filepath.Join(dir, "server.yml")
	webPath := filepath.Join(areaDir, "web.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  port: '8080'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(webPath, []byte("web:\n  cors: ['https://old.example']\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager, err := NewConfigManager(PathConfig{ConfigDir: dir, DataDir: dir})
	if err != nil {
		t.Fatalf("create config manager: %v", err)
	}
	if err := os.WriteFile(serverPath, []byte("server:\n  port: '8081'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(webPath, []byte("web:\n  cors: ['https://new.example']\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	change, changed, err := manager.Reload()
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if !changed {
		t.Fatal("config file changes were not detected")
	}
	if !reflect.DeepEqual(change.RestartRequired, []string{"server.port"}) {
		t.Errorf("restart-required settings = %v, want server.port", change.RestartRequired)
	}
	webCORSHot := false
	for _, setting := range change.HotReload {
		if setting == "web.cors" {
			webCORSHot = true
		}
		if setting == "server.port" {
			t.Errorf("restart-required server.port was also classified as hot: %v", change.HotReload)
		}
	}
	if !webCORSHot {
		t.Errorf("hot settings = %v, missing web.cors", change.HotReload)
	}
	if got := manager.Current().Server.Port; got != "8080" {
		t.Errorf("active port = %q, want old value until restart", got)
	}
	if got := manager.Current().Server.CORS.AllowedOrigins; !reflect.DeepEqual(got, []string{"https://new.example"}) {
		t.Errorf("active CORS origins = %v, want updated list", got)
	}
	if !manager.PendingRestart() || !reflect.DeepEqual(manager.RestartSettings(), []string{"server.port"}) {
		t.Error("restart-required state was not retained")
	}
	manager.ClearPendingRestart()
	if manager.PendingRestart() {
		t.Error("clearing restart state did not take effect")
	}
}

func TestConfigManagerDefersCorrectedDatabaseURLUntilRestart(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yml")
	writeConfig := func(url string) {
		t.Helper()
		content := "db:\n  driver: libsql\n  url: " + url + "\n"
		if err := os.WriteFile(serverPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig("libsql://old.example")
	manager, err := NewConfigManager(PathConfig{ConfigDir: dir, DataDir: dir})
	if err != nil {
		t.Fatalf("create config manager: %v", err)
	}
	writeConfig("libsql://corrected.example")
	change, changed, err := manager.Reload()
	if err != nil {
		t.Fatalf("reload corrected database URL: %v", err)
	}
	if !changed || len(change.GracefulReload) != 0 || !reflect.DeepEqual(change.RestartRequired, []string{"db.url"}) {
		t.Fatalf("corrected URL classification = changed %t, graceful %v, restart %v", changed, change.GracefulReload, change.RestartRequired)
	}
	if got := change.Config.Server.Database.URL; got != "libsql://old.example" {
		t.Fatalf("active database URL = %q, want old URL until restart", got)
	}
	if !manager.PendingRestart() || !reflect.DeepEqual(manager.RestartSettings(), []string{"db.url"}) {
		t.Fatal("corrected database URL did not mark restart as required")
	}
	restarted, err := NewConfigManager(PathConfig{ConfigDir: dir, DataDir: dir})
	if err != nil {
		t.Fatalf("load corrected database URL after restart: %v", err)
	}
	if got := restarted.Current().Server.Database.URL; got != "libsql://corrected.example" {
		t.Fatalf("database URL after restart = %q, want corrected URL", got)
	}
	if restarted.PendingRestart() {
		t.Fatal("new config manager unexpectedly retained a pending restart")
	}
}

func TestConfigManagerReportsRejectedKeysWithoutValues(t *testing.T) {
	for _, test := range []struct {
		name string
		data string
		key  string
	}{
		{name: "malformed YAML", data: "server:\n  port: [broken\n", key: "server.port"},
		{name: "invalid type", data: "server:\n  port: [8080]\n", key: "server.port"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "server.yml")
			if err := os.WriteFile(path, []byte("server:\n  port: '8080'\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			manager, err := NewConfigManager(PathConfig{ConfigDir: dir, DataDir: dir})
			if err != nil {
				t.Fatalf("create config manager: %v", err)
			}
			if err := os.WriteFile(path, []byte(test.data), 0o600); err != nil {
				t.Fatal(err)
			}
			change, changed, err := manager.Reload()
			if err != nil {
				t.Fatalf("reload config: %v", err)
			}
			if !changed {
				t.Fatal("rejected file change was not detected")
			}
			if len(change.Rejected) != 1 || change.Rejected[0].SourceFile != "server.yml" || !reflect.DeepEqual(change.Rejected[0].Keys, []string{test.key}) {
				t.Fatalf("rejected configuration metadata = %#v, want server.yml and key %q only", change.Rejected, test.key)
			}
			if got := manager.Current().Server.Port; got != "8080" {
				t.Errorf("active port after rejected reload = %q, want last-good value", got)
			}
		})
	}
}

func TestConfigManagerGracefullyReloadsHTTPTimeouts(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	securityPath := filepath.Join(areaDir, "security.yml")
	if err := os.WriteFile(securityPath, []byte("limit:\n  read_timeout: 40s\n  write_timeout: 50s\n  idle_timeout: 120s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager, err := NewConfigManager(PathConfig{ConfigDir: dir, DataDir: dir})
	if err != nil {
		t.Fatalf("create config manager: %v", err)
	}
	if err := os.WriteFile(securityPath, []byte("limit:\n  read_timeout: 0s\n  write_timeout: 30s\n  idle_timeout: 45s\n  max_active_requests: 77\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	change, changed, err := manager.Reload()
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if !changed {
		t.Fatal("timeout change was not detected")
	}
	want := []string{"limit.idle_timeout", "limit.max_active_requests", "limit.read_timeout", "limit.write_timeout"}
	if !reflect.DeepEqual(change.GracefulReload, want) {
		t.Fatalf("graceful settings = %v, want %v", change.GracefulReload, want)
	}
	limits := change.Config.Limit
	if limits.ReadTimeout != "30s" || limits.WriteTimeout != "30s" || limits.IdleTimeout != "45s" {
		t.Errorf("reloaded timeout values = %+v, want defaults for invalid values and 45s idle", limits)
	}
	if got := limits.ActiveRequestLimit(); got != 77 {
		t.Errorf("reloaded active request limit = %d, want 77", got)
	}
}

func TestConfigManagerWatchesAssets(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MODE", "")
	manager, err := NewConfigManager(PathConfig{ConfigDir: dir, DataDir: dir})
	if err != nil {
		t.Fatalf("create config manager: %v", err)
	}
	assetDir := filepath.Join(manager.paths.DataDir, "assets")
	if err := os.MkdirAll(assetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetDir, "brand.svg"), []byte("<svg/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	change, changed, err := manager.Reload()
	if err != nil {
		t.Fatalf("reload after asset change: %v", err)
	}
	if !changed || !change.AssetsChanged {
		t.Fatal("asset change was not detected")
	}
	if change.AssetRevision == "" || change.AssetRevision != manager.AssetRevision() {
		t.Errorf("asset revision = %q, manager revision = %q", change.AssetRevision, manager.AssetRevision())
	}
}

func TestConfigManagerRunStopsWithContext(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MODE", "")
	manager, err := NewConfigManager(PathConfig{ConfigDir: dir, DataDir: dir})
	if err != nil {
		t.Fatalf("create config manager: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- manager.Run(ctx, nil) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("config manager stopped with error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("config manager did not stop after context cancellation")
	}
}

func TestConfigManagerPreservesRuntimeOverridesAcrossReload(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MODE", "")
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	serverPath := filepath.Join(dir, "server.yml")
	webPath := filepath.Join(areaDir, "web.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  port: '8080'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(webPath, []byte("server:\n  cors:\n    allowed_origins: ['https://old.example']\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	initial, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("load initial config: %v", err)
	}
	initial.RuntimeOverrides = map[string]interface{}{"server.port": "8080"}
	manager, err := NewConfigManagerFromConfig(initial.Paths, initial)
	if err != nil {
		t.Fatalf("create config manager: %v", err)
	}
	if err := os.WriteFile(serverPath, []byte("server:\n  port: '8081'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(webPath, []byte("server:\n  cors:\n    allowed_origins: ['https://new.example']\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	change, changed, err := manager.Reload()
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if !changed {
		t.Fatal("file changes were not detected")
	}
	if got := change.Candidate.Server.Port; got != "8080" {
		t.Errorf("candidate port = %q, want preserved explicit runtime override", got)
	}
	if slices := change.Candidate.Server.CORS.AllowedOrigins; !reflect.DeepEqual(slices, []string{"https://new.example"}) {
		t.Errorf("candidate CORS origins = %v, want new file value", slices)
	}
	if len(change.RestartRequired) != 0 {
		t.Errorf("runtime override should suppress lower-priority file changes, got restart changes %v", change.RestartRequired)
	}
}

func TestConfigManagerReloadsAfterInitialServerConfigSave(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MODE", "")
	t.Setenv("DEBUG", "")
	initial, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("load initial config: %v", err)
	}
	initial.Server.Address = "0.0.0.0"
	initial.Server.Port = "64000"
	initial.Server.Mode = "development"
	initial.RuntimeOverrides = map[string]interface{}{
		"server.address":                 "0.0.0.0",
		"server.mode":                    "development",
		"server.port":                    "64000",
		"debug.enabled":                  true,
		"server.daemonize.early_checked": true,
		"startup.pidfile.acquired":       true,
	}
	manager, err := NewConfigManagerFromConfig(initial.Paths, initial)
	if err != nil {
		t.Fatalf("create config manager before first server save: %v", err)
	}
	if err := initial.Save(); err != nil {
		t.Fatalf("save initial server config: %v", err)
	}
	beforeReload := migrationConfigState(dir)
	_, changed, reloadErr := manager.Reload()
	afterReload := migrationConfigState(dir)
	changedSources := make([]string, 0)
	for path, data := range beforeReload {
		if afterReload[path] != data {
			changedSources = append(changedSources, path)
		}
	}
	for path := range afterReload {
		if _, existed := beforeReload[path]; !existed {
			changedSources = append(changedSources, path)
		}
	}
	if reloadErr != nil || !changed {
		t.Fatalf("reload after initial server save = changed %t, err %v, changed sources %v", changed, reloadErr, changedSources)
	}
	for key, want := range initial.RuntimeOverrides {
		if got := manager.Current().RuntimeOverrides[key]; got != want {
			t.Errorf("runtime override %q = %#v, want %#v", key, got, want)
		}
	}
}

func TestIsManagedServiceStartEnvironment(t *testing.T) {
	for _, name := range []string{"INVOCATION_ID", "RC_SVCNAME", "SVDIR", "S6_SERVICE_DIR", "LAUNCH_JOBKEY_LABEL", "XPC_SERVICE_NAME"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "managed")
			if !IsManagedServiceStart() {
				t.Fatalf("IsManagedServiceStart() = false with %s set", name)
			}
		})
	}
}

func TestValidLogRetention(t *testing.T) {
	for value, want := range map[string]bool{
		"none": true, "forever": true, "0": true, "12": true,
		"30d": true, "90d": true, "12m": true, "4w": true,
		"-1": false, "-1d": false, "2y": false, "": false,
	} {
		if got := validLogRetention(value); got != want {
			t.Errorf("validLogRetention(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestValidateLogsConfigRejectsEmptyCustomFormat(t *testing.T) {
	cfg := LogsConfig{Access: LogKindConfig{Format: "custom"}}
	validateLogsConfig(&cfg, "production", "server.yml")
	if cfg.Access.Format != "apache" {
		t.Fatalf("access format = %q, want apache when custom template is empty", cfg.Access.Format)
	}
}

func TestValidateLogsConfigEnforcesAuditFilenameContract(t *testing.T) {
	for _, test := range []struct {
		name     string
		filename string
		want     string
	}{
		{name: "default"},
		{name: "configured", filename: "security-events.jsonl", want: "security-events.jsonl"},
		{name: "allowed punctuation", filename: "A0._-z", want: "A0._-z"},
		{name: "maximum length", filename: strings.Repeat("a", 64), want: strings.Repeat("a", 64)},
		{name: "traversal", filename: "../outside.log"},
		{name: "separator", filename: `sub\\audit.log`},
		{name: "dot path", filename: "."},
		{name: "parent path", filename: ".."},
		{name: "control character", filename: "audit\x00.log"},
		{name: "space", filename: "audit log"},
		{name: "non ASCII", filename: "audít.log"},
		{name: "too long", filename: strings.Repeat("a", 65)},
		{name: "anchor suffix", filename: "audit.anchor"},
		{name: "case insensitive anchor suffix", filename: "audit.ANCHOR"},
		{name: "shared server log", filename: "server.log"},
		{name: "shared access log", filename: "access.log"},
		{name: "shared error log", filename: "error.log"},
		{name: "shared security log", filename: "security.log"},
		{name: "shared debug log", filename: "debug.log"},
		{name: "case insensitive shared log", filename: "SERVER.LOG"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := LogsConfig{Audit: LogKindConfig{Filename: test.filename}}
			validateLogsConfig(&cfg, "production", "server.yml")
			want := test.want
			if want == "" {
				want = "audit.log"
			}
			if cfg.Audit.Filename != want {
				t.Fatalf("audit filename = %q, want %q", cfg.Audit.Filename, want)
			}
		})
	}
}

func TestValidateRemoteSyslogDefaultsAndNormalizesTLS(t *testing.T) {
	logs := defaultConfig(PathConfig{}).Server.Logs
	if logs.Remote.Syslog.Enabled || logs.Remote.Syslog.Transport != "udp" || logs.Remote.Syslog.Facility != "user" || logs.Remote.Syslog.TLS.VerifyPeer == nil || !*logs.Remote.Syslog.TLS.VerifyPeer {
		t.Fatalf("remote syslog defaults = %+v", logs.Remote.Syslog)
	}
	logs.Remote.Syslog.Enabled = true
	logs.Remote.Syslog.Transport = "tls"
	logs.Remote.Syslog.Address = "logs.example.test"
	logs.Remote.Syslog.TLS.CAFile = "ca/collector.pem"
	logs.Remote.Syslog.TLS.ClientCertFile = "client.pem"
	logs.Remote.Syslog.TLS.ClientKeyFile = "../private.key"
	validateLogsConfig(&logs, "production", "server.yml")
	if logs.Remote.Syslog.Address != "logs.example.test:6514" || logs.Remote.Syslog.TLS.CAFile != "ca/collector.pem" || logs.Remote.Syslog.TLS.ClientKeyFile != "" || logs.Remote.Syslog.TLS.ClientCertFile != "" {
		t.Fatalf("normalized remote syslog config = %+v", logs.Remote.Syslog)
	}
}

func TestRemoteLokiHTTPHostMustResolveOnlyToPrivateAddresses(t *testing.T) {
	lookup := func(addresses ...string) func(context.Context, string) ([]netip.Addr, error) {
		return func(_ context.Context, _ string) ([]netip.Addr, error) {
			resolved := make([]netip.Addr, 0, len(addresses))
			for _, value := range addresses {
				resolved = append(resolved, netip.MustParseAddr(value))
			}
			return resolved, nil
		}
	}
	for _, test := range []struct {
		name      string
		host      string
		addresses []string
		lookupErr bool
		want      bool
	}{
		{name: "loopback IPv4", host: "127.0.0.1", want: true},
		{name: "loopback IPv6", host: "::1", want: true},
		{name: "private IPv4", host: "192.168.4.9", want: true},
		{name: "private IPv6", host: "fd00::9", want: true},
		{name: "public IP", host: "203.0.113.10"},
		{name: "hostname all private", host: "loki.internal", addresses: []string{"10.0.0.4", "fd00::4"}, want: true},
		{name: "hostname mixed public", host: "loki.example", addresses: []string{"10.0.0.4", "8.8.8.8"}},
		{name: "hostname no answers", host: "loki.internal"},
		{name: "hostname lookup failure", host: "loki.internal", lookupErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolver := lookup(test.addresses...)
			if test.lookupErr {
				resolver = func(context.Context, string) ([]netip.Addr, error) {
					return nil, errors.New("lookup failed")
				}
			}
			if got := remoteLokiHTTPHostAllowed(test.host, resolver); got != test.want {
				t.Fatalf("remoteLokiHTTPHostAllowed(%q) = %t, want %t", test.host, got, test.want)
			}
		})
	}
}

func TestValidateRemoteLokiURLRequiresPrivateHTTPHost(t *testing.T) {
	for _, test := range []struct {
		name    string
		url     string
		enabled bool
	}{
		{name: "private HTTP", url: "http://192.168.1.20/loki/api/v1/push", enabled: true},
		{name: "loopback HTTP", url: "http://[::1]/loki/api/v1/push", enabled: true},
		{name: "public HTTP", url: "http://8.8.8.8/loki/api/v1/push"},
		{name: "public HTTPS", url: "https://loki.example/loki/api/v1/push", enabled: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := RemoteLokiConfig{Enabled: true, PushURL: test.url}
			validateRemoteLoki(&cfg, "server.yml")
			if cfg.Enabled != test.enabled {
				t.Fatalf("Loki enabled = %t for %q, want %t", cfg.Enabled, test.url, test.enabled)
			}
		})
	}
}

func TestLoadCanonicalRemoteDebugSwitches(t *testing.T) {
	dir := t.TempDir()
	content := "log:\n  syslog:\n    forward_debug: true\nmetrics:\n  loki:\n    debug: true\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadWithPathOverrides(PathConfig{ConfigDir: dir, DataDir: dir})
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if !cfg.Server.Logs.Remote.Syslog.ForwardDebug || !cfg.Server.Logs.Remote.Loki.ForwardDebug {
		t.Fatalf("remote debug switches = syslog:%t loki:%t", cfg.Server.Logs.Remote.Syslog.ForwardDebug, cfg.Server.Logs.Remote.Loki.ForwardDebug)
	}
}

func TestLoadCanonicalLogCompressionDefaultsAndAuditOverride(t *testing.T) {
	for _, test := range []struct {
		name         string
		auditValue   string
		hasOverride  bool
		wantOverride bool
	}{
		{name: "unset inherits global"},
		{name: "empty inherits global", auditValue: `compress: ""`},
		{name: "true override", auditValue: "compress: true", hasOverride: true, wantOverride: true},
		{name: "false override", auditValue: "compress: false", hasOverride: true, wantOverride: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			serverConfig := "log:\n  compress: true\n  audit:\n    " + test.auditValue + "\n"
			if test.auditValue == "" {
				serverConfig = "log:\n  compress: true\n"
			}
			if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(serverConfig), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadWithPathOverrides(PathConfig{ConfigDir: dir, DataDir: dir})
			if err != nil {
				t.Fatalf("load config: %v", err)
			}
			if !cfg.Server.Logs.Defaults.Compress {
				t.Fatal("canonical log.compress did not enable global compression")
			}
			if (cfg.Server.Logs.Audit.Compress != nil) != test.hasOverride {
				t.Fatalf("audit compression override presence = %t, want %t", cfg.Server.Logs.Audit.Compress != nil, test.hasOverride)
			}
			if test.hasOverride && *cfg.Server.Logs.Audit.Compress != test.wantOverride {
				t.Fatalf("audit compression override = %t, want %t", *cfg.Server.Logs.Audit.Compress, test.wantOverride)
			}
		})
	}
}

func TestLoadCanonicalAuditUserAgentSetting(t *testing.T) {
	for _, test := range []struct {
		name    string
		setting string
		want    bool
	}{
		{name: "default enabled", want: true},
		{name: "explicitly enabled", setting: "include_user_agent: true", want: true},
		{name: "explicitly disabled", setting: "include_user_agent: false", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			content := "log:\n  audit:\n"
			if test.setting != "" {
				content += "    " + test.setting + "\n"
			}
			if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadWithPathOverrides(PathConfig{ConfigDir: dir, DataDir: dir})
			if err != nil {
				t.Fatalf("load config: %v", err)
			}
			got := cfg.Server.Logs.Audit.IncludeUserAgent
			if got == nil || *got != test.want {
				t.Fatalf("audit include_user_agent = %v, want %t", got, test.want)
			}
		})
	}
}

func TestLoadCanonicalRemoteLogConfiguration(t *testing.T) {
	for _, test := range []struct {
		name        string
		credentials string
		wantType    string
	}{
		{name: "bearer", credentials: "    token:\n      push: push-secret\n      pull: pull-secret\n", wantType: "bearer"},
		{name: "basic", credentials: "    token:\n      pull: pull-secret\n    username: loki-user\n    password: loki-password\n", wantType: "basic"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			serverConfig := "log:\n  audit:\n    type: json\n  syslog:\n    enabled: true\n    address: logs.example.test\n    transport: tls\n    tls_verify_peer: false\n    tls_ca_file: collector-ca.pem\n    tls_client_cert_file: client.pem\n    tls_client_key_file: client-key.pem\nmetrics:\n  loki:\n    enabled: true\n    debug: true\n    url: https://logs.example.test/loki/api/v1/push\n    tenant: production\n    environment: staging\n"
			if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(serverConfig), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("metrics:\n  loki:\n"+test.credentials), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadWithPathOverrides(PathConfig{ConfigDir: dir, DataDir: dir})
			if err != nil {
				t.Fatalf("load config: %v", err)
			}
			remote := cfg.Server.Logs.Remote
			if cfg.Server.Logs.Audit.Format != "json" {
				t.Errorf("canonical log.audit.type = %q, want json", cfg.Server.Logs.Audit.Format)
			}
			if !remote.Syslog.Enabled || remote.Syslog.Address != "logs.example.test:6514" || remote.Syslog.TLS.VerifyPeer == nil || *remote.Syslog.TLS.VerifyPeer || remote.Syslog.TLS.CAFile != "collector-ca.pem" || remote.Syslog.TLS.ClientCertFile != "client.pem" || remote.Syslog.TLS.ClientKeyFile != "client-key.pem" {
				t.Errorf("syslog config = %+v", remote.Syslog)
			}
			if !remote.Loki.Enabled || !remote.Loki.ForwardDebug || remote.Loki.PushURL != "https://logs.example.test/loki/api/v1/push" || remote.Loki.TenantID != "production" || remote.Loki.Labels["environment"] != "staging" || remote.Loki.Auth.Type != test.wantType {
				t.Errorf("Loki config = %+v", remote.Loki)
			}
			if test.wantType == "bearer" && remote.Loki.Auth.BearerToken != "push-secret" {
				t.Errorf("Loki bearer token was not loaded from secrets.yml")
			}
			if test.wantType == "basic" && (remote.Loki.Auth.Username != "loki-user" || remote.Loki.Auth.Password != "loki-password") {
				t.Errorf("Loki Basic credentials were not loaded from secrets.yml")
			}
			if cfg.Server.Metrics.Auth.Tokens.Loki != "pull-secret" {
				t.Errorf("Loki pull token was not loaded from secrets.yml")
			}
		})
	}
}

func TestLoadIgnoresLegacyNestedRemoteLogConfig(t *testing.T) {
	var warnings bytes.Buffer
	previousOutput := log.Writer()
	log.SetOutput(&warnings)
	defer log.SetOutput(previousOutput)
	dir := t.TempDir()
	content := "server:\n  logs:\n    unsupported: true\n    remote:\n      syslog:\n        enabled: true\n        address: legacy.example.test\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadWithPathOverrides(PathConfig{ConfigDir: dir, DataDir: dir})
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.Server.Logs.Remote.Syslog.Enabled {
		t.Fatal("legacy nested remote syslog configuration was accepted")
	}
	if !strings.Contains(warnings.String(), `unknown config key "log.remote.syslog.address"`) || !strings.Contains(warnings.String(), `unknown config key "log.unsupported"`) {
		t.Fatalf("legacy config warning is missing its key: %s", warnings.String())
	}
}

func TestNormalizeRemoteLogConfigRemovesCanonicalRoots(t *testing.T) {
	values, _, err := decodeConfigYAML([]byte("metrics:\n  loki:\n    debug: true\n    token:\n      push: token\n      pull: pull-token\nserver:\n  logs:\n    remote:\n      loki:\n        forward_debug: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	normalizeRemoteLogConfig(values)
	pruneEmptyConfigMaps(values)
	if _, exists := values["metrics"]; exists {
		t.Fatalf("canonical root was not removed: %#v", values)
	}
	if value, exists := getConfigPath(values, "server.logs.remote.loki.auth.bearer_token"); !exists || value != "token" {
		t.Fatalf("mapped Loki bearer token = %v, exists %t", value, exists)
	}
	if value, exists := getConfigPath(values, "server.metrics.auth.tokens.loki"); !exists || value != "pull-token" {
		t.Fatalf("mapped Loki pull token = %v, exists %t", value, exists)
	}
	if value, exists := getConfigPath(values, "server.logs.remote.loki.forward_debug"); !exists || value != true {
		t.Fatalf("canonical debug switch did not override the older layout: %v, exists %t", value, exists)
	}
}

func TestNormalizeRemoteLogConfigMapsCanonicalFileLoggingKeys(t *testing.T) {
	values, _, err := decodeConfigYAML([]byte("log:\n  level: debug\n  custom: '{method} {path}'\n  access:\n    type: custom\n    file: access-events.log\n    custom: '{status} {path}'\n    rotate: daily\n  error:\n    type: json\n    file: errors.jsonl\n  server:\n    type: json\n  audit:\n    enabled: false\n    type: json\n    file: audit-events.jsonl\n    rotate: weekly\n    keep: 4\n    compress: false\n    include_user_agent: false\n    group: operators\n  security:\n    type: cef\n  debug:\n    enabled: true\n    type: json\n  rotate: monthly\n  keep: 7d\n  compress: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	normalizeRemoteLogConfig(values)
	pruneEmptyConfigMaps(values)
	for _, item := range []struct {
		key  string
		want any
	}{
		{"server.logs.level", "debug"},
		{"server.logs.access.format", "custom"},
		{"server.logs.access.filename", "access-events.log"},
		{"server.logs.access.rotate", "daily"},
		{"server.logs.defaults.custom", "{status} {path}"},
		{"server.logs.error.format", "json"},
		{"server.logs.error.filename", "errors.jsonl"},
		{"server.logs.server.format", "json"},
		{"server.logs.audit.format", "json"},
		{"server.logs.audit.filename", "audit-events.jsonl"},
		{"server.logs.audit.rotate", "weekly"},
		{"server.logs.audit.keep", 4},
		{"server.logs.audit.group", "operators"},
		{"server.logs.security.format", "cef"},
		{"server.logs.debug.format", "json"},
		{"server.logs.defaults.rotate", "monthly"},
		{"server.logs.defaults.keep", "7d"},
		{"server.logs.defaults.compress", true},
		{"server.logs.audit.compress", false},
		{"server.logs.audit.include_user_agent", false},
	} {
		if got, exists := getConfigPath(values, item.key); !exists || got != item.want {
			t.Errorf("%s = %v, exists %t; want %v", item.key, got, exists, item.want)
		}
	}
	if _, exists := values["log"]; exists {
		t.Fatalf("canonical log root remains after normalization: %#v", values["log"])
	}
	fallback, _, err := decodeConfigYAML([]byte("log:\n  custom: '{method} {path}'\n  access:\n    custom: ''\n"))
	if err != nil {
		t.Fatal(err)
	}
	normalizeRemoteLogConfig(fallback)
	if got, exists := getConfigPath(fallback, "server.logs.defaults.custom"); !exists || got != "{method} {path}" {
		t.Fatalf("empty log.access.custom fallback = %v, exists %t; want log.custom", got, exists)
	}
	emptyAuditCompress, _, err := decodeConfigYAML([]byte("log:\n  audit:\n    compress: ''\n"))
	if err != nil {
		t.Fatal(err)
	}
	normalizeRemoteLogConfig(emptyAuditCompress)
	if _, exists := getConfigPath(emptyAuditCompress, "server.logs.audit.compress"); exists {
		t.Fatalf("empty log.audit.compress should inherit the global setting: %#v", emptyAuditCompress)
	}
}

func TestValidateRemoteSyslogRequiresAddressAndValidTransport(t *testing.T) {
	logs := LogsConfig{Remote: RemoteLogsConfig{Syslog: RemoteSyslogConfig{Enabled: true, Transport: "icmp"}}}
	validateLogsConfig(&logs, "production", "server.yml")
	if logs.Remote.Syslog.Enabled || logs.Remote.Syslog.Transport != "udp" {
		t.Fatalf("invalid remote syslog config = %+v", logs.Remote.Syslog)
	}
}

func TestRemoteLokiAuthSecretsRequireSecretsFileAndStayOutOfJSON(t *testing.T) {
	cfg := defaultConfig(PathConfig{})
	values := map[string]interface{}{"metrics": map[string]interface{}{"loki": map[string]interface{}{"token": map[string]interface{}{"push": "private-token"}}}}
	key := "metrics.loki.token.push"
	loadRemoteLokiAuthSecrets(cfg, values, map[string]string{key: filepath.Join("/tmp", "server.yml")}, "/tmp")
	if cfg.Server.Logs.Remote.Loki.Auth.BearerToken != "" {
		t.Fatal("Loki bearer token was accepted from server.yml")
	}
	loadRemoteLokiAuthSecrets(cfg, values, map[string]string{key: filepath.Join("/tmp", "secrets.yml")}, "/tmp")
	if cfg.Server.Logs.Remote.Loki.Auth.BearerToken != "private-token" {
		t.Fatal("Loki bearer token was not loaded from secrets.yml")
	}
	encoded, err := json.Marshal(cfg.Server.Logs.Remote.Loki.Auth)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "private-token") {
		t.Fatalf("serialized Loki auth exposes credential: %s", encoded)
	}
}

func TestAuditLogPathUsesConfiguredFilename(t *testing.T) {
	cfg := &Config{Paths: PathConfig{LogDir: "/var/log/casman"}}
	cfg.Server.Logs.Audit.Filename = "security-events.jsonl"
	if got, want := cfg.AuditLogPath(), filepath.Join(cfg.Paths.LogDir, "security-events.jsonl"); got != want {
		t.Fatalf("AuditLogPath() = %q, want %q", got, want)
	}
}

func TestAuditEventCategoriesKeepDefaultsAndIgnoreUndocumentedLegacySettings(t *testing.T) {
	dir := t.TempDir()
	defaults, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("load defaults: %v", err)
	}
	if defaults.Server.Logs.Audit.Enabled == nil || !*defaults.Server.Logs.Audit.Enabled {
		t.Fatal("audit logging default is not enabled")
	}
	for _, category := range []string{"configuration", "security", "backup", "server"} {
		if !defaults.Server.Logs.Audit.Events[category] {
			t.Errorf("audit category %q default = false, want true", category)
		}
	}
	if defaults.Server.Logs.Audit.TokenUsage {
		t.Fatal("audit token_usage default = true, want false")
	}
	if err := os.MkdirAll(filepath.Join(dir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	var warnings bytes.Buffer
	previousOutput := log.Writer()
	log.SetOutput(&warnings)
	defer log.SetOutput(previousOutput)
	warnings.Reset()
	if err := os.WriteFile(filepath.Join(dir, "server.d", "logs.yml"), []byte("server:\n  logs:\n    audit:\n      events:\n        security: false\n      token_usage: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configured, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("load audit settings: %v", err)
	}
	if !configured.Server.Logs.Audit.Events["security"] || !configured.Server.Logs.Audit.Events["configuration"] || configured.Server.Logs.Audit.TokenUsage {
		t.Fatalf("undocumented audit settings changed the fixed policy: %#v", configured.Server.Logs.Audit)
	}
	for _, key := range []string{"log.audit.events", "log.audit.token_usage"} {
		if !strings.Contains(warnings.String(), `unknown config key "`+key+`"`) {
			t.Errorf("missing key-specific warning for %s: %s", key, warnings.String())
		}
	}
}

func TestComplianceStandardsDefaultOffAndLoadFromPrivacyDropIn(t *testing.T) {
	dir := t.TempDir()
	defaults, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("load compliance defaults: %v", err)
	}
	if defaults.Server.Compliance.Enabled() || len(defaults.Server.Compliance.EnabledStandards()) != 0 {
		t.Fatalf("compliance defaults = %#v, want all standards disabled", defaults.Server.Compliance)
	}
	if err := os.MkdirAll(filepath.Join(dir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	privacy := "server:\n  compliance:\n    gdpr: true\n    pci_dss: true\n"
	if err := os.WriteFile(filepath.Join(dir, "server.d", "privacy.yml"), []byte(privacy), 0o600); err != nil {
		t.Fatal(err)
	}
	configured, err := Load(dir, dir)
	if err != nil {
		t.Fatalf("load compliance privacy drop-in: %v", err)
	}
	if !configured.Server.Compliance.Enabled() || !configured.Server.Compliance.GDPR || !configured.Server.Compliance.PCIDSS || configured.Server.Compliance.HIPAA {
		t.Fatalf("loaded compliance standards = %#v", configured.Server.Compliance)
	}
	if got := configured.Server.Compliance.EnabledStandards(); !reflect.DeepEqual(got, []string{"gdpr", "pci_dss"}) {
		t.Fatalf("enabled standards = %#v", got)
	}
}
