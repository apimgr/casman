// Package logging applies the server's file-backed application log policy.
package logging

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casman/src/config"
)

var (
	ansiCodes           = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
	credentialToken     = regexp.MustCompile(`(?i)\b(?:adm|mtr|own)_[a-z0-9_-]{16,}\b`)
	credentialField     = regexp.MustCompile(`(?i)(\b(?:authorization|cookie|token|secret|password|credential|private|api[_-]?key|apikey|auth|session|code|key|bookmarks?)\b\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^,\s;&]+)`)
	credentialJSONField = regexp.MustCompile(`(?i)(["']?(?:authorization|cookie|token|secret|password|credential|private|api[_-]?key|apikey|auth|session|code|key|bookmarks?)["']?\s*:\s*)("[^"]*"|'[^']*'|[^,\s;&}]+)`)
	urlUserInfo         = regexp.MustCompile(`(?i)(://[^/\s:@]+:)[^@\s]+@`)
)

// Manager routes standard application log records to their configured files.
type Manager struct {
	mu               sync.Mutex
	dir              string
	level            string
	configs          map[string]filePolicy
	files            map[string]*os.File
	opened           map[string]time.Time
	pruned           map[string]time.Time
	previous         io.Writer
	console          io.Writer
	previousFlags    int
	previousPrefix   string
	closed           bool
	remoteSyslog     *remoteSyslogSink
	remoteLoki       *remoteLokiSink
	remoteHTTPClient *http.Client
}

type filePolicy struct {
	format   string
	custom   string
	rotate   string
	keep     string
	compress bool
	enabled  bool
}

func effectiveCompression(global bool, override *bool) bool {
	if override != nil {
		return *override
	}
	return global
}

// AccessEvent contains the request fields allowed in access logs.
type AccessEvent struct {
	Time       time.Time
	RemoteIP   string
	Method     string
	Path       string
	Query      string
	Protocol   string
	Status     int
	Bytes      int
	Latency    time.Duration
	UserAgent  string
	Referer    string
	RequestID  string
	Host       string
	TLSVersion string
	Country    string
	ASN        string
}

// SecurityEvent contains the limited request data allowed in security logs.
type SecurityEvent struct {
	Time     time.Time
	Name     string
	RemoteIP string
	Endpoint string
	Reason   string
	Details  map[string]string
}

// New installs the application file logger and returns its lifecycle manager.
func New(cfg *config.Config) (*Manager, error) {
	m := &Manager{previous: log.Writer(), console: os.Stderr, previousFlags: log.Flags(), previousPrefix: log.Prefix(), files: make(map[string]*os.File), opened: make(map[string]time.Time)}
	if err := m.Apply(cfg); err != nil {
		return nil, err
	}
	log.SetOutput(m)
	log.SetFlags(0)
	log.SetPrefix("")
	return m, nil
}

// Apply atomically replaces the active log policy and file handles.
func (m *Manager) Apply(cfg *config.Config) error {
	if m == nil || cfg == nil {
		return fmt.Errorf("logging configuration is required")
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return fmt.Errorf("logging manager is closed")
	}
	dir := cfg.Paths.LogDir
	if dir == "" {
		m.mu.Unlock()
		return fmt.Errorf("log directory is empty")
	}
	remoteSyslog, err := newRemoteSyslogSink(cfg)
	if err != nil {
		m.mu.Unlock()
		return fmt.Errorf("configure remote syslog: %w", err)
	}
	remoteLoki, err := newRemoteLokiSink(cfg)
	if err != nil {
		m.mu.Unlock()
		remoteSyslog.Close()
		return fmt.Errorf("configure remote Loki: %w", err)
	}
	if m.remoteHTTPClient != nil {
		remoteLoki.setHTTPClient(m.remoteHTTPClient)
	}
	policies := map[string]filePolicy{
		"access":   {format: cfg.Server.Logs.Access.Format, custom: cfg.Server.Logs.Defaults.Custom, rotate: choose(cfg.Server.Logs.Access.Rotate, cfg.Server.Logs.Defaults.Rotate), keep: choose(cfg.Server.Logs.Access.Keep, cfg.Server.Logs.Defaults.Keep), compress: cfg.Server.Logs.Defaults.Compress, enabled: true},
		"server":   {format: cfg.Server.Logs.Server.Format, rotate: choose(cfg.Server.Logs.Server.Rotate, cfg.Server.Logs.Defaults.Rotate), keep: choose(cfg.Server.Logs.Server.Keep, cfg.Server.Logs.Defaults.Keep), compress: cfg.Server.Logs.Defaults.Compress, enabled: true},
		"error":    {format: cfg.Server.Logs.Error.Format, rotate: choose(cfg.Server.Logs.Error.Rotate, cfg.Server.Logs.Defaults.Rotate), keep: choose(cfg.Server.Logs.Error.Keep, cfg.Server.Logs.Defaults.Keep), compress: cfg.Server.Logs.Defaults.Compress, enabled: true},
		"security": {format: cfg.Server.Logs.Security.Format, rotate: choose(cfg.Server.Logs.Security.Rotate, cfg.Server.Logs.Defaults.Rotate), keep: choose(cfg.Server.Logs.Security.Keep, cfg.Server.Logs.Defaults.Keep), compress: cfg.Server.Logs.Defaults.Compress, enabled: true},
		"debug":    {format: cfg.Server.Logs.DebugLog.Format, rotate: choose(cfg.Server.Logs.DebugLog.Rotate, cfg.Server.Logs.Defaults.Rotate), keep: choose(cfg.Server.Logs.DebugLog.Keep, cfg.Server.Logs.Defaults.Keep), compress: cfg.Server.Logs.Defaults.Compress, enabled: cfg.Server.Logs.DebugLog.Enabled != nil && *cfg.Server.Logs.DebugLog.Enabled},
		"audit":    {format: cfg.Server.Logs.Audit.Format, rotate: choose(cfg.Server.Logs.Audit.Rotate, cfg.Server.Logs.Defaults.Rotate), keep: choose(cfg.Server.Logs.Audit.Keep, cfg.Server.Logs.Defaults.Keep), compress: effectiveCompression(cfg.Server.Logs.Defaults.Compress, cfg.Server.Logs.Audit.Compress), enabled: false},
	}
	opened := make(map[string]*os.File)
	started := make(map[string]time.Time)
	for kind, policy := range policies {
		if !policy.enabled {
			continue
		}
		path := filepath.Join(dir, kind+".log")
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			closeFiles(opened)
			m.mu.Unlock()
			remoteSyslog.Close()
			remoteLoki.Close()
			return fmt.Errorf("open %s log: %w", kind, err)
		}
		if err := f.Chmod(0o640); err != nil {
			_ = f.Close()
			closeFiles(opened)
			m.mu.Unlock()
			remoteSyslog.Close()
			remoteLoki.Close()
			return fmt.Errorf("set %s log permissions: %w", kind, err)
		}
		opened[kind] = f
		started[kind] = time.Now()
	}
	closeFiles(m.files)
	previousRemote := m.remoteSyslog
	previousLoki := m.remoteLoki
	m.dir, m.level, m.configs, m.files, m.opened = dir, cfg.Server.Logs.Level, policies, opened, started
	m.remoteSyslog = remoteSyslog
	m.remoteLoki = remoteLoki
	m.pruned = make(map[string]time.Time, len(policies))
	m.mu.Unlock()
	previousRemote.Close()
	previousLoki.Close()
	return nil
}

// SetRemoteHTTPClient configures the client used by app-owned remote log sinks.
func (m *Manager) SetRemoteHTTPClient(client *http.Client) {
	if m == nil || client == nil {
		return
	}
	m.mu.Lock()
	m.remoteHTTPClient = client
	if m.remoteLoki != nil {
		m.remoteLoki.setHTTPClient(client)
	}
	m.mu.Unlock()
}

// LogAccess records one HTTP request, suppressing successful health checks.
func (m *Manager) LogAccess(event AccessEvent) error {
	if event.Time.IsZero() {
		event.Time = time.Now()
	}
	if event.Status >= http.StatusOK && event.Status < http.StatusMultipleChoices && event.Method == http.MethodGet && isHealthPath(event.Path) {
		return nil
	}
	event.RemoteIP = sanitizeLine(event.RemoteIP)
	event.Method = sanitizeLine(event.Method)
	event.Path = sanitizeLine(event.Path)
	event.Query = sanitizeLine(event.Query)
	event.Protocol = sanitizeLine(event.Protocol)
	event.UserAgent = sanitizeLine(event.UserAgent)
	event.Referer = sanitizeLine(event.Referer)
	event.RequestID = sanitizeLine(event.RequestID)
	event.Host = sanitizeLine(event.Host)
	event.TLSVersion = sanitizeLine(event.TLSVersion)
	event.Country = sanitizeLine(event.Country)
	event.ASN = sanitizeLine(event.ASN)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return os.ErrClosed
	}
	policy := m.configs["access"]
	line, err := formatAccess(policy, event)
	if err != nil {
		return err
	}
	if err := m.writeRawLocked("access", line); err != nil {
		return err
	}
	level := "info"
	if event.Status >= http.StatusInternalServerError {
		level = "error"
	} else if event.Status >= http.StatusBadRequest {
		level = "warn"
	}
	if m.console != nil && allowed(m.level, level) {
		if _, err := fmt.Fprintln(m.console, accessConsoleLine(event)); err != nil {
			return err
		}
	}
	if event.Status >= http.StatusBadRequest {
		message := fmt.Sprintf("HTTP request %s %s returned %d", event.Method, event.Path, event.Status)
		if err := m.writeLocked("error", message); err != nil {
			return err
		}
	}
	return nil
}

// LogSecurity writes a sanitized security event using the configured format.
func (m *Manager) LogSecurity(event SecurityEvent) error {
	if event.Time.IsZero() {
		event.Time = time.Now()
	}
	event.Name = sanitizeLine(event.Name)
	event.RemoteIP = sanitizeLine(event.RemoteIP)
	event.Endpoint = sanitizeLine(event.Endpoint)
	event.Reason = sanitizeLine(event.Reason)
	details := make(map[string]string, len(event.Details))
	for key, value := range event.Details {
		details[sanitizeLine(key)] = sanitizeLine(value)
	}
	event.Details = details
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return os.ErrClosed
	}
	line, err := formatSecurity(m.configs["security"], event)
	if err != nil {
		return err
	}
	return m.writeRawLocked("security", line)
}

func formatSecurity(policy filePolicy, event SecurityEvent) (string, error) {
	stamp := event.Time.UTC().Format(time.RFC3339Nano)
	switch policy.format {
	case "json":
		encoded, err := json.Marshal(struct {
			Time     string            `json:"time"`
			Event    string            `json:"event"`
			IP       string            `json:"ip"`
			Endpoint string            `json:"endpoint"`
			Reason   string            `json:"reason"`
			Details  map[string]string `json:"details,omitempty"`
		}{stamp, event.Name, event.RemoteIP, event.Endpoint, event.Reason, event.Details})
		if err != nil {
			return "", err
		}
		return string(encoded) + "\n", nil
	case "syslog":
		return fmt.Sprintf("<134>1 %s - casman security - - [event=\"%s\" ip=\"%s\" endpoint=\"%s\" reason=\"%s\" details=\"%s\"]\n", stamp, syslogEscape(event.Name), syslogEscape(event.RemoteIP), syslogEscape(event.Endpoint), syslogEscape(event.Reason), syslogEscape(securityDetails(event.Details))), nil
	case "cef":
		return fmt.Sprintf("CEF:0|casman|casman|1|%s|%s|5|src=%s request=%s reason=%s details=%s\n", cefEscape(event.Name), cefEscape(event.Name), cefEscape(event.RemoteIP), cefEscape(event.Endpoint), cefEscape(event.Reason), cefEscape(securityDetails(event.Details))), nil
	case "text":
		return fmt.Sprintf("%s [security] %s from %s endpoint=%s reason=%s details=%s\n", stamp, event.Name, event.RemoteIP, event.Endpoint, event.Reason, securityDetails(event.Details)), nil
	case "fail2ban", "":
		return fmt.Sprintf("%s [security] %s from %s endpoint=%s reason=%s details=%s\n", event.Time.Format(time.RFC3339), event.Name, event.RemoteIP, event.Endpoint, event.Reason, securityDetails(event.Details)), nil
	default:
		return "", fmt.Errorf("unsupported security log format %q", policy.format)
	}
}

func securityDetails(details map[string]string) string {
	keys := make([]string, 0, len(details))
	for key := range details {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+details[key])
	}
	return strings.Join(parts, " ")
}

func syslogEscape(value string) string {
	return strings.NewReplacer(`\\`, `\\\\`, `"`, `\\"`, "]", `\\]`).Replace(value)
}

func cefEscape(value string) string {
	return strings.NewReplacer(`\\`, `\\\\`, "|", `\\|`, "=", `\\=`, "\n", `\\n`, "\r", `\\r`).Replace(value)
}

func formatAccess(policy filePolicy, event AccessEvent) (string, error) {
	stamp := event.Time.UTC().Format(time.RFC3339Nano)
	path := event.Path
	if event.Query != "" {
		path += "?" + event.Query
	}
	quotedPath := quoteAccess(path)
	quotedAgent := quoteAccess(event.UserAgent)
	quotedReferer := quoteAccess(event.Referer)
	switch policy.format {
	case "json":
		encoded, err := json.Marshal(struct {
			IP     string `json:"ip"`
			Time   string `json:"time"`
			Method string `json:"method"`
			Path   string `json:"path"`
			Status int    `json:"status"`
			Size   int    `json:"size"`
			UA     string `json:"ua"`
		}{event.RemoteIP, stamp, event.Method, path, event.Status, event.Bytes, event.UserAgent})
		if err != nil {
			return "", err
		}
		return string(encoded) + "\n", nil
	case "nginx":
		return fmt.Sprintf("%s - - [%s] \"%s %s %s\" %d %d\n", event.RemoteIP, event.Time.Format("02/Jan/2006:15:04:05 -0700"), event.Method, quotedPath, event.Protocol, event.Status, event.Bytes), nil
	case "custom":
		if strings.TrimSpace(policy.custom) == "" {
			return "", fmt.Errorf("custom access log format is empty")
		}
		values := map[string]string{
			"{time}": event.Time.Format("15:04:05"), "{date}": event.Time.Format("2006-01-02"),
			"{datetime}": event.Time.Format(time.RFC3339Nano), "{remote_ip}": event.RemoteIP,
			"{method}": event.Method, "{path}": event.Path, "{query}": event.Query,
			"{status}": strconv.Itoa(event.Status), "{bytes}": strconv.Itoa(event.Bytes),
			"{latency}": event.Latency.String(), "{latency_ms}": strconv.FormatInt(event.Latency.Milliseconds(), 10),
			"{user_agent}": event.UserAgent, "{referer}": event.Referer,
			"{request_id}": event.RequestID, "{fqdn}": event.Host, "{protocol}": event.Protocol,
			"{tls_version}": event.TLSVersion, "{country}": event.Country, "{asn}": event.ASN,
		}
		keys := make([]string, 0, len(values))
		for key := range values {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys)*2)
		for _, key := range keys {
			parts = append(parts, key, values[key])
		}
		return sanitizeLine(strings.NewReplacer(parts...).Replace(policy.custom)) + "\n", nil
	default:
		return fmt.Sprintf("%s - - [%s] \"%s %s %s\" %d %d \"%s\" \"%s\"\n", event.RemoteIP, event.Time.Format("02/Jan/2006:15:04:05 -0700"), event.Method, quotedPath, event.Protocol, event.Status, event.Bytes, quotedReferer, quotedAgent), nil
	}
}

func accessConsoleLine(event AccessEvent) string {
	return fmt.Sprintf("HTTP %s %s status=%d bytes=%d latency=%s", event.Method, event.Path, event.Status, event.Bytes, event.Latency.Round(time.Microsecond))
}

func quoteAccess(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	return value
}

func isHealthPath(path string) bool {
	if path == "/healthz" || path == "/server/healthz" || path == "/api/healthz" {
		return true
	}
	return strings.HasPrefix(path, "/api/v") && strings.HasSuffix(path, "/server/healthz")
}

// Write emits one sanitized line to the server log and applicable severity logs.
func (m *Manager) Write(p []byte) (int, error) {
	line := sanitizeLine(strings.TrimSpace(ansiCodes.ReplaceAllString(string(p), "")))
	if line == "" {
		return len(p), nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, os.ErrClosed
	}
	level := recordLevel(line)
	if !allowed(m.level, level) {
		return len(p), nil
	}
	if m.console != nil {
		if _, err := io.WriteString(m.console, line+"\n"); err != nil {
			return 0, err
		}
	}
	if level == "debug" {
		if f := m.files["debug"]; f != nil {
			if err := m.writeLocked("debug", line); err != nil {
				return 0, err
			}
		}
	}
	if err := m.writeLocked("server", line); err != nil {
		return 0, err
	}
	if level == "error" || level == "warn" {
		if m.files["error"] != nil {
			if err := m.writeLocked("error", line); err != nil {
				return 0, err
			}
		}
	}
	return len(p), nil
}

// WriteBanner writes one complete startup banner while holding the same lock
// used by application log records.
func (m *Manager) WriteBanner(banner []byte) error {
	if m == nil {
		_, err := os.Stdout.Write(banner)
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return os.ErrClosed
	}
	_, err := os.Stdout.Write(banner)
	return err
}

func (m *Manager) writeLocked(kind, message string) error {
	f := m.files[kind]
	if f == nil {
		return nil
	}
	policy := m.configs[kind]
	now := time.Now().Format(time.RFC3339Nano)
	var data string
	if policy.format == "json" {
		encoded, err := json.Marshal(map[string]string{"time": now, "level": strings.ToUpper(recordLevel(message)), "msg": message})
		if err != nil {
			return err
		}
		data = string(encoded) + "\n"
	} else {
		data = now + " [" + strings.ToUpper(recordLevel(message)) + "] " + message + "\n"
	}
	return m.writeRawLocked(kind, data)
}

func (m *Manager) writeRawLocked(kind, data string) error {
	f := m.files[kind]
	if f == nil {
		return nil
	}
	policy := m.configs[kind]
	if due, err := rotationDue(f, policy.rotate, m.opened[kind], time.Now()); err != nil {
		return err
	} else if due {
		if err := m.rotateLocked(kind, policy); err != nil {
			return err
		}
		f = m.files[kind]
	}
	_, err := io.WriteString(f, data)
	if err == nil {
		err = m.pruneIfDueLocked(kind, policy, time.Now().UTC())
	}
	if err == nil {
		level := recordLevel(strings.TrimSpace(data))
		switch kind {
		case "error":
			level = "error"
		case "security":
			level = "warning"
		}
		forwardedKind := kind == "access" || kind == "server" || kind == "error" || kind == "security" || kind == "audit"
		if kind == "debug" || level == "debug" {
			forwardedKind = kind == "debug"
		}
		if forwardedKind {
			message := remoteSyslogMessage{kind: kind, line: data, level: level, time: time.Now().UTC()}
			if m.remoteSyslog != nil && (level != "debug" || m.remoteSyslog.config.ForwardDebug) {
				m.remoteSyslog.enqueue(message)
			}
			if m.remoteLoki != nil && (level != "debug" || m.remoteLoki.config.ForwardDebug) {
				m.remoteLoki.enqueue(message)
			}
		}
	}
	return err
}

// LogAuditEntry forwards the authoritative audit record to enabled remote sinks.
func (m *Manager) LogAuditEntry(entry any) {
	if m == nil {
		return
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	message := remoteSyslogMessage{kind: "audit", line: string(data), level: "info", time: time.Now().UTC()}
	if m.remoteSyslog != nil {
		m.remoteSyslog.enqueue(message)
	}
	if m.remoteLoki != nil {
		m.remoteLoki.enqueue(message)
	}
}

// RemoteSyslogDropped reports events dropped because the bounded queue was full.
func (m *Manager) RemoteSyslogDropped() uint64 {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.remoteSyslog.Dropped()
}

// RemoteLokiDropped reports events dropped because the bounded queue was full.
func (m *Manager) RemoteLokiDropped() uint64 {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.remoteLoki.Dropped()
}

// RemoteLokiStatus returns local delivery state without exposing config or events.
func (m *Manager) RemoteLokiStatus() (enabled bool, state string, queueDepth int, lastSuccess *time.Time, failureCode *string) {
	if m == nil {
		return false, "disabled", 0, nil, nil
	}
	m.mu.Lock()
	sink := m.remoteLoki
	m.mu.Unlock()
	if sink == nil {
		return false, "disabled", 0, nil, nil
	}
	state, queueDepth, lastSuccess, failureCode = sink.DeliveryStatus()
	return true, state, queueDepth, lastSuccess, failureCode
}

func rotationDue(f *os.File, policy string, opened, now time.Time) (bool, error) {
	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	for _, part := range strings.Split(strings.ToLower(strings.TrimSpace(policy)), ",") {
		part = strings.TrimSpace(part)
		if part == "never" || part == "" {
			continue
		}
		if size, ok := sizeLimit(part); ok && info.Size() >= size {
			return info.Size() > 0, nil
		}
		date := opened
		switch part {
		case "daily":
			if date.YearDay() != now.YearDay() || date.Year() != now.Year() {
				return info.Size() > 0, nil
			}
		case "weekly":
			if startOfWeek(date.UTC()) != startOfWeek(now.UTC()) {
				return info.Size() > 0, nil
			}
		case "monthly":
			if date.Year() != now.Year() || date.Month() != now.Month() {
				return info.Size() > 0, nil
			}
		case "yearly":
			if date.Year() != now.Year() {
				return info.Size() > 0, nil
			}
		}
	}
	return false, nil
}

func (m *Manager) rotateLocked(kind string, policy filePolicy) error {
	f := m.files[kind]
	if f == nil {
		return nil
	}
	path := filepath.Join(m.dir, kind+".log")
	if err := f.Close(); err != nil {
		return err
	}
	delete(m.files, kind)
	if strings.EqualFold(strings.TrimSpace(policy.keep), "none") || policy.keep == "" {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	} else {
		stamp := time.Now().UTC().Format("20060102T150405.000000000Z")
		archive := path + "." + stamp
		if err := os.Rename(path, archive); err != nil && !os.IsNotExist(err) {
			return err
		}
		if policy.compress && archiveExists(archive) {
			if err := compressArchive(archive); err != nil {
				return err
			}
		}
	}
	next, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	if err := next.Chmod(0o640); err != nil {
		_ = next.Close()
		return err
	}
	m.files[kind] = next
	m.opened[kind] = time.Now()
	if err := m.pruneLocked(kind, policy.keep); err != nil {
		return err
	}
	m.pruned[kind] = time.Now().UTC()
	return nil
}

func (m *Manager) pruneLocked(kind, keep string) error {
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return err
	}
	var names []os.DirEntry
	for _, entry := range entries {
		if !entry.IsDir() && isManagedArchive(kind, entry.Name()) {
			names = append(names, entry)
		}
	}
	if strings.EqualFold(keep, "none") || strings.TrimSpace(keep) == "" {
		for _, entry := range names {
			if err := os.Remove(filepath.Join(m.dir, entry.Name())); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		return nil
	}
	if strings.EqualFold(keep, "forever") {
		return nil
	}
	if count, err := strconv.Atoi(keep); err == nil && count >= 0 {
		for len(names) > count {
			if err := os.Remove(filepath.Join(m.dir, names[0].Name())); err != nil {
				return err
			}
			names = names[1:]
		}
		return nil
	}
	cutoff, ok := retentionCutoff(keep, time.Now().UTC())
	if !ok {
		return nil
	}
	for _, entry := range names {
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.ModTime().Before(cutoff) {
			if err := os.Remove(filepath.Join(m.dir, entry.Name())); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}

func isManagedArchive(kind, name string) bool {
	name = strings.TrimSuffix(name, ".gz")
	if !strings.HasPrefix(name, kind+".log.") {
		return false
	}
	_, err := time.Parse("20060102T150405.000000000Z", strings.TrimPrefix(name, kind+".log."))
	return err == nil
}

func (m *Manager) pruneIfDueLocked(kind string, policy filePolicy, now time.Time) error {
	if previous, ok := m.pruned[kind]; ok && now.Sub(previous) < 24*time.Hour {
		return nil
	}
	if err := m.pruneLocked(kind, policy.keep); err != nil {
		return err
	}
	m.pruned[kind] = now
	return nil
}

// CleanupArchivedLogs removes only managed log archives older than the supplied retention.
func (m *Manager) CleanupArchivedLogs(retentionDays int) (int64, error) {
	if m == nil {
		return 0, nil
	}
	if retentionDays < 1 {
		return 0, fmt.Errorf("log retention must be at least one day")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, fmt.Errorf("logging manager is closed")
	}
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return 0, err
	}
	cutoff := time.Now().UTC().Add(-time.Duration(retentionDays) * 24 * time.Hour)
	var freed int64
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		managed := false
		for kind, policy := range m.configs {
			if policy.enabled && isManagedArchive(kind, entry.Name()) {
				managed = true
				break
			}
		}
		if !managed {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return freed, err
		}
		if !info.ModTime().Before(cutoff) {
			continue
		}
		if err := os.Remove(filepath.Join(m.dir, entry.Name())); err != nil && !os.IsNotExist(err) {
			return freed, err
		}
		freed += info.Size()
	}
	return freed, nil
}

func startOfWeek(value time.Time) time.Time {
	value = value.UTC()
	daysSinceMonday := (int(value.Weekday()) + 6) % 7
	return time.Date(value.Year(), value.Month(), value.Day()-daysSinceMonday, 0, 0, 0, 0, time.UTC)
}

func retentionCutoff(value string, now time.Time) (time.Time, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) < 2 {
		return time.Time{}, false
	}
	count, err := strconv.Atoi(value[:len(value)-1])
	if err != nil || count < 0 {
		return time.Time{}, false
	}
	switch value[len(value)-1] {
	case 'd':
		return now.AddDate(0, 0, -count), true
	case 'w':
		return now.AddDate(0, 0, -7*count), true
	case 'm':
		return now.AddDate(0, -count, 0), true
	default:
		return time.Time{}, false
	}
}

func archiveExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func compressArchive(path string) error {
	source, err := os.Open(path)
	if err != nil {
		return err
	}
	destination, err := os.OpenFile(path+".gz", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		_ = source.Close()
		return err
	}
	writer := gzip.NewWriter(destination)
	_, copyErr := io.Copy(writer, source)
	closeWriterErr := writer.Close()
	closeDestinationErr := destination.Close()
	closeSourceErr := source.Close()
	if copyErr != nil || closeWriterErr != nil || closeDestinationErr != nil || closeSourceErr != nil {
		_ = os.Remove(path + ".gz")
		if copyErr != nil {
			return copyErr
		}
		if closeWriterErr != nil {
			return closeWriterErr
		}
		if closeDestinationErr != nil {
			return closeDestinationErr
		}
		return closeSourceErr
	}
	if err := os.Remove(path); err != nil {
		_ = os.Remove(path + ".gz")
		return err
	}
	return nil
}

// Reopen closes and reopens the configured files, supporting external rotation.
func (m *Manager) Reopen() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return os.ErrClosed
	}
	for kind, policy := range m.configs {
		if !policy.enabled {
			continue
		}
		if f := m.files[kind]; f != nil {
			_ = f.Close()
		}
		f, err := os.OpenFile(filepath.Join(m.dir, kind+".log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			return err
		}
		m.files[kind] = f
		m.opened[kind] = time.Now()
	}
	return nil
}

// Close restores the previous standard logger output and closes managed files.
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	log.SetOutput(m.previous)
	log.SetFlags(m.previousFlags)
	log.SetPrefix(m.previousPrefix)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	var last error
	for _, f := range m.files {
		if err := f.Close(); err != nil {
			last = err
		}
	}
	m.files = nil
	remoteSyslog := m.remoteSyslog
	remoteLoki := m.remoteLoki
	m.remoteSyslog = nil
	m.remoteLoki = nil
	m.mu.Unlock()
	remoteSyslog.Close()
	remoteLoki.Close()
	return last
}

func closeFiles(files map[string]*os.File) {
	for _, f := range files {
		_ = f.Close()
	}
}

func sanitizeLine(value string) string {
	value = credentialToken.ReplaceAllString(value, "xxxxx")
	value = credentialJSONField.ReplaceAllString(value, `${1}"xxxxx"`)
	value = credentialField.ReplaceAllString(value, "${1}xxxxx")
	value = urlUserInfo.ReplaceAllString(value, "${1}xxxxx@")
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r > 0x7e {
			return '?'
		}
		return r
	}, value)
}

func choose(value, fallback string) string {
	if strings.TrimSpace(value) != "" {
		return value
	}
	return fallback
}

func recordLevel(line string) string {
	upper := strings.ToUpper(line)
	for _, marker := range []struct{ text, level string }{
		{"[DEBUG]", "debug"},
		{"DEBUG:", "debug"},
		{"LEVEL=DEBUG", "debug"},
		{`"LEVEL":"DEBUG"`, "debug"},
		{"[ERROR]", "error"},
		{"ERROR:", "error"},
		{"LEVEL=ERROR", "error"},
		{`"LEVEL":"ERROR"`, "error"},
		{"[WARN]", "warn"},
		{"WARNING:", "warn"},
		{"WARN:", "warn"},
		{"LEVEL=WARN", "warn"},
		{`"LEVEL":"WARN"`, "warn"},
	} {
		if strings.Contains(upper, marker.text) {
			return marker.level
		}
	}
	return "info"
}

func allowed(configured, event string) bool {
	rank := map[string]int{"debug": 0, "info": 1, "warn": 2, "error": 3}
	return rank[event] >= rank[configured]
}

func sizeLimit(value string) (int64, bool) {
	value = strings.ToUpper(strings.TrimSpace(value))
	var multiplier int64
	if strings.HasSuffix(value, "GB") {
		multiplier, value = 1<<30, strings.TrimSuffix(value, "GB")
	} else if strings.HasSuffix(value, "MB") {
		multiplier, value = 1<<20, strings.TrimSuffix(value, "MB")
	} else {
		return 0, false
	}
	n, err := strconv.ParseInt(value, 10, 64)
	return n * multiplier, err == nil && n > 0
}
