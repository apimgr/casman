package logging

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casman/src/config"
)

func TestManagerRoutesSanitizedRecordsAndAppliesFormats(t *testing.T) {
	dir := t.TempDir()
	cfg := loggingTestConfig(dir)
	manager, err := New(cfg)
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})

	for _, record := range []string{
		"[INFO] ready\n",
		"[WARN] delayed\n",
		"[ERROR] database unavailable password=sample-value auth=sample-token\x1b[31m\n",
		"[DEBUG] details\n",
		"time=2026-11-28T12:00:00Z level=DEBUG msg=slog diagnostic\n",
		"[INFO] café 😀\x00\n",
	} {
		if _, err := manager.Write([]byte(record)); err != nil {
			t.Fatalf("write %q: %v", record, err)
		}
	}

	serverLog := readLog(t, dir, "server.log")
	for _, text := range []string{"ready", "delayed", "database unavailable", "details"} {
		if !strings.Contains(serverLog, text) {
			t.Errorf("server.log missing %q: %s", text, serverLog)
		}
	}
	if strings.Contains(serverLog, "\x1b") || strings.Contains(serverLog, "\n\n") {
		t.Errorf("server.log contains control data or blank records: %q", serverLog)
	}
	if strings.Contains(serverLog, "sample-value") || strings.Contains(serverLog, "sample-token") || !strings.Contains(serverLog, "password=xxxxx") {
		t.Errorf("server.log did not redact credential fields: %q", serverLog)
	}
	if !strings.Contains(serverLog, "caf? ??") {
		t.Errorf("server.log did not replace non-ASCII and control characters: %q", serverLog)
	}
	assertPlainLogRecords(t, "server.log", serverLog)
	if !strings.HasPrefix(strings.TrimSpace(serverLog), "{") {
		t.Errorf("JSON server log does not contain JSON records: %q", serverLog)
	}
	errorLog := readLog(t, dir, "error.log")
	if !strings.Contains(errorLog, "database unavailable") || !strings.Contains(errorLog, "delayed") {
		t.Errorf("error.log should contain warning and error records: %q", errorLog)
	}
	if strings.Contains(errorLog, "ready") || strings.Contains(errorLog, "details") {
		t.Errorf("error.log contains non-warning/error records: %q", errorLog)
	}
	assertPlainLogRecords(t, "error.log", errorLog)
	debugLog := readLog(t, dir, "debug.log")
	if !strings.Contains(debugLog, "details") || !strings.Contains(debugLog, "slog diagnostic") || !strings.Contains(debugLog, "\"level\":\"DEBUG\"") {
		t.Errorf("debug.log is missing the JSON debug record: %q", debugLog)
	}
	assertPlainLogRecords(t, "debug.log", debugLog)
	for _, name := range []string{"access.log", "server.log", "error.log", "security.log", "debug.log"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if got := info.Mode().Perm(); got != 0o640 {
			t.Errorf("%s mode = %04o, want 0640", name, got)
		}
	}
}

func TestRemoteSyslogFormatsRFC5424AndRedactsBeforeQueueing(t *testing.T) {
	cfg := config.RemoteSyslogConfig{AppName: "casman", Facility: "user"}
	stamp := time.Date(2026, time.December, 4, 12, 0, 0, 123000000, time.UTC)
	line := formatRFC5424(cfg, remoteSyslogMessage{
		kind: "security", line: `{"password":"sample-secret"}`, level: "error", time: stamp,
	})
	if !strings.HasPrefix(line, "<11>1 2026-12-04T12:00:00.123Z ") || !strings.Contains(line, " casman ") || !strings.Contains(line, " SECURITY [casman stream=\"security\"] ") {
		t.Fatalf("RFC 5424 message = %q", line)
	}

	sink := &remoteSyslogSink{queue: make(chan remoteSyslogMessage, 1), secrets: []string{"configured-secret"}}
	sink.enqueue(remoteSyslogMessage{kind: "server", line: `{"token":"configured-secret","api_key":"sample-secret"}`, level: "info", time: stamp})
	sink.enqueue(remoteSyslogMessage{kind: "server", line: "dropped", level: "info", time: stamp})
	queued := <-sink.queue
	if strings.Contains(queued.line, "configured-secret") || strings.Contains(queued.line, "sample-secret") || !strings.Contains(queued.line, `"token":"xxxxx"`) || !strings.Contains(queued.line, `"api_key":"xxxxx"`) {
		t.Fatalf("queued remote message was not redacted: %q", queued.line)
	}
	if sink.Dropped() != 1 {
		t.Fatalf("remote dropped events = %d, want 1", sink.Dropped())
	}
}

func TestDebugForwardingIsIndependentPerRemoteSink(t *testing.T) {
	cfg := loggingTestConfig(t.TempDir())
	manager, err := New(cfg)
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})

	syslogQueue := make(chan remoteSyslogMessage, 1)
	lokiQueue := make(chan remoteSyslogMessage, 1)
	manager.remoteSyslog = &remoteSyslogSink{config: config.RemoteSyslogConfig{ForwardDebug: true}, queue: syslogQueue}
	manager.remoteLoki = &remoteLokiSink{config: config.RemoteLokiConfig{ForwardDebug: false}, queue: lokiQueue}
	if _, err := manager.Write([]byte("[DEBUG] diagnostic\n")); err != nil {
		t.Fatalf("write debug event: %v", err)
	}
	if got := len(syslogQueue); got != 1 {
		t.Fatalf("syslog debug events = %d, want 1", got)
	}
	if got := len(lokiQueue); got != 0 {
		t.Fatalf("Loki debug events = %d, want 0", got)
	}
	manager.remoteSyslog = nil
	manager.remoteLoki = nil
}

func TestRemoteLokiPushBatchUsesBoundedLabelsAndRedacts(t *testing.T) {
	var requestBody map[string][]struct {
		Stream map[string]string `json:"stream"`
		Values [][2]string       `json:"values"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/loki/api/v1/push" || r.Method != http.MethodPost {
			t.Errorf("Loki request = %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("X-Scope-OrgID"); got != "tenant-a" {
			t.Errorf("tenant header = %q", got)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
			t.Errorf("authorization header = %q", got)
		}
		if err := json.NewDecoder(r.Body).Decode(&requestBody); err != nil {
			t.Errorf("decode Loki request: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	sink := &remoteLokiSink{
		config: config.RemoteLokiConfig{
			PushURL: server.URL + "/loki/api/v1/push", TenantID: "tenant-a",
			Auth:   config.RemoteLokiAuthConfig{Type: "bearer", BearerToken: "test-token"},
			Labels: map[string]string{"service": "casman", "environment": "test"},
		},
		client: &http.Client{Timeout: 5 * time.Second}, queue: make(chan remoteSyslogMessage, 1),
		secrets: []string{"private-value"},
	}
	manager := &Manager{remoteLoki: sink}
	manager.SetRemoteHTTPClient(server.Client())
	stamp := time.Date(2026, time.December, 4, 12, 0, 0, 123000000, time.UTC)
	sink.enqueue(remoteSyslogMessage{kind: "access", line: `{"ip":"private-value","path":"/private"}`, level: "info", time: stamp})
	message := <-sink.queue
	if err := sink.sendBatch([]remoteSyslogMessage{message}); err != nil {
		t.Fatalf("send Loki batch: %v", err)
	}
	if len(requestBody["streams"]) != 1 {
		t.Fatalf("Loki streams = %#v", requestBody["streams"])
	}
	stream := requestBody["streams"][0]
	if len(stream.Stream) != 3 || stream.Stream["service"] != "casman" || stream.Stream["environment"] != "test" || stream.Stream["level"] != "info" {
		t.Errorf("Loki labels = %#v", stream.Stream)
	}
	if len(stream.Values) != 1 || stream.Values[0][0] != fmt.Sprint(stamp.UnixNano()) || strings.Contains(stream.Values[0][1], "private-value") {
		t.Errorf("Loki values = %#v", stream.Values)
	}
}

func TestRemoteLokiWaitsForConfiguredOutboundHTTPClient(t *testing.T) {
	requests := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests <- struct{}{}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	cfg := loggingTestConfig(t.TempDir())
	cfg.Server.Tor = &config.TorConfig{UseNetwork: true}
	cfg.Server.Logs.Remote.Loki = config.RemoteLokiConfig{
		Enabled: true, PushURL: server.URL + "/loki/api/v1/push",
		BatchSize: 1, FlushInterval: "100ms", QueueCapacity: 4,
		Labels: map[string]string{"service": "casman", "environment": "test"},
	}
	sink, err := newRemoteLokiSink(cfg)
	if err != nil {
		t.Fatalf("create Loki sink: %v", err)
	}
	defer sink.Close()
	sink.enqueue(remoteSyslogMessage{kind: "server", line: "startup", level: "info", time: time.Now()})
	select {
	case <-requests:
		t.Fatal("Loki request used a direct HTTP client before the configured outbound client was installed")
	case <-time.After(150 * time.Millisecond):
	}
	sink.setHTTPClient(server.Client())
	select {
	case <-requests:
	case <-time.After(time.Second):
		t.Fatal("Loki sink did not send after the configured outbound client was installed")
	}
}

func TestWriteBannerWritesToStdout(t *testing.T) {
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stdout
	os.Stdout = writeEnd
	t.Cleanup(func() { os.Stdout = original })
	manager := &Manager{}
	if err := manager.WriteBanner([]byte("banner\n")); err != nil {
		t.Fatalf("WriteBanner() error = %v", err)
	}
	if err := writeEnd.Close(); err != nil {
		t.Fatalf("close stdout pipe: %v", err)
	}
	os.Stdout = original
	output, err := io.ReadAll(readEnd)
	if err != nil {
		t.Fatalf("read stdout pipe: %v", err)
	}
	if string(output) != "banner\n" {
		t.Fatalf("stdout banner = %q, want %q", output, "banner\n")
	}
	if err := readEnd.Close(); err != nil {
		t.Errorf("close read pipe: %v", err)
	}
}

func TestManagerAccessFormatsSuppressesHealthAndLogsFailures(t *testing.T) {
	dir := t.TempDir()
	cfg := loggingTestConfig(dir)
	cfg.Server.Logs.Access.Format = "json"
	manager, err := New(cfg)
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	var console bytes.Buffer
	manager.console = &console
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})
	for _, path := range []string{"/server/healthz", "/api/v1/server/healthz", "/api/healthz", "/healthz"} {
		if err := manager.LogAccess(AccessEvent{Method: "GET", Path: path, Status: 200}); err != nil {
			t.Fatalf("log healthy probe %s: %v", path, err)
		}
	}
	if got := readLog(t, dir, "access.log"); got != "" {
		t.Fatalf("successful health probe was logged: %q", got)
	}
	if console.Len() != 0 {
		t.Fatalf("successful health probe reached the console: %q", console.String())
	}
	event := AccessEvent{
		Time:     time.Date(2026, time.November, 28, 12, 0, 0, 0, time.UTC),
		RemoteIP: "192.0.2.3", Method: "GET", Path: "/api/v1/man/grep",
		Query: "section=1&token=sample-secret&bookmarks=%5B%7B%22name%22%3A%22private-page%22%7D%5D", Protocol: "HTTP/1.1", Status: 503,
		Bytes: 17, Latency: 25 * time.Millisecond, UserAgent: "sample-agent",
	}
	if err := manager.LogAccess(event); err != nil {
		t.Fatalf("log failed request: %v", err)
	}
	accessLog := readLog(t, dir, "access.log")
	assertPlainLogRecords(t, "access.log", accessLog)
	var record map[string]any
	if err := json.Unmarshal([]byte(accessLog), &record); err != nil {
		t.Fatalf("decode JSON access record: %v", err)
	}
	if record["ip"] != "192.0.2.3" || record["status"] != float64(503) || record["size"] != float64(17) {
		t.Errorf("access record fields = %#v", record)
	}
	path, _ := record["path"].(string)
	if strings.Contains(path, "sample-secret") || !strings.Contains(path, "token=xxxxx") {
		t.Errorf("access record did not redact query credential: %#v", record)
	}
	if strings.Contains(path, "private-page") {
		t.Errorf("access record exposed browser bookmark data: %#v", record)
	}
	if !strings.Contains(readLog(t, dir, "error.log"), "returned 503") {
		t.Error("failed request was not written to error.log")
	}
	if !strings.Contains(console.String(), "status=503") {
		t.Error("failed request was not written to the console")
	}
	if err := manager.LogAccess(AccessEvent{Method: "GET", Path: "/healthz", Status: 503}); err != nil {
		t.Fatalf("log failed health probe: %v", err)
	}
	if !strings.Contains(readLog(t, dir, "access.log"), `"path":"/healthz"`) {
		t.Error("failed health probe was incorrectly suppressed")
	}
	if !strings.Contains(console.String(), `GET /healthz`) {
		t.Error("failed health probe was suppressed from the console")
	}
	for _, method := range []string{http.MethodHead, http.MethodPost} {
		if err := manager.LogAccess(AccessEvent{Method: method, Path: "/healthz", Status: http.StatusOK}); err != nil {
			t.Fatalf("log non-GET health request %s: %v", method, err)
		}
	}
	if err := manager.LogAccess(AccessEvent{Method: http.MethodGet, Path: "/healthz", Status: http.StatusFound}); err != nil {
		t.Fatalf("log redirected health request: %v", err)
	}
	accessLog = readLog(t, dir, "access.log")
	for _, expected := range []string{`"method":"HEAD"`, `"method":"POST"`, `"status":302`} {
		if !strings.Contains(accessLog, expected) {
			t.Errorf("access log omitted unsuppressed health request %q: %s", expected, accessLog)
		}
	}
}

func TestManagerLogsSecurityEventsInConfiguredFormats(t *testing.T) {
	for _, format := range []string{"fail2ban", "syslog", "cef", "json", "text"} {
		t.Run(format, func(t *testing.T) {
			dir := t.TempDir()
			cfg := loggingTestConfig(dir)
			cfg.Server.Logs.Security.Format = format
			manager, err := New(cfg)
			if err != nil {
				t.Fatalf("create manager: %v", err)
			}
			defer func() {
				if err := manager.Close(); err != nil {
					t.Errorf("close manager: %v", err)
				}
			}()
			if err := manager.LogSecurity(SecurityEvent{
				Time: time.Date(2026, time.November, 28, 12, 0, 0, 0, time.UTC),
				Name: "security.csrf_failure", RemoteIP: "192.0.2.8", Endpoint: "/submit", Reason: "missing_or_mismatched_token",
				Details: map[string]string{"component": "parser\nattack"},
			}); err != nil {
				t.Fatalf("log security event: %v", err)
			}
			line := readLog(t, dir, "security.log")
			assertPlainLogRecords(t, "security.log", line)
			for _, expected := range []string{"security.csrf_failure", "192.0.2.8", "/submit", "missing_or_mismatched_token", "parser attack"} {
				if !strings.Contains(line, expected) {
					t.Errorf("security log missing %q: %s", expected, line)
				}
			}
			if format == "json" {
				var record map[string]any
				if err := json.Unmarshal([]byte(line), &record); err != nil {
					t.Fatalf("invalid JSON security event: %v", err)
				}
			}
		})
	}
}

func TestAccessFormats(t *testing.T) {
	event := AccessEvent{
		Time:     time.Date(2026, time.November, 28, 12, 0, 0, 0, time.UTC),
		RemoteIP: "192.0.2.4", Method: "POST", Path: "/submit", Query: "mode=fast",
		Protocol: "HTTP/1.1", Status: 201, Bytes: 23, Latency: 12 * time.Millisecond,
		UserAgent: "sample-agent", Referer: "https://example.test/form", RequestID: "request-id",
		Host: "example.test", TLSVersion: "0x0304", Country: "US", ASN: "64500",
	}
	for _, test := range []struct {
		name   string
		custom string
		want   []string
	}{
		{name: "apache", want: []string{"192.0.2.4", `"POST /submit?mode=fast HTTP/1.1" 201 23`, `"https://example.test/form"`, `"sample-agent"`}},
		{name: "nginx", want: []string{"192.0.2.4", `"POST /submit?mode=fast HTTP/1.1" 201 23`}},
		{name: "json", want: []string{`"ip":"192.0.2.4"`, `"status":201`, `"size":23`, `"ua":"sample-agent"`}},
		{name: "custom", custom: "{remote_ip} {method} {path}?{query} {status} {latency_ms} {request_id} {fqdn} {tls_version} {country} {asn}", want: []string{"192.0.2.4 POST /submit?mode=fast 201 12 request-id example.test 0x0304 US 64500"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			line, err := formatAccess(filePolicy{format: test.name, custom: test.custom}, event)
			if err != nil {
				t.Fatalf("format access event: %v", err)
			}
			assertPlainLogRecords(t, "formatted access record", line)
			for _, value := range test.want {
				if !strings.Contains(line, value) {
					t.Errorf("access format missing %q: %s", value, line)
				}
			}
		})
	}
}

func TestManagerRotatesOversizedLogAndKeepsConfiguredArchive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.log")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 1<<20)), 0o640); err != nil {
		t.Fatalf("seed oversized log: %v", err)
	}
	cfg := loggingTestConfig(dir)
	cfg.Server.Logs.Server.Rotate = "1MB"
	cfg.Server.Logs.Server.Keep = "1"
	cfg.Server.Logs.Defaults.Compress = true
	manager, err := New(cfg)
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})
	if _, err := manager.Write([]byte("[INFO] after rotation\n")); err != nil {
		t.Fatalf("write after rotation: %v", err)
	}
	entries, err := filepath.Glob(path + ".*.gz")
	if err != nil {
		t.Fatalf("list archives: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("rotated archives = %d, want 1: %v", len(entries), entries)
	}
	if got := readLog(t, dir, "server.log"); !strings.Contains(got, "after rotation") {
		t.Fatalf("new server.log missing latest record: %q", got)
	}
	archive, err := os.ReadFile(entries[0])
	if err != nil {
		t.Fatalf("read archive: %v", err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatalf("open compressed archive: %v", err)
	}
	content, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read compressed archive: %v", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("close compressed archive: %v", err)
	}
	if len(content) != 1<<20 {
		t.Errorf("archive size = %d, want %d", len(content), 1<<20)
	}
}

func TestEffectiveCompressionUsesOnlyTheAuditOverride(t *testing.T) {
	trueValue := true
	falseValue := false
	for _, test := range []struct {
		name     string
		global   bool
		override *bool
		want     bool
	}{
		{name: "unset follows global false", global: false, want: false},
		{name: "unset follows global true", global: true, want: true},
		{name: "audit true overrides global false", global: false, override: &trueValue, want: true},
		{name: "audit false overrides global true", global: true, override: &falseValue, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := effectiveCompression(test.global, test.override); got != test.want {
				t.Fatalf("effectiveCompression(%t, %v) = %t, want %t", test.global, test.override, got, test.want)
			}
		})
	}
}

func TestManagerPrunesExpiredRetentionArchives(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	oldPath := filepath.Join(dir, "server.log."+now.Add(-48*time.Hour).Format("20060102T150405.000000000Z")+".gz")
	newPath := filepath.Join(dir, "server.log."+now.Add(-time.Hour).Format("20060102T150405.000000000Z")+".gz")
	for _, path := range []string{oldPath, newPath} {
		if err := os.WriteFile(path, []byte("archive"), 0o640); err != nil {
			t.Fatalf("create archive %s: %v", path, err)
		}
	}
	if err := os.Chtimes(oldPath, now.Add(-48*time.Hour), now.Add(-48*time.Hour)); err != nil {
		t.Fatalf("age old archive: %v", err)
	}
	if err := os.Chtimes(newPath, now.Add(-time.Hour), now.Add(-time.Hour)); err != nil {
		t.Fatalf("age new archive: %v", err)
	}
	cfg := loggingTestConfig(dir)
	cfg.Server.Logs.Server.Keep = "1d"
	manager, err := New(cfg)
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})
	if _, err := manager.Write([]byte("[INFO] prune archives\n")); err != nil {
		t.Fatalf("write and prune archives: %v", err)
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Errorf("expired archive remains, stat error = %v", err)
	}
	if _, err := os.Stat(newPath); err != nil {
		t.Errorf("unexpired archive was removed: %v", err)
	}
}

func TestManagerCleanupArchivedLogsUsesRetentionAndPreservesActiveFiles(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	oldPath := filepath.Join(dir, "server.log."+now.Add(-8*24*time.Hour).Format("20060102T150405.000000000Z"))
	newPath := filepath.Join(dir, "server.log."+now.Add(-time.Hour).Format("20060102T150405.000000000Z"))
	activePath := filepath.Join(dir, "server.log")
	foreignPath := filepath.Join(dir, "server.log.external")
	for _, path := range []string{oldPath, newPath, activePath, foreignPath} {
		if err := os.WriteFile(path, []byte("archive"), 0o640); err != nil {
			t.Fatalf("create %s: %v", path, err)
		}
	}
	if err := os.Chtimes(oldPath, now.Add(-8*24*time.Hour), now.Add(-8*24*time.Hour)); err != nil {
		t.Fatalf("age old archive: %v", err)
	}
	manager := &Manager{dir: dir, configs: map[string]filePolicy{"server": {enabled: true}}}
	freed, err := manager.CleanupArchivedLogs(7)
	if err != nil || freed != int64(len("archive")) {
		t.Fatalf("cleanup result = (%d, %v), want one archived file", freed, err)
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Errorf("expired archive remains, stat error = %v", err)
	}
	for _, path := range []string{newPath, activePath, foreignPath} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("cleanup removed retained file %s: %v", filepath.Base(path), err)
		}
	}
}

func TestManagerPrunesEveryRetentionPolicy(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	cases := []struct {
		name string
		keep string
		want int
	}{
		{name: "none", keep: "none", want: 0},
		{name: "count-zero", keep: "0", want: 0},
		{name: "count", keep: "2", want: 2},
		{name: "day", keep: "1d", want: 1},
		{name: "weeks", keep: "2w", want: 2},
		{name: "months", keep: "1m", want: 3},
		{name: "forever", keep: "forever", want: 4},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			ages := []time.Duration{400 * 24 * time.Hour, 20 * 24 * time.Hour, 10 * 24 * time.Hour, 2 * time.Hour}
			for _, age := range ages {
				stamp := now.Add(-age)
				path := filepath.Join(dir, "server.log."+stamp.Format("20060102T150405.000000000Z"))
				if err := os.WriteFile(path, []byte("archive"), 0o640); err != nil {
					t.Fatalf("create archive: %v", err)
				}
				if err := os.Chtimes(path, stamp, stamp); err != nil {
					t.Fatalf("set archive age: %v", err)
				}
			}
			sentinel := filepath.Join(dir, "server.log.external")
			if err := os.WriteFile(sentinel, []byte("external rotation"), 0o640); err != nil {
				t.Fatal(err)
			}
			manager := &Manager{dir: dir}
			if err := manager.pruneLocked("server", test.keep); err != nil {
				t.Fatalf("prune %q archives: %v", test.keep, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			archives := 0
			for _, entry := range entries {
				if isManagedArchive("server", entry.Name()) {
					archives++
				}
			}
			if archives != test.want {
				t.Errorf("managed archives retained = %d, want %d", archives, test.want)
			}
			if _, err := os.Stat(sentinel); err != nil {
				t.Errorf("external rotation file was removed: %v", err)
			}
		})
	}
}

func TestManagerReopensFilesAfterExternalRotation(t *testing.T) {
	dir := t.TempDir()
	manager, err := New(loggingTestConfig(dir))
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})
	current := filepath.Join(dir, "server.log")
	rotated := current + ".external"
	if err := os.Rename(current, rotated); err != nil {
		t.Fatalf("rename active file: %v", err)
	}
	if err := os.WriteFile(current, nil, 0o640); err != nil {
		t.Fatalf("create replacement file: %v", err)
	}
	if err := manager.Reopen(); err != nil {
		t.Fatalf("reopen logs: %v", err)
	}
	if _, err := manager.Write([]byte("[INFO] reopened\n")); err != nil {
		t.Fatalf("write after reopen: %v", err)
	}
	if got := readLog(t, dir, "server.log"); !strings.Contains(got, "reopened") {
		t.Fatalf("replacement server.log missing record: %q", got)
	}
	data, err := os.ReadFile(rotated)
	if err != nil {
		t.Fatalf("read external archive: %v", err)
	}
	if strings.Contains(string(data), "reopened") {
		t.Fatalf("new record was written to old inode: %q", data)
	}
}

func TestRotationDueUsesMonthAndMondayBoundaries(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "rotate.log"))
	if err != nil {
		t.Fatalf("create log: %v", err)
	}
	if _, err := file.WriteString("event\n"); err != nil {
		t.Fatalf("write log: %v", err)
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Errorf("close rotated log: %v", err)
		}
	})
	cases := []struct {
		name   string
		policy string
		opened time.Time
		now    time.Time
	}{
		{name: "month", policy: "monthly", opened: time.Date(2026, time.January, 31, 23, 59, 0, 0, time.UTC), now: time.Date(2026, time.February, 1, 0, 1, 0, 0, time.UTC)},
		{name: "monday", policy: "weekly", opened: time.Date(2026, time.January, 4, 23, 59, 0, 0, time.UTC), now: time.Date(2026, time.January, 5, 0, 1, 0, 0, time.UTC)},
		{name: "day", policy: "daily", opened: time.Date(2026, time.January, 4, 23, 59, 0, 0, time.UTC), now: time.Date(2026, time.January, 5, 0, 1, 0, 0, time.UTC)},
		{name: "year", policy: "yearly", opened: time.Date(2025, time.December, 31, 23, 59, 0, 0, time.UTC), now: time.Date(2026, time.January, 1, 0, 1, 0, 0, time.UTC)},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			due, err := rotationDue(file, test.policy, test.opened, test.now)
			if err != nil {
				t.Fatalf("rotationDue: %v", err)
			}
			if !due {
				t.Fatalf("rotationDue(%q) = false across boundary", test.policy)
			}
		})
	}
}

func loggingTestConfig(dir string) *config.Config {
	enabled := true
	return &config.Config{
		Paths: config.PathConfig{LogDir: dir},
		Server: config.ServerConfig{
			Logs: config.LogsConfig{
				Level:    "debug",
				Defaults: config.LogDefaults{Rotate: "never", Keep: "none"},
				Access:   config.LogKindConfig{Format: "apache", Rotate: "never", Keep: "none"},
				Server:   config.LogKindConfig{Format: "json", Rotate: "never", Keep: "none"},
				Error:    config.LogKindConfig{Format: "text", Rotate: "never", Keep: "none"},
				Audit:    config.LogKindConfig{Format: "json", Rotate: "daily", Keep: "none"},
				Security: config.LogKindConfig{Format: "json", Rotate: "never", Keep: "none"},
				DebugLog: config.LogKindConfig{Enabled: &enabled, Format: "json", Rotate: "never", Keep: "none"},
			},
		},
	}
}

func readLog(t *testing.T, dir, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(data)
}

func assertPlainLogRecords(t *testing.T, name, content string) {
	t.Helper()
	if content != "" && !strings.HasSuffix(content, "\n") {
		t.Errorf("%s does not end with a line separator: %q", name, content)
	}
	for index, value := range []byte(content) {
		if value != '\n' && (value < 0x20 || value > 0x7e) {
			t.Errorf("%s contains a non-ASCII or control byte at offset %d: 0x%02x", name, index, value)
			return
		}
	}
	for index, line := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
		if line == "" {
			t.Errorf("%s contains a blank record at line %d", name, index+1)
		}
	}
}
