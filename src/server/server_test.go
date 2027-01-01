package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/notify"
	"github.com/apimgr/casman/src/scheduler"
	"github.com/apimgr/casman/src/server/blocklist"
	"github.com/apimgr/casman/src/server/handler"
	serverlogging "github.com/apimgr/casman/src/server/logging"
	"github.com/apimgr/casman/src/server/requestinfo"
	"github.com/apimgr/casman/src/server/securityreport"
	"github.com/apimgr/casman/src/server/store"
	"github.com/apimgr/casman/src/ssl"
	"github.com/apimgr/casman/src/tor"
)

func TestRunContextRejectsUnpreparedRootStartup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root startup guard applies only to privileged processes")
	}
	listener, listenErr := net.Listen("tcp", "127.0.0.1:0")
	if listenErr != nil {
		t.Fatal(listenErr)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close listener: %v", err)
		}
	}()
	server := &Server{cfg: &config.Config{}}
	err := server.RunContext(context.Background(), listener)
	if err == nil || !strings.Contains(err.Error(), "prepared startup plan") {
		t.Fatalf("RunContext error = %v, want an early startup-plan error", err)
	}
}

func TestServerStatusMessagesUseConfiguredLanguage(t *testing.T) {
	for _, test := range []struct {
		key    string
		values map[string]string
		want   string
	}{
		{key: "listening", values: map[string]string{"address": "http://127.0.0.1:8080"}, want: "Escuchando en http://127.0.0.1:8080"},
		{key: "mode", values: map[string]string{"mode": "production"}, want: "Modo: production"},
		{key: "shutdown", want: "Apagando el servidor..."},
		{key: "staged_update", want: "Apagando el servidor para la actualización preparada..."},
		{key: "stopped", want: "Servidor detenido"},
	} {
		if got := serverStatusMessage("es", test.key, test.values); got != test.want {
			t.Errorf("serverStatusMessage(%q) = %q, want %q", test.key, got, test.want)
		}
	}
}

func TestSchedulerFailureNotificationRepeatLimitAndSuccessReset(t *testing.T) {
	server := &Server{}
	start := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	if !server.schedulerFailureNotificationAllowed("token_cleanup", 1, start) {
		t.Fatal("first failure did not allow a notification")
	}
	if server.schedulerFailureNotificationAllowed("token_cleanup", 2, start.Add(23*time.Hour)) {
		t.Fatal("failure within 24 hours allowed a duplicate notification")
	}
	if !server.schedulerFailureNotificationAllowed("token_cleanup", 3, start.Add(24*time.Hour)) {
		t.Fatal("failure at 24 hours did not allow a notification")
	}
	server.resetSchedulerFailureNotification("token_cleanup", nil)
	if !server.schedulerFailureNotificationAllowed("token_cleanup", 1, start.Add(24*time.Hour+time.Minute)) {
		t.Fatal("successful run did not reset failure notification suppression")
	}
}

func TestDatasetSchedulerFailureNotificationStartsOnThirdRun(t *testing.T) {
	server := &Server{}
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	for _, task := range []string{"geoip_update", "blocklist_update", "cve_update"} {
		if server.schedulerFailureNotificationAllowed(task, 1, now) || server.schedulerFailureNotificationAllowed(task, 2, now) {
			t.Errorf("%s allowed a notification before its third consecutive failure", task)
		}
		if !server.schedulerFailureNotificationAllowed(task, 3, now) {
			t.Errorf("%s did not allow a notification on its third consecutive failure", task)
		}
	}
}

func TestSchedulerFailureCountResetsAfterSuccess(t *testing.T) {
	server := &Server{}
	if got := server.nextSchedulerFailureCount("geoip_update"); got != 1 {
		t.Fatalf("first failure count = %d, want 1", got)
	}
	if got := server.nextSchedulerFailureCount("geoip_update"); got != 2 {
		t.Fatalf("second failure count = %d, want 2", got)
	}
	server.resetSchedulerFailureNotification("geoip_update", nil)
	if got := server.nextSchedulerFailureCount("geoip_update"); got != 1 {
		t.Fatalf("failure count after success = %d, want 1", got)
	}
}

func TestDedicatedSchedulerFailuresUseSpecificNotificationPath(t *testing.T) {
	for _, task := range []string{"backup_daily", "ssl_renewal"} {
		if !isDedicatedSchedulerFailure(task) {
			t.Errorf("%s was not classified as a dedicated notification task", task)
		}
		if (&Server{}).schedulerFailureNotificationAllowed(task, 1, time.Now()) {
			t.Errorf("%s allowed a generic scheduler error notification", task)
		}
	}
}

func TestAuditLogFileModeRequiresPreparedSystemGroupDirectory(t *testing.T) {
	directory := t.TempDir()
	cfg := &config.Config{
		Paths:  config.PathConfig{LogDir: directory},
		Server: config.ServerConfig{Logs: config.LogsConfig{Audit: config.LogKindConfig{Group: "auditors"}}},
	}
	if got := auditLogFileModeForDirectory(cfg, os.ModeSetgid|0o750); got != 0o640 {
		t.Fatalf("prepared system audit mode = %04o, want 0640", got)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := auditLogFileMode(cfg); got != 0o600 {
		t.Fatalf("user-mode audit file mode = %04o, want 0600", got)
	}
}

func TestSecurityAuditMetadataPreservesSourceAndTorCircuit(t *testing.T) {
	event := securityAuditEvent(serverlogging.SecurityEvent{
		Name: "security.rate_limit_exceeded", RemoteIP: "tor:42", Endpoint: "/api/v1/items",
		Reason: "rate_limit_exceeded", Details: map[string]string{"limit_type": "read"},
	})
	var details map[string]string
	if err := json.Unmarshal([]byte(event.Details), &details); err != nil {
		t.Fatalf("decode security audit details: %v", err)
	}
	if event.Source != "api" || event.ActorType != "anonymous" || event.ActorIP != "tor:42" || event.Action != "security.rate_limit_exceeded" {
		t.Fatalf("security audit metadata = %#v, want API anonymous event with Tor circuit ID", event)
	}
	if details["reason"] != "rate_limit_exceeded" || details["limit_type"] != "read" || strings.Contains(event.Details, "tor:42") {
		t.Fatalf("security audit details = %q, want safe event metadata only", event.Details)
	}
}

func TestSecurityAuditMetadataClassifiesMCPEndpoints(t *testing.T) {
	for _, endpoint := range []string{"/api/v1/server/mcp", "/api/mcp", "/mcp"} {
		t.Run(endpoint, func(t *testing.T) {
			event := securityAuditEvent(serverlogging.SecurityEvent{
				Name: "security.rate_limit_exceeded", RemoteIP: "192.0.2.10", Endpoint: endpoint,
			})
			if event.Source != "mcp" {
				t.Fatalf("security event source = %q, want mcp", event.Source)
			}
		})
	}
}

func TestAPIAbuseAlertUsesDocumentedAuditEvent(t *testing.T) {
	event := securityAuditEvent(serverlogging.SecurityEvent{
		Name: "security.alert", RemoteIP: "192.0.2.10", Endpoint: "/api/v1/search",
		Reason: "api_abuse", Details: map[string]string{"request_class": "read", "multiplier": "10"},
	})
	var details map[string]string
	if err := json.Unmarshal([]byte(event.Details), &details); err != nil {
		t.Fatalf("decode API abuse audit details: %v", err)
	}
	if event.Action != "security.suspicious_activity" || event.Category != "security" || event.ActorIP != "192.0.2.10" {
		t.Fatalf("API abuse audit metadata = %#v, want documented security activity", event)
	}
	if details["activity_type"] != "api_abuse" || details["request_class"] != "read" || details["reason"] != "api_abuse" {
		t.Fatalf("API abuse audit details = %#v, missing activity metadata", details)
	}
}

func TestDatabaseMaintenanceAuditEventsUseSystemIdentity(t *testing.T) {
	since := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	ended := since.Add(45 * time.Second)
	entered := databaseMaintenanceAuditEvent(true, since, time.Time{}, "database_connection", "")
	exited := databaseMaintenanceAuditEvent(false, since, ended, "database_connection", "self_healing")
	if entered.Action != "server.maintenance_entered" || entered.ActorType != "system" || entered.ActorIP != "" || entered.Source != "" {
		t.Fatalf("maintenance entry audit metadata = %#v", entered)
	}
	if exited.Action != "server.maintenance_exited" || exited.ActorType != "system" || exited.ActorIP != "" || exited.Source != "" {
		t.Fatalf("maintenance exit audit metadata = %#v", exited)
	}
	var details map[string]any
	if err := json.Unmarshal([]byte(exited.Details), &details); err != nil {
		t.Fatalf("decode maintenance exit details: %v", err)
	}
	if details["reason"] != "database_connection" || details["duration_seconds"] != float64(45) || details["recovery_cause"] != "self_healing" {
		t.Fatalf("maintenance exit details = %#v", details)
	}
}

func TestAppResetMatchesSpec(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "SPEC.md"))
	enabled := false
	resetFloor := ""
	if err == nil {
		inSection := false
		inFence := false
		seen := false
		conflict := false
		floorSeen := false
		floorConflict := false
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "```") {
				inFence = !inFence
				continue
			}
			if inFence {
				continue
			}
			if strings.HasPrefix(line, "## ") {
				inSection = line == "## App reset"
				continue
			}
			if !inSection {
				continue
			}
			content := strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
			floor, floorFound := strings.CutPrefix(content, "reset_floor:")
			if floorFound {
				floor = strings.TrimSpace(floor)
				if floorSeen && resetFloor != floor {
					floorConflict = true
				}
				resetFloor = floor
				floorSeen = true
			}
			value, ok := strings.CutPrefix(content, "app_reset:")
			if !ok {
				continue
			}
			value = strings.TrimSpace(value)
			current := config.IsTruthy(value)
			if !current && !config.IsFalsy(value) {
				current = false
			}
			if seen && enabled != current {
				conflict = true
			}
			enabled = current
			seen = true
		}
		if conflict {
			enabled = false
		}
		if floorConflict {
			resetFloor = ""
		}
	} else if !os.IsNotExist(err) {
		t.Fatalf("read SPEC.md: %v", err)
	}
	if config.AppReset != enabled {
		t.Fatalf("AppReset = %v, SPEC.md app_reset = %v", config.AppReset, enabled)
	}
	if config.AppResetFloor != resetFloor {
		t.Fatalf("AppResetFloor = %q, SPEC.md reset_floor = %q", config.AppResetFloor, resetFloor)
	}
}

func TestSpecVersionsMatchCurrentSpecification(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "AI.md"))
	if err != nil {
		t.Fatalf("read AI.md: %v", err)
	}
	titleVersion := ""
	resetCutoff := ""
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "# {PROJECT_NAME} GO API Specification - ") {
			titleVersion = strings.TrimPrefix(line, "# {PROJECT_NAME} GO API Specification - ")
			if index := strings.LastIndex(titleVersion, "."); index >= 0 {
				titleVersion = titleVersion[index+1:]
			}
		}
		if strings.Contains(line, "**reset cutoff** is `") {
			value := strings.SplitN(strings.SplitN(line, "**reset cutoff** is `", 2)[1], "`", 2)[0]
			resetCutoff = value
		}
	}
	if config.SpecVersion != titleVersion {
		t.Fatalf("SpecVersion = %q, AI.md title version = %q", config.SpecVersion, titleVersion)
	}
	if config.AppResetCutoff != resetCutoff {
		t.Fatalf("AppResetCutoff = %q, AI.md reset cutoff = %q", config.AppResetCutoff, resetCutoff)
	}
}

func TestRemoteDatabaseRecoveryUsesCanonicalAuditEvent(t *testing.T) {
	directory := t.TempDir()
	cfg := &config.Config{}
	handlers := handler.New(cfg, "1.0.0", "commit", "date")
	if err := handlers.Init(filepath.Join(directory, "server.db")); err != nil {
		t.Fatalf("initialize handlers: %v", err)
	}
	t.Cleanup(func() { _ = handlers.Close() })
	database := handlers.Database()
	auditPath := filepath.Join(directory, "logs", "audit.log")
	if err := database.SetAuditLog(auditPath); err != nil {
		t.Fatal(err)
	}
	server := &Server{handlers: handlers}
	server.recordRemoteDatabaseRecovery(database)
	content, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), `"event":"db.recovered"`) {
		t.Fatalf("audit log omitted canonical recovery event: %s", content)
	}
}

func TestDatabaseMaintenanceTransitionsReachAuthoritativeAuditLog(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{}
	handlers := handler.New(cfg, "1.0.0", "commit", "date")
	if err := handlers.Init(filepath.Join(dir, "server.db")); err != nil {
		t.Fatalf("initialize handlers: %v", err)
	}
	t.Cleanup(func() { _ = handlers.Close() })
	auditPath := filepath.Join(dir, "logs", "audit.log")
	if err := handlers.Database().SetAuditLog(auditPath); err != nil {
		t.Fatalf("initialize audit log: %v", err)
	}
	server := &Server{cfg: cfg, handlers: handlers}
	degraded := false
	middleware := DatabaseMaintenanceMiddlewareWithTransition(func() bool { return degraded }, func(entered bool, since, ended time.Time) {
		cause := ""
		if !entered {
			cause = "self_healing"
		}
		server.logAudit(databaseMaintenanceAuditEvent(entered, since, ended, "database_connection", cause))
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	serve := func(method string) {
		middleware.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, "/healthz", nil))
	}
	serve(http.MethodGet)
	degraded = true
	serve(http.MethodPost)
	degraded = false
	serve(http.MethodGet)

	content, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 2 {
		t.Fatalf("audit entries = %d, want maintenance entry and exit: %s", len(lines), content)
	}
	for index, want := range []string{"server.maintenance_entered", "server.maintenance_exited"} {
		var entry store.AuditEntry
		if err := json.Unmarshal([]byte(lines[index]), &entry); err != nil {
			t.Fatalf("decode audit entry %d: %v", index, err)
		}
		if entry.Event != want || entry.Actor.Type != "system" || entry.Actor.IP != "" {
			t.Errorf("audit entry %d = %#v, want system event %s without client IP", index, entry, want)
		}
	}
}

func TestSQLiteWriteFailureMaintenanceOverHTTP(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{}
	handlers := handler.New(cfg, "1.0.0", "commit", "date")
	if err := handlers.Init(filepath.Join(dir, "server.db")); err != nil {
		t.Fatalf("initialize handlers: %v", err)
	}
	t.Cleanup(func() { _ = handlers.Close() })
	database := handlers.Database()
	if err := database.UpdateSelfHealingPolicy("2s", 0); err != nil {
		t.Fatalf("configure write recovery: %v", err)
	}
	auditPath := filepath.Join(dir, "logs", "audit.log")
	if err := database.SetAuditLog(auditPath); err != nil {
		t.Fatalf("initialize audit log: %v", err)
	}
	server := &Server{cfg: cfg, handlers: handlers}
	maintenanceReason := ""
	maintenance := DatabaseMaintenanceMiddlewareWithReason(
		database.SchemaDegraded,
		database.MaintenanceReason,
		func(entered bool, since, ended time.Time) {
			cause := ""
			if entered {
				maintenanceReason = database.MaintenanceReason()
			} else {
				cause = "self_healing"
			}
			server.logAudit(databaseMaintenanceAuditEvent(entered, since, ended, maintenanceReason, cause))
		},
	)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.Header().Set("Content-Type", "application/json")
			status := "ok"
			if database.SchemaDegraded() {
				status = "maintenance"
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"status": status, "reason": database.MaintenanceReason()})
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	service := httptest.NewServer(maintenance)
	defer service.Close()

	writeErr := database.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec("PRAGMA query_only=ON"); err != nil {
			return err
		}
		_, err := tx.Exec("CREATE TABLE live_write_failure_probe (value TEXT)")
		if _, resetErr := tx.Exec("PRAGMA query_only=OFF"); resetErr != nil {
			return resetErr
		}
		return err
	})
	if writeErr == nil || database.MaintenanceReason() != "database_write" {
		t.Fatalf("SQLite failure state = (%v, %q)", writeErr, database.MaintenanceReason())
	}
	response, err := http.Post(service.URL+"/write", "text/plain", strings.NewReader("write"))
	if err != nil {
		t.Fatalf("POST during database maintenance: %v", err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	if err := response.Body.Close(); err != nil {
		t.Errorf("close maintenance write response: %v", err)
	}
	if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("X-Maintenance-Reason") != "database_write" || response.Header.Get("Retry-After") == "" {
		t.Fatalf("write maintenance response = %d, headers %#v", response.StatusCode, response.Header)
	}
	response, err = http.Get(service.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET maintenance health: %v", err)
	}
	var health map[string]string
	err = json.NewDecoder(response.Body).Decode(&health)
	if closeErr := response.Body.Close(); closeErr != nil {
		t.Errorf("close maintenance health response: %v", closeErr)
	}
	if err != nil || response.StatusCode != http.StatusOK || health["status"] != "maintenance" || health["reason"] != "database_write" {
		t.Fatalf("maintenance health = status %d, body %#v, error %v", response.StatusCode, health, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !database.SchemaDegraded() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if database.SchemaDegraded() {
		t.Fatal("SQLite write failure did not recover")
	}
	response, err = http.Post(service.URL+"/write", "text/plain", strings.NewReader("write"))
	if err != nil {
		t.Fatalf("POST after database recovery: %v", err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	if err := response.Body.Close(); err != nil {
		t.Errorf("close recovered write response: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("recovered write response = %d", response.StatusCode)
	}
	content, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit transition log: %v", err)
	}
	if !strings.Contains(string(content), `"event":"server.maintenance_entered"`) || !strings.Contains(string(content), `"event":"server.maintenance_exited"`) {
		t.Fatalf("audit log omitted maintenance transition events: %s", content)
	}
}

func TestStartupUpdateNoticeAuditsRequiredServerUpdatedEvent(t *testing.T) {
	dir := t.TempDir()
	updateDir := filepath.Join(dir, "update")
	if err := os.MkdirAll(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(updateDir, "casman.update.notice.json"), []byte(`{"previous_version":"1.0.0","installed_version":"1.1.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Paths: config.PathConfig{DataDir: dir}}
	handlers := handler.New(cfg, "1.1.0", "commit", "date")
	if err := handlers.Init(filepath.Join(dir, "server.db")); err != nil {
		t.Fatalf("initialize handlers: %v", err)
	}
	t.Cleanup(func() { _ = handlers.Close() })
	auditPath := filepath.Join(dir, "logs", "audit.log")
	if err := handlers.Database().SetAuditLog(auditPath); err != nil {
		t.Fatalf("initialize audit log: %v", err)
	}
	smtpClient := &captureNotificationSMTP{}
	server := &Server{
		cfg: cfg, handlers: handlers, version: "1.1.0",
		notifier: notify.New(smtpClient, "casman", func() []string { return []string{"ops@example.test"} }),
	}
	server.dispatchStartupUpdateNotice()
	if _, err := os.Stat(filepath.Join(updateDir, "casman.update.notice.json")); !os.IsNotExist(err) {
		t.Fatalf("completed update notice remains: %v", err)
	}
	if len(smtpClient.messages) != 1 || !strings.Contains(smtpClient.messages[0], "1.0.0") || !strings.Contains(smtpClient.messages[0], "1.1.0") {
		t.Fatalf("update-installed notification = %#v", smtpClient.messages)
	}
	content, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 1 {
		t.Fatalf("audit entries = %d, want one completed-update entry: %s", len(lines), content)
	}
	var entry store.AuditEntry
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatalf("decode update audit event: %v", err)
	}
	if entry.Event != "server.updated" || entry.Actor.Type != "system" || entry.Source != "" || entry.Details["previous_version"] != "1.0.0" || entry.Details["installed_version"] != "1.1.0" {
		t.Fatalf("update audit entry = %#v", entry)
	}
}

func TestWindowsRollbackNoticeIncludesBothVersionsAndFailureStage(t *testing.T) {
	client := &captureNotificationSMTP{}
	notifier := notify.New(client, "casman", func() []string { return []string{"ops@example.test"} })
	notifier.SetLanguageResolver(func() string { return "es" })
	server := &Server{
		cfg:      &config.Config{Paths: config.PathConfig{DataDir: t.TempDir()}, Server: config.ServerConfig{I18N: config.I18NConfig{DefaultLanguage: "es"}}},
		notifier: notifier,
	}
	server.dispatchWindowsRollbackNotice(map[string]string{
		"previous_version": "1.2.3",
		"version":          "1.2.4",
		"failure_stage":    "readiness",
		"reason":           "candidate readiness deadline expired",
	})
	if len(client.messages) != 1 {
		t.Fatalf("Windows rollback notification count = %d, want one", len(client.messages))
	}
	localizedContext := i18n.TranslateFormat("es", "email.update_failed_context", map[string]string{
		"previous_version": "1.2.3",
		"failure_stage":    "readiness",
		"reason":           "candidate readiness deadline expired",
	})
	for _, value := range []string{"1.2.3", "1.2.4", localizedContext} {
		if !strings.Contains(client.messages[0], value) {
			t.Fatalf("Windows rollback notification omitted %q: %s", value, client.messages[0])
		}
	}
}

type captureNotificationSMTP struct {
	messages []string
}

func (c *captureNotificationSMTP) IsAvailable() bool { return true }

func (c *captureNotificationSMTP) Send(_, subject, body string) error {
	c.messages = append(c.messages, subject+"\n"+body)
	return nil
}

func TestSecurityEmailNotificationOnlyForAlertEvents(t *testing.T) {
	client := &captureNotificationSMTP{}
	enabled := map[string]bool{"security_alert": true}
	notifier := notify.NewWithEventPolicy(client, "casman", func() []string {
		return []string{"ops@example.test"}
	}, func(name string) bool { return enabled[name] })
	server := &Server{notifier: notifier}
	for _, event := range []serverlogging.SecurityEvent{
		{Name: "security.rate_limit_exceeded", RemoteIP: "192.0.2.20", Reason: "read_rate_limit"},
		{Name: "security.ip_blocked", RemoteIP: "192.0.2.10", Reason: "request_flood"},
	} {
		if err := server.logSecurityEvent(event); err != nil {
			t.Fatal(err)
		}
	}
	if len(client.messages) != 1 {
		t.Fatalf("security notification count = %d, want one IP block alert", len(client.messages))
	}
	for _, value := range []string{"Abuse Detection", "192.0.2.10", "request_flood"} {
		if !strings.Contains(client.messages[0], value) {
			t.Errorf("security notification omitted %q: %s", value, client.messages[0])
		}
	}
	if err := server.logSecurityEvent(serverlogging.SecurityEvent{Name: "security.ip_blocked", RemoteIP: "192.0.2.11", Reason: "manual"}); err != nil {
		t.Fatal(err)
	}
	if len(client.messages) != 1 {
		t.Fatalf("default-disabled IP block notification count = %d, want one", len(client.messages))
	}
	enabled["ip_blocked"] = true
	if err := server.logSecurityEvent(serverlogging.SecurityEvent{Name: "security.ip_blocked", RemoteIP: "192.0.2.11", Reason: "manual"}); err != nil {
		t.Fatal(err)
	}
	if len(client.messages) != 2 || !strings.Contains(client.messages[1], "security.ip_blocked") {
		t.Fatalf("enabled IP block notification = %#v, want one labeled security.ip_blocked email", client.messages)
	}
}

func TestPrivacySignalAuditEventUsesAnonymousActorAndClientIP(t *testing.T) {
	event := privacySignalAuditEvent("web", "sec-gpc", "203.0.113.8")
	if event.Source != "web" || event.ActorType != "anonymous" || event.ActorID != "" || event.ActorIP != "203.0.113.8" || event.Action != "compliance.gpc_honored" {
		t.Fatalf("privacy signal audit metadata = %#v, want anonymous web event with client IP", event)
	}
}

func TestRequestAuditSourceClassifiesMCPAliases(t *testing.T) {
	for _, path := range []string{"/api/v1/server/mcp", "/api/mcp", "/mcp"} {
		request := httptest.NewRequest(http.MethodPost, path, nil)
		if got := requestAuditSource(request); got != "mcp" {
			t.Errorf("requestAuditSource(%q) = %q, want mcp", path, got)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	if got := requestAuditSource(request); got != "api" {
		t.Fatalf("API request source = %q, want api", got)
	}
}

func TestSecurityAuditConfigurationChangesReachSecurityLog(t *testing.T) {
	logDir := t.TempDir()
	manager, err := serverlogging.New(&config.Config{
		Paths: config.PathConfig{LogDir: logDir},
		Server: config.ServerConfig{Logs: config.LogsConfig{
			Defaults: config.LogDefaults{Rotate: "never", Keep: "none"},
			Access:   config.LogKindConfig{Format: "apache"},
			Server:   config.LogKindConfig{Format: "text"},
			Error:    config.LogKindConfig{Format: "text"},
			Audit:    config.LogKindConfig{Format: "json"},
			Security: config.LogKindConfig{Format: "json"},
		}},
	})
	if err != nil {
		t.Fatalf("create logging manager: %v", err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close logging manager: %v", err)
		}
	})

	s := &Server{handlers: &handler.Handlers{}, logManager: manager}
	s.logAudit(store.AuditEvent{
		Level: "info", Category: "security", Action: "security.ip_allowlisted",
		Source: "config_file", ActorType: "system", TargetType: "ip_network",
		TargetID: "192.0.2.0/24", Details: `{"cidr":"192.0.2.0/24","description":"trusted office"}`,
		Success: true,
	})
	content, err := os.ReadFile(filepath.Join(logDir, "security.log"))
	if err != nil {
		t.Fatalf("read security log: %v", err)
	}
	var record struct {
		Event    string            `json:"event"`
		Endpoint string            `json:"endpoint"`
		Details  map[string]string `json:"details"`
	}
	if err := json.Unmarshal(content, &record); err != nil {
		t.Fatalf("decode security log: %v", err)
	}
	if record.Event != "security.ip_allowlisted" || record.Endpoint != "configuration" || record.Details["cidr"] != "192.0.2.0/24" || record.Details["description"] != "trusted office" {
		t.Fatalf("security log record = %#v, want the configuration audit event", record)
	}
}

func TestConfigReloadAuditContainsKeysButNoValues(t *testing.T) {
	events := configReloadAuditEvents(config.ConfigChange{
		Changed:  []string{"server.port"},
		Rejected: []config.ConfigRejection{{SourceFile: "server.yml", Keys: []string{"server.operator_token"}}},
	})
	if len(events) != 2 {
		t.Fatalf("config reload audit event count = %d, want 2", len(events))
	}
	for _, event := range events {
		if event.Source != "config_file" || event.ActorType != "system" || event.ActorIP != "" {
			t.Errorf("config audit metadata = %#v, want autonomous config_file event", event)
		}
		if strings.Contains(event.Details, "secret-value") || strings.Contains(event.Details, "token-value") {
			t.Errorf("config audit details expose a value: %s", event.Details)
		}
	}
	if events[0].Action != "config.reload_rejected" || events[1].Action != "config.file_changed" {
		t.Errorf("config audit event order = %q, %q; want rejection then changed", events[0].Action, events[1].Action)
	}
}

func TestConfigReloadAuditClassifiesAdminSettingsByChangedKeys(t *testing.T) {
	changed := []string{
		"notify.email.smtp.host",
		"ssl.cert",
		"branding.title",
		"tor.use_network",
	}
	events := configReloadAuditEvents(config.ConfigChange{Changed: changed})
	got := make(map[string]store.AuditEvent, len(events))
	for _, event := range events {
		got[event.Action] = event
		if event.Source != "config_file" || event.ActorType != "system" {
			t.Errorf("event metadata = %#v, want config_file/system", event)
		}
	}
	for action, key := range map[string]string{
		"config.smtp_updated":     changed[0],
		"config.ssl_updated":      changed[1],
		"config.branding_updated": changed[2],
	} {
		event, ok := got[action]
		if !ok {
			t.Errorf("missing %s event", action)
			continue
		}
		var details map[string][]string
		if err := json.Unmarshal([]byte(event.Details), &details); err != nil {
			t.Fatalf("decode %s details: %v", action, err)
		}
		if len(details["changed_keys"]) != 1 || details["changed_keys"][0] != key {
			t.Errorf("%s changed keys = %#v, want %q", action, details["changed_keys"], key)
		}
	}
	if _, ok := got["config.tor_address_regenerated"]; ok {
		t.Error("ordinary Tor configuration change must not claim onion address regeneration")
	}
}

func TestIPConfigReloadAuditRecordsAdditionsAndRemovals(t *testing.T) {
	previous := &config.Config{}
	previous.Server.Security.Allowlist = []config.IPNetworkEntry{{CIDR: "192.0.2.1/32", Description: "old"}}
	previous.Server.Security.IPBlock.Addresses = []config.IPNetworkEntry{{CIDR: "198.51.100.0/24"}}
	current := &config.Config{}
	current.Server.Security.Allowlist = []config.IPNetworkEntry{{CIDR: "192.0.2.2/32", Description: "new"}}
	current.Server.Security.IPBlock.Addresses = []config.IPNetworkEntry{{CIDR: "203.0.113.0/24"}}
	events := configReloadAuditEvents(config.ConfigChange{Previous: previous, Config: current})
	got := make(map[string]store.AuditEvent, len(events))
	for _, event := range events {
		got[event.Action+":"+event.TargetID] = event
		if event.Source != "config_file" || event.ActorType != "system" {
			t.Errorf("IP config audit metadata = %#v", event)
		}
	}
	for _, key := range []string{
		"security.ip_allowlisted:192.0.2.2/32",
		"security.ip_allowlist_removed:192.0.2.1/32",
		"security.ip_blocked:203.0.113.0/24",
		"security.ip_unblocked:198.51.100.0/24",
	} {
		if _, ok := got[key]; !ok {
			t.Errorf("missing IP config audit event %q", key)
		}
	}
}

func TestTorConnectionContextMarksExportDisabledRequests(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer func() { _ = serverConn.Close() }()
	defer func() { _ = clientConn.Close() }()

	ctx := torConnectionContext(context.Background(), serverConn)
	if !requestinfo.IsTorRequest(ctx) {
		t.Fatal("Tor connection context did not mark the request as Tor")
	}
	if got := requestinfo.TorCircuitID(ctx); got != "" {
		t.Fatalf("TorCircuitID without exported ID = %q, want empty", got)
	}
}

func TestSecurityMaintenanceTasksAreRegistered(t *testing.T) {
	s := &Server{cfg: &config.Config{}, scheduler: scheduler.New("UTC")}
	s.registerScheduledTasks()
	for name, schedule := range map[string]string{
		"webhook_delivery":    "@every 1m",
		"cookie_key_rotation": "30 3 * * *",
		"security_cleanup":    "30 3 * * *",
		"keyserver_retry":     "@every 15m",
		"audit_log_rotation":  "@every 1m",
		"backup_daily":        "0 2 * * *",
		"backup_hourly":       "@hourly",
	} {
		task, ok := s.scheduler.GetTask(name)
		if !ok {
			t.Fatalf("scheduled task %q is missing", name)
		}
		wantEnabled := name != "backup_hourly"
		if task.Schedule != schedule || task.Enabled != wantEnabled {
			t.Errorf("task %q = schedule %q enabled %t, want %q enabled=%t", name, task.Schedule, task.Enabled, schedule, wantEnabled)
		}
	}
}

func TestI2PHealthTaskIsRegisteredOnlyWhenI2PIsEnabled(t *testing.T) {
	disabled := &Server{cfg: &config.Config{Paths: config.PathConfig{ConfigDir: t.TempDir()}, Server: config.ServerConfig{I2P: &config.I2PConfig{Enabled: false}}}, scheduler: scheduler.New("UTC")}
	disabled.initI2P()
	if _, ok := disabled.scheduler.GetTask("i2p_health"); ok {
		t.Fatal("i2p_health registered while I2P is disabled")
	}

	enabled := &Server{cfg: &config.Config{Paths: config.PathConfig{ConfigDir: t.TempDir()}, Server: config.ServerConfig{I2P: &config.I2PConfig{Enabled: true}}}, scheduler: scheduler.New("UTC")}
	enabled.initI2P()
	task, ok := enabled.scheduler.GetTask("i2p_health")
	if !ok {
		t.Fatal("i2p_health was not registered while I2P is enabled")
	}
	if task.Schedule != "@every 10m" || !task.Enabled {
		t.Fatalf("i2p_health task = schedule %q, enabled %t; want @every 10m and enabled", task.Schedule, task.Enabled)
	}
}

func TestTorEnabledControlsServiceAvailabilityAndStartup(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "tor")
	if err := os.WriteFile(binary, []byte("unused test executable"), 0o600); err != nil {
		t.Fatal(err)
	}
	service := tor.New(tor.Config{Binary: binary})
	server := &Server{tor: service}
	if !service.Available() {
		t.Fatal("test Tor executable was not detected")
	}
	if server.torAvailable() {
		t.Fatal("Tor reported available while tor.enabled is false")
	}
	server.startTorBackendLocked()
	if service.Status() != "disabled" {
		t.Fatalf("Tor status after disabled startup = %q, want disabled", service.Status())
	}
	server.torEnabled.Store(true)
	if !server.torAvailable() {
		t.Fatal("Tor remained unavailable after tor.enabled became true")
	}
}

func TestTorHealthTaskIsRegisteredOnlyWhenTorIsAvailable(t *testing.T) {
	missing := &Server{cfg: &config.Config{Paths: config.PathConfig{ConfigDir: t.TempDir()}, Server: config.ServerConfig{Tor: &config.TorConfig{Binary: filepath.Join(t.TempDir(), "missing-tor")}}}, scheduler: scheduler.New("UTC")}
	missing.initTor()
	if _, ok := missing.scheduler.GetTask("tor_health"); ok {
		t.Fatal("tor_health registered without a Tor binary")
	}

	binary := filepath.Join(t.TempDir(), "tor")
	if err := os.WriteFile(binary, []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
	available := &Server{cfg: &config.Config{Paths: config.PathConfig{ConfigDir: t.TempDir()}, Server: config.ServerConfig{Tor: &config.TorConfig{Enabled: true, Binary: binary}}}, scheduler: scheduler.New("UTC")}
	available.initTor()
	task, ok := available.scheduler.GetTask("tor_health")
	if !ok {
		t.Fatal("tor_health was not registered when Tor is available")
	}
	if task.Schedule != "@every 10m" || !task.Enabled {
		t.Fatalf("tor_health task = schedule %q, enabled %t; want @every 10m and enabled", task.Schedule, task.Enabled)
	}
}

func TestScheduledCookieSigningKeyRotationWritesAuditEvent(t *testing.T) {
	directory := t.TempDir()
	handlers := handler.New(&config.Config{}, "1.0.0", "commit", "date")
	if err := handlers.Init(filepath.Join(directory, "server.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handlers.Close() })
	database := handlers.Database()
	reports, _, err := securityreport.OpenOnDatabase(database)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reports.Close() }()
	if err := database.SetAuditLog(filepath.Join(directory, "logs", "audit.log")); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := database.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE app_secrets SET updated_at=? WHERE name='cookie_signing_key'`, now.Add(-91*24*time.Hour).Format(time.RFC3339Nano))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	server := &Server{handlers: handlers, securityDB: reports}
	if err := server.rotateCookieSigningKey(context.Background()); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(filepath.Join(directory, "logs", "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), `"event":"security.cookie_signing_key_rotated"`) || !strings.Contains(string(content), `"type":"scheduler"`) || !strings.Contains(string(content), `"reason":"scheduled 90-day rotation"`) {
		t.Fatalf("scheduled rotation audit event is incomplete: %s", content)
	}
}

func TestScheduledWebhookDeliveryRecoversAfterDatabaseRestart(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "server.db")
	db, err := store.New(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	initialDB := db
	defer func() { _ = initialDB.Close() }()
	target := notify.WebhookTarget{Role: "admin", Transport: "generic", URL: "https://hooks.example/private", Secret: "signing-secret"}
	event := notify.WebhookEvent{
		Role: "admin", Event: "backup.failed", Subject: "Backup failed", Body: "Safe summary",
		Severity: "critical", Timestamp: time.Now().UTC(), ProjectName: config.ProjectName,
	}
	entries, err := notify.BuildWebhookOutboxEntries(event, []notify.WebhookTarget{target})
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.QueueWebhookOutboxBatch(context.Background(), entries); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	firstAttempts := 0
	firstClient := serverWebhookHTTPClient(func(*http.Request) (*http.Response, error) {
		firstAttempts++
		return nil, errors.New("temporary delivery failure")
	})
	runScheduledWebhookDelivery(t, db, target, firstClient)
	if firstAttempts != 1 {
		t.Fatalf("initial scheduled delivery attempts = %d, want 1", firstAttempts)
	}
	if count, err := db.WebhookOutboxCount(context.Background()); err != nil || count != 1 {
		t.Fatalf("outbox count after scheduled failure = %d, %v", count, err)
	}
	if err := db.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE webhook_outbox SET next_attempt=?`, time.Now().Add(-time.Second).Unix())
		return err
	}); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = store.New(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	secondAttempts := 0
	secondClient := serverWebhookHTTPClient(func(request *http.Request) (*http.Response, error) {
		secondAttempts++
		if request.Header.Get("X-Webhook-ID") != entries[0].ID {
			t.Errorf("recovered delivery ID = %q, want %q", request.Header.Get("X-Webhook-ID"), entries[0].ID)
		}
		return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
	})
	runScheduledWebhookDelivery(t, db, target, secondClient)
	if secondAttempts != 1 {
		t.Fatalf("recovered scheduled delivery attempts = %d, want 1", secondAttempts)
	}
	if count, err := db.WebhookOutboxCount(context.Background()); err != nil || count != 0 {
		t.Fatalf("outbox count after recovered scheduled delivery = %d, %v", count, err)
	}
}

type serverWebhookHTTPClient func(*http.Request) (*http.Response, error)

func (client serverWebhookHTTPClient) Do(request *http.Request) (*http.Response, error) {
	return client(request)
}

type scheduledWebhookTaskObserver struct {
	finished chan error
}

func (observer scheduledWebhookTaskObserver) TaskStarted(string) {}

func (observer scheduledWebhookTaskObserver) TaskFinished(name string, _ time.Duration, err error) {
	if name == "webhook_delivery" {
		observer.finished <- err
	}
}

func runScheduledWebhookDelivery(t *testing.T, db *store.DB, target notify.WebhookTarget, client notify.WebhookHTTPClient) {
	t.Helper()
	finished := make(chan error, 1)
	worker := notify.NewWebhookOutboxWorkerWithClient(db, config.ProjectName, func(string) []notify.WebhookTarget {
		return []notify.WebhookTarget{target}
	}, nil, client)
	server := &Server{cfg: &config.Config{}, scheduler: scheduler.New("UTC"), webhookWorker: worker}
	server.scheduler.SetObserver(scheduledWebhookTaskObserver{finished: finished})
	server.registerScheduledTasks()
	server.scheduler.Start()
	defer server.scheduler.Stop()
	if err := server.scheduler.RunNow("webhook_delivery"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-finished:
		if err != nil {
			t.Fatalf("scheduled webhook task failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("scheduled webhook task did not finish")
	}
}

func TestParsePort(t *testing.T) {
	cases := map[string]int{
		"":      0,
		"80":    80,
		"8443":  8443,
		"0":     0,
		"abc":   0,
		"12a3":  0,
		"65535": 65535,
	}
	for in, want := range cases {
		if got := parsePort(in); got != want {
			t.Errorf("parsePort(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestListenHostNormalizesBracketedIPv6(t *testing.T) {
	tests := map[string]string{
		"[::]":          "::",
		"::":            "::",
		"[2001:db8::1]": "2001:db8::1",
		"127.0.0.1":     "127.0.0.1",
	}
	for input, want := range tests {
		if got := listenHost(input); got != want {
			t.Errorf("listenHost(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestListenTCPWithIPv6FallbackOnlyWidensWildcard(t *testing.T) {
	var addresses []string
	listener, err := listenTCPWithIPv6Fallback("[::]:8080", func(network, address string) (net.Listener, error) {
		addresses = append(addresses, address)
		if address == "[::]:8080" {
			return nil, errors.New("socket: address family not supported by protocol")
		}
		return net.Listen("tcp", "127.0.0.1:0")
	})
	if err != nil {
		t.Fatalf("listen fallback: %v", err)
	}
	_ = listener.Close()
	if got := strings.Join(addresses, ","); got != "[::]:8080,0.0.0.0:8080" {
		t.Fatalf("listen attempts = %q", got)
	}

	addresses = nil
	_, err = listenTCPWithIPv6Fallback("0.0.0.0:8080", func(network, address string) (net.Listener, error) {
		addresses = append(addresses, address)
		return nil, errors.New("address family not supported")
	})
	if err == nil {
		t.Fatal("explicit IPv4 listen unexpectedly succeeded")
	}
	if len(addresses) != 1 || addresses[0] != "0.0.0.0:8080" {
		t.Fatalf("explicit IPv4 listen attempts = %v", addresses)
	}
}

func TestBlocklistRuntimeConfigExcludesTrustedProxyRanges(t *testing.T) {
	proxies := NewTrustedProxyManager(config.TrustedProxiesConfig{Additional: []string{"198.51.100.0/24"}}, "[::]")
	if err := proxies.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	runtime := blocklistRuntimeConfig(&config.Config{}, proxies, nil)
	entries, err := blocklist.Parse([]byte("198.51.100.7\n203.0.113.9\n"), blocklist.SourceIP, blocklist.FormatPlain, runtime.Trusted)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries.IPs) != 1 || entries.IPs[0].String() != "203.0.113.9/32" {
		t.Fatalf("blocklist entries = %v, want only 203.0.113.9/32", entries.IPs)
	}

	torConfig := &config.Config{}
	torConfig.Server.Tor = &config.TorConfig{UseNetwork: true}
	client := &http.Client{}
	if got := blocklistRuntimeConfig(torConfig, proxies, client).HTTPClient; got != client {
		t.Fatal("Tor-enabled blocklists did not receive the Tor-only HTTP client")
	}
	torConfig.Server.Tor.UseNetwork = false
	if got := blocklistRuntimeConfig(torConfig, proxies, client).HTTPClient; got != nil {
		t.Fatal("direct blocklists unexpectedly received the Tor-only HTTP client")
	}
}

func TestNormalizeListenerPorts(t *testing.T) {
	tests := []struct {
		name       string
		port       string
		sslEnabled bool
		challenge  string
		source     string
		wantHTTP   string
		wantHTTPS  string
		wantSSL    bool
		wantACME   string
	}{
		{name: "dual", port: "80,443", wantHTTP: "80", wantHTTPS: "443", wantSSL: true},
		{name: "colon dual", port: "80:443", wantHTTP: "80", wantHTTPS: "443", wantSSL: true},
		{name: "HTTPS only zero", port: "0:8443", challenge: string(ssl.HTTP01), wantHTTPS: "8443", wantSSL: true, wantACME: string(ssl.TLSALPN01)},
		{name: "HTTPS only falsey word", port: "none:8443", challenge: string(ssl.HTTP01), wantHTTPS: "8443", wantSSL: true, wantACME: string(ssl.TLSALPN01)},
		{name: "single TLS override", port: "8443", sslEnabled: true, wantHTTPS: "8443", wantSSL: true},
		{name: "single TLS override replaces HTTP challenge", port: "8443", sslEnabled: true, challenge: string(ssl.HTTP01), source: "server.yml", wantHTTPS: "8443", wantSSL: true, wantACME: string(ssl.TLSALPN01)},
		{name: "single 443 enables TLS-ALPN", port: "443", wantHTTPS: "443", wantSSL: true, wantACME: string(ssl.TLSALPN01)},
		{name: "HTTPS-only replaces explicit HTTP challenge", port: "443", challenge: string(ssl.HTTP01), source: "server.yml", wantHTTPS: "443", wantSSL: true, wantACME: string(ssl.TLSALPN01)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Server.Port = test.port
			cfg.Server.SSL.Enabled = test.sslEnabled
			cfg.Server.SSL.LetsEncrypt.Challenge = test.challenge
			if test.source != "" {
				cfg.Sources = map[string]string{"ssl.letsencrypt.challenge": test.source}
			}
			normalizeListenerPorts(cfg)
			if cfg.Server.HTTPRedirectPort != test.wantHTTP || cfg.Server.HTTPSPort != test.wantHTTPS || cfg.Server.SSL.Enabled != test.wantSSL {
				t.Fatalf("normalized ports = (%q, %q), SSL %t", cfg.Server.HTTPRedirectPort, cfg.Server.HTTPSPort, cfg.Server.SSL.Enabled)
			}
			if cfg.Server.SSL.LetsEncrypt.Challenge != test.wantACME {
				t.Fatalf("challenge = %q, want %q", cfg.Server.SSL.LetsEncrypt.Challenge, test.wantACME)
			}
		})
	}
}

func TestLoopbackHostForBind(t *testing.T) {
	for _, test := range []struct {
		address string
		want    string
	}{
		{address: "192.0.2.10", want: "127.0.0.1"},
		{address: "2001:db8::10", want: "::1"},
		{address: "0.0.0.0"},
		{address: "[::]"},
		{address: "127.0.0.1"},
		{address: "::1"},
	} {
		if got := loopbackHostForBind(test.address); got != test.want {
			t.Errorf("loopbackHostForBind(%q) = %q, want %q", test.address, got, test.want)
		}
	}
}

func TestInternalHealthPort(t *testing.T) {
	for _, test := range []struct {
		port string
		want string
	}{
		{port: "8090", want: "8090"},
		{port: "80,443", want: "80"},
		{port: "none:8443", want: "8443"},
		{port: "invalid"},
	} {
		if got := internalHealthPort(test.port); got != test.want {
			t.Errorf("internalHealthPort(%q) = %q, want %q", test.port, got, test.want)
		}
	}
}

func TestHealthcheckSelfAcceptsHealthyAndMaintenanceResponses(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/man/api/v1/server/healthz" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(status)
		})}
		go func() { _ = server.Serve(listener) }()
		app := &Server{cfg: &config.Config{Server: config.ServerConfig{Port: port, BaseURL: "/man", APIVersion: "v1", Address: "127.0.0.1"}}}
		if err := app.healthcheckSelf(context.Background()); err != nil {
			t.Errorf("healthcheckSelf() for status %d: %v", status, err)
		}
		_ = server.Close()
	}
}

func TestHealthcheckSelfRejectsUnexpectedResponse(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()
	app := &Server{cfg: &config.Config{Server: config.ServerConfig{Port: port, APIVersion: "v1", Address: "127.0.0.1"}}}
	if err := app.healthcheckSelf(context.Background()); err == nil {
		t.Fatal("healthcheckSelf() accepted an unexpected status")
	}
}

func TestHealthcheckSelfUsesHTTPSListenerWhenEnabled(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/healthz" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		t.Fatal(err)
	}
	app := &Server{cfg: &config.Config{Server: config.ServerConfig{
		Port: port, HTTPSPort: port, APIVersion: "v1", Address: "127.0.0.1",
		SSL: config.SSLConfig{Enabled: true},
	}}}
	if err := app.healthcheckSelf(context.Background()); err != nil {
		t.Fatalf("healthcheckSelf() over HTTPS: %v", err)
	}
}

func TestInternalRoutesOnly(t *testing.T) {
	called := ""
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	})
	internal := internalRoutesOnly(handler, "/man", "v1")
	for _, path := range []string{"/man/server/healthz", "/man/api/v1/server/healthz", "/man/server/tor/status"} {
		called = ""
		response := httptest.NewRecorder()
		internal.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusNoContent || called != path {
			t.Errorf("internal request %q returned %d and reached %q", path, response.Code, called)
		}
	}
	called = ""
	response := httptest.NewRecorder()
	internal.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/man/server/about", nil))
	if response.Code != http.StatusNotFound || called != "" {
		t.Fatalf("non-internal path returned %d and reached %q", response.Code, called)
	}
}

func TestTorAvailable_NoTorService(t *testing.T) {
	s := &Server{}
	if s.TorAvailable() {
		t.Error("TorAvailable should be false when tor is nil")
	}
}

func TestTorRunning_NoTorService(t *testing.T) {
	s := &Server{}
	if s.TorRunning() {
		t.Error("TorRunning should be false when tor is nil")
	}
}

func TestTorOnionAddress_NoTorService(t *testing.T) {
	s := &Server{}
	if s.TorOnionAddress() != "" {
		t.Error("TorOnionAddress should be empty when tor is nil")
	}
}

func TestOutboundHTTPClient_NoTor(t *testing.T) {
	s := &Server{}
	c := s.OutboundHTTPClient(5 * time.Second)
	if c == nil {
		t.Fatal("OutboundHTTPClient returned nil")
	}
	if c.Timeout != 5*time.Second {
		t.Errorf("Timeout = %v, want 5s", c.Timeout)
	}
	var requests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	response, err := c.Get(upstream.URL)
	if err != nil {
		t.Fatalf("direct outbound request: %v", err)
	}
	_ = response.Body.Close()
	if got := requests.Load(); got != 1 {
		t.Fatalf("direct outbound request count = %d, want 1", got)
	}
}

func TestOutboundHTTPClient_TorConfiguredButNotRunning(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Tor = &config.TorConfig{UseNetwork: true}
	s := &Server{cfg: cfg}
	c := s.OutboundHTTPClient(0)
	if c == nil {
		t.Fatal("OutboundHTTPClient returned nil")
	}
	var requests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	defer upstream.Close()
	if _, err := c.Get(upstream.URL); err == nil {
		t.Fatal("outbound request succeeded without the required Tor SOCKS listener")
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("outbound request reached clearnet upstream %d times", got)
	}
}

func TestOutboundTorHTTPClientForcesTorWithoutConfig(t *testing.T) {
	s := &Server{cfg: &config.Config{}}
	var requests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	defer upstream.Close()
	if _, err := s.OutboundTorHTTPClient(time.Second).Get(upstream.URL); err == nil {
		t.Fatal("Tor-only outbound request succeeded without a Tor SOCKS listener")
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("Tor-only outbound request reached direct upstream %d times", got)
	}
}

func TestSSLDNSProvider_NoVault(t *testing.T) {
	s := &Server{}
	if got := s.sslDNSProvider(); got != "" {
		t.Errorf("sslDNSProvider = %q, want empty", got)
	}
}

func TestGetRandomPort(t *testing.T) {
	s := &Server{}
	port := s.getRandomPort()
	number := parsePort(port)
	if number < 64000 || number > 64999 {
		t.Fatalf("getRandomPort returned %q, want a port in 64000-64999", port)
	}
	listener, err := net.Listen("tcp", net.JoinHostPort("", port))
	if err != nil {
		t.Fatalf("getRandomPort returned a port that is not available: %v", err)
	}
	_ = listener.Close()
}

func TestGeneratedServerPortOverride(t *testing.T) {
	cfg := &config.Config{RuntimeOverrides: map[string]interface{}{"server.port.generated": true}}
	if !generatedServerPort(cfg) {
		t.Fatal("generatedServerPort() = false, want true for startup-selected default")
	}
	cfg.RuntimeOverrides["server.port.generated"] = false
	if generatedServerPort(cfg) {
		t.Fatal("generatedServerPort() = true, want false for explicit port")
	}
}
