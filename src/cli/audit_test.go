package cli

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/store"
	"gopkg.in/yaml.v3"
)

func TestMaintenanceAuditEventsUseChainedJSONL(t *testing.T) {
	logDir := t.TempDir()
	appCfg := &config.Config{Paths: config.PathConfig{LogDir: logDir}}
	for _, event := range []string{
		"security.installation_secret_rotated",
		"security.encryption_key_rotated",
		"security.private_key_exported",
	} {
		if err := appendPGPAudit(appCfg, event, "operator reason"); err != nil {
			t.Fatalf("append %s audit event: %v", event, err)
		}
	}
	if err := appendSecurityAudit(appCfg, "security.report_exported", map[string]string{"tracking_id": "sec_0123456789abcdef"}); err != nil {
		t.Fatalf("append report audit event: %v", err)
	}
	file, err := os.Open(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	entries := make([]store.AuditEntry, 0, 4)
	lines := make([][]byte, 0, 2)
	for scanner.Scan() {
		line := append([]byte(nil), scanner.Bytes()...)
		var entry store.AuditEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			t.Fatalf("audit line is not JSON: %v", err)
		}
		entries = append(entries, entry)
		lines = append(lines, line)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 {
		t.Fatalf("audit line count = %d, want 4", len(entries))
	}
	wantEvents := []string{"security.installation_secret_rotated", "security.encryption_key_rotated", "security.private_key_exported", "security.report_exported"}
	for index, want := range wantEvents {
		if entries[index].Event != want || entries[index].Source != "cli" || entries[index].Actor.Type != "operator" || entries[index].Actor.IP != "" {
			t.Errorf("audit entry %d = %#v, want event %q with CLI actor and no fabricated IP", index, entries[index], want)
		}
		if index < 3 && entries[index].Details["reason"] != "operator reason" {
			t.Errorf("audit entry %q omitted operator reason: %#v", want, entries[index].Details)
		}
	}
	for index := 1; index < len(entries); index++ {
		digest := sha256.Sum256(lines[index-1])
		if entries[index].Prev != hex.EncodeToString(digest[:]) {
			t.Errorf("audit entry %d prev = %q, want previous line hash", index, entries[index].Prev)
		}
	}
	securityLog, err := os.ReadFile(filepath.Join(logDir, "security.log"))
	if err != nil {
		t.Fatalf("read security log: %v", err)
	}
	for _, event := range wantEvents {
		if !strings.Contains(string(securityLog), event) {
			t.Errorf("security log omitted %q: %s", event, securityLog)
		}
	}
	if strings.Contains(string(securityLog), "local") || !strings.Contains(string(securityLog), "operator reason") || !strings.Contains(string(securityLog), "sec_0123456789abcdef") {
		t.Fatalf("security log contains a fabricated CLI IP or omitted reason/tracking ID: %s", securityLog)
	}
}

func TestPrivateKeyExportMessagesUseAllLocales(t *testing.T) {
	for _, test := range []struct {
		language string
		want     string
	}{
		{language: "en", want: "Private-key export is limited"},
		{language: "es", want: "La exportación de claves privadas"},
		{language: "fr", want: "L’exportation de clé privée"},
		{language: "de", want: "Der Export privater Schlüssel"},
		{language: "it", want: "L’esportazione delle chiavi private"},
		{language: "ar", want: "يقتصر تصدير المفتاح الخاص"},
	} {
		if got := pgpPrivateExportText(test.language, "rate_limited", nil); !strings.Contains(got, test.want) {
			t.Errorf("private-key export message for %s = %q, want %q", test.language, got, test.want)
		}
	}
	if got := pgpPrivateExportText("es", "write_failed", map[string]string{"error": "permission denied"}); !strings.Contains(got, "permission denied") || strings.Contains(got, "{error}") {
		t.Fatalf("Spanish private-key export error did not render cause: %q", got)
	}
}

func TestPGPKeyGenerationMessagesUseAllLocales(t *testing.T) {
	for _, test := range []struct {
		language string
		want     string
	}{
		{language: "en", want: "Generated project PGP key"},
		{language: "es", want: "Clave PGP del proyecto generada"},
		{language: "fr", want: "Clé PGP du projet générée"},
		{language: "de", want: "PGP-Projektschlüssel erzeugt"},
		{language: "it", want: "Chiave PGP del progetto generata"},
		{language: "ar", want: "تم إنشاء مفتاح PGP للمشروع"},
	} {
		got := pgpMaintenanceText(test.language, "generated", map[string]string{
			"fingerprint": "0123456789ABCDEF", "public_key": "PUBLIC KEY",
		})
		if !strings.Contains(got, test.want) || !strings.Contains(got, "0123456789ABCDEF") || !strings.Contains(got, "PUBLIC KEY") {
			t.Errorf("PGP generation message for %s = %q", test.language, got)
		}
	}
	got := pgpMaintenanceText("es", "generation_failed", map[string]string{"error": "permission denied"})
	if !strings.Contains(got, "permission denied") || strings.Contains(got, "{error}") {
		t.Fatalf("Spanish PGP generation error did not render cause: %q", got)
	}
}

func TestMaintenanceConfirmationUsesLocalizedPhrase(t *testing.T) {
	phrase := maintenanceConfirmationPhrase("IMPORT PGP KEY", "es")
	if phrase != "IMPORTAR CLAVE PGP" {
		t.Fatalf("Spanish confirmation phrase = %q", phrase)
	}
	input, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(writer, phrase); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	originalStdin := os.Stdin
	os.Stdin = input
	defer func() {
		os.Stdin = originalStdin
		_ = input.Close()
	}()
	output := captureCLIStderr(t, func() {
		if !confirmMaintenanceOperation("IMPORT PGP KEY", true, t.TempDir(), "es") {
			t.Fatal("localized confirmation phrase was rejected")
		}
	})
	if !strings.Contains(output, phrase) || strings.Contains(output, "Type ") {
		t.Fatalf("confirmation prompt did not use Spanish: %q", output)
	}
}

func TestSchedulerEnabledUpdatePreservesOtherMaintenanceConfig(t *testing.T) {
	configDir := t.TempDir()
	areaDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(areaDir, "maintenance.yml")
	input := []byte("server:\n  scheduler:\n    timezone: UTC\n    tasks:\n      backup_hourly:\n        enabled: false\n        schedule: '@hourly'\n")
	if err := os.WriteFile(path, input, 0o600); err != nil {
		t.Fatal(err)
	}
	old, err := setSchedulerTaskEnabled(configDir, "backup_hourly", true)
	if err != nil {
		t.Fatalf("enable backup_hourly: %v", err)
	}
	if old {
		t.Fatal("old backup_hourly state = true, want false")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatalf("decode maintenance config: %v", err)
	}
	server := root["server"].(map[string]any)
	scheduler := server["scheduler"].(map[string]any)
	tasks := scheduler["tasks"].(map[string]any)
	task := tasks["backup_hourly"].(map[string]any)
	if task["enabled"] != true || task["schedule"] != "@hourly" || scheduler["timezone"] != "UTC" {
		t.Fatalf("maintenance config changed unexpectedly: %#v", root)
	}
}

func TestSchedulerAuditEventUsesCLIActorAndStateTransition(t *testing.T) {
	logDir := t.TempDir()
	appCfg := &config.Config{Paths: config.PathConfig{LogDir: logDir}}
	details, err := json.Marshal(map[string]any{"task_name": "backup_hourly", "source": "cli", "old_enabled": false, "new_enabled": true})
	if err != nil {
		t.Fatal(err)
	}
	if err := appendMaintenanceAudit(appCfg, store.AuditEvent{Level: "info", Category: "system", Action: "scheduler.task_enabled", Source: "cli", ActorType: "operator", Details: string(details), Success: true}); err != nil {
		t.Fatalf("append scheduler audit: %v", err)
	}
	file, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var entry store.AuditEntry
	if err := json.Unmarshal(file, &entry); err != nil {
		t.Fatalf("decode scheduler audit: %v", err)
	}
	if entry.Event != "scheduler.task_enabled" || entry.Source != "cli" || entry.Actor.Type != "operator" || entry.Details["old_enabled"] != false || entry.Details["new_enabled"] != true {
		t.Fatalf("scheduler audit entry = %#v", entry)
	}
}

func TestSchedulerTaskDisableCommandWritesAuditEvent(t *testing.T) {
	if !isRootOperator() {
		t.Skip("maintenance command test requires the test container's root operator")
	}
	configDir, logDir := t.TempDir(), t.TempDir()
	maintenanceDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(maintenanceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(maintenanceDir, "maintenance.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  scheduler:\n    tasks:\n      backup_hourly:\n        enabled: true\n        schedule: '@hourly'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	appConfig := &config.Config{Paths: config.PathConfig{ConfigDir: configDir, LogDir: logDir}}
	cliConfig := &CLIConfig{Language: "es", MaintenanceArgs: []string{"disable", "backup_hourly"}}
	output := captureCLIStdout(t, func() {
		if code := handleMaintenanceScheduler(cliConfig, appConfig); code != 0 {
			t.Fatalf("disable scheduler task returned status %d", code)
		}
	})
	if !strings.Contains(output, "Tarea del programador backup_hourly deshabilitada") {
		t.Fatalf("scheduler output did not use Spanish: %q", output)
	}
	data, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read scheduler audit log: %v", err)
	}
	var entry store.AuditEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		t.Fatalf("decode scheduler audit entry: %v", err)
	}
	if entry.Event != "scheduler.task_disabled" || entry.Source != "cli" || entry.Actor.Type != "operator" || entry.Details["old_enabled"] != true || entry.Details["new_enabled"] != false {
		t.Fatalf("scheduler disable audit entry = %#v", entry)
	}
}
