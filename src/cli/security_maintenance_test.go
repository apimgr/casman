package cli

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casman/src/common/i18n"
	"github.com/casapps/casman/src/config"
	"github.com/casapps/casman/src/secret"
	"github.com/casapps/casman/src/server/securityreport"
)

func TestMaintenanceTimestampUsesLocalizedDisplayFormat(t *testing.T) {
	value := "2026-01-05T14:03:07Z"
	for _, locale := range i18n.Languages() {
		t.Run(locale.Code, func(t *testing.T) {
			formatted := maintenanceTimestamp(value, locale.Code)
			if formatted == value || formatted == "" {
				t.Fatalf("timestamp was not formatted for display: %q", formatted)
			}
			parsed, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				t.Fatal(err)
			}
			if want := i18n.FormatTimeInZone(parsed, locale.Code, time.Local.String()); formatted != want {
				t.Fatalf("timestamp = %q, want local-zone format %q", formatted, want)
			}
		})
	}
	if formatted := maintenanceTimestamp("invalid", "en"); formatted != "—" {
		t.Fatalf("invalid timestamp = %q, want em dash", formatted)
	}
}

func TestSecurityMaintenanceListAndShowNeverPrintEncryptedBody(t *testing.T) {
	if !isRootOperator() {
		t.Skip("maintenance command integration test requires root authorization")
	}
	appCfg, trackingID, body := seedSecurityMaintenanceReport(t)
	for _, action := range [][]string{{"list"}, {"show", trackingID}} {
		output, status := captureSecurityMaintenanceOutput(t, appCfg, action...)
		if status != 0 {
			t.Fatalf("security maintenance %v exit code = %d; output: %s", action, status, output)
		}
		if strings.Contains(output, string(body)) || strings.Contains(output, "encrypted report body") {
			t.Fatalf("security maintenance %v exposed report content: %q", action, output)
		}
		if action[0] == "list" {
			fields := strings.Split(strings.TrimSpace(output), "\t")
			if len(fields) != 6 || fields[0] != trackingID {
				t.Fatalf("list output fields = %#v, want six safe columns for %s", fields, trackingID)
			}
		} else if !strings.Contains(output, "operator comment") || !strings.Contains(output, "2099-12-31") {
			t.Fatalf("show output omitted safe report metadata: %q", output)
		}
	}
}

func TestSecurityMaintenanceAuthorizesBeforeOpeningStorage(t *testing.T) {
	root := t.TempDir()
	databaseDir := filepath.Join(root, "data")
	appCfg := &config.Config{Paths: config.PathConfig{
		ConfigDir: filepath.Join(root, "config"), DatabaseDir: databaseDir,
	}}
	authorized := false
	status := handleMaintenanceSecurityWithAuthorization(
		&CLIConfig{MaintenanceArgs: []string{"list"}, Language: "en"}, appCfg,
		func(configDir, language string) (bool, error) {
			if configDir != appCfg.Paths.ConfigDir || language != "en" {
				t.Fatalf("authorization received config=%q language=%q", configDir, language)
			}
			return authorized, nil
		},
	)
	if status == 0 {
		t.Fatal("unauthorized security maintenance command succeeded")
	}
	if _, err := os.Stat(filepath.Join(databaseDir, "server.db")); !os.IsNotExist(err) {
		t.Fatalf("database opened before authorization; stat error = %v", err)
	}
}

func TestSecurityMaintenanceExportWritesOnlyProtectedCiphertext(t *testing.T) {
	if !isRootOperator() {
		t.Skip("maintenance command integration test requires root authorization")
	}
	appCfg, trackingID, ciphertext := seedSecurityMaintenanceReport(t)
	outputPath := filepath.Join(t.TempDir(), "report.asc")
	output, status := captureSecurityMaintenanceOutput(t, appCfg, "export", trackingID, "--output", outputPath)
	if status != 0 {
		t.Fatalf("security maintenance export exit code = %d; output: %s", status, output)
	}
	got, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(ciphertext) || strings.Contains(string(got), "encrypted report body") {
		t.Fatalf("exported bytes differ from ciphertext or contain plaintext")
	}
	info, err := os.Stat(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("export permissions = %04o, want 0600", info.Mode().Perm())
	}
	audit, err := os.ReadFile(appCfg.AuditLogPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(audit), "security.report_exported") || !strings.Contains(string(audit), trackingID) || strings.Contains(string(audit), "encrypted report body") {
		t.Fatalf("export audit omitted ID/action or exposed content: %s", audit)
	}
}

func seedSecurityMaintenanceReport(t *testing.T) (*config.Config, string, []byte) {
	t.Helper()
	root := t.TempDir()
	appCfg := &config.Config{Paths: config.PathConfig{
		ConfigDir:   filepath.Join(root, "config"),
		DatabaseDir: filepath.Join(root, "data"),
		LogDir:      filepath.Join(root, "log"),
	}}
	if err := os.MkdirAll(appCfg.Paths.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(appCfg.Paths.DatabaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(appCfg.Paths.LogDir, 0o700); err != nil {
		t.Fatal(err)
	}
	trackingID := "sec_0123456789abcdef"
	vault, err := secret.NewVault(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("encrypted report body")
	ciphertext, err := vault.Encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	reports, _, err := openPGPStore(appCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := reports.Save(securityreport.Report{
		TrackingID: trackingID, Severity: "high", Component: "component",
		Body: ciphertext, BodyAlgorithm: "aes-256-gcm",
	}); err != nil {
		_ = reports.Close()
		t.Fatal(err)
	}
	if err := reports.Update(trackingID, "triaged", "operator comment", "2099-12-31", "", "", time.Now().UTC()); err != nil {
		_ = reports.Close()
		t.Fatal(err)
	}
	if err := reports.Close(); err != nil {
		t.Fatal(err)
	}
	return appCfg, trackingID, ciphertext
}

func captureSecurityMaintenanceOutput(t *testing.T, appCfg *config.Config, args ...string) (string, int) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	os.Stdout = writer
	status := handleMaintenanceSecurity(&CLIConfig{MaintenanceArgs: args, Language: "en"}, appCfg)
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = previous
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	return string(output), status
}
