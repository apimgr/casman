package cli

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/config"
)

func TestParseFlagsMaintenanceEmailDryRun(t *testing.T) {
	cfg, action := ParseFlags("casman", []string{"--maintenance", "email", "test", "--dry-run"})
	if action != actionMaintenance {
		t.Fatalf("ParseFlags action = %v, want maintenance", action)
	}
	if cfg.MaintenanceCmd != "email" || len(cfg.MaintenanceArgs) != 2 || cfg.MaintenanceArgs[0] != "test" || cfg.MaintenanceArgs[1] != "--dry-run" {
		t.Fatalf("maintenance email arguments = %+v", cfg)
	}
}

func TestParseEmailTestArgs(t *testing.T) {
	cases := []struct {
		name        string
		args        []string
		wantTo      string
		wantDryRun  bool
		wantFailure bool
	}{
		{name: "send with recipient", args: []string{"test", "--to", "ops@example.test"}, wantTo: "ops@example.test"},
		{name: "dry run", args: []string{"test", "--dry-run"}, wantDryRun: true},
		{name: "both options", args: []string{"test", "--dry-run", "--to", "ops@example.test"}, wantTo: "ops@example.test", wantDryRun: true},
		{name: "missing command", args: nil, wantFailure: true},
		{name: "missing recipient", args: []string{"test", "--to"}, wantFailure: true},
		{name: "unknown option", args: []string{"test", "--unknown"}, wantFailure: true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			gotTo, gotDryRun, err := parseEmailTestArgs(test.args, "en")
			if (err != nil) != test.wantFailure {
				t.Fatalf("parseEmailTestArgs() error = %v, wantFailure %v", err, test.wantFailure)
			}
			if err == nil && (gotTo != test.wantTo || gotDryRun != test.wantDryRun) {
				t.Fatalf("parseEmailTestArgs() = (%q, %t), want (%q, %t)", gotTo, gotDryRun, test.wantTo, test.wantDryRun)
			}
		})
	}
}

func TestParseEmailTestArgsUsesSelectedLanguage(t *testing.T) {
	_, _, err := parseEmailTestArgs([]string{"test", "--to"}, "es")
	if err == nil || !strings.Contains(err.Error(), "requiere una dirección") {
		t.Fatalf("Spanish --to validation = %v", err)
	}
}

func TestPreviewEmailTemplatesValidatesAllDefaults(t *testing.T) {
	appCfg := &config.Config{Paths: config.PathConfig{ConfigDir: t.TempDir()}, Build: config.BuildInfo{Version: "1.2.3"}}
	output, errorsOutput, code := captureEmailPreview(t, appCfg, "en")
	if code != 0 {
		t.Fatalf("previewEmailTemplates exit code = %d: %s", code, errorsOutput)
	}
	for _, name := range []string{"backup_failed", "maintenance_recovered", "test"} {
		if !strings.Contains(output, "Template: "+name) {
			t.Errorf("preview omitted template %q", name)
		}
	}
}

func TestPreviewEmailTemplatesUsesCLISelectedLanguage(t *testing.T) {
	appCfg := &config.Config{Paths: config.PathConfig{ConfigDir: t.TempDir()}, Build: config.BuildInfo{Version: "1.2.3"}}
	output, errorsOutput, code := captureEmailPreview(t, appCfg, "es")
	if code != 0 {
		t.Fatalf("Spanish preview exit code = %d: %s", code, errorsOutput)
	}
	if !strings.Contains(output, "Plantilla: backup_failed") {
		t.Fatalf("preview did not use the CLI-selected language: %s", output)
	}
}

func TestPreviewEmailTemplatesReportsEveryInvalidOverride(t *testing.T) {
	configDir := t.TempDir()
	overrideDir := filepath.Join(configDir, "template", "email")
	if err := os.MkdirAll(overrideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"backup_complete", "maintenance_recovered"} {
		content := "Subject: {invalid}\n---\nbody\n"
		if err := os.WriteFile(filepath.Join(overrideDir, name+".txt"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	appCfg := &config.Config{Paths: config.PathConfig{ConfigDir: configDir}}
	output, errorsOutput, code := captureEmailPreview(t, appCfg, "en")
	if code != 65 {
		t.Fatalf("previewEmailTemplates exit code = %d, want 65; stderr=%s", code, errorsOutput)
	}
	if strings.Count(errorsOutput, "unknown variable: {invalid}") != 2 {
		t.Fatalf("preview did not report both template errors: %s", errorsOutput)
	}
	if !strings.Contains(output, "Template: backup_failed") {
		t.Fatalf("preview stopped instead of continuing through templates: %s", output)
	}
}

func captureEmailPreview(t *testing.T, appCfg *config.Config, language string) (string, string, int) {
	t.Helper()
	oldStdout, oldStderr := os.Stdout, os.Stderr
	stdoutRead, stdoutWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderrRead, stderrWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = stdoutWrite, stderrWrite
	code := previewEmailTemplates(appCfg, language)
	_ = stdoutWrite.Close()
	_ = stderrWrite.Close()
	os.Stdout, os.Stderr = oldStdout, oldStderr
	output, err := io.ReadAll(stdoutRead)
	if err != nil {
		t.Fatal(err)
	}
	errorOutput, err := io.ReadAll(stderrRead)
	if err != nil {
		t.Fatal(err)
	}
	_ = stdoutRead.Close()
	_ = stderrRead.Close()
	return string(output), string(errorOutput), code
}
