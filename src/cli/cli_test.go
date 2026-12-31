package cli

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/secret"
	"github.com/apimgr/casman/src/server/store"
	"golang.org/x/term"
)

func TestParseModeFlagSupportsAllModesAndShortcuts(t *testing.T) {
	for input, want := range map[string]string{
		"production": "production", "prod": "production", "development": "development",
		"dev": "development", "devel": "development", "debug": "debug",
	} {
		cfg, action := ParseFlags("casman", []string{"--mode", input})
		if action != actionRun || cfg.Mode != want {
			t.Errorf("--mode %s parsed as mode=%q action=%v, want %q", input, cfg.Mode, action, want)
		}
	}
	if _, action := ParseFlags("casman", []string{"--mode"}); action != actionInvalid {
		t.Errorf("missing --mode value action = %v, want invalid", action)
	}
	if _, action := ParseFlags("casman", []string{"--mode", "testing"}); action != actionInvalid {
		t.Errorf("unknown --mode value action = %v, want invalid", action)
	}
}

func TestMaintenanceModeValidationUsesSelectedLanguage(t *testing.T) {
	for _, test := range []struct {
		name string
		mode string
		want string
	}{
		{name: "missing", want: "Falta el modo"},
		{name: "invalid", mode: "invalid", want: "Modo no válido: invalid"},
	} {
		t.Run(test.name, func(t *testing.T) {
			output := captureCLIStderr(t, func() {
				code := handleMaintenanceMode(&CLIConfig{Language: "es", MaintenanceArg: test.mode}, &config.Config{})
				if code != 2 {
					t.Fatalf("maintenance mode exit = %d, want 2", code)
				}
			})
			if !strings.Contains(output, test.want) || strings.Contains(output, "Missing mode") || strings.Contains(output, "Invalid mode") {
				t.Fatalf("mode validation output did not use Spanish: %q", output)
			}
		})
	}
}

func TestParseFlagErrorsUseSelectedLanguage(t *testing.T) {
	for _, test := range []struct{ language, want string }{
		{"en", "Invalid --port value"},
		{"es", "Valor no válido para --port"},
		{"fr", "Valeur incorrecte pour --port"},
		{"de", "Ungültiger Wert für --port"},
		{"it", "Valore non valido per --port"},
		{"ar", "قيمة --port غير صالحة"},
	} {
		t.Run(test.language, func(t *testing.T) {
			original := os.Stderr
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			os.Stderr = write
			_, action := ParseFlags("casman", []string{"--lang", test.language, "--port", "bad"})
			if err := write.Close(); err != nil {
				t.Fatal(err)
			}
			os.Stderr = original
			output, err := io.ReadAll(read)
			if err != nil {
				t.Fatal(err)
			}
			if err := read.Close(); err != nil {
				t.Fatal(err)
			}
			if action != actionInvalid || !strings.Contains(string(output), test.want) {
				t.Fatalf("ParseFlags() action/output = %v/%q, want invalid action and %q", action, output, test.want)
			}
		})
	}
}

func TestOperatorTokenMatchesConstantTimeComparisonSemantics(t *testing.T) {
	if !operatorTokenMatches("operator-value", "operator-value") {
		t.Fatal("matching operator token was rejected")
	}
	if operatorTokenMatches("wrong-value", "operator-value") || operatorTokenMatches("", "") {
		t.Fatal("invalid or empty operator token was accepted")
	}
}

func TestMaintenanceSetupCreatesOnlyMissingConfigOnEmptyDatabase(t *testing.T) {
	root := t.TempDir()
	paths := config.PathConfig{
		ConfigDir:   filepath.Join(root, "config"),
		DataDir:     filepath.Join(root, "data"),
		DatabaseDir: filepath.Join(root, "data", "db"),
		CacheDir:    filepath.Join(root, "cache"),
		LogDir:      filepath.Join(root, "log"),
		BackupDir:   filepath.Join(root, "backup"),
	}
	message, err := prepareMaintenanceSetup(paths, false, "es")
	if err != nil {
		t.Fatalf("prepareMaintenanceSetup() error = %v", err)
	}
	if !strings.Contains(message, "Se creó la configuración inicial del servidor") || strings.Contains(message, "Created initial server configuration") {
		t.Fatalf("setup message = %q", message)
	}
	info, err := os.Stat(filepath.Join(paths.ConfigDir, "server.yml"))
	if err != nil {
		t.Fatalf("server.yml was not created: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("server.yml mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestMaintenanceSetupProtectsNonemptyDatabase(t *testing.T) {
	root := t.TempDir()
	paths := config.PathConfig{
		ConfigDir:   filepath.Join(root, "config"),
		DataDir:     filepath.Join(root, "data"),
		DatabaseDir: filepath.Join(root, "data", "db"),
		CacheDir:    filepath.Join(root, "cache"),
		LogDir:      filepath.Join(root, "log"),
		BackupDir:   filepath.Join(root, "backup"),
	}
	if err := os.MkdirAll(paths.DatabaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := store.New(filepath.Join(paths.DatabaseDir, "server.db"))
	if err != nil {
		t.Fatalf("store.New() error = %v", err)
	}
	if _, err := db.ExecContext(context.Background(), "INSERT INTO owners (id) VALUES (?)", "existing-owner"); err != nil {
		_ = db.Close()
		t.Fatalf("insert owner: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close database: %v", err)
	}
	if _, err := prepareMaintenanceSetup(paths, false, "es"); err == nil {
		t.Fatal("setup unexpectedly authorized a nonempty database")
	} else if !strings.Contains(err.Error(), "La configuración ya está completa") {
		t.Fatalf("non-root recovery error did not use Spanish: %v", err)
	}
	if _, err := os.Stat(filepath.Join(paths.ConfigDir, "server.yml")); !os.IsNotExist(err) {
		t.Fatalf("setup changed config state: stat error = %v", err)
	}
	message, err := prepareMaintenanceSetup(paths, true, "es")
	if err != nil {
		t.Fatalf("root recovery guidance error = %v", err)
	}
	if !strings.Contains(message, "no realizó cambios") {
		t.Fatalf("root recovery message = %q", message)
	}
}

func TestReconcileRestoredOperatorTokenPreservesOrGenerates(t *testing.T) {
	t.Run("preserve target token", func(t *testing.T) {
		dir := t.TempDir()
		_, targetToken, _, err := secret.LoadOrCreateWithOperator(dir)
		if err != nil {
			t.Fatal(err)
		}
		_, generated, err := reconcileRestoredOperatorToken(dir, targetToken, true)
		if err != nil || generated {
			t.Fatalf("preserve target token = generated %v, err %v", generated, err)
		}
		got, err := secret.ReadOperatorToken(dir)
		if err != nil || got != targetToken {
			t.Fatalf("preserved token = %q, err %v", got, err)
		}
	})

	t.Run("generate and disclose once", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("server:\n  token: \"\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		token, generated, err := reconcileRestoredOperatorToken(dir, "", false)
		if err != nil || !generated || !strings.HasPrefix(token, "adm_") {
			t.Fatalf("missing target token recovery = (%q, %v, %v)", token, generated, err)
		}
		stored, err := secret.ReadOperatorToken(dir)
		if err != nil || stored != token {
			t.Fatalf("generated token was not persisted: err=%v", err)
		}
	})
}

func TestRestoreAuthorizationRequiresServiceIdentityForToken(t *testing.T) {
	tests := []struct {
		name            string
		root            bool
		firstRun        bool
		serviceOperator bool
		validToken      bool
		want            bool
	}{
		{name: "root", root: true, want: true},
		{name: "empty first run", firstRun: true, want: true},
		{name: "service operator with token", serviceOperator: true, validToken: true, want: true},
		{name: "service operator without token", serviceOperator: true, want: false},
		{name: "random operator with token", validToken: true, want: false},
		{name: "random operator without token", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := restoreAuthorized(test.root, test.firstRun, test.serviceOperator, test.validToken)
			if got != test.want {
				t.Fatalf("restoreAuthorized() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestEnsureRestoreOwnershipRunsOnlyForRootRestore(t *testing.T) {
	called := false
	if err := ensureRestoreOwnership(false, func() error {
		called = true
		return nil
	}); err != nil || called {
		t.Fatalf("unprivileged ownership preparation = called %t, err %v", called, err)
	}
	wantErr := os.ErrPermission
	err := ensureRestoreOwnership(true, func() error {
		called = true
		return wantErr
	})
	if !called || err != wantErr {
		t.Fatalf("root ownership preparation = called %t, err %v; want %v", called, err, wantErr)
	}
}

type fakeRestoreServiceManager struct {
	running        bool
	command        string
	detected       bool
	suggestionRead int
}

func (manager *fakeRestoreServiceManager) IsRunning() bool {
	return manager.running
}

func (manager *fakeRestoreServiceManager) SuggestedStartCommand() (string, bool) {
	manager.suggestionRead++
	return manager.command, manager.detected
}

func TestRestoreServiceMustBeStoppedBeforeRestore(t *testing.T) {
	manager := &fakeRestoreServiceManager{running: true}
	var output strings.Builder
	if restoreServiceIsStopped(manager, &output, "en") {
		t.Fatal("restore continued while the service was active")
	}
	if want := restoreMaintenanceText("en", "service_must_be_stopped", nil) + "\n"; output.String() != want {
		t.Fatalf("active service refusal = %q, want %q", output.String(), want)
	}
	if manager.suggestionRead != 0 {
		t.Fatalf("active service queried for a start command %d times", manager.suggestionRead)
	}
}

func TestRestorePrintsOnlyDetectedServiceStartAdvice(t *testing.T) {
	tests := []struct {
		name     string
		command  string
		detected bool
		want     string
		avoid    string
	}{
		{name: "detected manager", command: "systemctl start casman", detected: true, want: "systemctl start casman", avoid: "no service manager"},
		{name: "unsupported manager", command: "must-not-be-printed", want: "No supported service manager", avoid: "must-not-be-printed"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			manager := &fakeRestoreServiceManager{command: test.command, detected: test.detected}
			var output strings.Builder
			printRestoreServiceStartAdvice(manager, &output, "en")
			if !strings.Contains(output.String(), test.want) || strings.Contains(output.String(), test.avoid) {
				t.Fatalf("restore service advice = %q, want %q and not %q", output.String(), test.want, test.avoid)
			}
			if manager.suggestionRead != 1 {
				t.Fatalf("service start command queried %d times, want 1", manager.suggestionRead)
			}
		})
	}
}

func TestParseFlagsImmediateActions(t *testing.T) {
	tests := []struct {
		args []string
		want actionType
	}{
		{[]string{"--help"}, actionHelp},
		{[]string{"-h"}, actionHelp},
		{[]string{"--version"}, actionVersion},
		{[]string{"-v"}, actionVersion},
		{[]string{"--status"}, actionStatus},
		{[]string{"--shell"}, actionShellHelp},
		{[]string{"--shell", "--help"}, actionShellHelp},
		{[]string{"--shell", "completions", "zsh"}, actionShellCompletions},
		{[]string{"--shell", "init", "fish"}, actionShellInit},
		{[]string{"--service"}, actionServiceHelp},
		{[]string{"--service", "--help"}, actionServiceHelp},
		{[]string{"--service", "start"}, actionService},
		{[]string{"--maintenance"}, actionMaintenanceHelp},
		{[]string{"--maintenance", "--help"}, actionMaintenanceHelp},
		{[]string{"--maintenance", "backup", "file.tar.gz"}, actionMaintenance},
		{[]string{"--update"}, actionUpdate},
		{[]string{"--update", "--help"}, actionUpdateHelp},
		{[]string{"--update", "branch", "stable"}, actionUpdate},
		{[]string{"--config", "/config", "--data", "/data", "--cache", "/cache", "--log", "/logs", "--backup", "/backup", "--pid", "/run/app.pid", "--address", "127.0.0.1", "--port", "8090", "--baseurl", "/manuals", "--mode", "development", "--daemon", "--debug"}, actionRun},
		{nil, actionRun},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, "_"), func(t *testing.T) {
			oldArgs := os.Args
			os.Args = append([]string{"casman"}, tt.args...)
			t.Cleanup(func() { os.Args = oldArgs })
			cfg, got := parseFlags("casman")
			if got != tt.want {
				t.Fatalf("parseFlags() action = %v, want %v", got, tt.want)
			}
			if len(tt.args) > 0 && tt.args[0] == "--config" {
				if cfg.ConfigDir != "/config" || cfg.DataDir != "/data" || cfg.CacheDir != "/cache" || cfg.LogDir != "/logs" || cfg.BackupDir != "/backup" || cfg.PIDFile != "/run/app.pid" || cfg.Address != "127.0.0.1" || cfg.Port != "8090" || cfg.Mode != "development" || !cfg.Daemon || !cfg.Debug {
					t.Fatalf("parsed config flags incorrectly: %+v", cfg)
				}
			}
		})
	}
}

func TestServerHelpUsesResolvedLanguage(t *testing.T) {
	t.Setenv("LC_ALL", "fr_CA.UTF-8")
	t.Setenv("LANG", "de_DE.UTF-8")
	cfg, action := ParseFlags("casman", []string{"--lang", "it", "--help"})
	if action != actionHelp || cfg.Language != "it" {
		t.Fatalf("help config/action = (%+v, %v), want Italian help", cfg, action)
	}
	output := captureCLIStdout(t, func() {
		RunAction("casman", cfg, action, BuildMetadata{Version: "1.2.3"})
	})
	if !strings.Contains(output, "Uso:") || strings.Contains(output, "Usage:") {
		t.Fatalf("server help did not use the explicit Italian language: %q", output[:min(len(output), 160)])
	}
	if got := bootstrapOutputLanguage([]string{"--lang=es", "--help"}); got != "es" {
		t.Fatalf("bootstrap language = %q, want explicit Spanish", got)
	}
	if got := bootstrapOutputLanguage([]string{"--help"}); got != "fr" {
		t.Fatalf("environment language = %q, want LC_ALL French", got)
	}
}

func TestServerShellHelpUsesResolvedLanguage(t *testing.T) {
	cfg, action := ParseFlags("casman", []string{"--shell", "--help", "--lang", "es"})
	if action != actionShellHelp || cfg.Language != "es" {
		t.Fatalf("shell help config/action = (%+v, %v), want Spanish shell help", cfg, action)
	}
	output := captureCLIStdout(t, func() {
		RunAction("casman", cfg, action, BuildMetadata{Version: "1.2.3"})
	})
	if !strings.Contains(output, "Integración con la shell") || strings.Contains(output, "Shell integration") {
		t.Fatalf("shell help did not use explicit Spanish language: %q", output)
	}
}

func TestNestedServerHelpUsesResolvedLanguage(t *testing.T) {
	tests := []struct {
		language string
		service  string
		maint    string
		update   string
	}{
		{language: "en", service: "Service Management", maint: "Maintenance Operations", update: "Update Management"},
		{language: "es", service: "Administración del servicio", maint: "Operaciones de mantenimiento", update: "Administración de actualizaciones"},
		{language: "fr", service: "Gestion du service", maint: "Opérations de maintenance", update: "Gestion des mises à jour"},
		{language: "de", service: "Dienstverwaltung", maint: "Wartungsoperationen", update: "Updateverwaltung"},
		{language: "it", service: "Gestione del servizio", maint: "Operazioni di manutenzione", update: "Gestione aggiornamenti"},
		{language: "ar", service: "إدارة الخدمة", maint: "عمليات الصيانة", update: "إدارة التحديثات"},
	}
	for _, tt := range tests {
		t.Run(tt.language, func(t *testing.T) {
			for _, command := range []struct {
				args []string
				want string
			}{
				{args: []string{"--service", "--help"}, want: tt.service},
				{args: []string{"--maintenance", "--help"}, want: tt.maint},
				{args: []string{"--update", "--help"}, want: tt.update},
			} {
				args := append(command.args, "--lang", tt.language)
				cfg, action := ParseFlags("casman", args)
				output := captureCLIStdout(t, func() {
					RunAction("casman", cfg, action, BuildMetadata{Version: "1.2.3"})
				})
				if !strings.Contains(output, command.want) || strings.Contains(output, "{binary}") {
					t.Errorf("help output for %v in %s = %q, want translated heading %q", command.args, tt.language, output, command.want)
				}
			}
		})
	}
}

func TestServerVersionUsesResolvedLanguage(t *testing.T) {
	output := serverVersionInfo("casman", "fr")
	if !strings.Contains(output, "Révision :") || !strings.Contains(output, "Compilation :") {
		t.Fatalf("French version output did not translate labels: %q", output)
	}
	t.Setenv("LC_ALL", "fr_CA.UTF-8")
	cfg, action := ParseFlags("casman", []string{"--version"})
	if action != actionVersion {
		t.Fatalf("version action = %v, want actionVersion", action)
	}
	output = captureCLIStdout(t, func() {
		RunAction("casman", cfg, action, BuildMetadata{Version: "1.2.3"})
	})
	if !strings.Contains(output, "Révision :") {
		t.Fatalf("server version did not use the environment language: %q", output)
	}
}

func TestCLIStatusUsesResolvedLanguage(t *testing.T) {
	statusServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"degraded","version":"1.2.3","mode":"production","uptime":"1h","cluster":{"enabled":true,"node_id":"node-1","nodes":2},"features":{"tor":{"enabled":true,"running":true,"address":"example.onion"}},"checks":{"database":"ok","cache":"degraded","scheduler":"error"}}`)
	}))
	defer statusServer.Close()
	parsedURL, err := url.Parse(statusServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(parsedURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	dataDir := t.TempDir()
	cfg := &CLIConfig{Address: host, Port: port, ConfigDir: configDir, DataDir: dataDir, Language: "es", Color: "no"}
	output := captureCLIStdout(t, func() {
		if code := showStatus(cfg); code != 1 {
			t.Errorf("showStatus() = %d, want degraded status code 1", code)
		}
	})
	for _, want := range []string{
		"Estado del servidor: Degradado",
		"Tiempo activo: 1 hora",
		"Modo: production",
		"Nodo: node-1",
		"Clúster: conectado",
		"Servicio oculto Tor: conectado",
		"Estado de los componentes:",
		"Base de datos: Correcto",
		"Estado de actualización: desconocido",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("localized status output is missing %q: %s", want, output)
		}
	}
}

func TestServerStatusHealthURLUsesBaseURL(t *testing.T) {
	for _, test := range []struct {
		baseURL string
		want    string
	}{
		{baseURL: "/", want: "http://127.0.0.1:64580/healthz"},
		{baseURL: "/manuals", want: "http://127.0.0.1:64580/manuals/healthz"},
		{baseURL: "/manuals/", want: "http://127.0.0.1:64580/manuals/healthz"},
	} {
		if got := serverStatusHealthURL("http", test.baseURL, "127.0.0.1", "64580"); got != test.want {
			t.Errorf("serverStatusHealthURL(%q) = %q, want %q", test.baseURL, got, test.want)
		}
	}
}

func TestServerHealthListener(t *testing.T) {
	for _, test := range []struct {
		port       string
		ssl        bool
		wantScheme string
		wantPort   string
	}{
		{port: "8090", wantScheme: "http", wantPort: "8090"},
		{port: "443", wantScheme: "https", wantPort: "443"},
		{port: "8090", ssl: true, wantScheme: "https", wantPort: "8090"},
		{port: "80,8443", wantScheme: "http", wantPort: "80"},
		{port: "none:8443", wantScheme: "https", wantPort: "8443"},
	} {
		gotScheme, gotPort := serverHealthListener(test.port, test.ssl)
		if gotScheme != test.wantScheme || gotPort != test.wantPort {
			t.Errorf("serverHealthListener(%q, %t) = (%q, %q), want (%q, %q)", test.port, test.ssl, gotScheme, gotPort, test.wantScheme, test.wantPort)
		}
	}
}

func TestParseFlagsUpdateDefaultsAndRollback(t *testing.T) {
	tests := []struct {
		args []string
		want string
	}{
		{args: []string{"--update"}, want: "yes"},
		{args: []string{"--update", "check"}, want: "check"},
		{args: []string{"--update", "rollback"}, want: "rollback"},
	}
	for _, test := range tests {
		t.Run(strings.Join(test.args, "_"), func(t *testing.T) {
			cfg, action := parseFlagArgs("casman", test.args)
			if action != actionUpdate || cfg.UpdateCmd != test.want {
				t.Fatalf("parseFlagArgs() = (%v, %q), want (actionUpdate, %q)", action, cfg.UpdateCmd, test.want)
			}
		})
	}
}

func TestParseMaintenanceBackupTestArguments(t *testing.T) {
	cfg, action := ParseFlags("casman", []string{"--maintenance", "backup", "test", "daily.tar.gz"})
	if action != actionMaintenance {
		t.Fatalf("ParseFlags action = %v, want maintenance", action)
	}
	if cfg.MaintenanceCmd != "backup" || len(cfg.MaintenanceArgs) != 2 || cfg.MaintenanceArgs[0] != "test" || cfg.MaintenanceArgs[1] != "daily.tar.gz" {
		t.Fatalf("maintenance backup test arguments = %+v", cfg)
	}
}

func TestMaintenanceBackupVerificationUsesConfiguredLanguage(t *testing.T) {
	backupDir := t.TempDir()
	invalidBackup := filepath.Join(backupDir, "invalid.tar.gz")
	if err := os.WriteFile(invalidBackup, []byte("invalid archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	appCfg := &config.Config{
		Server: config.ServerConfig{I18N: config.I18NConfig{DefaultLanguage: "es"}},
		Paths:  config.PathConfig{BackupDir: backupDir, ConfigDir: t.TempDir(), DataDir: t.TempDir()},
	}
	output := captureCLIStderr(t, func() {
		if code := handleMaintenanceBackupTest(appCfg, invalidBackup); code != 1 {
			t.Fatalf("backup verification exit = %d, want 1", code)
		}
	})
	if !strings.Contains(output, "Verificando invalid.tar.gz") || !strings.Contains(output, "FALLÓ:") || strings.Contains(output, "Verifying") {
		t.Fatalf("backup verification output did not use Spanish: %q", output)
	}
}

func TestRestoreMaintenanceMessagesUseResolvedLocale(t *testing.T) {
	tests := []struct {
		language string
		want     string
	}{
		{language: "en", want: "Restore failed: failed"},
		{language: "es", want: "Error al restaurar: failed"},
		{language: "fr", want: "Échec de la restauration : failed"},
		{language: "de", want: "Wiederherstellung fehlgeschlagen: failed"},
		{language: "it", want: "Ripristino non riuscito: failed"},
		{language: "ar", want: "فشلت الاستعادة: failed"},
	}
	for _, test := range tests {
		t.Run(test.language, func(t *testing.T) {
			if got := restoreMaintenanceText(test.language, "failed", map[string]string{"error": "failed"}); got != test.want {
				t.Errorf("localized restore failure = %q, want %q", got, test.want)
			}
		})
	}
	if got := restoreMaintenanceText("es", "operator_token", map[string]string{"token": "adm_test"}); !strings.Contains(got, "adm_test") || strings.Contains(got, "{token}") {
		t.Fatalf("Spanish operator-token message did not render token: %q", got)
	}
}

func TestRestoreScheduledBackupPasswordUsesEnvironment(t *testing.T) {
	envName := strings.ToUpper(config.ProjectName) + "_BACKUP_PASSWORD_NEW"
	t.Setenv(envName, "future-password")
	password, err := restoreScheduledBackupPassword("en")
	if err != nil || password != "future-password" {
		t.Fatalf("restoreScheduledBackupPassword() = %q, %v", password, err)
	}
}

func TestRestoreScheduledBackupPasswordRequiresInteractiveInput(t *testing.T) {
	envName := strings.ToUpper(config.ProjectName) + "_BACKUP_PASSWORD_NEW"
	t.Setenv(envName, "")
	if term.IsTerminal(int(os.Stdin.Fd())) {
		t.Skip("requires non-interactive stdin")
	}
	_, err := restoreScheduledBackupPassword("en")
	if err == nil || !strings.Contains(err.Error(), "CASMAN_BACKUP_PASSWORD_NEW") {
		t.Fatalf("restoreScheduledBackupPassword() error = %v, want required-password message", err)
	}
}

func TestParseFlagsColorModes(t *testing.T) {
	for _, test := range []struct {
		args []string
		want string
	}{
		{args: []string{"--color", "yes"}, want: "yes"},
		{args: []string{"--color=no"}, want: "no"},
	} {
		cfg, action := ParseFlags("casman", test.args)
		if action != actionRun || cfg.Color != test.want {
			t.Errorf("ParseFlags(%q) = color %q, action %v; want %q and actionRun", test.args, cfg.Color, action, test.want)
		}
	}
	if _, action := ParseFlags("casman", []string{"--color", "purple"}); action != actionInvalid {
		t.Errorf("invalid --color action = %v, want actionInvalid", action)
	}
}

func TestConfirmServiceUninstallRequiresExplicitYes(t *testing.T) {
	for _, test := range []struct {
		name     string
		language string
		input    string
		want     bool
	}{
		{name: "affirmative", language: "en", input: "y\n", want: true},
		{name: "case insensitive", language: "en", input: "Y\n", want: true},
		{name: "Spanish affirmative", language: "es", input: "s\n", want: true},
		{name: "French affirmative", language: "fr", input: "o\n", want: true},
		{name: "German affirmative", language: "de", input: "j\n", want: true},
		{name: "negative", language: "en", input: "no\n"},
		{name: "empty", language: "en", input: "\n"},
		{name: "end of file", language: "en", input: ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output strings.Builder
			if got := confirmServiceUninstall(strings.NewReader(test.input), &output, test.language); got != test.want {
				t.Fatalf("confirmServiceUninstall() = %t, want %t", got, test.want)
			}
			if output.Len() == 0 {
				t.Fatalf("confirmation prompt = %q", output.String())
			}
		})
	}
}

func TestServiceRuntimeMessagesUseResolvedLocale(t *testing.T) {
	tests := []struct {
		language string
		want     string
	}{
		{language: "en", want: "Error starting service: failed"},
		{language: "es", want: "Error al iniciar el servicio: failed"},
		{language: "fr", want: "Échec du démarrage du service : failed"},
		{language: "de", want: "Dienst konnte nicht gestartet werden: failed"},
		{language: "it", want: "Errore durante l’avvio del servizio: failed"},
		{language: "ar", want: "تعذر بدء الخدمة: failed"},
	}
	for _, test := range tests {
		t.Run(test.language, func(t *testing.T) {
			if got := serviceRuntimeText(test.language, "start_failed", map[string]string{"error": "failed"}); got != test.want {
				t.Errorf("localized service error = %q, want %q", got, test.want)
			}
		})
	}
	if got := serviceRuntimeText("es", "uninstall_success", map[string]string{"binary_path": "/usr/bin/casman"}); !strings.Contains(got, "/usr/bin/casman") || strings.Contains(got, "{binary_path}") {
		t.Fatalf("Spanish uninstall message did not render its path: %q", got)
	}
}

func TestParseLongFlagEqualsSyntax(t *testing.T) {
	cfg, action := ParseFlags("casman", []string{"--port=8091", "--mode=development", "--lang=fr", "--daemon=false"})
	if action != ActionRun {
		t.Fatalf("action = %v, want run", action)
	}
	if cfg.Port != "8091" || cfg.Mode != "development" || cfg.Language != "fr" || cfg.Daemon || !cfg.DaemonSet {
		t.Fatalf("parsed equals flags = %+v", cfg)
	}
	if _, action := ParseFlags("casman", []string{"--lang"}); action != actionInvalid {
		t.Fatalf("missing --lang value action = %v, want invalid", action)
	}
	if cfg, action := ParseFlags("casman", []string{"--baseurl", "/manuals"}); action != actionRun || cfg.BaseURL != "/manuals" {
		t.Fatalf("--baseurl parse = (%+v, %v)", cfg, action)
	}
	if _, action := ParseFlags("casman", []string{"--baseurl", "https://example.test"}); action != actionInvalid {
		t.Fatal("absolute URL accepted as --baseurl")
	}
	if _, action := ParseFlags("casman", []string{"--i2p", "false"}); action != actionInvalid {
		t.Fatalf("unsupported --i2p flag action = %v, want invalid", action)
	}
}

func TestBuildConfigOutputLanguagePriorityAndFallback(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LC_ALL", "fr_FR.UTF-8")
	t.Setenv("LANG", "de_DE.UTF-8")
	cfg, err := BuildConfig(&CLIConfig{ConfigDir: configDir, DataDir: filepath.Join(root, "data")}, BuildMetadata{})
	if err != nil {
		t.Fatalf("BuildConfig with locale environment: %v", err)
	}
	if got := cfg.RuntimeOverrides["cli.language"]; got != "fr" {
		t.Fatalf("LC_ALL output language = %#v, want fr", got)
	}
	cfg, err = BuildConfig(&CLIConfig{ConfigDir: configDir, DataDir: filepath.Join(root, "data"), Language: "unsupported"}, BuildMetadata{})
	if err != nil {
		t.Fatalf("BuildConfig with unsupported --lang: %v", err)
	}
	if got := cfg.RuntimeOverrides["cli.language"]; got != "en" {
		t.Fatalf("unsupported output language = %#v, want English fallback", got)
	}
	serverYAML := []byte("server:\n  i18n:\n    default_language: es\n    available_languages: [en, es]\n")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), serverYAML, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = BuildConfig(&CLIConfig{ConfigDir: configDir, DataDir: filepath.Join(root, "data")}, BuildMetadata{})
	if err != nil {
		t.Fatalf("BuildConfig with configured language: %v", err)
	}
	if got := cfg.RuntimeOverrides["cli.language"]; got != "es" {
		t.Fatalf("configured output language = %#v, want es", got)
	}
}

func TestParseFlagsRejectsInvalidPortSpecsAsUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"--port", "abc"}, {"--port", "80,443,8443"}, {"--port"}} {
		if _, action := ParseFlags("casman", args); action != actionInvalid {
			t.Errorf("ParseFlags(%v) action = %v, want invalid usage", args, action)
		}
	}
	if cfg, action := ParseFlags("casman", []string{"--port", "0"}); action != actionRun || cfg.Port != "0" {
		t.Errorf("ParseFlags(--port 0) = (%+v, %v), want run with port zero for random fallback", cfg, action)
	}
	if code := RunAction("casman", &CLIConfig{}, actionInvalid, BuildMetadata{}); code != 2 {
		t.Errorf("invalid usage exit code = %d, want 2", code)
	}
}

func TestResolveStartupPortPrecedence(t *testing.T) {
	for _, test := range []struct {
		name       string
		flagPort   string
		envPort    string
		configPort string
		container  bool
		want       string
	}{
		{name: "flag", flagPort: "8081", envPort: "8082", configPort: "8083", want: "8081"},
		{name: "environment", envPort: "8082", configPort: "8083", want: "8082"},
		{name: "zero environment selects random fallback", envPort: "0", configPort: "8083", want: "0"},
		{name: "HTTPS-only falsey environment", envPort: "none:8443", configPort: "8083", want: "none:8443"},
		{name: "invalid environment falls back to config", envPort: "invalid", configPort: "8083", want: "8083"},
		{name: "config", configPort: "8083", want: "8083"},
		{name: "application container default", container: true, want: "80"},
		{name: "host chooses generated port", want: ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := resolveStartupPort(test.flagPort, test.envPort, test.configPort, test.container)
			if got != test.want {
				t.Fatalf("resolveStartupPort() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestCompleteStartupPortSelectsHostDefaultAndReplacesZero(t *testing.T) {
	for _, test := range []struct {
		name      string
		portSpec  string
		container bool
		want      string
	}{
		{name: "application container default", container: true, want: "80"},
		{name: "explicit port", portSpec: "8080", want: "8080"},
		{name: "colon dual port", portSpec: "8080:8443", want: "8080,8443"},
		{name: "HTTPS only zero", portSpec: "0:8443", want: "0,8443"},
		{name: "HTTPS only falsey word", portSpec: "none:8443", want: "0,8443"},
		{name: "zero port", portSpec: "0"},
		{name: "empty host default"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := completeStartupPort(test.portSpec, test.container)
			if err != nil {
				t.Fatalf("completeStartupPort() error = %v", err)
			}
			if test.want != "" && got != test.want {
				t.Fatalf("completeStartupPort() = %q, want %q", got, test.want)
			}
			if test.want == "" {
				port, err := strconv.Atoi(got)
				if err != nil || port < 64000 || port > 64999 {
					t.Fatalf("completeStartupPort() = %q, want a selected port in 64000-64999", got)
				}
			}
		})
	}
}

func TestBuildConfigAppliesOverridesAndMetadata(t *testing.T) {
	metadata := BuildMetadata{Version: "1.2.3", CommitID: "abc123", BuildDate: "today", BuildEpoch: "123", OfficialSite: "https://example.test"}
	cfg, err := BuildConfig(&CLIConfig{
		ConfigDir: t.TempDir(),
		DataDir:   t.TempDir(),
		Address:   "127.0.0.1",
		BaseURL:   "/manuals/",
		Port:      "8091",
		Mode:      "production",
		Debug:     true,
		DebugSet:  true,
	}, metadata)
	if err != nil {
		t.Fatalf("BuildConfig() error = %v", err)
	}
	if cfg.Server.Address != "127.0.0.1" || cfg.Server.Port != "8091" || cfg.Server.Mode != "production" {
		t.Fatalf("server overrides = (%q, %q, %q)", cfg.Server.Address, cfg.Server.Port, cfg.Server.Mode)
	}
	if cfg.Server.BaseURL != "/manuals" || cfg.RuntimeOverrides["server.base_path"] != "/manuals" {
		t.Fatalf("server baseurl = %q; overrides %#v", cfg.Server.BaseURL, cfg.RuntimeOverrides)
	}
	if cfg.RuntimeOverrides["server.address"] != "127.0.0.1" || cfg.RuntimeOverrides["server.port"] != "8091" || cfg.RuntimeOverrides["debug.enabled"] != true {
		t.Fatalf("runtime override metadata = %#v", cfg.RuntimeOverrides)
	}
	if cfg.Build.Version != metadata.Version || cfg.Build.CommitID != metadata.CommitID || cfg.Build.BuildDate != metadata.BuildDate || cfg.Build.BuildEpoch != metadata.BuildEpoch || cfg.Build.OfficialSite != metadata.OfficialSite {
		t.Fatalf("build metadata = %#v, want %#v", cfg.Build, metadata)
	}
	if _, err := BuildConfig(nil, metadata); err == nil {
		t.Fatal("BuildConfig(nil) succeeded")
	}
}

func TestBuildConfigDebugFlagPriority(t *testing.T) {
	tests := []struct {
		name string
		mode string
		env  string
		flag *bool
		want bool
	}{
		{name: "default off"},
		{name: "mode defaults on", mode: "debug", want: true},
		{name: "environment enables", env: "true", want: true},
		{name: "environment disables mode default", mode: "debug", env: "false"},
		{name: "flag enables over false environment", env: "false", flag: boolPointer(true), want: true},
		{name: "flag disables mode default", mode: "debug", flag: boolPointer(false)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("DEBUG", test.env)
			cfg, err := BuildConfig(&CLIConfig{ConfigDir: filepath.Join(root, "config"), DataDir: filepath.Join(root, "data"), Mode: test.mode, DebugSet: test.flag != nil, Debug: test.flag != nil && *test.flag}, BuildMetadata{})
			if err != nil {
				t.Fatalf("BuildConfig: %v", err)
			}
			if got, _ := cfg.RuntimeOverrides["debug.enabled"].(bool); got != test.want {
				t.Fatalf("debug.enabled = %t, want %t", got, test.want)
			}
		})
	}
}

func boolPointer(value bool) *bool { return &value }

func TestBuildConfigUsesRuntimeEnvironmentFallbacks(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CONFIG_DIR", filepath.Join(root, "config"))
	t.Setenv("DATA_DIR", filepath.Join(root, "data"))
	t.Setenv("CACHE_DIR", filepath.Join(root, "cache"))
	t.Setenv("LOG_DIR", filepath.Join(root, "logs"))
	t.Setenv("BACKUP_DIR", filepath.Join(root, "backups"))
	t.Setenv("PORT", "8123")
	t.Setenv("LISTEN", "127.0.0.1")
	t.Setenv("MODE", "dev")
	cfg, err := BuildConfig(&CLIConfig{}, BuildMetadata{})
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	if cfg.Paths.ConfigDir != filepath.Join(root, "config") || cfg.Paths.DataDir != filepath.Join(root, "data") || cfg.Paths.CacheDir != filepath.Join(root, "cache") || cfg.Paths.LogDir != filepath.Join(root, "logs") || cfg.Paths.BackupDir != filepath.Join(root, "backups") {
		t.Fatalf("directory environment fallback = %+v", cfg.Paths)
	}
	if cfg.Server.Port != "8123" || cfg.Server.Address != "127.0.0.1" || cfg.Server.Mode != "development" {
		t.Fatalf("runtime environment fallback = (%q, %q, %q)", cfg.Server.Port, cfg.Server.Address, cfg.Server.Mode)
	}
	if cfg.RuntimeOverrides["server.port"] != "8123" || cfg.RuntimeOverrides["server.address"] != "127.0.0.1" || cfg.RuntimeOverrides["server.mode"] != "development" {
		t.Fatalf("environment override metadata = %#v", cfg.RuntimeOverrides)
	}
}

func TestCLIHelpAndShellOutput(t *testing.T) {
	oldArgs := os.Args
	os.Args = []string{"casman"}
	t.Cleanup(func() { os.Args = oldArgs })

	originalStdout := os.Stdout
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = write
	t.Cleanup(func() { os.Stdout = originalStdout })
	outputReady := make(chan []byte, 1)
	go func() {
		output, _ := io.ReadAll(read)
		outputReady <- output
	}()

	printHelp("casman")
	printVersion("casman")
	for _, shell := range []string{"bash", "zsh", "fish", "powershell", "pwsh"} {
		if err := printShellCompletions(shell); err != nil {
			t.Errorf("print %s completions: %v", shell, err)
		}
	}
	for _, shell := range []string{"bash", "zsh", "fish", "pwsh"} {
		if err := printShellInit(shell, "casman"); err != nil {
			t.Errorf("print %s init: %v", shell, err)
		}
	}
	printShellHelp("casman")
	printServiceHelp("casman")
	printMaintenanceHelp("casman")
	printUpdateHelp("casman")
	if err := write.Close(); err != nil {
		t.Fatal(err)
	}
	output := <-outputReady
	if !strings.Contains(string(output), "Universal Man Page Application") || !strings.Contains(string(output), "Shells without programmable completions: sh, dash, ksh") {
		t.Fatalf("help output did not contain expected command and shell documentation")
	}
	if strings.Contains(string(output), "--i2p") {
		t.Fatal("I2P flag appears in command help or shell completions")
	}
}

func TestShellCommandsHandlePOSIXAndUnsupportedShells(t *testing.T) {
	for _, shell := range []string{"sh", "dash", "ksh", "unknown"} {
		if err := printShellCompletions(shell); err == nil {
			t.Errorf("print %s completions succeeded, want usage error", shell)
		}
	}
	if err := printShellInit("unknown", "casman"); err == nil {
		t.Fatal("unsupported shell init succeeded, want usage error")
	}
	for _, shell := range []string{"sh", "dash", "ksh"} {
		output := captureCLIStdout(t, func() {
			if err := printShellInit(shell, "casman"); err != nil {
				t.Errorf("print %s no-op init: %v", shell, err)
			}
		})
		if !strings.HasPrefix(output, "# casman: "+shell+" has no programmable completion, nothing to load") {
			t.Errorf("%s init output = %q", shell, output)
		}
	}
}

func TestShellLanguageCompletionsUseLocaleRegistry(t *testing.T) {
	for _, test := range []struct {
		shell string
		want  string
	}{
		{shell: "bash", want: cliLanguageCodes(" ", "")},
		{shell: "zsh", want: cliLanguageCodes(" ", "")},
		{shell: "fish", want: cliLanguageCodes(" ", "")},
		{shell: "pwsh", want: cliLanguageCodes(", ", "'")},
	} {
		t.Run(test.shell, func(t *testing.T) {
			output := captureCLIStdout(t, func() {
				if err := printShellCompletions(test.shell); err != nil {
					t.Fatalf("print completions: %v", err)
				}
			})
			if !strings.Contains(output, test.want) {
				t.Fatalf("%s completions omit registry languages %q", test.shell, test.want)
			}
			if test.shell == "pwsh" && !strings.Contains(output, test.want+" | Where-Object") {
				t.Fatal("PowerShell language completions are not emitted as an array of quoted codes")
			}
			for _, locale := range i18n.Languages() {
				if !strings.Contains(output, locale.Code) {
					t.Errorf("%s completions omit locale %q", test.shell, locale.Code)
				}
			}
		})
	}
}

func TestFishShellCompletionDescriptionsUseSelectedLanguage(t *testing.T) {
	for _, locale := range i18n.Languages() {
		output := captureCLIStdout(t, func() {
			if err := printShellCompletions("fish", locale.Code); err != nil {
				t.Fatalf("print fish completions for %s: %v", locale.Code, err)
			}
		})
		description := fishCompletionDescriptions(locale.Code)["help"]
		if !strings.Contains(output, "-l help -s h -d '"+fishSingleQuote(description)+"'") {
			t.Errorf("%s fish completions do not use their translated help description: %s", locale.Code, output)
		}
		if locale.Code != "en" && description == "Show help" {
			t.Errorf("%s fish help description fell back to English", locale.Code)
		}
	}
}

func TestZshShellCompletionDescriptionsUseSelectedLanguage(t *testing.T) {
	for _, locale := range i18n.Languages() {
		output := captureCLIStdout(t, func() {
			if err := printShellCompletions("zsh", locale.Code); err != nil {
				t.Fatalf("print zsh completions for %s: %v", locale.Code, err)
			}
		})
		description := zshCompletionDescription(fishCompletionDescriptions(locale.Code)["help"])
		if !strings.Contains(output, "'--help["+description+"]'") {
			t.Errorf("%s zsh completions do not use their translated help description", locale.Code)
		}
		if locale.Code != "en" && description == "Show help" {
			t.Errorf("%s zsh help description fell back to English", locale.Code)
		}
	}
}

func TestPowerShellCompletionDescriptionsUseSelectedLanguage(t *testing.T) {
	output := captureCLIStdout(t, func() {
		printPowershellCompletions("casman", "es")
	})
	for _, text := range []string{"Name='--help'; Description='Mostrar ayuda", "Name='--config'; Description='Directorio de configuración'"} {
		if !strings.Contains(output, text) {
			t.Errorf("Spanish PowerShell completions omit %q", text)
		}
	}
	if strings.Contains(output, "Description='Show help'") || strings.Contains(output, "Description='Config directory'") {
		t.Fatalf("PowerShell completions contain English descriptions: %s", output)
	}
}

func captureCLIStdout(t *testing.T, write func()) string {
	t.Helper()
	original := os.Stdout
	read, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan []byte, 1)
	go func() {
		output, _ := io.ReadAll(read)
		ready <- output
	}()
	os.Stdout = writer
	write()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = original
	return string(<-ready)
}

func captureCLIStderr(t *testing.T, write func()) string {
	t.Helper()
	original := os.Stderr
	read, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan []byte, 1)
	go func() {
		output, _ := io.ReadAll(read)
		ready <- output
	}()
	os.Stderr = writer
	write()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stderr = original
	return string(<-ready)
}

func TestRunParsesArgumentsAndReturnsActionStatus(t *testing.T) {
	originalStdout := os.Stdout
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = write
	status := Run("casman", []string{"--version"}, BuildMetadata{Version: "1.2.3", CommitID: "abc123", BuildDate: "today", OfficialSite: "https://example.test"})
	if err := write.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = originalStdout
	output, err := io.ReadAll(read)
	if err != nil {
		t.Fatal(err)
	}
	if status != 0 || !strings.Contains(string(output), "casman 1.2.3") || !strings.Contains(string(output), "abc123") {
		t.Fatalf("Run() = (%d, %q), want version metadata and status 0", status, output)
	}
	if got := Run("casman", []string{"--invalid"}, BuildMetadata{}); got != 2 {
		t.Fatalf("Run() for invalid flag = %d, want 2", got)
	}
}

func TestStartupSequence_EmptyAndPreviousReleaseFixtures(t *testing.T) {
	want := []startupPhase{
		startupPhaseResolveContext,
		startupPhasePreparePaths,
		startupPhaseDaemonize,
		startupPhaseAudit,
		startupPhaseResolveListen,
		startupPhaseBindDrop,
		startupPhaseStartupLog,
		startupPhasePID,
		startupPhaseConfigLog,
		startupPhaseServer,
	}
	for _, fixture := range []string{"empty", "previous-release"} {
		t.Run(fixture, func(t *testing.T) {
			root := t.TempDir()
			if fixture == "previous-release" {
				if err := os.MkdirAll(filepath.Join(root, "server.d"), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("server:\n  port: 64000\n"), 0644); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, "server.d", "legacy.yml"), []byte("server:\n  daemonize: false\n"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			observed := make([]startupPhase, 0, len(want))
			effects := make([]startupPhase, 0, len(want))
			fake := func(phase startupPhase, effect func() error) func() bool {
				return func() bool {
					if err := effect(); err != nil {
						t.Errorf("fake %q effect: %v", phase, err)
						return false
					}
					effects = append(effects, phase)
					return true
				}
			}
			noop := func() error { return nil }
			ops := startupSequenceOps{
				resolveContext: fake(startupPhaseResolveContext, func() error {
					if fixture == "previous-release" {
						_, err := os.Stat(filepath.Join(root, "server.yml"))
						return err
					}
					return nil
				}),
				preparePaths: fake(startupPhasePreparePaths, func() error {
					return os.MkdirAll(filepath.Join(root, "data", "logs"), 0700)
				}),
				daemonize: fake(startupPhaseDaemonize, noop),
				audit: fake(startupPhaseAudit, func() error {
					return os.WriteFile(filepath.Join(root, "data", "logs", "audit.log"), nil, 0600)
				}),
				resolveListen: fake(startupPhaseResolveListen, func() error {
					if fixture == "previous-release" {
						content, err := os.ReadFile(filepath.Join(root, "server.yml"))
						if err != nil || !strings.Contains(string(content), "64000") {
							return errors.New("previous release port was not available")
						}
					}
					return nil
				}),
				bindDrop: fake(startupPhaseBindDrop, func() error {
					return nil
				}),
				startupLog: fake(startupPhaseStartupLog, func() error {
					return os.WriteFile(filepath.Join(root, "data", "logs", "server.log"), []byte("start"), 0600)
				}),
				pid: fake(startupPhasePID, func() error {
					return os.WriteFile(filepath.Join(root, "data", "server.pid"), []byte("123"), 0600)
				}),
				configLog: fake(startupPhaseConfigLog, func() error {
					if fixture == "empty" {
						return os.WriteFile(filepath.Join(root, "server.yml"), []byte("server:\n  port: 64001\n"), 0600)
					}
					return nil
				}),
				startServer: fake(startupPhaseServer, func() error {
					for _, path := range []string{
						filepath.Join(root, "data", "logs", "audit.log"),
						filepath.Join(root, "data", "logs", "server.log"),
						filepath.Join(root, "data", "server.pid"),
						filepath.Join(root, "server.yml"),
					} {
						if _, err := os.Stat(path); err != nil {
							return err
						}
					}
					return nil
				}),
			}
			if !runStartupPhases(startupSequenceSteps(ops), func(phase startupPhase) { observed = append(observed, phase) }) {
				t.Fatal("startup phase runner stopped before server start")
			}
			if !reflect.DeepEqual(observed, want) {
				t.Fatalf("observed phases = %v, want %v", observed, want)
			}
			if !reflect.DeepEqual(effects, want) {
				t.Fatalf("fake phase effects = %v, want %v", effects, want)
			}
		})
	}
}

func TestStartupSequence_ImmediateExitSkipsStartupPhases(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want int
	}{
		{name: "help", args: []string{"--help"}},
		{name: "version", args: []string{"--version"}},
		{name: "shell help", args: []string{"--shell"}},
		{name: "shell completions", args: []string{"--shell", "completions", "bash"}},
		{name: "shell init", args: []string{"--shell", "init", "bash"}},
		{name: "service help", args: []string{"--service", "--help"}},
		{name: "maintenance help", args: []string{"--maintenance", "--help"}},
		{name: "update help", args: []string{"--update", "--help"}},
		{name: "invalid argument", args: []string{"--invalid-option"}, want: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			called := false
			status := runWithStartupObserver("casman", test.args, BuildMetadata{Version: "1.2.3"}, nil, nil, func(startupPhase) {
				called = true
			})
			if status != test.want {
				t.Fatalf("action status = %d, want %d", status, test.want)
			}
			if called {
				t.Fatal("immediate action entered server startup phases")
			}
		})
	}
}
