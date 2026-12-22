package main

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/apimgr/casman/src/client/api"
	"github.com/apimgr/casman/src/client/cmd"
	commonbanner "github.com/apimgr/casman/src/common/banner"
	"github.com/apimgr/casman/src/common/display"
)

func TestParseManArgs(t *testing.T) {
	cases := []struct {
		args        []string
		wantName    string
		wantSection string
	}{
		{nil, "", ""},
		{[]string{}, "", ""},
		{[]string{"ls"}, "ls", ""},
		{[]string{"ls(1)"}, "ls", "1"},
		{[]string{"1", "ls"}, "ls", "1"},
		{[]string{"n", "ls"}, "ls", "n"},
		{[]string{"l", "ls"}, "ls", "l"},
		{[]string{"ls", "extra"}, "ls", ""},
	}
	for _, c := range cases {
		name, section := parseManArgs(c.args)
		if name != c.wantName || section != c.wantSection {
			t.Errorf("parseManArgs(%v) = (%q, %q), want (%q, %q)", c.args, name, section, c.wantName, c.wantSection)
		}
	}
}

func TestClientStartupBannerUsesConfiguredLanguage(t *testing.T) {
	banner := clientStartupBanner("casman", "https://example.com", "es", false)
	got := commonbanner.RenderAtWidth(banner, 80, true)
	if banner.Groups[1][0].Plain != "Servidor: https://example.com" || !strings.Contains(got, "Servidor: https://example.com") || strings.Contains(got, "Server: https://example.com") {
		t.Fatalf("Spanish startup banner = %q", got)
	}
}

func TestGetEnv_Default(t *testing.T) {
	_ = os.Unsetenv("CASMAN_TEST_VAR")
	if got := getEnv("CASMAN_TEST_VAR", "fallback"); got != "fallback" {
		t.Errorf("getEnv = %q, want fallback", got)
	}
}

func TestGetEnv_Set(t *testing.T) {
	t.Setenv("CASMAN_TEST_VAR", "actual")
	if got := getEnv("CASMAN_TEST_VAR", "fallback"); got != "actual" {
		t.Errorf("getEnv = %q, want actual", got)
	}
}

func TestDetectMode_NonTerminalIsPlain(t *testing.T) {
	// go test's stdout is not a terminal, so this always resolves to plain
	// regardless of args, exercising the IsTerminal(false) branch.
	if got := detectMode([]string{}); got != modePlain {
		t.Errorf("detectMode([]) = %q, want %q", got, modePlain)
	}
	if got := detectMode([]string{"search", "ls"}); got != modePlain {
		t.Errorf("detectMode(search ls) = %q, want %q", got, modePlain)
	}
}

func TestSelectDisplayMode(t *testing.T) {
	terminal := display.DisplayEnv{Mode: display.DisplayModeTUI, IsTerminal: true, TerminalType: "xterm-256color"}
	local := display.DisplayEnv{Mode: display.DisplayModeGUI, IsTerminal: true, HasDisplay: true, DisplayType: "wayland", TerminalType: "xterm-256color"}
	remote := local
	remote.IsSSH = true
	dumb := local
	dumb.TerminalType = "dumb"
	container := terminal
	container.IsContainer = true
	cases := []struct {
		name       string
		args       []string
		configured string
		env        display.DisplayEnv
		guiBuilt   bool
		want       string
		wantErr    string
	}{
		{"command beats display", []string{"search", "ls"}, "auto", local, true, modeCLI, ""},
		{"GUI build uses local display", nil, "auto", local, true, modeGUI, ""},
		{"static build falls back to TUI", nil, "auto", local, false, modeTUI, ""},
		{"remote local display uses TUI", nil, "auto", remote, true, modeTUI, ""},
		{"forced missing GUI fails", nil, "gui", local, false, "", "gui_unavailable"},
		{"forced TUI needs terminal", nil, "tui", display.DisplayEnv{}, false, "", "tui_unavailable"},
		{"dumb terminal wins", nil, "auto", dumb, true, modePlain, ""},
		{"forced TUI rejects dumb terminal", nil, "tui", dumb, false, "", "tui_unavailable"},
		{"forced GUI ignores dumb terminal setting", nil, "gui", dumb, true, modeGUI, ""},
		{"container uses command mode", nil, "auto", container, false, modePlain, ""},
		{"non-interactive TERM without command is headless", nil, "auto", display.DisplayEnv{TerminalType: "xterm-256color"}, false, "", "headless"},
		{"config flags keep interface mode", []string{"--server", "https://man.example"}, "auto", terminal, false, modeTUI, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := selectDisplayMode(tc.args, tc.configured, tc.env, tc.guiBuilt)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("selectDisplayMode() error = %v, want containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("selectDisplayMode() = %q, %v, want %q", got, err, tc.want)
			}
		})
	}
}

func TestClientDisplayErrorsUseSelectedLanguage(t *testing.T) {
	for _, test := range []struct {
		code string
		want string
	}{
		{code: "gui_unavailable: this build has no local display", want: "La interfaz gráfica no está disponible"},
		{code: "tui_unavailable: an interactive terminal is required", want: "La interfaz TUI requiere"},
		{code: "headless: no interactive terminal or local display", want: "La CLI requiere"},
	} {
		if got := clientDisplayError("es", errors.New(test.code)); !strings.Contains(got, test.want) || strings.Contains(got, test.code) {
			t.Errorf("Spanish display error %q = %q, want translated text containing %q", test.code, got, test.want)
		}
	}
	if got := clientDisplayError("es", errors.New("display.mode must be auto, gui, or tui")); got != "display.mode debe ser auto, gui o tui." {
		t.Errorf("Spanish invalid display mode = %q", got)
	}
}

func TestShouldRunInteractiveSetup(t *testing.T) {
	dumb := display.DisplayEnv{IsTerminal: true, TerminalType: "dumb"}
	terminal := display.DisplayEnv{IsTerminal: true, TerminalType: "xterm-256color"}
	cases := []struct {
		name   string
		mode   string
		env    display.DisplayEnv
		stdin  bool
		stdout bool
		want   bool
	}{
		{"TUI mode without terminals", modeTUI, display.DisplayEnv{}, false, false, false},
		{"interactive command", modeCLI, terminal, true, true, true},
		{"noninteractive command", modeCLI, terminal, false, true, false},
		{"redirected output", modeCLI, terminal, true, false, false},
		{"dumb terminal", modeCLI, dumb, true, true, false},
		{"plain mode", modePlain, terminal, true, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldRunInteractiveSetup(tc.mode, tc.env, tc.stdin, tc.stdout); got != tc.want {
				t.Fatalf("shouldRunInteractiveSetup() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestShouldRunInlineSetup(t *testing.T) {
	dumb := display.DisplayEnv{IsTerminal: true, TerminalType: "dumb"}
	narrow := display.DisplayEnv{IsTerminal: true, TerminalType: "xterm-256color", Cols: 39}
	wide := display.DisplayEnv{IsTerminal: true, TerminalType: "xterm-256color", Cols: 80}
	cases := []struct {
		name   string
		mode   string
		env    display.DisplayEnv
		stdin  bool
		stdout bool
		want   bool
	}{
		{"dumb command terminal", modeCLI, dumb, true, true, true},
		{"narrow TUI terminal", modeTUI, narrow, true, true, true},
		{"wide terminal", modeCLI, wide, true, true, false},
		{"noninteractive terminal", modeCLI, narrow, false, true, false},
		{"GUI mode", modeGUI, narrow, true, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldRunInlineSetup(tc.mode, tc.env, tc.stdin, tc.stdout); got != tc.want {
				t.Fatalf("shouldRunInlineSetup() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestTUIDisabledUsesInlineSetupPrompts(t *testing.T) {
	cases := []struct {
		name             string
		inlineSetup      bool
		interactiveSetup bool
		tuiEnabled       bool
		want             bool
	}{
		{"narrow terminal", true, false, true, true},
		{"wide terminal with TUI", false, true, true, false},
		{"wide terminal without TUI", false, true, false, true},
		{"noninteractive", false, false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldUseInlineSetup(tc.inlineSetup, tc.interactiveSetup, tc.tuiEnabled); got != tc.want {
				t.Fatalf("shouldUseInlineSetup() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestPrintHelp_NoPanic(t *testing.T) {
	original := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reader.Close(); err != nil {
			t.Errorf("close help output reader: %v", err)
		}
	})
	os.Stdout = writer
	defer func() { os.Stdout = original }()
	printHelp("man")
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = original
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(output), "--update COMMAND") {
		t.Fatal("help output does not document --update")
	}
}

func TestClientHelpUsesResolvedLocale(t *testing.T) {
	for _, test := range []struct {
		language string
		usage    string
		path     string
		tui      string
		token    string
		page     string
	}{
		{"en", "Usage:", "Screen readers:", "full-screen TUI redraws", "then TOKEN", "list [PAGE]"},
		{"es", "Uso:", "Lectores de pantalla:", "pantalla completa redibuja", "y luego TOKEN", "list [PÁGINA]"},
		{"fr", "Utilisation :", "Lecteurs d’écran :", "plein écran redessine", "puis TOKEN", "list [PAGE]"},
		{"de", "Verwendung:", "Bildschirmleser:", "Vollbild-TUI zeichnet", "dann TOKEN", "list [SEITE]"},
		{"it", "Uso:", "Lettori di schermo:", "schermo intero ridisegna", "poi TOKEN", "list [PAGINA]"},
		{"ar", "الاستخدام:", "لقارئات الشاشة:", "ملء الشاشة رسم الشاشة", "ثم TOKEN", "list [رقم الصفحة]"},
	} {
		help := clientHelp("casman", test.language)
		if !strings.Contains(help, test.usage) || !strings.Contains(help, test.path) || !strings.Contains(help, test.tui) || !strings.Contains(help, test.token) || !strings.Contains(help, test.page) || strings.Contains(help, "tui.accessible") {
			t.Errorf("%s help omits translated usage or screen-reader path: %q", test.language, help)
		}
	}
	unsupported := clientHelp("casman", "unsupported")
	if !strings.Contains(unsupported, "Usage:") {
		t.Fatalf("unsupported language did not fall back to English: %q", unsupported[:min(len(unsupported), 160)])
	}
	if !strings.Contains(unsupported, "full-screen TUI redraws") || !strings.Contains(unsupported, "Screen readers:") || strings.Contains(unsupported, "tui.accessible") {
		t.Fatalf("English fallback help omits the screen-reader path: %q", unsupported)
	}
}

func TestBootstrapClientLanguagePrecedence(t *testing.T) {
	t.Setenv("LC_ALL", "fr_CA.UTF-8")
	t.Setenv("LANG", "de_DE.UTF-8")
	if got := bootstrapClientLanguage(""); got != "fr" {
		t.Fatalf("environment language = %q, want LC_ALL language fr", got)
	}
	if got := bootstrapClientLanguage("it"); got != "it" {
		t.Fatalf("explicit language = %q, want it", got)
	}
	if got := bootstrapClientLanguage("unsupported"); got != "en" {
		t.Fatalf("unsupported explicit language = %q, want English fallback", got)
	}
}

func TestResolveClientLanguagePrecedence(t *testing.T) {
	t.Setenv("LC_ALL", "de_DE.UTF-8")
	t.Setenv("LANG", "it_IT.UTF-8")
	config := clientConfigFile{"defaults": map[string]any{"lang": "es"}}
	if got := resolveClientLanguage(config, ""); got != "es" {
		t.Fatalf("configured language = %q, want es ahead of environment", got)
	}
	if got := resolveClientLanguage(config, "it"); got != "it" {
		t.Fatalf("explicit language = %q, want it", got)
	}
	config["defaults"] = map[string]any{"lang": "auto"}
	if got := resolveClientLanguage(config, ""); got != "de" {
		t.Fatalf("automatic language = %q, want LC_ALL language de", got)
	}
	config["defaults"] = map[string]any{}
	if got := resolveClientLanguage(config, ""); got != "de" {
		t.Fatalf("unset language = %q, want LC_ALL language de", got)
	}
}

func TestInvalidServerFlagErrorUsesSelectedLanguage(t *testing.T) {
	t.Setenv("CASMAN_SERVER_PRIMARY", "")
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := resolveClientConfig(clientFlags{
		configPath: path,
		serverURL:  "not a URL",
		language:   "es",
		serverSet:  true,
	})
	if err == nil || !strings.Contains(err.Error(), "--server") || !strings.Contains(err.Error(), "válida") {
		t.Fatalf("invalid server flag error = %v, want localized error naming --server", err)
	}
}

func TestClientVersionUsesResolvedLocale(t *testing.T) {
	spanish := clientVersionInfo("casman", "es")
	if !strings.Contains(spanish, "Revisión:") || !strings.Contains(spanish, "Compilado:") || !strings.Contains(spanish, OfficialSite) {
		t.Fatalf("Spanish version output did not translate labels: %q", spanish)
	}
}

func TestPrintVersion_NoPanic(t *testing.T) {
	printVersion("man")
}

func TestSaveClientSetupConfigReplacesValuesFromSetup(t *testing.T) {
	path := testClientConfigProfile(t, "selected")
	if err := saveClientSetupConfig(path, "https://first.example", "first-token"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("config permissions = %o, want 600", info.Mode().Perm())
	}
	config, err := loadClientConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := configValue(config, "server", "primary"); got != "https://first.example" {
		t.Fatalf("saved server = %q", got)
	}
	if got := configValue(config, "auth", "token"); got != "first-token" {
		t.Fatalf("saved token = %q", got)
	}
	if err := saveClientSetupConfig(path, "https://second.example", "second-token"); err != nil {
		t.Fatal(err)
	}
	config, err = loadClientConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := configValue(config, "server", "primary"); got != "https://second.example" {
		t.Fatalf("setup server = %q, want https://second.example", got)
	}
	if got := configValue(config, "auth", "token"); got != "second-token" {
		t.Fatalf("setup token = %q, want second-token", got)
	}
	if err := saveClientSetupConfig(path, "https://third.example", ""); err != nil {
		t.Fatal(err)
	}
	config, err = loadClientConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := configValue(config, "auth", "token"); got != "" {
		t.Fatalf("empty setup token = %q, want cleared token", got)
	}
}

func TestSaveClientSetupConfigDefaultReplacesServerAndToken(t *testing.T) {
	path := testClientConfigProfile(t, "cli")
	if err := saveClientSetupConfig(path, "https://first.example", "first-token"); err != nil {
		t.Fatal(err)
	}
	if err := saveClientSetupConfigDefault(path, "https://default.example", "default-token"); err != nil {
		t.Fatal(err)
	}
	config, err := loadClientConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := configValue(config, "server", "primary"); got != "https://default.example" {
		t.Fatalf("default server = %q", got)
	}
	if got := configValue(config, "auth", "token"); got != "default-token" {
		t.Fatalf("default token = %q", got)
	}
}

func TestSaveClientSetupChoicesHonorsPersistenceOptions(t *testing.T) {
	profilePath := testClientConfigProfile(t, "profile")
	if err := saveClientSetupChoices(profilePath, "https://session.example", "session-token", false, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(profilePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unchecked save created profile: stat err = %v", err)
	}
	defaultPath, err := defaultClientConfigPath()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(defaultPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unchecked save created default config: stat err = %v", err)
	}
	if err := saveClientSetupChoices(profilePath, "https://profile.example", "profile-token", true, true); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{profilePath, defaultPath} {
		config, err := loadClientConfig(path)
		if err != nil {
			t.Fatalf("load setup config %q: %v", path, err)
		}
		if got := configValue(config, "server", "primary"); got != "https://profile.example" {
			t.Errorf("server.primary in %q = %q", path, got)
		}
		if got := configValue(config, "auth", "token"); got != "profile-token" {
			t.Errorf("auth.token in %q = %q", path, got)
		}
	}
}

func TestSaveClientSetupChoicesLeavesExternalConfigUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "external.yml")
	contents := []byte("server:\n  primary: https://existing.example\nauth:\n  token: existing-token\n")
	if err := os.WriteFile(path, contents, 0o640); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveClientSetupChoices(path, "https://setup.example", "setup-token", true, true); err != nil {
		t.Fatalf("save external setup choices: %v", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, contents) || before.Mode() != after.Mode() || !reflect.DeepEqual(testFileOwnership(before), testFileOwnership(after)) {
		t.Fatalf("external config changed: bytesSame=%t modeSame=%t ownerSame=%t", reflect.DeepEqual(got, contents), before.Mode() == after.Mode(), reflect.DeepEqual(testFileOwnership(before), testFileOwnership(after)))
	}
}

func TestTUIDisabledForcesCommandMode(t *testing.T) {
	for _, configured := range []string{"auto", "tui", "gui"} {
		if got := effectiveConfiguredDisplayMode(configured, false); got != "auto" {
			t.Errorf("disabled TUI configured mode %q = %q, want auto detection", configured, got)
		}
	}
	for _, mode := range []string{modeTUI, modeGUI} {
		if got := disableInteractiveModeWhenTUIOff(mode, false); got != modeCLI {
			t.Errorf("disabled TUI selected mode %q, want command mode", got)
		}
	}
	if got := disableInteractiveModeWhenTUIOff(modePlain, false); got != modePlain {
		t.Fatalf("disabled TUI changed plain mode to %q", got)
	}
}

func TestCLIExitCodeMapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"usage", usageError("bad flags"), 2},
		{"validation", &api.ResponseError{StatusCode: 400, Code: "VALIDATION_FAILED"}, 65},
		{"not found", &api.ResponseError{StatusCode: 404, Code: "NOT_FOUND"}, 66},
		{"authentication", &api.ResponseError{StatusCode: 401, Code: "UNAUTHORIZED"}, 77},
		{"permission", &api.ResponseError{StatusCode: 403, Code: "FORBIDDEN"}, 77},
		{"connection", fmt.Errorf("request: %w", &url.Error{Op: "Get", URL: "https://example.test", Err: errors.New("unreachable")}), 69},
		{"general", errors.New("unexpected failure"), 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := cliExitCode(tc.err); got != tc.want {
				t.Fatalf("cliExitCode() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestPrintCLIErrorUsesSelectedLanguage(t *testing.T) {
	tests := []struct {
		language string
		want     string
		err      error
	}{
		{language: "en", want: "cannot connect to server", err: &url.Error{Op: "Get", URL: "https://example.test", Err: errors.New("unreachable")}},
		{language: "es", want: "no se puede conectar al servidor", err: &url.Error{Op: "Get", URL: "https://example.test", Err: errors.New("unreachable")}},
		{language: "fr", want: "connexion au serveur impossible", err: &url.Error{Op: "Get", URL: "https://example.test", Err: errors.New("unreachable")}},
		{language: "de", want: "Verbindung zum Server", err: &url.Error{Op: "Get", URL: "https://example.test", Err: errors.New("unreachable")}},
		{language: "it", want: "impossibile connettersi al server", err: &url.Error{Op: "Get", URL: "https://example.test", Err: errors.New("unreachable")}},
		{language: "ar", want: "تعذر الاتصال بالخادم", err: &url.Error{Op: "Get", URL: "https://example.test", Err: errors.New("unreachable")}},
	}
	for _, tt := range tests {
		t.Run(tt.language, func(t *testing.T) {
			var output string
			captureClientStderr(t, func() {
				if got := printCLIError(tt.err, "https://example.test", tt.language); got != 69 {
					t.Fatalf("printCLIError() = %d, want 69", got)
				}
			}, &output)
			if !strings.Contains(output, tt.want) || !strings.Contains(output, "https://example.test") {
				t.Fatalf("localized error = %q, want %q and server URL", output, tt.want)
			}
		})
	}
	var authOutput string
	captureClientStderr(t, func() {
		if got := printCLIError(&api.ResponseError{StatusCode: 401, Code: "UNAUTHORIZED"}, "", "es"); got != 77 {
			t.Fatalf("authentication exit code = %d, want 77", got)
		}
	}, &authOutput)
	if !strings.Contains(authOutput, "falló la autenticación") || strings.Contains(authOutput, "authentication failed") {
		t.Fatalf("authentication error was not localized: %q", authOutput)
	}
}

func TestNoServerConfiguredMessageUsesSelectedLanguage(t *testing.T) {
	tests := []struct {
		language string
		want     string
	}{
		{language: "en", want: "no server configured"},
		{language: "es", want: "no hay ningún servidor configurado"},
		{language: "fr", want: "aucun serveur configuré"},
		{language: "de", want: "Kein Server konfiguriert"},
		{language: "it", want: "nessun server configurato"},
		{language: "ar", want: "لم يتم إعداد أي خادم"},
	}
	for _, tt := range tests {
		t.Run(tt.language, func(t *testing.T) {
			for _, commandProvided := range []bool{false, true} {
				message := noServerConfiguredMessage("casman-cli", "/private/cli.yml", commandProvided, tt.language, []string{"https://tried.example"})
				if !strings.Contains(message, tt.want) || !strings.Contains(message, "casman-cli --server https://your-server.example.com") {
					t.Errorf("message (command=%t) = %q, want localized guidance and binary name", commandProvided, message)
				}
				if !commandProvided && !strings.Contains(message, "/private/cli.yml") {
					t.Errorf("no-command message = %q, want config path", message)
				}
				if commandProvided && !strings.Contains(message, "future commands") && tt.language == "en" {
					t.Errorf("command message = %q, want persistence guidance", message)
				}
				if !strings.Contains(message, "https://tried.example") {
					t.Errorf("message (command=%t) omitted tried server candidates: %q", commandProvided, message)
				}
			}
		})
	}
}

func captureClientStderr(t *testing.T, action func(), output *string) {
	t.Helper()
	original := os.Stderr
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = write
	action()
	if err := write.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stderr = original
	content, err := io.ReadAll(read)
	if err != nil {
		t.Fatal(err)
	}
	if err := read.Close(); err != nil {
		t.Fatal(err)
	}
	*output = string(content)
}

func TestExecuteCLIUsageErrorsReturnTwo(t *testing.T) {
	for _, args := range [][]string{{"man"}, {"search"}, {"whatis"}, {"apropos"}} {
		if got := executeCLI(&cmd.Config{}, args, "casman-cli"); got != 2 {
			t.Errorf("executeCLI(%v) = %d, want 2", args, got)
		}
	}
}

func TestExecuteCLIUsageOutputUsesSelectedLanguage(t *testing.T) {
	config := &cmd.Config{Language: "es"}
	var output string
	captureClientStderr(t, func() {
		if code := executeCLI(config, []string{"search"}, "casman-cli"); code != 2 {
			t.Fatalf("executeCLI() = %d, want usage exit 2", code)
		}
	}, &output)
	if !strings.Contains(output, "Uso: casman-cli search CONSULTA") || strings.Contains(output, "Usage:") {
		t.Fatalf("usage output was not localized: %q", output)
	}
}
