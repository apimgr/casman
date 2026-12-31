package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/client/cmd"
	"github.com/apimgr/casman/src/common/i18n"
)

func TestResolveClientConfigPath(t *testing.T) {
	base := t.TempDir()
	t.Setenv("HOME", base)
	t.Setenv("USERPROFILE", base)
	t.Setenv("APPDATA", base)
	defaultPath, err := defaultClientConfigPath()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := resolveClientConfigPath(""); err != nil || got != defaultPath {
		t.Fatalf("resolve default = %q, %v; want %q", got, err, defaultPath)
	}
	if got, err := resolveClientConfigPath("staging"); err != nil || got != filepath.Join(filepath.Dir(defaultPath), "staging.yml") {
		t.Fatalf("resolve profile = %q, %v", got, err)
	}
	if got, err := resolveClientConfigPath(filepath.Join(base, "custom.yaml")); err != nil || got != filepath.Join(base, "custom.yaml") {
		t.Fatalf("resolve absolute path = %q, %v", got, err)
	}
	if got, err := resolveClientConfigPath(filepath.Join(base, "custom.json")); err != nil || got != filepath.Join(base, "custom.json") {
		t.Fatalf("resolve explicit extension = %q, %v", got, err)
	}
	if got, err := resolveClientConfigPath("~"); err != nil || got != base+".yml" {
		t.Fatalf("resolve home config path = %q, %v; want %q", got, err, base+".yml")
	}
	if err := os.MkdirAll(filepath.Dir(defaultPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(defaultPath), "profile.yaml"), []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveClientConfigPath("profile"); err != nil || got != filepath.Join(filepath.Dir(defaultPath), "profile.yaml") {
		t.Fatalf("resolve YAML profile = %q, %v", got, err)
	}
}

func TestClientHomePathPrefixes(t *testing.T) {
	for _, test := range []struct {
		path    string
		windows bool
		want    bool
	}{
		{"~/config.yml", false, true},
		{`~\config.yml`, true, true},
		{`~\config.yml`, false, false},
		{"config.yml", true, false},
	} {
		if got := hasClientHomePrefix(test.path, test.windows); got != test.want {
			t.Errorf("hasClientHomePrefix(%q, %t) = %t, want %t", test.path, test.windows, got, test.want)
		}
	}
	home := filepath.Join("home", "operator")
	if got, want := expandClientHomePrefix(`~\logs\cli.log`, home, true), filepath.Join(home, "logs", "cli.log"); got != want {
		t.Errorf("expandClientHomePrefix(Windows log path) = %q, want %q", got, want)
	}
	if got, want := expandClientHomePrefix("~/logs/cli.log", home, false), filepath.Join(home, "logs", "cli.log"); got != want {
		t.Errorf("expandClientHomePrefix(Unix log path) = %q, want %q", got, want)
	}
}

func TestMissingWindowsEnvironmentErrorsUseSelectedLanguage(t *testing.T) {
	for _, name := range []string{"APPDATA", "LOCALAPPDATA"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "")
			_, err := clientRequiredEnv(name)
			var missingEnv clientEnvUnsetError
			if !errors.As(err, &missingEnv) || string(missingEnv) != name {
				t.Fatalf("clientRequiredEnv(%q) error = %v, want missing environment error", name, err)
			}
			for language, want := range map[string]string{
				"en": "The required Windows environment variable " + name + " is not configured.",
				"es": "La variable de entorno de Windows " + name + " requerida no está configurada.",
				"fr": "La variable d’environnement Windows requise " + name + " n’est pas configurée.",
				"de": "Die erforderliche Windows-Umgebungsvariable " + name + " ist nicht konfiguriert.",
				"it": "La variabile di ambiente Windows richiesta " + name + " non è configurata.",
				"ar": "متغير بيئة Windows المطلوب " + name + " غير مُعد.",
			} {
				if got := clientGenericError(language, err); !strings.Contains(got, want) || strings.Contains(got, name+" is not set") {
					t.Errorf("clientGenericError(%q) = %q, want translated message %q", language, got, want)
				}
			}
		})
	}
}

func TestClientConfigDirectoryErrorUsesSelectedLanguage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	_, _, err := resolveCLIConfig([]string{"--config", path, "--lang", "es", "health"})
	if err == nil {
		t.Fatal("directory was accepted as a CLI config file")
	}
	got := clientGenericError("es", err)
	if !strings.Contains(got, "El archivo de configuración CLI "+path+" debe ser un archivo regular") || strings.Contains(got, "must be a regular file") {
		t.Fatalf("localized config path error = %q", got)
	}
}

func TestClientConfigGroupWritableErrorUsesSelectedLanguage(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix config permission checks do not apply on Windows")
	}
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte("server:\n  url: https://configured.example\n"), 0o664); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o664); err != nil {
		t.Fatal(err)
	}
	_, _, err := resolveCLIConfig([]string{"--config", path, "--lang", "es", "health"})
	if err == nil {
		t.Fatal("group-writable CLI config was accepted")
	}
	got := clientGenericError("es", err)
	want := "No se pudo leer el archivo de configuración CLI " + path
	if !strings.Contains(got, want) || strings.Contains(got, "writable by group or others") {
		t.Fatalf("localized config permission error = %q, want %q", got, want)
	}
}

func TestClientConfigWriteErrorUsesSelectedLanguage(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(parent, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, "config.yml")
	_, err := createClientConfig(path, defaultClientConfig())
	if err == nil {
		t.Fatal("config creation unexpectedly succeeded below a file")
	}
	got := clientGenericError("es", err)
	want := "No se pudo escribir de forma segura el archivo de configuración CLI " + path
	if !strings.Contains(got, want) || strings.Contains(got, "create CLI config directory") {
		t.Fatalf("localized config write error = %q, want %q", got, want)
	}
}

func TestClientConfigSaveSymlinkErrorUsesSelectedLanguage(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.yml")
	path := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(target, []byte("server:\n  url: https://configured.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	err := saveClientConfig(path, defaultClientConfig())
	if err == nil {
		t.Fatal("symlink config path was accepted for saving")
	}
	got := clientGenericError("es", err)
	if !strings.Contains(got, "El archivo de configuración CLI "+path+" debe ser un archivo regular sin enlace simbólico") || strings.Contains(got, "regular non-symlink file") {
		t.Fatalf("localized config save path error = %q", got)
	}
}

func TestMissingSelectedClientConfigErrorUsesSelectedLanguage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.yml")
	_, _, err := resolveCLIConfig([]string{"--config", path, "--lang", "es", "health"})
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing selected config error = %v, want file-not-found cause", err)
	}
	got := clientGenericError("es", err)
	if !strings.Contains(got, "No se pudo leer el archivo de configuración CLI "+path) || strings.Contains(got, "read CLI config") {
		t.Fatalf("localized missing config error = %q", got)
	}
}

func TestMissingSelectedProfileInDefaultConfigDirectoryDoesNotFallBack(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("USERPROFILE", root)
	t.Setenv("APPDATA", filepath.Join(root, "Roaming"))
	defaultPath, err := defaultClientConfigPath()
	if err != nil {
		t.Fatal(err)
	}
	profilePath, err := resolveClientConfigPath("missing-profile")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(profilePath) != filepath.Dir(defaultPath) {
		t.Fatalf("profile path %q is outside default config directory %q", profilePath, filepath.Dir(defaultPath))
	}
	_, _, err = resolveCLIConfig([]string{"--config", "missing-profile", "--lang", "es", "health"})
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing selected profile error = %v, want file-not-found cause", err)
	}
	got := clientGenericError("es", err)
	if !strings.Contains(got, "No se pudo leer el archivo de configuración CLI "+profilePath) {
		t.Fatalf("localized selected profile error = %q", got)
	}

	cfg, _, err := resolveCLIConfig([]string{"--lang", "es", "health"})
	if err != nil {
		t.Fatalf("implicit default config fallback returned error: %v", err)
	}
	if cfg.ConfigPath != defaultPath {
		t.Fatalf("implicit config path = %q, want %q", cfg.ConfigPath, defaultPath)
	}
	info, err := os.Stat(defaultPath)
	if err != nil {
		t.Fatalf("implicit default config was not created: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("implicit default config mode = %o, want 600", info.Mode().Perm())
	}
	stored, err := loadClientConfig(defaultPath)
	if err != nil {
		t.Fatalf("load created implicit default config: %v", err)
	}
	if configValue(stored, "output", "format") != "table" {
		t.Fatalf("created implicit default config lacks documented defaults: %#v", stored)
	}
}

func TestResolveCLIConfigPrecedenceAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  url: https://configured.example\nauth:\n  token: configured-token\noutput:\n  format: json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_SERVER_PRIMARY", "https://environment.example")
	t.Setenv("CASMAN_TOKEN", "environment-token")
	t.Setenv("TOKEN", "generic-token")
	cfg, args, err := resolveCLIConfig([]string{"--config", path, "--server", " https://flag.example ", "--token", " flag-token ", "search", "man"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServerURL != "https://flag.example" || cfg.Token != "flag-token" {
		t.Fatalf("resolved config = %#v", cfg)
	}
	if len(args) != 2 || args[0] != "search" || args[1] != "man" {
		t.Fatalf("command args = %#v", args)
	}
	stored, err := loadClientConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if configValue(stored, "server", "url") != "https://configured.example" || configValue(stored, "auth", "token") != "configured-token" {
		t.Fatalf("valid settings were overwritten: %#v", stored)
	}
	if format, ok := configSection(stored, "output")["format"]; !ok || format != "json" {
		t.Fatalf("unrelated config was not preserved: %#v", stored)
	}
}

func TestResolveCLIConfigRejectsInvalidServerFlag(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  url: https://configured.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_SERVER_PRIMARY", "")
	if _, _, err := resolveCLIConfig([]string{"--config", path, "--server", "not a URL", "health"}); err == nil || !strings.Contains(err.Error(), "--server") {
		t.Fatalf("invalid server flag error = %v, want an error naming --server", err)
	}
}

func TestResolveCLIConfigDefersOfficialSiteUntilVerification(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  url: \"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_SERVER_PRIMARY", "")
	previous := OfficialSite
	OfficialSite = "https://project-homepage.example"
	t.Cleanup(func() { OfficialSite = previous })
	cfg, _, err := resolveCLIConfig([]string{"--config", path})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServerURL != "" {
		t.Fatalf("CLI inferred server from official site metadata: %q", cfg.ServerURL)
	}
}

func TestResolveCLIConfigEnvironmentAndUnsetValues(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path, err := defaultClientConfigPath()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_SERVER_PRIMARY", "https://environment.example")
	t.Setenv("CASMAN_TOKEN", "environment-token")
	cfg, _, err := resolveCLIConfig([]string{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServerURL != "https://environment.example" || cfg.Token != "environment-token" {
		t.Fatalf("resolved config = %#v", cfg)
	}
	stored, err := loadClientConfig(path)
	if err != nil {
		t.Fatalf("load created default config: %v", err)
	}
	if configValue(stored, "server", "url") != "" || configValue(stored, "auth", "token") != "" {
		t.Fatalf("environment-only values were persisted into default config: %#v", stored)
	}
}

func TestResolveCLIConfigConnectionSettingsAndTokenFile(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "cli.yml")
	if err := os.WriteFile(filepath.Join(dir, "token.txt"), []byte("file-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	data := "server:\n  url: https://configured.example\n  api_version: v2\n  timeout: 5s\n  retry: 2\n  retry_delay: 10ms\nauth:\n  token_file: token.txt\n"
	if err := os.WriteFile(configPath, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_SERVER_PRIMARY", "")
	t.Setenv("CASMAN_SERVER_API_VERSION", "")
	t.Setenv("CASMAN_SERVER_TIMEOUT", "")
	t.Setenv("CASMAN_SERVER_RETRY", "")
	t.Setenv("CASMAN_SERVER_RETRY_DELAY", "")
	t.Setenv("CASMAN_TOKEN", "")
	t.Setenv("TOKEN", "")
	t.Setenv("CASMAN_TOKEN_FILE", "")
	cfg, _, err := resolveCLIConfig([]string{"--config", configPath})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.APIVersion != "v2" || cfg.Timeout.String() != "5s" || cfg.Retries != 2 || cfg.RetryDelay.String() != "10ms" || cfg.Token != "file-token" {
		t.Fatalf("resolved settings = %#v", cfg)
	}
}

func TestResolveCLIConfigTokenEnvironmentPrecedence(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "cli.yml")
	tokenPath := filepath.Join(directory, "token.txt")
	if err := os.WriteFile(tokenPath, []byte("file-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("auth:\n  token: config-token\n  token_file: token.txt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name         string
		projectToken string
		genericToken string
		wantToken    string
	}{
		{name: "project variable wins", projectToken: "project-token", genericToken: "generic-token", wantToken: "project-token"},
		{name: "generic token is fallback", genericToken: "generic-token", wantToken: "generic-token"},
		{name: "token file precedes config token", wantToken: "file-token"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("CASMAN_TOKEN", test.projectToken)
			t.Setenv("TOKEN", test.genericToken)
			cfg, _, err := resolveCLIConfig([]string{"--config", configPath, "health"})
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Token != test.wantToken {
				t.Fatalf("resolved token = %q, want %q", cfg.Token, test.wantToken)
			}
			stored, err := loadClientConfig(configPath)
			if err != nil {
				t.Fatal(err)
			}
			if configValue(stored, "auth", "token") != "config-token" {
				t.Fatalf("environment token changed saved config: %#v", stored)
			}
		})
	}
}

func TestResolveCLIConfigTokenFileFlagPrecedence(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "cli.yml")
	tokenPath := filepath.Join(directory, "flag-token.txt")
	if err := os.WriteFile(tokenPath, []byte("file-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("server:\n  url: https://configured.example\nauth:\n  token: config-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_TOKEN", "environment-token")
	t.Setenv("TOKEN", "generic-token")
	t.Setenv("CASMAN_TOKEN_FILE", "")
	cfg, _, err := resolveCLIConfig([]string{"--config", configPath, "--token-file", tokenPath, "health"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Token != "file-token" {
		t.Fatalf("--token-file resolved token = %q", cfg.Token)
	}
	cfg, _, err = resolveCLIConfig([]string{"--config", configPath, "--token-file", tokenPath, "--token", "flag-token", "health"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Token != "flag-token" {
		t.Fatalf("--token did not take precedence over --token-file: %q", cfg.Token)
	}
}

func TestResolveCLIConfigOutputPreferencesAndPrecedence(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  url: https://configured.example\noutput:\n  format: json\nterminal:\n  pager: always\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_OUTPUT_FORMAT", "plain")
	cfg, _, err := resolveCLIConfig([]string{"--config", configPath, "--format", "table", "health"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Format != "table" || cfg.PagerMode != "always" {
		t.Fatalf("flag output preferences = format %q pager %q", cfg.Format, cfg.PagerMode)
	}
	cfg, _, err = resolveCLIConfig([]string{"--config", configPath, "health"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Format != "plain" || cfg.PagerMode != "always" {
		t.Fatalf("environment output preferences = format %q pager %q", cfg.Format, cfg.PagerMode)
	}
	cfg, _, err = resolveCLIConfig([]string{"--config", configPath, "health"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PagerMode != "always" {
		t.Fatalf("configured pager mode = %q, want always", cfg.PagerMode)
	}
}

func TestResolveCLIConfigPagerModes(t *testing.T) {
	for _, test := range []struct {
		configured string
		want       string
	}{{"auto", "auto"}, {"always", "always"}, {"never", "never"}, {"yes", "always"}, {"no", "never"}} {
		t.Run(test.configured, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "cli.yml")
			content := "server:\n  url: https://configured.example\nterminal:\n  pager: " + test.configured + "\n"
			if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, _, err := resolveCLIConfig([]string{"--config", configPath, "health"})
			if err != nil {
				t.Fatalf("resolve CLI config: %v", err)
			}
			if cfg.PagerMode != test.want {
				t.Fatalf("pager mode = %q, want %q", cfg.PagerMode, test.want)
			}
		})
	}
}

func TestResolveCLIConfigIgnoresOutputUnderDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  url: https://configured.example\ndefaults:\n  output: plain\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_OUTPUT_FORMAT", "")
	cfg, _, err := resolveCLIConfig([]string{"--config", path})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Format != "table" {
		t.Fatalf("defaults.output changed output.format to %q, want the compiled default table", cfg.Format)
	}
}

func TestResolveCLIConfigSearchLimitPrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  url: https://configured.example\ndefaults:\n  limit: 15\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_LIMIT", "10")
	cfg, _, err := resolveCLIConfig([]string{"--config", path})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Limit != 15 {
		t.Fatalf("config limit = %d, want 15", cfg.Limit)
	}
	cfg, _, err = resolveCLIConfig([]string{"--config", path})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Limit != 15 {
		t.Fatalf("unlisted environment variable changed limit to %d, want 15", cfg.Limit)
	}
	cfg, args, err := resolveCLIConfig([]string{"--config", path, "--limit", "7", "search", "ls"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Limit != 7 || len(args) != 2 || args[0] != "search" || args[1] != "ls" {
		t.Fatalf("flag config = limit %d, args %#v", cfg.Limit, args)
	}
	for _, args := range [][]string{{"--config", path, "--limit", "0"}, {"--config", path, "--limit=bad"}} {
		if _, _, err := resolveCLIConfig(args); err == nil {
			t.Fatalf("accepted invalid limit flag in %#v", args)
		}
	}
}

func TestResolveCLIConfigColorQuietAndVerbosePrecedence(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  url: https://configured.example\noutput:\n  quiet: false\n  verbose: false\nterminal:\n  color: no\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_OUTPUT_COLOR", "no")
	t.Setenv("CASMAN_OUTPUT_QUIET", "yes")
	t.Setenv("CASMAN_OUTPUT_VERBOSE", "yes")
	cfg, _, err := resolveCLIConfig([]string{"--config", configPath, "--color=yes", "health"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Color || cfg.Quiet || cfg.Verbose {
		t.Fatalf("resolved color/quiet/verbose = %v/%v/%v", cfg.Color, cfg.Quiet, cfg.Verbose)
	}
	cfg, _, err = resolveCLIConfig([]string{"--config", configPath, "health"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Color || cfg.Quiet || cfg.Verbose {
		t.Fatalf("environment/config color/quiet/verbose = %v/%v/%v", cfg.Color, cfg.Quiet, cfg.Verbose)
	}
}

func TestResolveCLIConfigColorEnvironmentPrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  url: https://configured.example\nterminal:\n  color: no\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_OUTPUT_COLOR", "yes")
	t.Setenv("NO_COLOR", "1")
	cfg, _, err := resolveCLIConfig([]string{"--config", path})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Color {
		t.Fatal("CASMAN_OUTPUT_COLOR=yes enabled color on a non-terminal stream")
	}
	cfg, _, err = resolveCLIConfig([]string{"--config", path, "--color=no"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Color {
		t.Fatal("--color=no did not override CASMAN_OUTPUT_COLOR")
	}
	t.Setenv("CASMAN_OUTPUT_COLOR", "invalid")
	if _, _, err := resolveCLIConfig([]string{"--config", path}); err == nil {
		t.Fatal("invalid CASMAN_OUTPUT_COLOR was accepted")
	}
}

func TestResolveCLIConfigEmojiPreference(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  url: https://configured.example\nterminal:\n  emoji: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_OUTPUT_EMOJI", "true")
	cfg, _, err := resolveCLIConfig([]string{"--config", path})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Emoji || !cfg.EmojiSet {
		t.Fatalf("environment emoji preference = %v/%v, want true/true", cfg.Emoji, cfg.EmojiSet)
	}
	t.Setenv("CASMAN_OUTPUT_EMOJI", "")
	cfg, _, err = resolveCLIConfig([]string{"--config", path})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Emoji || !cfg.EmojiSet {
		t.Fatalf("configured emoji preference = %v/%v, want false/true", cfg.Emoji, cfg.EmojiSet)
	}
}

func TestResolveCLIConfigTUIOptions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  url: https://configured.example\ntui:\n  enabled: false\n  theme: light\n  mouse: false\n  unicode: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_TUI_ENABLED", "yes")
	t.Setenv("CASMAN_TUI_THEME", "system")
	t.Setenv("CASMAN_TUI_MOUSE", "yes")
	t.Setenv("CASMAN_TUI_UNICODE", "yes")
	cfg, _, err := resolveCLIConfig([]string{"--config", path})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TUIEnabled || cfg.TUITheme != "light" || cfg.TUIMouse || cfg.TUIUnicode {
		t.Fatalf("resolved TUI preferences = %#v", cfg)
	}
	t.Setenv("CASMAN_TUI_THEME", "neon")
	if _, _, err := resolveCLIConfig([]string{"--config", path}); err != nil {
		t.Fatalf("unlisted TUI environment variable was read: %v", err)
	}
}

func TestResolveCLIConfigCacheSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  url: https://configured.example\ncache:\n  response_expiry: 2m\n  max_size: 2MB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_CACHE_ENABLED", "yes")
	t.Setenv("CASMAN_CACHE_TTL", "3s")
	t.Setenv("CASMAN_CACHE_MAX_SIZE", "4MB")
	cfg, _, err := resolveCLIConfig([]string{"--config", path})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.CacheEnabled || cfg.CacheTTL != 2*time.Minute || cfg.CacheMaxBytes != 2<<20 {
		t.Fatalf("resolved cache settings = enabled %v, TTL %s, max %d", cfg.CacheEnabled, cfg.CacheTTL, cfg.CacheMaxBytes)
	}
	if cfg.CacheDir == "" {
		t.Fatal("resolved cache directory is empty")
	}
}

func TestResolveCLIConfigCacheExpiryZeroDisablesCache(t *testing.T) {
	for _, test := range []struct {
		value string
		want  time.Duration
	}{{"0", 0}, {"0s", 0}, {"5", 5 * time.Minute}} {
		path := filepath.Join(t.TempDir(), "cli.yml")
		body := "server:\n  url: https://configured.example\ncache:\n  response_expiry: " + test.value + "\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, _, err := resolveCLIConfig([]string{"--config", path})
		if err != nil {
			t.Fatalf("resolve cache expiry %q: %v", test.value, err)
		}
		if cfg.CacheEnabled != (test.want > 0) || cfg.CacheTTL != test.want {
			t.Fatalf("cache expiry %q produced enabled=%v TTL=%s, want enabled=%v TTL=%s", test.value, cfg.CacheEnabled, cfg.CacheTTL, test.want > 0, test.want)
		}
	}
}

func TestParseClientSize(t *testing.T) {
	for _, test := range []struct {
		input string
		want  int64
	}{
		{"100", 100}, {"1KB", 1 << 10}, {"2MB", 2 << 20}, {"3GB", 3 << 30}, {"4B", 4},
	} {
		got, err := parseClientSize(test.input)
		if err != nil || got != test.want {
			t.Errorf("parseClientSize(%q) = %d, %v; want %d", test.input, got, err, test.want)
		}
	}
	for _, input := range []string{"", "0", "-1", "3XB", "9223372036854775807GB"} {
		if _, err := parseClientSize(input); err == nil {
			t.Errorf("parseClientSize(%q) succeeded", input)
		}
	}
}

func TestClientConfigDurationAndSizeErrorsUseSelectedLanguage(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
		want string
	}{
		{name: "duration", body: "cache:\n  response_expiry: not-a-duration\n", want: "cache.response_expiry debe ser una duración positiva"},
		{name: "size", body: "cache:\n  max_size: not-a-size\n", want: "cache.max_size debe ser un tamaño positivo"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("CASMAN_CACHE_TTL", "")
			t.Setenv("CASMAN_CACHE_MAX_SIZE", "")
			t.Setenv("CASMAN_SERVER_TIMEOUT", "")
			t.Setenv("CASMAN_SERVER_RETRY_DELAY", "")
			path := filepath.Join(t.TempDir(), "cli.yml")
			if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, _, err := resolveCLIConfig([]string{"--config", path, "--lang", "es"})
			if err == nil || !strings.Contains(err.Error(), test.want) || strings.Contains(err.Error(), "invalid duration") || strings.Contains(err.Error(), "invalid positive byte size") {
				t.Fatalf("localized config error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestClientBooleanConfigErrorsUseSelectedLanguage(t *testing.T) {
	for _, test := range []struct {
		setting string
		value   string
	}{
		{setting: "terminal.emoji", value: "terminal:\n  emoji: not-a-bool\n"},
		{setting: "output.quiet", value: "output:\n  quiet: not-a-bool\n"},
		{setting: "output.verbose", value: "output:\n  verbose: not-a-bool\n"},
		{setting: "tui.enabled", value: "tui:\n  enabled: not-a-bool\n"},
		{setting: "tui.mouse", value: "tui:\n  mouse: not-a-bool\n"},
		{setting: "tui.unicode", value: "tui:\n  unicode: not-a-bool\n"},
		{setting: "debug", value: "debug: not-a-bool\n"},
		{setting: "update.auto_install", value: "update:\n  auto_install: not-a-bool\n"},
	} {
		t.Run(test.setting, func(t *testing.T) {
			t.Setenv("CASMAN_OUTPUT_EMOJI", "")
			t.Setenv("CASMAN_DEBUG", "")
			t.Setenv("CASMAN_SERVER_PRIMARY", "")
			path := filepath.Join(t.TempDir(), "cli.yml")
			body := "server:\n  url: https://configured.example\n" + test.value
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, _, err := resolveCLIConfig([]string{"--config", path, "--lang", "es"})
			want := "El valor booleano \"not-a-bool\" no es válido para " + test.setting + "."
			if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "invalid boolean value") {
				t.Fatalf("localized boolean config error = %v, want %q", err, want)
			}
		})
	}
}

func TestResolveCLIConfigLoggingSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  url: https://configured.example\nlogging:\n  level: debug\n  file: logs/cli.log\n  rotate: daily,2MB\n  retention: 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASMAN_LOGGING_LEVEL", "info")
	t.Setenv("CASMAN_LOGGING_ROTATE", "monthly,3MB")
	t.Setenv("CASMAN_LOGGING_KEEP", "4w")
	cfg, _, err := resolveCLIConfig([]string{"--config", path})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogLevel != "debug" || cfg.LogRotate != "daily,2MB" || cfg.LogKeep != "3" {
		t.Fatalf("resolved logging settings = level %q, rotate %q, keep %q", cfg.LogLevel, cfg.LogRotate, cfg.LogKeep)
	}
	if cfg.LogFile != filepath.Join(filepath.Dir(path), "logs", "cli.log") {
		t.Fatalf("resolved log file = %q", cfg.LogFile)
	}
}

func TestResolveCLIConfigLanguageAndDebug(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  url: https://configured.example\ndebug: false\ndefaults:\n  lang: de\nlogging:\n  level: warn\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LANG", "fr_FR.UTF-8")
	t.Setenv("CASMAN_DEBUG", "false")
	cfg, args, err := resolveCLIConfig([]string{"--config", path, "--lang", "it", "--debug", "health"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Language != "it" || !cfg.Debug || cfg.LogLevel != "debug" {
		t.Fatalf("resolved language/debug/log level = %q/%v/%q", cfg.Language, cfg.Debug, cfg.LogLevel)
	}
	if len(args) != 1 || args[0] != "health" {
		t.Fatalf("args after global flags = %#v", args)
	}
	cfg, _, err = resolveCLIConfig([]string{"--config", path})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Language != "de" || cfg.Debug {
		t.Fatalf("environment preferences = language %q, debug %v", cfg.Language, cfg.Debug)
	}
	if got := detectClientLanguage("fr-FR.UTF-8"); got != "fr" {
		t.Fatalf("detectClientLanguage() = %q, want fr", got)
	}
}

func TestInsecureCredentialConfigWarningUsesResolvedLanguage(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows ACLs are not represented by Unix permission bits")
	}

	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("defaults:\n  lang: es\nauth:\n  token: example-token\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	originalStderr := os.Stderr
	os.Stderr = writer
	defer func() { os.Stderr = originalStderr }()
	_, loadErr := loadClientConfig(path, "fr")
	_ = writer.Close()
	os.Stderr = originalStderr
	warning, readErr := io.ReadAll(reader)
	_ = reader.Close()
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if readErr != nil {
		t.Fatal(readErr)
	}
	if got := string(warning); !strings.Contains(got, "Avertissement :") || !strings.Contains(got, path) {
		t.Fatalf("warning = %q, want French warning containing config path", got)
	} else if strings.Contains(got, "Warning:") {
		t.Fatalf("warning contains untranslated English text: %q", got)
	}
}

func TestResolveCLIConfigUpdateAutoUsesSharedBooleanValues(t *testing.T) {
	t.Setenv("CASMAN_UPDATE_AUTO", "")
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  url: https://configured.example\nupdate:\n  auto_install: yep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := resolveCLIConfig([]string{"--config", path})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AutoUpdate {
		t.Fatal("truthy update.auto_install value was not enabled")
	}
	t.Setenv("CASMAN_UPDATE_AUTO", "disabled")
	cfg, _, err = resolveCLIConfig([]string{"--config", path})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AutoUpdate {
		t.Fatal("unlisted update environment variable overrode config")
	}
	t.Setenv("CASMAN_UPDATE_AUTO", "sometimes")
	if _, _, err := resolveCLIConfig([]string{"--config", path}); err != nil {
		t.Fatalf("unlisted update environment variable was read: %v", err)
	}
}

func TestResolveCLIConfigLocaleFallbacks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("defaults:\n  lang: auto\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LC_ALL", "it_IT.UTF-8")
	t.Setenv("LANG", "de_DE.UTF-8")
	cfg, _, err := resolveCLIConfig([]string{"--config", path})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Language != "it" {
		t.Fatalf("LC_ALL language = %q, want it", cfg.Language)
	}
	cfg, _, err = resolveCLIConfig([]string{"--config", path, "--lang", "unsupported"})
	if err != nil {
		t.Fatalf("unsupported --lang returned error: %v", err)
	}
	if cfg.Language != "en" {
		t.Fatalf("unsupported --lang = %q, want English fallback", cfg.Language)
	}
}

func TestResolveCLIConfigRejectsInvalidOutputFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  url: https://configured.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveCLIConfig([]string{"--config", path, "--lang", "es", "--format", "xml", "health"}); err == nil {
		t.Fatal("invalid output format was accepted")
	} else if !strings.Contains(err.Error(), "El valor de --format no es válido") {
		t.Fatalf("invalid output format did not use the selected language: %v", err)
	}
}

func TestValidServerURL(t *testing.T) {
	for _, value := range []string{"https://example.com", "http://localhost:64580"} {
		if !validServerURL(value) {
			t.Errorf("validServerURL(%q) = false", value)
		}
	}
	for _, value := range []string{"", "example.com", "ftp://example.com", "https://user:pass@example.com"} {
		if validServerURL(value) {
			t.Errorf("validServerURL(%q) = true", value)
		}
	}
}

func TestLoadClientConfigRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.yml")
	link := filepath.Join(dir, "cli.yml")
	if err := os.WriteFile(target, []byte("server:\n  url: https://example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := loadClientConfig(link); err == nil {
		t.Fatal("loadClientConfig accepted a symlink")
	}
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("target permissions = %04o, want 0644", info.Mode().Perm())
	}
}

func TestExternalClientConfigIsReadOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix file ownership and permission bits are unavailable on Windows")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	externalDir := t.TempDir()
	path := filepath.Join(externalDir, "external.yml")
	contents := []byte("server:\n  url: https://configured.example\nauth:\n  token: existing-token\n")
	if err := os.WriteFile(path, contents, 0o640); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadClientConfig(path); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	beforeStat := reflect.ValueOf(before.Sys()).Elem()
	afterStat := reflect.ValueOf(after.Sys()).Elem()
	ownerSame := true
	for _, field := range []string{"Uid", "Gid"} {
		beforeValue, afterValue := beforeStat.FieldByName(field), afterStat.FieldByName(field)
		if beforeValue.IsValid() && afterValue.IsValid() {
			ownerSame = ownerSame && reflect.DeepEqual(beforeValue.Interface(), afterValue.Interface())
		}
	}
	if !reflect.DeepEqual(got, contents) || before.Mode() != after.Mode() || !ownerSame {
		t.Fatalf("external config changed during load: bytes=%t mode=%04o->%04o ownerSame=%t", reflect.DeepEqual(got, contents), before.Mode().Perm(), after.Mode().Perm(), ownerSame)
	}
}

func TestExternalClientConfigIsNeverPersistedByFlagsOrSetup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "external.yml")
	contents := []byte("server:\n  url: https://configured.example\nauth:\n  token: existing-token\n")
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveServerFlagIfUnset(path, "https://flag.example"); err != nil {
		t.Fatalf("save external server flag: %v", err)
	}
	if err := persistValidatedTokenFlag(clientFlags{tokenSet: true}, &cmd.Config{
		ConfigPath: path, ServerURL: "https://configured.example", Token: "own_12345678901234567890123456789012",
	}); err != nil {
		t.Fatalf("persist external token flag: %v", err)
	}
	if err := saveClientSetupChoices(path, "https://setup.example", "setup-token", true, true); err != nil {
		t.Fatalf("save external setup choices: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, contents) {
		t.Fatalf("external config changed after persistence attempts: %q", got)
	}
}

func TestExternalClientConfigRejectsGroupWritableFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are unavailable on Windows")
	}
	path := filepath.Join(t.TempDir(), "external.yml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0o660); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o660); err != nil {
		t.Fatal(err)
	}
	if _, err := loadClientConfig(path); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Fatalf("load external group-writable config error = %v", err)
	}
}

func TestExternalClientConfigMustExist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.yml")
	if _, _, err := resolveCLIConfig([]string{"--config", path}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing external config error = %v, want os.ErrNotExist", err)
	}
}

func TestDefaultClientConfigUsesOnlyCanonicalKeys(t *testing.T) {
	config := defaultClientConfig()
	if configSection(config, "logging") == nil || configSection(config, "log") != nil {
		t.Fatalf("default logging sections = %#v", config)
	}
	if configValue(config, "server", "url") != "" || configValue(config, "server", "primary") != "" {
		t.Fatalf("default server keys = %#v", configSection(config, "server"))
	}
	if configSection(config, "terminal") == nil || configSection(config, "cache")["response_expiry"] != "5m" {
		t.Fatalf("default terminal/cache keys = %#v", config)
	}
	if _, exists := configSection(config, "tui")["accessible"]; exists {
		t.Fatal("default config contains unsupported tui.accessible")
	}
	if _, exists := configSection(config, "update")["check_interval"]; exists {
		t.Fatal("default config contains unsupported update.check_interval")
	}
}

func TestLoadClientConfigRemovesUnknownKeysWithBackupAndComments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	original := []byte("# retained comment\nserver:\n  url: https://configured.example\n  primary: https://legacy.example\n  retry_count: 8\noutput:\n  format: table\n  color: no\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := loadClientConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := configValue(config, "server", "url"); got != "https://configured.example" {
		t.Fatalf("server.url = %q", got)
	}
	if got := configValue(config, "server", "primary"); got != "" {
		t.Fatalf("legacy server.primary survived normalization: %q", got)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || !reflect.DeepEqual(backup, original) {
		t.Fatalf("unknown-key backup = %q, %v", backup, err)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"# retained comment", "url: https://configured.example", "format: table"} {
		if !strings.Contains(string(updated), expected) {
			t.Errorf("normalized config does not retain %q: %s", expected, updated)
		}
	}
	for _, removed := range []string{"primary:", "retry_count:", "color:"} {
		if strings.Contains(string(updated), removed) {
			t.Errorf("normalized config retains unknown %q: %s", removed, updated)
		}
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path + ".bak")
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("backup permissions = %v, %v; want 0600", info, err)
		}
	}
}

func TestSaveClientConfigReplacesExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	for _, server := range []string{"https://first.example", "https://second.example"} {
		config := clientConfigFile{}
		setConfigValue(config, "server", "url", server)
		if err := saveClientConfig(path, config); err != nil {
			t.Fatal(err)
		}
	}
	config, err := loadClientConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := configValue(config, "server", "url"); got != "https://second.example" {
		t.Fatalf("server.url = %q", got)
	}
}

func TestResolveCLIConfigRejectsMissingFlagValues(t *testing.T) {
	for _, invalidArgs := range [][]string{{"--config"}, {"--config="}, {"--server"}, {"--server="}, {"--server", ""}, {"--token"}} {
		args := append([]string{"--config", filepath.Join(t.TempDir(), "cli.yml")}, invalidArgs...)
		if _, _, err := resolveCLIConfig(args); err == nil {
			t.Errorf("resolveCLIConfig(%q) succeeded without a flag value", invalidArgs)
		}
	}
}

func TestDefaultConfigDirectoryPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows directory ACLs are not represented by Unix permission bits")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	path, err := defaultClientConfigPath()
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := saveClientConfig(path, clientConfigFile{}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Fatalf("config directory permissions = %04o, want 0700", got)
	}
}

func TestEnsureClientRuntimeDirsCreatesPrivateUserDirectories(t *testing.T) {
	home := t.TempDir()
	appData := filepath.Join(home, "roaming")
	localAppData := filepath.Join(home, "local")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", appData)
	t.Setenv("LOCALAPPDATA", localAppData)
	if err := ensureClientRuntimeDirs("en"); err != nil {
		t.Fatal(err)
	}
	configPath, err := defaultClientConfigPath()
	if err != nil {
		t.Fatal(err)
	}
	dataDir, err := defaultClientDataDir()
	if err != nil {
		t.Fatal(err)
	}
	cacheDir, err := defaultClientCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	logFile, err := defaultClientLogFile()
	if err != nil {
		t.Fatal(err)
	}
	directories := []string{filepath.Dir(configPath), dataDir, cacheDir, filepath.Dir(logFile)}
	for _, directory := range directories {
		info, err := os.Stat(directory)
		if err != nil {
			t.Errorf("runtime directory %s: %v", directory, err)
			continue
		}
		if !info.IsDir() {
			t.Errorf("runtime path %s is not a directory", directory)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
			t.Errorf("runtime directory %s permissions = %04o, want 0700", directory, info.Mode().Perm())
		}
	}
}

func TestEnsureClientRuntimeDirsLocalizesFilesystemErrors(t *testing.T) {
	root := t.TempDir()
	homeFile := filepath.Join(root, "home-file")
	if err := os.WriteFile(homeFile, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", homeFile)
	t.Setenv("USERPROFILE", homeFile)
	t.Setenv("APPDATA", homeFile)
	t.Setenv("LOCALAPPDATA", homeFile)
	configPath, err := defaultClientConfigPath()
	if err != nil {
		t.Fatal(err)
	}
	want := i18n.TranslateFormat("fr", "cli.client_config.runtime_directory_create_failed", map[string]string{"path": filepath.Dir(configPath)})
	err = ensureClientRuntimeDirs("fr")
	if err == nil || err.Error() != want {
		t.Fatalf("runtime directory error = %v, want %q", err, want)
	}
	if errors.Unwrap(err) == nil {
		t.Fatalf("runtime directory error did not preserve its cause: %v", err)
	}
}
