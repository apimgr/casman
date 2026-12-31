// Package main is the entry point for the casman CLI client.
package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/apimgr/casman/src/client/api"
	"github.com/apimgr/casman/src/client/cmd"
	"github.com/apimgr/casman/src/client/gui"
	"github.com/apimgr/casman/src/client/logging"
	"github.com/apimgr/casman/src/client/tui"
	commonbanner "github.com/apimgr/casman/src/common/banner"
	"github.com/apimgr/casman/src/common/display"
	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/common/theme"
	appconfig "github.com/apimgr/casman/src/config"
)

// Display mode types
const (
	modeCLI   = "cli"
	modeTUI   = "tui"
	modeGUI   = "gui"
	modePlain = "plain"
)

type usageError string

func (e usageError) Error() string { return string(e) }

func cliExitCode(err error) int {
	var usage usageError
	if errors.As(err, &usage) {
		return 2
	}
	var response *api.ResponseError
	if errors.As(err, &response) {
		switch {
		case response.Code == "VALIDATION_FAILED":
			return 65
		case response.StatusCode == http.StatusNotFound || response.Code == "NOT_FOUND":
			return 66
		case response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden:
			return 77
		}
	}
	var requestError *url.Error
	var networkError net.Error
	if errors.As(err, &requestError) || errors.As(err, &networkError) {
		return 69
	}
	return 1
}

func printCLIError(err error, serverURL, language string) int {
	code := cliExitCode(err)
	values := map[string]string{"server": serverURL, "error": err.Error()}
	switch code {
	case 69:
		fmt.Fprint(os.Stderr, i18n.TranslateFormat(language, "cli.client_error_network", values))
	case 77:
		fmt.Fprint(os.Stderr, i18n.Translate(language, "cli.client_error_auth"))
	default:
		fmt.Fprint(os.Stderr, i18n.TranslateFormat(language, "cli.client_error_generic", values))
	}
	return code
}

func clientGenericError(language string, err error) string {
	var missingEnv clientEnvUnsetError
	if errors.As(err, &missingEnv) {
		err = errors.New(i18n.TranslateFormat(language, "cli.client_config.windows_environment_missing", map[string]string{"name": string(missingEnv)}))
	}
	var notRegular clientConfigNotRegularError
	if errors.As(err, &notRegular) {
		err = errors.New(i18n.TranslateFormat(language, "cli.client_config.not_regular_file", map[string]string{"path": string(notRegular)}))
	}
	var unsafeFile clientConfigUnsafeFileError
	if errors.As(err, &unsafeFile) {
		err = errors.New(i18n.TranslateFormat(language, "cli.client_config.not_regular_nonsymlink_file", map[string]string{"path": string(unsafeFile)}))
	}
	var configRead clientConfigReadError
	if errors.As(err, &configRead) {
		err = errors.New(i18n.TranslateFormat(language, "cli.client_config.read_failed", map[string]string{"path": configRead.path}))
	}
	var configWrite clientConfigWriteError
	if errors.As(err, &configWrite) {
		err = errors.New(i18n.TranslateFormat(language, "cli.client_config.write_failed", map[string]string{"path": configWrite.path}))
	}
	return i18n.TranslateFormat(language, "cli.client_error_generic", map[string]string{"error": err.Error()})
}

func noServerConfiguredMessage(binaryName, configPath string, commandProvided bool, language string, tried []string) string {
	key := "cli.client_no_server_no_command"
	if commandProvided {
		key = "cli.client_no_server_command"
	}
	return i18n.TranslateFormat(language, key, map[string]string{
		"binary": binaryName,
		"config": configPath,
		"tried":  strings.Join(tried, ", "),
	})
}

func main() {
	binaryName := filepath.Base(os.Args[0])
	flags, err := parseClientFlags(os.Args[1:])
	if err != nil {
		fmt.Fprint(os.Stderr, clientGenericError(clientFlagLanguage(os.Args[1:]), err))
		var usage usageError
		if errors.As(err, &usage) {
			os.Exit(2)
		}
		os.Exit(78)
	}
	if flags.help {
		printHelp(binaryName, bootstrapClientLanguage(flags.language))
		return
	}
	if flags.version {
		printVersion(binaryName, bootstrapClientLanguage(flags.language))
		return
	}
	if flags.shell != "" {
		var shellErr error
		switch flags.shell {
		case "help":
			printClientShellHelp(binaryName, flags.language)
		case "completions":
			shellErr = printClientShellCompletions(flags.shellType, binaryName, flags.language)
		case "init":
			shellErr = printClientShellInit(flags.shellType, binaryName, flags.language)
		}
		if shellErr != nil {
			fmt.Fprint(os.Stderr, clientShellError(flags.language, shellErr))
			os.Exit(2)
		}
		return
	}
	if err := ensureClientRuntimeDirs(bootstrapClientLanguage(flags.language)); err != nil {
		fmt.Fprint(os.Stderr, clientGenericError(bootstrapClientLanguage(flags.language), err))
		os.Exit(78)
	}
	recordCompletedClientUpdate()
	cfg, cmdArgs, err := resolveClientConfig(flags)
	if err != nil {
		fmt.Fprint(os.Stderr, clientGenericError(bootstrapClientLanguage(flags.language), err))
		var usage usageError
		if errors.As(err, &usage) {
			os.Exit(2)
		}
		os.Exit(78)
	}
	serverCandidatesTried, err := resolveServerAddress(cfg, flags)
	if err != nil {
		fmt.Fprint(os.Stderr, clientGenericError(cfg.Language, err))
		os.Exit(69)
	}
	if err := persistValidatedTokenFlag(flags, cfg); err != nil {
		fmt.Fprint(os.Stderr, clientGenericError(cfg.Language, err))
		os.Exit(78)
	}
	updateDone, updateErr := runClientUpdate(cfg.ServerURL, cfg.APIVersion, Version, flags.update, fmt.Sprint(cfg.AutoUpdate), cfg.Token, cfg.Timeout, cfg.Language)
	if updateErr != nil {
		fmt.Fprint(os.Stderr, clientGenericError(cfg.Language, updateErr))
		os.Exit(1)
	}
	if updateDone {
		return
	}
	displayEnv := display.DetectDisplayEnv()
	mode, modeErr := selectDisplayMode(cmdArgs, effectiveConfiguredDisplayMode(cfg.DisplayMode, cfg.TUIEnabled), displayEnv, gui.Available())
	if modeErr != nil {
		fmt.Fprintln(os.Stderr, clientDisplayError(cfg.Language, modeErr))
		os.Exit(78)
	}
	mode = disableInteractiveModeWhenTUIOff(mode, cfg.TUIEnabled)
	if cfg.ServerURL == "" {
		interactiveSetup := shouldRunInteractiveSetup(mode, displayEnv, term.IsTerminal(int(os.Stdin.Fd())), term.IsTerminal(int(os.Stdout.Fd())))
		inlineSetup := shouldRunInlineSetup(mode, displayEnv, term.IsTerminal(int(os.Stdin.Fd())), term.IsTerminal(int(os.Stdout.Fd())))
		inlineSetup = shouldUseInlineSetup(inlineSetup, interactiveSetup, cfg.TUIEnabled)
		if mode != modeGUI && !interactiveSetup && !inlineSetup {
			fmt.Fprint(os.Stderr, noServerConfiguredMessage(binaryName, cfg.ConfigPath, len(cmdArgs) > 0, cfg.Language, serverCandidatesTried))
			os.Exit(2)
		}
		if inlineSetup {
			setup, err := tui.RunInlineSetup(cfg.ServerURL, cfg.Token, cfg.Language, os.Stdin, os.Stdout, func() ([]byte, error) {
				return term.ReadPassword(int(os.Stdin.Fd()))
			}, func(serverURL, token string) error {
				client := api.NewConfigured(serverURL, token, cfg.APIVersion, cfg.Timeout, cfg.Retries, cfg.RetryDelay)
				client.Language = cfg.Language
				if err := client.AutodiscoverCheck(); err != nil {
					return err
				}
				if _, err := client.HealthCheck(); err != nil {
					return err
				}
				if token != "" {
					return client.AuthCheck()
				}
				return nil
			}, func(serverURL, token string, saveConfig, setAsDefault bool) error {
				return saveClientSetupChoices(cfg.ConfigPath, serverURL, token, saveConfig, setAsDefault)
			})
			if err != nil {
				fmt.Fprint(os.Stderr, clientGenericError(cfg.Language, err))
				os.Exit(1)
			}
			cfg.ServerURL, cfg.Token = setup.ServerURL, setup.Token
		} else if mode == modeTUI || mode == modeCLI && interactiveSetup {
			setup, err := tui.RunSetup(cfg.ServerURL, cfg.Token, cfg.APIVersion, cfg.Timeout, cfg.Retries, cfg.RetryDelay, cfg.Language, func(serverURL, token string, saveConfig, setAsDefault bool) error {
				return saveClientSetupChoices(cfg.ConfigPath, serverURL, token, saveConfig, setAsDefault)
			})
			if err != nil {
				fmt.Fprint(os.Stderr, clientGenericError(cfg.Language, err))
				os.Exit(1)
			}
			cfg.ServerURL, cfg.Token = setup.ServerURL, setup.Token
		}
	}
	switch mode {
	case modeGUI:
		printClientStartupBanner(binaryName, cfg.ServerURL, cfg.Language, cfg.Color)
		if err := gui.Run(cfg, func(serverURL, token string, saveConfig, setAsDefault bool) error {
			return saveClientSetupChoices(cfg.ConfigPath, serverURL, token, saveConfig, setAsDefault)
		}); err != nil {
			fmt.Fprint(os.Stderr, clientGenericError(cfg.Language, err))
			os.Exit(1)
		}
	case modeTUI:
		printClientStartupBanner(binaryName, cfg.ServerURL, cfg.Language, cfg.Color)
		client := api.NewConfigured(cfg.ServerURL, cfg.Token, cfg.APIVersion, cfg.Timeout, cfg.Retries, cfg.RetryDelay)
		client.SearchLimit = cfg.Limit
		client.Language = cfg.Language
		if cfg.CacheEnabled {
			if err := client.ConfigureResponseCache(cfg.CacheDir, true, cfg.CacheTTL, cfg.CacheMaxBytes); err != nil {
				fmt.Fprint(os.Stderr, clientGenericError(cfg.Language, err))
				os.Exit(78)
			}
		}
		if err := tui.RunWithPreferences(client, tui.Preferences{BinaryName: binaryName, Version: Version, Theme: cfg.TUITheme, Mouse: cfg.TUIMouse, Unicode: cfg.TUIUnicode, Color: cfg.Color, Verbose: cfg.Verbose, LogFile: cfg.LogFile, LogLevel: cfg.LogLevel, LogRotate: cfg.LogRotate, LogKeep: cfg.LogKeep}); err != nil {
			fmt.Fprint(os.Stderr, clientGenericError(cfg.Language, err))
			os.Exit(1)
		}
	case modePlain, modeCLI:
		if len(cmdArgs) == 0 {
			printHelp(binaryName, cfg.Language)
			return
		}
		if code := executeCLI(cfg, cmdArgs, binaryName); code != 0 {
			os.Exit(code)
		}
	}
}

func printClientStartupBanner(binaryName, serverURL, language string, color bool) {
	commonbanner.Print(clientStartupBanner(binaryName, serverURL, language, color))
}

func clientStartupBanner(binaryName, serverURL, language string, color bool) commonbanner.Banner {
	return commonbanner.Banner{
		Groups: [][]commonbanner.Line{
			{{Icon: "🚀", Plain: binaryName + " · " + Version, Fancy: "🚀 " + binaryName + " · 📦 " + Version}},
			{{Icon: "📡", Plain: strings.TrimSpace(i18n.TranslateFormat(language, "cli.interactive_tui.server_label", map[string]string{"server": serverURL}))}},
		},
		Micro: binaryName + " " + serverURL,
		Color: color,
	}
}

func clientDisplayError(language string, err error) string {
	if err == nil {
		return ""
	}
	code := strings.SplitN(err.Error(), ":", 2)[0]
	keys := map[string]string{
		"gui_unavailable": "gui_unavailable",
		"tui_unavailable": "tui_unavailable",
		"headless":        "headless",
	}
	if key, ok := keys[code]; ok {
		return i18n.Translate(language, "cli.client_display."+key)
	}
	if strings.HasPrefix(err.Error(), "display.mode ") {
		return i18n.Translate(language, "cli.client_display.invalid_mode")
	}
	return i18n.TranslateFormat(language, "cli.client_error_generic", map[string]string{"error": err.Error()})
}

func shouldRunInteractiveSetup(mode string, env display.DisplayEnv, stdinTTY, stdoutTTY bool) bool {
	if !stdinTTY || !stdoutTTY || env.IsDumbTerminal() || env.Cols > 0 && env.Cols < 40 {
		return false
	}
	return mode == modeTUI || mode == modeCLI
}

func shouldRunInlineSetup(mode string, env display.DisplayEnv, stdinTTY, stdoutTTY bool) bool {
	if !stdinTTY || !stdoutTTY || mode == modeGUI {
		return false
	}
	if mode != modeTUI && mode != modeCLI && mode != modePlain {
		return false
	}
	return env.IsDumbTerminal() || env.Cols > 0 && env.Cols < 40
}

func shouldUseInlineSetup(inlineSetup, interactiveSetup, tuiEnabled bool) bool {
	return inlineSetup || interactiveSetup && !tuiEnabled
}

func resolveCLIConfig(args []string) (*cmd.Config, []string, error) {
	flags, err := parseClientFlags(args)
	if err != nil {
		return nil, nil, err
	}
	return resolveClientConfig(flags)
}

func resolveClientConfig(flags clientFlags) (*cmd.Config, []string, error) {
	configFlag, serverFlag, tokenFlag, tokenFileFlag := flags.configPath, flags.serverURL, flags.token, flags.tokenFile
	serverSet, tokenSet := flags.serverSet, flags.tokenSet
	formatFlag, colorFlag := flags.format, flags.color
	limitFlag, langFlag, debugFlag := flags.limit, flags.language, flags.debug
	cmdArgs := append([]string(nil), flags.command...)
	serverFlag = strings.TrimSpace(serverFlag)
	tokenFlag = strings.TrimSpace(tokenFlag)
	path, err := resolveClientConfigPath(configFlag)
	if err != nil {
		return nil, nil, usageError(fmt.Sprintf("resolve CLI config path: %v", err))
	}
	config, err := loadClientConfig(path, langFlag)
	if errors.Is(err, os.ErrNotExist) {
		if configFlag != "" || !isDefaultClientConfigDirectory(filepath.Dir(path)) {
			return nil, nil, clientConfigReadError{path: path, cause: err}
		}
		config = defaultClientConfig()
		created, createErr := createClientConfig(path, config)
		if createErr != nil {
			return nil, nil, createErr
		}
		if !created {
			config, err = loadClientConfig(path, langFlag)
			if err != nil {
				return nil, nil, clientConfigReadError{path: path, cause: err}
			}
		}
	} else if err != nil {
		return nil, nil, clientConfigReadError{path: path, cause: err}
	}
	language := resolveClientLanguage(config, langFlag)

	apiVersion, err := clientConfigValue(config, "server", "api_version", "v1")
	if err != nil {
		return nil, nil, err
	}
	format := configValue(config, "output", "format")
	if format == "" {
		format = "table"
	}
	if value := strings.TrimSpace(os.Getenv("CASMAN_OUTPUT_FORMAT")); value != "" {
		format = value
	}
	if formatFlag != "" {
		format = formatFlag
	}
	format = strings.ToLower(strings.TrimSpace(format))
	if !validOutputFormat(format) {
		message := i18n.TranslateFormat(language, "cli.client_config.invalid_output_format", map[string]string{"setting": "output.format", "format": format})
		if formatFlag != "" {
			message = i18n.TranslateFormat(language, "cli.client_config.invalid_output_format", map[string]string{"setting": "--format", "format": format})
			return nil, nil, usageError(message)
		}
		return nil, nil, errors.New(message)
	}
	limit, err := clientConfigInt(config, "defaults", "limit", 20, language)
	if err != nil || limit < 1 {
		return nil, nil, errors.New(i18n.TranslateFormat(language, "cli.client_config.positive_integer", map[string]string{"setting": "defaults.limit"}))
	}
	if limitFlag != "" {
		limit, err = strconv.Atoi(limitFlag)
		if err != nil || limit < 1 {
			return nil, nil, usageError(i18n.TranslateFormat(language, "cli.client_config.positive_integer", map[string]string{"setting": "--limit"}))
		}
	}
	colorMode := strings.ToLower(strings.TrimSpace(configValue(config, "terminal", "color")))
	if colorMode == "" {
		colorMode = "auto"
	}
	if value := strings.TrimSpace(os.Getenv("CASMAN_OUTPUT_COLOR")); value != "" {
		colorMode = value
	}
	if colorFlag != "" {
		colorMode = colorFlag
	}
	colorMode = strings.ToLower(strings.TrimSpace(colorMode))
	if colorMode != "auto" && colorMode != "yes" && colorMode != "no" {
		message := i18n.TranslateFormat(language, "cli.client_config.invalid_choice", map[string]string{"setting": "terminal.color", "choices": "auto, yes, or no"})
		if colorFlag != "" {
			message = i18n.TranslateFormat(language, "cli.client_config.invalid_choice", map[string]string{"setting": "--color", "choices": "auto, yes, or no"})
			return nil, nil, usageError(message)
		}
		return nil, nil, errors.New(message)
	}
	color := theme.ColorEnabled(colorMode)
	if colorFlag != "" {
		color = theme.ColorEnabledCLI(colorMode)
	}
	emojiValue := strings.TrimSpace(configValue(config, "terminal", "emoji"))
	if value := strings.TrimSpace(os.Getenv("CASMAN_OUTPUT_EMOJI")); value != "" {
		emojiValue = value
	}
	emoji, err := resolveClientBool(language, "terminal.emoji", emojiValue, "", "", false)
	if err != nil {
		return nil, nil, err
	}
	emojiSet := emojiValue != ""
	quiet, err := resolveClientBool(language, "output.quiet", configValue(config, "output", "quiet"), "", "", false)
	if err != nil {
		return nil, nil, err
	}
	verbose, err := resolveClientBool(language, "output.verbose", configValue(config, "output", "verbose"), "", "", false)
	if err != nil {
		return nil, nil, err
	}
	tuiEnabled, err := resolveClientBool(language, "tui.enabled", configValue(config, "tui", "enabled"), "", "", true)
	if err != nil {
		return nil, nil, err
	}
	displayMode := strings.ToLower(strings.TrimSpace(configValue(config, "display", "mode")))
	if displayMode == "" {
		displayMode = "auto"
	}
	if displayMode != "auto" && displayMode != "gui" && displayMode != "tui" {
		return nil, nil, errors.New(i18n.TranslateFormat(language, "cli.client_config.invalid_choice", map[string]string{"setting": "display.mode", "choices": "auto, gui, or tui"}))
	}
	tuiMouse, err := resolveClientBool(language, "tui.mouse", configValue(config, "tui", "mouse"), "", "", true)
	if err != nil {
		return nil, nil, err
	}
	tuiUnicode, err := resolveClientBool(language, "tui.unicode", configValue(config, "tui", "unicode"), "", "", true)
	if err != nil {
		return nil, nil, err
	}
	tuiTheme := strings.ToLower(strings.TrimSpace(configValue(config, "tui", "theme")))
	if tuiTheme == "" {
		tuiTheme = "dark"
	}
	if tuiTheme != "dark" && tuiTheme != "light" && tuiTheme != "system" {
		return nil, nil, errors.New(i18n.TranslateFormat(language, "cli.client_config.invalid_choice", map[string]string{"setting": "tui.theme", "choices": "dark, light, or system"}))
	}
	debug, err := resolveClientBool(language, "debug", clientRootValue(config, "debug"), os.Getenv("CASMAN_DEBUG"), debugFlag, false)
	if err != nil {
		return nil, nil, err
	}
	cacheTTL, err := clientConfigCacheExpiry(config, language)
	if err != nil {
		return nil, nil, err
	}
	cacheEnabled := cacheTTL > 0
	cacheMaxBytes, err := clientConfigSize(config, "cache", "max_size", 100<<20, language)
	if err != nil {
		return nil, nil, err
	}
	cacheDir, err := defaultClientCacheDir()
	if err != nil {
		return nil, nil, err
	}
	logLevel := strings.ToLower(strings.TrimSpace(configValue(config, "logging", "level")))
	if logLevel == "" {
		logLevel = "warn"
	}
	if logLevel != "debug" && logLevel != "info" && logLevel != "warn" && logLevel != "error" {
		return nil, nil, errors.New(i18n.TranslateFormat(language, "cli.client_config.invalid_choice", map[string]string{"setting": "logging.level", "choices": "debug, info, warn, or error"}))
	}
	if verbose || debug {
		logLevel = "debug"
	}
	logRotate := strings.TrimSpace(configValue(config, "logging", "rotate"))
	if logRotate == "" {
		logRotate = "weekly,50MB"
	}
	logKeep := strings.TrimSpace(configValue(config, "logging", "retention"))
	if logKeep == "" {
		logKeep = "none"
	}
	if err := logging.Validate(logRotate, logKeep); err != nil {
		return nil, nil, err
	}
	logFile := strings.TrimSpace(configValue(config, "logging", "file"))
	if logFile == "~" || hasClientHomePrefix(logFile, runtime.GOOS == "windows") {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			return nil, nil, homeErr
		}
		logFile = expandClientHomePrefix(logFile, home, runtime.GOOS == "windows")
	}
	if logFile == "" {
		logFile, err = defaultClientLogFile()
		if err != nil {
			return nil, nil, err
		}
	} else if !filepath.IsAbs(logFile) {
		logFile = filepath.Join(filepath.Dir(path), logFile)
	}
	pagerMode := configValue(config, "terminal", "pager")
	if pagerMode == "" {
		pagerMode = "auto"
	}
	pagerMode = strings.ToLower(strings.TrimSpace(pagerMode))
	switch pagerMode {
	case "auto":
	case "always", "never":
	case "yes":
		pagerMode = "always"
	case "no":
		pagerMode = "never"
	default:
		return nil, nil, errors.New(i18n.TranslateFormat(language, "cli.client_config.invalid_choice", map[string]string{"setting": "terminal.pager", "choices": "auto, always, or never"}))
	}
	if !validAPIVersion(apiVersion) {
		return nil, nil, errors.New(i18n.TranslateFormat(language, "cli.client_config.invalid_api_version", map[string]string{"version": apiVersion}))
	}
	timeout, err := clientConfigDuration(config, "server", "timeout", 30*time.Second, language)
	if err != nil {
		return nil, nil, err
	}
	if value := strings.TrimSpace(os.Getenv("CASMAN_SERVER_TIMEOUT")); value != "" {
		timeout, err = parseClientDuration(value)
		if err != nil {
			return nil, nil, clientDurationError(language, "CASMAN_SERVER_TIMEOUT")
		}
	}
	retries, err := clientConfigInt(config, "server", "retry", 3, language)
	if err != nil {
		return nil, nil, err
	}
	retryDelay, err := clientConfigDuration(config, "server", "retry_delay", time.Second, language)
	if err != nil {
		return nil, nil, err
	}

	configuredServer := configValue(config, "server", "url")
	if serverSet && !validServerURL(serverFlag) {
		return nil, nil, errors.New(i18n.TranslateFormat(language, "cli.client_config.invalid_server_url", map[string]string{"setting": "--server"}))
	}
	if configuredServer != "" && !validServerURL(configuredServer) {
		configuredServer = ""
	}
	serverEnv := strings.TrimSpace(os.Getenv("CASMAN_SERVER_PRIMARY"))
	if serverEnv != "" && !validServerURL(serverEnv) {
		return nil, nil, errors.New(i18n.TranslateFormat(language, "cli.client_config.invalid_server_url", map[string]string{"setting": "CASMAN_SERVER_PRIMARY"}))
	}
	server := serverFlag
	if !serverSet {
		server = serverEnv
		if server == "" {
			server = configuredServer
		}
	}
	configuredToken := configValue(config, "auth", "token")
	configuredTokenFile := configValue(config, "auth", "token_file")
	if tokenSet && strings.TrimSpace(tokenFlag) == "" {
		return nil, nil, usageError(i18n.Translate(language, "cli.client_config.token_empty"))
	}
	token := tokenFlag
	if !tokenSet {
		tokenFile := tokenFileFlag
		if tokenFile == "" {
			token = strings.TrimSpace(os.Getenv("CASMAN_TOKEN"))
			if token == "" {
				token = strings.TrimSpace(os.Getenv("TOKEN"))
			}
			if token == "" {
				tokenFile = configuredTokenFile
			}
		}
		if tokenFile != "" {
			if !filepath.IsAbs(tokenFile) {
				tokenFile = filepath.Join(filepath.Dir(path), tokenFile)
			}
			info, statErr := os.Lstat(tokenFile)
			if statErr != nil {
				return nil, nil, fmt.Errorf("%s: %w", i18n.Translate(language, "cli.client_config.read_token_file_failed"), statErr)
			}
			if !info.Mode().IsRegular() {
				return nil, nil, errors.New(i18n.Translate(language, "cli.client_config.token_file_regular"))
			}
			tokenBytes, readErr := os.ReadFile(tokenFile)
			if readErr != nil {
				return nil, nil, fmt.Errorf("%s: %w", i18n.Translate(language, "cli.client_config.read_token_file_failed"), readErr)
			}
			token = strings.TrimSpace(string(tokenBytes))
			if token == "" {
				return nil, nil, errors.New(i18n.Translate(language, "cli.client_config.token_file_empty"))
			}
		} else if token == "" {
			token = configuredToken
		}
	}
	autoUpdateValue := configValue(config, "update", "auto_install")
	autoUpdate, err := resolveClientBool(language, "update.auto_install", autoUpdateValue, "", "", false)
	if err != nil {
		return nil, nil, err
	}
	return &cmd.Config{ServerURL: server, Token: token, ConfigPath: path, Format: format, PagerMode: pagerMode, Color: color, Emoji: emoji, EmojiSet: emojiSet, Quiet: quiet, Verbose: verbose, Limit: limit, TUIEnabled: tuiEnabled, DisplayMode: displayMode, TUITheme: tuiTheme, TUIMouse: tuiMouse, TUIUnicode: tuiUnicode, CacheDir: cacheDir, CacheEnabled: cacheEnabled, CacheTTL: cacheTTL, CacheMaxBytes: cacheMaxBytes, LogFile: logFile, LogLevel: logLevel, LogRotate: logRotate, LogKeep: logKeep, Language: language, Debug: debug, APIVersion: apiVersion, Timeout: timeout, Retries: retries, RetryDelay: retryDelay, AutoUpdate: autoUpdate}, cmdArgs, nil
}

func persistValidatedTokenFlag(flags clientFlags, cfg *cmd.Config) error {
	if !flags.tokenSet || cfg == nil || cfg.ServerURL == "" || !validClientTokenSyntax(cfg.Token) || !isDefaultClientConfigDirectory(filepath.Dir(cfg.ConfigPath)) {
		return nil
	}
	stored, err := loadClientConfig(cfg.ConfigPath)
	if errors.Is(err, os.ErrNotExist) {
		stored = defaultClientConfig()
	} else if err != nil {
		return err
	}
	currentToken := strings.TrimSpace(configValue(stored, "auth", "token"))
	currentInvalid := currentToken == ""
	if currentToken != "" {
		if !validClientTokenSyntax(currentToken) {
			currentInvalid = true
		} else {
			client := api.NewConfigured(cfg.ServerURL, currentToken, cfg.APIVersion, cfg.Timeout, cfg.Retries, cfg.RetryDelay)
			checkErr := client.AuthCheck()
			if checkErr == nil {
				return nil
			}
			var response *api.ResponseError
			if !errors.As(checkErr, &response) || response.StatusCode != http.StatusUnauthorized {
				return nil
			}
			currentInvalid = true
		}
	}
	if !currentInvalid {
		return nil
	}
	client := api.NewConfigured(cfg.ServerURL, cfg.Token, cfg.APIVersion, cfg.Timeout, cfg.Retries, cfg.RetryDelay)
	if err := client.AuthCheck(); err != nil {
		return nil
	}
	setConfigValue(stored, "auth", "token", cfg.Token)
	return saveClientConfig(cfg.ConfigPath, stored)
}

func validClientTokenSyntax(value string) bool {
	if len(value) != 36 || !strings.HasPrefix(value, "own_") && !strings.HasPrefix(value, "adm_") {
		return false
	}
	for _, char := range value[4:] {
		if char >= '0' && char <= '9' {
			continue
		}
		if char >= 'A' && char <= 'Z' {
			continue
		}
		if char < 'a' || char > 'z' {
			return false
		}
	}
	return true
}

func resolveClientBool(language, setting, configValue, environmentValue, flagValue string, fallback bool) (bool, error) {
	value := configValue
	if strings.TrimSpace(environmentValue) != "" {
		value = environmentValue
	}
	if strings.TrimSpace(flagValue) != "" {
		value = flagValue
	}
	if strings.TrimSpace(value) == "" {
		return fallback, nil
	}
	parsed, err := appconfig.ParseBool(value, fallback)
	if err != nil {
		return false, errors.New(i18n.TranslateFormat(language, "cli.client_config.invalid_boolean", map[string]string{
			"setting": setting,
			"value":   strconv.Quote(strings.TrimSpace(value)),
		}))
	}
	return parsed, nil
}

func clientRootValue(config clientConfigFile, key string) string {
	value, ok := config[key]
	if !ok {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func detectClientLanguage(value string) string {
	return i18n.NormalizeLanguage(value)
}

func validOutputFormat(value string) bool {
	switch value {
	case "table", "json", "plain":
		return true
	default:
		return false
	}
}

func expandClientHomePrefix(path, home string, windows bool) string {
	if path == "~" {
		return home
	}
	relative := path[2:]
	if windows {
		relative = strings.ReplaceAll(relative, `\`, string(filepath.Separator))
	}
	return filepath.Join(home, relative)
}

func saveClientSetupConfig(path, serverURL, token string) error {
	config, err := loadClientConfig(path)
	if errors.Is(err, os.ErrNotExist) {
		config, err = defaultClientConfig(), nil
	}
	if err != nil {
		return err
	}
	setConfigValue(config, "server", "url", serverURL)
	setConfigValue(config, "auth", "token", token)
	return saveClientConfig(path, config)
}

func saveClientSetupConfigDefault(path, serverURL, token string) error {
	config, err := loadClientConfig(path)
	if errors.Is(err, os.ErrNotExist) {
		config, err = defaultClientConfig(), nil
	}
	if err != nil {
		return err
	}
	setConfigValue(config, "server", "url", serverURL)
	setConfigValue(config, "auth", "token", token)
	return saveClientConfig(path, config)
}

func saveClientSetupChoices(path, serverURL, token string, saveConfig, setAsDefault bool) error {
	if !saveConfig || !isDefaultClientConfigDirectory(filepath.Dir(path)) {
		return nil
	}
	if err := saveClientSetupConfig(path, serverURL, token); err != nil {
		return err
	}
	if !setAsDefault {
		return nil
	}
	defaultPath, err := defaultClientConfigPath()
	if err != nil {
		return err
	}
	if defaultPath == path {
		return nil
	}
	return saveClientSetupConfigDefault(defaultPath, serverURL, token)
}

func validAPIVersion(value string) bool {
	if len(value) < 2 || value[0] != 'v' {
		return false
	}
	for _, char := range value[1:] {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func clientConfigValue(config clientConfigFile, section, key, fallback string) (string, error) {
	value := strings.TrimSpace(configValue(config, section, key))
	if value == "" {
		return fallback, nil
	}
	return value, nil
}

func clientConfigDuration(config clientConfigFile, section, key string, fallback time.Duration, language string) (time.Duration, error) {
	value := strings.TrimSpace(configValue(config, section, key))
	if value == "" {
		return fallback, nil
	}
	duration, err := parseClientDuration(value)
	if err != nil {
		return 0, clientDurationError(language, section+"."+key)
	}
	return duration, nil
}

func clientConfigCacheExpiry(config clientConfigFile, language string) (time.Duration, error) {
	value := strings.TrimSpace(configValue(config, "cache", "response_expiry"))
	if value == "" {
		return 5 * time.Minute, nil
	}
	duration, err := parseClientDurationWithUnit(value, time.Minute, true)
	if err != nil {
		return 0, clientDurationError(language, "cache.response_expiry")
	}
	return duration, nil
}

func parseClientDuration(value string) (time.Duration, error) {
	return parseClientDurationWithUnit(value, time.Second, false)
}

func parseClientDurationWithUnit(value string, bareUnit time.Duration, allowZero bool) (time.Duration, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return 0, errors.New("duration is empty")
	}
	if amount, err := strconv.ParseInt(value, 10, 64); err == nil {
		if amount > 0 && amount > int64((1<<63-1)/bareUnit) {
			return 0, errors.New("duration is out of range")
		}
		if amount < 0 {
			return 0, errors.New("duration must not be negative")
		}
		if amount == 0 && !allowZero {
			return 0, errors.New("duration must be greater than zero")
		}
		return time.Duration(amount) * bareUnit, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil {
		for suffix, unit := range map[string]time.Duration{
			"month": 30 * 24 * time.Hour,
			"mo":    30 * 24 * time.Hour,
			"min":   time.Minute,
			"d":     24 * time.Hour,
			"w":     7 * 24 * time.Hour,
			"y":     365 * 24 * time.Hour,
		} {
			if !strings.HasSuffix(value, suffix) {
				continue
			}
			amount, parseErr := strconv.ParseInt(strings.TrimSuffix(value, suffix), 10, 64)
			if parseErr != nil || amount < 0 || amount > int64((1<<63-1)/unit) {
				return 0, errors.New("duration is invalid or out of range")
			}
			duration = time.Duration(amount) * unit
			err = nil
			break
		}
	}
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", value)
	}
	if duration < 0 || duration == 0 && !allowZero {
		return 0, errors.New("duration must be positive or zero where allowed")
	}
	return duration, nil
}

func clientConfigInt(config clientConfigFile, section, key string, fallback int, language string) (int, error) {
	value := strings.TrimSpace(configValue(config, section, key))
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 0 {
		return 0, errors.New(i18n.TranslateFormat(language, "cli.client_config.nonnegative_integer", map[string]string{"setting": section + "." + key}))
	}
	return parsed, nil
}

func clientConfigSize(config clientConfigFile, section, key string, fallback int64, language string) (int64, error) {
	value := strings.TrimSpace(configValue(config, section, key))
	if value == "" {
		return fallback, nil
	}
	parsed, err := parseClientSize(value)
	if err != nil {
		return 0, clientSizeError(language, section+"."+key)
	}
	return parsed, nil
}

func clientDurationError(language, setting string) error {
	return errors.New(i18n.TranslateFormat(language, "cli.client_config.invalid_duration", map[string]string{"setting": setting}))
}

func clientSizeError(language, setting string) error {
	return errors.New(i18n.TranslateFormat(language, "cli.client_config.invalid_size", map[string]string{"setting": setting}))
}

func parseClientSize(value string) (int64, error) {
	original := value
	value = strings.TrimSpace(strings.ToUpper(value))
	multiplier := int64(1)
	for _, unit := range []struct {
		suffix string
		factor int64
	}{{"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(value, unit.suffix) {
			multiplier = unit.factor
			value = strings.TrimSpace(strings.TrimSuffix(value, unit.suffix))
			break
		}
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || parsed <= 0 || parsed > int64(^uint64(0)>>1)/multiplier {
		return 0, fmt.Errorf("invalid positive byte size %q", original)
	}
	return parsed * multiplier, nil
}

// detectMode preserves a test-friendly auto-detection entry point.
func detectMode(args []string) string {
	mode, err := selectDisplayMode(args, "auto", display.DetectDisplayEnv(), gui.Available())
	if err != nil {
		return modePlain
	}
	return mode
}

func selectDisplayMode(args []string, configured string, env display.DisplayEnv, guiBuilt bool) (string, error) {
	configFlags := map[string]bool{
		"--config": true, "--server": true, "--token": true, "--token-file": true, "--debug": true, "--format": true, "--limit": true,
		"--color": true, "--lang": true,
	}
	valueFlags := map[string]bool{"--config": true, "--server": true, "--token": true, "--token-file": true, "--format": true, "--color": true, "--lang": true, "--limit": true}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			if env.IsTerminal {
				return modeCLI, nil
			}
			return modePlain, nil
		}
		flag := strings.Split(arg, "=")[0]
		if !configFlags[flag] {
			if env.IsTerminal {
				return modeCLI, nil
			}
			return modePlain, nil
		}
		if valueFlags[flag] && !strings.Contains(arg, "=") && i+1 < len(args) {
			i++
		}
	}
	if env.IsContainer {
		if configured == "gui" {
			return "", errors.New("gui_unavailable: containers do not provide a supported desktop session")
		}
		if configured == "tui" {
			return "", errors.New("tui_unavailable: the CLI uses plain command mode in containers")
		}
		return modePlain, nil
	}
	switch configured {
	case "gui":
		if !guiBuilt || !env.HasDisplay || env.IsSSH || env.IsMosh {
			return "", errors.New("gui_unavailable: this build or session has no supported local display")
		}
		return modeGUI, nil
	case "tui":
		if !env.IsTerminal || env.IsDumbTerminal() {
			return "", errors.New("tui_unavailable: an interactive terminal is required")
		}
		return modeTUI, nil
	case "auto":
		if env.IsTerminal && env.IsDumbTerminal() {
			return modePlain, nil
		}
	default:
		return "", fmt.Errorf("display.mode must be auto, gui, or tui")
	}
	if env.HasDisplay && !env.IsSSH && !env.IsMosh && guiBuilt {
		return modeGUI, nil
	}
	if env.IsTerminal {
		return modeTUI, nil
	}
	return "", errors.New("headless: the CLI requires an interactive terminal or supported local display")
}

func effectiveConfiguredDisplayMode(configured string, tuiEnabled bool) string {
	if !tuiEnabled {
		return "auto"
	}
	return configured
}

func disableInteractiveModeWhenTUIOff(mode string, tuiEnabled bool) string {
	if !tuiEnabled && (mode == modeTUI || mode == modeGUI) {
		return modeCLI
	}
	return mode
}

// executeCLI runs CLI commands
func executeCLI(cfg *cmd.Config, cmdArgs []string, binaryName string) int {
	if len(cmdArgs) == 0 {
		printHelp(binaryName, cfg.Language)
		return 0
	}
	// Create command runner
	runner := cmd.New(cfg)
	if err := runner.InitError(); err != nil {
		fmt.Fprint(os.Stderr, clientGenericError(cfg.Language, err))
		return 78
	}
	defer func() { _ = runner.Close() }()

	// Execute command
	command := cmdArgs[0]
	runner.LogCommand(command, cfg.ServerURL)
	cmdArgs = cmdArgs[1:]

	var err error
	switch command {
	case "man":
		if len(cmdArgs) == 0 {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(cfg.Language, "cli.command_usage.man", map[string]string{"binary": binaryName}))
			return 2
		}
		name, section := parseManArgs(cmdArgs)
		err = runner.Man(name, section)

	case "search":
		if len(cmdArgs) == 0 {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(cfg.Language, "cli.command_usage.search", map[string]string{"binary": binaryName}))
			return 2
		}
		query := strings.Join(cmdArgs, " ")
		err = runner.Search(query, "", "")

	case "list":
		if len(cmdArgs) > 1 {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(cfg.Language, "cli.command_usage.list", map[string]string{"binary": binaryName}))
			return 2
		}
		page := 1
		if len(cmdArgs) == 1 {
			parsed, parseErr := strconv.Atoi(cmdArgs[0])
			if parseErr != nil || parsed < 1 {
				fmt.Fprintln(os.Stderr, i18n.TranslateFormat(cfg.Language, "cli.command_usage.list", map[string]string{"binary": binaryName}))
				return 2
			}
			page = parsed
		}
		err = runner.List(page)

	case "whatis":
		if len(cmdArgs) == 0 {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(cfg.Language, "cli.command_usage.whatis", map[string]string{"binary": binaryName}))
			return 2
		}
		err = runner.Whatis(cmdArgs[0])

	case "apropos":
		if len(cmdArgs) == 0 {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(cfg.Language, "cli.command_usage.apropos", map[string]string{"binary": binaryName}))
			return 2
		}
		query := strings.Join(cmdArgs, " ")
		err = runner.Apropos(query)

	case "stats":
		err = runner.Stats()

	case "sections":
		err = runner.Sections()

	case "platforms":
		err = runner.Platforms()

	case "health":
		err = runner.HealthCheck()

	default:
		// Treat unknown command as man page name
		name, section := parseManArgs(cmdArgs)
		if command != "" {
			if name != "" {
				name = command + " " + name
			} else {
				name = command
			}
		}
		err = runner.Man(name, section)
	}

	if err != nil {
		runner.LogError(err)
		return printCLIError(err, cfg.ServerURL, cfg.Language)
	}
	return 0
}

// parseManArgs parses man command arguments.
// Supports: NAME, SECTION NAME, NAME(SECTION)
func parseManArgs(args []string) (name, section string) {
	if len(args) == 0 {
		return "", ""
	}

	if len(args) == 1 {
		arg := args[0]
		// Check for name(section) format
		if idx := strings.Index(arg, "("); idx > 0 {
			if endIdx := strings.Index(arg, ")"); endIdx > idx {
				return arg[:idx], arg[idx+1 : endIdx]
			}
		}
		return arg, ""
	}

	// Check if first arg looks like a section number
	first := args[0]
	if len(first) <= 2 && (first[0] >= '1' && first[0] <= '9' || first == "n" || first == "l") {
		return args[1], first
	}

	// Otherwise, treat as name with possible section
	return args[0], ""
}

func getEnv(key, defaultVal string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return defaultVal
}

func printHelp(binaryName string, languages ...string) {
	language := "en"
	if len(languages) > 0 {
		language = i18n.NormalizeLanguage(languages[0])
	}
	fmt.Print(clientHelp(binaryName, language))
}

func clientHelp(binaryName, language string) string {
	help := i18n.TranslateFormat(language, "cli.client_help", map[string]string{
		"binary":  binaryName,
		"version": Version,
	})
	return help + "\n" + i18n.Translate(language, "cli.screen_reader_path") + "\n"
}

func bootstrapClientLanguage(flagLanguage string) string {
	if strings.TrimSpace(flagLanguage) != "" {
		return i18n.NormalizeLanguage(flagLanguage)
	}
	if locale := strings.TrimSpace(os.Getenv("LC_ALL")); locale != "" {
		return i18n.NormalizeLanguage(locale)
	}
	return i18n.NormalizeLanguage(os.Getenv("LANG"))
}

func resolveClientLanguage(config clientConfigFile, flagLanguage string) string {
	if strings.TrimSpace(flagLanguage) != "" {
		return i18n.NormalizeLanguage(flagLanguage)
	}
	language := strings.ToLower(strings.TrimSpace(configValue(config, "defaults", "lang")))
	if language != "" && language != "auto" {
		return i18n.NormalizeLanguage(language)
	}
	systemLanguage := os.Getenv("LC_ALL")
	if strings.TrimSpace(systemLanguage) == "" {
		systemLanguage = os.Getenv("LANG")
	}
	return detectClientLanguage(systemLanguage)
}

func printVersion(binaryName string, languages ...string) {
	language := "en"
	if len(languages) > 0 {
		language = i18n.NormalizeLanguage(languages[0])
	}
	fmt.Print(clientVersionInfo(binaryName, language))
}

func clientVersionInfo(binaryName, language string) string {
	return i18n.TranslateFormat(language, "cli.version_info", map[string]string{
		"binary":  binaryName,
		"version": Version,
		"commit":  CommitID,
		"built":   BuildDate,
		"site":    OfficialSite,
	})
}
