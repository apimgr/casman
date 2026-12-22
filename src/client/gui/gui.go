//go:build gui && (linux || darwin || windows)

// Package gui implements the optional native CLI application.
package gui

import (
	"errors"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/apimgr/casman/src/client/api"
	"github.com/apimgr/casman/src/client/cmd"
	"github.com/apimgr/casman/src/client/logging"
	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/common/theme"
	"github.com/gogpu/gg"
	_ "github.com/gogpu/gg/gpu"
	"github.com/gogpu/gogpu"
	"github.com/gogpu/ui/app"
	"github.com/gogpu/ui/core/button"
	"github.com/gogpu/ui/core/checkbox"
	"github.com/gogpu/ui/core/dialog"
	"github.com/gogpu/ui/core/textfield"
	"github.com/gogpu/ui/desktop"
	"github.com/gogpu/ui/primitives"
	"github.com/gogpu/ui/state"
	"github.com/gogpu/ui/theme/material3"
	"github.com/gogpu/ui/widget"
)

// Available reports that this binary includes the native GUI.
func Available() bool { return true }

// Run opens the native CLI application and its first-run connection setup.
func Run(cfg *cmd.Config, save func(string, string, bool, bool) error) error {
	if cfg == nil {
		return errors.New(guiText("en", "configuration_required"))
	}
	server := state.NewSignal(cfg.ServerURL)
	token := state.NewSignal(cfg.Token)
	query := state.NewSignal("")
	result := state.NewSignal(guiText(cfg.Language, "initial_result"))
	busy := state.NewSignal(false)
	saveConfig := state.NewSignal(true)
	setAsDefault := state.NewSignal(false)
	autostart := state.NewSignal(autostartEnabled())
	showingSetup := guiNeedsSetup(cfg.ServerURL)
	setupTransition := state.NewSignal(false)
	errorEvents := make(chan string, 8)
	reportError := func(message string) {
		result.Set(i18n.TranslateFormat(cfg.Language, "cli.gui.error_result", map[string]string{"message": message}))
		select {
		case errorEvents <- message:
		default:
		}
	}
	gpuApp := gogpu.NewApp(gogpu.DefaultConfig().WithTitle(guiText(cfg.Language, "window_title")).WithSize(900, 760))
	initialSystemDark := systemDarkMode()
	themeName := configuredTheme(cfg.TUITheme, initialSystemDark)
	seed := paletteSeed(themeName)
	m3 := material3.NewDark(widget.Hex(seed))
	if themeName == theme.ThemeLight {
		m3 = material3.New(widget.Hex(seed))
	}
	logger, err := logging.New(cfg.LogFile, cfg.LogLevel, cfg.LogRotate, cfg.LogKeep)
	if err != nil {
		return fmt.Errorf("%s: %w", guiText(cfg.Language, "logger_init_failed"), err)
	}
	defer logger.Close()
	client := func(serverURL, ownerToken string) (*api.Client, error) {
		configured := api.NewConfigured(serverURL, ownerToken, cfg.APIVersion, cfg.Timeout, cfg.Retries, cfg.RetryDelay)
		configured.SearchLimit = cfg.Limit
		configured.Language = cfg.Language
		if cfg.CacheEnabled {
			if err := configured.ConfigureResponseCache(cfg.CacheDir, true, cfg.CacheTTL, cfg.CacheMaxBytes); err != nil {
				return nil, err
			}
		}
		return configured, nil
	}
	run := func(command string) {
		if !busy.Get() {
			busy.Set(true)
			result.Set(guiText(cfg.Language, "working"))
			go func() {
				defer busy.Set(false)
				serverURL := strings.TrimSpace(server.Get())
				if serverURL == "" {
					reportError(guiText(cfg.Language, "connect_first"))
					return
				}
				apiClient, err := client(serverURL, token.Get())
				if err != nil {
					logger.Error("configure GUI API client", "error", err.Error())
					reportError(guiText(cfg.Language, "client_config_failed"))
					return
				}
				logger.Debug("GUI request started", "command", command, "server", serverURL)
				value, err := execute(apiClient, command, query.Get(), cfg.Language)
				if err != nil {
					logger.Error("GUI command failed", "command", command, "error", err.Error())
					reportError(err.Error())
					return
				}
				result.Set(value)
			}()
		}
	}
	var uiApp *app.App
	makeButton := func(label, hint string, action func()) widget.Widget {
		return button.New(
			button.TextOpt(label),
			button.OnClick(action),
			button.A11yHint(hint),
			button.PainterOpt(material3.ButtonPainter{Theme: m3}),
		)
	}
	commands := commandOptions(cfg.Language)
	var buildHome func() widget.Widget
	var buildSetup func() widget.Widget
	var activeCommand *commandOption
	buildCommandScreen := func(command commandOption) widget.Widget {
		children := []widget.Widget{
			makeButton(guiText(cfg.Language, "back_to_commands"), guiText(cfg.Language, "back_to_commands"), func() { activeCommand = nil; uiApp.SetRoot(buildHome()) }),
			primitives.Text(command.label).FontSize(26).Bold(),
		}
		if commandNeedsInput(command.name) {
			children = append(children,
				primitives.Text(guiText(cfg.Language, "query_label")),
				textfield.New(textfield.Placeholder(guiText(cfg.Language, "query_placeholder")), textfield.A11yLabel(guiText(cfg.Language, "query_label")), textfield.ValueSignal(query), textfield.InputTypeOpt(textfield.TypeSearch)),
			)
		}
		children = append(children,
			makeButton(guiText(cfg.Language, "run_command"), i18n.TranslateFormat(cfg.Language, "cli.gui.run_command_hint", map[string]string{"command": command.label}), func() { run(command.name) }),
			primitives.TextFn(func() string { return result.Get() }).FontSize(15),
		)
		return primitives.Box(children...).Padding(24).Gap(16).Background(paletteColor(themeName))
	}
	openCommand := func(command commandOption) {
		activeCommand = &command
		query.Set("")
		result.Set(guiText(cfg.Language, "initial_result"))
		uiApp.SetRoot(buildCommandScreen(command))
	}
	setupAction := func() {
		if busy.Get() {
			return
		}
		busy.Set(true)
		result.Set(guiText(cfg.Language, "checking_setup"))
		go func() {
			defer busy.Set(false)
			serverURL, ownerToken := strings.TrimSpace(server.Get()), strings.TrimSpace(token.Get())
			if validation := validateServerURL(serverURL, cfg.Language); validation != "" {
				reportError(validation)
				return
			}
			apiClient, err := client(serverURL, ownerToken)
			if err != nil {
				logger.Error("configure GUI setup client", "error", err.Error())
				reportError(guiText(cfg.Language, "client_config_failed"))
				return
			}
			if err := apiClient.AutodiscoverCheck(); err != nil {
				logger.Error("GUI setup project identity check failed", "server", serverURL, "error", err.Error())
				reportError(i18n.TranslateFormat(cfg.Language, "cli.gui.server_check_failed", map[string]string{"error": err.Error()}))
				return
			}
			if _, err := apiClient.HealthCheck(); err != nil {
				logger.Error("GUI setup server check failed", "server", serverURL, "error", err.Error())
				reportError(i18n.TranslateFormat(cfg.Language, "cli.gui.server_check_failed", map[string]string{"error": err.Error()}))
				return
			}
			if ownerToken != "" {
				if err := apiClient.AuthCheck(); err != nil {
					logger.Error("GUI setup token check failed", "server", serverURL, "error", err.Error())
					reportError(i18n.TranslateFormat(cfg.Language, "cli.gui.token_check_failed", map[string]string{"error": err.Error()}))
					return
				}
			}
			if save != nil {
				if err := save(serverURL, ownerToken, saveConfig.Get(), setAsDefault.Get()); err != nil {
					logger.Error("save GUI setup", "error", err.Error())
					reportError(i18n.TranslateFormat(cfg.Language, "cli.gui.save_failed", map[string]string{"error": err.Error()}))
					return
				}
			}
			server.Set(serverURL)
			token.Set(ownerToken)
			setupTransition.Set(true)
			if saveConfig.Get() {
				result.Set(guiText(cfg.Language, "connection_saved"))
			} else {
				result.Set(guiText(cfg.Language, "connection_tested"))
			}
		}()
	}
	openSetup := func() {
		activeCommand = nil
		showingSetup = true
		result.Set(guiText(cfg.Language, "initial_result"))
		uiApp.SetRoot(buildSetup())
	}
	buildSetup = func() widget.Widget {
		setupChildren := []widget.Widget{
			primitives.Text(guiText(cfg.Language, "setup_preferences_heading")).FontSize(20).Bold(),
			checkbox.New(checkbox.LabelOpt(guiText(cfg.Language, "save_config")), checkbox.CheckedSignal(saveConfig), checkbox.A11yHint(guiText(cfg.Language, "save_config")), checkbox.PainterOpt(material3.CheckboxPainter{Theme: m3})),
			checkbox.New(checkbox.LabelOpt(guiText(cfg.Language, "set_default")), checkbox.CheckedSignal(setAsDefault), checkbox.A11yHint(guiText(cfg.Language, "set_default")), checkbox.PainterOpt(material3.CheckboxPainter{Theme: m3})),
		}
		if autostartSupported() {
			setupChildren = append(setupChildren, checkbox.New(
				checkbox.LabelOpt(guiText(cfg.Language, "start_on_login")),
				checkbox.CheckedSignal(autostart),
				checkbox.OnToggle(func(enabled bool) {
					if err := setAutostart(enabled, cfg.Language); err != nil {
						logger.Warn("update GUI login autostart", "error", err.Error())
						autostart.Set(false)
						result.Set(guiText(cfg.Language, "autostart_warning"))
					}
				}),
				checkbox.A11yHint(guiText(cfg.Language, "start_on_login")),
				checkbox.PainterOpt(material3.CheckboxPainter{Theme: m3}),
			))
		}
		children := []widget.Widget{
			primitives.Text(guiText(cfg.Language, "window_title")).FontSize(28).Bold(),
			primitives.Text(guiText(cfg.Language, "intro")),
			primitives.Text(guiText(cfg.Language, "server_label")),
			textfield.New(textfield.Placeholder(guiText(cfg.Language, "server_placeholder")), textfield.A11yLabel(guiText(cfg.Language, "server_label")), textfield.ValueSignal(server), textfield.Validation(func(value string) string { return validateServerURL(value, cfg.Language) }), textfield.InputTypeOpt(textfield.TypeText)),
			primitives.Text(guiText(cfg.Language, "token_label")),
			textfield.New(textfield.Placeholder(guiText(cfg.Language, "token_placeholder")), textfield.A11yLabel(guiText(cfg.Language, "token_label")), textfield.ValueSignal(token), textfield.InputTypeOpt(textfield.TypePassword)),
		}
		children = append(children, setupChildren...)
		children = append(children,
			makeButton(guiText(cfg.Language, "test_connection"), guiText(cfg.Language, "test_connection"), setupAction),
			primitives.TextFn(func() string { return result.Get() }).FontSize(15),
		)
		return primitives.Box(children...).Padding(24).Gap(12).Background(paletteColor(themeName))
	}
	buildHome = func() widget.Widget {
		commandButtons := make([]widget.Widget, 0, len(commands))
		for _, command := range commands {
			command := command
			commandButtons = append(commandButtons, makeButton(command.label, i18n.TranslateFormat(cfg.Language, "cli.gui.open_command_hint", map[string]string{"command": command.label}), func() { openCommand(command) }))
		}
		children := []widget.Widget{
			primitives.Text(guiText(cfg.Language, "window_title")).FontSize(28).Bold(),
			primitives.Text(guiText(cfg.Language, "intro")),
			makeButton(guiText(cfg.Language, "connection_settings"), guiText(cfg.Language, "connection_settings"), openSetup),
			primitives.Text(guiText(cfg.Language, "commands_heading")).FontSize(20).Bold(),
			primitives.Box(commandButtons...).Gap(8),
			primitives.TextFn(func() string { return result.Get() }).FontSize(15),
		}
		return primitives.Box(children...).Padding(24).Gap(12).Background(paletteColor(themeName))
	}
	uiApp = app.New(
		app.WithWindowProvider(gpuApp),
		app.WithPlatformProvider(gpuApp),
		app.WithEventSource(gpuApp.EventSource()),
		app.WithTheme(m3.AsTheme()),
	)
	if showingSetup {
		uiApp.SetRoot(buildSetup())
	} else {
		uiApp.SetRoot(buildHome())
	}
	var activeDialog *dialog.Widget
	lastSystemDark := initialSystemDark
	gpuApp.OnUpdate(func(float64) {
		if shouldEnterCommandMenu(showingSetup, setupTransition.Get()) {
			setupTransition.Set(false)
			showingSetup = false
			uiApp.SetRoot(buildHome())
		}
		if cfg.TUITheme == "system" {
			systemDark := gpuApp.DarkMode()
			if systemDark != lastSystemDark {
				lastSystemDark = systemDark
				themeName = configuredTheme("system", systemDark)
				seed := paletteSeed(themeName)
				if themeName == theme.ThemeDark {
					m3 = material3.NewDark(widget.Hex(seed))
				} else {
					m3 = material3.New(widget.Hex(seed))
				}
				uiApp.SetTheme(m3.AsTheme())
				if activeCommand != nil {
					uiApp.SetRoot(buildCommandScreen(*activeCommand))
				} else if showingSetup {
					uiApp.SetRoot(buildSetup())
				} else {
					uiApp.SetRoot(buildHome())
				}
			}
		}
		select {
		case message := <-errorEvents:
			if activeDialog != nil && activeDialog.IsOpen() {
				activeDialog.Close(uiApp.Window().Context())
			}
			activeDialog = dialog.New(
				dialog.Title(guiText(cfg.Language, "request_failed")),
				dialog.Content(primitives.Text(message)),
				dialog.Actions(dialog.Action{Label: guiText(cfg.Language, "ok"), Default: true}),
				dialog.PainterOpt(material3.DialogPainter{Theme: m3}),
			)
			activeDialog.Show(uiApp.Window().Context())
		default:
		}
	})
	gpuApp.OnClose(func() { gg.CloseAccelerator() })
	return desktop.Run(gpuApp, uiApp)
}

func configuredTheme(configured string, systemDark bool) theme.ThemeName {
	if configured == "light" || configured == "system" && !systemDark {
		return theme.ThemeLight
	}
	return theme.ThemeDark
}

type commandOption struct {
	name  string
	label string
}

func commandNeedsInput(command string) bool {
	switch command {
	case "man", "search", "list", "whatis", "apropos":
		return true
	default:
		return false
	}
}

func guiNeedsSetup(serverURL string) bool {
	return strings.TrimSpace(serverURL) == ""
}

func shouldEnterCommandMenu(showingSetup, setupSucceeded bool) bool {
	return showingSetup && setupSucceeded
}

func commandOptions(language string) []commandOption {
	return []commandOption{
		{"man", guiText(language, "command.man")},
		{"search", guiText(language, "command.search")},
		{"list", guiText(language, "command.list")},
		{"whatis", guiText(language, "command.whatis")},
		{"apropos", guiText(language, "command.apropos")},
		{"stats", guiText(language, "command.stats")},
		{"sections", guiText(language, "command.sections")},
		{"platforms", guiText(language, "command.platforms")},
		{"health", guiText(language, "command.health")},
	}
}

func guiText(language, key string) string {
	return i18n.Translate(language, "cli.gui."+key)
}

func execute(client *api.Client, command, input, language string) (string, error) {
	input = strings.TrimSpace(input)
	switch command {
	case "man":
		name, section := parseManQuery(input)
		if name == "" {
			return "", errors.New(guiText(language, "page_name_required"))
		}
		var page *api.ManPage
		var err error
		if section != "" {
			page, err = client.GetManPageSection(section, name)
		} else {
			page, err = client.GetManPage(name)
		}
		if err != nil {
			return "", err
		}
		content := page.ContentText
		if content == "" {
			content = page.ContentMarkdown
		}
		if content == "" {
			content = stripHTML(page.ContentHTML)
		}
		if content == "" {
			return "", errors.New(guiText(language, "empty_man_page"))
		}
		return fmt.Sprintf("%s(%s) — %s\n\n%s", page.Name, page.Section, page.Title, content), nil
	case "search":
		if input == "" {
			return "", errors.New(guiText(language, "search_query_required"))
		}
		value, err := client.Search(input, "", "", 1)
		if err != nil {
			return "", err
		}
		if len(value.Results) == 0 {
			return clientOutputText(language, "no_results", map[string]string{"query": input}), nil
		}
		var output strings.Builder
		output.WriteString(clientOutputText(language, "found_results", map[string]string{"count": i18n.FormatInteger(value.Total, language), "query": input}))
		for _, result := range value.Results {
			output.WriteString(renderGUIResult(language, result))
		}
		return output.String(), nil
	case "list":
		page := 1
		if input != "" {
			parsed, parseErr := strconv.Atoi(input)
			if parseErr != nil || parsed < 1 {
				return "", errors.New(i18n.TranslateFormat(language, "cli.client_config.positive_integer", map[string]string{"setting": "PAGE"}))
			}
			page = parsed
		}
		response, err := client.Browse(page)
		if err != nil {
			return "", err
		}
		var output strings.Builder
		pageCount := 0
		if response.Limit > 0 {
			pageCount = (response.Total + response.Limit - 1) / response.Limit
		}
		if pageCount > 0 {
			fmt.Fprintln(&output, i18n.TranslateFormat(language, "cli.client_output.list_page", map[string]string{
				"page":  i18n.FormatInteger(response.Page, language),
				"pages": i18n.FormatInteger(pageCount, language),
			}))
		}
		for _, item := range response.Pages {
			fmt.Fprintln(&output, i18n.TranslateFormat(language, "cli.client_output.list_item", map[string]string{
				"name": item.Name, "section": item.Section, "platform": item.Platform, "title": item.Title,
			}))
		}
		if len(response.Pages) == 0 {
			output.WriteString(i18n.Translate(language, "cli.client_output.list_empty"))
		}
		return output.String(), nil
	case "whatis":
		if input == "" {
			return "", errors.New(guiText(language, "page_name_required"))
		}
		value, err := client.Whatis(input)
		if err != nil {
			return "", err
		}
		return renderGUIResults(language, input, value), nil
	case "apropos":
		if input == "" {
			return "", errors.New(guiText(language, "search_query_required"))
		}
		value, err := client.Apropos(input)
		if err != nil {
			return "", err
		}
		return renderGUIResults(language, input, value), nil
	case "stats":
		value, err := client.GetStats()
		if err != nil {
			return "", err
		}
		return renderGUIStats(language, value), nil
	case "sections":
		value, err := client.GetSections()
		if err != nil {
			return "", err
		}
		var output strings.Builder
		fmt.Fprintln(&output, clientOutputText(language, "sections_heading", nil))
		for _, section := range value {
			fmt.Fprintf(&output, "  %s  %-30s %s\n", section.ID, section.Name, clientOutputText(language, "item_count", map[string]string{"count": i18n.FormatInteger(section.Count, language)}))
		}
		return output.String(), nil
	case "platforms":
		value, err := client.GetPlatforms()
		if err != nil {
			return "", err
		}
		var output strings.Builder
		fmt.Fprintln(&output, clientOutputText(language, "platforms_heading", nil))
		for _, platform := range value {
			fmt.Fprintf(&output, "  %-12s %s", platform.ID, platform.Name)
			if platform.Count > 0 {
				fmt.Fprintf(&output, " %s", clientOutputText(language, "item_count", map[string]string{"count": i18n.FormatInteger(platform.Count, language)}))
			}
			output.WriteByte('\n')
		}
		return output.String(), nil
	case "health":
		healthy, err := client.HealthCheck()
		if err != nil {
			return "", err
		}
		if !healthy {
			return guiText(language, "health_degraded"), nil
		}
		return guiText(language, "health_healthy"), nil
	default:
		return "", fmt.Errorf("%s", i18n.TranslateFormat(language, "cli.gui.unknown_command", map[string]string{"command": command}))
	}
}

func clientOutputText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.client_output."+key, values)
}

func renderGUIResults(language, query string, results []api.SearchResult) string {
	if len(results) == 0 {
		return clientOutputText(language, "nothing_appropriate", map[string]string{"term": query})
	}
	var output strings.Builder
	for _, result := range results {
		output.WriteString(renderGUIResult(language, result))
	}
	return output.String()
}

func renderGUIResult(language string, result api.SearchResult) string {
	return clientOutputText(language, "result_item", map[string]string{
		"name": result.Name, "section": result.Section, "title": result.Title,
	}) + "\n"
}

func renderGUIStats(language string, stats *api.Stats) string {
	var output strings.Builder
	fmt.Fprintln(&output, clientOutputText(language, "stats_heading", nil))
	fmt.Fprintln(&output, clientOutputText(language, "stats_pages", map[string]string{"count": i18n.FormatInteger(stats.TotalPages, language)}))
	fmt.Fprintln(&output, clientOutputText(language, "stats_sections", map[string]string{"count": i18n.FormatInteger(stats.TotalSections, language)}))
	fmt.Fprintln(&output, clientOutputText(language, "stats_platforms", map[string]string{"count": i18n.FormatInteger(stats.TotalPlatforms, language)}))
	fmt.Fprintln(&output, clientOutputText(language, "stats_languages", map[string]string{"count": i18n.FormatInteger(stats.TotalLanguages, language)}))
	if len(stats.BySection) > 0 {
		fmt.Fprintln(&output, "\n"+clientOutputText(language, "by_section", nil))
		sections := make([]string, 0, len(stats.BySection))
		for section := range stats.BySection {
			sections = append(sections, section)
		}
		sort.Strings(sections)
		for _, section := range sections {
			fmt.Fprintln(&output, clientOutputText(language, "section_count", map[string]string{"section": section, "count": i18n.FormatInteger(stats.BySection[section], language)}))
		}
	}
	if len(stats.ByPlatform) > 0 {
		fmt.Fprintln(&output, "\n"+clientOutputText(language, "by_platform", nil))
		platforms := make([]string, 0, len(stats.ByPlatform))
		for platform := range stats.ByPlatform {
			platforms = append(platforms, platform)
		}
		sort.Strings(platforms)
		for _, platform := range platforms {
			fmt.Fprintln(&output, clientOutputText(language, "platform_count", map[string]string{"platform": platform, "count": i18n.FormatInteger(stats.ByPlatform[platform], language)}))
		}
	}
	return output.String()
}

func parseManQuery(query string) (string, string) {
	query = strings.TrimSpace(query)
	if open := strings.LastIndex(query, "("); open > 0 && strings.HasSuffix(query, ")") {
		return strings.TrimSpace(query[:open]), strings.TrimSpace(query[open+1 : len(query)-1])
	}
	parts := strings.Fields(query)
	if len(parts) == 2 && len(parts[0]) > 0 && parts[0][0] >= '0' && parts[0][0] <= '9' {
		return parts[1], parts[0]
	}
	return query, ""
}

var htmlTagPattern = regexp.MustCompile(`<[^>]*>`)

func stripHTML(value string) string {
	return strings.TrimSpace(html.UnescapeString(htmlTagPattern.ReplaceAllString(value, "")))
}

func paletteSeed(name theme.ThemeName) uint32 {
	primary := theme.GetPalette(name).Primary
	var seed uint32
	_, _ = fmt.Sscanf(strings.TrimPrefix(primary, "#"), "%06x", &seed)
	return seed
}

func paletteColor(name theme.ThemeName) widget.Color {
	background := strings.TrimPrefix(theme.GetPalette(name).Background, "#")
	var red, green, blue uint8
	_, _ = fmt.Sscanf(background, "%02x%02x%02x", &red, &green, &blue)
	return widget.RGBA8(red, green, blue, 255)
}

func validateServerURL(value, language string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return guiText(language, "server_required")
	}
	parsed, err := url.ParseRequestURI(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return guiText(language, "server_invalid")
	}
	return ""
}
