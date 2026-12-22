// Package tui provides terminal user interface components using bubbletea.
// PART 32 requires the client TUI to be professional and fully functional.
package tui

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"github.com/apimgr/casman/src/client/api"
	"github.com/apimgr/casman/src/client/logging"
	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/common/theme"
)

// Styles for the TUI
var (
	titleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color(theme.TerminalPaletteDark.Primary)).
			Padding(0, 1)

	infoStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color(theme.TerminalPaletteDark.Muted))

	selectedStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color(theme.TerminalPaletteDark.Primary)).
			Bold(true)

	helpStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color(theme.TerminalPaletteDark.Muted))

	errorStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color(theme.TerminalPaletteDark.Error))

	borderStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color(theme.TerminalPaletteDark.Border))
)

// Preferences controls TUI rendering and input behavior.
type Preferences struct {
	BinaryName string
	Version    string
	Theme      string
	Mouse      bool
	Unicode    bool
	Color      bool
	Verbose    bool
	LogFile    string
	LogLevel   string
	LogRotate  string
	LogKeep    string
}

func applyPreferences(preferences Preferences) {
	name := theme.ThemeName(preferences.Theme)
	if name == theme.ThemeAuto {
		if lipgloss.HasDarkBackground() {
			name = theme.ThemeDark
		} else {
			name = theme.ThemeLight
		}
	}
	palette := theme.GetTerminalPalette(name)
	if preferences.Color {
		lipgloss.SetColorProfile(termenv.ANSI256)
	} else {
		lipgloss.SetColorProfile(termenv.Ascii)
	}
	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(palette.Primary)).Padding(0, 1)
	infoStyle = lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Muted))
	selectedStyle = lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Primary)).Bold(true)
	helpStyle = lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Muted))
	errorStyle = lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Error))
	border := lipgloss.RoundedBorder()
	if !preferences.Unicode {
		border = lipgloss.Border{Top: "-", Bottom: "-", Left: "|", Right: "|", TopLeft: "+", TopRight: "+", BottomLeft: "+", BottomRight: "+"}
	}
	borderStyle = lipgloss.NewStyle().Border(border).BorderForeground(lipgloss.Color(palette.Border))
}

// View states
type viewState int

const (
	viewHome viewState = iota
	viewSearch
	viewResults
	viewManPage
	viewInfo
)

// model is the main TUI model
type model struct {
	client     *api.Client
	width      int
	height     int
	state      viewState
	err        error
	quitting   bool
	serverURL  string
	language   string
	binaryName string
	version    string

	// Search components
	searchInput textinput.Model
	searching   bool
	queryAction string
	homeList    list.Model

	// Results components
	resultsList list.Model
	results     []api.SearchResult

	// Man page viewer
	viewport viewport.Model
	manPage  *api.ManPage
	infoText string
	logger   *logging.Logger
}

// resultItem implements list.Item for search results
type resultItem struct {
	name     string
	section  string
	title    string
	platform string
}

type commandItem struct {
	action      string
	name        string
	description string
}

func (i commandItem) Title() string       { return i.name }
func (i commandItem) Description() string { return i.description }
func (i commandItem) FilterValue() string { return i.name }

func (i resultItem) Title() string { return fmt.Sprintf("%s(%s)", i.name, i.section) }
func (i resultItem) Description() string {
	if i.platform == "" {
		return i.title
	}
	return fmt.Sprintf("[%s] %s", i.platform, i.title)
}
func (i resultItem) FilterValue() string { return i.name }

// Messages
type searchResultMsg struct {
	results []api.SearchResult
	heading string
	err     error
}

type manPageMsg struct {
	page *api.ManPage
	err  error
}

type infoMsg struct {
	content string
	err     error
}

// Run starts the TUI application.
func Run(serverURL, token string) error {
	return RunWithClient(api.New(serverURL, token))
}

// RunWithClient starts the TUI using the caller's configured API client.
func RunWithClient(client *api.Client) error {
	return RunWithPreferences(client, Preferences{Theme: "dark", Mouse: true, Unicode: true, Color: theme.ColorEnabled("auto")})
}

// RunWithPreferences starts the TUI with its configured presentation options.
func RunWithPreferences(client *api.Client, preferences Preferences) error {
	if client == nil {
		return fmt.Errorf("API client is required")
	}
	if preferences.Theme == "" {
		preferences.Theme = "dark"
	}
	if preferences.Verbose && preferences.LogLevel == "warn" {
		preferences.LogLevel = "debug"
	}
	var logger *logging.Logger
	if preferences.LogFile != "" {
		var err error
		logger, err = logging.New(preferences.LogFile, preferences.LogLevel, preferences.LogRotate, preferences.LogKeep)
		if err != nil {
			return i18n.NewLocalizedError(i18n.Translate(client.Language, "cli.client_config.logger_setup_failed"), err)
		}
	}
	applyPreferences(preferences)

	// Create search input
	ti := textinput.New()
	ti.Placeholder = tuiText(client.Language, "search_placeholder")
	ti.Focus()
	ti.CharLimit = 256
	ti.Width = 50

	// Create results list
	delegate := list.NewDefaultDelegate()
	delegate.Styles.SelectedTitle = selectedStyle
	l := list.New([]list.Item{}, delegate, 0, 0)
	l.Title = tuiText(client.Language, "results_title_default")
	l.SetShowStatusBar(false)
	l.SetShowHelp(false)
	home := list.New(commandMenuItems(client.Language), list.NewDefaultDelegate(), 0, 0)
	home.Title = tuiText(client.Language, "home_title")
	home.SetShowStatusBar(false)
	home.SetShowHelp(false)

	// Create viewport
	vp := viewport.New(80, 20)

	m := model{
		client:      client,
		serverURL:   client.ServerURL,
		language:    client.Language,
		binaryName:  preferences.BinaryName,
		version:     preferences.Version,
		state:       viewHome,
		searchInput: ti,
		homeList:    home,
		resultsList: l,
		viewport:    vp,
		logger:      logger,
	}

	options := []tea.ProgramOption{tea.WithAltScreen()}
	if preferences.Mouse {
		options = append(options, tea.WithMouseCellMotion())
	}
	p := tea.NewProgram(m, options...)
	_, err := p.Run()
	if logger != nil {
		if closeErr := logger.Close(); err == nil {
			err = closeErr
		}
	}
	return err
}

func commandMenuItems(language string) []list.Item {
	return []list.Item{
		commandItem{action: "man page", name: tuiText(language, "command_name.man"), description: i18n.Translate(language, "cli.interactive_tui_descriptions.command.man")},
		commandItem{action: "search", name: tuiText(language, "command_name.search"), description: i18n.Translate(language, "cli.interactive_tui_descriptions.command.search")},
		commandItem{action: "list", name: tuiText(language, "command_name.list"), description: i18n.Translate(language, "cli.interactive_tui_descriptions.command.list")},
		commandItem{action: "whatis", name: tuiText(language, "command_name.whatis"), description: i18n.Translate(language, "cli.interactive_tui_descriptions.command.whatis")},
		commandItem{action: "apropos", name: tuiText(language, "command_name.apropos"), description: i18n.Translate(language, "cli.interactive_tui_descriptions.command.apropos")},
		commandItem{action: "statistics", name: tuiText(language, "command_name.statistics"), description: i18n.Translate(language, "cli.interactive_tui_descriptions.command.stats")},
		commandItem{action: "sections", name: tuiText(language, "command_name.sections"), description: i18n.Translate(language, "cli.interactive_tui_descriptions.command.sections")},
		commandItem{action: "platforms", name: tuiText(language, "command_name.platforms"), description: i18n.Translate(language, "cli.interactive_tui_descriptions.command.platforms")},
		commandItem{action: "health", name: tuiText(language, "command_name.health"), description: i18n.Translate(language, "cli.interactive_tui_descriptions.command.health")},
	}
}

func tuiText(language, key string) string {
	return i18n.Translate(language, "cli.interactive_tui."+key)
}

func (m model) Init() tea.Cmd {
	return textinput.Blink
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	var cmds []tea.Cmd

	switch msg := msg.(type) {
	case tea.KeyMsg:
		// Global key handlers
		switch msg.String() {
		case "ctrl+c":
			m.quitting = true
			return m, tea.Quit
		case "q":
			if m.state == viewHome {
				m.quitting = true
				return m, tea.Quit
			}
			m.state = viewHome
			m.err = nil
			return m, nil

		case "esc":
			m.state = viewHome
			m.err = nil
			return m, nil

		case "enter":
			switch m.state {
			case viewHome:
				selected, ok := m.homeList.SelectedItem().(commandItem)
				if !ok {
					return m, nil
				}
				m.err = nil
				m.queryAction = selected.action
				switch m.queryAction {
				case "man page", "search", "list", "whatis", "apropos":
					m.searchInput.SetValue("")
					m.searchInput.Placeholder = tuiText(m.language, "search_prompt")
					if m.queryAction == "list" {
						m.searchInput.Placeholder = tuiText(m.language, "list_page_prompt")
					}
					m.searchInput.Focus()
					m.state = viewSearch
					return m, textinput.Blink
				case "statistics", "sections", "platforms", "health":
					return m, m.loadInfo(m.queryAction)
				}
			case viewSearch:
				if m.searchInput.Value() != "" || m.queryAction == "list" {
					m.searching = true
					return m, m.doQuery(m.searchInput.Value())
				}
			case viewResults:
				if len(m.results) > 0 {
					selected := m.resultsList.SelectedItem()
					if item, ok := selected.(resultItem); ok {
						return m, m.fetchManPage(item.name, item.section)
					}
				}
			}
		}

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.resultsList.SetSize(msg.Width-4, msg.Height-8)
		m.viewport.Width = msg.Width - 4
		m.viewport.Height = msg.Height - 6
		m.homeList.SetSize(msg.Width-4, msg.Height-8)

	case searchResultMsg:
		m.searching = false
		if msg.err != nil {
			if m.logger != nil {
				m.logger.Error("TUI request failed", "error", msg.err.Error())
			}
			m.err = msg.err
			return m, nil
		}
		m.results = msg.results
		m.state = viewResults
		operation := m.queryAction
		if operation == "man page" {
			operation = "man"
		}
		m.resultsList.Title = msg.heading
		if m.resultsList.Title == "" {
			m.resultsList.Title = i18n.TranslateFormat(m.language, "cli.interactive_tui.results_title", map[string]string{"operation": resultOperationName(m.language, operation)})
		}

		// Convert to list items
		items := make([]list.Item, len(msg.results))
		for i, r := range msg.results {
			items[i] = resultItem{
				name:     r.Name,
				section:  r.Section,
				title:    r.Title,
				platform: r.Platform,
			}
		}
		m.resultsList.SetItems(items)
		return m, nil

	case manPageMsg:
		if msg.err != nil {
			if m.logger != nil {
				m.logger.Error("TUI request failed", "error", msg.err.Error())
			}
			m.err = msg.err
			return m, nil
		}
		m.manPage = msg.page
		m.state = viewManPage

		// Set viewport content
		content := m.formatManPage(msg.page)
		m.viewport.SetContent(content)
		m.viewport.GotoTop()
		return m, nil

	case infoMsg:
		if msg.err != nil {
			if m.logger != nil {
				m.logger.Error("TUI request failed", "error", msg.err.Error())
			}
			m.err = msg.err
			return m, nil
		}
		m.infoText = msg.content
		m.viewport.SetContent(msg.content)
		m.viewport.GotoTop()
		m.state = viewInfo
		return m, nil
	}

	// Update current view component
	switch m.state {
	case viewHome:
		m.homeList, cmd = m.homeList.Update(msg)
		cmds = append(cmds, cmd)
	case viewSearch:
		m.searchInput, cmd = m.searchInput.Update(msg)
		cmds = append(cmds, cmd)
	case viewResults:
		m.resultsList, cmd = m.resultsList.Update(msg)
		cmds = append(cmds, cmd)
	case viewManPage:
		m.viewport, cmd = m.viewport.Update(msg)
		cmds = append(cmds, cmd)
	case viewInfo:
		m.viewport, cmd = m.viewport.Update(msg)
		cmds = append(cmds, cmd)
	}

	return m, tea.Batch(cmds...)
}

func (m model) View() string {
	if m.quitting {
		return ""
	}

	var s strings.Builder

	// Header
	binaryName, version := m.binaryName, m.version
	if binaryName == "" {
		binaryName = "casman-cli"
	}
	if version == "" {
		version = "dev"
	}
	header := titleStyle.Render("🚀 " + binaryName + " · 📦 " + version)
	s.WriteString(header)
	s.WriteString("\n")
	serverLabel := i18n.TranslateFormat(m.language, "cli.interactive_tui.server_label", map[string]string{"server": m.serverURL})
	s.WriteString(infoStyle.Render("📡 " + strings.TrimSpace(serverLabel)))
	s.WriteString("\n\n")

	// Main content
	switch m.state {
	case viewHome:
		s.WriteString(m.homeList.View())
	case viewSearch:
		s.WriteString(m.viewSearch())
	case viewResults:
		s.WriteString(m.viewResults())
	case viewManPage:
		s.WriteString(m.viewManPage())
	case viewInfo:
		s.WriteString(m.viewport.View())
	}

	// Help
	s.WriteString("\n")
	s.WriteString(m.viewHelp())
	if m.err != nil {
		s.WriteString("\n")
		s.WriteString(errorStyle.Render(i18n.TranslateFormat(m.language, "cli.interactive_tui.error_label", map[string]string{"error": m.err.Error()})))
	}

	return s.String()
}

func resultOperationName(language, operation string) string {
	switch operation {
	case "man":
		return tuiText(language, "command_name.man")
	case "search":
		return tuiText(language, "command_name.search")
	case "whatis":
		return tuiText(language, "command_name.whatis")
	case "apropos":
		return tuiText(language, "command_name.apropos")
	default:
		return i18n.Translate(language, "common.translation_unavailable")
	}
}

func (m model) viewSearch() string {
	var s strings.Builder

	s.WriteString(tuiText(m.language, "search_heading") + "\n\n")
	s.WriteString(borderStyle.Render(m.searchInput.View()))
	s.WriteString("\n\n")

	if m.searching {
		s.WriteString(infoStyle.Render(tuiText(m.language, "searching")))
	} else {
		s.WriteString(infoStyle.Render(tuiText(m.language, "search_hint")))
	}

	return s.String()
}

func (m model) viewResults() string {
	if len(m.results) == 0 {
		return infoStyle.Render(tuiText(m.language, "no_results"))
	}

	return m.resultsList.View()
}

func (m model) viewManPage() string {
	if m.manPage == nil {
		return infoStyle.Render(tuiText(m.language, "loading"))
	}

	return m.viewport.View()
}

func (m model) viewHelp() string {
	var help string
	switch m.state {
	case viewSearch:
		help = tuiText(m.language, "help.search")
	case viewHome:
		help = tuiText(m.language, "help.home")
	case viewResults:
		help = tuiText(m.language, "help.results")
	case viewManPage:
		help = tuiText(m.language, "help.man_page")
	case viewInfo:
		help = tuiText(m.language, "help.info")
	}
	return helpStyle.Render(help)
}

// formatManPage formats a man page for display
func (m model) formatManPage(page *api.ManPage) string {
	var s strings.Builder

	// Header
	header := fmt.Sprintf("%s(%s) - %s", page.Name, page.Section, page.Title)
	s.WriteString(titleStyle.Render(header))
	s.WriteString("\n\n")

	// Platform info
	if page.Platform != "" {
		s.WriteString(infoStyle.Render(i18n.TranslateFormat(m.language, "cli.interactive_tui.platform_label", map[string]string{"platform": page.Platform})))
		s.WriteString("\n\n")
	}

	// Content - prefer text, fall back to markdown
	content := page.ContentText
	if content == "" {
		content = page.ContentMarkdown
	}
	if content == "" {
		// Strip HTML as last resort
		content = stripBasicHTML(page.ContentHTML)
	}

	s.WriteString(content)

	// See also
	if len(page.SeeAlso) > 0 {
		s.WriteString("\n\n" + tuiText(m.language, "see_also") + "\n")
		for _, sa := range page.SeeAlso {
			if sa.Section != "" {
				fmt.Fprintf(&s, "    %s(%s)\n", sa.Name, sa.Section)
			} else {
				fmt.Fprintf(&s, "    %s\n", sa.Name)
			}
		}
	}

	return s.String()
}

// doQuery performs the selected query operation.
func (m model) doQuery(query string) tea.Cmd {
	return func() tea.Msg {
		if m.logger != nil {
			m.logger.Debug("TUI request", "operation", m.queryAction, "server", m.serverURL)
		}
		switch m.queryAction {
		case "man page":
			name, section := parseManQuery(query)
			var page *api.ManPage
			var err error
			if section != "" {
				page, err = m.client.GetManPageSection(section, name)
			} else {
				page, err = m.client.GetManPage(name)
			}
			return manPageMsg{page: page, err: err}
		case "whatis":
			results, err := m.client.Whatis(query)
			return searchResultMsg{results: results, err: err}
		case "apropos":
			results, err := m.client.Apropos(query)
			return searchResultMsg{results: results, err: err}
		case "list":
			page := 1
			if strings.TrimSpace(query) != "" {
				parsed, parseErr := strconv.Atoi(strings.TrimSpace(query))
				if parseErr != nil || parsed < 1 {
					return searchResultMsg{err: fmt.Errorf("%s", i18n.TranslateFormat(m.language, "cli.client_config.positive_integer", map[string]string{"setting": "PAGE"}))}
				}
				page = parsed
			}
			response, err := m.client.Browse(page)
			if err != nil {
				return searchResultMsg{err: err}
			}
			if len(response.Pages) == 0 {
				return infoMsg{content: i18n.Translate(m.language, "cli.client_output.list_empty")}
			}
			results := make([]api.SearchResult, 0, len(response.Pages))
			for _, item := range response.Pages {
				results = append(results, api.SearchResult{Name: item.Name, Section: item.Section, Title: item.Title, Platform: item.Platform})
			}
			pageCount := 0
			if response.Limit > 0 {
				pageCount = (response.Total + response.Limit - 1) / response.Limit
			}
			heading := i18n.TranslateFormat(m.language, "cli.interactive_tui.list_page", map[string]string{
				"page": i18n.FormatInteger(response.Page, m.language), "pages": i18n.FormatInteger(pageCount, m.language),
			})
			return searchResultMsg{results: results, heading: heading}
		default:
			resp, err := m.client.Search(query, "", "", 1)
			if err != nil {
				return searchResultMsg{err: err}
			}
			return searchResultMsg{results: resp.Results}
		}
	}
}

// doSearch preserves the search command helper used by existing callers.
func (m model) doSearch(query string) tea.Cmd {
	m.queryAction = "search"
	return m.doQuery(query)
}

func parseManQuery(query string) (string, string) {
	query = strings.TrimSpace(query)
	if open := strings.LastIndex(query, "("); open > 0 && strings.HasSuffix(query, ")") {
		return strings.TrimSpace(query[:open]), strings.TrimSpace(query[open+1 : len(query)-1])
	}
	fields := strings.Fields(query)
	if len(fields) == 2 && len(fields[0]) > 0 && fields[0][0] >= '0' && fields[0][0] <= '9' {
		return fields[1], fields[0]
	}
	return query, ""
}

// loadInfo loads a non-search command and displays its result in the viewport.
func (m model) loadInfo(action string) tea.Cmd {
	return func() tea.Msg {
		if m.logger != nil {
			m.logger.Debug("TUI request", "operation", action, "server", m.serverURL)
		}
		switch action {
		case "statistics":
			stats, err := m.client.GetStats()
			if err != nil {
				return infoMsg{err: err}
			}
			var output strings.Builder
			fmt.Fprintf(&output, "%s\n\n", tuiText(m.language, "stats.heading"))
			for _, item := range []struct {
				key   string
				count int
			}{
				{key: "stats.pages", count: stats.TotalPages},
				{key: "stats.sections", count: stats.TotalSections},
				{key: "stats.platforms", count: stats.TotalPlatforms},
				{key: "stats.languages", count: stats.TotalLanguages},
			} {
				fmt.Fprintln(&output, i18n.TranslateFormat(m.language, "cli.interactive_tui."+item.key, map[string]string{"count": i18n.FormatInteger(item.count, m.language)}))
			}
			for _, heading := range []struct {
				name   string
				values map[string]int
			}{
				{name: tuiText(m.language, "stats.by_section"), values: stats.BySection},
				{name: tuiText(m.language, "stats.by_platform"), values: stats.ByPlatform},
			} {
				if len(heading.values) == 0 {
					continue
				}
				keys := make([]string, 0, len(heading.values))
				for key := range heading.values {
					keys = append(keys, key)
				}
				sort.Strings(keys)
				fmt.Fprintf(&output, "\n%s\n", heading.name)
				for _, key := range keys {
					fmt.Fprintf(&output, "%s  %s\n", key, i18n.FormatInteger(heading.values[key], m.language))
				}
			}
			return infoMsg{content: output.String()}
		case "sections":
			sections, err := m.client.GetSections()
			if err != nil {
				return infoMsg{err: err}
			}
			var output strings.Builder
			fmt.Fprintf(&output, "%s\n\n", tuiText(m.language, "sections_heading"))
			for _, section := range sections {
				fmt.Fprintf(&output, "%s  %s (%s)\n", section.ID, section.Name, i18n.FormatInteger(section.Count, m.language))
				if section.Description != "" {
					fmt.Fprintf(&output, "    %s\n", section.Description)
				}
			}
			return infoMsg{content: output.String()}
		case "platforms":
			platforms, err := m.client.GetPlatforms()
			if err != nil {
				return infoMsg{err: err}
			}
			var output strings.Builder
			fmt.Fprintf(&output, "%s\n\n", tuiText(m.language, "platforms_heading"))
			for _, platform := range platforms {
				fmt.Fprintf(&output, "%s  %s (%s)\n", platform.ID, platform.Name, i18n.FormatInteger(platform.Count, m.language))
			}
			return infoMsg{content: output.String()}
		case "health":
			healthy, err := m.client.HealthCheck()
			if err != nil {
				return infoMsg{err: err}
			}
			status := tuiText(m.language, "health.degraded")
			if healthy {
				status = tuiText(m.language, "health.healthy")
			}
			return infoMsg{content: i18n.TranslateFormat(m.language, "cli.interactive_tui.health.status", map[string]string{"status": status})}
		default:
			return infoMsg{err: fmt.Errorf("%s", i18n.TranslateFormat(m.language, "cli.interactive_tui.unsupported_action", map[string]string{"action": action}))}
		}
	}
}

// fetchManPage retrieves a man page
func (m model) fetchManPage(name, section string) tea.Cmd {
	return func() tea.Msg {
		var page *api.ManPage
		var err error

		if section != "" {
			page, err = m.client.GetManPageSection(section, name)
		} else {
			page, err = m.client.GetManPage(name)
		}

		if err != nil {
			return manPageMsg{err: err}
		}
		return manPageMsg{page: page}
	}
}

// stripBasicHTML removes basic HTML tags
func stripBasicHTML(html string) string {
	// Simple tag removal
	result := html
	for strings.Contains(result, "<") {
		start := strings.Index(result, "<")
		end := strings.Index(result, ">")
		if start >= 0 && end > start {
			result = result[:start] + result[end+1:]
		} else {
			break
		}
	}

	// Common entities
	result = strings.ReplaceAll(result, "&nbsp;", " ")
	result = strings.ReplaceAll(result, "&amp;", "&")
	result = strings.ReplaceAll(result, "&lt;", "<")
	result = strings.ReplaceAll(result, "&gt;", ">")
	result = strings.ReplaceAll(result, "&quot;", "\"")

	return result
}
