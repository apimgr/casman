package tui

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/apimgr/casman/src/client/api"
	"github.com/apimgr/casman/src/common/i18n"
)

type SetupResult struct {
	ServerURL    string
	Token        string
	Save         bool
	SetAsDefault bool
}

type setupModel struct {
	serverInput textinput.Model
	tokenInput  textinput.Model
	active      int
	status      string
	checking    bool
	complete    bool
	saveConfig  bool
	setDefault  bool
	result      SetupResult
	err         error
	apiVersion  string
	timeout     time.Duration
	retries     int
	retryDelay  time.Duration
	language    string
	save        func(string, string, bool, bool) error
}

type setupTestResult struct{ err error }

// RunSetup asks for a server, verifies reachability and an optional token,
// saves valid initial values, and returns the connection for the main TUI.
func RunSetup(serverURL, token, apiVersion string, timeout time.Duration, retries int, retryDelay time.Duration, language string, save func(string, string, bool, bool) error) (SetupResult, error) {
	server := textinput.New()
	server.Placeholder = setupText(language, "server_placeholder")
	server.Prompt = setupText(language, "server_prompt")
	server.CharLimit = 512
	server.Width = 60
	server.SetValue(serverURL)
	server.Focus()
	secret := textinput.New()
	secret.Placeholder = setupText(language, "token_placeholder")
	secret.Prompt = setupText(language, "token_prompt")
	secret.CharLimit = 1024
	secret.Width = 60
	secret.EchoMode = textinput.EchoPassword
	secret.SetValue(token)
	m := setupModel{serverInput: server, tokenInput: secret, apiVersion: apiVersion, timeout: timeout, retries: retries, retryDelay: retryDelay, language: language, save: save, saveConfig: true}
	program := tea.NewProgram(m, tea.WithAltScreen())
	modelResult, err := program.Run()
	if err != nil {
		return SetupResult{}, err
	}
	result := modelResult.(setupModel)
	if result.err != nil {
		return SetupResult{}, result.err
	}
	if !result.complete {
		return SetupResult{}, fmt.Errorf("%s", setupText(language, "canceled"))
	}
	return result.result, nil
}

func (m setupModel) Init() tea.Cmd { return textinput.Blink }

func (m setupModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := message.(type) {
	case tea.WindowSizeMsg:
		inputWidth := max(1, min(72, msg.Width-16))
		m.serverInput.Width = inputWidth
		m.tokenInput.Width = inputWidth
	case setupTestResult:
		m.checking = false
		if msg.err != nil {
			m.status = i18n.TranslateFormat(m.language, "cli.setup.connection_failed", map[string]string{"error": msg.err.Error()})
			return m, nil
		}
		serverURL, token := strings.TrimSpace(m.serverInput.Value()), strings.TrimSpace(m.tokenInput.Value())
		if m.saveConfig && m.save != nil {
			if err := m.save(serverURL, token, m.saveConfig, m.setDefault); err != nil {
				m.status = i18n.TranslateFormat(m.language, "cli.setup.save_failed", map[string]string{"error": err.Error()})
				return m, nil
			}
		}
		m.result = SetupResult{ServerURL: serverURL, Token: token, Save: m.saveConfig, SetAsDefault: m.setDefault}
		m.status = setupText(m.language, "connected")
		m.complete = true
		return m, tea.Quit
	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c", "esc":
			return m, tea.Quit
		case "tab", "down":
			m.active = (m.active + 1) % 4
			m.serverInput.Blur()
			m.tokenInput.Blur()
			if m.active == 0 {
				m.serverInput.Focus()
			} else {
				m.tokenInput.Focus()
			}
			return m, nil
		case "shift+tab", "up":
			m.active = (m.active + 3) % 4
			m.serverInput.Blur()
			m.tokenInput.Blur()
			if m.active == 0 {
				m.serverInput.Focus()
			} else {
				m.tokenInput.Focus()
			}
			return m, nil
		case "enter":
			if m.checking {
				return m, nil
			}
			if m.active == 2 {
				m.saveConfig = !m.saveConfig
				return m, nil
			}
			if m.active == 3 {
				m.setDefault = !m.setDefault
				return m, nil
			}
			if !validSetupURL(m.serverInput.Value()) {
				m.status = setupText(m.language, "invalid_url")
				m.active = 0
				m.serverInput.Focus()
				m.tokenInput.Blur()
				return m, nil
			}
			m.status = setupText(m.language, "testing")
			m.checking = true
			return m, m.testConnection()
		case " ":
			if m.active == 2 {
				m.saveConfig = !m.saveConfig
				return m, nil
			}
			if m.active == 3 {
				m.setDefault = !m.setDefault
				return m, nil
			}
		}
	}
	var cmd tea.Cmd
	switch m.active {
	case 0:
		m.serverInput, cmd = m.serverInput.Update(message)
	case 1:
		m.tokenInput, cmd = m.tokenInput.Update(message)
	}
	return m, cmd
}

func (m setupModel) testConnection() tea.Cmd {
	serverURL := strings.TrimSpace(m.serverInput.Value())
	token := strings.TrimSpace(m.tokenInput.Value())
	return func() tea.Msg {
		client := api.NewConfigured(serverURL, token, m.apiVersion, m.timeout, m.retries, m.retryDelay)
		client.Language = m.language
		if err := client.AutodiscoverCheck(); err != nil {
			return setupTestResult{err: err}
		}
		if _, err := client.HealthCheck(); err != nil {
			return setupTestResult{err: err}
		}
		if token != "" {
			if err := client.AuthCheck(); err != nil {
				return setupTestResult{err: fmt.Errorf("%s: %w", setupText(m.language, "authentication_failed"), err)}
			}
		}
		return setupTestResult{}
	}
}

func setupText(language, key string) string {
	return i18n.Translate(language, "cli.setup."+key)
}

func (m setupModel) View() string {
	var out strings.Builder
	out.WriteString(titleStyle.Render(setupText(m.language, "title")))
	out.WriteString("\n\n" + setupText(m.language, "intro") + "\n\n")
	out.WriteString(m.serverInput.View())
	out.WriteString("\n")
	out.WriteString(m.tokenInput.View())
	out.WriteString("\n")
	saveMark := " "
	if m.saveConfig {
		saveMark = "x"
	}
	defaultMark := " "
	if m.setDefault {
		defaultMark = "x"
	}
	saveFocus, defaultFocus := " ", " "
	if m.active == 2 {
		saveFocus = ">"
	}
	if m.active == 3 {
		defaultFocus = ">"
	}
	fmt.Fprintf(&out, "\n%s [%s] %s\n%s [%s] %s\n\n", saveFocus, saveMark, setupText(m.language, "save_config"), defaultFocus, defaultMark, setupText(m.language, "set_default"))
	if m.status != "" {
		out.WriteString(infoStyle.Render(m.status))
		out.WriteString("\n")
	}
	out.WriteString(helpStyle.Render(setupText(m.language, "help")))
	return borderStyle.Padding(1, 2).Render(out.String())
}

func validSetupURL(value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != "" && parsed.User == nil
}
