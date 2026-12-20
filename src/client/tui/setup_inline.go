package tui

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/apimgr/casman/src/common/i18n"
)

// RunInlineSetup asks sequential setup questions, hides the token, tests the server, and saves only when requested.
func RunInlineSetup(serverURL, token, language string, input io.Reader, output io.Writer, readSecret func() ([]byte, error), checkConnection func(string, string) error, save func(string, string, bool, bool) error) (SetupResult, error) {
	if input == nil || output == nil || readSecret == nil || checkConnection == nil {
		return SetupResult{}, errors.New("inline setup dependencies are incomplete")
	}
	if !validSetupURL(serverURL) {
		serverURL = ""
	}
	reader := bufio.NewReader(input)
	serverURL, err := readSetupLine(reader, output, language, "server_label", serverURL)
	if err != nil {
		return SetupResult{}, err
	}
	if _, err := fmt.Fprint(output, setupText(language, "inline_token_prompt")); err != nil {
		return SetupResult{}, fmt.Errorf("write token prompt: %w", err)
	}
	secret, err := readSecret()
	if err != nil {
		return SetupResult{}, fmt.Errorf("read API token: %w", err)
	}
	if _, err := fmt.Fprintln(output); err != nil {
		return SetupResult{}, fmt.Errorf("write prompt newline: %w", err)
	}
	if value := strings.TrimSpace(string(secret)); value != "" {
		token = value
	}
	saveConfig, err := readSetupChoice(reader, output, language, "save_config", true)
	if err != nil {
		return SetupResult{}, err
	}
	setAsDefault, err := readSetupChoice(reader, output, language, "set_default", false)
	if err != nil {
		return SetupResult{}, err
	}
	serverURL = strings.TrimSpace(serverURL)
	if !validSetupURL(serverURL) {
		return SetupResult{}, errors.New(setupText(language, "invalid_url"))
	}
	if err := checkConnection(serverURL, token); err != nil {
		return SetupResult{}, fmt.Errorf("%s", i18n.TranslateFormat(language, "cli.setup.connection_failed", map[string]string{"error": err.Error()}))
	}
	if saveConfig && save != nil {
		if err := save(serverURL, token, saveConfig, setAsDefault); err != nil {
			return SetupResult{}, fmt.Errorf("%s", i18n.TranslateFormat(language, "cli.setup.save_failed", map[string]string{"error": err.Error()}))
		}
	}
	return SetupResult{ServerURL: serverURL, Token: token, Save: saveConfig, SetAsDefault: setAsDefault}, nil
}

func readSetupLine(reader *bufio.Reader, output io.Writer, language, labelKey, current string) (string, error) {
	label := setupText(language, labelKey)
	if _, err := fmt.Fprintf(output, "%s [%s]: ", label, current); err != nil {
		return "", fmt.Errorf("write %s prompt: %w", label, err)
	}
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read %s: %w", label, err)
	}
	value := strings.TrimSpace(line)
	if value == "" {
		value = current
	}
	return value, nil
}

func readSetupChoice(reader *bufio.Reader, output io.Writer, language, labelKey string, defaultValue bool) (bool, error) {
	defaultText := "Y/n"
	if !defaultValue {
		defaultText = "y/N"
	}
	label := setupText(language, labelKey)
	if _, err := fmt.Fprintf(output, "%s [%s]: ", label, defaultText); err != nil {
		return false, fmt.Errorf("write %s prompt: %w", label, err)
	}
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("read %s: %w", label, err)
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "":
		return defaultValue, nil
	case "y", "yes":
		return true, nil
	case "n", "no":
		return false, nil
	default:
		return false, fmt.Errorf("%s", setupText(language, "answer_yes_no"))
	}
}
