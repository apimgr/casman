// Package display detects the terminal, remote-session, and native-display
// capabilities used to choose a CLI presentation mode.
package display

import (
	"os"
	"strings"

	"golang.org/x/term"
)

// DisplayMode describes the detected presentation environment.
type DisplayMode uint8

const (
	DisplayModeHeadless DisplayMode = iota
	DisplayModeCLI
	DisplayModeTUI
	DisplayModeGUI
)

// DisplayEnv contains the detected presentation capabilities.
type DisplayEnv struct {
	Mode         DisplayMode
	HasDisplay   bool
	DisplayType  string
	IsTerminal   bool
	IsSSH        bool
	IsMosh       bool
	IsScreen     bool
	IsContainer  bool
	TerminalType string
	Cols         int
	Rows         int
}

// DetectDisplayEnv reports the local display and terminal capabilities.
func DetectDisplayEnv() DisplayEnv {
	env := DisplayEnv{
		IsTerminal:   term.IsTerminal(int(os.Stdout.Fd())),
		IsSSH:        os.Getenv("SSH_CLIENT") != "" || os.Getenv("SSH_TTY") != "" || os.Getenv("SSH_CONNECTION") != "",
		IsMosh:       os.Getenv("MOSH") != "" || strings.Contains(strings.ToLower(os.Getenv("TERM")), "mosh"),
		IsScreen:     os.Getenv("STY") != "" || os.Getenv("TMUX") != "",
		IsContainer:  detectContainer(),
		TerminalType: os.Getenv("TERM"),
	}
	if env.IsTerminal {
		env.Cols, env.Rows, _ = term.GetSize(int(os.Stdout.Fd()))
	}
	env.detectPlatformDisplay()
	switch {
	case !env.IsTerminal && !env.HasDisplay:
		env.Mode = DisplayModeHeadless
	case env.TerminalType == "dumb":
		env.Mode = DisplayModeCLI
	case env.IsContainer:
		env.Mode = DisplayModeCLI
	case env.HasDisplay && !env.IsSSH && !env.IsMosh:
		env.Mode = DisplayModeGUI
	case env.IsTerminal:
		env.Mode = DisplayModeTUI
	default:
		env.Mode = DisplayModeCLI
	}
	return env
}

func detectContainer() bool {
	if os.Getenv("container") == "incus" || os.Getenv("container") == "lxc" || os.Getenv("container") == "podman" {
		return true
	}
	_, err := os.Stat("/.dockerenv")
	return err == nil
}

// IsDumbTerminal reports whether TERM explicitly disables terminal controls.
func (e DisplayEnv) IsDumbTerminal() bool { return e.TerminalType == "dumb" }

// IsAutoDetectDisplayModeGUI reports whether auto detection selected GUI mode.
func (e DisplayEnv) IsAutoDetectDisplayModeGUI() bool { return e.Mode == DisplayModeGUI }

// IsAutoDetectDisplayModeTUI reports whether auto detection selected TUI mode.
func (e DisplayEnv) IsAutoDetectDisplayModeTUI() bool { return e.Mode == DisplayModeTUI }

// IsAutoDetectDisplayModeCLI reports whether auto detection selected CLI mode.
func (e DisplayEnv) IsAutoDetectDisplayModeCLI() bool { return e.Mode == DisplayModeCLI }

// IsAutoDetectDisplayModeHeadless reports whether no display or terminal exists.
func (e DisplayEnv) IsAutoDetectDisplayModeHeadless() bool { return e.Mode == DisplayModeHeadless }
