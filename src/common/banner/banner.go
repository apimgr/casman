// Package banner renders the startup banner shared by every binary.
package banner

import (
	"os"
	"strings"
	"sync"

	"github.com/apimgr/casman/src/common/theme"
	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"
)

// Line is one plain line and its optional decorated form.
type Line struct {
	Icon  string
	Plain string
	Fancy string
}

func (l Line) fancy() string {
	if l.Fancy != "" {
		return l.Fancy
	}
	if l.Icon != "" {
		return l.Icon + " " + l.Plain
	}
	return l.Plain
}

// Banner contains ordered groups, a narrow-terminal line, and trailing lines.
type Banner struct {
	Groups [][]Line
	Micro  string
	After  []string
	Color  bool
}

var consoleMu sync.Mutex

// Render selects the layout using the current terminal state.
func Render(b Banner) string {
	fd := int(os.Stdout.Fd())
	width := currentWidth()
	_, _, err := term.GetSize(fd)
	plain := err != nil || !term.IsTerminal(fd) || os.Getenv("NO_COLOR") != "" || strings.EqualFold(os.Getenv("TERM"), "dumb") || !theme.EmojiEnabled()
	return RenderAtWidth(b, width, plain)
}

// RenderAtWidth renders a banner at width, allowing callers to force Plain layout.
func RenderAtWidth(b Banner, width int, plain bool) string {
	if width <= 0 {
		width = 80
	}
	var out strings.Builder
	writeLines := func(fancy bool) {
		for _, group := range b.Groups {
			for _, line := range group {
				if fancy {
					out.WriteString(line.fancy())
				} else {
					out.WriteString(line.Plain)
				}
				out.WriteByte('\n')
			}
		}
	}
	switch {
	case plain:
		writeLines(false)
	case width < 40:
		out.WriteString(b.Micro + "\n")
	case width < 60:
		writeLines(false)
	case width < 80:
		writeLines(true)
	default:
		if box, ok := renderBox(b.Groups, width); ok {
			out.WriteString(box)
		} else {
			writeLines(true)
		}
	}
	for _, line := range b.After {
		out.WriteString(line + "\n")
	}
	result := out.String()
	if b.Color {
		result = colorLines(result)
	}
	return result
}

func colorLines(value string) string {
	lines := strings.SplitAfter(value, "\n")
	for i, line := range lines {
		if line == "" || line == "\n" {
			continue
		}
		ending := ""
		if strings.HasSuffix(line, "\n") {
			ending, line = "\n", strings.TrimSuffix(line, "\n")
		}
		lines[i] = "\x1b[1;36m" + line + "\x1b[0m" + ending
	}
	return strings.Join(lines, "")
}

func renderBox(groups [][]Line, width int) (string, bool) {
	inner := 0
	for _, group := range groups {
		for _, line := range group {
			inner = max(inner, lipgloss.Width(line.fancy()))
		}
	}
	if inner+6 > width {
		return "", false
	}
	bar := strings.Repeat("─", inner+4)
	var out strings.Builder
	out.WriteString("╭" + bar + "╮\n")
	for i, group := range groups {
		if i > 0 {
			out.WriteString("├" + bar + "┤\n")
		}
		for _, line := range group {
			value := line.fancy()
			out.WriteString("│  " + value + strings.Repeat(" ", inner-lipgloss.Width(value)) + "  │\n")
		}
	}
	out.WriteString("╰" + bar + "╯\n")
	return out.String(), true
}

// Print writes the complete banner once under the shared console lock.
func Print(b Banner) {
	consoleMu.Lock()
	defer consoleMu.Unlock()
	_, _ = os.Stdout.WriteString(Render(b))
}

// Write renders and writes once while holding the shared console lock.
func Write(b Banner, width int, plain bool, write func([]byte) error) error {
	consoleMu.Lock()
	defer consoleMu.Unlock()
	return write([]byte(RenderAtWidth(b, width, plain)))
}
