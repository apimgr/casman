//go:build gui && darwin

package gui

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLaunchAgentUsesPerUserLocationAndOnlyAbsoluteProgram(t *testing.T) {
	home := t.TempDir()
	path := launchAgentPath(home)
	if !strings.HasPrefix(path, home+string(filepath.Separator)) {
		t.Fatalf("LaunchAgent path is not under user home: %q", path)
	}
	entry := launchAgentEntry(filepath.Join(home, "Applications", "Casman CLI"))
	for _, want := range []string{
		"<key>Label</key><string>apimgr.casman-cli</string>",
		"<key>ProgramArguments</key><array><string>" + filepath.Join(home, "Applications", "Casman CLI") + "</string></array>",
		"<key>RunAtLoad</key><true/>",
	} {
		if !strings.Contains(entry, want) {
			t.Errorf("LaunchAgent entry does not contain %q: %s", want, entry)
		}
	}
	if strings.Contains(entry, "<string>--") {
		t.Fatalf("LaunchAgent entry unexpectedly includes arguments: %s", entry)
	}
}
