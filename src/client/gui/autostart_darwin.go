//go:build gui && darwin

package gui

import (
	"os"
	"path/filepath"
	"strings"
)

func autostartSupported() bool { return true }

func autostartPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return launchAgentPath(home), nil
}

func launchAgentPath(home string) string {
	return filepath.Join(home, "Library", "LaunchAgents", "apimgr.casman-cli.plist")
}

func autostartEnabled() bool {
	path, err := autostartPath()
	if err != nil {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func setAutostart(enabled bool, language string) error {
	path, err := autostartPath()
	if err != nil {
		return err
	}
	if !enabled {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	executable, err = filepath.Abs(executable)
	if err != nil {
		return err
	}
	return writeAutostartFile(path, []byte(launchAgentEntry(executable)))
}

func launchAgentEntry(executable string) string {
	return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
		"<plist version=\"1.0\"><dict>\n" +
		"<key>Label</key><string>apimgr.casman-cli</string>\n" +
		"<key>ProgramArguments</key><array><string>" + plistEscape(executable) + "</string></array>\n" +
		"<key>RunAtLoad</key><true/>\n</dict></plist>\n"
}

func plistEscape(value string) string {
	replacer := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;", "'", "&apos;")
	return replacer.Replace(value)
}
