package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseClientFlagsUsesFlagParserAndShellIntegration(t *testing.T) {
	parsed, err := parseClientFlags([]string{"--color", "yes", "--server", "https://manuals.example", "search", "man pages"})
	if err != nil {
		t.Fatalf("parseClientFlags: %v", err)
	}
	if parsed.color != "yes" || parsed.serverURL != "https://manuals.example" || !parsed.serverSet {
		t.Fatalf("parsed global flags = %+v", parsed)
	}
	if !reflect.DeepEqual(parsed.command, []string{"search", "man pages"}) {
		t.Fatalf("command arguments = %q", parsed.command)
	}

	parsed, err = parseClientFlags([]string{"--shell", "completions", "zsh"})
	if err != nil {
		t.Fatalf("parse shell completions: %v", err)
	}
	if parsed.shell != "completions" || parsed.shellType != "zsh" {
		t.Fatalf("shell completion flags = %+v", parsed)
	}

	parsed, err = parseClientFlags([]string{"--shell", "--help"})
	if err != nil || parsed.shell != "help" {
		t.Fatalf("shell help flags = %+v, err %v", parsed, err)
	}
}

func TestParseClientLanguageAlongsideImmediateActions(t *testing.T) {
	tests := []struct {
		args        []string
		wantHelp    bool
		wantVersion bool
	}{
		{args: []string{"--lang", "es", "--help"}, wantHelp: true},
		{args: []string{"--help", "--lang", "fr"}, wantHelp: true},
		{args: []string{"--lang=de", "help"}, wantHelp: true},
		{args: []string{"--lang", "es", "--version"}, wantVersion: true},
		{args: []string{"--version", "--lang", "fr"}, wantVersion: true},
		{args: []string{"--lang=de", "-v"}, wantVersion: true},
	}
	for _, test := range tests {
		parsed, err := parseClientFlags(test.args)
		if err != nil {
			t.Fatalf("parseClientFlags(%q): %v", test.args, err)
		}
		if parsed.help != test.wantHelp || parsed.version != test.wantVersion || parsed.language == "" {
			t.Errorf("parseClientFlags(%q) = %+v, want help=%t version=%t and language", test.args, parsed, test.wantHelp, test.wantVersion)
		}
	}
}

func TestParseClientUpdateFlags(t *testing.T) {
	for _, value := range []string{"check", "yes"} {
		parsed, err := parseClientFlags([]string{"--update", value})
		if err != nil || parsed.update != value {
			t.Fatalf("parse --update %s = %+v, %v", value, parsed, err)
		}
	}
	if _, err := parseClientFlags([]string{"--update", "maybe"}); err == nil {
		t.Fatal("invalid --update value was accepted")
	}
}

func TestParseClientShellErrorsUseSelectedLanguage(t *testing.T) {
	for _, test := range []struct{ language, want string }{
		{"en", "Invalid --shell command invalid. Use completions, init, or --help."},
		{"es", "Comando --shell no válido invalid. Usa completions, init o --help."},
		{"fr", "Commande --shell invalide invalid. Utilisez completions, init ou --help."},
		{"de", "Ungültiger --shell-Befehl invalid. Verwenden Sie completions, init oder --help."},
		{"it", "Comando --shell non valido invalid. Usa completions, init o --help."},
		{"ar", "أمر --shell غير صالح invalid. استخدم completions أو init أو --help."},
	} {
		_, err := parseClientFlags([]string{"--lang", test.language, "--shell", "invalid"})
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("language %q shell parse error = %v, want text %q", test.language, err, test.want)
		}
	}
}

func TestParseClientFlagsRejectsUndocumentedOutputFlags(t *testing.T) {
	for _, args := range [][]string{{"--output", "json"}, {"--verbose"}, {"--quiet"}, {"--pager"}, {"--no-pager"}} {
		if _, err := parseClientFlags(args); err == nil {
			t.Errorf("parseClientFlags(%q) accepted an undocumented flag", args)
		}
	}
	parsed, err := parseClientFlags([]string{"--format", "json", "health"})
	if err != nil || parsed.format != "json" {
		t.Fatalf("parse canonical --format flag = %+v, %v", parsed, err)
	}
}
