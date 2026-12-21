package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/apimgr/casman/src/common/i18n"
)

var shellIdentifierPattern = regexp.MustCompile(`[^A-Za-z0-9_]`)

func printClientShellHelp(binaryName string, languages ...string) {
	fmt.Print(i18n.TranslateFormat(clientShellLanguage(languages), "cli.shell_help", map[string]string{"binary": binaryName}))
}

func printClientShellCompletions(shellType, binaryName string, languages ...string) error {
	language := clientShellLanguage(languages)
	shellType = detectClientShell(shellType)
	commands := "man search list whatis apropos stats sections platforms health"
	options := "--help --version --shell --server --token --token-file --config --update --debug --lang --format --limit --color"
	commandName := shellIdentifierPattern.ReplaceAllString(binaryName, "_")
	if commandName == "" || commandName[0] < 'A' || commandName[0] > 'z' {
		commandName = "_" + commandName
	}
	switch shellType {
	case "bash":
		fmt.Printf(`# Bash completions for %s
_%s_completions() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local words="%s %s"
    COMPREPLY=( $(compgen -W "$words" -- "$cur") )
}
complete -F _%s_completions %s
`, binaryName, commandName, commands, options, commandName, shellQuote(binaryName))
	case "zsh":
		fmt.Printf(`#compdef %s
_%s() {
  _arguments '*:command:(%s)' '*:option:(%s)'
}
compdef _%s %s
`, binaryName, commandName, commands, options, commandName, binaryName)
	case "fish":
		fmt.Printf("complete -c %s -f -a '%s'\n", shellQuote(binaryName), commands)
		for _, option := range strings.Fields(options) {
			fmt.Printf("complete -c %s -l %s -d %s\n", shellQuote(binaryName), strings.TrimPrefix(option, "--"), shellQuote(i18n.Translate(language, "cli.shell_errors.fish_option_description")))
		}
	case "powershell", "pwsh":
		fmt.Printf(`Register-ArgumentCompleter -CommandName '%s' -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    @('%s', '%s') | Where-Object { $_ -like "$wordToComplete*" }
}
`, strings.ReplaceAll(binaryName, "'", "''"), strings.ReplaceAll(commands, " ", "', '"), strings.ReplaceAll(options, " ", "', '"))
	case "sh", "dash", "ksh":
		return usageError(i18n.TranslateFormat(language, "cli.shell_errors.no_programmable_completion", map[string]string{"shell": shellType}))
	default:
		return usageError(i18n.TranslateFormat(language, "cli.shell_errors.unsupported_shell", map[string]string{"shell": shellType}))
	}
	return nil
}

func printClientShellInit(shellType, binaryName string, languages ...string) error {
	language := clientShellLanguage(languages)
	shellType = detectClientShell(shellType)
	command := shellQuote(binaryName)
	switch shellType {
	case "bash", "zsh":
		fmt.Printf("source <(%s --shell completions %s)\n", command, shellType)
	case "fish":
		fmt.Printf("%s --shell completions fish | source\n", command)
	case "powershell", "pwsh":
		fmt.Printf("Invoke-Expression (& %s --shell completions powershell)\n", command)
	case "sh", "dash", "ksh":
		fmt.Printf("# %s: %s has no programmable completion, nothing to load\n", binaryName, shellType)
	default:
		return usageError(i18n.TranslateFormat(language, "cli.shell_errors.unsupported_shell", map[string]string{"shell": shellType}))
	}
	return nil
}

func clientShellLanguage(languages []string) string {
	if len(languages) > 0 {
		return bootstrapClientLanguage(languages[0])
	}
	return bootstrapClientLanguage("")
}

func clientShellError(language string, err error) string {
	return i18n.TranslateFormat(clientShellLanguage([]string{language}), "cli.shell_errors.error", map[string]string{"error": err.Error()})
}

func detectClientShell(shellType string) string {
	if shellType != "" {
		return shellType
	}
	if shellPath := os.Getenv("SHELL"); shellPath != "" {
		return filepath.Base(shellPath)
	}
	return "bash"
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}
