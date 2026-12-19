package main

import (
	"errors"
	"io"
	"strings"

	"github.com/spf13/pflag"

	"github.com/casapps/casman/src/common/i18n"
)

type clientFlags struct {
	configPath string
	serverURL  string
	token      string
	tokenFile  string
	format     string
	color      string
	limit      string
	language   string
	debug      string
	update     string
	command    []string
	help       bool
	version    bool
	shell      string
	shellType  string
	serverSet  bool
	tokenSet   bool
}

func parseClientFlags(args []string) (clientFlags, error) {
	parsed := clientFlags{}
	language := clientFlagLanguage(args)
	var err error
	parsed.shell, parsed.shellType, args, err = extractClientShellFlag(args, language)
	if err != nil {
		return clientFlags{}, usageError(err.Error())
	}
	remaining := make([]string, 0, len(args))
	helpRequested := false
	versionRequested := false
	for _, arg := range args {
		switch arg {
		case "-h", "--help", "help":
			helpRequested = true
		case "-v", "--version":
			versionRequested = true
		default:
			remaining = append(remaining, arg)
		}
	}
	args = remaining
	flags := pflag.NewFlagSet("casman-cli", pflag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.SetInterspersed(false)
	flags.BoolVarP(&parsed.help, "help", "h", false, "Show help")
	flags.BoolVarP(&parsed.version, "version", "v", false, "Show version")
	flags.StringVar(&parsed.configPath, "config", "", "CLI configuration file")
	flags.StringVar(&parsed.serverURL, "server", "", "Server URL")
	flags.StringVar(&parsed.token, "token", "", "API token")
	flags.StringVar(&parsed.tokenFile, "token-file", "", "Read the API token from a file")
	flags.StringVar(&parsed.format, "format", "", "Output format")
	flags.StringVar(&parsed.limit, "limit", "", "Maximum search results")
	flags.StringVar(&parsed.color, "color", "", "Color output: auto, yes, or no")
	flags.StringVar(&parsed.language, "lang", "", "Output language")
	flags.StringVar(&parsed.debug, "debug", "", "Enable debug logging")
	flags.Lookup("debug").NoOptDefVal = "true"
	flags.StringVar(&parsed.update, "update", "", "Check for CLI updates or update now: check, yes")
	if err := flags.Parse(args); err != nil {
		return clientFlags{}, usageError(i18n.Translate(language, "cli.shell_errors.invalid_flags"))
	}
	parsed.help = parsed.help || helpRequested
	parsed.version = parsed.version || versionRequested
	values := map[string]string{
		"config": parsed.configPath, "server": parsed.serverURL, "token": parsed.token,
		"token-file": parsed.tokenFile, "format": parsed.format,
		"limit": parsed.limit, "color": parsed.color, "lang": parsed.language,
		"debug":  parsed.debug,
		"update": parsed.update,
	}
	for name, value := range values {
		if flags.Lookup(name).Changed && value == "" {
			return clientFlags{}, usageError(i18n.TranslateFormat(language, "cli.shell_errors.flag_requires_value", map[string]string{"flag": name}))
		}
	}
	parsed.command = append(parsed.command, flags.Args()...)
	if parsed.update != "" && parsed.update != "check" && parsed.update != "yes" {
		return clientFlags{}, usageError(i18n.Translate(language, "cli.shell_errors.invalid_update_command"))
	}
	parsed.serverSet = flags.Lookup("server").Changed
	parsed.tokenSet = flags.Lookup("token").Changed
	return parsed, nil
}

func extractClientShellFlag(args []string, language string) (string, string, []string, error) {
	var command, shellType string
	remaining := make([]string, 0, len(args))
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if arg != "--shell" && !strings.HasPrefix(arg, "--shell=") {
			remaining = append(remaining, arg)
			continue
		}
		if command != "" {
			return "", "", nil, errors.New(i18n.Translate(language, "cli.shell_errors.duplicate_shell_flag"))
		}
		value := ""
		if strings.HasPrefix(arg, "--shell=") {
			value = strings.TrimPrefix(arg, "--shell=")
		} else if index+1 < len(args) {
			value = args[index+1]
			index++
		}
		switch value {
		case "", "help", "--help", "-h":
			command = "help"
		case "completions", "init":
			command = value
			if index+1 < len(args) && !strings.HasPrefix(args[index+1], "-") {
				shellType = args[index+1]
				index++
			}
		default:
			return "", "", nil, errors.New(i18n.TranslateFormat(language, "cli.shell_errors.invalid_shell_command", map[string]string{"command": value}))
		}
	}
	return command, shellType, remaining, nil
}

func clientFlagLanguage(args []string) string {
	for index, argument := range args {
		if strings.HasPrefix(argument, "--lang=") {
			return bootstrapClientLanguage(strings.TrimPrefix(argument, "--lang="))
		}
		if argument == "--lang" && index+1 < len(args) {
			return bootstrapClientLanguage(args[index+1])
		}
	}
	return bootstrapClientLanguage("")
}
