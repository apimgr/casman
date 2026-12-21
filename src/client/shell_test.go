package main

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func TestClientShellCompletionIncludesUpdateFlag(t *testing.T) {
	original := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reader.Close(); err != nil {
			t.Errorf("close completion output reader: %v", err)
		}
	})
	os.Stdout = writer
	defer func() { os.Stdout = original }()
	if err := printClientShellCompletions("bash", "casman-cli"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = original
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(output), "--update") || !strings.Contains(string(output), "list") {
		t.Fatal("shell completion output does not include --update and list")
	}
}

func TestClientPowerShellCoreAliasPrintsPowerShellCompletions(t *testing.T) {
	output, err := captureClientShellOutput(t, func() error {
		return printClientShellCompletions("pwsh", "casman-cli")
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, "Register-ArgumentCompleter") {
		t.Fatalf("pwsh completion output = %q", output)
	}
}

func TestClientPOSIXShellCompletionsAreUsageErrors(t *testing.T) {
	for _, shell := range []string{"sh", "dash", "ksh"} {
		t.Run(shell, func(t *testing.T) {
			output, err := captureClientShellOutput(t, func() error {
				return printClientShellCompletions(shell, "casman-cli")
			})
			var usage usageError
			if !errors.As(err, &usage) {
				t.Fatalf("completion error = %v, want usage error", err)
			}
			if output != "" {
				t.Fatalf("unsupported completion output = %q", output)
			}
		})
	}
}

func TestClientPOSIXShellInitIsSafeNoOp(t *testing.T) {
	for _, shell := range []string{"sh", "dash", "ksh"} {
		t.Run(shell, func(t *testing.T) {
			output, err := captureClientShellOutput(t, func() error {
				return printClientShellInit(shell, "casman-cli")
			})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(output, "# casman-cli:") || !strings.Contains(output, "nothing to load") {
				t.Fatalf("%s init output = %q", shell, output)
			}
		})
	}
}

func captureClientShellOutput(t *testing.T, write func() error) (string, error) {
	t.Helper()
	original := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = reader.Close()
	})
	os.Stdout = writer
	callErr := write()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = original
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return string(output), callErr
}
