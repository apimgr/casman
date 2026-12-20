//go:build !gui || !(linux || darwin || windows)

// Package gui exposes the optional native client interface.
package gui

import (
	"errors"

	"github.com/apimgr/casman/src/client/cmd"
)

// Available reports whether this binary includes the native GUI.
func Available() bool { return false }

// Run reports that this static binary does not include the optional GUI.
func Run(*cmd.Config, func(string, string, bool, bool) error) error {
	return errors.New("gui_unavailable: rebuild the CLI with the gui build tag")
}
