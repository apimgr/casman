// Package data embeds the complete static man-page source tree.
package data

import (
	"embed"
	"io/fs"
)

// Files contains the embedded source tree, including hidden metadata.
//
//go:embed all:man
var Files embed.FS

// ManPagesAvailable confirms that the embedded tree has a readable page source.
func ManPagesAvailable() bool {
	found := false
	err := fs.WalkDir(Files, "man", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Size() > 0 {
			found = true
		}
		return nil
	})
	return err == nil && found
}

// ManPageSource exposes the embedded man-page tree to source-data health checks.
func ManPageSource() fs.FS {
	return Files
}
