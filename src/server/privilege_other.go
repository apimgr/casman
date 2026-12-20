//go:build !linux && !darwin && !freebsd

package server

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/apimgr/casman/src/config"
)

type StartupPlan struct{}

func PrepareStartup(config.PathConfig, string, string, string) (*StartupPlan, error) {
	return &StartupPlan{}, nil
}

func PrepareStartupPaths(paths config.PathConfig, language ...string) (*StartupPlan, error) {
	for _, directory := range []string{paths.ConfigDir, paths.DataDir, filepath.Join(paths.DataDir, "db"), filepath.Join(paths.DataDir, "assets"), filepath.Join(paths.DataDir, "security"), filepath.Join(paths.DataDir, "tor"), filepath.Join(paths.DataDir, "tor", "site"), paths.CacheDir, paths.LogDir, paths.BackupDir, paths.DatabaseDir} {
		if directory == "" {
			continue
		}
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return nil, fmt.Errorf("create user runtime directory %s: %w", directory, err)
		}
		if err := os.Chmod(directory, 0o700); err != nil {
			return nil, fmt.Errorf("set user runtime directory mode %s: %w", directory, err)
		}
	}
	return &StartupPlan{}, config.EnforcePrivatePaths(paths)
}

func BindAndDropStartup(*StartupPlan, string, string, string) error { return nil }

func PrepareStartupAuditLog(_ *StartupPlan, groupName, _ string) error {
	warnIgnoredUserAuditGroup(strings.TrimSpace(groupName) != "")
	return nil
}

func (p *StartupPlan) Take(string) net.Listener { return nil }

func (p *StartupPlan) Close() {}
