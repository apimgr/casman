package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/apimgr/casman/src/cache"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/pidfile"
	"github.com/apimgr/casman/src/server/store"
)

// ResetInstallation checks template records before normal startup creates or
// changes application state.
func ResetInstallation(paths config.PathConfig) error {
	instanceLock, err := AcquireInstanceLock(paths.ConfigDir)
	if err != nil {
		return err
	}
	defer func() { _ = instanceLock.Close() }()
	return ResetInstallationWithLock(paths, instanceLock)
}

func ResetInstallationWithLock(paths config.PathConfig, instanceLock *InstanceLock) error {
	if instanceLock == nil {
		return fmt.Errorf("instance lock is required before reset")
	}
	if err := config.EnforcePrivatePaths(paths); err != nil {
		return fmt.Errorf("securing reset configuration paths: %w", err)
	}
	var releasePID func()
	if paths.PIDFile != "" {
		var err error
		releasePID, err = pidfile.Acquire(paths.PIDFile)
		if err != nil {
			return fmt.Errorf("checking for another server instance: %w", err)
		}
		defer releasePID()
	}
	state, err := config.LoadForTemplateReset(paths)
	if err != nil {
		return fmt.Errorf("reading reset configuration: %w", err)
	}
	database := storeDatabaseConfig(state.Config)
	database.CacheClearer = func(ctx context.Context) error {
		client, err := cache.New(state.Config.Database.CacheServer, paths.ConfigDir, nil)
		if err != nil {
			return err
		}
		clearErr := client.Clear(ctx)
		closeErr := client.Close()
		if clearErr != nil {
			return clearErr
		}
		return closeErr
	}
	ownedPath := func(path string) bool {
		return config.IsAppOwnedPath(path, paths.ConfigDir, paths.DataDir, paths.DatabaseDir, paths.CacheDir, paths.LogDir, paths.BackupDir)
	}
	databaseVersion, hasDatabase, available := store.ReadRecordedSpecVersion(database)
	if !available {
		return nil
	}
	resetCutoff := store.RequiredResetVersion(config.AppReset, config.AppResetCutoff, config.AppResetFloor)
	comparisonCutoff := resetCutoff
	if comparisonCutoff == "" {
		comparisonCutoff = store.RequiredResetVersion(true, config.AppResetCutoff, "")
	}
	appStale := hasDatabase && !store.SpecVersionAtOrAfter(databaseVersion, comparisonCutoff)
	nodeStale := state.NodeVersionPresent && !store.SpecVersionAtOrAfter(state.NodeVersion, comparisonCutoff)
	if !state.NodeVersionPresent && (appStale || !hasDatabase && config.HasApplicationData(paths.DataDir)) {
		nodeStale = true
	}
	if !appStale && !nodeStale {
		return nil
	}
	if config.AppReset || strings.TrimSpace(config.AppResetFloor) != "" {
		if err := instanceLock.TryUpgrade(); err != nil {
			if errors.Is(err, ErrInstanceAlreadyRunning) {
				return err
			}
			return fmt.Errorf("securing stale installation reset: %w", err)
		}
	}
	if !config.AppReset && strings.TrimSpace(config.AppResetFloor) == "" {
		recordedVersion := databaseVersion
		if nodeStale {
			recordedVersion = state.NodeVersion
		}
		log.Printf("WARN: installation version %q is older than reset cutoff %q; app_reset is not set", recordedVersion, comparisonCutoff)
		return nil
	}
	externalPaths := make([]string, 0)
	addExternalPath := func(path string) {
		path = strings.TrimSpace(path)
		if path == "" || ownedPath(path) {
			return
		}
		for _, existing := range externalPaths {
			if existing == path {
				return
			}
		}
		externalPaths = append(externalPaths, path)
	}
	for _, path := range []string{paths.ConfigDir, paths.DataDir, paths.DatabaseDir, paths.CacheDir, paths.LogDir, paths.BackupDir} {
		addExternalPath(path)
	}
	databasePathOwned := remoteDatabaseConfigured(database) || ownedPath(database.Path)
	if appStale && !databasePathOwned {
		addExternalPath(database.Path)
	}
	if appStale && databasePathOwned {
		if remoteDatabaseConfigured(database) {
			err = store.ResetRemoteApplicationDatabase(database)
		} else {
			err = store.ResetLocalApplicationDatabase(database.Path, database)
		}
		if err != nil {
			return fmt.Errorf("resetting application database: %w", err)
		}
	}
	if nodeStale {
		configOwned := ownedPath(paths.ConfigDir)
		if configOwned {
			if err := config.WriteResetConnectionFiles(paths.ConfigDir, state.ServerConnections, state.SecretConnections); err != nil {
				return err
			}
		}
		for _, item := range []struct {
			path string
			keep []string
		}{
			{paths.DataDir, []string{"tor", "i2p"}},
			{paths.DatabaseDir, nil},
			{paths.CacheDir, nil},
			{paths.LogDir, []string{"audit.log", "audit.log.anchor", "audit"}},
			{paths.BackupDir, nil},
			{paths.ConfigDir, []string{"server.yml", "secrets.yml", "instance.lock", "ssl", "tor", "i2p"}},
		} {
			if !ownedPath(item.path) {
				continue
			}
			if err := clearResetDirectory(item.path, item.keep); err != nil {
				return fmt.Errorf("clearing reset directory %s: %w", item.path, err)
			}
		}
		if configOwned {
			if err := config.WriteRecordedSpecVersion(paths.ConfigDir, config.SpecVersion); err != nil {
				return fmt.Errorf("finalizing reset version record: %w", err)
			}
		}
	}
	if len(externalPaths) > 0 {
		log.Printf("WARN: resetting installation with database version %q and node version %q; required version is %q; left outside app-owned directories untouched: %s", databaseVersion, state.NodeVersion, resetCutoff, strings.Join(externalPaths, ", "))
	} else {
		log.Printf("WARN: resetting installation with database version %q and node version %q; required version is %q", databaseVersion, state.NodeVersion, resetCutoff)
	}
	return nil
}

func remoteDatabaseConfigured(database store.DatabaseConfig) bool {
	driver := strings.ToLower(strings.TrimSpace(database.Driver))
	return driver != "" && driver != "sqlite" && driver != "sqlite2" && driver != "sqlite3"
}

func clearResetDirectory(path string, keep []string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return os.Remove(path)
	}
	if !info.IsDir() {
		return os.Remove(path)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		child := filepath.Join(path, entry.Name())
		childInfo, err := os.Lstat(child)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		if childInfo.Mode()&os.ModeSymlink != 0 {
			if err := os.Remove(child); err != nil {
				return err
			}
			continue
		}
		if resetPathKept(entry.Name(), keep) {
			continue
		}
		if err := os.RemoveAll(child); err != nil {
			return err
		}
	}
	return nil
}

func resetPathKept(name string, keep []string) bool {
	for _, value := range keep {
		if name == value {
			return true
		}
	}
	return false
}
