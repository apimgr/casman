// Package app owns server construction and its process-independent lifecycle.
package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/pidfile"
	"github.com/apimgr/casman/src/server"
)

// Run starts the configured server until ctx is canceled or serving fails.
func Run(ctx context.Context, cfg *config.Config) error {
	return RunWithListener(ctx, cfg, nil)
}

// RunWithListener provides an injectable listener for tests and embedding apps.
func RunWithListener(ctx context.Context, cfg *config.Config, listener net.Listener) error {
	return RunWithReady(ctx, cfg, listener, nil)
}

// RunWithReady emits ready after the listener enters the serving path.
func RunWithReady(ctx context.Context, cfg *config.Config, listener net.Listener, ready chan<- struct{}) error {
	return RunWithStartup(ctx, cfg, listener, ready, nil)
}

// RunWithStartup starts the server with resources prepared during root startup.
func RunWithStartup(ctx context.Context, cfg *config.Config, listener net.Listener, ready chan<- struct{}, startup *server.StartupPlan) error {
	if ctx == nil {
		if startup != nil {
			startup.Close()
		}
		return errors.New("context is required")
	}
	if cfg == nil {
		if startup != nil {
			startup.Close()
		}
		return errors.New("configuration is required")
	}
	if startup != nil {
		defer startup.Close()
	}
	if os.Geteuid() == 0 && startup == nil && listener == nil {
		return errors.New("root startup requires a prepared startup plan before full configuration is loaded")
	}
	if !startupDaemonCheckComplete(cfg) && shouldDaemonize(cfg) {
		parentExited, err := DaemonizeIfRequested(true, true, cfg.Server.Daemonize, cfg.Server.I18N.DefaultLanguage)
		if err != nil {
			return fmt.Errorf("daemonize: %w", err)
		}
		if parentExited {
			return nil
		}
	}
	pidAcquired := false
	if cfg.RuntimeOverrides != nil {
		pidAcquired, _ = cfg.RuntimeOverrides["startup.pidfile.acquired"].(bool)
	}
	if !pidAcquired && cfg.Server.PIDFile && cfg.Paths.PIDFile != "" {
		releasePIDFile, err := pidfile.Acquire(cfg.Paths.PIDFile)
		if err != nil {
			return fmt.Errorf("acquire PID file: %w", err)
		}
		defer releasePIDFile()
	}
	srv, err := server.NewWithStartup(cfg, cfg.Build.Version, cfg.Build.CommitID, cfg.Build.BuildDate, startup)
	if err != nil {
		return fmt.Errorf("create server: %w", err)
	}
	return srv.RunContextReady(ctx, listener, ready)
}

// DaemonizeIfRequested re-executes a manual server start before full config
// loading. It reports true in the parent process, which should exit successfully.
func DaemonizeIfRequested(flagSet, flagValue, configValue bool, language ...string) (bool, error) {
	if !daemonRequested(flagSet, flagValue, configValue) || os.Getenv("_DAEMON_CHILD") != "" || config.IsApplicationContainer() || config.IsManagedServiceStart() {
		return false, nil
	}
	resolvedLanguage := "en"
	if len(language) > 0 {
		resolvedLanguage = language[0]
	}
	continueInProcess, err := daemonize(resolvedLanguage)
	return !continueInProcess, err
}

func daemonRequested(flagSet, flagValue, configValue bool) bool {
	if flagSet {
		return flagValue
	}
	return configValue
}

func startupDaemonCheckComplete(cfg *config.Config) bool {
	if cfg.RuntimeOverrides == nil {
		return false
	}
	checked, _ := cfg.RuntimeOverrides["server.daemonize.early_checked"].(bool)
	return checked
}

func shouldDaemonize(cfg *config.Config) bool {
	if cfg.RuntimeOverrides != nil {
		if explicit, ok := cfg.RuntimeOverrides["server.daemonize.flag"].(bool); ok {
			return explicit
		}
	}
	return cfg.Server.Daemonize
}
