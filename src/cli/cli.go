// Package cli parses and executes casman command-line actions.
//
// casman is a universal man page application with embedded man pages
// from BSD, macOS, Linux, and other Unix-like systems.
//
// This software is licensed under the MIT License.
// See LICENSE.md for details.
package cli

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/apimgr/casman/src/app"
	"github.com/apimgr/casman/src/backup"
	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/common/theme"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/pidfile"
	"github.com/apimgr/casman/src/secret"
	"github.com/apimgr/casman/src/server"
	serverlogging "github.com/apimgr/casman/src/server/logging"
	"github.com/apimgr/casman/src/server/securityreport"
	"github.com/apimgr/casman/src/server/store"
	"github.com/apimgr/casman/src/service"
	"github.com/apimgr/casman/src/updater"
	"github.com/gofrs/flock"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

// Project constants - NEVER change these (hardcoded identifiers)
const (
	ProjectName = "casman"
	ProjectOrg  = "apimgr"
)

type BuildMetadata struct {
	Version      string
	CommitID     string
	BuildDate    string
	BuildEpoch   string
	OfficialSite string
}

var (
	Version      = "devel"
	CommitID     = "N/A"
	BuildDate    = "N/A"
	BuildEpoch   = "0"
	OfficialSite = ""
)

func Run(binaryName string, args []string, metadata BuildMetadata) int {
	if runtime.GOOS == "windows" {
		startupLanguage := bootstrapOutputLanguage(args)
		isService, err := service.IsWindowsService()
		if err != nil {
			fmt.Fprintln(os.Stderr, startupText(startupLanguage, "windows_service_detection_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		if isService {
			err := service.RunWindowsService(ProjectName, func(ctx context.Context, ready chan struct{}) error {
				if code := run(binaryName, args, metadata, ctx, ready); code != 0 {
					return fmt.Errorf("server stopped with exit code %d", code)
				}
				return nil
			})
			if err != nil {
				fmt.Fprintln(os.Stderr, startupText(startupLanguage, "windows_service_failed", map[string]string{"error": err.Error()}))
				return 1
			}
			return 0
		}
	}
	return run(binaryName, args, metadata, nil, nil)
}

func run(binaryName string, args []string, metadata BuildMetadata, serviceContext context.Context, serviceReady chan struct{}) int {
	return runWithStartupObserver(binaryName, args, metadata, serviceContext, serviceReady, nil)
}

func runWithStartupObserver(binaryName string, args []string, metadata BuildMetadata, serviceContext context.Context, serviceReady chan struct{}, observe func(startupPhase)) int {
	cfg, action := ParseFlags(binaryName, args)
	if action != actionRun {
		return RunAction(binaryName, cfg, action, metadata)
	}
	return runStartup(binaryName, cfg, metadata, serviceContext, serviceReady, observe)
}

type startupPhase string

const (
	startupPhaseResolveContext startupPhase = "path_context_and_update_recovery"
	startupPhasePreparePaths   startupPhase = "path_preparation"
	startupPhaseDaemonize      startupPhase = "daemonization"
	startupPhaseAudit          startupPhase = "audit_setup"
	startupPhaseResolveListen  startupPhase = "port_address_resolution"
	startupPhaseBindDrop       startupPhase = "bind_and_privilege_drop"
	startupPhaseStartupLog     startupPhase = "startup_logging"
	startupPhasePID            startupPhase = "pid_acquisition"
	startupPhaseConfigLog      startupPhase = "full_config_and_logging"
	startupPhaseServer         startupPhase = "server_start"
)

type startupPhaseStep struct {
	name startupPhase
	run  func() bool
}

type startupSequenceOps struct {
	resolveContext func() bool
	preparePaths   func() bool
	daemonize      func() bool
	audit          func() bool
	resolveListen  func() bool
	bindDrop       func() bool
	startupLog     func() bool
	pid            func() bool
	configLog      func() bool
	startServer    func() bool
}

func startupSequenceSteps(ops startupSequenceOps) []startupPhaseStep {
	return []startupPhaseStep{
		{name: startupPhaseResolveContext, run: ops.resolveContext},
		{name: startupPhasePreparePaths, run: ops.preparePaths},
		{name: startupPhaseDaemonize, run: ops.daemonize},
		{name: startupPhaseAudit, run: ops.audit},
		{name: startupPhaseResolveListen, run: ops.resolveListen},
		{name: startupPhaseBindDrop, run: ops.bindDrop},
		{name: startupPhaseStartupLog, run: ops.startupLog},
		{name: startupPhasePID, run: ops.pid},
		{name: startupPhaseConfigLog, run: ops.configLog},
		{name: startupPhaseServer, run: ops.startServer},
	}
}

func runStartupPhases(steps []startupPhaseStep, observe func(startupPhase)) bool {
	for _, step := range steps {
		if observe != nil {
			observe(step.name)
		}
		if step.run != nil && !step.run() {
			return false
		}
	}
	return true
}

func runStartup(binaryName string, cfg *CLIConfig, metadata BuildMetadata, serviceContext context.Context, serviceReady chan struct{}, observe func(startupPhase)) int {
	startupLanguage := maintenanceLanguage(cfg, nil)
	return withBuildMetadata(metadata, func() (exitCode int) {
		exitCode = -1
		var (
			startedElevated       bool
			startup               config.StartupSettings
			startupPlan           *server.StartupPlan
			windowsUpdateAttempt  bool
			windowsRollbackNotice map[string]string
			startupUpdateFailure  map[string]string
			configuredPort        string
			generatedPort         bool
			portSpec              string
			address               string
			closeLog              func()
			releasePIDFile        func()
			appConfig             *config.Config
			logManager            *serverlogging.Manager
			instanceLock          *server.InstanceLock
		)
		fail := func(key string, values map[string]string) bool {
			fmt.Fprintln(os.Stderr, startupText(startupLanguage, key, values))
			exitCode = 1
			return false
		}
		closePlan := func() {
			if startupPlan != nil {
				startupPlan.Close()
			}
		}
		ops := startupSequenceOps{
			resolveContext: func() bool {
				startedElevated = service.IsElevated()
				resolvedPaths, err := config.ResolvePathsForStartup(pathOverrides(cfg))
				if err != nil {
					return fail("paths_failed", map[string]string{"error": err.Error()})
				}
				cfg.ResolvedPaths = resolvedPaths
				cfg.PathsResolved = true
				instanceLock, err = server.AcquireInstanceLock(cfg.ResolvedPaths.ConfigDir)
				if err != nil {
					return fail("paths_failed", map[string]string{"error": err.Error()})
				}
				if err := server.ResetInstallationWithLock(cfg.ResolvedPaths, instanceLock); err != nil {
					return fail("paths_failed", map[string]string{"error": err.Error()})
				}
				startup = config.PeekStartupSettings(pathOverrides(cfg), startedElevated)
				if runtime.GOOS == "windows" {
					executable, err := os.Executable()
					if err != nil {
						return fail("staged_update_failed", map[string]string{"version": metadata.Version, "error": err.Error()})
					}
					var found bool
					windowsRollbackNotice, found, err = updater.ReadWindowsRollbackNotification(cfg.ResolvedPaths.DataDir)
					if err != nil {
						return fail("staged_update_failed", map[string]string{"version": metadata.Version, "error": err.Error()})
					}
					if !found {
						windowsRollbackNotice = nil
					}
					windowsUpdateAttempt, err = updater.PrepareWindowsUpdateStartup(executable, cfg.ResolvedPaths.DataDir, cfg.ResolvedPaths.ConfigDir, metadata.Version, startedElevated)
					if err != nil {
						if errors.Is(err, updater.ErrWindowsUpdateRecovered) {
							exitCode = 0
							return false
						}
						return fail("staged_update_failed", map[string]string{"version": metadata.Version, "error": err.Error()})
					}
				}
				if startedElevated && runtime.GOOS != "windows" {
					failedVersion, err := updater.ApplyStagedServerUpdate(cfg.ResolvedPaths.DataDir, cfg.ResolvedPaths.ConfigDir, metadata.Version, metadata.BuildEpoch, startup.UpdateBranch)
					if err != nil {
						if failedVersion == "" {
							failedVersion = "unknown"
						}
						startupUpdateFailure = map[string]string{"version": failedVersion, "reason": err.Error()}
						fmt.Fprintln(os.Stderr, startupText(startupLanguage, "staged_update_failed", map[string]string{"version": failedVersion, "error": err.Error()}))
					}
				}
				if err := updater.CleanupServerRollbackSlot(cfg.ResolvedPaths.ConfigDir, startedElevated); err != nil {
					fmt.Fprintln(os.Stderr, startupText(startupLanguage, "rollback_cleanup_failed", map[string]string{"error": err.Error()}))
				}
				return true
			},
			preparePaths: func() bool {
				var err error
				startupPlan, err = server.PrepareStartupPaths(cfg.ResolvedPaths, startupLanguage)
				if err != nil {
					return fail("paths_failed", map[string]string{"error": err.Error()})
				}
				return true
			},
			daemonize: func() bool {
				parentExited, err := app.DaemonizeIfRequested(cfg.DaemonSet, cfg.Daemon, startup.Daemonize, startupLanguage)
				if err != nil {
					closePlan()
					return fail("daemonize_failed", map[string]string{"error": err.Error()})
				}
				if parentExited {
					closePlan()
					exitCode = 0
					return false
				}
				return true
			},
			audit: func() bool {
				if err := server.PrepareStartupAuditLog(startupPlan, startup.AuditGroup, startup.AuditFilename); err != nil {
					closePlan()
					return fail("audit_permissions_failed", map[string]string{"error": err.Error()})
				}
				return true
			},
			resolveListen: func() bool {
				configuredPort = resolveStartupPort(cfg.Port, os.Getenv("PORT"), startup.Port, config.IsApplicationContainer())
				generatedPort = configuredPort == "" || configuredPort == "0"
				var err error
				portSpec, err = completeStartupPort(configuredPort, config.IsApplicationContainer())
				if err != nil {
					closePlan()
					return fail("port_selection_failed", map[string]string{"error": err.Error()})
				}
				address = cfg.Address
				if address == "" {
					address = os.Getenv("LISTEN")
				}
				if address == "" {
					address = startup.Address
				}
				if address == "" {
					address = "[::]"
				}
				return true
			},
			bindDrop: func() bool {
				if err := server.BindAndDropStartup(startupPlan, address, portSpec, startupLanguage); err != nil {
					closePlan()
					return fail("startup_prepare_failed", map[string]string{"error": err.Error()})
				}
				return true
			},
			startupLog: func() bool {
				var err error
				closeLog, err = initializeStartupLog(cfg.ResolvedPaths.LogDir, metadata.Version, startupLanguage)
				if err != nil {
					closePlan()
					return fail("logging_init_failed", map[string]string{"error": err.Error()})
				}
				return true
			},
			pid: func() bool {
				if startup.PIDFile && cfg.ResolvedPaths.PIDFile != "" {
					var err error
					releasePIDFile, err = pidfile.Acquire(cfg.ResolvedPaths.PIDFile)
					if err != nil {
						closePlan()
						return fail("pidfile_failed", map[string]string{"error": err.Error()})
					}
				}
				return true
			},
			configLog: func() bool {
				var err error
				appConfig, err = BuildConfig(cfg, metadata)
				if err != nil {
					closePlan()
					return fail("config_build_failed", map[string]string{"error": err.Error()})
				}
				if generatedPort {
					appConfig.Server.Port = portSpec
					if appConfig.RuntimeOverrides == nil {
						appConfig.RuntimeOverrides = make(map[string]interface{})
					}
					appConfig.RuntimeOverrides["server.port.generated"] = true
				}
				if appConfig.Sources["logging.level"] == "" {
					if appConfig.Server.Mode == "development" || appConfig.Server.Mode == "debug" {
						appConfig.Server.Logs.Level = "debug"
					} else {
						appConfig.Server.Logs.Level = "info"
					}
				}
				startupLanguage = maintenanceLanguage(cfg, appConfig)
				logManager, err = serverlogging.New(appConfig)
				if err != nil {
					closePlan()
					return fail("logging_config_failed", map[string]string{"error": err.Error()})
				}
				if appConfig.RuntimeOverrides == nil {
					appConfig.RuntimeOverrides = make(map[string]interface{})
				}
				appConfig.RuntimeOverrides["startup.started_elevated"] = startedElevated
				appConfig.RuntimeOverrides["startup.windows_update_attempt"] = windowsUpdateAttempt
				if windowsRollbackNotice != nil {
					appConfig.RuntimeOverrides["startup.windows_rollback_notice"] = windowsRollbackNotice
				}
				if startupUpdateFailure != nil {
					appConfig.RuntimeOverrides["startup.update_failure"] = startupUpdateFailure
				}
				appConfig.RuntimeOverrides["logging.manager"] = logManager
				appConfig.Server.Address = address
				appConfig.RuntimeOverrides["server.daemonize.early_checked"] = true
				appConfig.RuntimeOverrides["startup.pidfile.acquired"] = releasePIDFile != nil
				return true
			},
			startServer: func() bool {
				ctx := serviceContext
				if ctx == nil {
					var cancel context.CancelFunc
					ctx, cancel = signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
					defer cancel()
				}
				runContext := ctx
				var cancelUpdateWatchdog context.CancelFunc
				if windowsUpdateAttempt {
					runContext, cancelUpdateWatchdog = context.WithTimeout(ctx, 60*time.Second)
					defer cancelUpdateWatchdog()
				}
				ready := serviceReady
				if ready == nil {
					ready = make(chan struct{})
				}
				var updateReadyErr chan error
				if windowsUpdateAttempt {
					updateReadyErr = make(chan error, 1)
					go func() {
						select {
						case <-ready:
							updateReadyErr <- updater.MarkWindowsUpdateReady(cfg.ResolvedPaths.DataDir, metadata.Version)
						case <-runContext.Done():
							updateReadyErr <- runContext.Err()
						}
					}()
				}
				runErr := app.RunWithStartup(runContext, appConfig, nil, ready, startupPlan)
				if windowsUpdateAttempt {
					if errors.Is(runContext.Err(), context.DeadlineExceeded) {
						return fail("staged_update_failed", map[string]string{"version": metadata.Version, "error": "server readiness deadline expired"})
					}
					select {
					case <-ready:
						if err := <-updateReadyErr; err != nil {
							return fail("staged_update_failed", map[string]string{"version": metadata.Version, "error": err.Error()})
						}
					default:
						if cancelUpdateWatchdog != nil {
							cancelUpdateWatchdog()
						}
						exitCode = 1
						return false
					}
				}
				if runErr != nil {
					if errors.Is(runErr, server.ErrUpdateRestart) {
						exitCode = 75
						return false
					}
					return fail("run_failed", map[string]string{"error": runErr.Error()})
				}
				exitCode = 0
				return false
			},
		}
		defer func() {
			if logManager != nil {
				if err := logManager.Close(); err != nil {
					fmt.Fprintln(os.Stderr, startupText(startupLanguage, "logging_close_failed", map[string]string{"error": err.Error()}))
					exitCode = 1
				}
			}
			if releasePIDFile != nil {
				releasePIDFile()
			}
			if instanceLock != nil {
				if err := instanceLock.Close(); err != nil {
					fmt.Fprintln(os.Stderr, startupText(startupLanguage, "paths_failed", map[string]string{"error": err.Error()}))
					exitCode = 1
				}
			}
			if closeLog != nil {
				closeLog()
			}
		}()
		runStartupPhases(startupSequenceSteps(ops), observe)
		if exitCode < 0 {
			exitCode = 1
		}
		return exitCode
	})
}

func startupText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.startup."+key, values)
}

func resolveStartupPort(flagPort, environmentPort, configPort string, applicationContainer bool) string {
	if flagPort != "" {
		return flagPort
	}
	if environmentPort != "" {
		if environmentPort == "0" {
			return environmentPort
		}
		if _, err := config.ParsePortSpec(environmentPort); err == nil {
			return environmentPort
		}
	}
	if configPort != "" {
		return configPort
	}
	if applicationContainer {
		return "80"
	}
	return ""
}

func completeStartupPort(portSpec string, applicationContainer bool) (string, error) {
	if portSpec == "" {
		if applicationContainer {
			return "80", nil
		}
		portSpec = "0"
	}
	if portSpec == "0" {
		selected := server.SelectAvailablePort()
		if selected == "" {
			return "", fmt.Errorf("no available port in 64000-64999")
		}
		return selected, nil
	}
	ports, err := config.ParsePortSpec(portSpec)
	if err != nil {
		return "", err
	}
	for index, port := range ports {
		if port != 0 || len(ports) == 2 && index == 0 {
			continue
		}
		selected := server.SelectAvailablePort()
		if selected == "" {
			return "", fmt.Errorf("no available port in 64000-64999")
		}
		ports[index], _ = strconv.Atoi(selected)
	}
	parts := make([]string, len(ports))
	for index, port := range ports {
		parts[index] = strconv.Itoa(port)
	}
	return strings.Join(parts, ","), nil
}

func initializeStartupLog(logDir, version, language string) (func(), error) {
	if logDir == "" {
		return nil, fmt.Errorf("log directory is empty")
	}
	file, err := os.OpenFile(filepath.Join(logDir, "server.log"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(0o640); err != nil {
		_ = file.Close()
		return nil, err
	}
	previousWriter := log.Writer()
	previousFlags := log.Flags()
	previousPrefix := log.Prefix()
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetPrefix("")
	log.SetOutput(io.MultiWriter(os.Stderr, file))
	if strings.TrimSpace(version) == "" {
		version = Version
	}
	log.Print(startupText(language, "server_starting", map[string]string{"version": version}))
	return func() {
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
		log.SetPrefix(previousPrefix)
		_ = file.Close()
	}, nil
}

func pathOverrides(cliCfg *CLIConfig) config.PathConfig {
	if cliCfg.PathsResolved {
		return cliCfg.ResolvedPaths
	}
	return config.PathConfig{
		ConfigDir: cliCfg.ConfigDir,
		DataDir:   cliCfg.DataDir,
		CacheDir:  cliCfg.CacheDir,
		LogDir:    cliCfg.LogDir,
		BackupDir: cliCfg.BackupDir,
		PIDFile:   cliCfg.PIDFile,
	}
}

func normalizeApplicationMode(value string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "prod", "production":
		return "production", true
	case "dev", "devel", "development":
		return "development", true
	case "debug":
		return "debug", true
	default:
		return "", false
	}
}

func resolveOutputLanguage(flagLanguage string, cfg *config.Config) string {
	if strings.TrimSpace(flagLanguage) != "" {
		return i18n.NormalizeLanguage(flagLanguage)
	}
	if cfg != nil && cfg.Sources["i18n.default_language"] != "" {
		return i18n.NormalizeLanguage(cfg.Server.I18N.DefaultLanguage)
	}
	for _, name := range []string{"LC_ALL", "LANG"} {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			return i18n.NormalizeLanguage(value)
		}
	}
	if cfg != nil {
		return i18n.NormalizeLanguage(cfg.Server.I18N.DefaultLanguage)
	}
	return "en"
}

// Action is the parsed command-line action.
type Action = actionType

// ActionRun is the normal server-start action.
const ActionRun Action = actionRun

// ParseFlags parses an explicit argument list without reading process globals.
func ParseFlags(binaryName string, args []string) (*CLIConfig, Action) {
	return parseFlagArgs(binaryName, args)
}

// BuildConfig loads server settings, applies CLI overrides, and attaches build metadata.
func BuildConfig(cliCfg *CLIConfig, metadata BuildMetadata) (*config.Config, error) {
	if cliCfg == nil {
		return nil, fmt.Errorf("CLI configuration is required")
	}
	cfg, err := config.LoadWithPathOverrides(pathOverrides(cliCfg))
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}
	cfg.RuntimeOverrides = make(map[string]interface{})
	cfg.RuntimeOverrides["cli.language"] = resolveOutputLanguage(cliCfg.Language, cfg)
	color := cliCfg.Color
	if !cliCfg.ColorSet {
		if value := strings.TrimSpace(os.Getenv("CASMAN_OUTPUT_COLOR")); value != "" {
			color = strings.ToLower(value)
		}
	}
	if color != "auto" && color != "yes" && color != "no" {
		log.Printf("WARN: invalid CASMAN_OUTPUT_COLOR value; using automatic color detection")
		color = "auto"
	}
	cfg.RuntimeOverrides["cli.color"] = color
	if value := strings.TrimSpace(os.Getenv("CASMAN_OUTPUT_EMOJI")); value != "" {
		if enabled, parseErr := config.ParseBool(value, false); parseErr == nil {
			cfg.RuntimeOverrides["output.emoji"] = enabled
		} else {
			log.Printf("WARN: invalid CASMAN_OUTPUT_EMOJI value; using automatic emoji detection")
		}
	}
	if cliCfg.Port != "" {
		if cliCfg.Port != "0" {
			if _, err := config.ParsePortSpec(cliCfg.Port); err != nil {
				return nil, fmt.Errorf("invalid --port value: %w", err)
			}
		}
		cfg.Server.Port = cliCfg.Port
		cfg.RuntimeOverrides["server.port"] = cliCfg.Port
	} else if value := os.Getenv("PORT"); value != "" {
		if value != "0" {
			if _, err := config.ParsePortSpec(value); err != nil {
				log.Print(startupText(resolveOutputLanguage(cliCfg.Language, cfg), "invalid_port_environment", nil))
			} else {
				cfg.Server.Port = value
				cfg.RuntimeOverrides["server.port"] = value
			}
		} else {
			cfg.Server.Port = value
			cfg.RuntimeOverrides["server.port"] = value
		}
	}
	if cliCfg.DaemonSet {
		cfg.RuntimeOverrides["server.daemonize.flag"] = cliCfg.Daemon
	}
	if cliCfg.Address != "" {
		cfg.Server.Address = cliCfg.Address
		cfg.RuntimeOverrides["server.address"] = cliCfg.Address
	} else if value := os.Getenv("LISTEN"); value != "" {
		cfg.Server.Address = value
		cfg.RuntimeOverrides["server.address"] = value
	}
	if cliCfg.BaseURL != "" {
		baseURL, err := config.NormalizeBaseURL(cliCfg.BaseURL)
		if err != nil {
			return nil, fmt.Errorf("invalid --baseurl value: %w", err)
		}
		cfg.Server.BaseURL = baseURL
		cfg.RuntimeOverrides["server.base_path"] = baseURL
	}
	if cliCfg.Mode != "" {
		mode, ok := normalizeApplicationMode(cliCfg.Mode)
		if !ok {
			return nil, fmt.Errorf("invalid --mode %q (must be production, development, or debug)", cliCfg.Mode)
		}
		cfg.Server.Mode = mode
		cfg.RuntimeOverrides["server.mode"] = mode
	} else if value := os.Getenv("MODE"); value != "" {
		if mode, ok := normalizeApplicationMode(value); ok {
			cfg.Server.Mode = mode
			cfg.RuntimeOverrides["server.mode"] = mode
		} else {
			log.Print(startupText(resolveOutputLanguage(cliCfg.Language, cfg), "invalid_mode_environment", nil))
		}
	}
	debugEnabled := false
	if cliCfg.DebugSet || cliCfg.Debug {
		debugEnabled = cliCfg.Debug
	} else if value := os.Getenv("DEBUG"); strings.TrimSpace(value) != "" {
		debugEnabled = config.MustParseBool(value, false)
	} else if cfg.Server.Mode == "debug" {
		debugEnabled = true
	}
	cfg.RuntimeOverrides["debug.enabled"] = debugEnabled
	cfg.Build = config.BuildInfo{Version: metadata.Version, CommitID: metadata.CommitID, BuildDate: metadata.BuildDate, BuildEpoch: metadata.BuildEpoch, OfficialSite: metadata.OfficialSite}
	return cfg, nil
}

// RunAction executes a parsed action other than server startup.
func RunAction(binaryName string, cfg *CLIConfig, action Action, metadata BuildMetadata) int {
	return withBuildMetadata(metadata, func() int {
		return runAction(binaryName, cfg, action)
	})
}

func withBuildMetadata(metadata BuildMetadata, execute func() int) int {
	previous := BuildMetadata{Version: Version, CommitID: CommitID, BuildDate: BuildDate, BuildEpoch: BuildEpoch, OfficialSite: OfficialSite}
	defer func() {
		Version = previous.Version
		CommitID = previous.CommitID
		BuildDate = previous.BuildDate
		BuildEpoch = previous.BuildEpoch
		OfficialSite = previous.OfficialSite
	}()
	Version = metadata.Version
	CommitID = metadata.CommitID
	BuildDate = metadata.BuildDate
	BuildEpoch = metadata.BuildEpoch
	OfficialSite = metadata.OfficialSite
	return execute()
}

func runAction(binaryName string, cfg *CLIConfig, action actionType) int {
	switch action {
	case actionHelp:
		printHelp(binaryName, resolveOutputLanguage(cfg.Language, nil))
	case actionVersion:
		printVersion(binaryName, resolveOutputLanguage(cfg.Language, nil))
	case actionStatus:
		return showStatus(cfg)
	case actionShellCompletions:
		language := resolveOutputLanguage(cfg.Language, nil)
		if err := printShellCompletions(cfg.ShellType, language); err != nil {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(language, "cli.shell_errors.error", map[string]string{"error": err.Error()}))
			return 2
		}
	case actionShellInit:
		language := resolveOutputLanguage(cfg.Language, nil)
		if err := printShellInit(cfg.ShellType, binaryName, language); err != nil {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(language, "cli.shell_errors.error", map[string]string{"error": err.Error()}))
			return 2
		}
	case actionShellHelp:
		printShellHelp(binaryName, resolveOutputLanguage(cfg.Language, nil))
	case actionServiceHelp:
		printServiceHelp(binaryName, resolveOutputLanguage(cfg.Language, nil))
	case actionService:
		return handleService(cfg, resolveOutputLanguage(cfg.Language, nil))
	case actionMaintenanceHelp:
		printMaintenanceHelp(binaryName, resolveOutputLanguage(cfg.Language, nil))
	case actionMaintenance:
		return handleMaintenance(cfg)
	case actionUpdateHelp:
		printUpdateHelp(binaryName, resolveOutputLanguage(cfg.Language, nil))
	case actionUpdate:
		return handleUpdate(cfg)
	case actionRun:
		return 0
	case actionInvalid:
		return 2
	}
	return 0
}

// Action types for CLI handling
type actionType int

const (
	actionRun actionType = iota
	actionHelp
	actionVersion
	actionStatus
	actionShellCompletions
	actionShellInit
	actionShellHelp
	actionServiceHelp
	actionService
	actionMaintenanceHelp
	actionMaintenance
	actionUpdateHelp
	actionUpdate
	actionInvalid
)

// CLIConfig holds parsed command-line configuration
type CLIConfig struct {
	ResolvedPaths config.PathConfig
	PathsResolved bool

	// Directories
	ConfigDir string
	DataDir   string
	CacheDir  string
	LogDir    string
	BackupDir string
	PIDFile   string

	// Server settings
	Address   string
	BaseURL   string
	Port      string
	Mode      string
	Language  string
	Color     string
	ColorSet  bool
	Daemon    bool
	DaemonSet bool
	Debug     bool
	DebugSet  bool

	// Subcommand arguments
	ServiceCmd      string
	MaintenanceCmd  string
	MaintenanceArg  string
	MaintenanceArgs []string
	UpdateCmd       string
	UpdateArg       string
	ShellType       string
}

func parseFlags(binaryName string) (*CLIConfig, actionType) {
	return parseFlagArgs(binaryName, os.Args[1:])
}

func parseFlagArgs(binaryName string, args []string) (*CLIConfig, actionType) {
	if action, handled := commandHelpAction(args); handled {
		return &CLIConfig{Color: "auto", Language: bootstrapOutputLanguage(args)}, action
	}
	args = normalizeOptionalBooleanArgs(args)
	args = normalizeCommandFlagArgs(args)
	language := bootstrapOutputLanguage(args)
	cfg := &CLIConfig{Color: "auto"}
	flags := flag.NewFlagSet(binaryName, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.Usage = func() { printHelp(binaryName, bootstrapOutputLanguage(args)) }

	var help, shortHelp, version, shortVersion, status bool
	var shellCommand, serviceCommand, maintenanceCommand, updateCommand string
	flags.BoolVar(&help, "help", false, "Show help")
	flags.BoolVar(&shortHelp, "h", false, "Show help")
	flags.BoolVar(&version, "version", false, "Show version")
	flags.BoolVar(&shortVersion, "v", false, "Show version")
	flags.BoolVar(&status, "status", false, "Show status")
	flags.StringVar(&shellCommand, "shell", "", "Shell integration command")
	flags.StringVar(&serviceCommand, "service", "", "Service management command")
	flags.StringVar(&maintenanceCommand, "maintenance", "", "Maintenance command")
	flags.StringVar(&updateCommand, "update", "", "Update command")
	flags.StringVar(&cfg.ConfigDir, "config", "", "Configuration directory")
	flags.StringVar(&cfg.DataDir, "data", "", "Data directory")
	flags.StringVar(&cfg.CacheDir, "cache", "", "Cache directory")
	flags.StringVar(&cfg.LogDir, "log", "", "Log directory")
	flags.StringVar(&cfg.BackupDir, "backup", "", "Backup directory")
	flags.StringVar(&cfg.PIDFile, "pid", "", "PID file path")
	flags.StringVar(&cfg.Address, "address", "", "Listen address")
	flags.StringVar(&cfg.BaseURL, "baseurl", "", "URL path prefix")
	flags.StringVar(&cfg.Port, "port", "", "Listen port")
	flags.StringVar(&cfg.Mode, "mode", "", "Application mode")
	flags.StringVar(&cfg.Language, "lang", "", "Output language")
	flags.StringVar(&cfg.Color, "color", "auto", "Color output: auto, yes, or no")
	flags.BoolVar(&cfg.Daemon, "daemon", false, "Run as a background daemon")
	flags.BoolVar(&cfg.Debug, "debug", false, "Enable diagnostics")

	if err := flags.Parse(args); err != nil {
		fmt.Fprint(os.Stderr, i18n.TranslateFormat(language, "cli.errors.flag_parse", map[string]string{"error": err.Error(), "binary": binaryName}))
		return cfg, actionInvalid
	}
	visited := make(map[string]bool)
	flags.Visit(func(value *flag.Flag) { visited[value.Name] = true })
	cfg.DaemonSet = visited["daemon"]
	cfg.DebugSet = visited["debug"]
	cfg.ColorSet = visited["color"]
	if help || shortHelp {
		return cfg, actionHelp
	}
	if version || shortVersion {
		return cfg, actionVersion
	}
	if status {
		return cfg, actionStatus
	}
	if cfg.Port != "" && cfg.Port != "0" {
		if _, err := config.ParsePortSpec(cfg.Port); err != nil {
			fmt.Fprint(os.Stderr, i18n.TranslateFormat(language, "cli.errors.invalid_port", map[string]string{"error": err.Error(), "binary": binaryName}))
			return cfg, actionInvalid
		}
	}
	if cfg.Mode != "" {
		mode, ok := normalizeApplicationMode(cfg.Mode)
		if !ok {
			fmt.Fprint(os.Stderr, i18n.TranslateFormat(language, "cli.errors.invalid_mode", map[string]string{"mode": cfg.Mode, "binary": binaryName}))
			return cfg, actionInvalid
		}
		cfg.Mode = mode
	}
	if cfg.BaseURL != "" {
		if _, err := config.NormalizeBaseURL(cfg.BaseURL); err != nil {
			fmt.Fprint(os.Stderr, i18n.TranslateFormat(language, "cli.errors.invalid_baseurl", map[string]string{"error": err.Error(), "binary": binaryName}))
			return cfg, actionInvalid
		}
	}
	if cfg.Color != "auto" && cfg.Color != "yes" && cfg.Color != "no" {
		fmt.Fprint(os.Stderr, i18n.TranslateFormat(language, "cli.errors.invalid_color", map[string]string{"color": cfg.Color, "binary": binaryName}))
		return cfg, actionInvalid
	}
	if shellCommand != "" {
		if len(flags.Args()) > 0 {
			cfg.ShellType = flags.Arg(0)
		}
		switch shellCommand {
		case "completions":
			return cfg, actionShellCompletions
		case "init":
			return cfg, actionShellInit
		default:
			return cfg, actionShellHelp
		}
	}
	if serviceCommand != "" {
		if serviceCommand == "help" {
			return cfg, actionServiceHelp
		}
		cfg.ServiceCmd = serviceCommand
		return cfg, actionService
	}
	if maintenanceCommand != "" {
		if maintenanceCommand == "help" {
			return cfg, actionMaintenanceHelp
		}
		cfg.MaintenanceCmd = maintenanceCommand
		cfg.MaintenanceArgs = append(cfg.MaintenanceArgs, flags.Args()...)
		if len(cfg.MaintenanceArgs) > 0 {
			cfg.MaintenanceArg = cfg.MaintenanceArgs[0]
		}
		return cfg, actionMaintenance
	}
	if visited["update"] {
		cfg.UpdateCmd = updateCommand
		if cfg.UpdateCmd == "" {
			cfg.UpdateCmd = "yes"
		}
		if len(flags.Args()) > 0 {
			cfg.UpdateArg = flags.Arg(0)
		}
		return cfg, actionUpdate
	}
	if len(flags.Args()) != 0 {
		fmt.Fprint(os.Stderr, i18n.TranslateFormat(language, "cli.errors.unexpected_argument", map[string]string{"argument": flags.Arg(0), "binary": binaryName}))
		return cfg, actionInvalid
	}
	return cfg, actionRun
}

func commandHelpAction(args []string) (actionType, bool) {
	for index, arg := range args {
		name, value, inline := strings.Cut(arg, "=")
		switch name {
		case "--shell":
			if !inline && index+1 < len(args) {
				value = args[index+1]
			}
			if value == "help" || value == "--help" || value == "-h" {
				return actionShellHelp, true
			}
		case "--service":
			if !inline && index+1 < len(args) {
				value = args[index+1]
			}
			if value == "help" || value == "--help" || value == "-h" {
				return actionServiceHelp, true
			}
		case "--maintenance":
			if !inline && index+1 < len(args) {
				value = args[index+1]
			}
			if value == "help" || value == "--help" || value == "-h" {
				return actionMaintenanceHelp, true
			}
		case "--update":
			if !inline && index+1 < len(args) {
				value = args[index+1]
			}
			if value == "help" || value == "--help" || value == "-h" {
				return actionUpdateHelp, true
			}
		}
	}
	return actionRun, false
}

func normalizeCommandFlagArgs(args []string) []string {
	normalized := make([]string, 0, len(args)+2)
	for index, arg := range args {
		name, _, inline := strings.Cut(arg, "=")
		switch name {
		case "--shell", "--service", "--maintenance", "--update":
			if inline {
				normalized = append(normalized, arg, "--")
				normalized = append(normalized, args[index+1:]...)
				return normalized
			}
			if index+1 >= len(args) {
				defaultValue := "help"
				if name == "--update" {
					defaultValue = "yes"
				}
				normalized = append(normalized, name+"="+defaultValue)
				return normalized
			}
			normalized = append(normalized, name+"="+args[index+1], "--")
			normalized = append(normalized, args[index+2:]...)
			return normalized
		default:
			normalized = append(normalized, arg)
		}
	}
	return normalized
}

func normalizeOptionalBooleanArgs(args []string) []string {
	normalized := make([]string, 0, len(args))
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if (arg == "--daemon" || arg == "--debug") && index+1 < len(args) {
			value := strings.ToLower(args[index+1])
			if value == "true" || value == "false" {
				normalized = append(normalized, arg+"="+value)
				index++
				continue
			}
		}
		normalized = append(normalized, arg)
	}
	return normalized
}

func printHelp(binaryName string, languages ...string) {
	language := "en"
	if len(languages) > 0 {
		language = i18n.NormalizeLanguage(languages[0])
	}
	fmt.Print(i18n.TranslateFormat(language, "cli.server_help", map[string]string{
		"binary":  binaryName,
		"version": Version,
	}))
}

func bootstrapOutputLanguage(args []string) string {
	for index, arg := range args {
		if value, ok := strings.CutPrefix(arg, "--lang="); ok {
			return i18n.NormalizeLanguage(value)
		}
		if arg == "--lang" && index+1 < len(args) {
			return i18n.NormalizeLanguage(args[index+1])
		}
	}
	for _, name := range []string{"LC_ALL", "LANG"} {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			return i18n.NormalizeLanguage(value)
		}
	}
	return "en"
}

func printVersion(binaryName string, languages ...string) {
	language := "en"
	if len(languages) > 0 {
		language = i18n.NormalizeLanguage(languages[0])
	}
	fmt.Print(serverVersionInfo(binaryName, language))
}

func serverVersionInfo(binaryName, language string) string {
	return i18n.TranslateFormat(language, "cli.version_info", map[string]string{
		"binary":  binaryName,
		"version": Version,
		"commit":  CommitID,
		"built":   BuildDate,
		"site":    OfficialSite,
	})
}

func colorStatus(cfg *CLIConfig, text, colorCode string) string {
	if cfg == nil || !theme.ColorEnabledCLI(cfg.Color) {
		return text
	}
	return colorCode + text + "\x1b[0m"
}

func showStatus(cfg *CLIConfig) int {
	// Try to load config to find server settings
	var appCfg *config.Config
	configDir := cfg.ConfigDir
	dataDir := cfg.DataDir
	paths := config.ResolvePaths(pathOverrides(cfg))
	configInfo, configStatErr := os.Stat(paths.ConfigDir)
	if configDir != "" || dataDir != "" || configStatErr == nil && configInfo.IsDir() {
		loadedCfg, err := config.Load(paths.ConfigDir, paths.DataDir)
		if err == nil {
			appCfg = loadedCfg
		}
	}
	if appCfg == nil {
		appCfg = config.NewDefaultConfigForPaths(paths)
	}
	language := resolveOutputLanguage(cfg.Language, appCfg)

	portSpec := statusPortSpec(cfg.Port, os.Getenv("PORT"), appCfg.Server.Port)
	scheme, port := serverHealthListener(portSpec, appCfg.Server.SSL.Enabled)
	if port == "" || port == "0" {
		scheme, port = "http", "64580"
	}

	// Try to connect to the health endpoint
	baseURL := appCfg.Server.BaseURL
	if cfg.BaseURL != "" {
		baseURL = cfg.BaseURL
	}
	var resp *http.Response
	var err error
	for _, address := range []string{"127.0.0.1", "::1"} {
		client := loopbackHTTPClient(scheme, 5*time.Second)
		resp, err = client.Get(serverStatusHealthURL(scheme, baseURL, address, port))
		if err == nil {
			break
		}
	}
	if err != nil {
		// Server not running or not responding
		fmt.Println()
		fmt.Println(colorStatus(cfg, cliStatusText(language, "server_not_running"), "\x1b[31m"))
		fmt.Printf("  %s: %s (%s)\n", cliStatusText(language, "port"), port, cliStatusText(language, "expected"))
		fmt.Println()
		fmt.Println(cliStatusText(language, "not_responding"))

		// Check PID file
		pidFile := cfg.PIDFile
		if pidFile == "" && appCfg.Server.PIDFile {
			pidFile = appCfg.Paths.PIDFile
		}
		if pidFile != "" {
			if pidData, err := os.ReadFile(pidFile); err == nil {
				pid := strings.TrimSpace(string(pidData))
				fmt.Printf("  %s: %s (PID: %s)\n", cliStatusText(language, "pid_file"), pidFile, pid)

				// Check if process exists
				if pidNum, err := strconv.Atoi(pid); err == nil {
					if process, err := os.FindProcess(pidNum); err == nil {
						// On Unix, FindProcess always succeeds
						// Try to send signal 0 to check if process exists
						if err := process.Signal(os.Signal(nil)); err == nil {
							fmt.Printf("  %s\n", cliStatusText(language, "process_not_responding"))
						}
					}
				}
			}
		}
		printPersistedUpdateStatus(appCfg, language)
		return 1
	}
	defer func() { _ = resp.Body.Close() }()

	// Read response body
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Println(colorStatus(cfg, cliStatusText(language, "server_error"), "\x1b[31m"))
		fmt.Printf("  %s: %v\n", cliStatusText(language, "error_reading_response"), err)
		return 1
	}

	// Parse JSON response
	var health struct {
		Project struct {
			Name    string `json:"name"`
			Tagline string `json:"tagline"`
		} `json:"project"`
		Status    string `json:"status"`
		Version   string `json:"version"`
		GoVersion string `json:"go_version"`
		Build     struct {
			Commit string `json:"commit"`
			Date   string `json:"date"`
		} `json:"build"`
		Uptime    string `json:"uptime"`
		Mode      string `json:"mode"`
		Timestamp string `json:"timestamp"`
		Cluster   struct {
			Enabled bool   `json:"enabled"`
			NodeID  string `json:"node_id"`
			Nodes   int    `json:"nodes"`
		} `json:"cluster"`
		Features struct {
			Tor struct {
				Enabled bool   `json:"enabled"`
				Running bool   `json:"running"`
				Status  string `json:"status"`
				Address string `json:"address"`
			} `json:"tor"`
		} `json:"features"`
		Checks struct {
			Database  string `json:"database"`
			Cache     string `json:"cache"`
			Scheduler string `json:"scheduler"`
		} `json:"checks"`
		Stats struct {
			ManPagesTotal int `json:"man_pages_total"`
			PlatformCount int `json:"platform_count"`
		} `json:"stats"`
	}

	if err := json.Unmarshal(body, &health); err != nil {
		// Not JSON, might be HTML - server is up but returning unexpected format
		fmt.Println()
		fmt.Println(colorStatus(cfg, cliStatusText(language, "server_running_non_json"), "\x1b[32m"))
		fmt.Printf("  %s: %s\n", cliStatusText(language, "port"), port)
		printPersistedUpdateStatus(appCfg, language)
		return 0
	}

	// Display status
	fmt.Println()
	statusText := cliStatusText(language, "running")
	statusColor := "\x1b[32m"
	switch health.Status {
	case "degraded":
		statusText = cliStatusText(language, "degraded")
		statusColor = "\x1b[33m"
	case "unhealthy":
		statusText = cliStatusText(language, "unhealthy")
		statusColor = "\x1b[31m"
	}
	fmt.Printf("%s\n", colorStatus(cfg, cliStatusFormat(language, "server_status", map[string]string{"status": statusText}), statusColor))
	fmt.Printf("  %s: %s\n", cliStatusText(language, "port"), port)
	fmt.Printf("  %s: %s\n", cliStatusText(language, "mode"), health.Mode)
	fmt.Printf("  %s: %s\n", cliStatusText(language, "version"), health.Version)
	fmt.Printf("  %s: %s\n", cliStatusText(language, "uptime"), i18n.FormatUptime(health.Uptime, language))
	fmt.Println()

	// Node/Cluster info
	if health.Cluster.Enabled {
		fmt.Printf("%s: %s\n", cliStatusText(language, "node"), health.Cluster.NodeID)
		fmt.Printf("%s: %s\n", cliStatusText(language, "cluster"), cliStatusText(language, "connected"))
		fmt.Printf("  %s: %d\n", cliStatusText(language, "nodes"), health.Cluster.Nodes)
	} else {
		fmt.Printf("%s: %s\n", cliStatusText(language, "node"), cliStatusText(language, "standalone"))
		fmt.Printf("%s: %s\n", cliStatusText(language, "cluster"), cliStatusText(language, "disabled"))
	}
	fmt.Println()

	// Tor status
	if health.Features.Tor.Enabled {
		torStatus := cliStatusText(language, "disconnected")
		if health.Features.Tor.Running {
			torStatus = cliStatusText(language, "connected")
		}
		fmt.Printf("%s: %s\n", cliStatusText(language, "tor_service"), torStatus)
		if health.Features.Tor.Address != "" {
			fmt.Printf("  %s: %s\n", cliStatusText(language, "address"), health.Features.Tor.Address)
		}
	} else {
		fmt.Printf("%s: %s\n", cliStatusText(language, "tor_service"), cliStatusText(language, "disabled"))
	}

	// Component health
	if health.Status != "healthy" {
		fmt.Println()
		fmt.Printf("%s:\n", cliStatusText(language, "component_health"))
		fmt.Printf("  %s: %s\n", cliStatusText(language, "database"), cliStatusValue(language, health.Checks.Database))
		fmt.Printf("  %s: %s\n", cliStatusText(language, "cache"), cliStatusValue(language, health.Checks.Cache))
		fmt.Printf("  %s: %s\n", cliStatusText(language, "scheduler"), cliStatusValue(language, health.Checks.Scheduler))
	}
	printPersistedUpdateStatus(appCfg, language)

	// Exit code based on health status
	if health.Status == "healthy" {
		return 0
	}
	return 1
}

func cliStatusText(language, key string) string {
	return i18n.Translate(language, "cli.status."+key)
}

func cliStatusFormat(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.status."+key, values)
}

func cliStatusValue(language, value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "ok", "healthy", "good":
		return cliStatusText(language, "healthy")
	case "degraded":
		return cliStatusText(language, "degraded")
	case "unhealthy":
		return cliStatusText(language, "unhealthy")
	case "error":
		return cliStatusText(language, "error")
	case "connected", "running", "online":
		return cliStatusText(language, "connected")
	case "disconnected", "stopped", "offline":
		return cliStatusText(language, "disconnected")
	case "disabled":
		return cliStatusText(language, "disabled")
	case "unknown":
		return cliStatusText(language, "unknown_value")
	case "warn", "warning":
		return cliStatusText(language, "warning")
	default:
		return value
	}
}

func serverHealthListener(portSpec string, sslEnabled bool) (string, string) {
	ports, err := config.ParsePortSpec(portSpec)
	if err != nil || len(ports) == 0 {
		return "http", ""
	}
	if len(ports) == 2 {
		if ports[0] == 0 {
			return "https", strconv.Itoa(ports[1])
		}
		return "http", strconv.Itoa(ports[0])
	}
	if sslEnabled || ports[0] == 443 {
		return "https", strconv.Itoa(ports[0])
	}
	return "http", strconv.Itoa(ports[0])
}

func statusPortSpec(flagPort, environmentPort, configPort string) string {
	if flagPort != "" && flagPort != "0" {
		if _, err := config.ParsePortSpec(flagPort); err == nil {
			return flagPort
		}
	}
	if environmentPort != "" && environmentPort != "0" {
		if _, err := config.ParsePortSpec(environmentPort); err == nil {
			return environmentPort
		}
	}
	return configPort
}

func loopbackHTTPClient(scheme string, timeout time.Duration) *http.Client {
	transport := &http.Transport{Proxy: nil}
	if scheme == "https" {
		// This client serves loopback status and control requests only.
		// #nosec G402
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
	}
	return &http.Client{Transport: transport, Timeout: timeout}
}

func serverStatusHealthURL(scheme, baseURL, address, port string) string {
	prefix, err := config.NormalizeBaseURL(baseURL)
	if err != nil {
		prefix = "/"
	}
	path := strings.TrimSuffix(prefix, "/") + "/healthz"
	return (&url.URL{Scheme: scheme, Host: net.JoinHostPort(address, port), Path: path}).String()
}

func printPersistedUpdateStatus(appCfg *config.Config, language string) {
	unknown := func(checked string) {
		fmt.Println(cliStatusText(language, "update_unknown"))
		if checked != "" {
			fmt.Printf("  %s: %s\n", cliStatusText(language, "last_successful_check"), checked)
		}
	}
	if appCfg == nil {
		unknown("")
		return
	}
	databaseConfig := appCfg.Server.Database
	driver := strings.ToLower(strings.TrimSpace(databaseConfig.Driver))
	if driver != "" && driver != "sqlite" && driver != "sqlite2" && driver != "sqlite3" {
		unknown("")
		return
	}
	databasePath := strings.TrimSpace(databaseConfig.Path)
	if databasePath == "" {
		databasePath = strings.TrimSpace(databaseConfig.URL)
	}
	databasePath = strings.ReplaceAll(databasePath, "{data_dir}", appCfg.Paths.DataDir)
	databasePath = strings.ReplaceAll(databasePath, "{database_dir}", appCfg.Paths.DatabaseDir)
	if databasePath == "" {
		unknown("")
		return
	}
	fileInfo, err := os.Lstat(databasePath)
	if err != nil || !fileInfo.Mode().IsRegular() || fileInfo.Mode()&os.ModeSymlink != 0 {
		unknown("")
		return
	}
	database, err := store.NewWithDatabaseConfig(store.DatabaseConfig{
		Driver: databaseConfig.Driver, Path: databasePath,
		URL:     strings.ReplaceAll(strings.ReplaceAll(databaseConfig.URL, "{data_dir}", appCfg.Paths.DataDir), "{database_dir}", appCfg.Paths.DatabaseDir),
		SSLMode: databaseConfig.SSLMode, SSLCA: databaseConfig.SSLCA, SSLCert: databaseConfig.SSLCert, SSLKey: databaseConfig.SSLKey, TLSInvalid: databaseConfig.TLSInvalid,
		Pool: store.DatabasePoolConfig{
			MaxOpen: databaseConfig.Pool.MaxOpen, MaxIdle: databaseConfig.Pool.MaxIdle,
			MaxLifetime: databaseConfig.Pool.MaxLifetime, MaxIdleTime: databaseConfig.Pool.MaxIdleTime,
		},
		Cache: store.DatabaseCacheConfig{Path: databaseConfig.Cache.Path, SyncInterval: databaseConfig.Cache.SyncInterval, MaxAge: databaseConfig.Cache.MaxAge},
	}, nil)
	if err != nil {
		unknown("")
		return
	}
	defer func() { _ = database.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	state, err := database.GetUpdateCheckState(ctx)
	if err != nil {
		unknown("")
		return
	}
	checked := maintenanceTimestamp(state.CheckedAt.UTC().Format(time.RFC3339), language)
	if time.Since(state.CheckedAt) > 48*time.Hour || state.CheckedAt.After(time.Now().UTC().Add(time.Minute)) || state.CurrentVersion != Version {
		unknown(checked)
	} else if state.Available {
		fmt.Printf("%s\n", cliStatusFormat(language, "update_available", map[string]string{
			"version": state.LatestVersion, "channel": state.Channel,
		}))
	} else {
		fmt.Printf("%s\n", cliStatusFormat(language, "update_current", map[string]string{"channel": state.Channel}))
	}
	failures, err := database.GetAuditLogs(1000, 0)
	if err != nil {
		return
	}
	for _, entry := range failures {
		if entry["action"] != "scheduler.task_failed" {
			continue
		}
		var details map[string]string
		if json.Unmarshal([]byte(fmt.Sprint(entry["details"])), &details) != nil || details["task_name"] != "update_check" {
			continue
		}
		failureTime, _ := time.Parse(time.RFC3339, fmt.Sprint(entry["timestamp"]))
		if failureTime.After(state.CheckedAt) {
			fmt.Printf("  %s: %s\n", cliStatusText(language, "latest_update_failure"), details["error"])
		}
		break
	}
}

func printShellCompletions(shellType string, languages ...string) error {
	language := cliHelpLanguage(languages)
	binaryName := filepath.Base(os.Args[0])

	// Auto-detect shell if not specified
	if shellType == "" {
		shellPath := os.Getenv("SHELL")
		if shellPath != "" {
			shellType = filepath.Base(shellPath)
		} else {
			shellType = "bash"
		}
	}

	switch shellType {
	case "bash":
		printBashCompletions(binaryName)
	case "zsh":
		printZshCompletions(binaryName, language)
	case "fish":
		printFishCompletions(binaryName, language)
	case "powershell", "pwsh":
		printPowershellCompletions(binaryName, language)
	case "sh", "dash", "ksh":
		return errors.New(i18n.TranslateFormat(language, "cli.shell_errors.no_programmable_completion", map[string]string{"shell": shellType}))
	default:
		return errors.New(i18n.TranslateFormat(language, "cli.shell_errors.unsupported_shell", map[string]string{"shell": shellType}))
	}
	return nil
}

func printBashCompletions(binaryName string) {
	output := fmt.Sprintf(`# Bash completions for %s
# Generated by %s --shell completions bash

_%s_completions() {
    local cur prev opts
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    # Main options
    opts="--help --version --status --shell --mode --config --data --cache --log --backup --pid --address --port --daemon --debug --lang --service --maintenance --update"

    case "${prev}" in
        --mode)
            COMPREPLY=($(compgen -W "production development debug" -- "${cur}"))
            return 0
            ;;
        --lang)
            COMPREPLY=($(compgen -W "__SUPPORTED_LANGUAGES__" -- "${cur}"))
            return 0
            ;;
        --shell)
            COMPREPLY=($(compgen -W "completions init --help" -- "${cur}"))
            return 0
            ;;
        completions|init)
            COMPREPLY=($(compgen -W "bash zsh fish powershell" -- "${cur}"))
            return 0
            ;;
        --service)
            COMPREPLY=($(compgen -W "start stop restart reload --install --uninstall --disable --help" -- "${cur}"))
            return 0
            ;;
        --maintenance)
        COMPREPLY=($(compgen -W "backup restore mode setup pgp security secret email --help" -- "${cur}"))
            return 0
            ;;
        --update)
            COMPREPLY=($(compgen -W "check yes branch rollback --help" -- "${cur}"))
            return 0
            ;;
        --config|--data|--cache|--log|--backup)
            COMPREPLY=($(compgen -d -- "${cur}"))
            return 0
            ;;
        --pid)
            COMPREPLY=($(compgen -f -- "${cur}"))
            return 0
            ;;
        *)
            ;;
    esac

    COMPREPLY=($(compgen -W "${opts}" -- "${cur}"))
    return 0
}

complete -F _%s_completions %s
`, binaryName, binaryName, binaryName, binaryName, binaryName)
	output = strings.ReplaceAll(output, "__SUPPORTED_LANGUAGES__", cliLanguageCodes(" ", ""))
	fmt.Print(output)
}

func printZshCompletions(binaryName string, languages ...string) {
	language := cliHelpLanguage(languages)
	output := fmt.Sprintf(`#compdef %s
# Zsh completions for %s
# Generated by %s --shell completions zsh

__%s() {
    local -a opts
    opts=(
        '--help[__ZSH_DESC_HELP__]'
        '-h[__ZSH_DESC_HELP__]'
        '--version[__ZSH_DESC_VERSION__]'
        '-v[__ZSH_DESC_VERSION__]'
        '--status[__ZSH_DESC_STATUS__]'
        '--shell[__ZSH_DESC_SHELL__]:command:(completions init --help)'
        '--mode[__ZSH_DESC_MODE__]:mode:(production development debug)'
        '--config[__ZSH_DESC_CONFIG__]:directory:_directories'
        '--data[__ZSH_DESC_DATA__]:directory:_directories'
        '--cache[__ZSH_DESC_CACHE__]:directory:_directories'
        '--log[__ZSH_DESC_LOG__]:directory:_directories'
        '--backup[__ZSH_DESC_BACKUP__]:directory:_directories'
        '--pid[__ZSH_DESC_PID__]:file:_files'
        '--address[__ZSH_DESC_ADDRESS__]:address:'
        '--port[__ZSH_DESC_PORT__]:port:'
        '--daemon[__ZSH_DESC_DAEMON__]'
        '--debug[__ZSH_DESC_DEBUG__]'
		'--lang[__ZSH_DESC_LANG__]:language:(__SUPPORTED_LANGUAGES__)'
        '--service[__ZSH_DESC_SERVICE__]:command:(start stop restart reload --install --uninstall --disable --help)'
        '--maintenance[__ZSH_DESC_MAINTENANCE__]:command:(backup restore mode setup pgp security secret email token data compliance --help)'
        '--update[__ZSH_DESC_UPDATE__]:command:(check yes branch rollback --help)'
    )
    _arguments -s $opts
}

compdef __%s %s
`, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName)
	output = strings.ReplaceAll(output, "__SUPPORTED_LANGUAGES__", cliLanguageCodes(" ", ""))
	for flag, description := range fishCompletionDescriptions(language) {
		output = strings.ReplaceAll(output, "__ZSH_DESC_"+strings.ToUpper(flag)+"__", zshCompletionDescription(description))
	}
	fmt.Print(output)
}

func zshCompletionDescription(value string) string {
	return strings.NewReplacer("\\", "\\\\", "[", "\\[", "]", "\\]", ":", "\\:").Replace(value)
}

func printFishCompletions(binaryName string, languages ...string) {
	language := cliHelpLanguage(languages)
	output := fmt.Sprintf(`# Fish completions for %s
# Generated by %s --shell completions fish

complete -c %s -f

# Main options
complete -c %s -l help -s h -d '__FISH_DESC_HELP__'
complete -c %s -l version -s v -d '__FISH_DESC_VERSION__'
complete -c %s -l status -d '__FISH_DESC_STATUS__'
complete -c %s -l shell -d '__FISH_DESC_SHELL__' -xa 'completions init --help'
complete -c %s -l mode -d '__FISH_DESC_MODE__' -xa 'production development debug'
complete -c %s -l config -d '__FISH_DESC_CONFIG__' -xa '(__fish_complete_directories)'
complete -c %s -l data -d '__FISH_DESC_DATA__' -xa '(__fish_complete_directories)'
complete -c %s -l cache -d '__FISH_DESC_CACHE__' -xa '(__fish_complete_directories)'
complete -c %s -l log -d '__FISH_DESC_LOG__' -xa '(__fish_complete_directories)'
complete -c %s -l backup -d '__FISH_DESC_BACKUP__' -xa '(__fish_complete_directories)'
complete -c %s -l pid -d 'PID file' -r
complete -c %s -l address -d '__FISH_DESC_ADDRESS__'
complete -c %s -l port -d '__FISH_DESC_PORT__'
complete -c %s -l daemon -d '__FISH_DESC_DAEMON__'
complete -c %s -l debug -d '__FISH_DESC_DEBUG__'
complete -c %s -l lang -d '__FISH_DESC_LANG__' -xa '__SUPPORTED_LANGUAGES__'
complete -c %s -l service -d '__FISH_DESC_SERVICE__' -xa 'start stop restart reload --install --uninstall --disable --help'
complete -c %s -l maintenance -d '__FISH_DESC_MAINTENANCE__' -xa 'backup restore mode setup pgp security secret email token data compliance --help'
complete -c %s -l update -d '__FISH_DESC_UPDATE__' -xa 'check yes branch rollback --help'
`, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName)
	output = strings.ReplaceAll(output, "__SUPPORTED_LANGUAGES__", cliLanguageCodes(" ", ""))
	for flag, description := range fishCompletionDescriptions(language) {
		output = strings.ReplaceAll(output, "__FISH_DESC_"+strings.ToUpper(flag)+"__", fishSingleQuote(description))
	}
	fmt.Print(output)
}

func fishCompletionDescriptions(language string) map[string]string {
	flags := []string{"help", "version", "status", "shell", "mode", "config", "data", "cache", "log", "backup", "pid", "address", "port", "daemon", "debug", "lang", "service", "maintenance", "update"}
	descriptionPattern := regexp.MustCompile(`\s{2,}(\S.*)$`)
	help := i18n.TranslateFormat(language, "cli.server_help", map[string]string{"binary": "casman", "version": Version})
	descriptions := make(map[string]string, len(flags))
	for _, line := range strings.Split(help, "\n") {
		trimmed := strings.TrimSpace(line)
		for _, flag := range flags {
			position := strings.Index(trimmed, "--"+flag)
			if position < 0 {
				continue
			}
			match := descriptionPattern.FindStringSubmatch(trimmed[position+len("--"+flag):])
			if len(match) == 2 {
				descriptions[flag] = match[1]
			}
		}
	}
	fallback := i18n.Translate(language, "cli.shell_errors.fish_option_description")
	for _, flag := range flags {
		if descriptions[flag] == "" {
			descriptions[flag] = fallback
		}
	}
	return descriptions
}

func fishSingleQuote(value string) string {
	return strings.NewReplacer("\\", "\\\\", "'", "\\'").Replace(value)
}

func printPowershellCompletions(binaryName string, languages ...string) {
	language := cliHelpLanguage(languages)
	output := fmt.Sprintf(`# PowerShell completions for %s
# Generated by %s --shell completions powershell

Register-ArgumentCompleter -Native -CommandName %s -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    if ($commandAst.CommandElements.Count -ge 2 -and $commandAst.CommandElements[-2].Extent.Text -eq '--mode') {
        'production', 'development', 'debug' | Where-Object { $_ -like "$wordToComplete*" }
        return
    }
    if ($commandAst.CommandElements.Count -ge 2 -and $commandAst.CommandElements[-2].Extent.Text -eq '--lang') {
        __SUPPORTED_LANGUAGES_QUOTED__ | Where-Object { $_ -like "$wordToComplete*" }
        return
    }

    $commands = @(
        @{Name='--help'; Description='__PWSH_DESC_HELP__'}
        @{Name='-h'; Description='__PWSH_DESC_HELP__'}
        @{Name='--version'; Description='__PWSH_DESC_VERSION__'}
        @{Name='-v'; Description='__PWSH_DESC_VERSION__'}
        @{Name='--status'; Description='__PWSH_DESC_STATUS__'}
        @{Name='--shell'; Description='__PWSH_DESC_SHELL__'}
        @{Name='--mode'; Description='__PWSH_DESC_MODE__'}
        @{Name='--config'; Description='__PWSH_DESC_CONFIG__'}
        @{Name='--data'; Description='__PWSH_DESC_DATA__'}
        @{Name='--cache'; Description='__PWSH_DESC_CACHE__'}
        @{Name='--log'; Description='__PWSH_DESC_LOG__'}
        @{Name='--backup'; Description='__PWSH_DESC_BACKUP__'}
        @{Name='--pid'; Description='__PWSH_DESC_PID__'}
        @{Name='--address'; Description='__PWSH_DESC_ADDRESS__'}
        @{Name='--port'; Description='__PWSH_DESC_PORT__'}
        @{Name='--daemon'; Description='__PWSH_DESC_DAEMON__'}
        @{Name='--debug'; Description='__PWSH_DESC_DEBUG__'}
        @{Name='--lang'; Description='__PWSH_DESC_LANG__'}
        @{Name='--service'; Description='__PWSH_DESC_SERVICE__'}
        @{Name='--maintenance'; Description='__PWSH_DESC_MAINTENANCE__'}
        @{Name='--update'; Description='__PWSH_DESC_UPDATE__'}
    )

    $commands | Where-Object { $_.Name -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Description)
    }
}
`, binaryName, binaryName, binaryName)
	output = strings.ReplaceAll(output, "__SUPPORTED_LANGUAGES_QUOTED__", cliLanguageCodes(", ", "'"))
	for flag, description := range fishCompletionDescriptions(language) {
		output = strings.ReplaceAll(output, "__PWSH_DESC_"+strings.ToUpper(flag)+"__", powershellSingleQuote(description))
	}
	fmt.Print(output)
}

func powershellSingleQuote(value string) string {
	return strings.ReplaceAll(value, "'", "''")
}

func cliLanguageCodes(separator, quote string) string {
	languages := i18n.Languages()
	codes := make([]string, 0, len(languages))
	for _, locale := range languages {
		codes = append(codes, quote+locale.Code+quote)
	}
	return strings.Join(codes, separator)
}

func printShellInit(shellType, binaryName string, languages ...string) error {
	language := cliHelpLanguage(languages)
	// Auto-detect shell if not specified
	if shellType == "" {
		shellPath := os.Getenv("SHELL")
		if shellPath != "" {
			shellType = filepath.Base(shellPath)
		} else {
			shellType = "bash"
		}
	}

	switch shellType {
	case "bash":
		fmt.Printf("source <(%s --shell completions bash)\n", binaryName)
	case "zsh":
		fmt.Printf("source <(%s --shell completions zsh)\n", binaryName)
	case "fish":
		fmt.Printf("%s --shell completions fish | source\n", binaryName)
	case "powershell", "pwsh":
		fmt.Printf("Invoke-Expression (& %s --shell completions powershell)\n", binaryName)
	case "sh", "dash", "ksh":
		fmt.Printf("# %s: %s has no programmable completion, nothing to load\n", binaryName, shellType)
	default:
		return errors.New(i18n.TranslateFormat(language, "cli.shell_errors.unsupported_shell", map[string]string{"shell": shellType}))
	}
	return nil
}

func printShellHelp(binaryName string, languages ...string) {
	language := "en"
	if len(languages) > 0 {
		language = i18n.NormalizeLanguage(languages[0])
	}
	fmt.Print(i18n.TranslateFormat(language, "cli.shell_help", map[string]string{"binary": binaryName}))
}

func printServiceHelp(binaryName string, languages ...string) {
	fmt.Print(i18n.TranslateFormat(cliHelpLanguage(languages), "cli.service_help", map[string]string{"binary": binaryName}))
}

func handleService(cfg *CLIConfig, language string) int {
	svc := service.New(ProjectName, ProjectOrg)

	switch cfg.ServiceCmd {
	case "start":
		if err := svc.Start(); err != nil {
			fmt.Fprintln(os.Stderr, serviceRuntimeText(language, "start_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		fmt.Println(serviceRuntimeText(language, "start_success", nil))

	case "stop":
		if err := svc.Stop(); err != nil {
			fmt.Fprintln(os.Stderr, serviceRuntimeText(language, "stop_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		fmt.Println(serviceRuntimeText(language, "stop_success", nil))

	case "restart":
		if err := svc.Restart(); err != nil {
			fmt.Fprintln(os.Stderr, serviceRuntimeText(language, "restart_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		fmt.Println(serviceRuntimeText(language, "restart_success", nil))

	case "reload":
		if err := svc.Reload(); err != nil {
			fmt.Fprintln(os.Stderr, serviceRuntimeText(language, "reload_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		fmt.Println(serviceRuntimeText(language, "reload_success", nil))

	case "status":
		status, err := svc.Status()
		if err != nil {
			fmt.Println(serviceRuntimeText(language, "status", map[string]string{"status": status}))
		} else {
			fmt.Println(serviceRuntimeText(language, "status", map[string]string{"status": status}))
		}

	case "--install":
		if err := svc.Install(); err != nil {
			if errors.Is(err, service.ErrNoUserService) {
				fmt.Println(serviceRuntimeText(language, "no_user_service", map[string]string{"project_name": ProjectName}))
				return 0
			}
			fmt.Fprintln(os.Stderr, serviceRuntimeText(language, "install_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		if err := svc.Start(); err != nil {
			fmt.Fprintln(os.Stderr, serviceRuntimeText(language, "installed_start_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		fmt.Println(serviceRuntimeText(language, "install_success", nil))

	case "--disable":
		if err := svc.Disable(); err != nil {
			fmt.Fprintln(os.Stderr, serviceRuntimeText(language, "disable_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		fmt.Println(serviceRuntimeText(language, "disable_success", nil))

	case "--uninstall":
		if !confirmServiceUninstall(os.Stdin, os.Stderr, language) {
			fmt.Fprintln(os.Stderr, serviceRuntimeText(language, "uninstall_cancelled", nil))
			return 0
		}
		if err := svc.Uninstall(); err != nil {
			fmt.Fprintln(os.Stderr, serviceRuntimeText(language, "uninstall_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		binaryPath, err := os.Executable()
		if err != nil {
			fmt.Fprintln(os.Stderr, serviceRuntimeText(language, "uninstall_path_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		fmt.Println(serviceRuntimeText(language, "uninstall_success", map[string]string{"binary_path": binaryPath}))

	default:
		fmt.Fprintln(os.Stderr, serviceRuntimeText(language, "unknown_command", map[string]string{"command": cfg.ServiceCmd}))
		fmt.Fprintln(os.Stderr, serviceRuntimeText(language, "help_hint", nil))
		return 1
	}

	return 0
}

func confirmServiceUninstall(input io.Reader, output io.Writer, language string) bool {
	_, _ = fmt.Fprint(output, serviceRuntimeText(language, "uninstall_prompt", nil))
	answer, err := bufio.NewReader(input).ReadString('\n')
	if err != nil && err != io.EOF {
		return false
	}
	yes := map[string]string{"es": "s", "fr": "o", "de": "j", "it": "s"}[i18n.NormalizeLanguage(language)]
	if yes == "" {
		yes = "y"
	}
	return strings.EqualFold(strings.TrimSpace(answer), yes)
}

func serviceRuntimeText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.service_runtime."+key, values)
}

func backupMaintenanceText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.backup_maintenance."+key, values)
}

func restoreMaintenanceText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.restore_maintenance."+key, values)
}

type restoreServiceManager interface {
	IsRunning() bool
	SuggestedStartCommand() (string, bool)
}

func restoreServiceIsStopped(manager restoreServiceManager, stderr io.Writer, language string) bool {
	if manager.IsRunning() {
		_, _ = fmt.Fprintln(stderr, restoreMaintenanceText(language, "service_must_be_stopped", nil))
		return false
	}
	return true
}

func printRestoreServiceStartAdvice(manager restoreServiceManager, stdout io.Writer, language string) {
	if command, detected := manager.SuggestedStartCommand(); detected {
		_, _ = fmt.Fprintln(stdout, restoreMaintenanceText(language, "start_service", map[string]string{"command": command}))
		return
	}
	_, _ = fmt.Fprintln(stdout, restoreMaintenanceText(language, "no_service_manager", nil))
}

func setupMaintenanceText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.setup_maintenance."+key, values)
}

func printMaintenanceHelp(binaryName string, languages ...string) {
	fmt.Print(i18n.TranslateFormat(cliHelpLanguage(languages), "cli.maintenance_help", map[string]string{"binary": binaryName}))
}

func cliHelpLanguage(languages []string) string {
	if len(languages) == 0 {
		return "en"
	}
	return i18n.NormalizeLanguage(languages[0])
}

func handleMaintenance(cfg *CLIConfig) int {
	if cfg.MaintenanceCmd == "setup" {
		return handleMaintenanceSetup(cfg)
	}
	if cfg.MaintenanceCmd == "update" {
		cfg.UpdateCmd = "yes"
		if len(cfg.MaintenanceArgs) > 0 {
			cfg.UpdateCmd = cfg.MaintenanceArgs[0]
		}
		if len(cfg.MaintenanceArgs) > 1 {
			cfg.UpdateArg = cfg.MaintenanceArgs[1]
		}
		if len(cfg.MaintenanceArgs) > 2 {
			fmt.Fprintln(os.Stderr, updateMaintenanceText(maintenanceLanguage(cfg, nil), "usage", nil))
			return 2
		}
		return handleUpdate(cfg)
	}
	// Load application config
	var appCfg *config.Config
	loadedCfg, loadErr := config.Load(cfg.ConfigDir, cfg.DataDir)
	if loadErr == nil {
		appCfg = loadedCfg
	} else if cfg.MaintenanceCmd == "pgp" || cfg.MaintenanceCmd == "security" || cfg.MaintenanceCmd == "secret" || cfg.MaintenanceCmd == "email" || cfg.MaintenanceCmd == "token" || cfg.MaintenanceCmd == "data" || cfg.MaintenanceCmd == "compliance" || cfg.MaintenanceCmd == "tor" {
		fmt.Fprintln(os.Stderr, startupText(maintenanceLanguage(cfg, nil), "maintenance_config_load_failed", map[string]string{"error": loadErr.Error()}))
		return 1
	}
	if appCfg == nil {
		// Use minimal defaults
		appCfg = &config.Config{}
	}

	switch cfg.MaintenanceCmd {
	case "backup":
		return handleMaintenanceBackup(cfg, appCfg)
	case "restore":
		return handleMaintenanceRestore(cfg, appCfg)
	case "mode":
		return handleMaintenanceMode(cfg, appCfg)
	case "pgp":
		return handleMaintenancePGP(cfg, appCfg)
	case "security":
		return handleMaintenanceSecurity(cfg, appCfg)
	case "secret":
		return handleMaintenanceSecret(cfg, appCfg)
	case "email":
		return handleMaintenanceEmail(cfg, appCfg)
	case "token":
		return handleMaintenanceToken(cfg, appCfg)
	case "data":
		return handleMaintenanceData(cfg, appCfg)
	case "compliance":
		return handleMaintenanceCompliance(cfg, appCfg)
	case "tor":
		return handleMaintenanceTor(cfg, appCfg)
	case "scheduler":
		return handleMaintenanceScheduler(cfg, appCfg)
	default:
		fmt.Fprintln(os.Stderr, startupText(maintenanceLanguage(cfg, appCfg), "maintenance_unknown_command", map[string]string{"command": cfg.MaintenanceCmd}))
		return 1
	}
}

func handleMaintenanceSecret(cfg *CLIConfig, appCfg *config.Config) int {
	language := maintenanceLanguage(cfg, appCfg)
	if len(cfg.MaintenanceArgs) != 2 || cfg.MaintenanceArgs[0] != "rotate" {
		fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "usage", nil))
		return 2
	}
	name := cfg.MaintenanceArgs[1]
	if name != "installation_secret" && name != "encryption_key" {
		fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "unsupported_secret", map[string]string{"name": name}))
		return 2
	}
	authorized, err := authorizeMaintenancePGP(appCfg.Paths.ConfigDir, language)
	if err != nil || !authorized {
		fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "authorization_failed", nil))
		return 1
	}
	phrase := "ROTATE INSTALLATION SECRET"
	if name == "encryption_key" {
		phrase = "ROTATE ENCRYPTION KEY"
	}
	if !confirmMaintenanceOperation(phrase, isRootOperator(), appCfg.Paths.ConfigDir, language) {
		return 1
	}
	if name == "installation_secret" {
		release, lockErr := securityreport.AcquirePGPOperationLock(appCfg.Paths.ConfigDir)
		if lockErr != nil {
			fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "lock_failed", map[string]string{"error": lockErr.Error()}))
			return 1
		}
		defer func() { _ = release() }()
	}
	securityStore, _, err := openPGPStore(appCfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "storage_unavailable", map[string]string{"error": err.Error()}))
		return 1
	}
	defer func() { _ = securityStore.Close() }()
	now := time.Now().UTC()
	if name == "installation_secret" {
		oldSecret, _, _, err := securityStore.InstallationSecretState(now)
		if err != nil {
			fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "installation_secret_unavailable", map[string]string{"error": err.Error()}))
			return 1
		}
		privatePath := filepath.Join(appCfg.Paths.ConfigDir, "security", "pgp.priv.asc.enc")
		ciphertext, err := os.ReadFile(privatePath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "read_private_key", map[string]string{"error": err.Error()}))
			return 1
		}
		if len(ciphertext) > 0 {
			plain, decryptErr := securityreport.DecryptPrivateKey(oldSecret, ciphertext)
			if decryptErr != nil {
				fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "decrypt_private_key", map[string]string{"error": decryptErr.Error()}))
				return 1
			}
			nextSecret := make([]byte, 32)
			if _, err := rand.Read(nextSecret); err != nil {
				fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "generate_installation_secret", map[string]string{"error": err.Error()}))
				return 1
			}
			staged, err := securityreport.EncryptPrivateKey(nextSecret, plain)
			if err != nil {
				fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "encrypt_private_key", map[string]string{"error": err.Error()}))
				return 1
			}
			stagePath := privatePath + ".rotation.new"
			if err := writeSensitiveExport(stagePath, staged); err != nil {
				fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "stage_private_key", map[string]string{"error": err.Error()}))
				return 1
			}
			if err := securityStore.RotateInstallationSecret(nextSecret, now); err != nil {
				_ = os.Remove(stagePath)
				fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "rotate_installation_secret", map[string]string{"error": err.Error()}))
				return 1
			}
			if err := os.Rename(stagePath, privatePath); err != nil {
				fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "private_key_recovery_pending", map[string]string{"error": err.Error()}))
				return 1
			}
		} else {
			nextSecret := make([]byte, 32)
			if _, err := rand.Read(nextSecret); err != nil {
				fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "generate_installation_secret", map[string]string{"error": err.Error()}))
				return 1
			}
			if err := securityStore.RotateInstallationSecret(nextSecret, now); err != nil {
				fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "rotate_installation_secret", map[string]string{"error": err.Error()}))
				return 1
			}
		}
	} else {
		oldKey, err := secret.ReadEncryptionKey(appCfg.Paths.ConfigDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "encryption_key_unavailable", map[string]string{"error": err.Error()}))
			return 1
		}
		oldVault, err := secret.NewVault(oldKey)
		if err != nil {
			fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "encryption_vault_unavailable", map[string]string{"error": err.Error()}))
			return 1
		}
		newKey, err := secret.StageEncryptionKey(appCfg.Paths.ConfigDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "stage_encryption_key", map[string]string{"error": err.Error()}))
			return 1
		}
		newVault, err := secret.NewVault(newKey)
		if err != nil {
			fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "create_encryption_vault", map[string]string{"error": err.Error()}))
			return 1
		}
		if err := securityStore.StorePreviousEncryptionKey(newVault, oldKey, now); err != nil {
			_ = os.Remove(filepath.Join(appCfg.Paths.ConfigDir, "secrets.yml.new"))
			fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "store_previous_encryption_key", map[string]string{"error": err.Error()}))
			return 1
		}
		if err := secret.ActivateStagedEncryptionKey(appCfg.Paths.ConfigDir); err != nil {
			fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "encryption_recovery_pending", map[string]string{"error": err.Error()}))
			return 1
		}
		rotating := newVault.WithPrevious(oldVault)
		if err := securityStore.ReencryptEncryptionData(oldVault, rotating); err != nil {
			fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "encryption_rotation_incomplete", map[string]string{"error": err.Error()}))
			return 1
		}
	}
	event := "security.installation_secret_rotated"
	if name == "encryption_key" {
		event = "security.encryption_key_rotated"
	}
	if err := appendPGPAudit(appCfg, event, phrase); err != nil {
		fmt.Fprintln(os.Stderr, secretMaintenanceText(language, "audit_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	if _, err := fmt.Fprintln(os.Stdout, secretMaintenanceText(language, "rotated", map[string]string{"name": name})); err != nil {
		return 1
	}
	return 0
}

func secretMaintenanceText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.secret_maintenance."+key, values)
}

func handleMaintenancePGP(cfg *CLIConfig, appCfg *config.Config) int {
	return handleMaintenancePGPWithAuthorization(cfg, appCfg, authorizeMaintenancePGP)
}

func handleMaintenancePGPWithAuthorization(cfg *CLIConfig, appCfg *config.Config, authorize func(string, string) (bool, error)) int {
	return handleMaintenancePGPWithCallbacks(cfg, appCfg, authorize, confirmMaintenanceOperation, securityreport.PublishKey)
}

func handleMaintenancePGPWithCallbacks(cfg *CLIConfig, appCfg *config.Config, authorize func(string, string) (bool, error), confirm func(string, bool, string, string) bool, publish func(string, []string, []byte, string, time.Time) error) int {
	language := maintenanceLanguage(cfg, appCfg)
	if len(cfg.MaintenanceArgs) == 0 {
		fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "usage", nil))
		return 1
	}
	authorized, err := authorize(appCfg.Paths.ConfigDir, language)
	if err != nil || !authorized {
		if err == nil {
			err = fmt.Errorf("operator token is invalid")
		}
		fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "authorization_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	root := isRootOperator()
	action := cfg.MaintenanceArgs[0]
	if action == "generate" || action == "import" || action == "delete" || action == "rotate" {
		release, lockErr := securityreport.AcquirePGPOperationLock(appCfg.Paths.ConfigDir)
		if lockErr != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "lock_failed", map[string]string{"error": lockErr.Error()}))
			return 1
		}
		defer func() { _ = release() }()
	}
	securityDir := filepath.Join(appCfg.Paths.ConfigDir, "security")
	publicPath := filepath.Join(securityDir, "pgp.pub.asc")
	privatePath := filepath.Join(securityDir, "pgp.priv.asc.enc")
	switch action {
	case "export":
		if len(cfg.MaintenanceArgs) < 2 {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "export_usage", nil))
			return 1
		}
		if cfg.MaintenanceArgs[1] == "public" {
			return exportPGPPublic(publicPath, cfg.MaintenanceArgs[2:], language)
		}
		if cfg.MaintenanceArgs[1] == "private" && len(cfg.MaintenanceArgs) >= 3 {
			return exportPGPPrivate(appCfg, privatePath, cfg.MaintenanceArgs[2], root, language)
		}
		fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "export_action_usage", nil))
		return 1
	case "generate":
		if _, err := os.Stat(publicPath); err == nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "key_exists", nil))
			return 1
		}
		if _, err := os.Stat(privatePath); err == nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "key_exists", nil))
			return 1
		}
		store, installationSecret, err := openPGPStore(appCfg)
		if err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "storage_unavailable", map[string]string{"error": err.Error()}))
			return 1
		}
		defer func() { _ = store.Close() }()
		name := strings.TrimSpace(appCfg.Server.Branding.Title)
		if name == "" {
			name = ProjectName
		}
		email := appCfg.Server.Contact.Security.Email
		if email == "" {
			email = appCfg.Server.Contact.Admin.Email
		}
		if email == "" {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "email_required", nil))
			return 1
		}
		public, fingerprint, err := securityreport.GenerateKeypair(appCfg.Paths.ConfigDir, name+" Security", email, installationSecret)
		if err != nil {
			err = rollbackPGPKeypairFiles(publicPath, privatePath, err)
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "generation_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		keyFingerprint, createdAt, expiresAt, err := securityreport.PublicKeyMetadata(public)
		if err != nil || keyFingerprint != fingerprint {
			cause := errors.New("generated OpenPGP key metadata is invalid")
			if err != nil {
				cause = fmt.Errorf("read generated OpenPGP key metadata: %w", err)
			}
			cause = rollbackPGPKeypairFiles(publicPath, privatePath, cause)
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "metadata_save_failed", map[string]string{"error": cause.Error()}))
			return 1
		}
		if err := persistPGPMetadataOrRollback(store, publicPath, privatePath, fingerprint, createdAt, expiresAt); err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "metadata_save_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		if len(appCfg.Web.Security.Keyservers) > 0 {
			publishErr := securityreport.PublishKey(appCfg.Paths.ConfigDir, appCfg.Web.Security.Keyservers, []byte(public), fingerprint, time.Now().UTC())
			if err := syncPGPKeyserverMetadata(store, appCfg.Paths.ConfigDir, fingerprint); err != nil {
				log.Printf("could not persist PGP keyserver metadata: %v", err)
			}
			if publishErr != nil {
				log.Print(pgpMaintenanceText(language, "publish_deferred", map[string]string{"error": publishErr.Error()}))
			}
		}
		fmt.Print(pgpMaintenanceText(language, "generated", map[string]string{"fingerprint": fingerprint, "public_key": public}))
		return 0
	case "import":
		if len(cfg.MaintenanceArgs) < 2 {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "import_usage", nil))
			return 1
		}
		if !confirm("IMPORT PGP KEY", root, appCfg.Paths.ConfigDir, language) {
			return 1
		}
		armored, err := os.ReadFile(cfg.MaintenanceArgs[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "private_key_read_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		providedIdentities, err := securityreport.PrivateKeyIdentities(string(armored))
		if err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "private_key_import_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		expectedEmail := appCfg.Server.Contact.Security.Email
		if expectedEmail == "" {
			expectedEmail = appCfg.Server.Contact.Admin.Email
		}
		if !confirmPGPImportIdentity(providedIdentities, expectedEmail, root, appCfg.Paths.ConfigDir, language, confirm) {
			return 1
		}
		store, installationSecret, err := openPGPStore(appCfg)
		if err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "storage_unavailable", map[string]string{"error": err.Error()}))
			return 1
		}
		defer func() { _ = store.Close() }()
		activeCipher, activeErr := os.ReadFile(privatePath)
		var fingerprint string
		var identity string
		if activeErr == nil {
			oldPrivate, decryptErr := securityreport.DecryptPrivateKey(installationSecret, activeCipher)
			if decryptErr != nil {
				fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "decrypt_active_key_failed", map[string]string{"error": decryptErr.Error()}))
				return 1
			}
			newPublic, importedIdentity, newFingerprint, stageErr := securityreport.StageImportedPrivateKey(appCfg.Paths.ConfigDir, string(armored), installationSecret)
			if stageErr != nil {
				fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "stage_import_failed", map[string]string{"error": stageErr.Error()}))
				return 1
			}
			oldPublic, readPublicErr := os.ReadFile(publicPath)
			if readPublicErr != nil {
				fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "active_public_key_read_failed", map[string]string{"error": readPublicErr.Error()}))
				return 1
			}
			oldFingerprint, fingerprintErr := securityreport.PublicKeyFingerprint(string(oldPublic))
			if fingerprintErr != nil {
				fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "active_public_key_invalid", map[string]string{"error": fingerprintErr.Error()}))
				return 1
			}
			if oldFingerprint == newFingerprint {
				_ = os.Remove(filepath.Join(securityDir, "pgp.pub.asc.new"))
				_ = os.Remove(filepath.Join(securityDir, "pgp.priv.asc.enc.new"))
				sameKey, compareErr := securityreport.SamePublicKey(string(oldPublic), newPublic)
				if compareErr != nil {
					fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "key_compare_failed", map[string]string{"error": compareErr.Error()}))
					return 1
				}
				if !sameKey {
					if err := appendPGPAudit(appCfg, "security.pgp_key_import_rejected", "same primary fingerprint with changed public subkeys"); err != nil {
						fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "rejected_import_audit_failed", map[string]string{"error": err.Error()}))
					}
					fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "same_fingerprint_mismatch", nil))
					return 1
				}
				if err := appendPGPAudit(appCfg, "security.pgp_key_imported", "same-key import; active key and reports unchanged"); err != nil {
					fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "same_key_audit_failed", map[string]string{"error": err.Error()}))
					return 1
				}
				_, _ = fmt.Fprintln(os.Stdout, pgpMaintenanceText(language, "same_key_imported", map[string]string{"fingerprint": newFingerprint, "identity": importedIdentity}))
				return 0
			}
			signature, signErr := securityreport.SignRotatedPublicKey(oldPrivate, []byte(newPublic))
			if signErr != nil {
				_ = os.Remove(filepath.Join(securityDir, "pgp.pub.asc.new"))
				_ = os.Remove(filepath.Join(securityDir, "pgp.priv.asc.enc.new"))
				fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "import_sign_failed", map[string]string{"error": signErr.Error()}))
				return 1
			}
			if stageErr := securityreport.StageKeySignature(appCfg.Paths.ConfigDir, signature); stageErr != nil {
				_ = os.Remove(filepath.Join(securityDir, "pgp.pub.asc.new"))
				_ = os.Remove(filepath.Join(securityDir, "pgp.priv.asc.enc.new"))
				fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "import_signature_stage_failed", map[string]string{"error": stageErr.Error()}))
				return 1
			}
			if err := rotatePGPKeyWithMetadata(store, oldPrivate, []byte(newPublic), newFingerprint, time.Now().UTC()); err != nil {
				_ = os.Remove(filepath.Join(securityDir, "pgp.pub.asc.new"))
				_ = os.Remove(filepath.Join(securityDir, "pgp.priv.asc.enc.new"))
				_ = os.Remove(filepath.Join(securityDir, "pgp.pub.asc.sig.new"))
				fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "import_rotation_rolled_back", map[string]string{"error": err.Error()}))
				return 1
			}
			if err := securityreport.RecoverPGPRotation(appCfg.Paths.ConfigDir, store); err != nil {
				fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "import_recovery_required", map[string]string{"error": err.Error()}))
				return 1
			}
			identity = importedIdentity
			fingerprint = newFingerprint
		} else if errors.Is(activeErr, os.ErrNotExist) {
			if _, err := os.Lstat(publicPath); err == nil {
				fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "active_public_key_invalid", map[string]string{"error": "public key exists without its private key; remove or restore the incomplete keypair before importing"}))
				return 1
			} else if !errors.Is(err, os.ErrNotExist) {
				fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "active_public_key_read_failed", map[string]string{"error": err.Error()}))
				return 1
			}
			_, identity, fingerprint, err = securityreport.ImportPrivateKey(appCfg.Paths.ConfigDir, string(armored), installationSecret)
			if err != nil {
				err = rollbackPGPKeypairFiles(publicPath, privatePath, err)
				fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "private_key_import_failed", map[string]string{"error": err.Error()}))
				return 1
			}
			public, readErr := os.ReadFile(publicPath)
			if readErr != nil {
				readErr = rollbackPGPKeypairFiles(publicPath, privatePath, readErr)
				fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "active_public_key_read_failed", map[string]string{"error": readErr.Error()}))
				return 1
			}
			keyFingerprint, createdAt, expiresAt, metadataErr := securityreport.PublicKeyMetadata(string(public))
			if metadataErr != nil || keyFingerprint != fingerprint {
				cause := errors.New("imported OpenPGP key metadata is invalid")
				if metadataErr != nil {
					cause = fmt.Errorf("read imported OpenPGP key metadata: %w", metadataErr)
				}
				cause = rollbackPGPKeypairFiles(publicPath, privatePath, cause)
				fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "import_metadata_failed", map[string]string{"error": cause.Error()}))
				return 1
			}
			if err := persistPGPMetadataOrRollback(store, publicPath, privatePath, fingerprint, createdAt, expiresAt); err != nil {
				fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "import_metadata_failed", map[string]string{"error": err.Error()}))
				return 1
			}
		} else {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "active_private_key_read_failed", map[string]string{"error": activeErr.Error()}))
			return 1
		}
		if err := appendPGPAudit(appCfg, "security.pgp_key_imported", "IMPORT PGP KEY"); err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "import_audit_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		_, _ = fmt.Fprintln(os.Stdout, pgpMaintenanceText(language, "imported", map[string]string{"fingerprint": fingerprint, "identity": identity}))
		return 0
	case "delete":
		fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "delete_warning", nil))
		if !confirm("DELETE PGP KEY", root, appCfg.Paths.ConfigDir, language) {
			return 1
		}
		store, _, err := openPGPStore(appCfg)
		if err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "storage_unavailable", map[string]string{"error": err.Error()}))
			return 1
		}
		defer func() { _ = store.Close() }()
		fingerprint, err := store.PGPFingerprint()
		if err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "metadata_save_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		if fingerprint != "" {
			if err := store.RevokePGPKey(fingerprint); err != nil {
				fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "metadata_save_failed", map[string]string{"error": err.Error()}))
				return 1
			}
		}
		for _, path := range []string{publicPath, publicPath + ".sig", publicPath + ".new", publicPath + ".sig.new"} {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "delete_public_failed", map[string]string{"error": err.Error()}))
				return 1
			}
		}
		for _, path := range []string{privatePath, privatePath + ".new", filepath.Join(securityDir, "pgp.priv.old.asc.enc"), filepath.Join(securityDir, "pgp.priv.asc.enc.rotation.new")} {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "delete_private_failed", map[string]string{"error": err.Error()}))
				return 1
			}
		}
		if err := appendPGPAudit(appCfg, "security.pgp_key_deleted", "DELETE PGP KEY"); err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "delete_audit_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		return 0
	case "publish":
		public, err := os.ReadFile(publicPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "public_key_read_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		entity, err := securityreport.ParsePublicKey(string(public))
		if err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "public_key_invalid", map[string]string{"error": err.Error()}))
			return 1
		}
		fingerprint := strings.ToUpper(fmt.Sprintf("%X", entity.PrimaryKey.Fingerprint))
		store, _, err := openPGPStore(appCfg)
		if err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "storage_unavailable", map[string]string{"error": err.Error()}))
			return 1
		}
		defer func() { _ = store.Close() }()
		publishErr := publish(appCfg.Paths.ConfigDir, appCfg.Web.Security.Keyservers, public, fingerprint, time.Now().UTC())
		if err := syncPGPKeyserverMetadata(store, appCfg.Paths.ConfigDir, fingerprint); err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "metadata_save_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		if publishErr != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "publish_failed", map[string]string{"error": publishErr.Error()}))
			return 1
		}
		return 0
	case "rotate":
		if !confirm("ROTATE PGP KEY", root, appCfg.Paths.ConfigDir, language) {
			return 1
		}
		store, installationSecret, err := openPGPStore(appCfg)
		if err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "storage_unavailable", map[string]string{"error": err.Error()}))
			return 1
		}
		defer func() { _ = store.Close() }()
		oldCiphertext, err := os.ReadFile(privatePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "rotate_private_key_read_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		oldPrivate, err := securityreport.DecryptPrivateKey(installationSecret, oldCiphertext)
		if err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "rotate_private_key_decrypt_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		name := strings.TrimSpace(appCfg.Server.Branding.Title)
		if name == "" {
			name = ProjectName
		}
		email := appCfg.Server.Contact.Security.Email
		if email == "" {
			email = appCfg.Server.Contact.Admin.Email
		}
		if email == "" {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "rotate_email_required", nil))
			return 1
		}
		public, fingerprint, err := securityreport.StageKeypair(appCfg.Paths.ConfigDir, name+" Security", email, installationSecret)
		if err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "rotate_stage_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		signature, err := securityreport.SignRotatedPublicKey(oldPrivate, []byte(public))
		if err != nil {
			_ = os.Remove(filepath.Join(securityDir, "pgp.pub.asc.new"))
			_ = os.Remove(filepath.Join(securityDir, "pgp.priv.asc.enc.new"))
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "rotate_sign_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		if err := securityreport.StageKeySignature(appCfg.Paths.ConfigDir, signature); err != nil {
			_ = os.Remove(filepath.Join(securityDir, "pgp.pub.asc.new"))
			_ = os.Remove(filepath.Join(securityDir, "pgp.priv.asc.enc.new"))
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "rotate_signature_stage_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		if err := rotatePGPKeyWithMetadata(store, oldPrivate, []byte(public), fingerprint, time.Now().UTC()); err != nil {
			_ = os.Remove(filepath.Join(securityDir, "pgp.pub.asc.new"))
			_ = os.Remove(filepath.Join(securityDir, "pgp.priv.asc.enc.new"))
			_ = os.Remove(filepath.Join(securityDir, "pgp.pub.asc.sig.new"))
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "rotate_rolled_back", map[string]string{"error": err.Error()}))
			return 1
		}
		if err := securityreport.RecoverPGPRotation(appCfg.Paths.ConfigDir, store); err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "rotate_recovery_required", map[string]string{"error": err.Error()}))
			return 1
		}
		if len(appCfg.Web.Security.Keyservers) > 0 {
			publishErr := securityreport.PublishKey(appCfg.Paths.ConfigDir, appCfg.Web.Security.Keyservers, []byte(public), fingerprint, time.Now().UTC())
			if err := syncPGPKeyserverMetadata(store, appCfg.Paths.ConfigDir, fingerprint); err != nil {
				log.Printf("could not persist PGP keyserver metadata: %v", err)
			}
			if publishErr != nil {
				log.Print(pgpMaintenanceText(language, "publish_deferred", map[string]string{"error": publishErr.Error()}))
			}
		}
		if err := appendPGPAudit(appCfg, "security.pgp_key_rotated", "ROTATE PGP KEY"); err != nil {
			fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "rotate_audit_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		_, _ = fmt.Fprintln(os.Stdout, pgpMaintenanceText(language, "rotated", map[string]string{"fingerprint": fingerprint}))
		return 0
	default:
		fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "unknown_action", map[string]string{"action": action}))
		return 1
	}
}

func openPGPStore(appCfg *config.Config) (*securityreport.Store, []byte, error) {
	if appCfg == nil {
		return nil, nil, errors.New("application configuration is unavailable")
	}
	databaseConfig := appCfg.Server.Database
	if strings.TrimSpace(databaseConfig.Path) == "" && strings.TrimSpace(databaseConfig.URL) == "" {
		databaseConfig.Path = filepath.Join(appCfg.Paths.DatabaseDir, "server.db")
	}
	database, err := store.NewWithDatabaseConfig(store.DatabaseConfig{
		Driver: databaseConfig.Driver, Path: databaseConfig.Path, URL: databaseConfig.URL, Token: databaseConfig.Token,
		Host: databaseConfig.Host, Port: databaseConfig.Port, Name: databaseConfig.Name,
		Username: databaseConfig.Username, Password: databaseConfig.Password,
		SSLMode: databaseConfig.SSLMode, SSLCA: databaseConfig.SSLCA,
		SSLCert: databaseConfig.SSLCert, SSLKey: databaseConfig.SSLKey, TLSInvalid: databaseConfig.TLSInvalid,
		Pool: store.DatabasePoolConfig{
			MaxOpen: databaseConfig.Pool.MaxOpen, MaxIdle: databaseConfig.Pool.MaxIdle,
			MaxLifetime: databaseConfig.Pool.MaxLifetime, MaxIdleTime: databaseConfig.Pool.MaxIdleTime,
		},
		Cache: store.DatabaseCacheConfig{
			Path: databaseConfig.Cache.Path, SyncInterval: databaseConfig.Cache.SyncInterval,
			MaxAge: databaseConfig.Cache.MaxAge,
		},
		SelfHealingRetryInterval: appCfg.Server.Maintenance.SelfHealing.RetryInterval,
		SelfHealingMaxAttempts:   appCfg.Server.Maintenance.SelfHealing.MaxAttempts,
	}, nil)
	if err != nil {
		return nil, nil, err
	}
	reports, installationSecret, err := securityreport.OpenOwnedDatabase(database)
	if err != nil {
		_ = database.Close()
		return nil, nil, err
	}
	if err := securityreport.AdoptPGPMetadataFromPublicKey(appCfg.Paths.ConfigDir, reports); err != nil {
		_ = reports.Close()
		return nil, nil, err
	}
	return reports, installationSecret, nil
}

func syncPGPKeyserverMetadata(reports *securityreport.Store, configDir, fingerprint string) error {
	if reports == nil {
		return errors.New("security report store is unavailable")
	}
	entries, err := securityreport.ReadPublishedKeyservers(configDir, fingerprint)
	if err != nil {
		return err
	}
	return reports.SetPGPKeyserversPublished(fingerprint, entries)
}

func persistPGPMetadataOrRollback(reports *securityreport.Store, publicPath, privatePath, fingerprint string, createdAt time.Time, expiresAt *time.Time) error {
	if reports == nil {
		return rollbackPGPKeypairFiles(publicPath, privatePath, errors.New("security report store is unavailable"))
	}
	if err := reports.SetPGPMetadataWithExpiry(fingerprint, createdAt, expiresAt); err != nil {
		return rollbackPGPKeypairFiles(publicPath, privatePath, fmt.Errorf("persist PGP key metadata: %w", err))
	}
	return nil
}

func rollbackPGPKeypairFiles(publicPath, privatePath string, cause error) error {
	var cleanupErrors []error
	for _, path := range []string{publicPath, privatePath} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			cleanupErrors = append(cleanupErrors, fmt.Errorf("remove uncommitted PGP key file %s: %w", path, err))
		}
	}
	return errors.Join(cause, errors.Join(cleanupErrors...))
}

func rotatePGPKeyWithMetadata(reports *securityreport.Store, oldPrivate, newPublic []byte, fingerprint string, rotatedAt time.Time) error {
	keyFingerprint, createdAt, expiresAt, err := securityreport.PublicKeyMetadata(string(newPublic))
	if err != nil {
		return err
	}
	if keyFingerprint != fingerprint {
		return errors.New("new OpenPGP key fingerprint does not match its metadata")
	}
	return reports.RotatePGPKeyWithMetadata(oldPrivate, newPublic, fingerprint, createdAt, expiresAt, rotatedAt)
}

func exportPGPPublic(publicPath string, args []string, language string) int {
	data, err := os.ReadFile(publicPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "public_key_read_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	if len(args) == 0 {
		_, _ = os.Stdout.Write(data)
		return 0
	}
	if err := os.WriteFile(args[0], data, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "public_key_export_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	return 0
}

func confirmPGPImportIdentity(providedIdentities []string, expectedEmail string, root bool, configDir, language string, confirm func(string, bool, string, string) bool) bool {
	if expectedEmail == "" {
		return true
	}
	for _, identity := range providedIdentities {
		if strings.Contains(identity, "<"+expectedEmail+">") {
			return true
		}
	}
	providedIdentity := strings.Join(providedIdentities, "; ")
	fmt.Fprintln(os.Stderr, pgpMaintenanceText(language, "identity_mismatch_warning", map[string]string{"identity": providedIdentity, "email": expectedEmail}))
	return confirm("IMPORT MISMATCHED PGP KEY", root, configDir, language)
}

func exportPGPPrivate(appCfg *config.Config, privatePath, outputPath string, root bool, language string) int {
	return exportPGPPrivateWithInput(appCfg, privatePath, outputPath, root, language, bufio.NewReader(os.Stdin), func(phrase string, root bool, configDir, language string, input *bufio.Reader) bool {
		return confirmMaintenanceOperationWithInput(phrase, root, configDir, language, input, promptOperatorToken)
	})
}

func exportPGPPrivateWithInput(appCfg *config.Config, privatePath, outputPath string, root bool, language string, input *bufio.Reader, confirm func(string, bool, string, string, *bufio.Reader) bool) int {
	operator, _ := user.Current()
	operatorID := "unknown"
	if operator != nil {
		operatorID = operator.Uid
	}
	operatorHash := sha256.Sum256([]byte(operatorID))
	ratePath := filepath.Join(appCfg.Paths.ConfigDir, "security", "pgp-export-"+fmt.Sprintf("%x", operatorHash[:8])+".state")
	if err := os.MkdirAll(filepath.Dir(ratePath), 0o700); err != nil {
		fmt.Fprintln(os.Stderr, pgpPrivateExportText(language, "rate_limit_read_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	lockPath := ratePath + ".lock"
	lock := flock.New(lockPath)
	if err := lock.Lock(); err != nil {
		fmt.Fprintln(os.Stderr, pgpPrivateExportText(language, "rate_limit_read_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	defer func() { _ = lock.Unlock() }()
	if err := os.Chmod(lockPath, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, pgpPrivateExportText(language, "rate_limit_read_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	if data, err := os.ReadFile(ratePath); err == nil {
		last, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
		if parseErr != nil {
			fmt.Fprintln(os.Stderr, pgpPrivateExportText(language, "rate_limit_read_failed", map[string]string{"error": parseErr.Error()}))
			return 1
		}
		if time.Since(last) < time.Hour {
			fmt.Fprintln(os.Stderr, pgpPrivateExportText(language, "rate_limited", nil))
			return 1
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, pgpPrivateExportText(language, "rate_limit_read_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	fmt.Fprint(os.Stderr, pgpPrivateExportText(language, "reason_prompt", nil))
	reason, err := input.ReadString('\n')
	if err != nil || strings.TrimSpace(reason) == "" {
		fmt.Fprintln(os.Stderr, pgpPrivateExportText(language, "reason_required", nil))
		return 1
	}
	if !confirm("EXPORT PGP PRIVATE KEY", root, appCfg.Paths.ConfigDir, language, input) {
		return 1
	}
	store, installationSecret, err := openPGPStore(appCfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, pgpPrivateExportText(language, "storage_unavailable", map[string]string{"error": err.Error()}))
		return 1
	}
	defer func() { _ = store.Close() }()
	ciphertext, err := os.ReadFile(privatePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, pgpPrivateExportText(language, "private_key_read_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	plaintext, err := securityreport.DecryptPrivateKey(installationSecret, ciphertext)
	if err != nil {
		fmt.Fprintln(os.Stderr, pgpPrivateExportText(language, "decrypt_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	if err := writeSensitiveExport(outputPath, plaintext); err != nil {
		fmt.Fprintln(os.Stderr, pgpPrivateExportText(language, "write_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	if err := os.WriteFile(ratePath, []byte(time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0o600); err != nil {
		_ = os.Remove(outputPath)
		fmt.Fprintln(os.Stderr, pgpPrivateExportText(language, "rate_limit_write_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	if err := appendPGPAudit(appCfg, "security.private_key_exported", strings.TrimSpace(reason)); err != nil {
		_ = os.Remove(outputPath)
		_ = os.Remove(ratePath)
		fmt.Fprintln(os.Stderr, pgpPrivateExportText(language, "audit_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	return 0
}

func pgpPrivateExportText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.pgp_private_export."+key, values)
}

func pgpMaintenanceText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.pgp_maintenance."+key, values)
}

func writeSensitiveExport(path string, value []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if _, err := file.Write(value); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return err
	}
	return directory.Close()
}

func authorizeMaintenancePGP(configDir, language string) (bool, error) {
	if isRootOperator() {
		return true, nil
	}
	return promptOperatorToken(configDir, language)
}

func isRootOperator() bool {
	current, err := user.Current()
	return err == nil && current.Uid == "0"
}

func promptOperatorToken(configDir, language string) (bool, error) {
	return promptOperatorTokenWithReader(configDir, language, func() ([]byte, error) {
		return term.ReadPassword(int(os.Stdin.Fd()))
	})
}

func promptOperatorTokenWithReader(configDir, language string, readPassword func() ([]byte, error)) (bool, error) {
	configured, err := secret.ReadOperatorToken(configDir)
	if err != nil {
		return false, err
	}
	fmt.Fprint(os.Stderr, i18n.Translate(language, "cli.maintenance_confirmation.operator_token_prompt"))
	provided, err := readPassword()
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(provided, []byte(configured)) == 1, nil
}

func confirmMaintenanceOperation(phrase string, root bool, configDir, language string) bool {
	return confirmMaintenanceOperationWithInput(phrase, root, configDir, language, bufio.NewReader(os.Stdin), promptOperatorToken)
}

func confirmMaintenanceOperationWithInput(phrase string, root bool, configDir, language string, input *bufio.Reader, authorize func(string, string) (bool, error)) bool {
	localizedPhrase := maintenanceConfirmationPhrase(phrase, language)
	fmt.Fprint(os.Stderr, i18n.TranslateFormat(language, "cli.maintenance_confirmation.prompt", map[string]string{"phrase": localizedPhrase}))
	confirmation, err := input.ReadString('\n')
	if err != nil || strings.TrimSpace(confirmation) != localizedPhrase {
		return false
	}
	if root {
		return true
	}
	ok, err := authorize(configDir, language)
	return err == nil && ok
}

func maintenanceConfirmationPhrase(phrase, language string) string {
	keys := map[string]string{
		"ROTATE INSTALLATION SECRET": "rotate_installation_secret",
		"ROTATE ENCRYPTION KEY":      "rotate_encryption_key",
		"IMPORT PGP KEY":             "import_pgp_key",
		"IMPORT MISMATCHED PGP KEY":  "import_mismatched_pgp_key",
		"DELETE PGP KEY":             "delete_pgp_key",
		"ROTATE PGP KEY":             "rotate_pgp_key",
		"EXPORT PGP PRIVATE KEY":     "export_pgp_private_key",
	}
	if key, ok := keys[phrase]; ok {
		return i18n.Translate(language, "cli.maintenance_confirmation.phrase."+key)
	}
	if strings.HasPrefix(phrase, "RESTORE ") {
		return i18n.TranslateFormat(language, "cli.maintenance_confirmation.phrase.restore", map[string]string{"filename": strings.TrimPrefix(phrase, "RESTORE ")})
	}
	return phrase
}

func appendPGPAudit(appCfg *config.Config, event, reason string) error {
	if appCfg.Paths.LogDir == "" {
		return fmt.Errorf("audit log directory is not configured")
	}
	if err := os.MkdirAll(appCfg.Paths.LogDir, 0o700); err != nil {
		return err
	}
	operator, _ := user.Current()
	name := "unknown"
	if operator != nil {
		name = operator.Username
	}
	writer, err := store.OpenAuditLog(appCfg.AuditLogPath())
	if err != nil {
		return err
	}
	if err := writer.RecordChainIssue(appCfg.AuditLogPath()); err != nil {
		return err
	}
	details, err := json.Marshal(map[string]string{"operator": name, "reason": reason})
	if err != nil {
		return err
	}
	if _, err = writer.Append(store.AuditEvent{Level: "critical", Category: "security", Action: event, Source: "cli", ActorType: "operator", Details: string(details), Success: true}); err != nil {
		return err
	}
	manager, err := serverlogging.New(appCfg)
	if err != nil {
		return fmt.Errorf("open security log: %w", err)
	}
	defer func() { _ = manager.Close() }()
	endpoint := "maintenance/security/pgp"
	if strings.Contains(event, "secret") || strings.Contains(event, "encryption_key") {
		endpoint = "maintenance/security/secret"
	}
	return manager.LogSecurity(serverlogging.SecurityEvent{
		Name: event, Endpoint: endpoint,
		Reason: reason,
	})
}

func appendBackupAudit(appCfg *config.Config, action string, details map[string]string, success bool, language string) error {
	if appCfg.Paths.LogDir == "" {
		return errors.New("audit log directory is unavailable")
	}
	if err := os.MkdirAll(appCfg.Paths.LogDir, 0o700); err != nil {
		log.Print(backupMaintenanceText(language, "audit_directory_failed", map[string]string{"error": err.Error()}))
		return err
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		log.Print(backupMaintenanceText(language, "audit_details_failed", map[string]string{"error": err.Error()}))
		return err
	}
	writer, err := store.OpenAuditLog(appCfg.AuditLogPath())
	if err != nil {
		log.Print(backupMaintenanceText(language, "audit_log_unavailable", map[string]string{"error": err.Error()}))
		return err
	}
	level := "info"
	if !success {
		level = "error"
	}
	if _, err := writer.Append(store.AuditEvent{Level: level, Category: "system", Action: action, Source: "cli", ActorType: "operator", Details: string(encoded), Success: success}); err != nil {
		log.Print(backupMaintenanceText(language, "audit_event_failed", map[string]string{"action": action, "error": err.Error()}))
		return err
	}
	return nil
}

func handleMaintenanceBackup(cfg *CLIConfig, appCfg *config.Config) int {
	language := maintenanceLanguage(cfg, appCfg)
	if len(cfg.MaintenanceArgs) > 0 && cfg.MaintenanceArgs[0] == "test" {
		if len(cfg.MaintenanceArgs) > 2 {
			fmt.Fprintln(os.Stderr, backupMaintenanceText(language, "usage_test", nil))
			return 2
		}
		path := ""
		if len(cfg.MaintenanceArgs) == 2 {
			path = cfg.MaintenanceArgs[1]
		}
		return handleMaintenanceBackupTest(appCfg, path)
	}
	filename := ""
	includeSSL, includeData := false, false
	for _, arg := range cfg.MaintenanceArgs {
		switch arg {
		case "--include-ssl":
			includeSSL = true
		case "--include-data":
			includeData = true
		default:
			if strings.HasPrefix(arg, "-") || filename != "" {
				fmt.Fprintln(os.Stderr, backupMaintenanceText(language, "usage", nil))
				return 2
			}
			filename = arg
		}
	}
	if len(cfg.MaintenanceArgs) > 3 {
		fmt.Fprintln(os.Stderr, backupMaintenanceText(language, "usage", nil))
		return 2
	}
	// Import backup package
	backupPkg, err := loadBackupManager(appCfg, language)
	if err != nil {
		fmt.Fprintln(os.Stderr, backupMaintenanceText(language, "initialization_failed", map[string]string{"error": err.Error()}))
		return 1
	}

	// Create backup
	ctx := context.Background()
	backupPkg.SetOptionalContents(includeSSL, includeData)
	description := "Manual backup via CLI"

	backupPath, err := backupPkg.Backup(ctx, filename, "", description)
	if err != nil {
		fmt.Fprintln(os.Stderr, backupMaintenanceText(language, "create_failed", map[string]string{"error": err.Error()}))
		return 1
	}

	fmt.Println(backupMaintenanceText(language, "created", map[string]string{"path": backupPath}))
	return 0
}

func handleMaintenanceBackupTest(appCfg *config.Config, path string) int {
	language := maintenanceLanguage(nil, appCfg)
	backupPkg, err := loadBackupManager(appCfg, language)
	if err != nil {
		fmt.Fprintln(os.Stderr, backupMaintenanceText(language, "initialization_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	targets, err := backupPkg.BackupTestTargets(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, backupMaintenanceText(language, "test_failed", map[string]string{"error": err.Error()}))
		return 1
	}

	password := os.Getenv("CASMAN_BACKUP_PASSWORD")
	needsPassword := false
	for _, target := range targets {
		if strings.HasSuffix(target, ".enc") {
			needsPassword = true
			break
		}
	}
	if needsPassword && password == "" {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Fprintln(os.Stderr, backupMaintenanceText(language, "password_required", nil))
			return 1
		}
		fmt.Fprint(os.Stderr, backupMaintenanceText(language, "password_prompt", nil))
		secretBytes, readErr := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if readErr != nil {
			fmt.Fprintln(os.Stderr, backupMaintenanceText(language, "password_read_failed", map[string]string{"error": readErr.Error()}))
			return 1
		}
		password = string(secretBytes)
	}

	failed := false
	for _, target := range targets {
		fmt.Fprint(os.Stderr, backupMaintenanceText(language, "verifying", map[string]string{"filename": filepath.Base(target)}))
		if err := backupPkg.VerifyBackup(target, password); err != nil {
			fmt.Fprintln(os.Stderr, backupMaintenanceText(language, "verification_failed", map[string]string{"error": err.Error()}))
			failed = true
			continue
		}
		fmt.Fprintln(os.Stderr, backupMaintenanceText(language, "verification_ok", nil))
	}
	if failed {
		return 1
	}
	return 0
}

func handleMaintenanceScheduler(cfg *CLIConfig, appCfg *config.Config) int {
	language := maintenanceLanguage(cfg, appCfg)
	if len(cfg.MaintenanceArgs) != 2 || (cfg.MaintenanceArgs[0] != "enable" && cfg.MaintenanceArgs[0] != "disable") {
		fmt.Fprintln(os.Stderr, schedulerMaintenanceText(language, "usage", nil))
		return 2
	}
	if authorized, err := authorizeMaintenancePGP(appCfg.Paths.ConfigDir, language); err != nil || !authorized {
		fmt.Fprintln(os.Stderr, schedulerMaintenanceText(language, "authorization_failed", nil))
		return 1
	}
	action, task := cfg.MaintenanceArgs[0], cfg.MaintenanceArgs[1]
	enabled := action == "enable"
	oldEnabled, err := setSchedulerTaskEnabled(appCfg.Paths.ConfigDir, task, enabled)
	if err != nil {
		fmt.Fprintln(os.Stderr, schedulerMaintenanceText(language, "update_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	event := "scheduler.task_disabled"
	if enabled {
		event = "scheduler.task_enabled"
	}
	details, _ := json.Marshal(map[string]any{"task_name": task, "source": "cli", "old_enabled": oldEnabled, "new_enabled": enabled})
	level := "info"
	if err := appendMaintenanceAudit(appCfg, store.AuditEvent{Level: level, Category: "system", Action: event, Source: "cli", ActorType: "operator", Details: string(details), Success: true}); err != nil {
		fmt.Fprintln(os.Stderr, schedulerMaintenanceText(language, "audit_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	stateKey := "task_disabled"
	if enabled {
		stateKey = "task_enabled"
	}
	fmt.Println(schedulerMaintenanceText(language, stateKey, map[string]string{"task": task}))
	return 0
}

func schedulerMaintenanceText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.scheduler_maintenance."+key, values)
}

func setSchedulerTaskEnabled(configDir, task string, enabled bool) (bool, error) {
	if configDir == "" || strings.TrimSpace(task) == "" || strings.ContainsAny(task, "/\\\x00") {
		return false, fmt.Errorf("invalid config directory or task name")
	}
	path := filepath.Join(config.ConfigAreaDir(configDir), "maintenance.yml")
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, root); err != nil {
			return false, fmt.Errorf("parse maintenance config: %w", err)
		}
		if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
			root = root.Content[0]
		}
	}
	schedulerNode := yamlMappingValue(root, "scheduler")
	taskNode := yamlMappingValue(schedulerNode, task)
	enabledNode := yamlMappingValue(taskNode, "enabled")
	oldEnabled := task != "backup_hourly"
	if enabledNode != nil {
		if err := enabledNode.Decode(&oldEnabled); err != nil {
			return false, fmt.Errorf("invalid enabled value for task %q", task)
		}
	}
	setYAMLBool(taskNode, "enabled", enabled)
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return false, err
	}
	if err := writeConfigAtomically(path, encoded); err != nil {
		return false, err
	}
	return oldEnabled, nil
}

func setServerUpdateBranch(configDir, branch string) (string, error) {
	branch = strings.ToLower(strings.TrimSpace(branch))
	switch branch {
	case "stable", "beta", "devel":
	case "daily", "rolling", "dev", "development":
		branch = "devel"
	default:
		return "", fmt.Errorf("invalid update branch %q (valid: stable, beta, devel)", branch)
	}
	if configDir == "" {
		return "", fmt.Errorf("configuration directory is required")
	}
	path := filepath.Join(config.ConfigAreaDir(configDir), "maintenance.yml")
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, root); err != nil {
			return "", fmt.Errorf("parse maintenance config: %w", err)
		}
		if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
			root = root.Content[0]
		}
	}
	updateNode := yamlMappingValue(root, "update")
	branchNode := yamlMappingValue(updateNode, "branch")
	oldBranch := "stable"
	if branchNode.Value != "" {
		if err := branchNode.Decode(&oldBranch); err != nil {
			return "", fmt.Errorf("invalid existing update.branch value")
		}
	}
	branchNode.Kind, branchNode.Tag, branchNode.Value = yaml.ScalarNode, "!!str", branch
	branchNode.Content = nil
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return "", err
	}
	if err := writeConfigAtomically(path, encoded); err != nil {
		return "", err
	}
	return oldBranch, nil
}

func yamlMappingValue(mapping *yaml.Node, key string) *yaml.Node {
	if mapping.Kind != yaml.MappingNode {
		mapping.Kind = yaml.MappingNode
		mapping.Tag = "!!map"
		mapping.Content = nil
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			return mapping.Content[index+1]
		}
	}
	value := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
	return value
}

func setYAMLBool(mapping *yaml.Node, key string, value bool) {
	field := yamlMappingValue(mapping, key)
	field.Kind, field.Tag, field.Value = yaml.ScalarNode, "!!bool", fmt.Sprint(value)
	field.Content = nil
}

func writeConfigAtomically(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".maintenance-*.tmp")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

func appendMaintenanceAudit(appCfg *config.Config, event store.AuditEvent) error {
	if appCfg.Paths.LogDir == "" {
		return fmt.Errorf("audit log directory is not configured")
	}
	if err := os.MkdirAll(appCfg.Paths.LogDir, 0o700); err != nil {
		return err
	}
	writer, err := store.OpenAuditLog(appCfg.AuditLogPath())
	if err != nil {
		return err
	}
	_, err = writer.Append(event)
	return err
}

func handleMaintenanceRestore(cfg *CLIConfig, appCfg *config.Config) int {
	language := maintenanceLanguage(cfg, appCfg)
	backupFile := cfg.MaintenanceArg
	serviceManager := service.New(config.ProjectName)
	if !restoreServiceIsStopped(serviceManager, os.Stderr, language) {
		return 1
	}
	backupPkg, err := loadBackupManager(appCfg, language)
	if err != nil {
		fmt.Fprintln(os.Stderr, backupMaintenanceText(language, "initialization_failed", map[string]string{"error": err.Error()}))
		return 1
	}

	if backupFile == "" {
		backupFile, err = backupPkg.NewestFullBackup()
		if err != nil {
			fmt.Fprintln(os.Stderr, restoreMaintenanceText(language, "failed", map[string]string{"error": err.Error()}))
			return 1
		}
	}
	firstRun := false
	databasePath := appCfg.Server.Database.Path
	if databasePath == "" {
		databasePath = filepath.Join(appCfg.Paths.DataDir, "db", "server.db")
	}
	if info, statErr := os.Stat(databasePath); os.IsNotExist(statErr) || (statErr == nil && info.Size() == 0) {
		firstRun = true
	}
	root := isRootOperator()
	serviceOperator := isServiceOperator(config.ProjectName)
	validToken := false
	if !root && !firstRun && serviceOperator {
		var authErr error
		validToken, authErr = promptOperatorToken(appCfg.Paths.ConfigDir, language)
		if authErr != nil {
			fmt.Fprintln(os.Stderr, restoreMaintenanceText(language, "token_verification_failed", map[string]string{"error": authErr.Error()}))
			return 1
		}
	}
	if !restoreAuthorized(root, firstRun, serviceOperator, validToken) {
		fmt.Fprintln(os.Stderr, restoreMaintenanceText(language, "authorization_required", nil))
		return 1
	}
	if !confirmMaintenanceOperation("RESTORE "+filepath.Base(backupFile), true, appCfg.Paths.ConfigDir, language) {
		fmt.Fprintln(os.Stderr, restoreMaintenanceText(language, "cancelled", nil))
		return 1
	}
	targetToken, targetHadToken, err := secret.ReadOperatorTokenState(appCfg.Paths.ConfigDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, restoreMaintenanceText(language, "token_preservation_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	password := os.Getenv("CASMAN_BACKUP_PASSWORD")
	if strings.HasSuffix(backupFile, ".enc") && password == "" {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Fprintln(os.Stderr, backupMaintenanceText(language, "password_required", nil))
			return 1
		}
		fmt.Fprint(os.Stderr, backupMaintenanceText(language, "password_prompt", nil))
		secretBytes, readErr := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if readErr != nil {
			fmt.Fprintln(os.Stderr, backupMaintenanceText(language, "password_read_failed", map[string]string{"error": readErr.Error()}))
			return 1
		}
		password = string(secretBytes)
	}
	if strings.HasSuffix(backupFile, ".enc") {
		newPassword, passwordErr := restoreScheduledBackupPassword(language)
		if passwordErr != nil {
			fmt.Fprintln(os.Stderr, passwordErr)
			return 1
		}
		if err := backupPkg.SetRestoreBackupPassword(newPassword); err != nil {
			fmt.Fprintln(os.Stderr, restoreMaintenanceText(language, "new_password_required", nil))
			return 1
		}
	}
	ctx := context.Background()
	fmt.Fprintln(os.Stderr, restoreMaintenanceText(language, "verifying", nil))
	if err := backupPkg.Restore(ctx, backupFile, password); err != nil {
		fmt.Fprintln(os.Stderr, restoreMaintenanceText(language, "failed", map[string]string{"error": err.Error()}))
		return 1
	}
	generatedToken, generated, err := reconcileRestoredOperatorToken(appCfg.Paths.ConfigDir, targetToken, targetHadToken)
	if err != nil {
		fmt.Fprintln(os.Stderr, restoreMaintenanceText(language, "token_recovery_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	if err := ensureRestoreOwnership(root, func() error {
		startupPlan, err := server.PrepareStartupPaths(appCfg.Paths)
		if err != nil {
			return err
		}
		startupPlan.Close()
		return nil
	}); err != nil {
		fmt.Fprintln(os.Stderr, restoreMaintenanceText(language, "ownership_prepare_failed", map[string]string{"error": err.Error()}))
		return 1
	}

	if generated {
		fmt.Println(restoreMaintenanceText(language, "operator_token", map[string]string{"token": generatedToken}))
	}
	fmt.Println(restoreMaintenanceText(language, "completed", nil))
	printRestoreServiceStartAdvice(serviceManager, os.Stdout, language)
	return 0
}

func restoreScheduledBackupPassword(language string) (string, error) {
	envName := strings.ToUpper(config.ProjectName) + "_BACKUP_PASSWORD_NEW"
	if password := os.Getenv(envName); password != "" {
		return password, nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", fmt.Errorf("%s", restoreMaintenanceText(language, "new_password_required", nil))
	}
	fmt.Fprint(os.Stderr, restoreMaintenanceText(language, "new_password_prompt", nil))
	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("%s", restoreMaintenanceText(language, "new_password_read_failed", map[string]string{"error": err.Error()}))
	}
	if len(password) == 0 {
		return "", fmt.Errorf("%s", restoreMaintenanceText(language, "new_password_required", nil))
	}
	fmt.Fprint(os.Stderr, restoreMaintenanceText(language, "new_password_confirm", nil))
	confirmation, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("%s", restoreMaintenanceText(language, "new_password_read_failed", map[string]string{"error": err.Error()}))
	}
	if string(password) != string(confirmation) {
		return "", fmt.Errorf("%s", restoreMaintenanceText(language, "new_password_mismatch", nil))
	}
	return string(password), nil
}

func isServiceOperator(serviceUser string) bool {
	serviceAccount, err := user.Lookup(serviceUser)
	if err != nil {
		return false
	}
	current, err := user.Current()
	return err == nil && current.Uid != "" && current.Uid == serviceAccount.Uid
}

func restoreAuthorized(root, firstRun, serviceOperator, validToken bool) bool {
	return root || firstRun || (serviceOperator && validToken)
}

func ensureRestoreOwnership(root bool, prepare func() error) error {
	if !root {
		return nil
	}
	return prepare()
}

func reconcileRestoredOperatorToken(configDir, targetToken string, targetHadToken bool) (string, bool, error) {
	if targetHadToken {
		if err := secret.SetOperatorToken(configDir, targetToken); err != nil {
			return "", false, err
		}
		return "", false, nil
	}
	_, token, generated, err := secret.LoadOrCreateWithOperator(configDir)
	if err != nil {
		return "", false, err
	}
	for _, name := range generated {
		if name == "server.operator_token" {
			return token, true, nil
		}
	}
	return "", false, nil
}

func handleMaintenanceMode(cfg *CLIConfig, appCfg *config.Config) int {
	language := maintenanceLanguage(cfg, appCfg)
	mode := cfg.MaintenanceArg
	if mode == "" {
		fmt.Fprintln(os.Stderr, modeMaintenanceText(language, "missing_value", nil))
		return 2
	}

	// Validate mode
	if mode != "production" && mode != "development" && mode != "debug" {
		fmt.Fprintln(os.Stderr, modeMaintenanceText(language, "invalid_mode", map[string]string{"mode": mode}))
		return 2
	}
	if !service.IsElevated() {
		current, err := user.Current()
		if err != nil || current.Username != config.ProjectName {
			fmt.Fprintln(os.Stderr, modeMaintenanceText(language, "authorization_required", nil))
			return 1
		}
		operatorToken, err := secret.ReadOperatorToken(appCfg.Paths.ConfigDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, modeMaintenanceText(language, "authorization_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		fmt.Fprint(os.Stderr, modeMaintenanceText(language, "token_prompt", nil))
		provided, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil || !operatorTokenMatches(string(provided), operatorToken) {
			fmt.Fprintln(os.Stderr, modeMaintenanceText(language, "token_invalid", nil))
			return 1
		}
	} else {
		fmt.Fprintln(os.Stderr, modeMaintenanceText(language, "warning", nil))
	}

	configFile := filepath.Join(appCfg.Paths.ConfigDir, "server.yml")
	appCfg.Server.Mode = mode
	if err := appCfg.Save(); err != nil {
		fmt.Fprintln(os.Stderr, modeMaintenanceText(language, "save_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	fmt.Println(modeMaintenanceText(language, "set_mode", map[string]string{"mode": mode}))
	fmt.Println(modeMaintenanceText(language, "config_file", map[string]string{"path": configFile}))
	fmt.Println(modeMaintenanceText(language, "restart_required", nil))
	return 0
}

func modeMaintenanceText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.mode_maintenance."+key, values)
}

func operatorTokenMatches(provided, expected string) bool {
	providedHash := sha256.Sum256([]byte(provided))
	expectedHash := sha256.Sum256([]byte(expected))
	return expected != "" && subtle.ConstantTimeCompare(providedHash[:], expectedHash[:]) == 1
}

func handleMaintenanceSetup(cfg *CLIConfig) int {
	language := maintenanceLanguage(cfg, nil)
	paths := config.ResolvePaths(pathOverrides(cfg))
	message, err := prepareMaintenanceSetup(paths, isRootOperator(), language)
	if err != nil {
		fmt.Fprintln(os.Stderr, setupMaintenanceText(language, "setup_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	fmt.Println(message)
	return 0
}

func prepareMaintenanceSetup(paths config.PathConfig, root bool, language string) (string, error) {
	serverPath := filepath.Join(paths.ConfigDir, "server.yml")
	_, statErr := os.Lstat(serverPath)
	configMissing := os.IsNotExist(statErr)
	if statErr != nil && !configMissing {
		return "", errors.New(setupMaintenanceText(language, "inspect_config_failed", map[string]string{"error": statErr.Error()}))
	}
	if !configMissing {
		info, err := os.Lstat(serverPath)
		if err != nil {
			return "", errors.New(setupMaintenanceText(language, "inspect_config_failed", map[string]string{"error": err.Error()}))
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return "", errors.New(setupMaintenanceText(language, "config_not_regular", nil))
		}
	}

	databasePath := filepath.Join(paths.DatabaseDir, "server.db")
	empty, err := maintenanceDatabaseEmpty(databasePath, "sqlite", language)
	if err != nil {
		return "", errors.New(setupMaintenanceText(language, "safety_check_failed", map[string]string{"error": err.Error()}))
	}
	if !empty {
		if !root {
			return "", errors.New(setupMaintenanceText(language, "complete_unprivileged", map[string]string{"binary": filepath.Base(os.Args[0])}))
		}
		return setupMaintenanceText(language, "existing_data_root", map[string]string{"database": databasePath}), nil
	}
	if !configMissing {
		return setupMaintenanceText(language, "config_exists", map[string]string{"path": serverPath}), nil
	}
	if err := os.MkdirAll(paths.ConfigDir, 0o700); err != nil {
		return "", errors.New(setupMaintenanceText(language, "create_dir_failed", map[string]string{"error": err.Error()}))
	}
	if err := config.NewDefaultConfigForPaths(paths).Save(); err != nil {
		return "", errors.New(setupMaintenanceText(language, "create_config_failed", map[string]string{"error": err.Error()}))
	}
	return setupMaintenanceText(language, "created", map[string]string{"path": serverPath}), nil
}

func maintenanceDatabaseEmpty(path, driver, language string) (empty bool, retErr error) {
	if !strings.EqualFold(driver, "sqlite") {
		return false, nil
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, errors.New(setupMaintenanceText(language, "database_not_regular", nil))
	}
	if info.Size() == 0 {
		return true, nil
	}
	databaseURL := (&url.URL{Scheme: "file", Path: filepath.ToSlash(path)}).String() + "?mode=ro"
	db, err := sql.Open("sqlite", databaseURL)
	if err != nil {
		return false, err
	}
	defer func() {
		if err := db.Close(); retErr == nil && err != nil {
			retErr = err
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		return false, err
	}
	rows, err := db.QueryContext(ctx, "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('owners', 'api_tokens', 'backups')")
	if err != nil {
		return false, err
	}
	defer func() {
		if err := rows.Close(); retErr == nil && err != nil {
			retErr = err
		}
	}()
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			return false, err
		}
		var count int64
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM \""+table+"\"").Scan(&count); err != nil {
			return false, err
		}
		if count > 0 {
			return false, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	return true, nil
}

func loadBackupManager(appCfg *config.Config, language string) (*backup.Manager, error) {
	backupCfg := backup.DefaultConfig()
	backupCfg.CacheDir = appCfg.Paths.CacheDir
	backupCfg.Compliance = appCfg.Server.Compliance.Enabled()
	backupCfg.DiskThreshold = float64(appCfg.Server.Maintenance.Cleanup.DiskThreshold)
	backupCfg.Restore = backup.RestoreLimitsFromConfig(appCfg.Server.Restore)
	if appCfg.Server.Backup != nil {
		backupCfg.EncryptionPassword = appCfg.Server.Backup.Encryption.Password
		if appCfg.Server.Backup.Dir != "" {
			backupCfg.Dir = appCfg.Server.Backup.Dir
		} else {
			backupCfg.Dir = appCfg.Paths.BackupDir
		}
		backupCfg.Retention = backup.RetentionConfigFromConfig(appCfg.Server.Backup.Retention)
		backupCfg.Encryption.Enabled = appCfg.Server.Backup.Encryption.Enabled
		backupCfg.Encryption.PasswordHint = appCfg.Server.Backup.Encryption.PasswordHint
	} else {
		backupCfg.Dir = appCfg.Paths.BackupDir
	}

	manager := backup.New(backupCfg, Version, appCfg.Paths.ConfigDir, appCfg.Paths.DataDir)
	manager.ConfigureTLSFiles(appCfg)
	manager.ConfigureRemoteDatabase(appCfg.Server.Database)
	manager.SetAuditLogger(func(action string, details map[string]string, success bool) {
		_ = appendBackupAudit(appCfg, action, details, success, language)
	})
	return manager, nil
}

func printUpdateHelp(binaryName string, languages ...string) {
	fmt.Print(i18n.TranslateFormat(cliHelpLanguage(languages), "cli.update_help", map[string]string{"binary": binaryName}))
}

func handleUpdate(cfg *CLIConfig) int {
	appCfg, err := config.Load(cfg.ConfigDir, cfg.DataDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, updateMaintenanceText(maintenanceLanguage(cfg, nil), "config_load_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	language := maintenanceLanguage(cfg, appCfg)
	updateConfig := appCfg.Server.Update
	if updateConfig == nil {
		updateConfig = &config.UpdateConfig{Branch: "stable"}
	}
	branch := updateConfig.Branch
	if branch == "" {
		branch = "stable"
	}
	if cfg.UpdateCmd == "branch" {
		if cfg.UpdateArg == "" {
			fmt.Print(updateMaintenanceText(language, "branch_status", map[string]string{"branch": branch}))
			return 0
		}
		oldBranch, err := setServerUpdateBranch(appCfg.Paths.ConfigDir, cfg.UpdateArg)
		if err != nil {
			fmt.Fprintln(os.Stderr, updateMaintenanceText(language, "branch_change_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		fmt.Print(updateMaintenanceText(language, "branch_changed", map[string]string{"old": oldBranch, "new": strings.ToLower(strings.TrimSpace(cfg.UpdateArg))}))
		return 0
	}
	if cfg.UpdateCmd == "rollback" {
		if err := updater.RollbackServerBinary(appCfg.Paths.ConfigDir); err != nil {
			fmt.Fprintln(os.Stderr, updateMaintenanceText(language, "rollback_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	client := updater.NewServerReleaseClient(nil)
	releases, err := client.Fetch(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, updateMaintenanceText(language, "check_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	buildEpoch, _ := strconv.ParseInt(BuildEpoch, 10, 64)
	var built time.Time
	if buildEpoch > 0 {
		built = time.Unix(buildEpoch, 0).UTC()
	}
	selected, available, err := updater.SelectServerRelease(releases, branch, Version, built, time.Now().UTC(), 0, false)
	if err != nil {
		fmt.Fprintln(os.Stderr, updateMaintenanceText(language, "selection_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	fmt.Print(updateMaintenanceText(language, "current_status", map[string]string{"version": Version, "branch": branch}))
	if !available {
		if cfg.UpdateCmd == "check" || cfg.UpdateCmd == "" {
			if err := persistUpdateCheckState(ctx, appCfg, store.UpdateCheckState{
				Channel: branch, CurrentVersion: Version, LatestVersion: Version,
				Available: false, CheckedAt: time.Now().UTC(),
			}); err != nil {
				fmt.Fprintln(os.Stderr, updateMaintenanceText(language, "state_save_failed", map[string]string{"error": err.Error()}))
				return 1
			}
		}
		fmt.Println(updateMaintenanceText(language, "up_to_date", nil))
		return 0
	}
	fmt.Print(updateMaintenanceText(language, "update_available", map[string]string{"version": selected.Version}))
	if selected.AssetSize > 0 {
		fmt.Print(updateMaintenanceText(language, "download_size", map[string]string{"size": i18n.FormatNumber(float64(selected.AssetSize)/(1024*1024), language)}))
	}
	if cfg.UpdateCmd == "check" || cfg.UpdateCmd == "" {
		latest := Version
		if available {
			latest = selected.Version
		}
		state := store.UpdateCheckState{
			Channel: branch, CurrentVersion: Version, LatestVersion: latest,
			Available: available, CheckedAt: time.Now().UTC(),
		}
		if err := persistUpdateCheckState(ctx, appCfg, state); err != nil {
			fmt.Fprintln(os.Stderr, updateMaintenanceText(language, "state_save_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		fmt.Print(updateMaintenanceText(language, "install_hint", map[string]string{"binary": ProjectName}))
		return 0
	}
	if cfg.UpdateCmd != "yes" {
		fmt.Fprint(os.Stderr, updateMaintenanceText(language, "unknown_command", map[string]string{"command": cfg.UpdateCmd}))
		return 1
	}
	rollbackAudit := func(action string, details map[string]string, success bool) error {
		return appendBackupAudit(appCfg, action, details, success, language)
	}
	if err := updater.InstallManualServerRelease(ctx, selected, appCfg.Paths.DataDir, appCfg.Paths.ConfigDir, Version, BuildEpoch, branch, rollbackAudit); err != nil {
		if runtime.GOOS == "windows" {
			var rollbackErr *updater.UpdateRollbackError
			if !errors.As(err, &rollbackErr) {
				_ = appendBackupAudit(appCfg, "update.failed", map[string]string{
					"previous_version": Version, "attempted_version": selected.Version,
					"failure_stage": "manual_install", "reason": err.Error(),
				}, false, language)
			}
		}
		fmt.Fprintln(os.Stderr, updateMaintenanceText(language, "install_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	return 0
}

func updateMaintenanceText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.update_maintenance."+key, values)
}

func persistUpdateCheckState(ctx context.Context, appCfg *config.Config, state store.UpdateCheckState) error {
	if appCfg == nil {
		return errors.New("application configuration is required")
	}
	databaseConfig := appCfg.Server.Database
	database, err := store.NewWithDatabaseConfig(store.DatabaseConfig{
		Driver: databaseConfig.Driver, Path: databaseConfig.Path, URL: databaseConfig.URL,
		Token:   databaseConfig.Token,
		SSLMode: databaseConfig.SSLMode, SSLCA: databaseConfig.SSLCA, SSLCert: databaseConfig.SSLCert, SSLKey: databaseConfig.SSLKey, TLSInvalid: databaseConfig.TLSInvalid,
		Pool: store.DatabasePoolConfig{
			MaxOpen: databaseConfig.Pool.MaxOpen, MaxIdle: databaseConfig.Pool.MaxIdle,
			MaxLifetime: databaseConfig.Pool.MaxLifetime, MaxIdleTime: databaseConfig.Pool.MaxIdleTime,
		},
		Cache: store.DatabaseCacheConfig{Path: databaseConfig.Cache.Path, SyncInterval: databaseConfig.Cache.SyncInterval, MaxAge: databaseConfig.Cache.MaxAge},
	}, nil)
	if err != nil {
		return err
	}
	defer func() { _ = database.Close() }()
	return database.SaveUpdateCheckState(ctx, state)
}
