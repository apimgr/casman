package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/tor"
)

var errNoRunningServer = errors.New("no running server detected")

type torMaintenanceEnvelope struct {
	OK      bool            `json:"ok"`
	Data    json.RawMessage `json:"data"`
	Error   string          `json:"error"`
	Message string          `json:"message"`
	Details map[string]any  `json:"details"`
}

func handleMaintenanceTor(cfg *CLIConfig, appCfg *config.Config) int {
	language := maintenanceLanguage(cfg, appCfg)
	args := append([]string(nil), cfg.MaintenanceArgs...)
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, torMaintenanceText(language, "usage", nil))
		return 2
	}
	command := args[0]
	args = args[1:]
	switch command {
	case "status":
		if len(args) != 0 {
			fmt.Fprintln(os.Stderr, torMaintenanceText(language, "usage_status", nil))
			return 2
		}
		data, _, err := requestTorEndpoint(cfg, appCfg, http.MethodGet, "/server/tor/status", nil)
		if errors.Is(err, errNoRunningServer) {
			data, err = localTorStatus(cfg, appCfg)
		}
		return printTorResult(language, data, err)
	case "validate":
		if len(args) != 0 {
			fmt.Fprintln(os.Stderr, torMaintenanceText(language, "usage_validate", nil))
			return 2
		}
		data, _, err := requestTorEndpoint(cfg, appCfg, http.MethodPost, "/server/tor/validate", map[string]any{})
		if errors.Is(err, errNoRunningServer) {
			data, err = localTorValidation(cfg, appCfg)
		}
		if err != nil {
			return printTorError(language, err)
		}
		return printTorValidation(language, data)
	case "restart":
		if len(args) != 0 {
			fmt.Fprintln(os.Stderr, torMaintenanceText(language, "usage_restart", nil))
			return 2
		}
		return torMutation(cfg, appCfg, language, http.MethodPost, "/server/tor/restart", map[string]any{})
	case "regenerate":
		if len(args) > 1 || len(args) == 1 && args[0] != "--yes" {
			fmt.Fprintln(os.Stderr, torMaintenanceText(language, "usage_regenerate", nil))
			return 2
		}
		yes := len(args) == 1
		if !yes && !confirmTorOperation(language, "regenerate_prompt") {
			fmt.Fprintln(os.Stderr, torMaintenanceText(language, "cancelled", nil))
			return 1
		}
		return torMutation(cfg, appCfg, language, http.MethodPost, "/server/tor/regenerate", map[string]any{"confirm": true})
	case "vanity":
		return handleMaintenanceTorVanity(cfg, appCfg, language, args)
	case "import-keys":
		return handleMaintenanceTorImport(cfg, appCfg, language, args)
	default:
		fmt.Fprintln(os.Stderr, torMaintenanceText(language, "unknown_command", map[string]string{"command": command}))
		return 2
	}
}

func handleMaintenanceTorVanity(cfg *CLIConfig, appCfg *config.Config, language string, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, torMaintenanceText(language, "usage_vanity", nil))
		return 2
	}
	action := args[0]
	args = args[1:]
	switch action {
	case "start":
		flags := flag.NewFlagSet("tor vanity start", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		prefix := flags.String("prefix", "", "Onion address prefix")
		workers := flags.Int("workers", 0, "Worker count")
		if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
			fmt.Fprintln(os.Stderr, torMaintenanceText(language, "usage_vanity_start", nil))
			return 2
		}
		return torMutation(cfg, appCfg, language, http.MethodPost, "/server/tor/vanity/start", map[string]any{"prefix": *prefix, "workers": *workers})
	case "stop":
		if len(args) != 0 {
			fmt.Fprintln(os.Stderr, torMaintenanceText(language, "usage_vanity_stop", nil))
			return 2
		}
		return torMutation(cfg, appCfg, language, http.MethodPost, "/server/tor/vanity/stop", map[string]any{})
	case "apply":
		flags := flag.NewFlagSet("tor vanity apply", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		yes := flags.Bool("yes", false, "Confirm replacing the active onion keys")
		if err := flags.Parse(args); err != nil || flags.NArg() > 1 {
			fmt.Fprintln(os.Stderr, torMaintenanceText(language, "usage_vanity_apply", nil))
			return 2
		}
		address := ""
		if flags.NArg() == 1 {
			address = flags.Arg(0)
		}
		if !*yes && !confirmTorOperation(language, "apply_prompt") {
			fmt.Fprintln(os.Stderr, torMaintenanceText(language, "cancelled", nil))
			return 1
		}
		return torMutation(cfg, appCfg, language, http.MethodPost, "/server/tor/vanity/apply", map[string]any{"address": address, "confirm": true})
	default:
		fmt.Fprintln(os.Stderr, torMaintenanceText(language, "unknown_vanity_command", map[string]string{"command": action}))
		return 2
	}
}

func handleMaintenanceTorImport(cfg *CLIConfig, appCfg *config.Config, language string, args []string) int {
	flags := flag.NewFlagSet("tor import-keys", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	yes := flags.Bool("yes", false, "Confirm replacing the active onion keys")
	if err := flags.Parse(args); err != nil || flags.NArg() != 1 || !filepath.IsAbs(flags.Arg(0)) {
		fmt.Fprintln(os.Stderr, torMaintenanceText(language, "usage_import", nil))
		return 2
	}
	if !*yes && !confirmTorOperation(language, "import_prompt") {
		fmt.Fprintln(os.Stderr, torMaintenanceText(language, "cancelled", nil))
		return 1
	}
	return torMutation(cfg, appCfg, language, http.MethodPost, "/server/tor/import-keys", map[string]any{"path": flags.Arg(0), "confirm": true})
}

func torMutation(cfg *CLIConfig, appCfg *config.Config, language, method, endpoint string, body map[string]any) int {
	data, _, err := requestTorEndpoint(cfg, appCfg, method, endpoint, body)
	if errors.Is(err, errNoRunningServer) {
		fmt.Fprintln(os.Stderr, torMaintenanceText(language, "no_running_server", nil))
		return 69
	}
	if err != nil {
		return printTorError(language, err)
	}
	return printTorResult(language, data, nil)
}

func requestTorEndpoint(cfg *CLIConfig, appCfg *config.Config, method, endpoint string, body map[string]any) (json.RawMessage, int, error) {
	baseURL, err := torControlBaseURL(cfg, appCfg)
	if err != nil {
		return nil, 0, err
	}
	var data json.RawMessage
	var status int
	for _, address := range []string{"127.0.0.1", "::1"} {
		loopbackURL := *baseURL
		loopbackURL.Host = net.JoinHostPort(address, baseURL.Port())
		data, status, err = requestTorEndpointAtURL(cfg, appCfg, loopbackURL, method, endpoint, body)
		if !errors.Is(err, errNoRunningServer) {
			return data, status, err
		}
	}
	return nil, 0, errNoRunningServer
}

func requestTorEndpointAtURL(cfg *CLIConfig, appCfg *config.Config, baseURL url.URL, method, endpoint string, body map[string]any) (json.RawMessage, int, error) {
	client := loopbackHTTPClient(baseURL.Scheme, 20*time.Minute)
	requestPath := strings.TrimSuffix(baseURL.Path, "/") + endpoint
	healthURL := baseURL
	healthURL.Path = strings.TrimSuffix(baseURL.Path, "/") + "/server/healthz"
	healthRequest, err := http.NewRequest(http.MethodGet, healthURL.String(), nil)
	if err != nil {
		return nil, 0, err
	}
	healthResponse, err := client.Do(healthRequest)
	if err != nil {
		return nil, 0, errNoRunningServer
	}
	_ = healthResponse.Body.Close()
	var requestBody io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		requestBody = bytes.NewReader(encoded)
	}
	target := baseURL
	target.Path = requestPath
	request, err := http.NewRequest(method, target.String(), requestBody)
	if err != nil {
		return nil, 0, err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("Accept-Language", maintenanceLanguage(cfg, appCfg))
	response, err := client.Do(request)
	if err != nil {
		return nil, 0, fmt.Errorf("tor control request failed: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	encoded, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return nil, response.StatusCode, err
	}
	var envelope torMaintenanceEnvelope
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		return nil, response.StatusCode, fmt.Errorf("invalid Tor control response")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || !envelope.OK {
		return nil, response.StatusCode, fmt.Errorf("%s: %s", envelope.Error, envelope.Message)
	}
	return envelope.Data, response.StatusCode, nil
}

func torControlBaseURL(cfg *CLIConfig, appCfg *config.Config) (*url.URL, error) {
	if appCfg == nil {
		return nil, errors.New("server configuration is unavailable")
	}
	port := statusPortSpec(strings.TrimSpace(cfg.Port), strings.TrimSpace(os.Getenv("PORT")), strings.TrimSpace(appCfg.Server.Port))
	if port == "" {
		port = "64580"
	}
	if port == "0" {
		return nil, errors.New("cannot find the server's selected port")
	}
	scheme, port := serverHealthListener(port, appCfg.Server.SSL.Enabled)
	if port == "" || port == "0" {
		return nil, errors.New("cannot find the server's selected port")
	}
	basePath := appCfg.Server.BaseURL
	if cfg.BaseURL != "" {
		basePath = cfg.BaseURL
	}
	prefix, err := config.NormalizeBaseURL(basePath)
	if err != nil {
		return nil, err
	}
	return &url.URL{Scheme: scheme, Host: net.JoinHostPort("127.0.0.1", port), Path: strings.TrimSuffix(prefix, "/")}, nil
}

func localTorStatus(cfg *CLIConfig, appCfg *config.Config) (json.RawMessage, error) {
	service := newCLITorService(cfg, appCfg)
	address := ""
	if data, err := os.ReadFile(filepath.Join(appCfg.Paths.DataDir, "tor", "site", "hostname")); err == nil {
		address = strings.TrimSpace(string(data))
	}
	status := map[string]any{"running": false, "version": service.Version(context.Background()), "bootstrap_percent": 0, "circuit_established": false, "vanity": service.VanityStatus()}
	if address != "" {
		status["onion_address"] = address
	}
	return json.Marshal(status)
}

func localTorValidation(cfg *CLIConfig, appCfg *config.Config) (json.RawMessage, error) {
	issues := newCLITorService(cfg, appCfg).Validate(context.Background())
	language := maintenanceLanguage(cfg, appCfg)
	for index := range issues {
		if issues[index].MessageKey != "" {
			issues[index].Message = i18n.Translate(language, issues[index].MessageKey)
		}
	}
	return json.Marshal(map[string]any{"valid": len(issues) == 0, "errors": issues})
}

func newCLITorService(cfg *CLIConfig, appCfg *config.Config) *tor.Service {
	torConfig := tor.DefaultConfig()
	if configured := appCfg.Server.Tor; configured != nil {
		torConfig.Binary = configured.Binary
		if configured.VirtualPort != 0 {
			torConfig.VirtualPort = configured.VirtualPort
		}
		if value, err := time.ParseDuration(configured.BootstrapTimeout); err == nil && value > 0 {
			torConfig.BootstrapTimeout = value
		}
		if value, err := time.ParseDuration(configured.StartupTimeout); err == nil && value > 0 {
			torConfig.StartupTimeout = value
		}
		if configured.SafeLogging != nil {
			torConfig.SafeLogging = *configured.SafeLogging
		}
		torConfig.UseNetwork = configured.UseNetwork
	}
	paths := config.ResolvePaths(pathOverrides(cfg))
	torConfig.ConfigDir = filepath.Join(paths.ConfigDir, "tor")
	torConfig.DataDir = filepath.Join(paths.DataDir, "tor")
	return tor.New(torConfig)
}

func printTorResult(language string, data json.RawMessage, err error) int {
	if err != nil {
		return printTorError(language, err)
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, data, "", "  "); err != nil {
		return printTorError(language, err)
	}
	fmt.Println(pretty.String())
	return 0
}

func printTorValidation(language string, data json.RawMessage) int {
	var result struct {
		Valid  bool `json:"valid"`
		Errors []struct {
			Field   string `json:"field"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return printTorError(language, err)
	}
	if result.Valid {
		if _, err := fmt.Fprintln(os.Stdout, torMaintenanceText(language, "config_valid", nil)); err != nil {
			return 1
		}
		return 0
	}
	for _, issue := range result.Errors {
		fmt.Fprintf(os.Stderr, "%s: %s\n", issue.Field, issue.Message)
	}
	return 1
}

func printTorError(language string, err error) int {
	if errors.Is(err, errNoRunningServer) {
		fmt.Fprintln(os.Stderr, torMaintenanceText(language, "no_running_server", nil))
		return 69
	}
	fmt.Fprintln(os.Stderr, torMaintenanceText(language, "operation_failed", map[string]string{"error": err.Error()}))
	return 1
}

func confirmTorOperation(language, key string) bool {
	fmt.Fprint(os.Stderr, torMaintenanceText(language, key, nil))
	answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return true
	default:
		return false
	}
}

func torMaintenanceText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.tor_maintenance."+key, values)
}
