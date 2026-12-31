package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/apimgr/casman/src/client/permissions"
	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/paths"
	"github.com/apimgr/casman/src/updater"
)

type cliRelease struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type cliDiscovery struct {
	OK   bool `json:"ok"`
	Data struct {
		API struct {
			CurrentVersion string `json:"current_version"`
		} `json:"api"`
		CLIVersions   map[string]cliRelease `json:"cli_versions"`
		CLIMinVersion string                `json:"cli_min_version"`
	} `json:"data"`
}

type stalledResponseBody struct {
	body  io.ReadCloser
	stall time.Duration
}

func (body *stalledResponseBody) Read(buffer []byte) (int, error) {
	timer := time.AfterFunc(body.stall, func() { _ = body.body.Close() })
	defer timer.Stop()
	return body.body.Read(buffer)
}

func (body *stalledResponseBody) Close() error {
	return body.body.Close()
}

func clientUpdateTransferRequest(client *http.Client, target, token string) (*http.Response, error) {
	if client == nil {
		return nil, errors.New("HTTP client is required")
	}
	transferClient := *client
	headerTimeout := transferClient.Timeout
	if headerTimeout <= 0 {
		headerTimeout = 30 * time.Second
	}
	transferClient.Timeout = 0
	transport := transferClient.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	if standard, ok := transport.(*http.Transport); ok {
		cloned := standard.Clone()
		if cloned.ResponseHeaderTimeout <= 0 {
			cloned.ResponseHeaderTimeout = headerTimeout
		}
		transferClient.Transport = cloned
	}
	response, err := clientUpdateRequest(&transferClient, http.MethodGet, target, token)
	if err != nil {
		return nil, err
	}
	response.Body = &stalledResponseBody{body: response.Body, stall: 60 * time.Second}
	return response, nil
}

var betaVersionPattern = regexp.MustCompile(`^[0-9]{14}-beta$`)

func compareClientVersions(current, published string) (int, bool) {
	if semver.IsValid("v"+strings.TrimPrefix(current, "v")) && semver.IsValid("v"+strings.TrimPrefix(published, "v")) {
		return semver.Compare("v"+strings.TrimPrefix(current, "v"), "v"+strings.TrimPrefix(published, "v")), true
	}
	if betaVersionPattern.MatchString(current) && betaVersionPattern.MatchString(published) {
		return strings.Compare(current[:14], published[:14]), true
	}
	if current == published && current != "" {
		return 0, true
	}
	if current == "" || published == "" {
		return 0, false
	}
	return -1, false
}

func runClientUpdate(serverURL, apiVersion, currentVersion, updateFlag, configAuto, token string, timeout time.Duration, language string) (bool, error) {
	if serverURL == "" {
		if updateFlag != "" {
			return true, errors.New(clientUpdateText(language, "server_required", nil))
		}
		return false, nil
	}
	base, err := url.Parse(strings.TrimRight(serverURL, "/"))
	if err != nil || base.Host == "" || base.User != nil || (base.Scheme != "https" && !isLoopbackHTTP(base)) {
		return true, errors.New(clientUpdateText(language, "server_url_invalid", nil))
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	client := &http.Client{Timeout: timeout, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if request.URL.Scheme != "https" {
			return errors.New(clientUpdateText(language, "redirect_https", nil))
		}
		if len(via) >= 5 {
			return errors.New(clientUpdateText(language, "redirect_limit", nil))
		}
		return nil
	}}
	response, err := clientUpdateRequest(client, http.MethodGet, base.String()+"/api/autodiscover", token)
	if err != nil {
		return true, fmt.Errorf("%s", clientUpdateText(language, "discover_failed", map[string]string{"error": err.Error()}))
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return true, errors.New(clientUpdateText(language, "discover_http", map[string]string{"status": fmt.Sprint(response.StatusCode)}))
	}
	var discovery cliDiscovery
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&discovery); err != nil {
		return true, fmt.Errorf("%s", clientUpdateText(language, "decode_failed", map[string]string{"error": err.Error()}))
	}
	if !discovery.OK {
		return true, errors.New(clientUpdateText(language, "invalid_discovery", nil))
	}
	if discovery.Data.API.CurrentVersion != "" {
		apiVersion = discovery.Data.API.CurrentVersion
	}
	if apiVersion == "" {
		apiVersion = "v1"
	}
	platform := runtime.GOOS + "-" + runtime.GOARCH
	minimum := strings.TrimSpace(discovery.Data.CLIMinVersion)
	forced := false
	needsUpdate := false
	if minimum != "" {
		minComparison, minComparable := compareClientVersions(currentVersion, minimum)
		if !minComparable || minComparison < 0 {
			forced = true
			needsUpdate = true
			writeClientUpdateAudit("cli.update_forced", map[string]string{"current_version": currentVersion, "minimum": minimum})
			fmt.Fprintln(os.Stderr, clientUpdateText(language, "too_old", map[string]string{"minimum": minimum, "binary": paths.ProjectName}))
		}
	}
	release, available := discovery.Data.CLIVersions[platform]
	available = available && release.Version != "" && release.SHA256 != ""
	if !available {
		if forced {
			return true, errors.New(clientUpdateText(language, "required_binary_missing", nil))
		}
		if updateFlag == "check" {
			if _, err := fmt.Fprintln(os.Stdout, clientUpdateText(language, "no_update_for_platform", nil)); err != nil {
				return true, fmt.Errorf("%s", clientUpdateText(language, "status_write_failed", map[string]string{"error": err.Error()}))
			}
			return true, nil
		}
		return false, nil
	}
	comparison, comparable := compareClientVersions(currentVersion, release.Version)
	needsUpdate = needsUpdate || !comparable || comparison < 0
	if updateFlag == "check" {
		if needsUpdate {
			if _, err := fmt.Fprint(os.Stdout, clientUpdateText(language, "update_available", map[string]string{"version": release.Version, "current": currentVersion})); err != nil {
				return true, fmt.Errorf("%s", clientUpdateText(language, "status_write_failed", map[string]string{"error": err.Error()}))
			}
		} else {
			if _, err := fmt.Fprint(os.Stdout, clientUpdateText(language, "up_to_date", map[string]string{"version": currentVersion})); err != nil {
				return true, fmt.Errorf("%s", clientUpdateText(language, "status_write_failed", map[string]string{"error": err.Error()}))
			}
		}
		return true, nil
	}
	if !needsUpdate && updateFlag != "yes" {
		return false, nil
	}
	if !needsUpdate {
		if _, err := fmt.Fprint(os.Stdout, clientUpdateText(language, "already_current", map[string]string{"version": currentVersion})); err != nil {
			return true, fmt.Errorf("%s", clientUpdateText(language, "status_write_failed", map[string]string{"error": err.Error()}))
		}
		return true, nil
	}
	if forced && updateFlag != "yes" {
		return true, errors.New(clientUpdateText(language, "update_required", nil))
	}
	install := updateFlag == "yes" || configAuto == "true" && !isInteractiveInput()
	if !install {
		if !isInteractiveInput() {
			return false, nil
		}
		fmt.Fprint(os.Stderr, clientUpdateText(language, "install_prompt", map[string]string{"version": release.Version}))
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		install = affirmativeClientUpdate(line, language)
		if !install {
			if forced {
				return true, errors.New(clientUpdateText(language, "update_required", nil))
			}
			return false, nil
		}
	}
	if err := installClientUpdate(client, base, apiVersion, platform, token, release, language); err != nil {
		return true, err
	}
	return true, nil
}

func clientUpdateText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli.client_update."+key, values)
}

func affirmativeClientUpdate(line, language string) bool {
	answer := strings.ToLower(strings.TrimSpace(line))
	if answer == "y" || answer == "yes" {
		return true
	}
	switch language {
	case "es", "it":
		return answer == "s" || answer == "sí" || answer == "si" || answer == "sì"
	case "fr":
		return answer == "o" || answer == "oui"
	case "de":
		return answer == "j" || answer == "ja"
	case "ar":
		return answer == "ن" || answer == "نعم"
	default:
		return false
	}
}

func isInteractiveInput() bool {
	info, err := os.Stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func installClientUpdate(client *http.Client, base *url.URL, apiVersion, platform, token string, release cliRelease, languages ...string) error {
	language := "en"
	if len(languages) > 0 {
		language = languages[0]
	}
	currentPath, err := os.Executable()
	if err != nil {
		return errors.New(clientUpdateText(language, "locate_cli_failed", map[string]string{"error": err.Error()}))
	}
	if resolved, err := filepath.EvalSymlinks(currentPath); err == nil {
		currentPath = resolved
	}
	return installClientUpdateAt(client, base, apiVersion, platform, token, release, os.Getenv("TMPDIR"), currentPath, updater.ReplaceBinary, restartUpdatedClient, language)
}

func installClientUpdateAt(client *http.Client, base *url.URL, apiVersion, platform, token string, release cliRelease, tempRoot, currentPath string, replace func(string, string) error, restart func() error, languages ...string) error {
	language := "en"
	if len(languages) > 0 {
		language = languages[0]
	}
	if base == nil {
		return errors.New(clientUpdateText(language, "download_url_missing", nil))
	}
	if base.Scheme != "https" {
		return errors.New(clientUpdateText(language, "binary_download_https", nil))
	}
	if currentPath == "" || replace == nil || restart == nil {
		return errors.New(clientUpdateText(language, "install_dependencies_missing", nil))
	}
	filename := paths.ProjectName + "-cli-" + platform
	if runtime.GOOS == "windows" {
		filename += ".exe"
	}
	downloadURL := *base
	downloadURL.Path = strings.TrimRight(base.Path, "/") + "/api/" + apiVersion + "/cli/binaries/" + filename
	response, err := clientUpdateTransferRequest(client, downloadURL.String(), token)
	if err != nil {
		return errors.New(clientUpdateText(language, "download_failed", map[string]string{"error": err.Error()}))
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return errors.New(clientUpdateText(language, "download_http", map[string]string{"status": fmt.Sprint(response.StatusCode)}))
	}
	if tempRoot == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return errors.New(clientUpdateText(language, "home_directory_failed", map[string]string{"error": err.Error()}))
		}
		tempRoot = filepath.Join(home, ".local", "tmp")
	}
	runDir := filepath.Join(tempRoot, paths.ProjectOrg, paths.ProjectName, "runs")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return errors.New(clientUpdateText(language, "update_directory_create_failed", map[string]string{"error": err.Error()}))
	}
	if err := os.Chmod(runDir, 0o700); err != nil {
		return errors.New(clientUpdateText(language, "update_directory_secure_failed", map[string]string{"error": err.Error()}))
	}
	tmp, err := os.CreateTemp(runDir, "cli.update-*.tmp")
	if err != nil {
		return errors.New(clientUpdateText(language, "temp_create_failed", map[string]string{"error": err.Error()}))
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := io.Copy(tmp, io.LimitReader(response.Body, 256<<20)); err != nil {
		_ = tmp.Close()
		return errors.New(clientUpdateText(language, "write_failed", map[string]string{"error": err.Error()}))
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return errors.New(clientUpdateText(language, "sync_failed", map[string]string{"error": err.Error()}))
	}
	if err := tmp.Close(); err != nil {
		return errors.New(clientUpdateText(language, "close_failed", map[string]string{"error": err.Error()}))
	}
	if err := updater.VerifyChecksum(tmpPath, release.SHA256); err != nil {
		writeClientUpdateAudit("cli.update_checksum_invalid", map[string]string{"old_version": Version, "new_version": release.Version, "platform": platform})
		return errors.New(clientUpdateText(language, "checksum_failed", map[string]string{"error": err.Error()}))
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tmpPath, 0o755); err != nil {
			return errors.New(clientUpdateText(language, "permissions_failed", map[string]string{"error": err.Error()}))
		}
	}
	if err := replace(currentPath, tmpPath); err != nil {
		if errors.Is(err, os.ErrPermission) || strings.Contains(strings.ToLower(err.Error()), "permission denied") {
			return errors.New(clientUpdateText(language, "permission_denied", map[string]string{"path": currentPath}))
		}
		return errors.New(clientUpdateText(language, "replace_failed", map[string]string{"error": err.Error()}))
	}
	if err := os.Setenv("CASMAN_CLI_UPDATE_COMPLETED", strings.Join([]string{Version, release.Version, platform}, "\t")); err != nil {
		return errors.New(clientUpdateText(language, "restart_marker_failed", map[string]string{"error": err.Error()}))
	}
	if err := restart(); err != nil {
		return errors.New(clientUpdateText(language, "restart_failed", map[string]string{"error": err.Error()}))
	}
	return nil
}

func isLoopbackHTTP(serverURL *url.URL) bool {
	if serverURL == nil || serverURL.Scheme != "http" || serverURL.User != nil {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(serverURL.Hostname()), ".")
	if host == "localhost" {
		return true
	}
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}

func recordCompletedClientUpdate() {
	marker := os.Getenv("CASMAN_CLI_UPDATE_COMPLETED")
	if marker == "" {
		return
	}
	_ = os.Unsetenv("CASMAN_CLI_UPDATE_COMPLETED")
	parts := strings.Split(marker, "\t")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return
	}
	writeClientUpdateAudit("cli.update_completed", map[string]string{"old_version": parts[0], "new_version": parts[1], "platform": parts[2]})
}

func clientUpdateRequest(client *http.Client, method, target, token string) (*http.Response, error) {
	request, err := http.NewRequest(method, target, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", paths.ProjectName+"-cli/"+Version)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	return client.Do(request)
}

func writeClientUpdateAudit(event string, fields map[string]string) {
	parts := []string{time.Now().UTC().Format(time.RFC3339Nano), event}
	for _, key := range []string{"old_version", "new_version", "platform", "current_version", "minimum"} {
		if value := fields[key]; value != "" {
			parts = append(parts, key+"="+value)
		}
	}
	line := strings.Join(parts, " ")
	fmt.Fprintln(os.Stderr, line)
	path, err := defaultClientLogFile()
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	if permissions.VerifyOwner(filepath.Dir(path)) != nil {
		return
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || permissions.VerifyOwner(path) != nil {
			return
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintln(file, line)
	_ = file.Close()
}
