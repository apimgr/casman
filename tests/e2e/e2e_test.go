//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/securityreport"
	serverstore "github.com/apimgr/casman/src/server/store"
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	cdppage "github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
	"github.com/chromedp/chromedp/remote"
	xhtml "golang.org/x/net/html"
	"gopkg.in/yaml.v3"
)

var (
	baseURL                     string
	browserURL                  string
	browserWS                   string
	artifactDir                 string
	e2eServer                   *os.Process
	operatorToken               string
	expectedConfigReloadFailure string
)

func captchaAnswerFromHTML(content string) (int, bool) {
	document, err := xhtml.Parse(strings.NewReader(content))
	if err != nil {
		return 0, false
	}
	var challenge string
	var findLabel func(*xhtml.Node)
	findLabel = func(node *xhtml.Node) {
		if challenge != "" {
			return
		}
		if node.Type == xhtml.ElementNode && node.Data == "label" {
			for _, attribute := range node.Attr {
				if attribute.Key == "for" && attribute.Val == "captcha" {
					var collectText func(*xhtml.Node)
					collectText = func(child *xhtml.Node) {
						if child.Type == xhtml.TextNode {
							challenge += child.Data
						}
						for descendant := child.FirstChild; descendant != nil; descendant = descendant.NextSibling {
							collectText(descendant)
						}
					}
					collectText(node)
					return
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			findLabel(child)
		}
	}
	findLabel(document)
	parts := regexp.MustCompile(`([0-9]+)\s*([+-])\s*([0-9]+)`).FindStringSubmatch(challenge)
	if len(parts) != 4 {
		return 0, false
	}
	left, leftErr := strconv.Atoi(parts[1])
	right, rightErr := strconv.Atoi(parts[3])
	if leftErr != nil || rightErr != nil {
		return 0, false
	}
	if parts[2] == "-" {
		return left - right, true
	}
	return left + right, true
}

func hasUnexpectedConfigReloadFailure(logData, expected string) bool {
	for _, line := range strings.Split(logData, "\n") {
		if strings.Contains(line, "configuration reload failed:") &&
			(expected == "" || !strings.HasSuffix(line, expected)) {
			return true
		}
	}
	return false
}

func TestUnexpectedConfigReloadFailureDetection(t *testing.T) {
	const expected = "configuration reload failed: lstat /test/data/assets: not a directory"
	tests := []struct {
		name     string
		log      string
		expected string
		want     bool
	}{
		{name: "no failure", log: "server started", expected: expected, want: false},
		{name: "expected filesystem probe", log: "WARN: " + expected, expected: expected, want: false},
		{name: "unexpected path", log: "WARN: configuration reload failed: lstat /other/assets: not a directory", expected: expected, want: true},
		{name: "unexpected failure detail", log: "WARN: " + expected + " after retry", expected: expected, want: true},
		{name: "no expected failure", log: "WARN: configuration reload failed: unexpected", want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hasUnexpectedConfigReloadFailure(test.log, test.expected); got != test.want {
				t.Fatalf("hasUnexpectedConfigReloadFailure() = %t, want %t", got, test.want)
			}
		})
	}
}

func browserCookie(ctx context.Context, name string) (*network.Cookie, error) {
	target := chromedp.FromContext(ctx).Target
	result, err := cdp.Call(ctx, target, network.GetCookies, network.GetCookiesParams{URLs: []string{browserURL}})
	if err != nil {
		return nil, err
	}
	for _, cookie := range result.Cookies {
		if cookie.Name == name {
			return cookie, nil
		}
	}
	return nil, nil
}

//go:embed vendor/axe.min.js
var axeCoreScript string

func assertAxeWCAG21AA(t *testing.T, ctx context.Context, state string) {
	t.Helper()
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[chromedp.Void](axeCoreScript)); err != nil {
		t.Fatalf("inject axe-core for %s: %v", state, err)
	}
	violations, err := chromedp.Run(ctx, chromedp.Evaluate[string](`axe.run(document, {runOnly: {type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']}}).then(results => JSON.stringify(results.violations.map(v => ({id: v.id, impact: v.impact, nodes: v.nodes.map(n => n.target.join(' '))}))))`, chromedp.EvalAwaitPromise))
	if err != nil {
		t.Fatalf("axe-core audit for %s: %v", state, err)
	}
	var findings []struct {
		ID     string   `json:"id"`
		Impact string   `json:"impact"`
		Nodes  []string `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(violations), &findings); err != nil {
		t.Fatalf("decode axe-core result for %s: %v", state, err)
	}
	for _, finding := range findings {
		t.Errorf("axe-core %s impact=%s for %s: %v", finding.ID, finding.Impact, state, finding.Nodes)
	}
}

var part16BrowserReviewRoutes = []string{
	"/", "/browse", "/search?q=ls", "/search?q=casman-e2e-no-matches", "/man/ls", "/compare/ls", "/whatis/ls", "/apropos?q=files", "/apropos?q=casman-e2e-no-matches",
	"/server/about", "/server/dpo", "/server/privacy", "/server/contact", "/server/help",
	"/server/help/mcp", "/server/terms", "/server/security", "/server/security/policy",
	"/server/security/thanks", "/server/security/report/sec_0000000000000000?token=invalid", "/server/preferences", "/server/preferences/sync", "/server/preferences/tokens", "/server/preferences/bookmarks", "/server/healthz", "/healthz",
	"/server/docs/swagger", "/server/docs/graphql", "/__e2e_missing_page__", "/debug/error500",
}

func TestMain(m *testing.M) {
	binary := os.Getenv("CASMAN_E2E_BINARY")
	artifactDir = os.Getenv("CASMAN_E2E_ARTIFACT_DIR")
	appHost := strings.Fields(os.Getenv("CASMAN_E2E_APP_HOST"))
	browserHost := strings.TrimSpace(os.Getenv("CASMAN_E2E_BROWSER_HOST"))
	browserWS = os.Getenv("CASMAN_E2E_BROWSER_WS")
	if binary == "" || artifactDir == "" || len(appHost) == 0 || browserWS == "" {
		fmt.Fprintln(os.Stderr, "E2E runner variables are incomplete")
		os.Exit(2)
	}
	if err := os.MkdirAll(artifactDir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	port, err := availablePort()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	e2eHost := config.ProjectName + ".localhost"
	defaultTransport := http.DefaultTransport.(*http.Transport)
	dialContext := defaultTransport.DialContext
	if dialContext == nil {
		dialContext = (&net.Dialer{}).DialContext
	}
	defaultTransport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, splitErr := net.SplitHostPort(address)
		if splitErr == nil && strings.EqualFold(host, e2eHost) {
			address = net.JoinHostPort("127.0.0.1", port)
		}
		return dialContext(ctx, network, address)
	}
	baseURL = "http://" + net.JoinHostPort(e2eHost, strconv.Itoa(port))
	if browserHost == "" {
		browserHost = e2eHost
	}
	browserURL = "http://" + net.JoinHostPort(browserHost, strconv.Itoa(port))
	configDir := filepath.Join(artifactDir, "config")
	dataDir := filepath.Join(artifactDir, "data")
	cacheDir := filepath.Join(artifactDir, "cache")
	for _, dir := range []string{configDir, dataDir, cacheDir, filepath.Join(artifactDir, "logs"), filepath.Join(artifactDir, "backup")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}
	privacyConfigDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(privacyConfigDir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := os.WriteFile(filepath.Join(privacyConfigDir, "90-e2e-privacy.yml"), []byte("server:\n  healthz:\n    root:\n      enabled: true\n  privacy:\n    data:\n      sold: true\n      stored_on_server: true\n  pages:\n    contact:\n      enabled: true\n  rate_limit:\n    read:\n      requests: 50000\n      window: 60\n    write:\n      requests: 50000\n      window: 60\n    strict:\n      requests: 50000\n      window: 60\n    auth_failures:\n      requests: 50000\n      window: 60\n    global_burst: 50000\n"), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := os.WriteFile(filepath.Join(privacyConfigDir, "85-e2e-maintenance.yml"), []byte("server:\n  maintenance:\n    self_healing:\n      retry_interval: 1s\n      max_attempts: 20\n"), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := os.WriteFile(filepath.Join(privacyConfigDir, "80-e2e-cli.yml"), []byte("cli:\n  binary_download:\n    dir: \"{data_dir}/cli\"\n    require_auth: false\n"), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	cliDir := filepath.Join(dataDir, "cli")
	if err := os.MkdirAll(cliDir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	binaryName := config.ProjectName + "-cli-linux-amd64"
	binaryBytes := []byte{0x00, 0x01, 0x02, 0xff, 0x43, 0x41, 0x53}
	if err := os.WriteFile(filepath.Join(cliDir, binaryName), binaryBytes, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	binaryHash := sha256.Sum256(binaryBytes)
	if err := os.WriteFile(filepath.Join(cliDir, "version.txt"), []byte("1.2.3\n"), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	checksum := hex.EncodeToString(binaryHash[:]) + "  " + binaryName + "\n"
	if err := os.WriteFile(filepath.Join(cliDir, "sha256.txt"), []byte(checksum), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	logFile, err := os.OpenFile(filepath.Join(artifactDir, "server.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	cmd := exec.Command(binary,
		"--config", configDir,
		"--data", dataDir,
		"--cache", cacheDir,
		"--log", filepath.Join(artifactDir, "logs"),
		"--backup", filepath.Join(artifactDir, "backup"),
		"--address", "0.0.0.0",
		"--port", strconv.Itoa(port),
		"--mode", "development",
		"--debug",
	)
	cmd.Env = append(os.Environ(), "DOMAIN="+e2eHost, "XDG_CACHE_HOME="+cacheDir, "SMTP_HOST=127.0.0.1", "SMTP_PORT=1")
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	e2eServer = cmd.Process
	if err := waitForServer(cmd, logFile, net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		_ = logFile.Close()
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	operatorToken, err = readOperatorToken(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		_ = logFile.Close()
		fmt.Fprintln(os.Stderr, "E2E server operator credential is unavailable")
		os.Exit(2)
	}
	code := m.Run()
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
	_ = logFile.Close()
	if code == 0 {
		logData, err := os.ReadFile(filepath.Join(artifactDir, "server.log"))
		if err != nil {
			fmt.Fprintln(os.Stderr, "E2E server log could not be checked")
			code = 1
		} else if hasUnexpectedConfigReloadFailure(string(logData), expectedConfigReloadFailure) {
			fmt.Fprintln(os.Stderr, "E2E server logged an unexpected configuration reload failure")
			code = 1
		}
	}
	os.Exit(code)
}

func readOperatorToken(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		return "", err
	}
	server, ok := values["server"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("server secrets are missing")
	}
	token, _ := server["operator_token"].(string)
	if token == "" {
		return "", fmt.Errorf("operator credential is missing")
	}
	return token, nil
}

func availablePort() (int, error) {
	if configured := os.Getenv("CASMAN_E2E_PORT"); configured != "" {
		port, err := strconv.Atoi(configured)
		if err != nil || port < 1 || port > 65535 {
			return 0, fmt.Errorf("invalid CASMAN_E2E_PORT %q", configured)
		}
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			return 0, fmt.Errorf("CASMAN_E2E_PORT %d is unavailable: %w", port, err)
		}
		_ = listener.Close()
		return port, nil
	}
	for port := 64000; port <= 64999; port++ {
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		_ = listener.Close()
		return port, nil
	}
	return 0, fmt.Errorf("no free E2E port in 64000–64999")
}

func TestCLIBinaryRoutePreservesBytesForTextClients(t *testing.T) {
	binaryName := config.ProjectName + "-cli-linux-amd64"
	want := []byte{0x00, 0x01, 0x02, 0xff, 0x43, 0x41, 0x53}
	for _, test := range []struct {
		name      string
		accept    string
		userAgent string
	}{
		{name: "text Accept", accept: "text/plain", userAgent: "Mozilla/5.0"},
		{name: "HTTP tool", accept: "*/*", userAgent: "curl/8.0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodGet, baseURL+"/api/v1/cli/binaries/"+binaryName, nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Accept", test.accept)
			request.Header.Set("User-Agent", test.userAgent)
			response, err := (&http.Client{Timeout: 15 * time.Second}).Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			got, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/octet-stream" || string(got) != string(want) {
				t.Fatalf("binary response = (%d, %q, %x), want verified bytes %x", response.StatusCode, response.Header.Get("Content-Type"), got, want)
			}
		})
	}
	response := getPage(t, "/api/v1/cli/binaries/"+binaryName+".txt", "text/plain")
	if response.status != http.StatusNotFound || !strings.HasPrefix(response.header.Get("Content-Type"), "text/plain") || !strings.Contains(response.body, "Error: NOT_FOUND:") {
		t.Fatalf("binary .txt response = (%d, %q, %q)", response.status, response.header.Get("Content-Type"), response.body)
	}
}

func waitForServer(cmd *exec.Cmd, logFile *os.File, address string) error {
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if cmd.ProcessState != nil {
			return fmt.Errorf("E2E server exited before becoming ready; see server.log")
		}
		conn, err := net.DialTimeout("tcp", address, time.Second)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	_ = logFile.Sync()
	return fmt.Errorf("E2E server did not become ready; see server.log")
}

type pageResponse struct {
	status int
	body   string
	header http.Header
}

func getPage(t *testing.T, path string, accept string) pageResponse {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, baseURL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	response, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return pageResponse{status: response.StatusCode, body: string(body), header: response.Header}
}

func TestSSRManPageAndFormats(t *testing.T) {
	page := getPage(t, "/man/ls", "text/html")
	if page.status != http.StatusOK || !strings.Contains(page.body, `<h1 class="page-title" id="manpage-heading">ls(`) || !strings.Contains(page.body, "<title>") {
		t.Fatalf("man page SSR did not render real page content: status=%d body=%q", page.status, page.body[:min(len(page.body), 240)])
	}
	if page.header.Get("Cache-Control") != "no-store" || page.header.Get("X-Offline-Cache") != "" || strings.Contains(page.body, `name="offline-variant"`) {
		t.Errorf("man page with its own export form was marked for offline caching: cache-control=%q offline=%q", page.header.Get("Cache-Control"), page.header.Get("X-Offline-Cache"))
	}
	if response := getPage(t, "/man/ls.unknown", "text/html"); response.status != http.StatusNotFound {
		t.Errorf("unknown man page format status = %d, want %d", response.status, http.StatusNotFound)
	}
	for _, route := range []string{"/man/ls.txt", "/man/ls.md", "/man/ls.raw", "/man/ls.json"} {
		response := getPage(t, route, "")
		if response.status != http.StatusOK || !strings.Contains(strings.ToLower(response.body), "ls") {
			t.Errorf("GET %s: status=%d, response does not contain page data", route, response.status)
		}
	}
	for _, route := range []struct {
		path        string
		contentType string
		bodyPrefix  string
	}{
		{path: "/man/ls.pdf", contentType: "application/pdf", bodyPrefix: "%PDF-"},
		{path: "/man/ls.epub", contentType: "application/epub+zip", bodyPrefix: "PK"},
		{path: "/man/ls.shtml", contentType: "text/html", bodyPrefix: "<!doctype html>"},
	} {
		accept := ""
		if route.contentType == "text/html" {
			accept = "text/html"
		}
		response := getPage(t, route.path, accept)
		if response.status != http.StatusOK {
			t.Errorf("GET %s: status=%d, want %d", route.path, response.status, http.StatusOK)
			continue
		}
		if contentType := response.header.Get("Content-Type"); !strings.HasPrefix(contentType, route.contentType) {
			t.Errorf("GET %s Content-Type = %q, want prefix %q", route.path, contentType, route.contentType)
		}
		if !strings.HasPrefix(strings.ToLower(response.body), strings.ToLower(route.bodyPrefix)) {
			t.Errorf("GET %s body does not start with %q", route.path, route.bodyPrefix)
		}
	}
}

func TestLinuxManPageRendersConditionalLicenseHeader(t *testing.T) {
	page := getPage(t, "/man/linux/1/intro", "text/html")
	if page.status != http.StatusOK {
		t.Fatalf("Linux man page status = %d, want %d", page.status, http.StatusOK)
	}
	for _, expected := range []string{
		"Original source notice",
		"Copyright 2007, Michael Kerrisk",
		"SPDX-License-Identifier: Linux-man-pages-copyleft",
	} {
		if !strings.Contains(page.body, expected) {
			t.Errorf("rendered Linux man page is missing preserved source header text %q", expected)
		}
	}
}

func TestSSRServerPagesAndDiscovery(t *testing.T) {
	routes := []struct {
		path string
		text string
	}{
		{"/", "Search"},
		{"/browse", "Browse"},
		{"/search?q=ls", "Search Results"},
		{"/compare/ls", "Compare"},
		{"/whatis/ls", "ls"},
		{"/apropos?q=files", "Apropos"},
		{"/server/about", "About casman"},
		{"/server/dpo", "Data Protection Officer"},
		{"/server/privacy", "Privacy"},
		{"/server/contact", "Contact"},
		{"/server/help", "Help"},
		{"/server/help/mcp", "MCP integration"},
		{"/server/terms", "Terms"},
		{"/server/security", "Security"},
		{"/server/security/policy", "Security disclosure policy"},
		{"/server/security/thanks", "Acknowledgments"},
		{"/server/preferences", "Preferences"},
		{"/server/preferences/sync", "Export preferences"},
		{"/server/preferences/tokens", "Owner tokens"},
		{"/server/preferences/bookmarks", "Bookmarks"},
		{"/server/healthz", "Health"},
		{"/healthz", "Health"},
		{"/server/docs/swagger", "API Documentation"},
		{"/server/docs/graphql", "GraphQL API"},
		{"/sitemap.xml", "urlset"},
		{"/feed.xml", "feed"},
	}
	for _, route := range routes {
		t.Run(route.path, func(t *testing.T) {
			response := getPage(t, route.path, "text/html")
			if response.status != http.StatusOK || !strings.Contains(strings.ToLower(response.body), strings.ToLower(route.text)) {
				t.Errorf("GET %s: status=%d, missing %q", route.path, response.status, route.text)
			}
			if strings.Contains(response.header.Get("Content-Type"), "text/html") {
				for _, expected := range []string{"<title>", `name="viewport"`, `charset="utf-8"`, `<html lang="`} {
					if !strings.Contains(strings.ToLower(response.body), expected) {
						t.Errorf("GET %s: SSR response missing %s", route.path, expected)
					}
				}
				if strings.Contains(response.body, `class="skip-link"`) && (!strings.Contains(response.body, `href="#main-content"`) || !strings.Contains(response.body, `id="main-content"`)) {
					t.Errorf("GET %s: skip link does not target the main landmark", route.path)
				}
			}
			if route.path == "/sitemap.xml" || route.path == "/feed.xml" {
				return
			}
			negotiatedPath := route.path
			if route.path == "/server/docs/graphql" {
				negotiatedPath += "?" + url.Values{"query": {"{ __typename }"}}.Encode()
			}
			plain := getPage(t, negotiatedPath, "text/plain")
			if plain.status != http.StatusOK || !strings.HasPrefix(plain.header.Get("Content-Type"), "text/plain") || strings.TrimSpace(plain.body) == "" {
				t.Errorf("GET %s with text/plain: status=%d content-type=%q body=%q", negotiatedPath, plain.status, plain.header.Get("Content-Type"), plain.body[:min(len(plain.body), 200)])
			}
			jsonResponse := getPage(t, negotiatedPath, "application/json")
			if route.path == "/server/preferences/tokens" {
				if jsonResponse.status != http.StatusNotAcceptable {
					t.Errorf("GET %s with application/json: status=%d, want %d because its JSON mirror requires an owner token", negotiatedPath, jsonResponse.status, http.StatusNotAcceptable)
				}
				return
			}
			if jsonResponse.status != http.StatusOK || !strings.HasPrefix(jsonResponse.header.Get("Content-Type"), "application/json") {
				t.Errorf("GET %s with application/json: status=%d content-type=%q body=%q", negotiatedPath, jsonResponse.status, jsonResponse.header.Get("Content-Type"), jsonResponse.body[:min(len(jsonResponse.body), 200)])
			} else if !json.Valid([]byte(jsonResponse.body)) {
				t.Errorf("GET %s returned invalid JSON: %q", negotiatedPath, jsonResponse.body[:min(len(jsonResponse.body), 200)])
			}
		})
	}
	llms := getPage(t, "/llms.txt", "text/plain")
	if llms.status != http.StatusOK || !strings.Contains(llms.body, "GET /api/v1/server/healthz") {
		t.Fatalf("LLMs discovery: status=%d, missing public health route", llms.status)
	}
	for _, line := range strings.Split(llms.body, "\n") {
		if !strings.HasPrefix(line, "- ") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "- "))
		if len(fields) < 2 {
			continue
		}
		method, path := fields[0], fields[1]
		if method == http.MethodHead || strings.Contains(path, "/metrics") || path == "/api/mcp" || path == "/mcp" {
			t.Errorf("LLMs discovery exposes an unlisted route %q", line)
		}
	}
	for _, expected := range []string{"POST /api/v1/server/mcp", "GET /api/v1/server/preferences/tokens", "POST /api/v1/server/preferences/tokens/primary"} {
		if !strings.Contains(llms.body, expected) {
			t.Errorf("LLMs discovery is missing documented API operation %q", expected)
		}
	}
	missingGraphQLQuery := getPage(t, "/api/v1/server/graphql", "application/json")
	if missingGraphQLQuery.status != http.StatusUnprocessableEntity || missingGraphQLQuery.header.Get("Content-Type") != "application/graphql-response+json; charset=utf-8" || !strings.Contains(missingGraphQLQuery.body, "Missing required query parameter: query") {
		t.Errorf("GraphQL request without query = (%d, %q, %q), want 422 GraphQL response JSON", missingGraphQLQuery.status, missingGraphQLQuery.header.Get("Content-Type"), missingGraphQLQuery.body)
	}
}

func TestCCPAOptOutUsesCSRFProtectedNoJavaScriptForm(t *testing.T) {
	page := getPage(t, "/server/privacy", "text/html")
	if page.status != http.StatusOK || !strings.Contains(page.body, `id="ccpa-opt-out"`) || !strings.Contains(page.body, `action="/server/ccpa"`) {
		t.Fatalf("privacy page omitted the CCPA opt-out form: status=%d", page.status)
	}
	csrfMatch := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(page.body)
	if len(csrfMatch) != 2 {
		t.Fatal("privacy page omitted its CSRF token")
	}
	var csrfCookie *http.Cookie
	for _, cookie := range (&http.Response{Header: page.header}).Cookies() {
		if cookie.Name == "csrf_token" {
			csrfCookie = cookie
			break
		}
	}
	if csrfCookie == nil || csrfCookie.Value != csrfMatch[1] {
		t.Fatal("privacy page CSRF cookie and hidden token do not match")
	}
	form := url.Values{"choice": {"opt-out"}, "csrf_token": {csrfMatch[1]}}
	request, err := http.NewRequest(http.MethodPost, baseURL+"/server/ccpa", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrfCookie)
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/server/privacy#ccpa-opt-out" {
		t.Fatalf("CCPA opt-out POST status=%d location=%q", response.StatusCode, response.Header.Get("Location"))
	}
	for _, cookie := range response.Cookies() {
		if cookie.Name == "ccpa_opt_out" && cookie.Value == "true" {
			return
		}
	}
	t.Fatal("CCPA opt-out POST did not set the browser-local opt-out cookie")
}

func TestCCPAOptInClearsOptOutCookie(t *testing.T) {
	page := getPage(t, "/server/privacy", "text/html")
	if page.status != http.StatusOK {
		t.Fatalf("privacy page status = %d", page.status)
	}
	csrfMatch := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(page.body)
	if len(csrfMatch) != 2 {
		t.Fatal("privacy page omitted its CSRF token")
	}
	var csrfCookie *http.Cookie
	for _, cookie := range (&http.Response{Header: page.header}).Cookies() {
		if cookie.Name == "csrf_token" {
			csrfCookie = cookie
			break
		}
	}
	if csrfCookie == nil || csrfCookie.Value != csrfMatch[1] {
		t.Fatal("privacy page CSRF cookie and hidden token do not match")
	}
	form := url.Values{"choice": {"opt-in"}, "csrf_token": {csrfMatch[1]}}
	request, err := http.NewRequest(http.MethodPost, baseURL+"/server/ccpa", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrfCookie)
	request.AddCookie(&http.Cookie{Name: "ccpa_opt_out", Value: "true", Path: "/"})
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/server/privacy#ccpa-opt-out" {
		t.Fatalf("CCPA opt-in POST status=%d location=%q", response.StatusCode, response.Header.Get("Location"))
	}
	for _, cookie := range response.Cookies() {
		if cookie.Name == "ccpa_opt_out" && cookie.MaxAge < 0 {
			return
		}
	}
	t.Fatal("CCPA opt-in POST did not expire the browser-local opt-out cookie")
}

func TestConsentBannerUsesServerPostWithoutJavaScript(t *testing.T) {
	page := getPage(t, "/browse", "text/html")
	if page.status != http.StatusOK || !strings.Contains(page.body, `id="cookie-consent"`) || !strings.Contains(page.body, `action="/server/consent"`) {
		t.Fatalf("first visit omitted consent banner: status=%d", page.status)
	}
	if !strings.Contains(page.body, `href="/server/privacy#cookie-preferences"`) {
		t.Fatal("consent manage link has no-JavaScript preferences fallback")
	}
	privacyPage := getPage(t, "/server/privacy", "text/html")
	if privacyPage.status != http.StatusOK || !strings.Contains(privacyPage.body, `id="cookie-preferences"`) || !strings.Contains(privacyPage.body, `action="/server/consent"`) || !strings.Contains(privacyPage.body, `name="choice" value="save"`) {
		t.Fatalf("privacy page omitted granular consent fallback form: status=%d", privacyPage.status)
	}
	privacyCSRF := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(privacyPage.body)
	if len(privacyCSRF) != 2 {
		t.Fatal("privacy consent form omitted its CSRF token")
	}
	var privacyCSRFCookie *http.Cookie
	for _, cookie := range (&http.Response{Header: privacyPage.header}).Cookies() {
		if cookie.Name == "csrf_token" {
			privacyCSRFCookie = cookie
			break
		}
	}
	if privacyCSRFCookie == nil || privacyCSRFCookie.Value != privacyCSRF[1] {
		t.Fatal("privacy consent form CSRF cookie and hidden token do not match")
	}
	fallbackForm := url.Values{"choice": {"save"}, "consent_preferences": {"on"}, "csrf_token": {privacyCSRF[1]}}
	fallbackRequest, err := http.NewRequest(http.MethodPost, baseURL+"/server/consent", strings.NewReader(fallbackForm.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	fallbackRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	fallbackRequest.AddCookie(privacyCSRFCookie)
	fallbackClient := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	fallbackResponse, err := fallbackClient.Do(fallbackRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer fallbackResponse.Body.Close()
	if fallbackResponse.StatusCode != http.StatusSeeOther {
		t.Fatalf("privacy consent fallback status=%d", fallbackResponse.StatusCode)
	}
	var fallbackConsentCookie *http.Cookie
	for _, cookie := range fallbackResponse.Cookies() {
		if cookie.Name == "cookie_consent" {
			fallbackConsentCookie = cookie
			break
		}
	}
	if fallbackConsentCookie == nil {
		t.Fatal("privacy consent fallback did not set cookie_consent")
	}
	fallbackConsentJSON, err := url.PathUnescape(fallbackConsentCookie.Value)
	var fallbackConsent struct{ Essential, Preferences, Analytics bool }
	if err != nil || json.Unmarshal([]byte(fallbackConsentJSON), &fallbackConsent) != nil || !fallbackConsent.Essential || !fallbackConsent.Preferences || fallbackConsent.Analytics {
		t.Fatalf("privacy consent fallback saved the wrong categories: %q", fallbackConsentCookie.Value)
	}
	csrfMatch := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(page.body)
	if len(csrfMatch) != 2 {
		t.Fatal("consent banner omitted its CSRF token")
	}
	var csrfCookie *http.Cookie
	for _, cookie := range (&http.Response{Header: page.header}).Cookies() {
		if cookie.Name == "csrf_token" {
			csrfCookie = cookie
			break
		}
	}
	if csrfCookie == nil || csrfCookie.Value != csrfMatch[1] {
		t.Fatal("consent banner CSRF cookie and hidden token do not match")
	}
	form := url.Values{"choice": {"accept"}, "csrf_token": {csrfMatch[1]}}
	request, err := http.NewRequest(http.MethodPost, baseURL+"/server/consent", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrfCookie)
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/" {
		t.Fatalf("consent POST status=%d location=%q", response.StatusCode, response.Header.Get("Location"))
	}
	var consentCookie *http.Cookie
	for _, cookie := range response.Cookies() {
		if cookie.Name == "cookie_consent" {
			consentCookie = cookie
			break
		}
	}
	if consentCookie == nil {
		t.Fatal("consent POST did not set cookie_consent")
	}
	value, err := url.PathUnescape(consentCookie.Value)
	var consent struct {
		Essential, Preferences, Analytics bool
		Timestamp                         int64
	}
	if err != nil || json.Unmarshal([]byte(value), &consent) != nil || !consent.Essential || !consent.Preferences || !consent.Analytics || consent.Timestamp <= 0 {
		t.Fatalf("server consent cookie is invalid: %q", consentCookie.Value)
	}
	returning, err := http.NewRequest(http.MethodGet, baseURL+"/browse", nil)
	if err != nil {
		t.Fatal(err)
	}
	returning.AddCookie(consentCookie)
	returningResponse, err := client.Do(returning)
	if err != nil {
		t.Fatal(err)
	}
	defer returningResponse.Body.Close()
	body, err := io.ReadAll(returningResponse.Body)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), `id="cookie-consent"`) {
		t.Fatal("valid server consent did not suppress the banner on a later request")
	}
}

func TestConsentManageDialogSavesGranularChoices(t *testing.T) {
	ctx, _ := newBrowser(t, false)
	if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/browse"), chromedp.WaitVisible("#cookie-consent")); err != nil {
		t.Fatalf("open first-visit consent banner: %v", err)
	}
	if err := chromedp.Do(ctx, chromedp.Click(`#cookie-consent [data-js-cookie-preferences]`), chromedp.WaitVisible("#cookie-preferences-modal[open]")); err != nil {
		t.Fatalf("open granular consent dialog: %v", err)
	}
	assertAxeWCAG21AA(t, ctx, "open cookie preferences dialog")
	initialFocus, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const dialog = document.querySelector('#cookie-preferences-modal');
		return Boolean(dialog && dialog.matches(':modal') && dialog.contains(document.activeElement));
	})()`))
	if err != nil || !initialFocus {
		t.Fatalf("consent dialog did not take initial focus: focused=%t, error=%v", initialFocus, err)
	}
	focusedSave, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const save = document.querySelector('#cookie-preferences-save button[type="submit"]');
		if (!save) return false;
		save.focus();
		return document.activeElement === save;
	})()`))
	if err != nil {
		t.Fatalf("focus consent dialog save control: %v", err)
	}
	if !focusedSave {
		t.Fatal("consent dialog save control did not receive focus")
	}
	if err := chromedp.Do(ctx, chromedp.KeyEvent(kb.Tab)); err != nil {
		t.Fatalf("tab forward from the last consent dialog control: %v", err)
	}
	forwardTrapped, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.querySelector('#cookie-preferences-modal').contains(document.activeElement)`))
	if err != nil || !forwardTrapped {
		t.Fatalf("Tab escaped the consent dialog from its last control: focused=%t, error=%v", forwardTrapped, err)
	}
	focusedFirst, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const first = document.querySelector('#cookie-preferences-modal input[name="consent_preferences"]');
		if (!first) return false;
		first.focus();
		return document.activeElement === first;
	})()`))
	if err != nil {
		t.Fatalf("focus first consent dialog control: %v", err)
	}
	if !focusedFirst {
		t.Fatal("first consent dialog control did not receive focus")
	}
	if err := chromedp.Do(ctx, chromedp.KeyEvent(kb.Tab, chromedp.KeyModifiers(chromedp.ModifierShift))); err != nil {
		t.Fatalf("tab backward from the first consent dialog control: %v", err)
	}
	backwardTrapped, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.querySelector('#cookie-preferences-modal').contains(document.activeElement)`))
	if err != nil || !backwardTrapped {
		t.Fatalf("Shift+Tab escaped the consent dialog from its first control: focused=%t, error=%v", backwardTrapped, err)
	}
	if err := chromedp.Do(ctx, chromedp.KeyEvent(kb.Escape)); err != nil {
		t.Fatalf("close consent dialog with Escape: %v", err)
	}
	closedAndRestored, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const dialog = document.querySelector('#cookie-preferences-modal');
		const trigger = document.querySelector('#cookie-consent [data-js-cookie-preferences]');
		return Boolean(dialog && !dialog.open && trigger && document.activeElement === trigger);
	})()`))
	if err != nil || !closedAndRestored {
		t.Fatalf("Escape did not close consent settings and restore focus: restored=%t, error=%v", closedAndRestored, err)
	}
	if err := chromedp.Do(ctx, chromedp.Click(`#cookie-consent [data-js-cookie-preferences]`), chromedp.WaitVisible("#cookie-preferences-modal[open]")); err != nil {
		t.Fatalf("reopen granular consent dialog: %v", err)
	}
	controls, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]bool](`(() => {
		const dialog = document.querySelector('#cookie-preferences-modal');
		const form = dialog && dialog.querySelector('form[action="/server/consent"][method="post"]');
		const essential = dialog && dialog.querySelector('input[type="checkbox"][disabled]');
		const preferences = dialog && dialog.querySelector('input[name="consent_preferences"]');
		const analytics = dialog && dialog.querySelector('input[name="consent_analytics"]');
		return {
			postForm: Boolean(form),
			saveChoice: Boolean(form && form.querySelector('input[name="choice"][value="save"]')),
			csrf: Boolean(form && form.querySelector('input[name="csrf_token"]')?.value),
			essentialAlwaysOn: Boolean(essential && essential.checked && essential.disabled),
			preferencesOffered: Boolean(preferences),
			analyticsOffered: Boolean(analytics)
		};
	})()`))
	if err != nil {
		t.Fatalf("inspect granular consent form: %v", err)
	}
	for _, name := range []string{"postForm", "saveChoice", "csrf", "essentialAlwaysOn", "preferencesOffered", "analyticsOffered"} {
		if !controls[name] {
			t.Fatalf("granular consent dialog is missing %s: %v", name, controls)
		}
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
			const preferences = document.querySelector('#cookie-preferences-modal input[name="consent_preferences"]');
			const analytics = document.querySelector('#cookie-preferences-modal input[name="consent_analytics"]');
			preferences.checked = true;
			analytics.checked = false;
			preferences.dispatchEvent(new Event('change', {bubbles: true}));
			analytics.dispatchEvent(new Event('change', {bubbles: true}));
			return true;
		})()`)); err != nil {
		t.Fatalf("set granular consent choices: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Click(`#cookie-preferences-save button[type="submit"]`),
		chromedp.WaitNotPresent("#cookie-consent"),
	); err != nil {
		t.Fatalf("save granular consent choices: %v", err)
	}
	consentCookie, err := browserCookie(ctx, "cookie_consent")
	if err != nil {
		t.Fatalf("read saved granular consent: %v", err)
	}
	if consentCookie == nil {
		t.Fatal("saved granular consent cookie is missing")
	}
	encodedConsent, err := url.PathUnescape(consentCookie.Value)
	if err != nil {
		t.Fatalf("decode saved granular consent cookie: %v", err)
	}
	var consent struct {
		Essential   bool  `json:"essential"`
		Preferences bool  `json:"preferences"`
		Analytics   bool  `json:"analytics"`
		Timestamp   int64 `json:"timestamp"`
	}
	if err := json.Unmarshal([]byte(encodedConsent), &consent); err != nil {
		t.Fatalf("parse saved granular consent cookie: %v", err)
	}
	if !consent.Essential || !consent.Preferences || consent.Analytics || consent.Timestamp <= 0 {
		t.Fatalf("saved consent = %+v, want essential+preferences only", consent)
	}
}

func TestCrawlInternalLinks(t *testing.T) {
	client := &http.Client{Timeout: 15 * time.Second}
	base, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	queue := []string{"/"}
	visited := make(map[string]bool)
	for len(queue) > 0 {
		path := queue[0]
		queue = queue[1:]
		requestURL, err := url.Parse(path)
		if err != nil {
			t.Errorf("invalid internal link %q: %v", path, err)
			continue
		}
		requestURL.Fragment = ""
		requestURL.Host = base.Host
		requestURL.Scheme = base.Scheme
		key := requestURL.String()
		if visited[key] {
			continue
		}
		visited[key] = true
		if len(visited) > 500 {
			t.Fatal("internal link crawl exceeded the 500-page safety limit")
		}
		request, err := http.NewRequest(http.MethodGet, key, nil)
		if err != nil {
			t.Errorf("GET %s: %v", path, err)
			continue
		}
		request.Header.Set("Accept", "text/html")
		response, err := client.Do(request)
		if err != nil {
			t.Errorf("GET %s: %v", path, err)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 4<<20))
		_ = response.Body.Close()
		if readErr != nil {
			t.Errorf("read %s: %v", path, readErr)
			continue
		}
		if response.StatusCode == http.StatusNotFound || response.StatusCode >= http.StatusInternalServerError {
			t.Errorf("internal link %s returned HTTP %d", path, response.StatusCode)
			continue
		}
		if !strings.Contains(response.Header.Get("Content-Type"), "text/html") {
			continue
		}
		document, err := xhtml.Parse(strings.NewReader(string(body)))
		if err != nil {
			t.Errorf("parse %s: %v", path, err)
			continue
		}
		for _, href := range documentLinks(document) {
			link, err := url.Parse(strings.TrimSpace(href))
			if err != nil || link.Scheme != "" && link.Scheme != base.Scheme || link.Host != "" && link.Host != base.Host {
				continue
			}
			if link.Scheme == "" && link.Host == "" && link.Path == "" || link.Scheme != "" && link.Host == "" {
				continue
			}
			resolved := requestURL.ResolveReference(link)
			if resolved.Path == "" {
				resolved.Path = "/"
			}
			queue = append(queue, resolved.RequestURI())
		}
	}
	if len(visited) == 0 {
		t.Fatal("internal link crawl visited no pages")
	}
}

func documentLinks(document *xhtml.Node) []string {
	var links []string
	var visit func(*xhtml.Node)
	visit = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode && node.Data == "a" {
			for _, attribute := range node.Attr {
				if attribute.Key == "href" {
					links = append(links, attribute.Val)
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(document)
	return links
}

func TestDebugErrorPageRequiresOperatorToken(t *testing.T) {
	client := &http.Client{Timeout: 15 * time.Second}
	request, err := http.NewRequest(http.MethodGet, baseURL+"/debug/error500", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated debug route status = %d, want 401", response.StatusCode)
	}
	request, err = http.NewRequest(http.MethodGet, baseURL+"/debug/error500", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer invalid")
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid-token debug route status = %d, want 401", response.StatusCode)
	}
	page := getAuthorizedPage(t, "/debug/error500")
	if page.status != http.StatusInternalServerError || !strings.Contains(page.body, i18n.Translate("en", "errors.server_error")) || !strings.Contains(page.body, "<main") {
		t.Fatalf("authenticated debug error page status/body invalid: status=%d", page.status)
	}
	if strings.Contains(strings.ToLower(page.body), "goroutine ") || strings.Contains(page.body, "runtime/debug.Stack") {
		t.Fatal("debug error response leaked a stack trace")
	}
}

func getAuthorizedPage(t *testing.T, path string) pageResponse {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, baseURL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	request.Header.Set("Accept", "text/html")
	response, err := (&http.Client{Timeout: 15 * time.Second}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return pageResponse{status: response.StatusCode, body: string(body), header: response.Header}
}

func TestDebugErrorPageInAuthenticatedBrowser(t *testing.T) {
	ctx, _ := newBrowser(t, false)
	if err := chromedp.Do(ctx,
		chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{"Authorization": "Bearer " + operatorToken}})
			return err
		}),
		chromedp.Navigate(browserURL+"/debug/error500"),
	); err != nil {
		t.Fatalf("authenticated browser error-page navigation: %v", err)
	}
	body, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.body.innerText`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, i18n.Translate("en", "errors.server_error")) {
		t.Fatalf("authenticated browser did not render the themed 500 page")
	}
}

func TestPWAInstallActionLivesOnlyOnHelpAndUsesStaticGuidance(t *testing.T) {
	ctx, cancel := newBrowser(t, false)
	defer cancel()
	if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/")); err != nil {
		t.Fatalf("navigate to home page: %v", err)
	}
	homeHasNoInstall, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.querySelectorAll('[data-install-action], #install').length === 0 && !document.body.innerText.toLowerCase().includes('install')`))
	if err != nil || !homeHasNoInstall {
		t.Fatalf("home page contains install wording or controls = %t, err=%v", !homeHasNoInstall, err)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/server/help")); err != nil {
		t.Fatalf("navigate to help page: %v", err)
	}
	staticGuidance, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const section = document.querySelector('#install');
		const button = section?.querySelector('[data-install-action]');
		const text = section?.innerText || '';
		return Boolean(section && button && button.hidden &&
			['Chrome', 'Edge', 'Safari on iOS', 'Safari on macOS', 'Firefox on Android', 'Firefox on desktop'].every(name => text.includes(name)) &&
			document.querySelectorAll('[data-install-action]').length === 1);
	})()`))
	if err != nil || !staticGuidance {
		t.Fatalf("help page is missing static browser install instructions or its single hidden action, valid=%t err=%v", staticGuidance, err)
	}
	dispatched, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const event = new Event('beforeinstallprompt', { cancelable: true });
		window.__installPromptCalls = 0;
		event.prompt = () => { window.__installPromptCalls++; return Promise.resolve(); };
		event.userChoice = Promise.resolve({ outcome: 'accepted' });
		window.dispatchEvent(event);
		return event.defaultPrevented && !document.querySelector('[data-install-action]').hidden;
	})()`))
	if err != nil || !dispatched {
		t.Fatalf("native install prompt was not captured on the help page: visible=%t err=%v", dispatched, err)
	}
	clickStarted, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const button = document.querySelector('[data-install-action]');
		button.click();
		return button.disabled;
	})()`))
	if err != nil || !clickStarted {
		t.Fatalf("install action click handler started = %t, err=%v", clickStarted, err)
	}
	if err := chromedp.Do(ctx, chromedp.Sleep(100*time.Millisecond)); err != nil {
		t.Fatalf("wait for accepted install choice: %v", err)
	}
	promptCalled, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`window.__installPromptCalls === 1`))
	if err != nil || !promptCalled {
		t.Fatalf("install prompt calls = %t, err=%v; want exactly one", promptCalled, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`window.dispatchEvent(new Event('appinstalled'))`)); err != nil {
		t.Fatalf("dispatch installed event: %v", err)
	}
	buttonHidden, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.querySelector('[data-install-action]').hidden`))
	if err != nil || !buttonHidden {
		t.Fatalf("appinstalled hides install action = %t, err=%v", buttonHidden, err)
	}
	standaloneRule, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		function containsRule(rules) {
			return [...rules].some(rule => {
				if (rule.conditionText === '(display-mode: standalone)' && [...rule.cssRules].some(child => child.selectorText === '.install-card' && child.style.display === 'none')) return true;
				return rule.cssRules && containsRule(rule.cssRules);
			});
		}
		return [...document.styleSheets].some(sheet => {
			try { return containsRule(sheet.cssRules); } catch (_) { return false; }
		});
	})()`))
	if err != nil || !standaloneRule {
		t.Fatalf("loaded stylesheets include the standalone #install hiding rule = %t, err=%v", standaloneRule, err)
	}

	noScriptCtx, noScriptCancel := newBrowser(t, false)
	defer noScriptCancel()
	if err := browserCDPCall(noScriptCtx, emulation.SetScriptExecutionDisabled, emulation.SetScriptExecutionDisabledParams{Value: true}); err != nil {
		t.Fatalf("disable page scripts: %v", err)
	}
	if err := chromedp.Do(noScriptCtx, chromedp.Navigate(browserURL+"/server/help")); err != nil {
		t.Fatalf("navigate to help page without JavaScript: %v", err)
	}
	noScriptGuidance, err := chromedp.Run(noScriptCtx, chromedp.Evaluate[bool](`(() => {
		const section = document.querySelector('#install');
		return Boolean(section && section.innerText.includes('Chrome') && section.innerText.includes('Firefox on desktop') &&
			section.querySelector('[data-install-action]')?.hidden);
	})()`))
	if err != nil || !noScriptGuidance {
		t.Fatalf("static install instructions are available without JavaScript = %t, err=%v", noScriptGuidance, err)
	}
}

func TestPOSTFormSubmitIsBusyOnceAndCanRetryAfterAJAX(t *testing.T) {
	ctx, cancel := newBrowser(t, false)
	defer cancel()
	if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/")); err != nil {
		t.Fatalf("navigate to home page: %v", err)
	}
	if err := chromedp.Do(ctx, chromedp.Sleep(200*time.Millisecond)); err != nil {
		t.Fatalf("wait for page scripts: %v", err)
	}
	state, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]bool](`(() => {
		const form = document.querySelector('.theme-toggle-form');
		const button = form?.querySelector('button[type="submit"]');
		const script = document.querySelector('script[data-loading-text]');
		if (!form || !button || !script) return { found: false };
		let finish;
		let requests = 0;
		window.fetch = () => {
			requests++;
			return new Promise(resolve => { finish = resolve; });
		};
		form.requestSubmit(button);
		const firstBusy = form.dataset.submitting === 'true' &&
			button.getAttribute('aria-busy') === 'true' &&
			button.getAttribute('aria-disabled') === 'true' &&
			!button.disabled && button.textContent === script.dataset.loadingText;
		form.requestSubmit(button);
		const duplicateBlocked = requests === 1;
		finish(new Response(null, { status: 204 }));
		return new Promise(resolve => window.setTimeout(() => resolve({
			found: true,
			firstBusy,
			duplicateBlocked,
			retryReady: !form.dataset.submitting && !button.hasAttribute('aria-busy') && !button.disabled
		}), 50));
	})()`))
	if err != nil {
		t.Fatalf("evaluate submit button behavior: %v", err)
	}
	for key, valid := range state {
		if !valid {
			t.Errorf("submit button state %q = false", key)
		}
	}
	fallbackBusy, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const form = document.querySelector('#cookie-consent form[action]');
		const button = form?.querySelector('[type="submit"]');
		if (!form || !button) return Promise.resolve(false);
		let nativeSubmit = false;
		window.fetch = () => ({ then: () => ({ catch: callback => callback() }) });
		form.submit = function() { nativeSubmit = true; };
		form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
		return nativeSubmit && form.dataset.submitting === 'true' && button.getAttribute('aria-busy') === 'true';
	})()`))
	if err != nil || !fallbackBusy {
		t.Errorf("consent native fallback preserves its busy state: got %t, err=%v", fallbackBusy, err)
	}
	inputState, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const form = document.createElement('form');
		form.method = 'post';
		const input = document.createElement('input');
		input.type = 'submit';
		input.name = 'choice';
		input.value = 'confirm';
		form.append(input);
		document.body.append(form);
		form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
		const label = input.nextElementSibling;
		return input.value === 'confirm' && input.getAttribute('aria-busy') === 'true' &&
			label?.classList.contains('text-muted') && label.textContent.length > 0;
	})()`))
	if err != nil || !inputState {
		t.Errorf("input submit shows busy text without changing its submitted value: got %t, err=%v", inputState, err)
	}
}

func TestDebugComponentGalleryThemesAndDirections(t *testing.T) {
	ctx, cancel := newBrowser(t, false)
	defer cancel()
	if err := chromedp.Do(ctx,
		chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{"Authorization": "Bearer " + operatorToken}})
			return err
		}),
	); err != nil {
		t.Fatalf("set operator credentials: %v", err)
	}
	for _, appearance := range []struct{ theme, direction string }{
		{"light", "ltr"}, {"dark", "ltr"}, {"light", "rtl"}, {"dark", "rtl"},
	} {
		if _, err := chromedp.Run(ctx, chromedp.EmulateViewport(800, 1000)); err != nil {
			t.Fatalf("set gallery viewport for %s/%s: %v", appearance.theme, appearance.direction, err)
		}
		url := fmt.Sprintf("%s/debug/components?theme=%s&dir=%s", browserURL, appearance.theme, appearance.direction)
		if _, err := chromedp.Run(ctx, chromedp.Navigate(url)); err != nil {
			t.Fatalf("navigate to gallery %s: %v", url, err)
		}
		state, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.documentElement.className + "|" + document.documentElement.dataset.theme + "|" + document.documentElement.dir + "|" + document.querySelectorAll(".btn").length + "|" + document.querySelectorAll(".site-banner").length`))
		if err != nil {
			t.Fatalf("inspect gallery %s: %v", url, err)
		}
		want := fmt.Sprintf("theme-%s|%s|%s|", appearance.theme, appearance.theme, appearance.direction)
		if !strings.HasPrefix(state, want) || !strings.HasSuffix(state, "|4") {
			t.Fatalf("gallery state = %q, want theme/direction and component fixtures", state)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { const toast = document.querySelector('.toast-container'); if (!toast) return false; toast.style.pointerEvents = 'none'; return true; })()`)); err != nil {
			t.Fatalf("prepare gallery fixtures for pointer interaction: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { const banner = document.querySelector('.cookie-banner'); if (banner) banner.style.pointerEvents = 'none'; return true; })()`)); err != nil {
			t.Fatalf("allow gallery controls behind the banner fixture to receive pointer events: %v", err)
		}
		for _, size := range []string{"md", "sm", "lg", "xl"} {
			selector := fmt.Sprintf(`[data-gallery-button-interaction="%s"]`, size)
			matrixState, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
			const size = `+fmt.Sprintf("%q", size)+`;
			const disabled = document.querySelector('[data-gallery-button-disabled][data-gallery-button-size="' + size + '"]');
			const busy = document.querySelector('[data-gallery-button-loading][data-gallery-button-size="' + size + '"]');
			const pressed = document.querySelector('[data-gallery-button-pressed="' + size + '"]');
			const unpressed = document.querySelector('[data-gallery-button-unpressed="' + size + '"]');
			return disabled && disabled.disabled && disabled.title && busy && busy.disabled &&
				busy.getAttribute('aria-busy') === 'true' && pressed && pressed.getAttribute('aria-pressed') === 'true' &&
				unpressed && unpressed.getAttribute('aria-pressed') === 'false';
		})()`))
			if err != nil || !matrixState {
				t.Fatalf("%s button state matrix incomplete: %t, error = %v", size, matrixState, err)
			}
			point, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
				X float64 `json:"x"`
				Y float64 `json:"y"`
			}]("(() => { const element = document.querySelector("+fmt.Sprintf("%q", selector)+"); const r = element.getBoundingClientRect(); return {x:r.x+r.width/2,y:r.y+r.height/2}; })()"))
			if err != nil {
				t.Fatalf("locate %s button state fixture: %v", size, err)
			}
			baseStyle, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
				Background string `json:"background"`
				Border     string `json:"border"`
			}](`(() => { const s = getComputedStyle(document.querySelector(`+fmt.Sprintf("%q", selector)+`)); return {background:s.backgroundColor,border:s.borderColor}; })()`))
			if err != nil {
				t.Fatalf("inspect %s button default styling: %v", size, err)
			}
			if _, err := chromedp.Run(ctx, chromedp.MouseEvent(chromedp.MouseMoved, 0, 0)); err != nil {
				t.Fatalf("move pointer away from %s button state fixture: %v", size, err)
			}
			if _, err := chromedp.Run(ctx, chromedp.MouseEvent(chromedp.MouseMoved, point.X, point.Y)); err != nil {
				t.Fatalf("hover %s button state fixture: %v", size, err)
			}
			if err := chromedp.Do(ctx, chromedp.Sleep(400*time.Millisecond)); err != nil {
				t.Fatalf("wait for %s button hover transition: %v", size, err)
			}
			hoverStyle, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
				Background         string `json:"background"`
				Border             string `json:"border"`
				ExpectedBackground string `json:"expectedBackground"`
				ExpectedBorder     string `json:"expectedBorder"`
				Hit                string `json:"hit"`
				Rect               string `json:"rect"`
				Viewport           string `json:"viewport"`
			}](`(() => { const e = document.querySelector(`+fmt.Sprintf("%q", selector)+`); const hit = document.elementFromPoint(`+fmt.Sprintf("%f", point.X)+`,`+fmt.Sprintf("%f", point.Y)+`); const s = getComputedStyle(e); const probe = document.createElement('span'); probe.style.cssText = 'position:absolute;visibility:hidden;color:var(--color-bg-hover);border-color:var(--color-primary)'; document.body.appendChild(probe); const p = getComputedStyle(probe); const result = {background:s.backgroundColor,border:s.borderColor,expectedBackground:p.color,expectedBorder:p.borderColor,hit:hit ? hit.className.toString() : '',rect:JSON.stringify(e.getBoundingClientRect().toJSON()),viewport:innerWidth+'x'+innerHeight}; probe.remove(); return result; })()`))
			if err != nil || (hoverStyle.Background == baseStyle.Background && hoverStyle.Border == baseStyle.Border) || hoverStyle.Background != hoverStyle.ExpectedBackground || hoverStyle.Border != hoverStyle.ExpectedBorder {
				t.Fatalf("%s button hover styling = %#v (default %#v), error = %v", size, hoverStyle, baseStyle, err)
			}
			if _, err := chromedp.Run(ctx, chromedp.MouseEvent(chromedp.MousePressed, point.X, point.Y, chromedp.ButtonLeft)); err != nil {
				t.Fatalf("press %s button state fixture: %v", size, err)
			}
			if err := chromedp.Do(ctx, chromedp.Sleep(400*time.Millisecond)); err != nil {
				t.Fatalf("wait for %s button active transition: %v", size, err)
			}
			activeStyle, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
				Matches            bool   `json:"matches"`
				Background         string `json:"background"`
				ExpectedBackground string `json:"expectedBackground"`
				Transform          string `json:"transform"`
			}](`(() => { const e = document.querySelector(`+fmt.Sprintf("%q", selector)+`); const s = getComputedStyle(e); const probe = document.createElement('span'); probe.style.cssText = 'position:absolute;visibility:hidden;color:var(--color-bg-active)'; document.body.appendChild(probe); const result = {matches:e.matches(':active'),background:s.backgroundColor,expectedBackground:getComputedStyle(probe).color,transform:s.transform}; probe.remove(); return result; })()`))
			if _, releaseErr := chromedp.Run(ctx, chromedp.MouseEvent(chromedp.MouseReleased, point.X, point.Y, chromedp.ButtonLeft)); releaseErr != nil {
				t.Fatalf("release %s button state fixture: %v", size, releaseErr)
			}
			if err != nil || !activeStyle.Matches || activeStyle.Transform == "none" || activeStyle.Background != activeStyle.ExpectedBackground {
				t.Fatalf("%s button active styling = %#v (hover %#v), error = %v", size, activeStyle, hoverStyle, err)
			}
			if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { document.querySelector(`+fmt.Sprintf("%q", selector)+`).focus({preventScroll:true}); return true; })()`)); err != nil {
				t.Fatalf("focus %s button state fixture: %v", size, err)
			}
			if err := chromedp.Do(ctx,
				chromedp.KeyEvent(kb.Tab),
				chromedp.KeyEvent(kb.Tab, chromedp.KeyModifiers(chromedp.ModifierShift)),
			); err != nil {
				t.Fatalf("keyboard-focus %s button state fixture: %v", size, err)
			}
			focusState, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
				Matches   bool   `json:"matches"`
				BoxShadow string `json:"boxShadow"`
				Expected  string `json:"expected"`
			}](`(() => { const e = document.querySelector(`+fmt.Sprintf("%q", selector)+`); const s = getComputedStyle(e); const probe = document.createElement('span'); probe.style.cssText = 'position:absolute;visibility:hidden;box-shadow:var(--focus-ring-offset)'; document.body.appendChild(probe); const result = {matches:document.activeElement === e && e.matches(':focus-visible'),boxShadow:s.boxShadow,expected:getComputedStyle(probe).boxShadow}; probe.remove(); return result; })()`))
			if err != nil || !focusState.Matches || focusState.BoxShadow == "none" {
				t.Fatalf("%s button focus-visible styling = %#v, error = %v", size, focusState, err)
			}
			if focusState.BoxShadow != focusState.Expected {
				t.Fatalf("%s button focus-visible ring = %q, want theme token value %q", size, focusState.BoxShadow, focusState.Expected)
			}
		}
		for _, size := range []string{"md", "sm", "lg", "xl"} {
			selector := fmt.Sprintf(`[data-gallery-tile-interaction="%s"]`, size)
			point, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
				X float64 `json:"x"`
				Y float64 `json:"y"`
			}](`(() => { const e = document.querySelector(`+fmt.Sprintf("%q", selector)+`); e.scrollIntoView({behavior:'instant',block:'center',inline:'center'}); const r = e.getBoundingClientRect(); return {x:r.x+r.width/2,y:r.y+r.height/2}; })()`))
			if err != nil {
				t.Fatalf("locate %s tile state fixture: %v", size, err)
			}
			defaultStyle, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
				Background string `json:"background"`
				Border     string `json:"border"`
			}](`(() => { const s = getComputedStyle(document.querySelector(`+fmt.Sprintf("%q", selector)+`)); return {background:s.backgroundColor,border:s.borderColor}; })()`))
			if err != nil {
				t.Fatalf("inspect %s tile default style: %v", size, err)
			}
			if _, err := chromedp.Run(ctx, chromedp.MouseEvent(chromedp.MouseMoved, point.X, point.Y)); err != nil {
				t.Fatalf("hover %s tile state fixture: %v", size, err)
			}
			if err := chromedp.Do(ctx, chromedp.Sleep(200*time.Millisecond)); err != nil {
				t.Fatalf("wait for %s tile hover transition: %v", size, err)
			}
			hoverStyle, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
				Matches            bool   `json:"matches"`
				Background         string `json:"background"`
				Border             string `json:"border"`
				ExpectedBackground string `json:"expectedBackground"`
				ExpectedBorder     string `json:"expectedBorder"`
				Hit                string `json:"hit"`
				Rect               string `json:"rect"`
				Viewport           string `json:"viewport"`
			}](`(() => { const e = document.querySelector(`+fmt.Sprintf("%q", selector)+`); const hit = document.elementFromPoint(`+fmt.Sprintf("%f", point.X)+`,`+fmt.Sprintf("%f", point.Y)+`); const s = getComputedStyle(e); const probe = document.createElement('span'); probe.style.cssText = 'position:absolute;visibility:hidden;color:var(--color-bg-hover);border-color:var(--color-border-hover)'; document.body.appendChild(probe); const p = getComputedStyle(probe); const result = {matches:e.matches(':hover'),background:s.backgroundColor,border:s.borderColor,expectedBackground:p.color,expectedBorder:p.borderColor,hit:hit ? hit.className.toString() : '',rect:JSON.stringify(e.getBoundingClientRect().toJSON()),viewport:innerWidth+'x'+innerHeight}; probe.remove(); return result; })()`))
			if err != nil || !hoverStyle.Matches || hoverStyle.Background != hoverStyle.ExpectedBackground || hoverStyle.Border != hoverStyle.ExpectedBorder {
				t.Fatalf("%s tile hover style = %#v (default %#v), error = %v", size, hoverStyle, defaultStyle, err)
			}
			if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { document.querySelector(`+fmt.Sprintf("%q", selector)+`).focus({preventScroll:true}); return true; })()`)); err != nil {
				t.Fatalf("focus %s tile state fixture: %v", size, err)
			}
			if err := chromedp.Do(ctx,
				chromedp.KeyEvent(kb.Tab),
				chromedp.KeyEvent(kb.Tab, chromedp.KeyModifiers(chromedp.ModifierShift)),
			); err != nil {
				t.Fatalf("keyboard-focus %s tile state fixture: %v", size, err)
			}
			focusState, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
				Matches   bool   `json:"matches"`
				BoxShadow string `json:"boxShadow"`
				Expected  string `json:"expected"`
			}](`(() => { const e = document.querySelector(`+fmt.Sprintf("%q", selector)+`); const s = getComputedStyle(e); const probe = document.createElement('span'); probe.style.cssText = 'position:absolute;visibility:hidden;box-shadow:var(--focus-ring-offset)'; document.body.appendChild(probe); const result = {matches:document.activeElement === e && e.matches(':focus-visible'),boxShadow:s.boxShadow,expected:getComputedStyle(probe).boxShadow}; probe.remove(); return result; })()`))
			if err != nil || !focusState.Matches || focusState.BoxShadow == "none" {
				t.Fatalf("%s tile focus-visible style = %#v, error = %v", size, focusState, err)
			}
			if focusState.BoxShadow != focusState.Expected {
				t.Fatalf("%s tile focus-visible ring = %q, want theme token value %q", size, focusState.BoxShadow, focusState.Expected)
			}
		}
		for _, control := range []string{"input", "select", "textarea"} {
			for _, size := range []string{"md", "sm", "lg"} {
				selector := fmt.Sprintf(`[data-gallery-control-interaction="%s-%s"]`, control, size)
				point, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
					X float64 `json:"x"`
					Y float64 `json:"y"`
				}](`(() => { const e = document.querySelector(`+fmt.Sprintf("%q", selector)+`); e.scrollIntoView({behavior:'instant',block:'center',inline:'center'}); const r = e.getBoundingClientRect(); return {x:r.x+r.width/2,y:r.y+r.height/2}; })()`))
				if err != nil {
					t.Fatalf("locate %s %s control state fixture: %v", size, control, err)
				}
				defaultStyle, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
					Border     string `json:"border"`
					HoverToken string `json:"hoverToken"`
					FocusToken string `json:"focusToken"`
				}]("(() => { const e = document.querySelector("+fmt.Sprintf("%q", selector)+"); const hover = document.createElement('span'); const focus = document.createElement('span'); hover.style.cssText = 'position:absolute;visibility:hidden;color:var(--color-border-hover)'; focus.style.cssText = 'position:absolute;visibility:hidden;color:var(--color-primary)'; document.body.append(hover, focus); const result = {border:getComputedStyle(e).borderColor,hoverToken:getComputedStyle(hover).color,focusToken:getComputedStyle(focus).color}; hover.remove(); focus.remove(); return result; })()"))
				if err != nil {
					t.Fatalf("inspect %s %s control default border: %v", size, control, err)
				}
				if _, err := chromedp.Run(ctx, chromedp.MouseEvent(chromedp.MouseMoved, point.X, point.Y)); err != nil {
					t.Fatalf("hover %s %s control state fixture: %v", size, control, err)
				}
				if err := chromedp.Do(ctx, chromedp.Sleep(200*time.Millisecond)); err != nil {
					t.Fatalf("wait for %s %s control hover transition: %v", size, control, err)
				}
				hoverState, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
					Matches     bool   `json:"matches"`
					BorderColor string `json:"borderColor"`
					Hit         string `json:"hit"`
					Rect        string `json:"rect"`
					Viewport    string `json:"viewport"`
				}](`(() => { const e = document.querySelector(`+fmt.Sprintf("%q", selector)+`); const r = e.getBoundingClientRect(); const hit = document.elementFromPoint(`+fmt.Sprintf("%f", point.X)+`,`+fmt.Sprintf("%f", point.Y)+`); return {matches:e.matches(':hover'),borderColor:getComputedStyle(e).borderColor,hit:hit ? hit.className.toString() : '',rect:JSON.stringify(r.toJSON()),viewport:innerWidth+'x'+innerHeight}; })()`))
				if err != nil || !hoverState.Matches || hoverState.BorderColor != defaultStyle.HoverToken {
					t.Fatalf("%s %s control hover state = %#v (default %#v), error = %v", size, control, hoverState, defaultStyle, err)
				}
				focusState, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
					Matches     bool   `json:"matches"`
					BorderColor string `json:"borderColor"`
				}](`(() => { const e = document.querySelector(`+fmt.Sprintf("%q", selector)+`); e.focus({preventScroll:true,focusVisible:true}); return {matches:e.matches(':focus'),borderColor:getComputedStyle(e).borderColor}; })()`))
				if err != nil || !focusState.Matches || focusState.BorderColor != defaultStyle.FocusToken {
					t.Fatalf("%s %s control focus state = %#v (default border %s), error = %v", size, control, focusState, defaultStyle.Border, err)
				}
			}
		}
		for _, selector := range []string{`[data-gallery-link-interaction]`, `.hub-link`} {
			point, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
				X float64 `json:"x"`
				Y float64 `json:"y"`
			}](`(() => { const e = document.querySelector(`+fmt.Sprintf("%q", selector)+`); e.scrollIntoView({behavior:'instant',block:'center',inline:'center'}); const r = e.getBoundingClientRect(); return {x:r.x+r.width/2,y:r.y+r.height/2}; })()`))
			if err != nil {
				t.Fatalf("locate hover fixture %s: %v", selector, err)
			}
			if _, err := chromedp.Run(ctx, chromedp.MouseEvent(chromedp.MouseMoved, 0, 0)); err != nil {
				t.Fatalf("move away before measuring hover fixture %s: %v", selector, err)
			}
			defaultStyle, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
				Color           string `json:"color"`
				Background      string `json:"background"`
				Border          string `json:"border"`
				Primary         string `json:"primary"`
				HoverBackground string `json:"hoverBackground"`
				HoverBorder     string `json:"hoverBorder"`
			}](`(() => { if (document.activeElement && document.activeElement !== document.body) document.activeElement.blur(); const target = document.querySelector(`+fmt.Sprintf("%q", selector)+`); target.blur(); target.style.transition = 'none'; const e = document.createElement('span'); e.style.cssText = 'position:absolute;visibility:hidden;color:var(--color-primary);background-color:var(--color-bg-hover);border-color:var(--color-border-hover)'; document.body.appendChild(e); const s = getComputedStyle(target); const p = getComputedStyle(e); const result = {color:s.color,background:s.backgroundColor,border:s.borderColor,primary:p.color,hoverBackground:p.backgroundColor,hoverBorder:p.borderColor}; e.remove(); return result; })()`))
			if err != nil {
				t.Fatalf("inspect hover fixture %s default style: %v", selector, err)
			}
			if _, err := chromedp.Run(ctx, chromedp.MouseEvent(chromedp.MouseMoved, point.X, point.Y)); err != nil {
				t.Fatalf("hover fixture %s: %v", selector, err)
			}
			if err := chromedp.Do(ctx, chromedp.Sleep(200*time.Millisecond)); err != nil {
				t.Fatalf("wait for hover fixture %s transition: %v", selector, err)
			}
			hoverStyle, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
				Matches         bool   `json:"matches"`
				Focused         bool   `json:"focused"`
				Active          bool   `json:"active"`
				Color           string `json:"color"`
				Background      string `json:"background"`
				Border          string `json:"border"`
				HoverBackground string `json:"hoverBackground"`
				HoverBorder     string `json:"hoverBorder"`
			}](`(() => { const e = document.querySelector(`+fmt.Sprintf("%q", selector)+`); const s = getComputedStyle(e); const p = document.createElement('span'); p.style.cssText = 'position:absolute;visibility:hidden;background-color:var(--color-bg-hover);border-color:var(--color-border-hover)'; document.body.appendChild(p); const t = getComputedStyle(p); const result = {matches:e.matches(':hover'),focused:e.matches(':focus-visible'),active:e.matches(':active'),color:s.color,background:s.backgroundColor,border:s.borderColor,hoverBackground:t.backgroundColor,hoverBorder:t.borderColor}; p.remove(); return result; })()`))
			changedStyle := hoverStyle.Color != defaultStyle.Color || hoverStyle.Background != defaultStyle.Background || hoverStyle.Border != defaultStyle.Border
			if err != nil || !hoverStyle.Matches || selector == `[data-gallery-link-interaction]` && hoverStyle.Color != defaultStyle.Primary || selector != `[data-gallery-link-interaction]` && (!changedStyle || hoverStyle.Background != hoverStyle.HoverBackground || hoverStyle.Border != hoverStyle.HoverBorder) {
				t.Fatalf("hover fixture %s style = %#v (default %#v), error = %v", selector, hoverStyle, defaultStyle, err)
			}
		}
		if _, err := chromedp.Run(ctx, chromedp.Click(`[data-js-modal-open="gallery-dialog"]`)); err != nil {
			t.Fatalf("open gallery modal: %v", err)
		}
		modalOpen, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const dialog = document.getElementById('gallery-dialog');
		return dialog.matches(':modal') && dialog.contains(document.activeElement) &&
			getComputedStyle(dialog, '::backdrop').backgroundColor !== 'rgba(0, 0, 0, 0)';
	})()`))
		if err != nil {
			t.Fatalf("inspect gallery modal open state: %v", err)
		}
		if !modalOpen {
			t.Fatal("gallery dialog did not open modally with focus and a backdrop")
		}
		if err := chromedp.Do(ctx, chromedp.KeyEvent(kb.Tab), chromedp.KeyEvent(kb.Tab), chromedp.KeyEvent(kb.Tab)); err != nil {
			t.Fatalf("tab through gallery modal: %v", err)
		}
		trappedFocus, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.getElementById('gallery-dialog').contains(document.activeElement)`))
		if err != nil {
			t.Fatalf("inspect gallery modal focus trap: %v", err)
		}
		if !trappedFocus {
			t.Fatal("gallery modal allowed keyboard focus to escape")
		}
		if _, err := chromedp.Run(ctx, chromedp.KeyEvent(kb.Escape)); err != nil {
			t.Fatalf("close gallery modal with Escape: %v", err)
		}
		closedAndRestored, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`!document.getElementById('gallery-dialog').open && document.activeElement.matches('[data-js-modal-open="gallery-dialog"]')`))
		if err != nil {
			t.Fatalf("inspect gallery modal close state: %v", err)
		}
		if !closedAndRestored {
			t.Fatal("Escape did not close the gallery modal and restore focus to its trigger")
		}
		closingPreviews, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`['modal', 'popover'].every(component => {
		const fixture = document.querySelector('[data-gallery-component="' + component + '"][data-gallery-state="closing"]');
		if (!fixture || fixture.getAttribute('aria-hidden') !== 'true' || !fixture.inert || fixture.getClientRects().length === 0) return false;
		const style = getComputedStyle(fixture);
		const opacity = Number.parseFloat(style.opacity);
		return opacity > 0 && opacity < 1 && style.transform !== 'none' &&
			style.backgroundColor !== 'rgba(0, 0, 0, 0)' && style.borderColor !== 'rgba(0, 0, 0, 0)';
	})`))
		if err != nil {
			t.Fatalf("inspect gallery modal and popover closing previews: %v", err)
		}
		if !closingPreviews {
			t.Fatal("gallery modal and popover closing previews are not visible, token-styled, and inert")
		}
		if err := chromedp.Do(ctx, chromedp.Click(`button[popovertarget="gallery-popover"]`)); err != nil {
			t.Fatalf("open gallery popover: %v", err)
		}
		popoverOpened, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.getElementById('gallery-popover').matches(':popover-open')`))
		if err != nil || !popoverOpened {
			t.Fatalf("gallery popover did not open natively: opened=%t, error=%v", popoverOpened, err)
		}
		if err := chromedp.Do(ctx, chromedp.Click(`button[popovertarget="gallery-popover"]`)); err != nil {
			t.Fatalf("close gallery popover: %v", err)
		}
		popoverClosed, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`!document.getElementById('gallery-popover').matches(':popover-open')`))
		if err != nil || !popoverClosed {
			t.Fatalf("gallery popover did not close natively: closed=%t, error=%v", popoverClosed, err)
		}
		if err := chromedp.Do(ctx, chromedp.Click(`button[popovertarget="gallery-popover"]`)); err != nil {
			t.Fatalf("reopen gallery popover for state assertions: %v", err)
		}
		missingComponents, err := chromedp.Run(ctx, chromedp.Evaluate[[]string](`[
		'.skip-link', '.btn-primary', '.btn-secondary', '.btn-danger', '.btn-ghost', '.btn-icon[aria-label]', '.btn-sm', '.btn-lg', '.btn-xl', '.btn--block',
		'.form-group-label', '.form-group-help', '.form-group-error', '.input-sm', '.input-lg', '[aria-invalid="true"]', ':read-only', ':disabled',
		'.toggle-sm', '.toggle-lg', '.toggle-track', '.toggle-thumb', '.toggle-label', '.check-box:checked', '.status-info', '.status-neutral', '.tile-sm', '.tile-lg', '.tile-xl', '.tile[aria-checked="true"]',
		'.badge-ok', '.badge-warning', '.badge-error', '.badge-info', '.badge-neutral', '.badge-production', '.badge-development', '.badge-debug',
		'.alert-info', '.alert-success', '.alert-warning', '.alert-error', '.toast-success', '.toast-info', '.toast-warning', '.toast-error.toast-removing',
		'.modal', '#gallery-popover:popover-open', '.table-wrapper', '.data-table-sm', 'th[aria-sort]', '.nav-links .nav-link[aria-current="page"]', '.nav-checkbox:checked',
		'.site-header', '.site-footer', '.hub-link', '.info-list', '.empty-state-lg', '.empty-state-xl', '.site-banner-info', '.site-banner-warning', '.site-banner-error', '.site-banner-success', '.icon-sm', '.icon-lg', '.icon-xl',
		'.cookie-banner', '.cookie-banner-content', '.cookie-message', '.cookie-buttons', '.policy-link', '.cookie-buttons .btn-secondary.btn-sm', '.cookie-buttons .btn-primary.btn-sm',
		'.search-form', '.search-form-row', '.filter-bar', '.filter-bar-field', '.result-list', '.result-list--grid', '.result-item', '.result-title', '.result-meta', '.result-desc', '.result-actions', '.pagination', '.pagination-link[aria-current="page"]', '.pagination-link[aria-disabled="true"]', '.tag-list', '.tag', '.tag-meta', '.tag-remove', '.stat', '.stat-label', '.stat-value', '.progress[value]', '.progress:not([value])',
		'.status-ok', '.status-warning', '.status-error', '.status-banner', '.status-text', '.spinner',
		'.code-block', '.copy-btn[data-js-copy]', '.copy-icon', '.copy-text', '.copy-value', '.long-string', '.onion-address', '.i2p-address', '.monospace-data', '.ip-address', '.api-token', '.hash',
		'.stats-grid', '.feature-list', '.feature-enabled', '.feature-disabled', '.node-list',
		'.topbar', '.sidebar', '.admin-footer', '.dropdown-item', '.notification-bell', '.profile-menu', '.avatar', '.theme-toggle-form', '.theme-button'
	].filter(selector => document.querySelector(selector) === null)`))
		if err != nil {
			t.Fatalf("inspect feature component gallery: %v", err)
		}
		if len(missingComponents) != 0 {
			t.Fatalf("component gallery is missing fixtures: %v", missingComponents)
		}
		stateFixtures, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const mixed = document.getElementById('gallery-indeterminate');
		const loading = document.querySelector('.btn[aria-busy="true"]');
		const spinner = loading && loading.querySelector('.spinner');
		const loadingStyle = loading && getComputedStyle(loading);
		const sizedButtons = ['md', 'sm', 'lg', 'xl'].every(size => {
			const disabled = document.querySelector('[data-gallery-button-disabled][data-gallery-button-size="' + size + '"]');
			const busy = document.querySelector('[data-gallery-button-loading][data-gallery-button-size="' + size + '"]');
			const busyStyle = busy && getComputedStyle(busy);
			const busySpinner = busy && busy.querySelector('.spinner');
			return disabled && disabled.disabled && disabled.title && busy &&
				busy.getAttribute('aria-busy') === 'true' && busySpinner &&
				busySpinner.getBoundingClientRect().width > 0 &&
				busyStyle.minInlineSize !== 'auto' && parseFloat(busyStyle.minInlineSize) > 0;
		});
		const sizedToggles = ['md', 'sm', 'lg'].every(size => {
			const off = document.querySelector('[data-gallery-toggle="' + size + '-off"]');
			const on = document.querySelector('[data-gallery-toggle="' + size + '-on"]');
			const disabledOff = document.querySelector('[data-gallery-toggle="' + size + '-off-disabled"]');
			const disabledOn = document.querySelector('[data-gallery-toggle="' + size + '-on-disabled"]');
			return off && !off.checked && on && on.checked && disabledOff && disabledOff.disabled && !disabledOff.checked &&
				disabledOn && disabledOn.disabled && disabledOn.checked;
		});
		const sizedTiles = ['md', 'sm', 'lg', 'xl'].every(size => {
			const base = document.querySelector('[data-gallery-tile-interaction="' + size + '"]');
			const selected = document.querySelector('[data-gallery-tile-size="' + size + '"][aria-checked="true"]');
			const disabled = [...document.querySelectorAll('[data-gallery-tile-size="' + size + '"]:disabled')];
			return base && base.getAttribute('aria-checked') === 'false' && selected &&
				disabled.length === 1 && disabled[0].getAttribute('aria-checked') === 'false';
		});
		const controls = ['input', 'select', 'textarea'].every(kind => ['md', 'sm', 'lg'].every(size => {
			const baseline = document.querySelector('[data-gallery-control="' + kind + '-' + size + '-default"]');
			const invalid = document.querySelector('[data-gallery-control="' + kind + '-' + size + '-invalid"]');
			const disabled = document.querySelector('[data-gallery-control="' + kind + '-' + size + '-disabled"]');
			const interaction = document.querySelector('[data-gallery-control-interaction="' + kind + '-' + size + '"]');
			const readOnlyFixture = document.querySelector('[data-gallery-control="' + kind + '-' + size + '-readonly"]');
			const readOnly = kind === 'select'
				? readOnlyFixture && readOnlyFixture.getAttribute('role') === 'combobox' &&
					readOnlyFixture.getAttribute('aria-readonly') === 'true' &&
					readOnlyFixture.getAttribute('aria-expanded') === 'false' &&
					readOnlyFixture.tabIndex === 0 && readOnlyFixture.textContent.trim() !== '' &&
					readOnlyFixture.getAttribute('aria-labelledby') && document.getElementById(readOnlyFixture.getAttribute('aria-labelledby'))
				: readOnlyFixture && readOnlyFixture.readOnly;
			const errorMessage = document.getElementById(kind + '-' + size + '-invalid-error');
			return baseline && invalid && invalid.getAttribute('aria-invalid') === 'true' &&
				errorMessage && errorMessage.textContent.trim() !== '' && invalid.getAttribute('aria-describedby').split(/\s+/).includes(errorMessage.id) &&
				disabled && disabled.disabled &&
				interaction && readOnly;
		}));
		const tokenColor = token => {
			const probe = document.createElement('span');
			probe.style.color = 'var(' + token + ')';
			probe.style.position = 'absolute';
			probe.style.visibility = 'hidden';
			document.body.appendChild(probe);
			const color = getComputedStyle(probe).color;
			probe.remove();
			return color;
		};
		const badgeTokens = {ok: '--color-success', warning: '--color-warning', error: '--color-error', info: '--color-info', neutral: '--color-border-strong'};
		const badgeStates = ['md', 'sm', 'lg'].every(size => ['ok', 'warning', 'error', 'info', 'neutral'].every(state => {
			const badge = document.querySelector('[data-gallery-badge-size-state="' + size + '-' + state + '"]');
			return badge && badge.classList.contains(size === 'md' ? 'badge' : 'badge-' + size) && badge.classList.contains('badge-' + state) &&
				badge.textContent.trim() !== '' && getComputedStyle(badge).borderColor === tokenColor(badgeTokens[state]);
		}));
		const alertTokens = {info: '--color-info', success: '--color-success', warning: '--color-warning', error: '--color-error'};
		const alertStates = Object.entries(alertTokens).every(([state, token]) => {
			const alert = document.querySelector('.alert-' + state);
			const role = state === 'info' || state === 'success' ? 'status' : 'alert';
			return alert && alert.getAttribute('role') === role && getComputedStyle(alert).borderInlineStartColor === tokenColor(token);
		});
		const toastTokens = {success: '--color-success', info: '--color-info', warning: '--color-warning', error: '--color-error'};
		const toastStates = Object.entries(toastTokens).every(([state, token]) => {
			const toast = document.querySelector('.toast-' + state);
			const role = state === 'success' || state === 'info' ? 'status' : 'alert';
			return toast && toast.getAttribute('role') === role && getComputedStyle(toast).borderInlineStartColor === tokenColor(token) &&
				toast.querySelector('.toast-icon') && toast.querySelector('.toast-message').textContent.trim() !== '';
		});
		const emptyTable = document.querySelector('[data-gallery-table="empty"] tbody');
		const oneRowTable = document.querySelector('[data-gallery-table="one"]');
		const manyRowsTable = document.querySelector('[data-gallery-table="many"]');
		const tableStates = emptyTable && emptyTable.rows.length === 0 && oneRowTable &&
			oneRowTable.tBodies[0].rows.length === 1 && oneRowTable.querySelector('[aria-sort="ascending"]') &&
			manyRowsTable && manyRowsTable.tBodies[0].rows.length === 3;
		mixed.indeterminate = true;
		return sizedButtons && sizedToggles && sizedTiles && controls && badgeStates && alertStates && toastStates && tableStates && mixed.matches(':indeterminate') && spinner !== null &&
			spinner.getBoundingClientRect().width > 0 && spinner.getBoundingClientRect().height > 0 &&
			loadingStyle.minInlineSize !== 'auto' && parseFloat(loadingStyle.minInlineSize) > 0 &&
			document.querySelector('.toggle input:disabled:not(:checked)') !== null &&
			document.querySelector('.toggle input:disabled:checked') !== null &&
			document.querySelector('.btn[aria-busy="true"]') !== null &&
			document.querySelector('.btn[aria-pressed="true"]') !== null &&
			document.querySelector('.btn[aria-pressed="false"]') !== null &&
			document.querySelector('.nav-checkbox:checked[aria-expanded="true"]') !== null &&
			document.querySelector('.modal') !== null &&
			document.querySelector('#gallery-popover:popover-open') !== null;
	})()`))
		if err != nil {
			t.Fatalf("inspect gallery state fixtures: %v", err)
		}
		if !stateFixtures {
			t.Fatal("component gallery is missing one or more explicit interaction states")
		}
		styleFailures, err := chromedp.Run(ctx, chromedp.Evaluate[[]string](`(() => {
		const failures = [];
		const root = getComputedStyle(document.documentElement);
		const tokenColor = name => {
			const probe = document.createElement('span');
			probe.style.color = 'var(' + name + ')';
			probe.style.position = 'absolute';
			probe.style.visibility = 'hidden';
			document.body.appendChild(probe);
			const color = getComputedStyle(probe).color;
			probe.remove();
			return color;
		};
		const disabledOpacity = Number.parseFloat(root.getPropertyValue('--opacity-disabled'));
		const colorMatches = (element, property, token) => getComputedStyle(element)[property] === tokenColor(token);
		for (const group of document.querySelectorAll('.form-group--error')) {
			const control = group.querySelector('.input[aria-invalid="true"]');
			const message = group.querySelector('.form-group-error');
			if (!control || !message || !message.id || !control.getAttribute('aria-describedby').split(/\s+/).includes(message.id) || !message.textContent.trim()) failures.push('form group error accessibility');
			if (control && !colorMatches(control, 'borderColor', '--color-error')) failures.push('form group error border');
			if (message && !colorMatches(message, 'color', '--color-error-text')) failures.push('form group error text');
		}
		const successGroup = document.querySelector('.form-group--success');
		const successControl = successGroup && successGroup.querySelector('.input');
		const successMessage = successGroup && successGroup.querySelector('.form-group-help');
		if (!successControl || !colorMatches(successControl, 'borderColor', '--color-success') || !successMessage || !successMessage.textContent.trim()) failures.push('form group success state');
		const buttonVariants = [
			['.btn-primary', '--color-primary', '--color-on-primary', '--color-primary'],
			['.btn-secondary', '--color-bg-card', '--color-text', '--color-border-strong'],
			['.btn-danger', '--color-error', '--color-on-error', '--color-error'],
			['.btn-ghost', null, '--color-text', '--color-border-strong'],
			['.btn:not(.btn-primary):not(.btn-secondary):not(.btn-danger):not(.btn-ghost):not(.btn-icon)', '--color-primary', '--color-on-primary', '--color-border-strong'],
		];
		for (const [selector, background, foreground, border] of buttonVariants) {
			const button = document.querySelector(selector);
			if (!button || background && !colorMatches(button, 'backgroundColor', background) || !colorMatches(button, 'color', foreground) || !colorMatches(button, 'borderColor', border)) failures.push('button variant ' + selector);
			if (selector === '.btn-ghost' && button && getComputedStyle(button).backgroundColor !== 'rgba(0, 0, 0, 0)') failures.push('button variant .btn-ghost transparent background');
		}
		for (const size of ['md', 'sm', 'lg', 'xl']) {
			const disabled = document.querySelector('[data-gallery-button-disabled][data-gallery-button-size="' + size + '"]');
			const loading = document.querySelector('[data-gallery-button-loading][data-gallery-button-size="' + size + '"]');
			if (!disabled || Number.parseFloat(getComputedStyle(disabled).opacity) !== disabledOpacity) failures.push('button disabled ' + size);
			if (!loading || Number.parseFloat(getComputedStyle(loading).opacity) !== disabledOpacity) failures.push('button loading ' + size);
			const selected = document.querySelector('[data-gallery-tile-size="' + size + '"][aria-checked="true"]');
			const tileDisabled = [...document.querySelectorAll('[data-gallery-tile-size="' + size + '"]:disabled')][0];
			if (!selected || !colorMatches(selected, 'borderColor', '--color-primary') || !colorMatches(selected, 'backgroundColor', '--color-primary-bg')) failures.push('tile selected ' + size);
			const checkmark = selected && selected.querySelector('.tile-icon[aria-hidden="true"]');
			if (!checkmark || checkmark.textContent.trim() !== '✓' || getComputedStyle(checkmark).visibility !== 'visible' || checkmark.getClientRects().length === 0) failures.push('tile selected check mark ' + size);
			if (!tileDisabled || Number.parseFloat(getComputedStyle(tileDisabled).opacity) !== disabledOpacity) failures.push('tile disabled ' + size);
		}
		for (const kind of ['input', 'select', 'textarea']) {
			for (const size of ['md', 'sm', 'lg']) {
				const control = document.querySelector('[data-gallery-control="' + kind + '-' + size + '-default"]');
				if (!control || !colorMatches(control, 'borderColor', '--color-border-strong') || !colorMatches(control, 'backgroundColor', '--color-bg-secondary')) failures.push('control default ' + kind + ' ' + size);
			}
		}
		for (const control of document.querySelectorAll('.input[aria-invalid="true"]')) {
			const expected = tokenColor('--color-error');
			if (!colorMatches(control, 'borderBottomColor', '--color-error')) failures.push('input invalid ' + control.tagName.toLowerCase() + ' (' + getComputedStyle(control).borderBottomColor + ' != ' + expected + ')');
		}
		for (const control of document.querySelectorAll('.input:disabled, input.input:read-only, textarea.input:read-only, .input[aria-readonly="true"]')) {
			if (Number.parseFloat(getComputedStyle(control).opacity) !== disabledOpacity) failures.push('input disabled/read-only ' + control.tagName.toLowerCase() + ' ' + control.getAttribute('data-gallery-control'));
		}
		for (const size of ['md', 'sm', 'lg']) {
			const off = document.querySelector('[data-gallery-toggle="' + size + '-off"]');
			const on = document.querySelector('[data-gallery-toggle="' + size + '-on"]');
			const offTrack = off && off.nextElementSibling;
			const onTrack = on && on.nextElementSibling;
			const disabledOff = document.querySelector('[data-gallery-toggle="' + size + '-off-disabled"]');
			const disabledOn = document.querySelector('[data-gallery-toggle="' + size + '-on-disabled"]');
			off.focus({preventScroll:true,focusVisible:true});
			const focusRing = offTrack && getComputedStyle(offTrack).boxShadow;
			if (!offTrack || !colorMatches(offTrack, 'backgroundColor', '--color-bg-active')) failures.push('toggle off ' + size);
			if (!onTrack || !colorMatches(onTrack, 'backgroundColor', '--color-primary')) failures.push('toggle on ' + size);
			if (!off || !off.matches(':focus-visible') || !focusRing || focusRing === 'none') failures.push('toggle focus-visible ' + size);
			if (!disabledOff || Number.parseFloat(getComputedStyle(disabledOff.nextElementSibling).opacity) !== disabledOpacity) failures.push('toggle off disabled ' + size);
			if (!disabledOn || Number.parseFloat(getComputedStyle(disabledOn.nextElementSibling).opacity) !== disabledOpacity) failures.push('toggle on disabled ' + size);
		}
		const checkedBox = document.querySelector('.check-box:checked:not(:disabled)');
		const uncheckedBox = document.querySelector('.check-box[type="checkbox"]:not(:checked):not(:disabled)');
		const disabledBox = document.querySelector('.check-box:disabled');
		const disabledCheckedBox = document.querySelector('.check-box[type="checkbox"]:checked:disabled');
		const disabledUncheckedBox = document.querySelector('.check-box[type="checkbox"]:not(:checked):disabled');
		const indeterminateBox = document.querySelector('.check-box:indeterminate');
		const checkedRadio = document.querySelector('.check-box[type="radio"]:checked');
		const disabledRadio = document.querySelector('.check-box[type="radio"]:disabled');
		const disabledCheckedRadio = document.querySelector('.check-box[type="radio"]:checked:disabled');
		if (!checkedBox || !colorMatches(checkedBox, 'accentColor', '--color-primary')) failures.push('checkbox checked');
		if (!uncheckedBox || !colorMatches(uncheckedBox, 'accentColor', '--color-primary')) failures.push('checkbox unchecked');
		if (!indeterminateBox || !colorMatches(indeterminateBox, 'accentColor', '--color-primary')) failures.push('checkbox indeterminate');
		if (!disabledBox || Number.parseFloat(getComputedStyle(disabledBox.nextElementSibling).opacity) !== disabledOpacity) failures.push('checkbox disabled');
		if (!disabledCheckedBox || Number.parseFloat(getComputedStyle(disabledCheckedBox.nextElementSibling).opacity) !== disabledOpacity) failures.push('checkbox disabled and checked');
		if (!disabledUncheckedBox || Number.parseFloat(getComputedStyle(disabledUncheckedBox.nextElementSibling).opacity) !== disabledOpacity) failures.push('checkbox disabled and unchecked');
		if (uncheckedBox) {
			uncheckedBox.focus({preventScroll:true,focusVisible:true});
			if (!uncheckedBox.matches(':focus-visible') || getComputedStyle(uncheckedBox).outlineColor !== tokenColor('--color-primary') || getComputedStyle(uncheckedBox).outlineStyle === 'none') failures.push('checkbox focus-visible');
		}
		if (!checkedRadio || !colorMatches(checkedRadio, 'accentColor', '--color-primary')) failures.push('radio checked');
		if (!disabledRadio || Number.parseFloat(getComputedStyle(disabledRadio.nextElementSibling).opacity) !== disabledOpacity) failures.push('radio disabled');
		if (!disabledCheckedRadio || Number.parseFloat(getComputedStyle(disabledCheckedRadio.nextElementSibling).opacity) !== disabledOpacity) failures.push('radio disabled and checked');
		const focusRadio = document.querySelector('.check-box[type="radio"][data-gallery-focus]');
		if (focusRadio) {
			focusRadio.focus({preventScroll:true,focusVisible:true});
			if (!focusRadio.matches(':focus-visible') || getComputedStyle(focusRadio).outlineColor !== tokenColor('--color-primary') || getComputedStyle(focusRadio).outlineStyle === 'none') failures.push('radio focus-visible');
		} else {
			failures.push('radio focus-visible fixture');
		}
		const badgeTokens = {ok: ['--color-success', '--color-success-bg'], warning: ['--color-warning', '--color-warning-bg'], error: ['--color-error', '--color-error-bg'], info: ['--color-info', '--color-info-bg'], neutral: ['--color-border-strong', '--color-bg-secondary']};
		for (const [state, [border, background]] of Object.entries(badgeTokens)) {
			for (const size of ['md', 'sm', 'lg']) {
				const badge = document.querySelector('[data-gallery-badge-size-state="' + size + '-' + state + '"]');
				if (!badge || !colorMatches(badge, 'borderColor', border) || !colorMatches(badge, 'backgroundColor', background)) failures.push('badge ' + size + ' ' + state);
				if (state === 'error' && badge && !colorMatches(badge, 'color', '--color-error-text')) failures.push('badge error text');
			}
		}
		const statusTokens = {ok: ['--color-success', '--color-success-bg'], warning: ['--color-warning', '--color-warning-bg'], error: ['--color-error', '--color-error-bg'], info: ['--color-info', '--color-info-bg'], neutral: ['--color-border-strong', '--color-bg-secondary']};
		for (const [state, [border, background]] of Object.entries(statusTokens)) {
			const status = document.querySelector('.status-' + state);
			if (!status || status.textContent.trim() === '' || !colorMatches(status, 'borderColor', border) || !colorMatches(status, 'backgroundColor', background)) failures.push('status ' + state);
			if (state === 'error' && status && !colorMatches(status, 'color', '--color-error-text')) failures.push('status error text');
		}
		const noticeTokens = {info: '--color-info', success: '--color-success', warning: '--color-warning', error: '--color-error'};
		for (const [state, token] of Object.entries(noticeTokens)) {
			const alert = document.querySelector('.alert-' + state);
			const toast = document.querySelector('.toast-' + state);
			const banner = document.querySelector('.site-banner-' + state);
			const expectedRole = state === 'warning' || state === 'error' ? 'alert' : 'status';
			if (!alert || !colorMatches(alert, 'borderInlineStartColor', token)) failures.push('alert ' + state);
			if (!toast || !colorMatches(toast, 'borderInlineStartColor', token)) failures.push('toast ' + state);
			if (!banner || !colorMatches(banner, 'borderInlineStartColor', token)) failures.push('site banner ' + state);
			if (alert && alert.getAttribute('role') !== expectedRole) failures.push('alert role ' + state);
			if (toast && toast.getAttribute('role') !== expectedRole) failures.push('toast role ' + state);
			if (state === 'error' && (!colorMatches(alert, 'color', '--color-error-text') || !colorMatches(toast, 'color', '--color-error-text') || !colorMatches(banner, 'color', '--color-error-text'))) failures.push('error notice text');
		}
		const closingToast = document.querySelector('.toast.toast-removing');
		if (!closingToast || Number.parseFloat(getComputedStyle(closingToast).opacity) !== 0 || getComputedStyle(closingToast).transform === 'none') failures.push('toast closing state');
		const currentLink = document.querySelector('.nav-links .nav-link[aria-current="page"]');
		if (!currentLink || !colorMatches(currentLink, 'color', '--color-text') || getComputedStyle(currentLink).textDecorationLine !== 'underline') failures.push('current-page link');
		const defaultLink = document.querySelector('[data-gallery-link-interaction]');
		if (!defaultLink || !colorMatches(defaultLink, 'color', '--color-info') || getComputedStyle(defaultLink).textDecorationLine === 'none') failures.push('default link');
		const formLabel = document.querySelector('.form-group-label');
		const definitionLabel = document.querySelector('.info-list dt');
		const longValue = document.querySelector('.long-string');
		for (const label of [formLabel, definitionLabel]) {
			if (!label) { failures.push('label wrapping fixture'); continue; }
			const style = getComputedStyle(label);
			if (style.overflowWrap !== 'normal' || style.wordBreak !== 'normal' || parseFloat(style.minInlineSize) < 128) failures.push('label wraps inside a word or is narrower than 8rem');
		}
		if (!longValue || getComputedStyle(longValue).fontFamily !== getComputedStyle(document.body).getPropertyValue('--font-mono').trim() || getComputedStyle(longValue).wordBreak !== 'break-all') failures.push('long value wrapping');
		if (defaultLink) {
			defaultLink.focus({preventScroll:true,focusVisible:true});
			const focusStyle = getComputedStyle(defaultLink);
			if (!defaultLink.matches(':focus-visible') || focusStyle.outlineStyle === 'none' && focusStyle.boxShadow === 'none') failures.push('link focus-visible');
		}
		const hubLink = document.querySelector('.hub-link');
		if (!hubLink || !colorMatches(hubLink, 'color', '--color-text') || !colorMatches(hubLink, 'borderColor', '--color-border-strong') || getComputedStyle(hubLink).textDecorationLine !== 'none') failures.push('hub entry default');
		if (hubLink) {
			hubLink.focus({preventScroll:true,focusVisible:true});
			const focus = getComputedStyle(hubLink);
			const probe = document.createElement('span');
			probe.style.cssText = 'position:absolute;visibility:hidden;box-shadow:var(--focus-ring-offset)';
			document.body.appendChild(probe);
			const expectedFocus = getComputedStyle(probe).boxShadow;
			probe.remove();
			if (!hubLink.matches(':focus-visible') || focus.boxShadow !== expectedFocus) failures.push('hub entry focus-visible');
		}
		const sorted = document.querySelector('[data-gallery-table="one"] th[aria-sort="ascending"]');
		const manyWrapper = document.querySelector('[data-gallery-table="many"]').closest('.table-wrapper');
		const emptyWrapper = document.querySelector('[data-gallery-table="empty"]').closest('.table-wrapper');
		if (!sorted || getComputedStyle(sorted).cursor !== 'pointer') failures.push('sorted table heading');
		if (!manyWrapper || getComputedStyle(manyWrapper).overflowX !== 'auto') failures.push('table horizontal overflow');
		const manyTable = document.querySelector('[data-gallery-table="many"]');
		if (manyTable && manyWrapper) {
			manyTable.style.minWidth = '60rem';
			if (manyWrapper.scrollWidth <= manyWrapper.clientWidth || manyWrapper.scrollLeft > 0) failures.push('many-row table scroll container');
		}
		if (!emptyWrapper || getComputedStyle(emptyWrapper).overflowX !== 'auto') failures.push('empty table wrapper');
		for (const closing of document.querySelectorAll('[data-gallery-component][data-gallery-state="closing"]')) {
			if (Number.parseFloat(getComputedStyle(closing).opacity) !== disabledOpacity || getComputedStyle(closing).transform === 'none') failures.push(closing.dataset.galleryComponent + ' closing');
		}
		const dialog = document.querySelector('.modal');
		if (dialog && !dialog.open) dialog.showModal();
		if (!dialog || !colorMatches(dialog, 'backgroundColor', '--color-bg-card') || !colorMatches(dialog, 'borderColor', '--color-border') || getComputedStyle(dialog, '::backdrop').backgroundColor !== tokenColor('--color-overlay')) failures.push('modal open and backdrop');
		if (dialog && dialog.open) dialog.close();
		const popover = document.querySelector('#gallery-popover');
		if (!popover || !popover.matches(':popover-open') || !colorMatches(popover, 'backgroundColor', '--color-bg-card')) failures.push('popover open');
		return failures;
	})()`))
		if err != nil {
			t.Fatalf("inspect component state styles: %v", err)
		}
		if len(styleFailures) != 0 {
			t.Fatalf("component state styles do not match their tokens: %v", styleFailures)
		}
		focusStates, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const targets = [...document.querySelectorAll('[data-gallery-focus]')];
		return targets.length >= 11 && targets.every(target => {
			target.focus({ preventScroll: true, focusVisible: true });
			return target.matches(':focus-visible');
		});
	})()`))
		if err != nil {
			t.Fatalf("inspect gallery keyboard focus states: %v", err)
		}
		if !focusStates {
			t.Fatal("component gallery does not render visible focus states for its interactive components")
		}
		if _, err := chromedp.Run(ctx, chromedp.EmulateViewport(320, 812)); err != nil {
			t.Fatalf("set mobile gallery viewport: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Navigate(browserURL+"/debug/components?theme=dark&dir=rtl")); err != nil {
			t.Fatalf("navigate to mobile gallery: %v", err)
		}
		overflow, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.documentElement.scrollWidth > window.innerWidth`))
		if err != nil {
			t.Fatalf("inspect mobile gallery overflow: %v", err)
		}
		if overflow {
			t.Fatal("component gallery overflows the 320px viewport")
		}
	}
}

func TestOwnerTokenLifecycleAndMCPAccess(t *testing.T) {
	issue := doJSONRequest(t, http.MethodPost, "/api/v1/server/preferences/tokens/primary", "", "")
	if issue.status != http.StatusCreated {
		t.Fatalf("issue primary token status = %d, want 201", issue.status)
	}
	primary := responseString(t, issue.body, "owner_token")
	if !strings.HasPrefix(primary, "own_") || len(primary) != 36 {
		t.Fatal("issued primary token has an invalid format")
	}
	if duplicate := doJSONRequest(t, http.MethodPost, "/api/v1/server/preferences/tokens/primary", primary, ""); duplicate.status != http.StatusConflict {
		t.Fatalf("issue second primary with a valid token status = %d, want 409", duplicate.status)
	}
	if missing := doJSONRequest(t, http.MethodGet, "/api/v1/server/preferences/tokens", "", ""); missing.status != http.StatusUnauthorized {
		t.Fatalf("token list without a credential status = %d, want 401", missing.status)
	}
	listed := doJSONRequest(t, http.MethodGet, "/api/v1/server/preferences/tokens", primary, "")
	if listed.status != http.StatusOK || strings.Contains(listed.body, primary) {
		t.Fatalf("primary token list status = %d or exposed a raw token", listed.status)
	}
	created := doJSONRequest(t, http.MethodPost, "/api/v1/server/preferences/tokens", primary, `{"name":"e2e-client","scope":"read-write","expires":"never"}`)
	if created.status != http.StatusCreated {
		t.Fatalf("create linked token status = %d, want 201", created.status)
	}
	linked := responseString(t, created.body, "linked_token")
	linkedID := responseString(t, created.body, "id")
	if !strings.HasPrefix(linked, "own_") || linkedID == "" {
		t.Fatal("linked token response is missing its credential or identifier")
	}
	linkedManagement := doJSONRequest(t, http.MethodPost, "/api/v1/server/preferences/tokens/"+url.PathEscape(linkedID)+"/rotate", linked, "")
	if linkedManagement.status != http.StatusForbidden {
		t.Fatalf("linked token management status = %d, want 403", linkedManagement.status)
	}
	if status := callMCPTool(t, "", "getHealthz"); status != http.StatusUnauthorized {
		t.Fatalf("MCP without a token status = %d, want 401", status)
	}
	for _, credential := range []string{primary, linked} {
		if status := callMCPTool(t, credential, "getHealthz"); status != http.StatusOK {
			t.Fatalf("MCP call with an owner credential status = %d, want 200", status)
		}
	}
	rotatedPrimary := doJSONRequest(t, http.MethodPost, "/api/v1/server/preferences/tokens/primary/rotate", primary, "")
	if rotatedPrimary.status != http.StatusOK {
		t.Fatalf("rotate primary token status = %d, want 200", rotatedPrimary.status)
	}
	primary = responseString(t, rotatedPrimary.body, "owner_token")
	if stale := doJSONRequest(t, http.MethodGet, "/api/v1/server/preferences/tokens", responseString(t, issue.body, "owner_token"), ""); stale.status != http.StatusUnauthorized {
		t.Fatalf("old primary token status = %d, want 401", stale.status)
	}
	if status := callMCPTool(t, linked, "getHealthz"); status != http.StatusOK {
		t.Fatalf("linked token did not survive primary rotation: status=%d", status)
	}
	rotatedLinked := doJSONRequest(t, http.MethodPost, "/api/v1/server/preferences/tokens/"+url.PathEscape(linkedID)+"/rotate", primary, "")
	if rotatedLinked.status != http.StatusOK {
		t.Fatalf("rotate linked token status = %d, want 200", rotatedLinked.status)
	}
	newLinked := responseString(t, rotatedLinked.body, "linked_token")
	if status := callMCPTool(t, linked, "getHealthz"); status != http.StatusUnauthorized {
		t.Fatalf("old linked token status after rotation = %d, want 401", status)
	}
	if status := callMCPTool(t, newLinked, "getHealthz"); status != http.StatusOK {
		t.Fatalf("rotated linked token status = %d, want 200", status)
	}
	if status := callMCPTool(t, primary, "getHealthz"); status != http.StatusOK {
		t.Fatalf("primary token did not survive linked rotation: status=%d", status)
	}
	revoked := doJSONRequest(t, http.MethodDelete, "/api/v1/server/preferences/tokens/"+url.PathEscape(linkedID), primary, "")
	if revoked.status != http.StatusOK {
		t.Fatalf("revoke linked token status = %d, want 200", revoked.status)
	}
	if status := callMCPTool(t, newLinked, "getHealthz"); status != http.StatusUnauthorized {
		t.Fatalf("revoked linked token status = %d, want 401", status)
	}
}

func TestPreferenceSyncFormRoundTripAndConsentGate(t *testing.T) {
	origin, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	newClient := func() *http.Client {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Client{Timeout: 15 * time.Second, Jar: jar}
	}
	get := func(client *http.Client, path string) string {
		t.Helper()
		request, err := http.NewRequest(http.MethodGet, baseURL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Accept", "text/html")
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d: %s", path, response.StatusCode, body)
		}
		return string(body)
	}
	post := func(client *http.Client, path string, values url.Values) string {
		t.Helper()
		request, err := http.NewRequest(http.MethodPost, baseURL+path, strings.NewReader(values.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", origin.String())
		request.Header.Set("Accept", "text/html")
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK {
			t.Fatalf("POST %s final status = %d: %s", path, response.StatusCode, body)
		}
		return string(body)
	}
	field := func(body, id string) string {
		t.Helper()
		pattern := regexp.MustCompile(`id="` + regexp.QuoteMeta(id) + `">([^<]+)</dd>`)
		match := pattern.FindStringSubmatch(body)
		if len(match) != 2 {
			t.Fatalf("sync page omitted %s", id)
		}
		return strings.TrimSpace(match[1])
	}
	csrf := func(body string) string {
		t.Helper()
		match := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(body)
		if len(match) != 2 {
			t.Fatal("sync page omitted its CSRF token")
		}
		return match[1]
	}
	consent := url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1}`)
	source := newClient()
	source.Jar.SetCookies(origin, []*http.Cookie{
		{Name: "cookie_consent", Value: consent, Path: "/"},
		{Name: "theme", Value: "light", Path: "/"},
		{Name: "lang", Value: "fr", Path: "/"},
		{Name: config.ProjectName + "_pref_sort", Value: "name", Path: "/"},
		{Name: "ccpa_opt_out", Value: "true", Path: "/"},
	})
	export := get(source, "/server/preferences/sync")
	if !strings.Contains(export, `action="/server/preferences/sync"`) || !strings.Contains(export, `name="code"`) {
		t.Fatal("sync page omitted its native import form")
	}
	code := field(export, "preference-code")
	decoded, err := base64.RawURLEncoding.DecodeString(code)
	if err != nil {
		t.Fatalf("decode exported preference code: %v", err)
	}
	values, err := url.ParseQuery(string(decoded))
	if err != nil {
		t.Fatalf("parse exported preference query: %v", err)
	}
	for key, want := range map[string]string{"theme": "light", "lang": "fr", config.ProjectName + "_pref_sort": "name"} {
		if values.Get(key) != want {
			t.Fatalf("exported %s = %q, want %q", key, values.Get(key), want)
		}
	}
	if values.Has("cookie_consent") || values.Has("ccpa_opt_out") || values.Has(config.ProjectName+"_build") {
		t.Fatalf("export included excluded cookies: %v", values)
	}
	destination := newClient()
	destination.Jar.SetCookies(origin, []*http.Cookie{
		{Name: "cookie_consent", Value: consent, Path: "/"},
		{Name: config.ProjectName + "_pref_keep", Value: "yes", Path: "/"},
	})
	importPage := get(destination, "/server/preferences/sync")
	post(destination, "/server/preferences/sync", url.Values{"csrf_token": {csrf(importPage)}, "code": {code}})
	cookies := map[string]string{}
	for _, cookie := range destination.Jar.Cookies(origin) {
		cookies[cookie.Name] = cookie.Value
	}
	if cookies["theme"] != "light" || cookies["lang"] != "fr" || cookies[config.ProjectName+"_pref_sort"] != "name" || cookies[config.ProjectName+"_pref_keep"] != "yes" {
		t.Fatalf("sync import did not apply exported values additively: %v", cookies)
	}
	sharedLink := "/server/preferences/sync/import?code=" + url.QueryEscape(code)
	linkDestination := newClient()
	linkDestination.Jar.SetCookies(origin, []*http.Cookie{
		{Name: "cookie_consent", Value: consent, Path: "/"},
		{Name: config.ProjectName + "_pref_keep", Value: "yes", Path: "/"},
	})
	get(linkDestination, sharedLink)
	linkCookies := map[string]string{}
	for _, cookie := range linkDestination.Jar.Cookies(origin) {
		linkCookies[cookie.Name] = cookie.Value
	}
	if linkCookies["theme"] != "light" || linkCookies["lang"] != "fr" || linkCookies[config.ProjectName+"_pref_sort"] != "name" || linkCookies[config.ProjectName+"_pref_keep"] != "yes" {
		t.Fatalf("shared import link did not apply exported values additively: %v", linkCookies)
	}
	withoutConsent := newClient()
	page := get(withoutConsent, "/server/preferences/sync")
	post(withoutConsent, "/server/preferences/sync", url.Values{"csrf_token": {csrf(page)}, "code": {code}})
	for _, cookie := range withoutConsent.Jar.Cookies(origin) {
		if cookie.Name == "theme" || cookie.Name == "lang" || strings.HasPrefix(cookie.Name, config.ProjectName+"_pref_") {
			t.Fatalf("sync import wrote %s without preference consent", cookie.Name)
		}
	}
}

func TestOwnerTokenNoJavaScriptFormLifecycle(t *testing.T) {
	newClient := func() (*http.Client, *url.URL) {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		origin, err := url.Parse(baseURL)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Client{Timeout: 15 * time.Second, Jar: jar}, origin
	}
	get := func(client *http.Client, path string) string {
		t.Helper()
		request, err := http.NewRequest(http.MethodGet, baseURL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Accept", "text/html")
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d: %s", path, response.StatusCode, body)
		}
		return string(body)
	}
	post := func(client *http.Client, origin *url.URL, path string, values url.Values) string {
		t.Helper()
		request, err := http.NewRequest(http.MethodPost, baseURL+path, strings.NewReader(values.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", origin.String())
		request.Header.Set("Accept", "text/html")
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK {
			t.Fatalf("POST %s final status = %d: %s", path, response.StatusCode, body)
		}
		return string(body)
	}
	csrf := func(body string) string {
		t.Helper()
		match := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(body)
		if len(match) != 2 || match[1] == "" {
			t.Fatalf("owner-token page has no CSRF token: %s", body[:min(len(body), 300)])
		}
		return match[1]
	}
	primaryFrom := func(body string) string {
		t.Helper()
		match := regexp.MustCompile(`own_[A-Za-z0-9_-]{32}`).FindString(body)
		if match == "" {
			t.Fatalf("token page did not reveal an owner token: %s", body[:min(len(body), 300)])
		}
		return match
	}
	first, firstOrigin := newClient()
	page := get(first, "/server/preferences/tokens")
	if !strings.Contains(page, `id="new-token-heading"`) || !strings.Contains(page, `action="/server/preferences/token/create"`) || !strings.Contains(page, `action="/server/preferences/token/restore"`) {
		t.Fatalf("owner-token page without a cookie omitted issue or restore forms: %s", page[:min(len(page), 1000)])
	}
	created := post(first, firstOrigin, "/server/preferences/token/create", url.Values{"csrf_token": {csrf(page)}})
	primary := primaryFrom(created)
	ownerCookieSet := false
	for _, cookie := range firstOriginCookies(first, firstOrigin) {
		if cookie.Value == primary {
			ownerCookieSet = true
			break
		}
	}
	if !ownerCookieSet {
		t.Fatal("primary issue form did not set the owner-token cookie")
	}
	masked := get(first, "/server/preferences/tokens")
	if strings.Contains(masked, primary) || !strings.Contains(masked, "••") {
		t.Fatal("ordinary owner-token page load did not keep the primary token masked")
	}
	revealed := post(first, firstOrigin, "/server/preferences/token/reveal", url.Values{"csrf_token": {csrf(masked)}})
	if !strings.Contains(revealed, primary) {
		t.Fatal("primary reveal form did not show the token on its one-use page load")
	}
	if !strings.Contains(revealed, `data-js-copy-visible`) || strings.Contains(revealed, `data-copy="`+primary+`"`) {
		t.Fatal("primary token copy control did not copy the visible value without placing the credential in an attribute")
	}
	if next := get(first, "/server/preferences/tokens"); strings.Contains(next, primary) {
		t.Fatal("primary token remained visible after the one-use reveal")
	}
	rotatedPage := post(first, firstOrigin, "/server/preferences/token/rotate", url.Values{"csrf_token": {csrf(masked)}, "confirm": {"1"}})
	rotated := primaryFrom(rotatedPage)
	if rotated == primary {
		t.Fatal("primary rotation retained the old credential")
	}
	if response := doJSONRequest(t, http.MethodGet, "/api/v1/server/preferences/tokens", primary, ""); response.status != http.StatusUnauthorized {
		t.Fatalf("rotated primary token remains valid: %d", response.status)
	}
	if response := doJSONRequest(t, http.MethodGet, "/api/v1/server/preferences/tokens", rotated, ""); response.status != http.StatusOK {
		t.Fatalf("replacement primary token is not valid: %d", response.status)
	}
	second, secondOrigin := newClient()
	restorePage := get(second, "/server/preferences/tokens")
	restored := post(second, secondOrigin, "/server/preferences/token/restore", url.Values{"csrf_token": {csrf(restorePage)}, "token": {rotated}})
	if !strings.Contains(restored, "primary-token-heading") || strings.Contains(restored, rotated) {
		t.Fatal("restore form did not attach the primary identity while keeping it masked")
	}
	linkedForm := get(first, "/server/preferences/tokens")
	linkedPage := post(first, firstOrigin, "/server/preferences/tokens", url.Values{
		"csrf_token": {csrf(linkedForm)}, "name": {"e2e-browser"}, "scope": {"read"}, "expires": {"7d"},
	})
	linked := primaryFrom(linkedPage)
	linkedIDMatch := regexp.MustCompile(`id="token-([^"]+)"`).FindStringSubmatch(linkedPage)
	if len(linkedIDMatch) != 2 {
		t.Fatal("linked-token issue form did not render its new token row")
	}
	linkedID := linkedIDMatch[1]
	if !strings.Contains(linkedPage, "e2e-browser") || !strings.Contains(linkedPage, linked) {
		t.Fatal("linked-token issue form did not show the new name and one-use credential")
	}
	if !strings.Contains(linkedPage, `data-js-copy-visible`) || strings.Contains(linkedPage, `data-copy="`+linked+`"`) {
		t.Fatal("linked token copy control did not copy the visible value without placing the credential in an attribute")
	}
	updateForm := get(first, "/server/preferences/tokens")
	updatePath := "/server/preferences/tokens/" + url.PathEscape(linkedID) + "/update"
	updated := post(first, firstOrigin, updatePath, url.Values{
		"csrf_token": {csrf(updateForm)}, "name": {"e2e-renamed"}, "expires": {"30d"},
	})
	if !strings.Contains(updated, "e2e-renamed") || strings.Contains(updated, "e2e-browser") {
		t.Fatal("linked-token update form did not persist its new name")
	}
	revokeForm := get(first, "/server/preferences/tokens")
	revoked := post(first, firstOrigin, "/server/preferences/tokens/"+url.PathEscape(linkedID)+"/revoke", url.Values{"csrf_token": {csrf(revokeForm)}})
	rowStart := strings.Index(revoked, `id="token-`+linkedID+`"`)
	rowEnd := min(len(revoked), rowStart+700)
	if rowStart < 0 || rowEnd < 0 || !strings.Contains(strings.ToLower(revoked), "revoked") || strings.Contains(revoked, "/"+linkedID+"/revoke") {
		context := revoked[:min(len(revoked), 1000)]
		if rowStart >= 0 {
			context = revoked[rowStart:rowEnd]
		}
		t.Fatalf("linked-token revoke form did not leave a revoked, non-actionable history row (row=%d status=%t action=%t): %s", rowStart, strings.Contains(strings.ToLower(revoked), "revoked"), strings.Contains(revoked, "/"+linkedID+"/revoke"), context)
	}
	if response := doJSONRequest(t, http.MethodGet, "/api/v1/server/preferences/tokens", linked, ""); response.status != http.StatusUnauthorized {
		t.Fatalf("revoked linked token remains valid: %d", response.status)
	}
}

func firstOriginCookies(client *http.Client, origin *url.URL) []*http.Cookie {
	return client.Jar.Cookies(origin)
}

func doJSONRequest(t *testing.T, method, path, token, body string) pageResponse {
	t.Helper()
	request, err := http.NewRequest(method, baseURL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "application/json")
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := (&http.Client{Timeout: 15 * time.Second}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return pageResponse{status: response.StatusCode, body: string(data), header: response.Header}
}

func responseString(t *testing.T, body, key string) string {
	t.Helper()
	var response struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &response); err != nil {
		t.Fatalf("decode API response: %v", err)
	}
	value, _ := response.Data[key].(string)
	if value == "" {
		t.Fatalf("API response is missing %q", key)
	}
	return value
}

func callMCPTool(t *testing.T, token, name string) int {
	t.Helper()
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":{}},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`, name)
	request, err := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("MCP-Protocol-Version", "2026-07-28")
	request.Header.Set("Mcp-Method", "tools/call")
	request.Header.Set("Mcp-Name", name)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := (&http.Client{Timeout: 15 * time.Second}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	return response.StatusCode
}

func TestStaticOfflinePageRouteIsAbsent(t *testing.T) {
	response := getPage(t, "/offline.html", "text/html")
	if response.status != http.StatusNotFound {
		t.Fatalf("static offline page status = %d, want 404", response.status)
	}
}

func TestServiceWorkerCachesOnlyMarkedPublicPages(t *testing.T) {
	response := getPage(t, "/service-worker.js", "application/javascript")
	for _, expected := range []string{"NAV_TIMEOUT_MS = 8000", "fetchNavigation(request)", "MAX_CACHE_BYTES = 50 * 1024 * 1024", "STATIC_CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000", "navigator.storage.estimate()", "boundedCachePut", "X-Offline-Cache') === 'public'", "deleteOfflinePath(cache, url)", "offlineCacheRequest(url, variant)", "OFFLINE_VARIANT", "offlineFallbackResponse(url)", "self.navigator.onLine === false", "http-equiv=\"refresh\" content=\"10\""} {
		if response.status != http.StatusOK || !strings.Contains(response.body, expected) {
			t.Errorf("service worker: status=%d, missing %q", response.status, expected)
		}
	}
	if strings.Contains(response.body, "offline.html") {
		t.Error("service worker must synthesize the offline page instead of requesting a static page")
	}
}

func TestOfflineWorkerServesCachedPageAndSynthesizesFallback(t *testing.T) {
	ctx, _ := newInstalledBrowser(t)
	pageURL := browserURL + "/server/help/mcp"
	if err := chromedp.Do(ctx, chromedp.Navigate(pageURL), chromedp.WaitVisible("h1")); err != nil {
		t.Fatalf("initial eligible public-page navigation: %v", err)
	}
	target := chromedp.FromContext(ctx).Target
	defer func() {
		online := false
		conditions := network.EmulateNetworkConditionsByRuleParams{
			EmulateOfflineServiceWorker: &online,
			MatchedNetworkConditions:    []*network.Conditions{{URLPattern: "*://*:*/*", DownloadThroughput: -1, UploadThroughput: -1}},
		}
		if _, err := cdp.Call(ctx, target, network.EmulateNetworkConditionsByRule, conditions); err != nil {
			t.Errorf("restore service-worker network conditions: %v", err)
		}
		if _, err := cdp.Call(ctx, target, network.OverrideNetworkState, network.OverrideNetworkStateParams{Offline: false, DownloadThroughput: -1, UploadThroughput: -1}); err != nil {
			t.Errorf("restore browser network state: %v", err)
		}
		if _, err := cdp.Call(ctx, target, network.SetBlockedURLs, network.SetBlockedURLsParams{}); err != nil {
			t.Errorf("clear blocked browser URLs: %v", err)
		}
	}()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		controlled, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`Boolean(navigator.serviceWorker && navigator.serviceWorker.controller)`))
		if err == nil && controlled {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	controlled, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`Boolean(navigator.serviceWorker && navigator.serviceWorker.controller)`))
	if err != nil || !controlled {
		diagnostics, diagnosticErr := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`(async () => ({secure: isSecureContext, available: 'serviceWorker' in navigator, controller: Boolean(navigator.serviceWorker && navigator.serviceWorker.controller), registrations: (await navigator.serviceWorker.getRegistrations()).map(r => ({active: r.active && r.active.state, installing: r.installing && r.installing.state, waiting: r.waiting && r.waiting.state}))}))()`, chromedp.EvalAwaitPromise))
		t.Fatalf("page is not controlled by its service worker: controlled=%t err=%v diagnostics=%v diagnosticErr=%v", controlled, err, diagnostics, diagnosticErr)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(pageURL), chromedp.WaitVisible("h1")); err != nil {
		t.Fatalf("cacheable public help-page navigation: %v", err)
	}
	cacheReady := false
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		cacheReady, err = chromedp.Run(ctx, chromedp.Evaluate[bool](`(async () => { const variant = document.querySelector('meta[name="offline-variant"]')?.content; if (!variant) return false; const url = new URL('/__offline/' + encodeURIComponent(variant) + location.pathname + location.search, location.origin); for (const name of await caches.keys()) { if (!name.startsWith('casman-cache-')) continue; if (await (await caches.open(name)).match(url.href)) return true; } return false; })()`, chromedp.EvalAwaitPromise))
		if err == nil && cacheReady {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil || !cacheReady {
		cacheState, stateErr := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`(async () => { const response = await fetch(location.href, {cache:'no-store'}); return {path:location.pathname, title:document.title, variant:document.querySelector('meta[name="offline-variant"]')?.content, marker:response.headers.get('X-Offline-Cache'), responseVariant:response.headers.get('X-Offline-Variant'), status:response.status, visibleCookieNames:document.cookie.split(';').map(cookie => cookie.trim().split('=')[0]).filter(Boolean), names:await caches.keys()}; })()`, chromedp.EvalAwaitPromise))
		t.Fatalf("eligible public page was not stored under its synthetic variant key: cached=%t err=%v state=%v stateErr=%v", cacheReady, err, cacheState, stateErr)
	}
	offlineStrings, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]string](`(async () => {
		const cache = await caches.open('casman-offline-strings');
		const response = await cache.match('/offline-strings.json');
		return response ? response.json() : {};
	})()`, chromedp.EvalAwaitPromise))
	if err != nil || offlineStrings["unavailable_message"] != "The site did not respond. It may be restarting; this page tries again automatically." || offlineStrings["reload"] != "Reload" {
		t.Fatalf("cached offline strings = %#v, err=%v", offlineStrings, err)
	}
	if _, err := cdp.Call(ctx, target, network.Enable, network.EnableParams{}); err != nil {
		t.Fatalf("enable network controls for offline simulation: %v", err)
	}
	offline := true
	conditions := network.EmulateNetworkConditionsByRuleParams{
		EmulateOfflineServiceWorker: &offline,
		MatchedNetworkConditions:    []*network.Conditions{{URLPattern: "*://*:*/*", Offline: true, DownloadThroughput: -1, UploadThroughput: -1}},
	}
	if _, err := cdp.Call(ctx, target, network.EmulateNetworkConditionsByRule, conditions); err != nil {
		t.Fatalf("emulate offline service worker network: %v", err)
	}
	if _, err := cdp.Call(ctx, target, network.OverrideNetworkState, network.OverrideNetworkStateParams{Offline: true, DownloadThroughput: -1, UploadThroughput: -1}); err != nil {
		t.Fatalf("emulate offline navigator state: %v", err)
	}
	if _, err := cdp.Call(ctx, target, network.SetBlockedURLs, network.SetBlockedURLsParams{URLPatterns: []*network.BlockPattern{{URLPattern: "*://*:*/*", Block: true}}}); err != nil {
		t.Fatalf("block app network requests while offline: %v", err)
	}
	online, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`navigator.onLine`))
	if err != nil || online {
		t.Fatalf("browser online state = %t, err=%v; want offline", online, err)
	}
	offlineState, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`new Promise((resolve, reject) => {
		const worker = navigator.serviceWorker && navigator.serviceWorker.controller;
		if (!worker) return reject(new Error('page has no controlling service worker'));
		const channel = new MessageChannel();
		const timer = setTimeout(() => reject(new Error('service worker did not acknowledge offline state')), 3000);
		channel.port1.onmessage = event => {
			clearTimeout(timer);
			resolve(event.data && event.data.online === navigator.onLine);
		};
		worker.postMessage({ type: 'NETWORK_STATE', online: navigator.onLine }, [channel.port2]);
	})`, chromedp.EvalAwaitPromise))
	if err != nil || !offlineState {
		t.Fatalf("service worker offline-state acknowledgement = %t, err=%v", offlineState, err)
	}
	resumeServer := pauseE2EServer(t)
	defer resumeServer()
	apiFailedOffline, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`fetch('/api/v1/server/healthz', {signal: AbortSignal.timeout(1000)}).then(() => false).catch(() => true)`, chromedp.EvalAwaitPromise))
	if err != nil || !apiFailedOffline {
		t.Fatalf("API request should remain network-only while offline: failed=%t err=%v", apiFailedOffline, err)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(pageURL), chromedp.WaitVisible("h1")); err != nil {
		t.Fatalf("cached public help page did not load offline: %v", err)
	}
	pageText, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.body.innerText`))
	if err != nil || !strings.Contains(strings.ToLower(pageText), "mcp") {
		t.Fatalf("offline cached page content = %q, err=%v", pageText, err)
	}
	offlineState, err = chromedp.Run(ctx, chromedp.Evaluate[bool](`new Promise((resolve, reject) => {
		if (navigator.onLine) return reject(new Error('browser returned online while offline navigation was active'));
		const worker = navigator.serviceWorker && navigator.serviceWorker.controller;
		if (!worker) return reject(new Error('cached page has no controlling service worker'));
		const channel = new MessageChannel();
		const timer = setTimeout(() => reject(new Error('service worker did not acknowledge cached-page offline state')), 3000);
		channel.port1.onmessage = event => {
			clearTimeout(timer);
			resolve(event.data && event.data.online === false);
		};
		worker.postMessage({ type: 'NETWORK_STATE', online: false }, [channel.port2]);
	})`, chromedp.EvalAwaitPromise))
	if err != nil || !offlineState {
		t.Fatalf("service worker cached-page offline-state acknowledgement = %t, err=%v", offlineState, err)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/server/contact"), chromedp.WaitVisible("h1")); err != nil {
		t.Fatalf("uncached private form did not receive synthesized offline page: %v", err)
	}
	fallback, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.body.innerText`))
	if err != nil || !strings.Contains(fallback, "You are offline") || strings.Contains(fallback, "Contact form") {
		t.Fatalf("offline fallback content = %q, err=%v", fallback, err)
	}
	online = false
	conditions.EmulateOfflineServiceWorker = &online
	conditions.MatchedNetworkConditions = []*network.Conditions{{URLPattern: "*://*:*/*", DownloadThroughput: -1, UploadThroughput: -1}}
	if _, err := cdp.Call(ctx, target, network.EmulateNetworkConditionsByRule, conditions); err != nil {
		t.Fatalf("emulate online browser with unavailable server: %v", err)
	}
	if _, err := cdp.Call(ctx, target, network.OverrideNetworkState, network.OverrideNetworkStateParams{Offline: false, DownloadThroughput: -1, UploadThroughput: -1}); err != nil {
		t.Fatalf("set browser online with unavailable server: %v", err)
	}
	if _, err := cdp.Call(ctx, target, network.SetBlockedURLs, network.SetBlockedURLsParams{}); err != nil {
		t.Fatalf("allow navigation to unavailable server: %v", err)
	}
	onlineState, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`new Promise((resolve, reject) => {
		const worker = navigator.serviceWorker && navigator.serviceWorker.controller;
		if (!worker) return reject(new Error('page has no controlling service worker'));
		const channel = new MessageChannel();
		const timer = setTimeout(() => reject(new Error('service worker did not acknowledge network state')), 3000);
		channel.port1.onmessage = event => {
			clearTimeout(timer);
			resolve(event.data && event.data.online === navigator.onLine);
		};
		worker.postMessage({ type: 'NETWORK_STATE', online: navigator.onLine }, [channel.port2]);
	})`, chromedp.EvalAwaitPromise))
	if err != nil || !onlineState {
		t.Fatalf("service worker online-state acknowledgement = %t, err=%v", onlineState, err)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/server/contact"), chromedp.WaitVisible("h1")); err != nil {
		t.Fatalf("unavailable-server fallback navigation: %v", err)
	}
	fallbackDetails, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Text        string `json:"text"`
		Refresh     string `json:"refresh"`
		ColorScheme string `json:"colorScheme"`
		Target      string `json:"target"`
	}](`( () => ({
		text: document.body.innerText,
		refresh: document.querySelector('meta[http-equiv="refresh"]')?.content || '',
		colorScheme: document.querySelector('meta[name="color-scheme"]')?.content || '',
		target: document.querySelector('main a')?.getAttribute('href') || ''
	}) )()`))
	if err != nil || !strings.Contains(fallbackDetails.Text, "The site did not respond") || strings.Contains(fallbackDetails.Text, "You are offline") || fallbackDetails.Refresh != "10" || fallbackDetails.ColorScheme != "dark light" || fallbackDetails.Target != "/server/contact" {
		t.Fatalf("unavailable-server fallback = %#v, err=%v", fallbackDetails, err)
	}
}

func TestOrdinaryTabRemovesOfflineWorkerAndShowsConnectivity(t *testing.T) {
	ctx, _ := newInstalledBrowser(t)
	if _, err := chromedp.Run(ctx, chromedp.Navigate(browserURL+"/server/help")); err != nil {
		t.Fatalf("open installed app: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.WaitVisible("h1")); err != nil {
		t.Fatalf("wait for installed app: %v", err)
	}
	ready, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(async () => {
		await navigator.serviceWorker.ready;
		if (navigator.serviceWorker.controller) return true;
		return await new Promise(resolve => {
			const onControllerChange = () => {
				if (!navigator.serviceWorker.controller) return;
				clearTimeout(timer);
				navigator.serviceWorker.removeEventListener('controllerchange', onControllerChange);
				resolve(true);
			};
			const timer = setTimeout(() => {
				navigator.serviceWorker.removeEventListener('controllerchange', onControllerChange);
				resolve(false);
			}, 10000);
			navigator.serviceWorker.addEventListener('controllerchange', onControllerChange);
			onControllerChange();
		});
	})()`, chromedp.EvalAwaitPromise))
	if err != nil || !ready {
		t.Fatalf("installed app service worker is not active: ready=%t err=%v", ready, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(async () => {
		await caches.open('casman-cache-previous-build');
		Object.defineProperty(navigator, 'standalone', { configurable: true, value: false });
		return true;
	})()`, chromedp.EvalAwaitPromise)); err != nil {
		t.Fatalf("prepare ordinary tab: %v", err)
	}
	if err := browserCDPCall(ctx, cdppage.AddScriptToEvaluateOnNewDocument, cdppage.AddScriptToEvaluateOnNewDocumentParams{Source: `Object.defineProperty(navigator, 'standalone', { configurable: true, value: false });`}); err != nil {
		t.Fatalf("mark next page as an ordinary tab: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Navigate(browserURL+"/server/help")); err != nil {
		t.Fatalf("open ordinary tab: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.WaitVisible("h1")); err != nil {
		t.Fatalf("wait for ordinary tab: %v", err)
	}
	cleanupState, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Clean              bool     `json:"clean"`
		RegistrationScopes []string `json:"registrationScopes"`
		CacheNames         []string `json:"cacheNames"`
		Standalone         bool     `json:"standalone"`
		DisplayMode        bool     `json:"displayMode"`
	}](`(async () => {
		for (let attempt = 0; attempt < 100; attempt++) {
			const registrations = await navigator.serviceWorker.getRegistrations();
			const names = await caches.keys();
			const clean = registrations.length === 0 && names.every(name => !name.startsWith('casman-'));
			if (clean) break;
			await new Promise(resolve => setTimeout(resolve, 50));
		}
		return {
			clean: (await navigator.serviceWorker.getRegistrations()).length === 0 && (await caches.keys()).every(name => !name.startsWith('casman-')),
			registrationScopes: (await navigator.serviceWorker.getRegistrations()).map(registration => registration.scope),
			cacheNames: await caches.keys(),
			standalone: navigator.standalone === true,
			displayMode: window.matchMedia('(display-mode: standalone)').matches
		};
	})()`, chromedp.EvalAwaitPromise))
	if err != nil || !cleanupState.Clean {
		t.Fatalf("ordinary tab retained this app's worker or caches: state=%+v err=%v", cleanupState, err)
	}
	hidden, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.getElementById('offline-indicator').hidden`))
	if err != nil || !hidden {
		t.Fatalf("online ordinary-tab indicator hidden=%t err=%v", hidden, err)
	}
	reserved, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.body.classList.contains('has-dock-reserve')`))
	if err != nil || !reserved {
		t.Fatalf("server response did not reserve dock space before connectivity changes: reserved=%t err=%v", reserved, err)
	}
	target := chromedp.FromContext(ctx).Target
	if _, err := cdp.Call(ctx, target, network.Enable, network.EnableParams{}); err != nil {
		t.Fatalf("enable connectivity simulation: %v", err)
	}
	if _, err := cdp.Call(ctx, target, network.OverrideNetworkState, network.OverrideNetworkStateParams{Offline: true, DownloadThroughput: -1, UploadThroughput: -1}); err != nil {
		t.Fatalf("simulate offline state: %v", err)
	}
	defer func() {
		_, _ = cdp.Call(ctx, target, network.OverrideNetworkState, network.OverrideNetworkStateParams{Offline: false, DownloadThroughput: -1, UploadThroughput: -1})
	}()
	if _, err := chromedp.Run(ctx, chromedp.WaitVisible("#offline-indicator")); err != nil {
		t.Fatalf("ordinary-tab connectivity indicator did not appear: %v", err)
	}
	reserved, err = chromedp.Run(ctx, chromedp.Evaluate[bool](`document.body.classList.contains('has-dock-reserve')`))
	if err != nil || !reserved {
		t.Fatalf("offline indicator did not reserve dock space before display: reserved=%t err=%v", reserved, err)
	}
	if _, err := cdp.Call(ctx, target, network.OverrideNetworkState, network.OverrideNetworkStateParams{Offline: false, DownloadThroughput: -1, UploadThroughput: -1}); err != nil {
		t.Fatalf("restore online state: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.WaitNotVisible("#offline-indicator")); err != nil {
		t.Fatalf("ordinary-tab connectivity indicator did not clear: %v", err)
	}
	reserved, err = chromedp.Run(ctx, chromedp.Evaluate[bool](`document.body.classList.contains('has-dock-reserve')`))
	if err != nil || !reserved {
		t.Fatalf("online indicator removed the server-rendered dock reserve: reserved=%t err=%v", reserved, err)
	}
}

func TestSSRContentNegotiationAndNotFound(t *testing.T) {
	jsonResponse := getPage(t, "/", "application/json")
	if jsonResponse.status != http.StatusOK || !strings.Contains(jsonResponse.header.Get("Content-Type"), "application/json") {
		t.Errorf("JSON negotiation: status=%d content-type=%q", jsonResponse.status, jsonResponse.header.Get("Content-Type"))
	}
	notFound := getPage(t, "/not-a-real-casman-route", "text/html")
	if notFound.status != http.StatusNotFound || !strings.Contains(notFound.body, i18n.Translate("en", "errors.not_found")) || !strings.Contains(notFound.body, "<html") {
		t.Errorf("unknown route: status=%d body=%q", notFound.status, notFound.body)
	}
}

func TestOpenAPISpecUsesCurrentRequestOrigin(t *testing.T) {
	response := getPage(t, "/api/v1/server/swagger", "application/json")
	if response.status != http.StatusOK {
		t.Fatalf("OpenAPI status = %d", response.status)
	}
	var spec struct {
		Servers []struct {
			URL string `json:"url"`
		} `json:"servers"`
	}
	if err := json.Unmarshal([]byte(response.body), &spec); err != nil {
		t.Fatal(err)
	}
	if len(spec.Servers) != 1 || spec.Servers[0].URL != baseURL {
		t.Errorf("OpenAPI server URLs = %#v, want %q", spec.Servers, baseURL)
	}
}

func TestAPIServerHealthAliases(t *testing.T) {
	for _, path := range []string{"/api/v1/server/healthz", "/api/healthz"} {
		response := getPage(t, path, "application/json")
		var health struct {
			Status string `json:"status"`
		}
		decodeErr := json.Unmarshal([]byte(response.body), &health)
		if response.status != http.StatusOK || !strings.Contains(response.header.Get("Content-Type"), "application/json") || decodeErr != nil || (health.Status != "healthy" && health.Status != "degraded") {
			t.Errorf("GET %s: status=%d content-type=%q body=%q", path, response.status, response.header.Get("Content-Type"), response.body)
		}
	}
}

func TestGraphQLExecutesManPageQuery(t *testing.T) {
	request, err := http.NewRequest(http.MethodPost, baseURL+"/api/v1/server/graphql", strings.NewReader(`{"query":"{ manName(name: \"ls\") { name section title contentRaw } }"}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), `"name":"ls"`) || strings.Contains(string(body), `"errors"`) {
		t.Fatalf("GraphQL man page query: status=%d response=%s", response.StatusCode, body)
	}
}

func newBrowser(t *testing.T, disableJavaScript bool) (context.Context, context.CancelFunc) {
	return newBrowserWithTimeout(t, disableJavaScript, 2*time.Minute)
}

func newInstalledBrowser(t *testing.T) (context.Context, context.CancelFunc) {
	ctx, cancel := newBrowser(t, false)
	if err := browserCDPCall(ctx, cdppage.Enable, cdppage.EnableParams{}); err != nil {
		cancel()
		t.Fatalf("enable browser page overrides: %v", err)
	}
	if err := browserCDPCall(ctx, cdppage.AddScriptToEvaluateOnNewDocument, cdppage.AddScriptToEvaluateOnNewDocumentParams{Source: `Object.defineProperty(navigator, 'standalone', { configurable: true, value: true });`}); err != nil {
		cancel()
		t.Fatalf("mark browser as installed app: %v", err)
	}
	return ctx, cancel
}

func newBrowserWithTimeout(t *testing.T, disableJavaScript bool, timeout time.Duration) (context.Context, context.CancelFunc) {
	t.Helper()
	allocatorCtx, allocatorCancel := remote.NewAllocator(context.Background(), browserWS)
	browserCtx, browserCancel := chromedp.NewContext(allocatorCtx, chromedp.WithNewBrowserContext())
	browserCtx, timeoutCancel := context.WithTimeout(browserCtx, timeout)
	cancel := func() {
		timeoutCancel()
		browserCancel()
		allocatorCancel()
	}
	if disableJavaScript {
		if err := chromedp.Do(browserCtx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, emulation.SetScriptExecutionDisabled, emulation.SetScriptExecutionDisabledParams{Value: true})
			return err
		})); err != nil {
			cancel()
			t.Fatalf("disable JavaScript: %v", err)
		}
	}
	t.Cleanup(cancel)
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		prefix := strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
				return r
			}
			return '-'
		}, t.Name())
		if html, err := chromedp.Run(browserCtx, chromedp.OuterHTML("html")); err == nil {
			_ = os.WriteFile(filepath.Join(artifactDir, prefix+".html"), []byte(html), 0o600)
		}
		if screenshot, err := chromedp.Run(browserCtx, chromedp.CaptureScreenshot()); err == nil {
			_ = os.WriteFile(filepath.Join(artifactDir, prefix+".png"), screenshot, 0o600)
		}
	})
	return browserCtx, cancel
}

func TestNoJavaScriptSearchAndPreferences(t *testing.T) {
	ctx, _ := newBrowser(t, true)
	if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/search?q=ls")); err != nil {
		t.Fatalf("no-JS search navigation: %v", err)
	}
	search := getPage(t, "/search?q=ls", "text/html")
	if search.status != http.StatusOK || !strings.Contains(search.body, "ls") || !strings.Contains(search.body, `class="result-list"`) {
		t.Fatalf("no-JS search response did not include results: status=%d", search.status)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/man/ls")); err != nil {
		t.Fatalf("no-JS man-page navigation: %v", err)
	}
	nativeTOC, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const toc = document.querySelector('nav.toc-sidebar details');
		const content = document.querySelector('.manpage-content');
		return Boolean(toc && toc.open && toc.querySelector('.toc-list a[href^="#"]') && content && content.tabIndex === 0);
	})()`))
	if err != nil || !nativeTOC {
		t.Fatalf("no-JS table of contents or selectable page content is unavailable: ok=%t err=%v", nativeTOC, err)
	}
	exports, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]string](`(() => {
		const actions = document.querySelector('.manpage-header [data-js-page-actions]');
		if (!actions) return {};
		const href = suffix => actions.querySelector('a[href$=".' + suffix + '"]')?.getAttribute('href') || '';
		return {text:href('txt'), markdown:href('md'), json:href('json'), raw:href('raw'), pdf:href('pdf'), epub:href('epub'), mobi:href('mobi'), html:href('html'), print:href('shtml')};
	})()`))
	if err != nil {
		t.Fatalf("inspect no-JS export links: %v", err)
	}
	exportForm, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`(() => {
		const form = document.querySelector('form[data-export-options][method="get"]');
		if (!form) return {};
		return {
			action: form.action,
			format: form.querySelector('select[name="format"]')?.value || '',
			language: form.querySelector('select[name="lang"]')?.value || '',
			checkboxes: [...form.querySelectorAll('input[type="checkbox"]')].map(input => ({name: input.name, checked: input.checked})),
			submit: Boolean(form.querySelector('button[type="submit"], input[type="submit"]')),
		};
	})()`))
	if err != nil {
		t.Fatalf("inspect no-JS export options form: %v", err)
	}
	if exportForm["action"] == nil || !strings.HasSuffix(fmt.Sprint(exportForm["action"]), ".pdf") || exportForm["submit"] != true {
		t.Fatalf("no-JS export options form is not a native GET download form: %#v", exportForm)
	}
	exportAction, err := url.Parse(fmt.Sprint(exportForm["action"]))
	browserOrigin, originErr := url.Parse(browserURL)
	if err != nil || originErr != nil || exportAction.Scheme != browserOrigin.Scheme || !strings.EqualFold(exportAction.Host, browserOrigin.Host) {
		t.Fatalf("no-JS export action is outside the browser origin: action=%q error=%v origin-error=%v", exportForm["action"], err, originErr)
	}
	optionExport := getPage(t, exportAction.RequestURI()+"?format=html&lang=en&toc=on&tldr=on", "text/html")
	if optionExport.status != http.StatusOK || !strings.Contains(optionExport.body, `aria-label="Table of contents"`) || !strings.Contains(optionExport.body, "<h3>TLDR</h3>") {
		t.Fatalf("no-JS export options response = %d, missing selected options: %s", optionExport.status, optionExport.body[:min(len(optionExport.body), 500)])
	}
	for _, format := range []string{"text", "markdown", "json", "raw", "pdf", "epub", "mobi", "html", "print"} {
		if exports[format] == "" {
			t.Errorf("no-JS man page is missing its direct %s link", format)
		}
	}
	for _, format := range []struct {
		name        string
		contentType string
	}{
		{name: "text", contentType: "text/plain"},
		{name: "markdown", contentType: "text/markdown"},
		{name: "json", contentType: "application/json"},
		{name: "raw", contentType: "text/plain"},
		{name: "pdf", contentType: "application/pdf"},
		{name: "epub", contentType: "application/epub+zip"},
		{name: "mobi", contentType: "application/x-mobipocket-ebook"},
		{name: "html", contentType: "text/html"},
		{name: "print", contentType: "text/html"},
	} {
		if exports[format.name] == "" {
			continue
		}
		page := getPage(t, exports[format.name], format.contentType)
		if page.status != http.StatusOK || !strings.HasPrefix(page.header.Get("Content-Type"), format.contentType) || page.body == "" {
			t.Errorf("no-JS %s export %s failed: status=%d, Content-Type=%q, body=%q", format.name, exports[format.name], page.status, page.header.Get("Content-Type"), page.body)
			continue
		}
		if format.name == "print" && strings.Contains(strings.ToLower(page.header.Get("Content-Disposition")), "attachment") {
			t.Errorf("no-JS print route unexpectedly forces a download: Content-Disposition=%q", page.header.Get("Content-Disposition"))
		}
		if format.name != "print" && !strings.Contains(strings.ToLower(page.header.Get("Content-Disposition")), "attachment") {
			t.Errorf("no-JS %s export does not use the browser's native download flow: Content-Disposition=%q", format.name, page.header.Get("Content-Disposition"))
		}
		if format.name == "print" && (!strings.Contains(page.body, `class="manpage"`) || !strings.Contains(strings.ToLower(page.body), "ls")) {
			t.Errorf("no-JS print export does not contain the rendered man page: %q", page.body)
		}
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/server/preferences")); err != nil {
		t.Fatalf("no-JS preferences navigation: %v", err)
	}
	preferences := getPage(t, "/server/preferences", "text/html")
	if preferences.status != http.StatusOK || !strings.Contains(strings.ToLower(preferences.body), `name="theme"`) || !strings.Contains(strings.ToLower(preferences.body), `method="post"`) {
		t.Fatalf("no-JS preferences form is not available: status=%d", preferences.status)
	}
	csrfMarker := `name="csrf_token" value="`
	csrfStart := strings.Index(preferences.body, csrfMarker)
	if csrfStart < 0 {
		t.Fatal("no-JS preferences form is missing its CSRF token")
	}
	csrfStart += len(csrfMarker)
	csrfEnd := strings.IndexByte(preferences.body[csrfStart:], '"')
	if csrfEnd < 0 {
		t.Fatal("no-JS preferences form has a malformed CSRF token")
	}
	csrfToken := preferences.body[csrfStart : csrfStart+csrfEnd]
	var csrfCookie string
	for _, cookie := range preferences.header.Values("Set-Cookie") {
		if strings.HasPrefix(cookie, "csrf_token=") {
			csrfCookie = strings.SplitN(cookie, ";", 2)[0]
			break
		}
	}
	if csrfCookie == "" {
		t.Fatal("no-JS preferences response is missing the CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrfToken}, "theme": {"light"}}
	request, err := http.NewRequest(http.MethodPost, baseURL+"/server/preferences", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Cookie", csrfCookie)
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("no-JS preferences POST status = %d, want 303", response.StatusCode)
	}
	csrfFailure, err := http.NewRequest(http.MethodPost, baseURL+"/server/preferences", strings.NewReader(url.Values{"theme": {"dark"}}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	csrfFailure.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	failureResponse, err := client.Do(csrfFailure)
	if err != nil {
		t.Fatal(err)
	}
	_ = failureResponse.Body.Close()
	if failureResponse.StatusCode != http.StatusForbidden {
		t.Fatalf("preferences POST without a CSRF token status = %d, want 403", failureResponse.StatusCode)
	}
	resetForm := url.Values{"csrf_token": {csrfToken}, "action": {"reset"}}
	resetRequest, err := http.NewRequest(http.MethodPost, baseURL+"/server/preferences", strings.NewReader(resetForm.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	resetRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resetRequest.Header.Set("Cookie", csrfCookie+"; theme=light; lang=ar; cookie_consent=accepted; ccpa_opt_out=true; casman_build=42; casman_pref_tldr=on")
	resetResponse, err := client.Do(resetRequest)
	if err != nil {
		t.Fatal(err)
	}
	_ = resetResponse.Body.Close()
	if resetResponse.StatusCode != http.StatusSeeOther || resetResponse.Header.Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("preference reset response status=%d Clear-Site-Data=%q", resetResponse.StatusCode, resetResponse.Header.Get("Clear-Site-Data"))
	}
	deletedCookies := make(map[string]bool)
	for _, cookie := range resetResponse.Cookies() {
		if cookie.MaxAge < 0 {
			deletedCookies[cookie.Name] = true
		}
	}
	for _, name := range []string{"theme", "lang", "cookie_consent", "ccpa_opt_out", "casman_build", "casman_pref_tldr"} {
		if !deletedCookies[name] {
			t.Errorf("preference reset did not expire %q", name)
		}
	}
}

func TestTextBrowserGetsServerRenderedNavigationAndPageControls(t *testing.T) {
	request, err := http.NewRequest(http.MethodGet, baseURL+"/man/ls", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("User-Agent", "Lynx/2.9")
	request.Header.Set("Accept", "text/html")
	response, err := (&http.Client{Timeout: 15 * time.Second}).Do(request)
	if err != nil {
		t.Fatalf("request man page as a no-JS text browser: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	html := string(body)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("text-browser man page status = %d, want %d", response.StatusCode, http.StatusOK)
	}
	page := map[string]bool{
		"noJSMode":                   strings.Contains(html, `data-render-mode="no-js"`),
		"navigation":                 strings.Contains(html, `data-no-js-alternative="navigation"`) && strings.Contains(html, `href="/browse"`),
		"responsiveControlsRemoved":  !strings.Contains(html, `id="nav-toggle"`) && !strings.Contains(html, `id="nav-panel"`) && !strings.Contains(html, `class="nav-toggle"`),
		"tableOfContentsVisible":     strings.Contains(html, `<details`) && strings.Contains(html, `open=""`) && strings.Contains(html, `class="toc-list"`),
		"contentSelectable":          strings.Contains(html, `class="manpage-content"`) && strings.Contains(html, `tabindex="0"`),
		"deadCopyOrBookmarkControls": strings.Contains(html, `data-js-copy`) || strings.Contains(html, `data-js-bookmark`),
		"scriptsRemoved":             !strings.Contains(html, `<script`),
	}
	for _, check := range []string{"noJSMode", "navigation", "responsiveControlsRemoved", "tableOfContentsVisible", "contentSelectable", "scriptsRemoved"} {
		if !page[check] {
			t.Errorf("text-browser no-JS alternative is missing %s: %v", check, page)
		}
	}
	if page["deadCopyOrBookmarkControls"] {
		t.Errorf("text-browser no-JS alternative contains a JavaScript-only control: %v", page)
	}
}

func TestTextBrowserNavigationRemainsVisibleOnMobile(t *testing.T) {
	ctx, cancel := newBrowser(t, false)
	defer cancel()
	if err := browserCDPCall(ctx, emulation.SetUserAgentOverride, emulation.SetUserAgentOverrideParams{UserAgent: "Lynx/2.9"}); err != nil {
		t.Fatalf("set text-browser user agent: %v", err)
	}
	userAgent, err := chromedp.Run(ctx, chromedp.Evaluate[string](`navigator.userAgent`))
	if err != nil || !strings.Contains(userAgent, "Lynx/2.9") {
		t.Fatalf("text-browser user agent = %q, err=%v", userAgent, err)
	}
	if err := browserCDPCall(ctx, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{"User-Agent": "Lynx/2.9"}}); err != nil {
		t.Fatalf("set text-browser request header: %v", err)
	}
	if err := chromedp.Do(ctx, chromedp.EmulateViewport(375, 812), chromedp.Navigate(browserURL+"/man/ls")); err != nil {
		t.Fatalf("navigate to man page as mobile text browser: %v", err)
	}
	state, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`(() => {
		const nav = document.querySelector('[data-no-js-alternative="navigation"]');
		const link = nav && nav.querySelector('a[href="/browse"]');
		return { found: Boolean(nav), display: nav ? getComputedStyle(nav).display : '', link: Boolean(link), mode: document.documentElement.dataset.renderMode || '', url: location.href };
	})()`))
	if err != nil || state["found"] != true || state["display"] != "flex" || state["link"] != true {
		t.Fatalf("mobile text-browser navigation state = %#v, err=%v", state, err)
	}
}

func TestTextBrowserReceivesNoJSHTMLForEveryServerPage(t *testing.T) {
	pages := []string{
		"/", "/browse", "/search?q=ls", "/man/ls", "/compare/ls", "/whatis/ls", "/apropos?q=files",
		"/server/about", "/server/dpo", "/server/privacy", "/server/contact", "/server/help",
		"/server/help/mcp", "/server/terms", "/server/security", "/server/security/policy",
		"/server/security/thanks", "/server/preferences", "/server/preferences/sync",
		"/server/preferences/tokens", "/server/preferences/bookmarks", "/server/healthz", "/healthz", "/server/docs/swagger",
		"/server/docs/graphql",
	}
	for _, path := range pages {
		t.Run(path, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodGet, baseURL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("User-Agent", "Lynx/2.9")
			request.Header.Set("Accept", "text/html")
			request.Header.Set("Authorization", "Bearer "+operatorToken)
			response, err := (&http.Client{Timeout: 15 * time.Second}).Do(request)
			if err != nil {
				t.Fatalf("request no-JS page: %v", err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusOK)
			}
			if !strings.Contains(response.Header.Get("Content-Type"), "text/html") {
				t.Fatalf("Content-Type = %q, want HTML", response.Header.Get("Content-Type"))
			}
			html := string(body)
			if !strings.Contains(html, `data-render-mode="no-js"`) {
				t.Error("response is missing the server-rendered no-JS marker")
			}
			for _, forbidden := range []string{"<script", "javascript:", " onclick=", " onsubmit=", " onload="} {
				if strings.Contains(strings.ToLower(html), forbidden) {
					t.Errorf("no-JS response contains executable content %q", forbidden)
				}
			}
			switch path {
			case "/server/docs/swagger":
				if !strings.Contains(html, "<code>GET /api/v1/") || !strings.Contains(html, "</code> — ") {
					t.Error("text-browser Swagger page is missing its server-rendered method/path/summary list")
				}
			case "/server/docs/graphql":
				for _, expected := range []string{`method="get" action="/api/v1/server/graphql"`, `name="query"`, "{ __typename }"} {
					if !strings.Contains(html, expected) {
						t.Errorf("text-browser GraphQL page is missing %q", expected)
					}
				}
			}
		})
	}
}

func TestHubTitlesHaveLinkAffordance(t *testing.T) {
	ctx, _ := newBrowser(t, false)
	if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/server/help")); err != nil {
		t.Fatalf("navigate to help hub: %v", err)
	}
	style, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]string](`(() => {
		const title = document.querySelector('.hub-link .hub-title');
		if (!title) return {};
		const computed = getComputedStyle(title);
		return {color: computed.color, decoration: computed.textDecorationLine};
	})()`))
	if err != nil {
		t.Fatalf("inspect hub title styles: %v", err)
	}
	if style["color"] == "" || !strings.Contains(style["decoration"], "underline") {
		t.Fatalf("hub title lacks link affordance: color=%q decoration=%q", style["color"], style["decoration"])
	}
}

func TestHealthAutoRefreshHonorsReducedMotion(t *testing.T) {
	for _, test := range []struct {
		name   string
		motion string
		paused bool
	}{{"reduced motion starts paused", "reduce", true}, {"normal motion starts active", "no-preference", false}} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := newBrowser(t, false)
			defer cancel()
			if err := browserCDPCall(ctx, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: []*emulation.MediaFeature{{Name: "prefers-reduced-motion", Value: test.motion}}}); err != nil {
				t.Fatalf("set %s motion preference: %v", test.motion, err)
			}
			if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/server/healthz"), chromedp.WaitVisible("[data-js-health-auto-refresh-pause]"), chromedp.Sleep(1300*time.Millisecond)); err != nil {
				t.Fatalf("load health page with %s motion preference: %v", test.motion, err)
			}
			state, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]string](`(() => {
				const button = document.querySelector('[data-js-health-auto-refresh-pause]');
				const countdown = document.querySelector('#countdown');
				return {pressed: button?.getAttribute('aria-pressed') || '', label: button?.textContent.trim() || '', countdown: countdown?.textContent || ''};
			})()`))
			if err != nil {
				t.Fatalf("inspect health auto-refresh state: %v", err)
			}
			wantPressed, wantLabel := "false", "Pause"
			if test.paused {
				wantPressed, wantLabel = "true", "Resume"
			}
			if state["pressed"] != wantPressed || state["label"] != wantLabel {
				t.Errorf("pause control state = pressed %q label %q, want %q %q", state["pressed"], state["label"], wantPressed, wantLabel)
			}
			countdown, err := strconv.Atoi(state["countdown"])
			if err != nil {
				t.Fatalf("parse auto-refresh countdown %q: %v", state["countdown"], err)
			}
			if test.paused && countdown != 30 {
				t.Errorf("reduced-motion countdown = %d, want 30", countdown)
			}
			if !test.paused && countdown >= 30 {
				t.Errorf("normal-motion countdown = %d, want it to advance below 30", countdown)
			}
		})
	}
}

func TestFullBrowserAssetsThemeAndResponsiveLayout(t *testing.T) {
	ctx, _ := newBrowser(t, false)
	if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
		_, err := cdp.Call(ctx, target, network.ClearBrowserCookies, cdp.Empty{})
		return err
	})); err != nil {
		t.Fatalf("clear browser cookies before first-visit checks: %v", err)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/")); err != nil {
		t.Fatalf("initialize browser target: %v", err)
	}
	var (
		mu        sync.Mutex
		jsErrors  []string
		failures  []string
		requested = make(map[network.RequestID]string)
	)
	target := chromedp.FromContext(ctx).Target
	if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
		_, err := cdp.Call(ctx, target, network.Enable, network.EnableParams{})
		return err
	})); err != nil {
		t.Fatalf("enable network events: %v", err)
	}
	go func() {
		for event, err := range cdp.Events(ctx, target, network.RequestWillBeSent) {
			if err != nil {
				return
			}
			mu.Lock()
			requested[event.RequestID] = event.Request.URL
			mu.Unlock()
		}
	}()
	go func() {
		for event, err := range cdp.Events(ctx, target, network.LoadingFailed) {
			if err != nil {
				return
			}
			mu.Lock()
			url := requested[event.RequestID]
			if strings.HasPrefix(url, browserURL) && !strings.Contains(event.ErrorText, "net::ERR_ABORTED") {
				failures = append(failures, url+": "+event.ErrorText)
			}
			mu.Unlock()
		}
	}()
	go func() {
		for event, err := range cdp.Events(ctx, target, runtime.ExceptionThrown) {
			if err != nil {
				return
			}
			mu.Lock()
			if event.ExceptionDetails != nil {
				jsErrors = append(jsErrors, event.ExceptionDetails.Text)
			}
			mu.Unlock()
		}
	}()
	go func() {
		for event, err := range cdp.Events(ctx, target, runtime.ConsoleAPICalled) {
			if err != nil {
				return
			}
			mu.Lock()
			if string(event.Type) == "error" {
				jsErrors = append(jsErrors, "console.error")
			}
			mu.Unlock()
		}
	}()
	for _, step := range []struct {
		name   string
		action chromedp.Action[chromedp.Void]
	}{
		{name: "wait for consent banner", action: chromedp.WaitVisible("#cookie-consent")},
		{name: "accept consent", action: chromedp.Click(`#cookie-consent form[action="/server/consent"] button.btn-primary`)},
		{name: "wait for consent banner dismissal", action: chromedp.WaitNotPresent("#cookie-consent")},
		{name: "wait for search form", action: chromedp.WaitVisible("[data-js-search-form]")},
		{name: "wait for JavaScript search control", action: chromedp.WaitVisible("[data-js-search]")},
		{name: "focus search input", action: chromedp.Focus(`[data-js-search-form] input[name="q"]`)},
		{name: "type query", action: chromedp.SendKeys(`[data-js-search-form] input[name="q"]`, "ls")},
	} {
		stepCtx, stepCancel := context.WithTimeout(ctx, 25*time.Second)
		_, err := chromedp.Run(stepCtx, step.action)
		stepCancel()
		if err != nil {
			t.Fatalf("full-browser search %s: %v", step.name, err)
		}
	}
	waitCtx, waitCancel := context.WithTimeout(ctx, 25*time.Second)
	_, waitErr := chromedp.Run(waitCtx, chromedp.WaitVisible("[data-js-autocomplete-item]"))
	waitCancel()
	if waitErr != nil {
		state, stateErr := chromedp.Run(ctx, chromedp.Evaluate[string](`JSON.stringify({value:document.querySelector('[data-js-search]')?.value,searchScript:[...document.scripts].map(s=>s.src).filter(src=>src.includes('/static/js/')),dropdown:document.querySelector('[data-js-autocomplete-list]')?.outerHTML,apiRequests:performance.getEntriesByType('resource').map(e=>e.name).filter(n=>n.includes('/autocomplete'))})`))
		t.Fatalf("full-browser search wait for autocomplete: %v (state: %s, inspect: %v)", waitErr, state, stateErr)
	}
	if err := chromedp.Do(ctx,
		chromedp.Click(`[data-js-search-form] button[type="submit"]`),
		chromedp.WaitVisible(".result-list"),
	); err != nil {
		t.Fatalf("full-browser search submit query: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.EmulateViewport(375, 812),
		chromedp.Navigate(browserURL+"/man/ls"),
		chromedp.WaitVisible("[data-js-manpage]"),
		chromedp.WaitVisible("[data-js-copy-page]"),
	); err != nil {
		t.Fatalf("responsive man-page flow: %v", err)
	}
	hooks, err := chromedp.Run(ctx, chromedp.Evaluate[string](`JSON.stringify({
		manpage: document.querySelectorAll('[data-js-manpage]').length,
		copyButtons: document.querySelectorAll('[data-js-copy]').length,
		copyLinks: document.querySelectorAll('[data-js-copy-link]').length,
		copyPage: document.querySelectorAll('[data-js-copy-page]').length
	})`))
	if err != nil {
		t.Fatalf("inspect JavaScript hook attributes: %v", err)
	}
	var hookCounts map[string]int
	if err := json.Unmarshal([]byte(hooks), &hookCounts); err != nil {
		t.Fatalf("decode JavaScript hook counts %q: %v", hooks, err)
	}
	if hookCounts["manpage"] != 1 || hookCounts["copyButtons"] == 0 || hookCounts["copyLinks"] == 0 || hookCounts["copyPage"] != 1 {
		t.Fatalf("JavaScript hook counts = %v", hookCounts)
	}
	copyLabelsPresent, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`Array.from(document.querySelectorAll('[data-js-copy], [data-js-copy-visible], [data-js-copy-link], [data-js-copy-page]')).every(button => button.dataset.copiedLabel && button.getAttribute('aria-live') === 'polite')`))
	if err != nil || !copyLabelsPresent {
		t.Fatalf("copy controls do not have translated success labels: present=%t error=%v", copyLabelsPresent, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[any](`Object.defineProperty(navigator, 'clipboard', {configurable:true, value:{writeText:async text => {window.__casmanCopied=text;}}})`)); err != nil {
		t.Fatalf("install clipboard test stub: %v", err)
	}
	waitForBrowserState := func(name, expression string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		var lastErr error
		for time.Now().Before(deadline) {
			ready, err := chromedp.Run(ctx, chromedp.Evaluate[bool](expression))
			lastErr = err
			if err == nil && ready {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		state, _ := chromedp.Run(ctx, chromedp.Evaluate[string](`JSON.stringify({className: document.documentElement.className, themeTarget: document.querySelector('.theme-toggle-form input[name="theme"]')?.value || ''})`))
		t.Fatalf("browser control %q did not reach its expected state: %v; state=%s", name, lastErr, state)
	}
	waitForThemeCookie := func(value string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			cookie, err := browserCookie(ctx, "theme")
			if err == nil && cookie != nil && cookie.Value == value && cookie.HTTPOnly {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		cookie, err := browserCookie(ctx, "theme")
		if err != nil {
			t.Fatalf("read HttpOnly theme preference cookie: %v", err)
		}
		if cookie == nil {
			t.Fatalf("theme preference cookie is missing; want %q", value)
		}
		t.Fatalf("theme preference cookie = %q (HttpOnly=%t), want %q and HttpOnly", cookie.Value, cookie.HTTPOnly, value)
	}
	for _, control := range []struct {
		name     string
		selector string
		expected string
	}{
		{name: "copy block", selector: `[data-js-copy]`, expected: `(() => { const button = document.querySelector('[data-js-copy]'); const value = button.closest('.code-block').querySelector('.copy-value, .code-content, pre code, pre'); return window.__casmanCopied === value.innerText && window.__casmanCopied !== button.dataset.copy; })()`},
		{name: "copy section link", selector: `[data-js-copy-link]`, expected: `typeof window.__casmanCopied === 'string' && window.__casmanCopied.includes(location.pathname + '#')`},
		{name: "copy page", selector: `[data-js-copy-page]`, expected: `typeof window.__casmanCopied === 'string' && window.__casmanCopied.includes('DESCRIPTION')`},
	} {
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[any](`window.__casmanCopied = ''`)); err != nil {
			t.Fatalf("reset clipboard result before %s: %v", control.name, err)
		}
		if control.name == "copy block" {
			if _, err := chromedp.Run(ctx, chromedp.Evaluate[any](`document.querySelector('[data-js-copy]').dataset.copy = 'attribute-only sentinel'`)); err != nil {
				t.Fatalf("replace copy attribute with a sentinel: %v", err)
			}
		}
		if _, err := chromedp.Run(ctx, chromedp.Click(control.selector)); err != nil {
			t.Fatalf("activate %s control: %v", control.name, err)
		}
		waitForBrowserState(control.name, control.expected)
		waitForBrowserState(control.name+" feedback", fmt.Sprintf(`(() => { const button = document.querySelector(%q); return button.classList.contains('is-copied') && button.textContent.includes(button.dataset.copiedLabel) && button.getAttribute('aria-label') === button.dataset.copiedLabel; })()`, control.selector))
	}
	waitForBrowserState("copy feedback reset", `(() => { const button = document.querySelector('[data-js-copy-page]'); return button && !button.classList.contains('is-copied') && button.getAttribute('aria-label') !== button.dataset.copiedLabel; })()`)
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[any](`navigator.clipboard.writeText = async () => { throw new Error('clipboard denied'); }; document.execCommand = () => { throw new Error('fallback denied'); }; window.__casmanCopied = '';`)); err != nil {
		t.Fatalf("configure clipboard failure path: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Click(`[data-js-copy]`)); err != nil {
		t.Fatalf("activate clipboard failure path: %v", err)
	}
	waitForBrowserState("clipboard failure feedback", `document.querySelector('[data-js-copy]')?.textContent.startsWith('✗')`)
	nextTheme, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.querySelector('.theme-toggle-form input[name="theme"]')?.value || ''`))
	if err != nil || nextTheme == "" {
		t.Fatalf("read theme-toggle target: next=%q error=%v", nextTheme, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[any](`sessionStorage.removeItem('theme-toggle-reloaded'); window.addEventListener('beforeunload', () => sessionStorage.setItem('theme-toggle-reloaded', 'yes'), { once: true });`)); err != nil {
		t.Fatalf("watch theme-toggle navigation: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Click(`.theme-toggle-form button[type="submit"]`)); err != nil {
		t.Fatalf("activate shared-header theme toggle: %v", err)
	}
	waitForBrowserState("theme toggle persistence", fmt.Sprintf(`document.documentElement.classList.contains('theme-%s') && document.querySelector('.theme-toggle-form input[name="theme"]').value !== ''`, nextTheme))
	waitForThemeCookie(nextTheme)
	for cycle := 1; cycle < 3; cycle++ {
		currentTheme := nextTheme
		nextTheme, err = chromedp.Run(ctx, chromedp.Evaluate[string](`document.querySelector('.theme-toggle-form input[name="theme"]')?.value || ''`))
		if err != nil || nextTheme == "" {
			t.Fatalf("read theme-toggle cycle %d target: next=%q error=%v", cycle+1, nextTheme, err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Click(`.theme-toggle-form button[type="submit"]`)); err != nil {
			t.Fatalf("activate theme-toggle cycle %d: %v", cycle+1, err)
		}
		waitForBrowserState(fmt.Sprintf("theme toggle cycle %d", cycle+1), fmt.Sprintf(`document.documentElement.classList.contains('theme-%s')`, nextTheme))
		waitForThemeCookie(nextTheme)
		if currentTheme == nextTheme {
			t.Fatalf("theme cycle %d did not advance: %q", cycle+1, currentTheme)
		}
	}
	navigated, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`sessionStorage.getItem('theme-toggle-reloaded') === 'yes'`))
	if err != nil || navigated {
		t.Fatalf("theme toggle reloaded the page: navigated=%t error=%v", navigated, err)
	}
	noHorizontalOverflow, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.documentElement.scrollWidth <= window.innerWidth`))
	if err != nil {
		t.Fatal(err)
	}
	if !noHorizontalOverflow {
		t.Error("375px mobile viewport has horizontal overflow")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(jsErrors) > 0 {
		t.Errorf("browser JavaScript errors: %v", jsErrors)
	}
	if len(failures) > 0 {
		t.Errorf("same-origin browser requests failed: %v", failures)
	}
}

func TestToastAPIQueuesLimitsAndDismisses(t *testing.T) {
	ctx, cancel := newBrowser(t, false)
	defer cancel()
	if _, err := chromedp.Run(ctx, chromedp.Navigate(browserURL+"/")); err != nil {
		t.Fatalf("load toast page: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Sleep(1500*time.Millisecond)); err != nil {
		t.Fatalf("wait for toast script: %v", err)
	}
	result, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`(() => {
		if (typeof window.showToast !== 'function' || typeof window.dismissAllToasts !== 'function') return {available:false};
		window.dismissAllToasts();
		for (let i = 0; i < 6; i++) window.showToast('queued error ' + i, 'error');
		const before = document.querySelectorAll('#toast-container .toast').length;
		document.dispatchEvent(new KeyboardEvent('keydown', {key:'Escape', bubbles:true}));
		return {available:true, before:before};
	})()`))
	if err != nil {
		t.Fatalf("exercise toast queue: %v", err)
	}
	if result["available"] != true || result["before"] != float64(5) {
		t.Fatalf("toast API or queue limit is incorrect: %#v", result)
	}
	if _, err := chromedp.Run(ctx, chromedp.Sleep(300*time.Millisecond)); err != nil {
		t.Fatalf("wait for toast exit animation: %v", err)
	}
	firstAfterEscape, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.querySelector('#toast-container .toast-message')?.textContent || ''`))
	if err != nil {
		t.Fatalf("inspect toast keyboard dismissal: %v", err)
	}
	if firstAfterEscape != "queued error 5" {
		t.Fatalf("Escape did not reveal the queued toast: %q", firstAfterEscape)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`window.dismissAllToasts(); true`)); err != nil {
		t.Fatalf("dismiss toast queue: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Sleep(300*time.Millisecond)); err != nil {
		t.Fatalf("wait for toast dismissal: %v", err)
	}
	remaining, err := chromedp.Run(ctx, chromedp.Evaluate[int](`document.querySelectorAll('#toast-container .toast').length`))
	if err != nil {
		t.Fatalf("inspect dismissed toasts: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("dismiss all left %d visible toasts", remaining)
	}
}

func TestBookmarkClearRemovesBrowserLocalData(t *testing.T) {
	ctx, _ := newBrowser(t, false)
	if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/man/linux/1/ls")); err != nil {
		t.Fatalf("open page before seeding browser-local bookmarks: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[any](`localStorage.setItem('casman_bookmarks', JSON.stringify([{name:'ls',section:'1',platform:'linux',added:'2025-01-15T10:30:00Z',tags:['files']}]))`)); err != nil {
		t.Fatalf("seed browser-local bookmarks: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Navigate(browserURL+"/server/preferences/bookmarks"),
		chromedp.WaitVisible(`[data-js-bookmarks-clear]`),
		chromedp.WaitVisible(`[data-js-bookmarks-list] a[href="/man/linux/1/ls"]`),
	); err != nil {
		t.Fatalf("open bookmark manager with seeded bookmark: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Click(`[data-js-bookmarks-clear]`),
		chromedp.WaitVisible(`#bookmark-clear-confirm:popover-open`),
	); err != nil {
		t.Fatalf("open bookmark-clear popover: %v", err)
	}
	popoverOpen, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const popover = document.querySelector('#bookmark-clear-confirm');
		const trigger = document.querySelector('[data-js-bookmarks-clear]');
		return Boolean(popover && popover.matches(':popover-open') && !popover.matches(':modal') && document.activeElement === trigger && getComputedStyle(popover, '::backdrop').backgroundColor === 'rgba(0, 0, 0, 0)');
	})()`))
	if err != nil || !popoverOpen {
		t.Fatalf("bookmark clear did not open as a non-modal popover: open=%t, error=%v", popoverOpen, err)
	}
	if err := chromedp.Do(ctx, chromedp.KeyEvent(kb.Escape)); err != nil {
		t.Fatalf("dismiss bookmark-clear popover with Escape: %v", err)
	}
	dismissedWithFocus, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const popover = document.querySelector('#bookmark-clear-confirm');
		const trigger = document.querySelector('[data-js-bookmarks-clear]');
		return Boolean(popover && !popover.matches(':popover-open') && trigger && document.activeElement === trigger);
	})()`))
	if err != nil || !dismissedWithFocus {
		t.Fatalf("Escape did not dismiss bookmark-clear popover and retain trigger focus: dismissed=%t, error=%v", dismissedWithFocus, err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Click(`[data-js-bookmarks-clear]`),
		chromedp.WaitVisible(`#bookmark-clear-confirm:popover-open`),
		chromedp.Click(`#bookmarks-list-heading`),
		chromedp.Sleep(50*time.Millisecond),
	); err != nil {
		t.Fatalf("dismiss bookmark-clear popover by clicking outside: %v", err)
	}
	dismissedOutside, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]bool](`(() => {
		const popover = document.querySelector('#bookmark-clear-confirm');
		const trigger = document.querySelector('[data-js-bookmarks-clear]');
		return {
			closed: Boolean(popover && !popover.matches(':popover-open')),
			focusReturned: Boolean(trigger && document.activeElement === trigger)
		};
	})()`))
	if err != nil || !dismissedOutside["closed"] || !dismissedOutside["focusReturned"] {
		t.Fatalf("outside click did not dismiss bookmark-clear popover and restore focus: state=%v, error=%v", dismissedOutside, err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Click(`[data-js-bookmarks-clear]`),
		chromedp.WaitVisible(`#bookmark-clear-confirm:popover-open`),
	); err != nil {
		t.Fatalf("reopen bookmark-clear popover for confirmation: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Click(`[data-js-bookmark-clear-action]`)); err != nil {
		t.Fatalf("confirm clearing browser-local bookmarks: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cleared, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
			const list = document.querySelector('[data-js-bookmarks-list]');
			const empty = document.querySelector('[data-js-bookmarks-empty]');
			const bookmarks = JSON.parse(localStorage.getItem('casman_bookmarks') || '[]');
			return Boolean(list && empty && list.children.length === 0 && !empty.hidden && Array.isArray(bookmarks) && bookmarks.length === 0);
		})()`))
		if err == nil && cleared {
			restored, focusErr := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.activeElement === document.querySelector('[data-js-bookmarks-clear]')`))
			if focusErr != nil || !restored {
				t.Fatalf("bookmark clear did not return focus to its trigger: restored=%t, error=%v", restored, focusErr)
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("bookmark clear did not empty browser storage and show the empty state")
}

func TestNoJavaScriptContactFormRendersSimpleChallenge(t *testing.T) {
	ctx, _ := newBrowser(t, true)
	if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/server/contact?type=abuse")); err != nil {
		t.Fatalf("no-JS contact form navigation: %v", err)
	}
	form, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]bool](`(() => {
		const form = document.querySelector('form[action="/server/contact"][method="post"]');
		const answer = form && form.querySelector('input[name="captcha"]');
		const challenge = form && form.querySelector('label[for="captcha"]');
		const captchaID = form && form.querySelector('input[type="hidden"][name="captcha_id"]');
		const csrfToken = form && form.querySelector('input[type="hidden"][name="csrf_token"]');
		return {
			hasPostForm: Boolean(form),
			hasChallenge: Boolean(challenge && challenge.textContent.trim()),
			hasAnswer: Boolean(answer && answer.required),
			hasChallengeID: Boolean(captchaID && captchaID.value),
			hasCSRFToken: Boolean(csrfToken && csrfToken.value),
			hasSubmitButton: Boolean(form && form.querySelector('button[type="submit"]'))
		};
	})()`))
	if err != nil {
		t.Fatalf("inspect no-JS contact form: %v", err)
	}
	for _, check := range []string{"hasPostForm", "hasChallenge", "hasAnswer", "hasChallengeID", "hasCSRFToken", "hasSubmitButton"} {
		if !form[check] {
			t.Errorf("no-JS contact form is missing %s: %v", check, form)
		}
	}
}

func TestContactFormDescriptorsDriveConditionalFieldsAndLimits(t *testing.T) {
	ctx, cancel := newBrowser(t, false)
	defer cancel()
	if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/server/security")); err != nil {
		t.Fatalf("security page navigation: %v", err)
	}
	contactURL, err := chromedp.Run(ctx, chromedp.Evaluate[string](`(() => {
		const link = document.querySelector('a[href*="/server/contact?security_id="]');
		return link ? link.href : '';
	})()`))
	if err != nil || contactURL == "" {
		t.Fatalf("find security contact URL: %v, %q", err, contactURL)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(contactURL)); err != nil {
		t.Fatalf("security contact form navigation: %v", err)
	}
	state, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]bool](`(() => {
		const form = document.querySelector('form[data-contact-form]');
		if (!form) return {found: false};
		const group = (name) => form.querySelector('[data-contact-field-group="' + name + '"]');
		const control = (name) => form.querySelector('[name="' + name + '"]');
		const componentOther = group('component_other');
		const creditHandle = group('credit_handle');
		const component = control('component');
		const preference = control('credit_preference');
		const key = control('researcher_gpg');
		if (!componentOther || !creditHandle || !component || !preference || !key) return {found: false};
		const initiallyHidden = componentOther.hidden && creditHandle.hidden;
		component.value = 'Other';
		component.dispatchEvent(new Event('change', {bubbles: true}));
		preference.value = 'handle';
		preference.dispatchEvent(new Event('change', {bubbles: true}));
		const enabled = !componentOther.hidden && control('component_other').required && !creditHandle.hidden && control('credit_handle').required;
		key.value = 'https://keys.example.test/key';
		key.dispatchEvent(new Event('input', {bubbles: true}));
		const urlLimit = key.maxLength === 2048;
		key.value = '-----BEGIN PGP PUBLIC KEY BLOCK-----';
		key.dispatchEvent(new Event('input', {bubbles: true}));
		const keyLimit = key.maxLength === 16384;
		preference.value = 'anonymous';
		preference.dispatchEvent(new Event('change', {bubbles: true}));
		return {found: true, initiallyHidden, enabled, urlLimit, keyLimit, hiddenAgain: creditHandle.hidden && !control('credit_handle').required};
	})()`))
	if err != nil {
		t.Fatalf("inspect descriptor-driven contact form: %v", err)
	}
	for _, check := range []string{"found", "initiallyHidden", "enabled", "urlLimit", "keyLimit", "hiddenAgain"} {
		if !state[check] {
			t.Errorf("contact descriptors did not satisfy %s: %v", check, state)
		}
	}
}

func TestContactValidationFocusesFirstInvalidField(t *testing.T) {
	ctx, cancel := newBrowser(t, false)
	defer cancel()
	if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/server/contact?type=privacy")); err != nil {
		t.Fatalf("contact form navigation: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[any](`(() => {
		const form = document.querySelector('form[data-contact-form]');
		if (!form) throw new Error('contact form not found');
		form.elements.name.value = 'Accessibility test';
		form.elements.email.value = 'invalid-email';
		form.elements.subject.value = 'Validation focus';
		form.elements.message.value = 'Check first invalid field focus.';
		form.submit();
	})()`)); err != nil {
		t.Fatalf("submit invalid contact form: %v", err)
	}
	if err := chromedp.Do(ctx, chromedp.WaitVisible(`form [aria-invalid="true"]`)); err != nil {
		t.Fatalf("wait for invalid contact field: %v", err)
	}
	focused, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		const invalid = document.querySelector('form [aria-invalid="true"]');
		return Boolean(invalid && document.activeElement === invalid);
	})()`))
	if err != nil {
		t.Fatalf("inspect first invalid field focus: %v", err)
	}
	if !focused {
		t.Fatal("first invalid contact field did not receive focus")
	}
	assertAxeWCAG21AA(t, ctx, "contact form with validation errors")
	hiddenCtx, hiddenCancel := newBrowser(t, false)
	defer hiddenCancel()
	if err := browserCDPCall(hiddenCtx, cdppage.AddScriptToEvaluateOnNewDocument, cdppage.AddScriptToEvaluateOnNewDocumentParams{Source: `document.addEventListener('DOMContentLoaded', () => {
		const form = document.querySelector('form[data-contact-form]');
		const hidden = document.createElement('div');
		hidden.hidden = true;
		hidden.innerHTML = '<input name="hidden-invalid" aria-invalid="true">';
		const disabled = document.createElement('fieldset');
		disabled.disabled = true;
		disabled.innerHTML = '<input name="disabled-invalid" aria-invalid="true">';
		form.elements.email.setAttribute('aria-invalid', 'true');
		form.prepend(hidden, disabled);
	}, {once: true});`}); err != nil {
		t.Fatalf("install hidden invalid field fixture: %v", err)
	}
	if err := chromedp.Do(hiddenCtx, chromedp.Navigate(browserURL+"/server/contact?type=privacy")); err != nil {
		t.Fatalf("hidden invalid contact form navigation: %v", err)
	}
	if err := chromedp.Do(hiddenCtx, chromedp.WaitVisible(`form input[type="email"][aria-invalid="true"]`)); err != nil {
		t.Fatalf("wait for visible invalid contact field: %v", err)
	}
	focused, err = chromedp.Run(hiddenCtx, chromedp.Evaluate[bool](`(() => {
		const visibleInvalid = Array.from(document.querySelectorAll('form [aria-invalid="true"]')).find((field) => !field.matches(':disabled') && !field.closest('[hidden]') && field.getClientRects().length > 0);
		return Boolean(visibleInvalid && visibleInvalid.name === 'email' && document.activeElement === visibleInvalid);
	})()`))
	if err != nil {
		t.Fatalf("inspect focus with hidden invalid field: %v", err)
	}
	if !focused {
		t.Fatal("hidden invalid field prevented focus from reaching the first visible error")
	}
}

func TestNoJavaScriptContactFormCompletesHoneypotReview(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 15 * time.Second, Jar: jar}
	get := func(path string) string {
		t.Helper()
		request, err := http.NewRequest(http.MethodGet, baseURL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Accept", "text/html")
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want %d", path, response.StatusCode, http.StatusOK)
		}
		return string(body)
	}
	parseInputs := func(body string) map[string]string {
		t.Helper()
		document, err := xhtml.Parse(strings.NewReader(body))
		if err != nil {
			t.Fatalf("parse contact form HTML: %v", err)
		}
		inputs := make(map[string]string)
		var formNode *xhtml.Node
		var findForm func(*xhtml.Node)
		findForm = func(node *xhtml.Node) {
			if formNode != nil {
				return
			}
			if node.Type == xhtml.ElementNode && node.Data == "form" {
				for _, attr := range node.Attr {
					if attr.Key == "action" && strings.HasSuffix(attr.Val, "/server/contact") {
						formNode = node
						return
					}
				}
			}
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				findForm(child)
			}
		}
		findForm(document)
		if formNode == nil {
			t.Fatal("contact response omitted its form")
		}
		var visit func(*xhtml.Node)
		visit = func(node *xhtml.Node) {
			if node.Type == xhtml.ElementNode && node.Data == "input" {
				name, value := "", ""
				for _, attr := range node.Attr {
					switch attr.Key {
					case "name":
						name = attr.Val
					case "value":
						value = attr.Val
					}
				}
				if name != "" {
					inputs[name] = value
				}
			}
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				visit(child)
			}
		}
		visit(formNode)
		return inputs
	}
	post := func(values url.Values) string {
		t.Helper()
		request, err := http.NewRequest(http.MethodPost, baseURL+"/server/contact", strings.NewReader(values.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Accept", "text/html")
		request.Header.Set("Origin", baseURL)
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("POST /server/contact: %v", err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK {
			t.Fatalf("POST /server/contact status = %d, want %d; response=%s", response.StatusCode, http.StatusOK, body)
		}
		return string(body)
	}

	formHTML := get("/server/contact?type=privacy")
	formInputs := parseInputs(formHTML)
	for _, name := range []string{"csrf_token", "form_token", "captcha_id", "type"} {
		if formInputs[name] == "" {
			t.Fatalf("contact form omitted %q", name)
		}
	}
	answer, ok := captchaAnswerFromHTML(formHTML)
	if !ok {
		t.Fatal("contact form did not render a solvable arithmetic CAPTCHA")
	}
	form := url.Values{
		"csrf_token":   {formInputs["csrf_token"]},
		"form_token":   {formInputs["form_token"]},
		"captcha_id":   {formInputs["captcha_id"]},
		"captcha":      {strconv.Itoa(answer)},
		"step":         {"submit"},
		"type":         {"privacy"},
		"name":         {"E2E Privacy Request"},
		"email":        {"e2e@example.invalid"},
		"request_kind": {"access"},
		"subject":      {"E2E privacy request"},
		"message":      {"Please provide the account data associated with this request."},
		"website":      {"filled honeypot"},
	}
	// The signed form token enforces the configured three-second minimum fill time.
	time.Sleep(3 * time.Second)
	reviewHTML := post(form)
	if !strings.Contains(reviewHTML, `id="review-heading"`) || !strings.Contains(reviewHTML, "e2e@example.invalid") || !strings.Contains(reviewHTML, "E2E privacy request") {
		t.Fatalf("valid report did not render its review step: %s", reviewHTML[:min(len(reviewHTML), 500)])
	}
	reviewInputs := parseInputs(reviewHTML)
	for _, name := range []string{"csrf_token", "form_token", "review_token", "step", "type", "name", "email", "request_kind", "subject", "message"} {
		if reviewInputs[name] == "" {
			t.Fatalf("review form omitted %q", name)
		}
	}
	if reviewInputs["step"] != "confirm" || reviewInputs["type"] != "privacy" || reviewInputs["review_token"] == "" {
		t.Fatalf("review form contains incorrect confirmation fields: %#v", reviewInputs)
	}
	confirm := url.Values{}
	for name, value := range reviewInputs {
		confirm.Set(name, value)
	}
	confirm.Set("confirmed", "true")
	time.Sleep(2 * time.Second)
	confirmationHTML := post(confirm)
	if !strings.Contains(confirmationHTML, `id="contact-success-heading"`) || !strings.Contains(confirmationHTML, "Report received") {
		t.Fatalf("confirmed honeypot report did not render the normal success response: %s", confirmationHTML[:min(len(confirmationHTML), 500)])
	}
}

func TestSecurityContactBrowserFlowCompletesReviewWithoutLeakingReport(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 15 * time.Second, Jar: jar}
	get := func(target string) (int, string) {
		t.Helper()
		request, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Accept", "text/html")
		request.Header.Set("Accept-Language", "en")
		request.Header.Set("User-Agent", "Lynx/2.9")
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("GET %s: %v", target, err)
		}
		defer func() {
			if err := response.Body.Close(); err != nil {
				t.Errorf("close GET %s response: %v", target, err)
			}
		}()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, string(body)
	}
	post := func(values url.Values) (int, string) {
		t.Helper()
		request, err := http.NewRequest(http.MethodPost, baseURL+"/server/contact", strings.NewReader(values.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Accept", "text/html")
		request.Header.Set("Accept-Language", "en")
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", baseURL)
		request.Header.Set("User-Agent", "Lynx/2.9")
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("POST /server/contact: %v", err)
		}
		defer func() {
			if err := response.Body.Close(); err != nil {
				t.Errorf("close contact POST response: %v", err)
			}
		}()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, string(body)
	}
	inputs := func(body string) map[string]string {
		t.Helper()
		document, err := xhtml.Parse(strings.NewReader(body))
		if err != nil {
			t.Fatalf("parse contact page: %v", err)
		}
		values := make(map[string]string)
		var containsInput func(*xhtml.Node, string) bool
		containsInput = func(root *xhtml.Node, target string) bool {
			if root.Type == xhtml.ElementNode && root.Data == "input" {
				for _, attr := range root.Attr {
					if attr.Key == "name" && attr.Val == target {
						return true
					}
				}
			}
			for child := root.FirstChild; child != nil; child = child.NextSibling {
				if containsInput(child, target) {
					return true
				}
			}
			return false
		}
		var form *xhtml.Node
		var findForm func(*xhtml.Node)
		findForm = func(node *xhtml.Node) {
			if form != nil {
				return
			}
			if node.Type == xhtml.ElementNode && node.Data == "form" && (containsInput(node, "review_token") || containsInput(node, "captcha_id")) {
				form = node
				return
			}
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				findForm(child)
			}
		}
		findForm(document)
		if form == nil {
			t.Fatal("security contact page omitted the form inputs")
		}
		var visit func(*xhtml.Node)
		visit = func(node *xhtml.Node) {
			if node.Type == xhtml.ElementNode && node.Data == "input" {
				name, value := "", ""
				for _, attr := range node.Attr {
					switch attr.Key {
					case "name":
						name = attr.Val
					case "value":
						value = attr.Val
					}
				}
				if name != "" {
					if _, exists := values[name]; !exists {
						values[name] = value
					}
				}
			}
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				visit(child)
			}
		}
		visit(form)
		return values
	}

	securityRequest, err := http.NewRequest(http.MethodGet, baseURL+"/api/v1/server/security", nil)
	if err != nil {
		t.Fatal(err)
	}
	securityRequest.Header.Set("Accept", "application/json")
	securityResponse, err := client.Do(securityRequest)
	if err != nil {
		t.Fatalf("get current security contact URL: %v", err)
	}
	var securityPage struct {
		Data struct {
			Contacts []struct {
				Type  string `json:"type"`
				Value string `json:"value"`
			} `json:"contacts"`
		} `json:"data"`
	}
	if err := json.NewDecoder(securityResponse.Body).Decode(&securityPage); err != nil {
		t.Fatalf("decode security contact links: %v", err)
	}
	if err := securityResponse.Body.Close(); err != nil {
		t.Fatalf("close security contacts response: %v", err)
	}
	securityURL := ""
	for _, contact := range securityPage.Data.Contacts {
		if contact.Type == "contact_form" {
			securityURL = contact.Value
			break
		}
	}
	parsedSecurityURL, err := url.Parse(securityURL)
	if err != nil || parsedSecurityURL.Query().Get("security_id") == "" {
		t.Fatalf("security overview omitted a valid contact form URL: %q (%v)", securityURL, err)
	}
	securityID := parsedSecurityURL.Query().Get("security_id")
	formStatus, formHTML := get(securityURL)
	if formStatus != http.StatusOK || !strings.Contains(formHTML, `name="security_id" value="`+securityID+`"`) || !strings.Contains(formHTML, `id="field-summary"`) || !strings.Contains(formHTML, `data-render-mode="no-js"`) {
		t.Fatalf("security report form status=%d did not render the valid no-JS security variant: %s", formStatus, formHTML[:min(len(formHTML), 800)])
	}
	formInputs := inputs(formHTML)
	for _, name := range []string{"csrf_token", "form_token", "captcha_id"} {
		if formInputs[name] == "" {
			t.Fatalf("security report form omitted %q", name)
		}
	}
	answer, ok := captchaAnswerFromHTML(formHTML)
	if !ok {
		t.Fatal("security report form did not render a solvable arithmetic CAPTCHA")
	}
	const privateReproduction = "e2e private reproduction steps"
	const privateImpact = "e2e private report impact"
	submission := url.Values{
		"csrf_token": {formInputs["csrf_token"]}, "form_token": {formInputs["form_token"]},
		"captcha_id": {formInputs["captcha_id"]}, "captcha": {strconv.Itoa(answer)},
		"security_id": {securityID}, "step": {"submit"},
		"name": {"E2E Security Researcher"}, "email": {"e2e-researcher@example.invalid"},
		"component": {"API"}, "severity": {"high"}, "summary": {"E2E security report summary"},
		"steps_to_reproduce": {privateReproduction}, "impact": {privateImpact},
		"credit_preference": {"anonymous"}, "coordinated_agreement": {"true"}, "disclosure_days": {"90"},
	}
	time.Sleep(4 * time.Second)
	reviewStatus, reviewHTML := post(submission)
	visibleReview := ""
	if reviewStart := strings.Index(reviewHTML, `id="review-heading"`); reviewStart >= 0 {
		visibleReview = reviewHTML[reviewStart:]
		if formStart := strings.Index(visibleReview, "<form"); formStart >= 0 {
			visibleReview = visibleReview[:formStart]
		}
	}
	if reviewStatus != http.StatusOK || !strings.Contains(reviewHTML, `id="review-heading"`) || !strings.Contains(visibleReview, "E2E security report summary") || strings.Contains(visibleReview, privateReproduction) || strings.Contains(visibleReview, privateImpact) {
		errorMatch := regexp.MustCompile(`<p class="error-message">([^<]*)</p>`).FindStringSubmatch(reviewHTML)
		errorMessage := ""
		if len(errorMatch) > 1 {
			errorMessage = errorMatch[1]
		}
		t.Fatalf("security report review did not preserve the private review contract: status=%d heading=%t summary=%t reproduction_visible=%t impact_visible=%t error=%q", reviewStatus, strings.Contains(reviewHTML, `id="review-heading"`), strings.Contains(visibleReview, "E2E security report summary"), strings.Contains(visibleReview, privateReproduction), strings.Contains(visibleReview, privateImpact), errorMessage)
	}
	reviewInputs := inputs(reviewHTML)
	if reviewInputs["step"] != "confirm" || reviewInputs["review_token"] == "" || reviewInputs["security_id"] != securityID {
		t.Fatalf("security report review omitted confirmation credentials: %#v", reviewInputs)
	}
	confirmation := url.Values{}
	for name, value := range reviewInputs {
		confirmation.Set(name, value)
	}
	confirmation.Set("confirmed", "true")
	time.Sleep(3 * time.Second)
	confirmedStatus, confirmedHTML := post(confirmation)
	trackingIDMatch := regexp.MustCompile(`sec_[0-9a-f]{16}`).FindString(confirmedHTML)
	if confirmedStatus != http.StatusOK || trackingIDMatch == "" || !strings.Contains(confirmedHTML, `id="contact-success-heading"`) || strings.Contains(confirmedHTML, "confirmation email is on its way") {
		t.Fatalf("security report confirmation status=%d omitted its tracking ID or promised undelivered email: %s", confirmedStatus, confirmedHTML[:min(len(confirmedHTML), 800)])
	}
	for _, privateValue := range []string{"e2e-researcher@example.invalid", "E2E security report summary", privateReproduction, privateImpact} {
		if strings.Contains(confirmedHTML, privateValue) {
			t.Errorf("security report confirmation exposed private value %q", privateValue)
		}
	}
}

func TestResearcherStatusPageValidTokenIsNoJSPrivateAndOneUse(t *testing.T) {
	databasePath := filepath.Join(artifactDir, "data", "db", "server.db")
	database, err := serverstore.OpenSQLiteFile(databasePath)
	if err != nil {
		t.Fatalf("open E2E application database: %v", err)
	}
	reports, _, err := securityreport.OpenOnDatabase(database, nil)
	if err != nil {
		_ = database.Close()
		t.Fatalf("open E2E report store: %v", err)
	}
	token := "e2e-valid-one-use-status-token"
	hash := sha256.Sum256([]byte(token))
	trackingID := "sec_0123456789abcdef"
	privateReport := []byte("private encrypted report payload")
	if err := reports.Save(securityreport.Report{
		TrackingID: trackingID, Severity: "high", Component: "API",
		Body: privateReport, Contact: []byte("encrypted researcher contact"),
		TokenHash: hex.EncodeToString(hash[:]), CreditPref: "anonymous",
	}); err != nil {
		_ = database.Close()
		t.Fatalf("seed E2E encrypted report metadata: %v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatalf("close E2E application database: %v", err)
	}

	client := &http.Client{Timeout: 15 * time.Second}
	requestStatus := func() (*http.Response, string) {
		t.Helper()
		target := baseURL + "/server/security/report/" + trackingID + "?token=" + url.QueryEscape(token)
		request, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Accept", "text/html")
		request.Header.Set("User-Agent", "Lynx/2.9")
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("GET researcher status page: %v", err)
		}
		body, err := io.ReadAll(response.Body)
		if err != nil {
			_ = response.Body.Close()
			t.Fatal(err)
		}
		if err := response.Body.Close(); err != nil {
			t.Fatalf("close researcher status response: %v", err)
		}
		return response, string(body)
	}
	response, body := requestStatus()
	if response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("valid status response = %d, headers=%v", response.StatusCode, response.Header)
	}
	if !strings.Contains(body, `data-render-mode="no-js"`) || strings.Contains(strings.ToLower(body), "<script") || !strings.Contains(body, trackingID) || !strings.Contains(body, "received") {
		t.Fatalf("valid status page is missing its no-JS triage view: %s", body[:min(len(body), 800)])
	}
	for _, privateValue := range []string{token, string(privateReport), "encrypted researcher contact", "e2e-researcher@example.invalid"} {
		if strings.Contains(body, privateValue) {
			t.Errorf("researcher status page exposed private value %q", privateValue)
		}
	}
	replayed, replayBody := requestStatus()
	if replayed.StatusCode != http.StatusNotFound || strings.Contains(replayBody, `id="report-status-heading"`) || strings.Contains(replayBody, "Received") {
		t.Fatalf("reused status token returned %d or exposed report status: %s", replayed.StatusCode, replayBody[:min(len(replayBody), 500)])
	}
}

func TestNoJavaScriptContactFormReportsDeliveryFailure(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 15 * time.Second, Jar: jar}
	get := func() string {
		t.Helper()
		request, err := http.NewRequest(http.MethodGet, baseURL+"/server/contact?type=privacy", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Accept", "text/html")
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("GET contact form: %v", err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK {
			t.Fatalf("GET contact form status = %d, want %d", response.StatusCode, http.StatusOK)
		}
		return string(body)
	}
	post := func(values url.Values) (int, string) {
		t.Helper()
		request, err := http.NewRequest(http.MethodPost, baseURL+"/server/contact", strings.NewReader(values.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Accept", "text/html")
		request.Header.Set("Origin", baseURL)
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("POST contact form: %v", err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, string(body)
	}
	value := func(body, name string) string {
		t.Helper()
		pattern := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `" value="([^"]*)"`)
		match := pattern.FindStringSubmatch(body)
		if len(match) != 2 {
			t.Fatalf("contact form omitted input %q", name)
		}
		return xhtml.UnescapeString(match[1])
	}

	formHTML := get()
	answer, ok := captchaAnswerFromHTML(formHTML)
	if !ok {
		t.Fatal("contact form did not render a solvable arithmetic CAPTCHA")
	}
	form := url.Values{
		"csrf_token":   {value(formHTML, "csrf_token")},
		"form_token":   {value(formHTML, "form_token")},
		"captcha_id":   {value(formHTML, "captcha_id")},
		"captcha":      {strconv.Itoa(answer)},
		"step":         {"submit"},
		"type":         {"privacy"},
		"name":         {"E2E Privacy Request"},
		"email":        {"e2e-delivery@example.invalid"},
		"request_kind": {"access"},
		"subject":      {"E2E SMTP failure"},
		"message":      {"Please provide the account data associated with this request."},
	}
	time.Sleep(3 * time.Second)
	status, reviewHTML := post(form)
	if status != http.StatusOK || !strings.Contains(reviewHTML, `id="review-heading"`) {
		t.Fatalf("valid request did not reach review: status=%d body=%s", status, reviewHTML[:min(len(reviewHTML), 500)])
	}
	form.Set("csrf_token", value(reviewHTML, "csrf_token"))
	form.Set("form_token", value(reviewHTML, "form_token"))
	form.Set("review_token", value(reviewHTML, "review_token"))
	form.Set("step", "confirm")
	form.Set("confirmed", "true")
	time.Sleep(2 * time.Second)
	status, failureHTML := post(form)
	if status != http.StatusBadRequest || !strings.Contains(failureHTML, "The report could not be delivered") {
		t.Fatalf("SMTP failure was not reported to the visitor: status=%d body=%s", status, failureHTML[:min(len(failureHTML), 500)])
	}
	if strings.Contains(failureHTML, `id="contact-success-heading"`) {
		t.Fatal("failed contact delivery incorrectly rendered the success page")
	}
	if !strings.Contains(failureHTML, `value="E2E SMTP failure"`) || !strings.Contains(failureHTML, `value="e2e-delivery@example.invalid"`) {
		t.Fatal("delivery failure response did not preserve the user's form values")
	}
}

func TestBookmarkExportStaysInBrowser(t *testing.T) {
	ctx, _ := newInstalledBrowser(t)
	if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/man/linux/1/ls")); err != nil {
		t.Fatalf("open the public man page: %v", err)
	}
	controlled, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(async () => {
		if (!('serviceWorker' in navigator)) return false;
		await navigator.serviceWorker.ready;
		for (let attempt = 0; attempt < 100; attempt++) {
			if (navigator.serviceWorker.controller) return true;
			await new Promise(resolve => setTimeout(resolve, 50));
		}
		return false;
	})()`, chromedp.EvalAwaitPromise))
	if err != nil || !controlled {
		t.Fatalf("page was not controlled by its service worker: controlled=%t error=%v", controlled, err)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(browserURL+"/man/linux/1/ls")); err != nil {
		t.Fatalf("reload the controlled man page: %v", err)
	}
	cacheState, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Eligible bool `json:"eligible"`
		Cached   bool `json:"cached"`
	}](`(async () => {
		const response = await fetch(location.href, {cache:'no-store'});
		let cached = false;
		for (const name of await caches.keys()) {
			if (!name.startsWith('casman-cache-')) continue;
			const cache = await caches.open(name);
			for (const request of await cache.keys()) {
				if (new URL(request.url).pathname.endsWith('/man/linux/1/ls')) cached = true;
			}
		}
		return {eligible:response.headers.get('X-Offline-Cache') === 'public', cached};
	})()`, chromedp.EvalAwaitPromise))
	if err != nil || cacheState.Eligible || cacheState.Cached {
		t.Fatalf("man page with its export form entered the public offline cache: state=%+v error=%v", cacheState, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[any](`localStorage.setItem('casman_bookmarks', JSON.stringify([{name:'ls',section:'1',platform:'linux',added:'2025-01-15T10:30:00Z',tags:['files']}]))`)); err != nil {
		t.Fatalf("seed browser-local bookmark: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Navigate(browserURL+"/server/preferences/bookmarks"),
		chromedp.WaitVisible(`[data-js-bookmarks-export]`),
		chromedp.WaitVisible(`[data-js-bookmarks-list] a[href="/man/linux/1/ls"]`),
	); err != nil {
		t.Fatalf("reload bookmark manager: %v", err)
	}
	state, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Visible  bool `json:"visible"`
		HasEntry bool `json:"hasEntry"`
	}](`(() => ({visible: !document.querySelector('[data-js-bookmarks-export]').hidden, hasEntry: document.querySelector('[data-js-bookmarks-list]').textContent.includes('ls(1)')}))()`))
	if err != nil || !state.Visible || !state.HasEntry {
		t.Fatalf("bookmark export control state = %#v, error = %v", state, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[any](`(() => {
		window.__bookmarkExportBlob = null;
		window.__bookmarkExportNetwork = [];
		const createObjectURL = URL.createObjectURL.bind(URL);
		URL.createObjectURL = blob => { window.__bookmarkExportBlob = blob; return createObjectURL(blob); };
		const fetch = window.fetch.bind(window);
		window.fetch = (...args) => { window.__bookmarkExportNetwork.push(String(args[0])); return fetch(...args); };
		const xhrOpen = XMLHttpRequest.prototype.open;
		XMLHttpRequest.prototype.open = function(method, url, ...args) { window.__bookmarkExportNetwork.push(String(url)); return xhrOpen.call(this, method, url, ...args); };
		HTMLAnchorElement.prototype.click = function() { window.__bookmarkExportName = this.download; window.__bookmarkExportURL = this.href; };
	})()`)); err != nil {
		t.Fatalf("instrument browser-local export: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Click(`[data-js-bookmarks-export]`)); err != nil {
		t.Fatalf("activate bookmark export: %v", err)
	}
	result, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Filename string   `json:"filename"`
		URL      string   `json:"url"`
		JSON     string   `json:"json"`
		Requests []string `json:"requests"`
	}](`(async () => ({filename:window.__bookmarkExportName,url:window.__bookmarkExportURL,json:await window.__bookmarkExportBlob.text(),requests:window.__bookmarkExportNetwork}))()`, chromedp.EvalAwaitPromise))
	if err != nil {
		t.Fatalf("inspect browser-local bookmark file: %v", err)
	}
	if result.Filename != "casman-bookmarks.json" || !strings.HasPrefix(result.URL, "blob:") || !strings.Contains(result.JSON, `"name": "ls"`) || len(result.Requests) != 0 {
		t.Fatalf("bookmark export escaped the browser or has invalid content: %#v", result)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[any](`window.__bookmarkExportBlob = null; window.__bookmarkExportName = ''; window.__bookmarkExportURL = ''; window.__bookmarkExportNetwork = [];`)); err != nil {
		t.Fatalf("reset bundle instrumentation: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Click(`[data-js-bookmarks-bundle]`)); err != nil {
		t.Fatalf("activate bookmarked pages bundle: %v", err)
	}
	bundle, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
		Filename string   `json:"filename"`
		URL      string   `json:"url"`
		HTML     string   `json:"html"`
		Requests []string `json:"requests"`
	}](`(async () => {
		const deadline = Date.now() + 15000;
		while (!window.__bookmarkExportBlob && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 50));
		return {filename:window.__bookmarkExportName,url:window.__bookmarkExportURL,html:window.__bookmarkExportBlob ? await window.__bookmarkExportBlob.text() : '',requests:window.__bookmarkExportNetwork};
	})()`, chromedp.EvalAwaitPromise))
	if err != nil {
		t.Fatalf("inspect bookmarked pages bundle: %v", err)
	}
	if bundle.Filename != "casman-bookmarked-pages.html" || !strings.HasPrefix(bundle.URL, "blob:") || !strings.Contains(bundle.HTML, "Bookmarked manual pages") || !strings.Contains(bundle.HTML, "ls(1)") || strings.Contains(bundle.HTML, "<script") || len(bundle.Requests) != 1 || !strings.HasSuffix(bundle.Requests[0], "/man/linux/1/ls") {
		t.Fatalf("bookmarked pages bundle is incomplete or did not fetch only its public page: %#v", bundle)
	}
	noJSContext, _ := newBrowser(t, true)
	if err := chromedp.Do(noJSContext, chromedp.Navigate(browserURL+"/server/preferences/bookmarks")); err != nil {
		t.Fatalf("navigate to bookmark manager without JavaScript: %v", err)
	}
	noJS, err := chromedp.Run(noJSContext, chromedp.Evaluate[struct {
		ExportHidden      bool `json:"exportHidden"`
		BundleHidden      bool `json:"bundleHidden"`
		WorkingCopyUpload bool `json:"workingCopyUpload"`
	}](`(() => { const input = document.querySelector('form[action="/server/preferences/bookmarks/manage"] input[type="file"]'); return {exportHidden:document.querySelector('[data-js-bookmarks-export]').hidden,bundleHidden:document.querySelector('[data-js-bookmarks-bundle]').hidden,workingCopyUpload:Boolean(input && input.form.method === 'post' && input.form.enctype === 'multipart/form-data' && !input.form.closest('[hidden]'))}; })()`))
	if err != nil || !noJS.ExportHidden || !noJS.BundleHidden || !noJS.WorkingCopyUpload {
		t.Fatalf("no-JavaScript bookmark controls = %#v, error = %v", noJS, err)
	}
}

func TestBookmarkImportMultipartHTTPFlow(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create bookmark import cookie jar: %v", err)
	}
	client := &http.Client{Jar: jar}
	pageRequest, err := http.NewRequest(http.MethodGet, baseURL+"/server/preferences/bookmarks", nil)
	if err != nil {
		t.Fatalf("create bookmark manager request: %v", err)
	}
	pageRequest.Header.Set("Accept", "text/html")
	page, err := client.Do(pageRequest)
	if err != nil {
		t.Fatalf("get bookmark manager CSRF token: %v", err)
	}
	pageHTML, err := io.ReadAll(io.LimitReader(page.Body, 1<<20))
	_ = page.Body.Close()
	if err != nil {
		t.Fatalf("read bookmark manager: %v", err)
	}
	if page.StatusCode != http.StatusOK {
		t.Fatalf("bookmark manager status = %d, want 200", page.StatusCode)
	}
	csrfMatch := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindSubmatch(pageHTML)
	if len(csrfMatch) != 2 {
		t.Fatalf("bookmark manager omitted its CSRF token; status=%d body=%s", page.StatusCode, pageHTML[:min(len(pageHTML), 500)])
	}
	csrfToken := string(csrfMatch[1])
	postImport := func(t *testing.T, filename, payload string) *http.Response {
		t.Helper()
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		file, err := writer.CreateFormFile("file", filename)
		if err != nil {
			t.Fatalf("create multipart bookmark file: %v", err)
		}
		if _, err := io.WriteString(file, payload); err != nil {
			t.Fatalf("write multipart bookmark file: %v", err)
		}
		if err := writer.Close(); err != nil {
			t.Fatalf("close multipart request: %v", err)
		}
		request, err := http.NewRequest(http.MethodPost, baseURL+"/server/preferences/bookmarks/import", &body)
		if err != nil {
			t.Fatalf("create bookmark import request: %v", err)
		}
		request.Header.Set("Content-Type", writer.FormDataContentType())
		request.Header.Set("X-CSRF-Token", csrfToken)
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("post bookmark import: %v", err)
		}
		t.Cleanup(func() { _ = response.Body.Close() })
		return response
	}
	checkTransferHeaders := func(t *testing.T, response *http.Response) {
		t.Helper()
		for header, want := range map[string]string{
			"Cache-Control":          "no-store",
			"Referrer-Policy":        "no-referrer",
			"X-Content-Type-Options": "nosniff",
		} {
			if got := response.Header.Get(header); got != want {
				t.Errorf("%s = %q, want %q", header, got, want)
			}
		}
	}

	t.Run("normalizes and returns an attachment", func(t *testing.T) {
		response := postImport(t, "bookmarks.json", `[{"name":"ls","section":"1","platform":"linux","added":"2025-01-15T10:30:00+02:00","tags":[" files ","manual"]}]`)
		if response.StatusCode != http.StatusOK {
			data, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
			t.Fatalf("import status = %d, want 200: %s", response.StatusCode, data)
		}
		checkTransferHeaders(t, response)
		if got := response.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
			t.Errorf("Content-Type = %q, want application/json", got)
		}
		if got := response.Header.Get("Content-Disposition"); got != `attachment; filename="casman-bookmarks.json"` {
			t.Errorf("Content-Disposition = %q, want normalized bookmark attachment", got)
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if err != nil {
			t.Fatalf("read imported bookmarks: %v", err)
		}
		var records []struct {
			Name     string    `json:"name"`
			Section  string    `json:"section"`
			Platform string    `json:"platform"`
			Added    time.Time `json:"added"`
			Tags     []string  `json:"tags"`
		}
		if err := json.Unmarshal(data, &records); err != nil {
			t.Fatalf("decode imported bookmark attachment: %v; body=%s", err, data)
		}
		wantDate := time.Date(2025, time.January, 15, 8, 30, 0, 0, time.UTC)
		if len(records) != 1 || records[0].Name != "ls" || records[0].Section != "1" || records[0].Platform != "linux" || !records[0].Added.Equal(wantDate) || strings.Join(records[0].Tags, ",") != "files,manual" {
			t.Fatalf("normalized import result = %+v", records)
		}
	})

	t.Run("rejects invalid bookmark JSON", func(t *testing.T) {
		response := postImport(t, "invalid.json", `{"unexpected":true}`)
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid import status = %d, want 400", response.StatusCode)
		}
		checkTransferHeaders(t, response)
		if got := response.Header.Get("Content-Disposition"); strings.Contains(got, "attachment") {
			t.Errorf("invalid payload unexpectedly returned an attachment: %q", got)
		}
	})
	t.Run("edits a client file through a CSRF-protected form", func(t *testing.T) {
		form := url.Values{
			"csrf_token": {csrfToken},
			"action":     {"add"},
			"name":       {"ls"},
			"section":    {"1"},
			"platform":   {"linux"},
			"bookmarks":  {"[]"},
		}
		request, err := http.NewRequest(http.MethodPost, baseURL+"/server/preferences/bookmarks/manage", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatalf("create bookmark working-copy request: %v", err)
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Accept", "text/html")
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("post bookmark working-copy form: %v", err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			data, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
			t.Fatalf("bookmark working-copy status = %d, want 200: %s", response.StatusCode, data)
		}
		checkTransferHeaders(t, response)
		data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if err != nil {
			t.Fatalf("read bookmark working copy: %v", err)
		}
		for _, expected := range []string{
			`href="/man/linux/1/ls">ls(1) · linux</a>`,
			`value="export"`,
			`id="bookmark-file-clear-confirm" popover="auto" role="dialog"`,
			`<input type="hidden" name="action" value="clear">`,
			`type="submit" popovertarget="bookmark-file-clear-confirm" popovertargetaction="hide"`,
		} {
			if !strings.Contains(string(data), expected) {
				t.Fatalf("bookmark working-copy response omitted native control %q: %s", expected, data[:min(len(data), 1000)])
			}
		}
	})
}

func TestPart16BrowserReviewMatrix(t *testing.T) {
	ctx, cancel := newBrowserWithTimeout(t, false, 120*time.Minute)
	defer cancel()
	if err := browserCDPCall(ctx, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{"Authorization": "Bearer " + operatorToken}}); err != nil {
		t.Fatalf("set operator credentials for error-page review: %v", err)
	}
	target := chromedp.FromContext(ctx).Target
	online := false
	if err := browserCDPCall(ctx, network.Enable, network.EnableParams{}); err != nil {
		t.Fatalf("enable network controls for layout-shift review: %v", err)
	}
	if err := browserCDPCall(ctx, network.EmulateNetworkConditionsByRule, network.EmulateNetworkConditionsByRuleParams{
		EmulateOfflineServiceWorker: &online,
		MatchedNetworkConditions:    []*network.Conditions{{URLPattern: "*://*:*/*", DownloadThroughput: -1, UploadThroughput: -1}},
	}); err != nil {
		t.Fatalf("reset service-worker network conditions for layout-shift review: %v", err)
	}
	if err := browserCDPCall(ctx, network.OverrideNetworkState, network.OverrideNetworkStateParams{Offline: false, DownloadThroughput: -1, UploadThroughput: -1}); err != nil {
		t.Fatalf("reset browser network state for layout-shift review: %v", err)
	}
	if err := browserCDPCall(ctx, network.SetBlockedURLs, network.SetBlockedURLsParams{}); err != nil {
		t.Fatalf("clear blocked URLs for layout-shift review: %v", err)
	}
	if err := browserCDPCall(ctx, cdppage.Enable, cdppage.EnableParams{}); err != nil {
		t.Fatalf("enable page events for layout-shift review: %v", err)
	}
	if err := browserCDPCall(ctx, runtime.Enable, cdp.Empty{}); err != nil {
		t.Fatalf("enable runtime events for console review: %v", err)
	}
	if err := browserCDPCall(ctx, cdppage.AddScriptToEvaluateOnNewDocument, cdppage.AddScriptToEvaluateOnNewDocumentParams{Source: `window.__casmanCLS = 0; window.__casmanCLSDetails = []; new PerformanceObserver(list => { for (const entry of list.getEntries()) if (!entry.hadRecentInput) { window.__casmanCLS += entry.value; window.__casmanCLSDetails.push(entry.value.toFixed(3) + ': ' + entry.sources.map(source => { const node = source.node; return node ? node.tagName.toLowerCase() + (node.id ? '#' + node.id : '') + '.' + String(node.className || '').split(/\s+/).filter(Boolean).join('.') : 'unknown'; }).join(', ')); } }).observe({type: 'layout-shift', buffered: true});`}); err != nil {
		t.Fatalf("install layout-shift observer: %v", err)
	}
	var consoleMu sync.Mutex
	var consoleWarnings []string
	go func() {
		for event, err := range cdp.Events(ctx, target, runtime.ConsoleAPICalled) {
			if err != nil {
				return
			}
			if string(event.Type) == "error" || string(event.Type) == "warning" {
				consoleMu.Lock()
				consoleWarnings = append(consoleWarnings, string(event.Type))
				consoleMu.Unlock()
			}
		}
	}()
	pages := append([]string(nil), part16BrowserReviewRoutes...)
	if routeFilter := os.Getenv("CASMAN_E2E_MATRIX_ROUTE"); routeFilter != "" {
		pages = []string{routeFilter}
	}
	viewports := []struct {
		name          string
		width, height int64
	}{
		{"mobile-320", 320, 640}, {"mobile-375", 375, 812}, {"mobile-390", 390, 844},
		{"breakpoint-639", 639, 800}, {"breakpoint-640", 640, 800},
		{"breakpoint-767", 767, 900}, {"breakpoint-768", 768, 1024},
		{"tablet-820", 820, 1180}, {"breakpoint-1023", 1023, 900},
		{"tablet-landscape", 1024, 768}, {"breakpoint-1279", 1279, 900},
		{"desktop-1280", 1280, 800}, {"breakpoint-1440", 1440, 900},
		{"wide-1920", 1920, 1080},
	}
	failures := 0
	if _, err := chromedp.Run(ctx, chromedp.Navigate(browserURL+"/")); err != nil {
		t.Fatalf("initialize browser before setting theme preferences: %v", err)
	}
	for _, theme := range []string{"dark", "light"} {
		colorScheme := theme
		if theme == "auto" {
			colorScheme = "dark"
		}
		cookie := fmt.Sprintf("theme=%s; path=/; SameSite=Lax", theme)
		setCookie := fmt.Sprintf("(() => { document.cookie = %q; return document.cookie.includes(%q); })()", cookie, "theme="+theme)
		if set, err := chromedp.Run(ctx, chromedp.Evaluate[bool](setCookie)); err != nil || !set {
			t.Fatalf("set %s theme cookie for review matrix: set=%t error=%v", theme, set, err)
		}
		for _, language := range []string{"en", "ar"} {
			for _, route := range pages {
				for _, viewport := range viewports {
					if failures >= 50 {
						t.Fatalf("stopping after 50 layout failures; first failures identify the shared defects")
					}
					if _, err := chromedp.Run(ctx, chromedp.EmulateViewport(viewport.width, viewport.height)); err != nil {
						t.Fatalf("set %s viewport for %s/%s %s: %v", viewport.name, theme, language, route, err)
					}
					if err := browserCDPCall(ctx, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: []*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: colorScheme}}}); err != nil {
						t.Fatalf("set %s color scheme for %s/%s %s: %v", theme, language, viewport.name, route, err)
					}
					browserRoute := matrixRouteURL(route, theme, language)
					if _, err := chromedp.Run(ctx, chromedp.Navigate(browserRoute)); err != nil {
						t.Errorf("navigate %s at %s in %s/%s: %v", route, viewport.name, theme, language, err)
						failures++
						continue
					}
					if _, err := chromedp.Run(ctx, chromedp.WaitReady("body")); err != nil {
						t.Errorf("navigate %s at %s in %s/%s: %v", route, viewport.name, theme, language, err)
						failures++
						continue
					}
					if _, err := chromedp.Run(ctx, chromedp.Sleep(300*time.Millisecond)); err != nil {
						t.Errorf("wait for page transitions on %s at %s in %s/%s: %v", route, viewport.name, theme, language, err)
						failures++
						continue
					}
					if route == "/__e2e_missing_page__" || route == "/debug/error500" || strings.HasPrefix(route, "/server/security/report/") {
						if rendered, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.querySelector('main') !== null && document.body.innerText.trim().length > 0`)); err != nil || !rendered {
							t.Errorf("error page %s has no meaningful main content at %s: %v", route, viewport.name, err)
							failures++
						}
					}
					if route == "/" && theme == "dark" && language == "en" && viewport.name == "mobile-320" {
						if _, err := chromedp.Run(ctx, chromedp.Navigate(browserURL+"/")); err != nil {
							t.Fatalf("reload the root page before skip-link keyboard checks: %v", err)
						}
						if err := chromedp.Do(ctx, chromedp.KeyEvent(kb.Tab)); err != nil {
							t.Fatalf("tab to the first skip link: %v", err)
						}
						firstSkipFocused, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.activeElement.matches('body > a.skip-link[href="#main-content"]')`))
						if err != nil || !firstSkipFocused {
							t.Errorf("first Tab did not focus the main-content skip link: %v", err)
							failures++
						}
						if err := chromedp.Do(ctx, chromedp.KeyEvent(kb.Tab)); err != nil {
							t.Fatalf("tab to the navigation skip link: %v", err)
						}
						secondSkipFocused, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.activeElement.matches('body > a.skip-link[href="#navigation"]')`))
						if err != nil || !secondSkipFocused {
							t.Errorf("second Tab did not focus the navigation skip link: %v", err)
							failures++
						} else {
							if err := chromedp.Do(ctx, chromedp.KeyEvent(kb.Enter)); err != nil {
								t.Fatalf("activate the navigation skip link: %v", err)
							}
							navigationState, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
								Hash     string `json:"hash"`
								FocusID  string `json:"focusID"`
								TargetID string `json:"targetID"`
							}](`(() => ({hash:location.hash,focusID:document.activeElement.id,targetID:document.querySelector('#navigation')?.id || ''}))()`))
							if err != nil || navigationState.Hash != "#navigation" {
								t.Errorf("Enter did not activate the navigation skip link: state=%#v error=%v", navigationState, err)
								failures++
							}
						}
						drawer, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
							const toggle = document.getElementById('nav-toggle');
							const panel = document.getElementById('nav-panel');
							if (!toggle || !panel) return false;
							toggle.checked = true;
							const headerLinks = Array.from(document.querySelectorAll('.nav-links a')).map(link => link.textContent.trim());
							const drawerLinks = Array.from(panel.querySelectorAll('a')).map(link => link.textContent.trim());
							const matches = panel.getBoundingClientRect().height >= innerHeight - 1 && headerLinks.length > 0 &&
								headerLinks.length === drawerLinks.length && headerLinks.every((label, index) => label === drawerLinks[index]);
						toggle.checked = false;
						return matches;
						})()`))
						if err != nil || !drawer {
							t.Errorf("open nav drawer does not cover the viewport and reproduce every navigation link: %v", err)
							failures++
						}
					}
					report, err := chromedp.Run(ctx, chromedp.Evaluate[string](part16LayoutAuditScript))
					if err != nil {
						t.Fatalf("inspect %s at %s in %s/%s: %v", route, viewport.name, theme, language, err)
					}
					var audit struct {
						Failures           []string `json:"failures"`
						Width              int      `json:"width"`
						Height             int      `json:"height"`
						Direction          string   `json:"direction"`
						Theme              string   `json:"theme"`
						RootClass          string   `json:"rootClass"`
						RootTag            string   `json:"rootTag"`
						PagePath           string   `json:"pagePath"`
						ThemeCookie        string   `json:"themeCookie"`
						LayoutShift        float64  `json:"layoutShift"`
						LayoutShiftDetails []string `json:"layoutShiftDetails"`
						NavigatorOnline    bool     `json:"navigatorOnline"`
					}
					if err := json.Unmarshal([]byte(report), &audit); err != nil {
						t.Fatalf("decode layout report %q: %v", report, err)
					}
					if audit.Width != int(viewport.width) || audit.Height != int(viewport.height) || audit.Theme != theme || (language == "ar" && audit.Direction != "rtl") || (language == "en" && audit.Direction != "ltr") {
						rawDocument, rawErr := chromedp.Run(ctx, chromedp.Evaluate[string](`fetch(location.href, {cache: 'no-store'}).then(response => response.text().then(html => JSON.stringify({status: response.status, root: (html.match(/<html[^>]*>/i) || [''])[0]})))`, chromedp.EvalAwaitPromise))
						if rawErr != nil {
							rawDocument = "fetch error: " + rawErr.Error()
						}
						audit.Failures = append(audit.Failures, fmt.Sprintf("document state is %dx%d theme=%s class=%s tag=%s raw=%s path=%s cookie=%s direction=%s", audit.Width, audit.Height, audit.Theme, audit.RootClass, audit.RootTag, rawDocument, audit.PagePath, audit.ThemeCookie, audit.Direction))
					}
					if audit.LayoutShift >= 0.1 {
						audit.Failures = append(audit.Failures, fmt.Sprintf("cumulative layout shift is %.3f (navigator.onLine=%t): %v", audit.LayoutShift, audit.NavigatorOnline, audit.LayoutShiftDetails))
					}
					for _, failure := range audit.Failures {
						if failures < 50 {
							t.Errorf("PART 16 %s %s %s/%s: %s", route, viewport.name, theme, language, failure)
						}
						failures++
					}
					if strings.HasPrefix(viewport.name, "mobile-") {
						if _, err := chromedp.Run(ctx, chromedp.Evaluate[chromedp.Void](axeCoreScript)); err != nil {
							t.Fatalf("inject axe-core on %s: %v", route, err)
						}
						violations, err := chromedp.Run(ctx, chromedp.Evaluate[string](`axe.run(document, {runOnly: {type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']}}).then(results => JSON.stringify(results.violations.map(v => ({id: v.id, impact: v.impact, nodes: v.nodes.map(n => n.target.join(' '))}))))`, chromedp.EvalAwaitPromise))
						if err != nil {
							t.Fatalf("axe-core audit on %s %s/%s: %v", route, theme, language, err)
						}
						var axeViolations []struct {
							ID     string   `json:"id"`
							Impact string   `json:"impact"`
							Nodes  []string `json:"nodes"`
						}
						if err := json.Unmarshal([]byte(violations), &axeViolations); err != nil {
							t.Fatalf("decode axe-core result %q: %v", violations, err)
						}
						for _, violation := range axeViolations {
							if failures < 50 {
								t.Errorf("axe-core %s impact=%s on %s %s/%s: %v", violation.ID, violation.Impact, route, theme, language, violation.Nodes)
							}
							failures++
						}
					}
				}
			}
		}
	}

	if _, err := chromedp.Run(ctx, chromedp.EmulateViewport(320, 640)); err != nil {
		t.Fatalf("set stress-content viewport: %v", err)
	}
	if err := browserCDPCall(ctx, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: []*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: "dark"}}}); err != nil {
		t.Fatalf("set stress-content color scheme: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Navigate(matrixRouteURL("/server/help", "dark", "en"))); err != nil {
		t.Fatalf("load stress-content page: %v", err)
	}
	created, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
		document.documentElement.style.fontSize = '200%';
		const section = document.createElement('section');
		section.className = 'section-card';
		section.setAttribute('aria-labelledby', 'layout-stress-heading');
		section.innerHTML = '<h2 id="layout-stress-heading">Layout stress fixtures</h2>';
		for (const [kind, value] of Object.entries({
			onion: 'a'.repeat(56) + '.onion',
			token: 't'.repeat(64),
			name: 'n'.repeat(64),
			translation: 'العربية '.repeat(24)
		})) {
			const paragraph = document.createElement('p');
			paragraph.className = 'long-string ' + kind;
			paragraph.textContent = value;
			section.appendChild(paragraph);
		}
		for (const count of [0, 1, 25]) {
			const list = document.createElement('ul');
			list.className = 'hub-list';
			list.dataset.stressCount = String(count);
			for (let index = 0; index < count; index++) {
				const item = document.createElement('li');
				const link = document.createElement('a');
				link.className = 'hub-link';
				link.href = '#layout-stress-heading';
				link.textContent = 'Manual reference ' + String(index + 1).padStart(2, '0');
				item.appendChild(link);
				list.appendChild(item);
			}
			section.appendChild(list);
		}
		document.querySelector('main').appendChild(section);
		return section.querySelectorAll('[data-stress-count="0"]').length === 1 &&
			section.querySelectorAll('[data-stress-count="1"] li').length === 1 &&
			section.querySelectorAll('[data-stress-count="25"] li').length === 25;
	})()`))
	if err != nil || !created {
		t.Fatalf("install 200%% zoom, long-string, and 0/1/25-list stress fixtures: created=%t error=%v", created, err)
	}
	stressReport, err := chromedp.Run(ctx, chromedp.Evaluate[string](part16LayoutAuditScript))
	if err != nil {
		t.Fatalf("inspect responsive stress content: %v", err)
	}
	var stressAudit struct {
		Failures []string `json:"failures"`
	}
	if err := json.Unmarshal([]byte(stressReport), &stressAudit); err != nil {
		t.Fatalf("decode stress layout report %q: %v", stressReport, err)
	}
	for _, failure := range stressAudit.Failures {
		t.Errorf("PART 16 200%% zoom/stress content: %s", failure)
	}

	if _, err := chromedp.Run(ctx, chromedp.EmulateViewport(375, 812)); err != nil {
		t.Fatalf("set auto-theme viewport: %v", err)
	}
	if err := browserCDPCall(ctx, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: []*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: "dark"}}}); err != nil {
		t.Fatalf("set auto-theme system preference: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[any](`document.cookie = "theme=auto; path=/; SameSite=Lax"`)); err != nil {
		t.Fatalf("set auto theme cookie: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Navigate(matrixRouteURL("/server/preferences", "auto", "en"))); err != nil {
		t.Fatalf("load auto theme with dark system preference: %v", err)
	}
	darkState, err := chromedp.Run(ctx, chromedp.Evaluate[string](`JSON.stringify({theme: Array.from(document.documentElement.classList).find(value => /^theme-(dark|light|auto)$/.test(value))?.slice(6), background: getComputedStyle(document.documentElement).getPropertyValue('--color-bg').trim(), timeOrigin: performance.timeOrigin})`))
	if err != nil {
		t.Fatalf("inspect auto theme with dark preference: %v", err)
	}
	if err := browserCDPCall(ctx, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: []*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: "light"}}}); err != nil {
		t.Fatalf("change emulated system appearance without reloading: %v", err)
	}
	lightState, err := chromedp.Run(ctx, chromedp.Evaluate[string](`JSON.stringify({theme: Array.from(document.documentElement.classList).find(value => /^theme-(dark|light|auto)$/.test(value))?.slice(6), background: getComputedStyle(document.documentElement).getPropertyValue('--color-bg').trim(), timeOrigin: performance.timeOrigin})`))
	if err != nil {
		t.Fatalf("inspect auto theme after system preference change: %v", err)
	}
	var autoDark, autoLight struct {
		Theme      string  `json:"theme"`
		Background string  `json:"background"`
		TimeOrigin float64 `json:"timeOrigin"`
	}
	if err := json.Unmarshal([]byte(darkState), &autoDark); err != nil {
		t.Fatalf("decode dark auto theme state %q: %v", darkState, err)
	}
	if err := json.Unmarshal([]byte(lightState), &autoLight); err != nil {
		t.Fatalf("decode light auto theme state %q: %v", lightState, err)
	}
	if autoDark.Theme != "auto" || autoLight.Theme != "auto" || autoDark.Background == "" || autoLight.Background == "" || autoDark.Background == autoLight.Background || autoDark.TimeOrigin != autoLight.TimeOrigin {
		t.Errorf("auto theme did not react to system appearance without reload: dark=%s light=%s", darkState, lightState)
	}
	consoleMu.Lock()
	if len(consoleWarnings) > 0 {
		t.Errorf("browser console reported errors or warnings during the page matrix: %v", consoleWarnings)
	}
	consoleMu.Unlock()
}

func TestPart30AllLocalesHaveAccessiblePublicPages(t *testing.T) {
	ctx, cancel := newBrowserWithTimeout(t, false, 10*time.Minute)
	defer cancel()
	if err := browserCDPCall(ctx, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{"Authorization": "Bearer " + operatorToken}}); err != nil {
		t.Fatalf("set operator credentials for locale accessibility matrix: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.EmulateViewport(390, 844)); err != nil {
		t.Fatalf("set mobile viewport for locale accessibility matrix: %v", err)
	}
	for _, locale := range i18n.Languages() {
		for _, route := range part16BrowserReviewRoutes {
			if _, err := chromedp.Run(ctx, chromedp.Navigate(matrixRouteURL(route, "light", locale.Code))); err != nil {
				t.Errorf("navigate %s in %s: %v", route, locale.Code, err)
				continue
			}
			if _, err := chromedp.Run(ctx, chromedp.WaitReady("body")); err != nil {
				t.Errorf("wait for %s in %s: %v", route, locale.Code, err)
				continue
			}
			document, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
				Lang string `json:"lang"`
				Dir  string `json:"dir"`
			}](`(() => ({lang: document.documentElement.lang, dir: document.documentElement.dir}))()`))
			if err != nil {
				t.Errorf("read document language for %s in %s: %v", route, locale.Code, err)
				continue
			}
			if document.Lang != locale.Code || document.Dir != locale.Direction {
				t.Errorf("document language for %s = %s/%s, want %s/%s", route, document.Lang, document.Dir, locale.Code, locale.Direction)
				continue
			}
			assertAxeWCAG21AA(t, ctx, route+" ("+locale.Code+")")
		}
	}
}

func browserCDPCall[P, R any](ctx context.Context, command cdp.Command[P, R], params P) error {
	return chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
		_, err := cdp.Call(ctx, target, command, params)
		return err
	}))
}

func matrixRouteURL(route, theme, language string) string {
	parsed, err := url.Parse(route)
	if err != nil {
		return browserURL + route
	}
	query := parsed.Query()
	query.Set("theme", theme)
	query.Set("lang", language)
	parsed.RawQuery = query.Encode()
	return browserURL + parsed.RequestURI()
}

const part16LayoutAuditScript = `(() => {
	const failures = [];
	const visible = element => {
		if (element.matches('.nav-checkbox')) return false;
		for (let parent = element; parent; parent = parent.parentElement) {
			if (parent.tagName === 'DETAILS' && !parent.open && !element.matches('summary') && !element.closest('summary')) return false;
			const style = getComputedStyle(parent);
			if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) return false;
		}
		const rect = element.getBoundingClientRect();
		const style = getComputedStyle(element);
		if (rect.width <= 1 && rect.height <= 1 && style.position === 'absolute' && style.overflow === 'hidden') return false;
		return rect.width > 0 && rect.height > 0;
	};
	const header = document.querySelector('body > header.site-header');
	if (!header || getComputedStyle(header).flexWrap !== 'nowrap') {
		failures.push('site header is missing or can wrap');
	} else {
		const row = Array.from(header.children).filter(visible).map(element => element.getBoundingClientRect());
		const rowTop = Math.max(...row.map(rect => rect.top));
		const rowBottom = Math.min(...row.map(rect => rect.bottom));
		if (row.length && rowBottom <= rowTop + 1) failures.push('visible site header children do not share one row');
		const actions = header.querySelector('.site-header-actions');
		if (!actions || getComputedStyle(actions).display !== 'flex' || getComputedStyle(actions).flexWrap !== 'nowrap') failures.push('site header actions are missing or can wrap');
	}
	const scrollContainer = element => element.closest('.table-wrapper, .code-block');
	if (document.documentElement.scrollWidth > innerWidth) {
		const overflowing = Array.from(document.body.querySelectorAll('*')).filter(element => {
			if (!visible(element) || scrollContainer(element)) return false;
			const rect = element.getBoundingClientRect();
			return rect.right > innerWidth + 1 || rect.left < -1 || element.scrollWidth > element.clientWidth + 1;
		}).slice(0, 5).map(element => element.tagName.toLowerCase() + (element.id ? '#' + element.id : '') + '.' + String(element.className || '').split(/\s+/).join('.') + '[' + Math.round(element.getBoundingClientRect().left) + ',' + Math.round(element.getBoundingClientRect().right) + ';' + element.clientWidth + '/' + element.scrollWidth + ']');
		failures.push('document has horizontal overflow: ' + overflowing.join(', '));
	}
	for (const element of document.body.querySelectorAll('*')) {
		if (!visible(element) || element === document.body || element === document.querySelector('main')) continue;
		if (scrollContainer(element) && element !== scrollContainer(element)) continue;
		const rect = element.getBoundingClientRect();
		if (rect.left < -1 || rect.right > innerWidth + 1) failures.push('element exceeds viewport: ' + element.tagName.toLowerCase() + (element.id ? '#' + element.id : '') + '.' + String(element.className || '').split(/\s+/).join('.'));
	}
	const main = document.querySelector('main');
	const skipLink = document.querySelector('body > a.skip-link');
	const navigation = document.querySelector('#navigation');
	const navigationSkipLink = document.querySelector('body > a.skip-link[href="#navigation"]');
	if (!main || main.id !== 'main-content') failures.push('main landmark is missing or has no main-content target');
	if (!navigation || !navigation.matches('nav')) failures.push('navigation landmark is missing or has no navigation target');
	if (!navigationSkipLink) failures.push('navigation skip link is missing or does not target the navigation landmark');
	if (!skipLink || skipLink.getAttribute('href') !== '#main-content' || !main) {
		failures.push('skip link is missing or does not target the main landmark');
	} else {
		const firstFocusable = Array.from(document.body.querySelectorAll('a[href], button, input:not([type="hidden"]), select, textarea, summary, [tabindex]:not([tabindex="-1"]), [contenteditable="true"]'))
			.find(element => !element.disabled && visible(element));
		if (firstFocusable !== skipLink) failures.push('skip link is not the first focusable element');
	}
	for (const image of document.querySelectorAll('img')) {
		if (!image.hasAttribute('alt')) failures.push('image has no alt attribute: ' + image.outerHTML.slice(0, 100));
	}
	const headings = Array.from(document.querySelectorAll('h1, h2, h3, h4, h5, h6')).filter(visible);
	if (headings.filter(heading => heading.tagName === 'H1').length !== 1) failures.push('page must have exactly one visible h1');
	let previousHeadingLevel = 0;
	for (const heading of headings) {
		const level = Number(heading.tagName.slice(1));
		if (previousHeadingLevel && level > previousHeadingLevel + 1) {
			failures.push('heading hierarchy skips a level: ' + heading.outerHTML.slice(0, 100));
		}
		previousHeadingLevel = level;
	}
	for (const select of document.querySelectorAll('select')) if (!select.options.length) failures.push('select has no options');
	for (const control of document.querySelectorAll('input:not([type="hidden"]), select, textarea, button, [role="switch"], [role="radio"], [role="tab"]')) {
		if (!visible(control)) continue;
		const labeled = control.labels && control.labels.length || control.getAttribute('aria-label') || control.getAttribute('aria-labelledby') || control.tagName === 'BUTTON' && control.innerText.trim();
		if (!labeled) failures.push('control lacks a label: ' + control.outerHTML.slice(0, 100));
		if (control.tagName === 'BUTTON' && !(control.innerText.trim() || control.getAttribute('aria-label'))) failures.push('button has no accessible name');
	}
	const parseColor = value => {
		const match = value.match(/^rgba?\((\d+(?:\.\d+)?),\s*(\d+(?:\.\d+)?),\s*(\d+(?:\.\d+)?)(?:,\s*(\d+(?:\.\d+)?))?\)$/);
		return match ? [Number(match[1]), Number(match[2]), Number(match[3]), match[4] === undefined ? 1 : Number(match[4])] : null;
	};
	const luminance = color => {
		const channels = color.slice(0, 3).map(channel => {
			const value = channel / 255;
			return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
		});
		return channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722;
	};
	const contrast = (first, second) => {
		const a = luminance(first), b = luminance(second);
		return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
	};
	const opaqueBackground = element => {
		for (let current = element; current; current = current.parentElement) {
			const color = parseColor(getComputedStyle(current).backgroundColor);
			if (color && color[3] >= 0.99) return color;
		}
		return parseColor(getComputedStyle(document.documentElement).backgroundColor);
	};
	const uiControls = Array.from(document.querySelectorAll('input:not([type="hidden"]), select, textarea, button, summary, a[href], [tabindex]:not([tabindex="-1"]), [role="button"], [role="switch"], [role="radio"], [role="tab"], .tile, .segmented-option')).filter(visible);
	for (const control of uiControls) {
		const style = getComputedStyle(control);
		const surface = opaqueBackground(control.parentElement || document.documentElement);
		if (!surface) continue;
		const border = parseColor(style.borderTopColor);
		const hasBorder = border && border[3] >= 0.99 && parseFloat(style.borderTopWidth) > 0 && style.borderTopStyle !== 'none';
		const controlSurface = parseColor(style.backgroundColor);
		const hasSurface = controlSurface && controlSurface[3] >= 0.99;
		if (hasBorder && contrast(border, surface) < 3 && (!hasSurface || contrast(controlSurface, surface) < 3)) {
			failures.push('control boundary contrast is below 3:1: ' + control.outerHTML.slice(0, 100) + ' border=' + style.borderTopColor + ' surface=' + Array.from((function*(){ for (let current = control.parentElement; current; current = current.parentElement) yield current; })()).map(current => getComputedStyle(current).backgroundColor + '@' + getComputedStyle(current).opacity).join('>') + ' controlSurface=' + style.backgroundColor + ' opacity=' + style.opacity + ' hover=' + control.matches(':hover') + ' primary=' + getComputedStyle(document.documentElement).getPropertyValue('--color-primary').trim() + ' strongBorder=' + getComputedStyle(document.documentElement).getPropertyValue('--color-border-strong').trim());
		} else if (!hasBorder && hasSurface && contrast(controlSurface, surface) < 3 && !control.matches('a[href], summary')) {
			failures.push('control surface contrast is below 3:1: ' + control.outerHTML.slice(0, 100));
		}
	}
	const previousFocus = document.activeElement;
	const focusTargets = Array.from(document.querySelectorAll('a[href]:not([role="option"]), button, input:not([type="hidden"]), select, textarea, summary, [tabindex]:not([tabindex="-1"]), [role="button"], [role="switch"], [role="radio"], [role="tab"]')).filter(visible);
	for (const control of focusTargets) {
		if (control.disabled) continue;
		try { control.focus({preventScroll: true, focusVisible: true}); } catch (_) { control.focus(); }
		if (document.activeElement !== control) {
			failures.push('interactive control cannot receive keyboard focus: ' + control.outerHTML.slice(0, 100));
			continue;
		}
		const focusStyle = getComputedStyle(control);
		const focusColor = parseColor(focusStyle.outlineColor);
		const shadowColors = focusStyle.boxShadow.match(/rgba?\([^)]+\)/g) || [];
		const shadowColorsParsed = shadowColors.map(parseColor).filter(color => color && color[3] >= 0.99);
		const outlineVisible = focusStyle.outlineStyle !== 'none' && parseFloat(focusStyle.outlineWidth) > 0 && focusColor && focusColor[3] >= 0.99;
		const focusIndicators = [...(outlineVisible ? [focusColor] : []), ...shadowColorsParsed];
		const focusContrast = Math.max(0, ...focusIndicators.map(color => surfaceContrast(color, opaqueBackground(control.parentElement || document.documentElement))));
		if (!focusIndicators.length) {
			failures.push('focusable control has no visible focus indicator: ' + control.outerHTML.slice(0, 100));
		} else if (focusContrast < 3) {
			failures.push('focus indicator contrast is below 3:1: ' + control.outerHTML.slice(0, 100));
		}
	}
	if (previousFocus && previousFocus.focus) previousFocus.focus({preventScroll: true});
	function surfaceContrast(foreground, background) {
		return foreground && background ? contrast(foreground, background) : Infinity;
	}
	for (const heading of document.querySelectorAll('h1,h2,h3,h4,h5,h6')) {
		const text = heading.innerText.trim().toLowerCase();
		if (!text) failures.push('heading is empty');
		for (const duplicate of document.querySelectorAll(heading.tagName)) if (duplicate !== heading && duplicate.innerText.trim().toLowerCase() === text) {
			if (Array.from(document.querySelectorAll(heading.tagName)).indexOf(duplicate) < Array.from(document.querySelectorAll(heading.tagName)).indexOf(heading)) continue;
			failures.push('heading repeats at the same level: ' + text);
		}
	}
	for (const element of document.querySelectorAll('body *')) {
		if (!visible(element) || element.children.length) continue;
		const text = element.textContent.trim();
		const placeholder = text.match(/undefined|null|NaN|\[object Object\]|\{\{|\}\}|TODO/);
		const translationKey = /^[a-z0-9_]+(?:\.[a-z0-9_]+)+$/.test(text) && !/^go\d+(?:\.\d+)+$/i.test(text) && !text.split('.').some(part => part.length > 32);
		if (translationKey || placeholder) failures.push('visible text contains a key or placeholder ' + (placeholder ? JSON.stringify(placeholder[0]) : 'translation key') + ': ' + text.slice(0, 80));
	}
	const sizedControls = document.querySelectorAll('a[href], button, input:not([type="hidden"]), select, textarea, summary, [tabindex]:not([tabindex="-1"]), [role="button"], [role="switch"], [role="radio"], [role="tab"]');
	for (const control of sizedControls) {
		if (!visible(control) || control.disabled) continue;
		const hitTarget = control.matches('#nav-toggle') && control.labels.length ? control.labels[0] : control;
		const rect = hitTarget.getBoundingClientRect();
		const smallDesktop = innerWidth >= 768 && Array.from(control.classList).some(className => className.endsWith('-sm'));
		const minimum = smallDesktop ? 24 : 44;
		if (rect.width < minimum || rect.height < minimum) failures.push('interactive hit target is smaller than ' + minimum + 'px: ' + (control.outerHTML || '').slice(0, 100));
	}
	for (const part of document.querySelectorAll('.toggle-track, .tile, .segmented-option')) {
		if (!visible(part)) continue;
		const rect = part.getBoundingClientRect();
		const parent = part.parentElement.getBoundingClientRect();
		if (!rect.width || !rect.height || rect.left < parent.left - 1 || rect.right > parent.right + 1 || rect.top < parent.top - 1 || rect.bottom > parent.bottom + 1) failures.push('custom control part is collapsed or outside its container');
	}
	for (const parent of document.querySelectorAll('main, .section-card, .form-actions')) {
		const cards = Array.from(parent.children).filter(child => child.matches('.section-card') && visible(child));
		for (let index = 1; index < cards.length; index++) if (cards[index].getBoundingClientRect().top - cards[index - 1].getBoundingClientRect().bottom < 1) failures.push('sibling cards touch or overlap');
		if (parent.classList.contains('form-actions')) {
			const next = parent.nextElementSibling;
			if (next && visible(next) && next.getBoundingClientRect().top - parent.getBoundingClientRect().bottom < 1) failures.push('button row touches the following block');
		}
	}
	const overlays = '.nav-panel, .nav-overlay, .toast-container, .cookie-banner, .autocomplete-dropdown, [popover], .modal, .dropdown-menu';
	const candidates = Array.from(document.querySelectorAll('p,h1,h2,h3,h4,h5,h6,label,button,a,input,select,textarea,summary,[role="button"],[role="switch"],[role="radio"],[role="tab"]')).filter(element => {
		if (!visible(element)) return false;
		const rect = element.getBoundingClientRect();
		return rect.right > 0 && rect.bottom > 0 && rect.left < innerWidth && rect.top < innerHeight;
	});
	for (let first = 0; first < candidates.length; first++) for (let second = first + 1; second < candidates.length; second++) {
		const a = candidates[first], b = candidates[second];
		if (a.contains(b) || b.contains(a) || a.closest(overlays) || b.closest(overlays)) continue;
		const ar = a.getBoundingClientRect(), br = b.getBoundingClientRect();
		const overlapX = Math.min(ar.right, br.right) - Math.max(ar.left, br.left);
		const overlapY = Math.min(ar.bottom, br.bottom) - Math.max(ar.top, br.top);
		if (overlapX > 1 && overlapY > 1) failures.push('text or interactive elements overlap: ' + describe(a) + ' / ' + describe(b));
	}
	function describe(element) {
		return element.tagName.toLowerCase() + (element.id ? '#' + element.id : '') + '.' + String(element.className || '').split(/\s+/).filter(Boolean).join('.');
	}
	const theme = Array.from(document.documentElement.classList).find(className => /^theme-(dark|light|auto)$/.test(className))?.slice(6) || '';
	const themeCookie = (document.cookie.match(/(?:^|;\s*)theme=([^;]*)/) || [])[1] || '';
	return JSON.stringify({failures: Array.from(new Set(failures)).slice(0, 20), width: innerWidth, height: innerHeight, direction: document.documentElement.dir, theme, rootClass: document.documentElement.className, rootTag: (document.documentElement.outerHTML.match(/^<html[^>]*>/i) || [])[0] || '', pagePath: location.pathname, themeCookie, navigatorOnline: navigator.onLine, layoutShift: window.__casmanCLS || 0, layoutShiftDetails: window.__casmanCLSDetails || []});
})()`
