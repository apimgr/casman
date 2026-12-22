package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/casman/src/client/cmd"
	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/paths"
	"github.com/apimgr/casman/src/ssl"
)

type serverCandidate struct {
	source   string
	value    string
	explicit bool
}

func resolveServerAddress(cfg *cmd.Config, flags clientFlags) ([]string, error) {
	if cfg == nil {
		return nil, fmt.Errorf("client configuration is required")
	}
	config, err := loadClientConfig(cfg.ConfigPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read CLI server configuration: %w", err)
	}
	if errors.Is(err, os.ErrNotExist) {
		config = defaultClientConfig()
	}

	candidates := make([]serverCandidate, 0, 5)
	if flags.serverSet {
		candidates = append(candidates, serverCandidate{source: "--server", value: strings.TrimSpace(flags.serverURL), explicit: true})
	}
	serverEnvironment := strings.TrimSpace(os.Getenv("CASMAN_SERVER_PRIMARY"))
	if serverEnvironment != "" {
		candidates = append(candidates, serverCandidate{source: "CASMAN_SERVER_PRIMARY", value: serverEnvironment, explicit: true})
	} else if domain, ok := domainServerURL(os.Getenv("DOMAIN"), os.Getenv("PORT")); ok {
		candidates = append(candidates, serverCandidate{source: "DOMAIN", value: domain, explicit: true})
	}
	configured := strings.TrimSpace(configValue(config, "server", "primary"))
	if configured != "" {
		candidates = append(candidates, serverCandidate{source: "server.primary", value: configured})
	}
	if strings.TrimSpace(OfficialSite) != "" {
		candidates = append(candidates, serverCandidate{source: "OfficialSite", value: strings.TrimSpace(OfficialSite)})
	}

	tried := make([]string, 0, len(candidates))
	seen := make(map[string]bool, len(candidates))
	for _, candidate := range candidates {
		if candidate.value == "" || seen[candidate.value] {
			continue
		}
		seen[candidate.value] = true
		tried = append(tried, safeServerCandidate(candidate.value))
		if !validServerURL(candidate.value) {
			if candidate.explicit {
				return tried, errors.New(i18n.TranslateFormat(cfg.Language, "cli.client_config.invalid_server_url", map[string]string{"setting": candidate.source}))
			}
			continue
		}
		valid, err := serverAutodiscoverMatches(candidate.value, cfg.Timeout)
		if err != nil || !valid {
			if candidate.explicit {
				return tried, errors.New(i18n.TranslateFormat(cfg.Language, "cli.client_config.server_discovery_failed", map[string]string{"setting": candidate.source, "project": paths.ProjectName}))
			}
			continue
		}
		cfg.ServerURL = candidate.value
		if candidate.source == "--server" {
			if err := saveServerFlagIfUnset(cfg.ConfigPath, candidate.value); err != nil {
				return tried, i18n.NewLocalizedError(i18n.Translate(cfg.Language, "cli.client_config.server_save_failed"), err)
			}
		}
		return tried, nil
	}
	cfg.ServerURL = ""
	return tried, nil
}

func domainServerURL(domain, port string) (string, bool) {
	domain = ssl.NormalizeDomainEntry(domain)
	if domain == "" {
		return "", false
	}
	scheme := "https"
	if port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return "", false
		}
		if value == 80 {
			scheme = "http"
		}
		if ip := net.ParseIP(strings.Trim(domain, "[]")); ip != nil && ip.To4() == nil {
			domain = net.JoinHostPort(ip.String(), port)
		} else {
			domain = net.JoinHostPort(domain, port)
		}
	} else if ip := net.ParseIP(strings.Trim(domain, "[]")); ip != nil && ip.To4() == nil {
		domain = "[" + ip.String() + "]"
	}
	return (&url.URL{Scheme: scheme, Host: domain}).String(), true
}

func serverAutodiscoverMatches(serverURL string, timeout time.Duration) (bool, error) {
	base, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || base.Host == "" || base.User != nil {
		return false, fmt.Errorf("invalid server URL")
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/api/autodiscover"
	base.RawPath = ""
	base.RawQuery = ""
	base.Fragment = ""
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	request, err := http.NewRequest(http.MethodGet, base.String(), nil)
	if err != nil {
		return false, err
	}
	request.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: timeout}
	response, err := client.Do(request)
	if err != nil {
		return false, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return false, nil
	}
	var document struct {
		OK   bool `json:"ok"`
		Data struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&document); err != nil {
		return false, err
	}
	return document.OK && document.Data.Name == paths.ProjectName, nil
}

func saveServerFlagIfUnset(path, serverURL string) error {
	if !isDefaultClientConfigDirectory(filepath.Dir(path)) {
		return nil
	}
	config, err := loadClientConfig(path)
	if errors.Is(err, os.ErrNotExist) {
		config, err = defaultClientConfig(), nil
	}
	if err != nil {
		return err
	}
	current := strings.TrimSpace(configValue(config, "server", "primary"))
	if current != "" && validServerURL(current) {
		return nil
	}
	setConfigValue(config, "server", "primary", serverURL)
	return saveClientConfig(path, config)
}

func safeServerCandidate(value string) string {
	parsed, err := url.Parse(value)
	if err != nil {
		return value
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}
