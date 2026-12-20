package updater

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

const (
	serverReleaseAPI = "https://api.github.com/repos/" + GitHubOwner + "/" + GitHubRepo + "/releases"
	maxReleasePages  = 10
	maxReleaseBody   = 8 << 20
	maxReleaseCount  = 1000
)

var (
	stableServerTag = regexp.MustCompile(`^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$`)
	betaServerTag   = regexp.MustCompile(`^[0-9]{14}-beta$`)
)

// ServerRelease is the validated release metadata used for server update checks.
type ServerRelease struct {
	TagName     string
	Version     string
	Channel     string
	Name        string
	Notes       string
	Published   time.Time
	AssetName   string
	AssetURL    string
	ChecksumURL string
	SHA256      string
	AssetSize   int64
}

// UpdateRollbackAudit records an update rollback event before the restored service starts.
type UpdateRollbackAudit func(action string, details map[string]string, success bool) error

// ServerReleaseClient fetches the official GitHub release catalog with bounded,
// same-origin HTTPS requests.
type ServerReleaseClient struct {
	httpClient *http.Client
	apiURL     string
}

// NewServerReleaseClient creates a client for the official server release feed.
func NewServerReleaseClient(client *http.Client) *ServerReleaseClient {
	var configured http.Client
	if client == nil {
		configured = http.Client{Timeout: 30 * time.Second}
	} else {
		configured = *client
		if configured.Timeout <= 0 {
			configured.Timeout = 30 * time.Second
		}
	}
	prior := configured.CheckRedirect
	configured.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Hostname(), "api.github.com") || req.URL.Port() != "" && req.URL.Port() != "443" {
			return errors.New("release API redirect left the official HTTPS origin")
		}
		if len(via) >= 3 {
			return errors.New("too many release API redirects")
		}
		if prior != nil {
			return prior(req, via)
		}
		return nil
	}
	return &ServerReleaseClient{httpClient: &configured, apiURL: serverReleaseAPI}
}

type githubServerRelease struct {
	TagName    string               `json:"tag_name"`
	Name       string               `json:"name"`
	Body       string               `json:"body"`
	Prerelease bool                 `json:"prerelease"`
	Draft      bool                 `json:"draft"`
	Published  string               `json:"published_at"`
	Assets     []githubReleaseAsset `json:"assets"`
}

type githubReleaseAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"`
}

// Fetch returns release records that are well-formed enough to compare. Drafts,
// unsupported tags, and releases without a publication time are omitted.
func (c *ServerReleaseClient) Fetch(ctx context.Context) ([]ServerRelease, error) {
	if c == nil || c.httpClient == nil {
		return nil, errors.New("release client is not initialized")
	}
	if ctx == nil {
		return nil, errors.New("release request context is required")
	}
	base, err := url.Parse(c.apiURL)
	if err != nil || base.Scheme != "https" || !strings.EqualFold(base.Hostname(), "api.github.com") {
		return nil, errors.New("release API URL must use the official GitHub HTTPS origin")
	}
	var all []ServerRelease
	for page := 1; page <= maxReleasePages; page++ {
		endpoint := *base
		query := endpoint.Query()
		query.Set("per_page", "100")
		query.Set("page", strconv.Itoa(page))
		endpoint.RawQuery = query.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
		if err != nil {
			return nil, fmt.Errorf("create release request: %w", err)
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("User-Agent", "casman-updater")
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("fetch release catalog: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxReleaseBody+1))
		closeErr := resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read release catalog: %w", readErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close release catalog response: %w", closeErr)
		}
		if len(body) > maxReleaseBody {
			return nil, errors.New("release catalog response exceeds the size limit")
		}
		if resp.StatusCode == http.StatusNotFound {
			if page == 1 {
				return nil, nil
			}
			return nil, errors.New("release catalog pagination ended unexpectedly")
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("release API returned HTTP %d", resp.StatusCode)
		}
		var pageItems []githubServerRelease
		if !strings.HasPrefix(strings.TrimSpace(string(body)), "[") {
			return nil, errors.New("release API returned a non-array catalog")
		}
		if err := json.Unmarshal(body, &pageItems); err != nil {
			return nil, fmt.Errorf("decode release catalog: %w", err)
		}
		for _, item := range pageItems {
			release, ok, err := validateGitHubServerRelease(item)
			if err != nil {
				return nil, err
			}
			if ok {
				all = append(all, release)
				if len(all) > maxReleaseCount {
					return nil, errors.New("release catalog exceeds the supported record limit")
				}
			}
		}
		if len(pageItems) < 100 {
			return all, nil
		}
	}
	return nil, errors.New("release catalog exceeded the pagination limit")
}

func validateGitHubServerRelease(item githubServerRelease) (ServerRelease, bool, error) {
	if item.Draft {
		return ServerRelease{}, false, nil
	}
	channel, version, ok := serverReleaseTag(item.TagName, item.Prerelease)
	if !ok {
		return ServerRelease{}, false, nil
	}
	published, err := time.Parse(time.RFC3339, item.Published)
	if err != nil || published.IsZero() {
		return ServerRelease{}, false, fmt.Errorf("release %q has invalid published_at metadata", item.TagName)
	}
	assetName := serverBinaryAssetName(runtime.GOOS, runtime.GOARCH)
	var result ServerRelease
	result.TagName = item.TagName
	result.Version = version
	result.Channel = channel
	result.Name = item.Name
	result.Notes = item.Body
	result.Published = published.UTC()
	for _, asset := range item.Assets {
		if asset.Name == "sha256.txt" {
			if assetURL, ok := officialReleaseAssetURL(asset.BrowserDownloadURL); ok {
				result.ChecksumURL = assetURL
			}
			continue
		}
		if asset.Name != assetName || asset.Size < 0 {
			continue
		}
		assetURL, ok := officialReleaseAssetURL(asset.BrowserDownloadURL)
		if !ok {
			continue
		}
		result.AssetName = asset.Name
		result.AssetURL = assetURL
		result.AssetSize = asset.Size
		digest := strings.TrimPrefix(strings.ToLower(asset.Digest), "sha256:")
		if len(digest) == 64 {
			if _, err := hex.DecodeString(digest); err == nil {
				result.SHA256 = digest
			}
		}
	}
	return result, true, nil
}

func officialReleaseAssetURL(value string) (string, bool) {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" && u.Port() != "443" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if host != "github.com" && !strings.HasSuffix(host, ".githubusercontent.com") {
		return "", false
	}
	return u.String(), true
}

func serverReleaseTag(tag string, prerelease bool) (string, string, bool) {
	if stableServerTag.MatchString(tag) && !prerelease && semver.IsValid(tag) {
		return BranchStable, strings.TrimPrefix(tag, "v"), true
	}
	if betaServerTag.MatchString(tag) && prerelease {
		if _, err := time.Parse("20060102150405", strings.TrimSuffix(tag, "-beta")); err == nil {
			return BranchBeta, tag, true
		}
	}
	if tag == "devel" && prerelease {
		return "devel", tag, true
	}
	return "", "", false
}

func serverBinaryAssetName(goos, goarch string) string {
	name := "casman-" + goos + "-" + goarch
	if goos == "windows" {
		name += ".exe"
	}
	return name
}

// SelectServerRelease chooses the newest eligible release and reports whether
// it is strictly newer than the running build. Scheduled checks apply deferDays
// to stable and beta releases; manual checks pass scheduled=false.
func SelectServerRelease(releases []ServerRelease, channel, currentVersion string, buildEpoch, now time.Time, deferDays int, scheduled bool) (ServerRelease, bool, error) {
	channel = normalizeServerReleaseChannel(channel)
	if channel == "" {
		return ServerRelease{}, false, fmt.Errorf("invalid server release channel %q", channel)
	}
	if deferDays < 0 || deferDays > 365 {
		return ServerRelease{}, false, fmt.Errorf("defer_days must be between 0 and 365")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var eligible []ServerRelease
	for _, release := range releases {
		parsedChannel, version, ok := serverReleaseTag(release.TagName, release.Channel == "beta" || release.Channel == "devel")
		if release.Channel == "stable" {
			parsedChannel, version, ok = serverReleaseTag(release.TagName, false)
		}
		if !ok || parsedChannel != release.Channel || release.Published.IsZero() {
			continue
		}
		release.Version = version
		if scheduled && channel != "devel" && deferDays > 0 && (release.Channel == "stable" || release.Channel == "beta") && now.UTC().Sub(release.Published.UTC()) < time.Duration(deferDays)*24*time.Hour {
			continue
		}
		switch channel {
		case BranchStable:
			if release.Channel == BranchStable {
				eligible = append(eligible, release)
			}
		case BranchBeta:
			if release.Channel == BranchStable || release.Channel == BranchBeta {
				eligible = append(eligible, release)
			}
		case "devel":
			if release.Channel == BranchStable || release.Channel == BranchBeta || release.Channel == "devel" {
				eligible = append(eligible, release)
			}
		}
	}
	if len(eligible) == 0 {
		return ServerRelease{}, false, nil
	}
	candidate := newestForServerChannel(eligible, channel)
	if !candidate.Published.After(time.Time{}) {
		return ServerRelease{}, false, nil
	}
	return candidate, isServerReleaseNewer(candidate, releases, currentVersion, buildEpoch), nil
}

func isServerReleaseNewer(candidate ServerRelease, releases []ServerRelease, currentVersion string, buildEpoch time.Time) bool {
	if sameServerRelease(candidate.TagName, currentVersion) && (candidate.Channel != "devel" || strings.TrimSpace(currentVersion) != "devel") {
		return false
	}
	currentChannel, currentTag := serverVersionChannel(currentVersion)
	if currentChannel != "" && currentChannel == candidate.Channel && currentChannel != "devel" {
		return compareSameServerChannel(candidate, currentChannel, currentTag)
	}
	if currentChannel != "devel" {
		for _, release := range releases {
			if sameServerRelease(release.TagName, currentVersion) && !release.Published.IsZero() {
				return candidate.Published.After(release.Published)
			}
		}
	}
	if buildEpoch.IsZero() {
		return false
	}
	return candidate.Published.After(buildEpoch.UTC())
}

func newestForServerChannel(releases []ServerRelease, channel string) ServerRelease {
	var stable, beta *ServerRelease
	for i := range releases {
		release := releases[i]
		switch release.Channel {
		case BranchStable:
			if stable == nil || semver.Compare("v"+stable.Version, "v"+release.Version) < 0 {
				copy := release
				stable = &copy
			}
		case BranchBeta:
			if beta == nil || release.Version[:14] > beta.Version[:14] {
				copy := release
				beta = &copy
			}
		}
	}
	switch channel {
	case BranchStable:
		if stable != nil {
			return *stable
		}
	case BranchBeta:
		if stable == nil {
			if beta != nil {
				return *beta
			}
			break
		}
		if beta == nil || !beta.Published.After(stable.Published) {
			return *stable
		}
		return *beta
	case "devel":
		var best *ServerRelease
		for i := range releases {
			release := releases[i]
			if best == nil || release.Published.After(best.Published) {
				copy := release
				best = &copy
			}
		}
		if best != nil {
			return *best
		}
	}
	return ServerRelease{}
}

func normalizeServerReleaseChannel(channel string) string {
	switch strings.ToLower(strings.TrimSpace(channel)) {
	case "", "stable":
		return BranchStable
	case "beta":
		return BranchBeta
	case "devel", "daily", "rolling", "dev", "development":
		return "devel"
	default:
		return ""
	}
}

func serverVersionChannel(version string) (string, string) {
	version = strings.TrimSpace(version)
	if stableServerTag.MatchString(version) && semver.IsValid(version) {
		return BranchStable, version
	}
	if stableServerTag.MatchString("v"+strings.TrimPrefix(version, "v")) && semver.IsValid("v"+strings.TrimPrefix(version, "v")) {
		return BranchStable, "v" + strings.TrimPrefix(version, "v")
	}
	if betaServerTag.MatchString(version) {
		return BranchBeta, version
	}
	if version == "devel" {
		return "devel", version
	}
	return "", ""
}

func sameServerRelease(tag, version string) bool {
	if tag == version {
		return true
	}
	_, normalized := serverVersionChannel(version)
	_, normalizedTag := serverVersionChannel(tag)
	return normalized != "" && normalized == normalizedTag
}

func compareSameServerChannel(candidate ServerRelease, channel, currentTag string) bool {
	if channel == BranchStable {
		_, candidateVersion, ok := serverReleaseTag(candidate.TagName, false)
		if !ok {
			return false
		}
		return semver.Compare("v"+candidateVersion, currentTag) > 0
	}
	if channel == BranchBeta {
		return candidate.Version[:14] > strings.TrimSuffix(currentTag, "-beta")[:14]
	}
	return false
}
