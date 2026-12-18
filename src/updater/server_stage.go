package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const maxServerBinarySize = 512 << 20

const stagedServerVersionSelector = "casman.new.version"

var sha256Line = regexp.MustCompile(`(?m)^([a-fA-F0-9]{64})[ \t]+\*?([^\r\n]+)[ \t]*$`)

type stagedServerUpdate struct {
	Version  string    `json:"version"`
	Tag      string    `json:"tag"`
	Channel  string    `json:"channel"`
	GOOS     string    `json:"goos"`
	GOARCH   string    `json:"goarch"`
	SHA256   string    `json:"sha256"`
	StagedAt time.Time `json:"staged_at"`
}

// StageServerRelease downloads and verifies a server release before atomically
// publishing it for the next privileged startup.
func StageServerRelease(ctx context.Context, release ServerRelease, dataDir string, client *http.Client) error {
	if ctx == nil {
		return errors.New("server update context is required")
	}
	if strings.TrimSpace(release.Version) == "" || strings.TrimSpace(release.TagName) == "" {
		return errors.New("server release version is required")
	}
	if release.AssetName != serverBinaryAssetName(runtimeGOOS(), runtimeGOARCH()) {
		return fmt.Errorf("server release asset %q does not match this platform", release.AssetName)
	}
	if !officialReleaseAsset(release.AssetURL) || !officialReleaseAsset(release.ChecksumURL) {
		return errors.New("server update assets must use official HTTPS release URLs")
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	clientCopy := *client
	priorRedirect := clientCopy.CheckRedirect
	clientCopy.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if !officialReleaseAsset(request.URL.String()) {
			return errors.New("server update redirect left the official HTTPS release hosts")
		}
		if len(via) >= 5 {
			return errors.New("too many server update redirects")
		}
		if priorRedirect != nil {
			return priorRedirect(request, via)
		}
		return nil
	}
	updateDir, err := prepareServerUpdateDirectory(dataDir)
	if err != nil {
		return err
	}
	if err := clearStagedServerFiles(updateDir); err != nil {
		return fmt.Errorf("clear previous staged server update: %w", err)
	}
	stageComplete := false
	defer func() {
		if !stageComplete {
			removeStagedServerFiles(updateDir)
		}
	}()
	expected, err := fetchServerChecksum(ctx, &clientCopy, release.ChecksumURL, release.AssetName)
	if err != nil {
		return fmt.Errorf("fetch server update checksum: %w", err)
	}
	if release.SHA256 != "" && !strings.EqualFold(expected, release.SHA256) {
		return errors.New("server release API digest does not match sha256.txt")
	}
	tmp, err := os.CreateTemp(updateDir, ".casman-update-*.tmp")
	if err != nil {
		return fmt.Errorf("create staged server binary: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure staged server binary: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, release.AssetURL, nil)
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("create server binary request: %w", err)
	}
	request.Header.Set("User-Agent", "casman-updater")
	response, err := clientCopy.Do(request)
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("download server binary: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		_ = tmp.Close()
		return fmt.Errorf("server binary download returned HTTP %d", response.StatusCode)
	}
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(response.Body, maxServerBinarySize+1))
	closeBodyErr := response.Body.Close()
	if copyErr != nil || closeBodyErr != nil {
		_ = tmp.Close()
		return errors.Join(copyErr, closeBodyErr)
	}
	if written == 0 || written > maxServerBinarySize {
		_ = tmp.Close()
		return fmt.Errorf("server binary size %d is outside the supported range", written)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync staged server binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close staged server binary: %w", err)
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(actual, expected) {
		return fmt.Errorf("server binary checksum mismatch: expected %s, got %s", expected, actual)
	}
	version := stagedServerUpdate{
		Version: release.Version, Tag: release.TagName, Channel: release.Channel,
		GOOS: runtimeGOOS(), GOARCH: runtimeGOARCH(), SHA256: actual, StagedAt: time.Now().UTC(),
	}
	metadata, err := json.Marshal(version)
	if err != nil {
		return fmt.Errorf("encode staged server update metadata: %w", err)
	}
	binaryPath := filepath.Join(updateDir, "casman.new")
	checksumPath := filepath.Join(updateDir, "casman.new.sha256")
	metadataPath := filepath.Join(updateDir, "casman.new.json")
	if err := os.Rename(tmpPath, binaryPath); err != nil {
		return fmt.Errorf("publish staged server binary: %w", err)
	}
	if err := os.Chmod(binaryPath, 0o600); err != nil {
		_ = os.Remove(binaryPath)
		return fmt.Errorf("secure published server binary: %w", err)
	}
	if err := writePrivateAtomic(checksumPath, []byte(actual+"\n")); err != nil {
		_ = os.Remove(binaryPath)
		return fmt.Errorf("write staged server checksum: %w", err)
	}
	if err := writePrivateAtomic(metadataPath, append(metadata, '\n')); err != nil {
		_ = os.Remove(binaryPath)
		_ = os.Remove(checksumPath)
		return fmt.Errorf("write staged server metadata: %w", err)
	}
	if err := writePrivateAtomic(filepath.Join(updateDir, stagedServerVersionSelector), []byte(release.Version+"\n")); err != nil {
		return fmt.Errorf("write staged server version selector: %w", err)
	}
	stageComplete = true
	return nil
}

func clearStagedServerFiles(updateDir string) error {
	var cleanupErr error
	for _, name := range []string{"casman.new", "casman.new.sha256", "casman.new.json", stagedServerVersionSelector} {
		if err := os.Remove(filepath.Join(updateDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove %s: %w", name, err))
		}
	}
	return cleanupErr
}

func removeStagedServerFiles(updateDir string) {
	_ = clearStagedServerFiles(updateDir)
}

func parseStagedServerVersionSelector(data []byte) (string, error) {
	if len(data) == 0 || len(data) > 64 || data[len(data)-1] != '\n' {
		return "", errors.New("staged server version selector has an invalid size or terminator")
	}
	version := string(data[:len(data)-1])
	if version == "" || strings.ContainsAny(version, "\r\n") {
		return "", errors.New("staged server version selector is invalid")
	}
	return version, nil
}

func validStagedServerVersion(version, channel string) bool {
	actualChannel, _ := serverVersionChannel(version)
	return actualChannel != "" && actualChannel == channel
}

func prepareServerUpdateDirectory(dataDir string) (string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return "", errors.New("server data directory is required")
	}
	absolute, err := filepath.Abs(dataDir)
	if err != nil {
		return "", fmt.Errorf("resolve server data directory: %w", err)
	}
	info, err := os.Lstat(absolute)
	if err != nil {
		return "", fmt.Errorf("inspect server data directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("server data directory must be a real directory")
	}
	updateDir := filepath.Join(absolute, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", fmt.Errorf("create server update directory: %w", err)
	}
	info, err = os.Lstat(updateDir)
	if err != nil {
		return "", fmt.Errorf("inspect server update directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("server update path must be a real directory")
	}
	if err := os.Chmod(updateDir, 0o700); err != nil {
		return "", fmt.Errorf("secure server update directory: %w", err)
	}
	return updateDir, nil
}

func fetchServerChecksum(ctx context.Context, client *http.Client, checksumURL, assetName string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("User-Agent", "casman-updater")
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("checksum download returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20+1))
	if err != nil {
		return "", err
	}
	if len(body) > 1<<20 {
		return "", errors.New("checksum file exceeds the size limit")
	}
	for _, match := range sha256Line.FindAllStringSubmatch(string(body), -1) {
		if strings.TrimSpace(match[2]) == assetName {
			return strings.ToLower(match[1]), nil
		}
	}
	return "", fmt.Errorf("checksum file has no valid entry for %s", assetName)
}

func officialReleaseAsset(value string) bool {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" && u.Port() != "443" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "github.com" || strings.HasSuffix(host, ".githubusercontent.com")
}

func writePrivateAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".casman-update-meta-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func runtimeGOOS() string { return runtime.GOOS }

func runtimeGOARCH() string { return runtime.GOARCH }
