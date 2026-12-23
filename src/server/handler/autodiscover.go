package handler

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/i2p"
	"github.com/apimgr/casman/src/server/model"
)

// APIAutodiscover reports public origins and opt-in overlay addresses.
func (h *Handlers) APIAutodiscover(w http.ResponseWriter, r *http.Request) {
	h.jsonResponse(w, model.APIAutodiscoverResponse{OK: true, Data: h.autodiscoverData(r)}, http.StatusOK)
}

func (h *Handlers) autodiscoverData(r *http.Request) model.APIAutodiscoverData {
	document := model.APIAutodiscoverData{
		Name:        config.ProjectName,
		Version:     h.version,
		API:         model.APIServiceVersion{CurrentVersion: h.apiVersion()},
		URLs:        h.autodiscoverURLs(r),
		CLIVersions: h.cliVersions(),
	}
	cfg := h.ConfigSnapshot()
	if cfg != nil && cfg.Server.Update != nil {
		document.CLIMinVersion = strings.TrimSpace(cfg.Server.Update.CLIMinVersion)
	}
	if cfg != nil && cfg.Server.Tor != nil && cfg.Server.Tor.Expose {
		tor := torInfoFor(true)
		if tor.Enabled && tor.Running {
			document.Onion = tor.Hostname
		}
	}
	if cfg != nil && cfg.Server.I2P != nil && cfg.Server.I2P.Expose {
		i2pInfo := h.i2pInfo()
		if i2pInfo.Enabled && i2pInfo.Running {
			document.I2P = i2pInfo.Hostname
		}
	}
	return document
}

func (h *Handlers) cliVersions() map[string]model.CLIReleaseDescriptor {
	versions := map[string]model.CLIReleaseDescriptor{}
	if h == nil {
		return versions
	}
	cfg := h.ConfigSnapshot()
	if cfg == nil || cfg.Paths.DataDir == "" {
		return versions
	}
	dir := cliBinaryDirectory(cfg)
	key := cliDirectoryKey(dir)
	h.cliInventoryMu.Lock()
	defer h.cliInventoryMu.Unlock()
	if h.cliInventory != nil && h.cliInventoryKey == key {
		return cloneCLIInventory(h.cliInventory)
	}
	versions = readCLIVersions(dir)
	h.cliInventoryKey = key
	h.cliInventory = versions
	return cloneCLIInventory(versions)
}

func cliBinaryDirectory(cfg *config.Config) string {
	if cfg == nil || cfg.Paths.DataDir == "" {
		return ""
	}
	dir := filepath.Join(cfg.Paths.DataDir, "cli")
	if cfg.CLI != nil && strings.TrimSpace(cfg.CLI.BinaryDownload.Dir) != "" {
		configured := strings.ReplaceAll(strings.TrimSpace(cfg.CLI.BinaryDownload.Dir), "{data_dir}", cfg.Paths.DataDir)
		if !filepath.IsAbs(configured) {
			configured = filepath.Join(cfg.Paths.DataDir, configured)
		}
		dir = filepath.Clean(configured)
	}
	return dir
}

func readCLIVersions(dir string) map[string]model.CLIReleaseDescriptor {
	versions := map[string]model.CLIReleaseDescriptor{}
	versionBytes, err := os.ReadFile(filepath.Join(dir, "version.txt"))
	if err != nil {
		return versions
	}
	version := strings.TrimSpace(strings.SplitN(string(versionBytes), "\n", 2)[0])
	if version == "" {
		return versions
	}
	checksums, err := os.ReadFile(filepath.Join(dir, "sha256.txt"))
	if err != nil {
		return versions
	}
	for _, line := range strings.Split(string(checksums), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || len(fields[0]) != sha256.Size*2 {
			continue
		}
		filename := strings.TrimPrefix(fields[1], "*")
		if filepath.Base(filename) != filename || !strings.HasPrefix(filename, config.ProjectName+"-cli-") {
			continue
		}
		platform := strings.TrimSuffix(strings.TrimPrefix(filename, config.ProjectName+"-cli-"), ".exe")
		osName, arch, ok := strings.Cut(platform, "-")
		if !ok || osName == "" || arch == "" || strings.ContainsAny(arch, "/\\") {
			continue
		}
		want, err := hex.DecodeString(fields[0])
		if err != nil || len(want) != sha256.Size {
			continue
		}
		path := filepath.Join(dir, filename)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() < 0 {
			continue
		}
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		hash := sha256.New()
		_, copyErr := io.Copy(hash, file)
		closeErr := file.Close()
		if copyErr != nil || closeErr != nil || subtle.ConstantTimeCompare(hash.Sum(nil), want) != 1 {
			log.Printf("WARN: CLI binary checksum mismatch or unreadable: %s", filename)
			continue
		}
		versions[osName+"-"+arch] = model.CLIReleaseDescriptor{Version: version, SHA256: fmt.Sprintf("%x", want)}
	}
	return versions
}

func cliDirectoryKey(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return dir + "\x00" + err.Error()
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	var key strings.Builder
	key.WriteString(dir)
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			key.WriteString("\x00" + entry.Name() + "\x00error")
			continue
		}
		fmt.Fprintf(&key, "\x00%s\x00%d\x00%d\x00%d", entry.Name(), info.Mode(), info.Size(), info.ModTime().UnixNano())
	}
	return key.String()
}

func cloneCLIInventory(source map[string]model.CLIReleaseDescriptor) map[string]model.CLIReleaseDescriptor {
	clone := make(map[string]model.CLIReleaseDescriptor, len(source))
	for platform, release := range source {
		clone[platform] = release
	}
	return clone
}

func (h *Handlers) autodiscoverURLs(r *http.Request) []string {
	if isTorRequest(r) || i2p.IsI2PRequest(r) {
		return []string{}
	}
	base, err := url.Parse(h.siteBaseURL(r))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return []string{}
	}
	urls := []string{base.Scheme + "://" + base.Host}
	seen := map[string]struct{}{urls[0]: {}}
	for _, domain := range h.configuredDomains() {
		origin := base.Scheme + "://" + domain
		if _, exists := seen[origin]; exists {
			continue
		}
		seen[origin] = struct{}{}
		urls = append(urls, origin)
	}
	return urls
}
