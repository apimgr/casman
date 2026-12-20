package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/casman/src/common/urlutil"
)

const remoteBrandImageRefresh = 24 * time.Hour

func (h *Handlers) cachedRemoteBrandImage(ctx context.Context, source string) ([]byte, string, error) {
	cfg := h.ConfigSnapshot()
	if cfg == nil || cfg.Paths.CacheDir == "" {
		return nil, "", fmt.Errorf("branding image cache path is unavailable")
	}
	digest := sha256.Sum256([]byte(source))
	cacheDir := filepath.Join(cfg.Paths.CacheDir, "branding")
	cachePath := filepath.Join(cacheDir, hex.EncodeToString(digest[:])+".image")
	typePath := cachePath + ".type"

	h.brandImageMu.Lock()
	defer h.brandImageMu.Unlock()
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return nil, "", err
	}
	info, err := os.Lstat(cacheDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, "", fmt.Errorf("invalid branding image cache directory")
	}
	if err := os.Chmod(cacheDir, 0o700); err != nil {
		return nil, "", err
	}
	cached, contentType, cachedAt, cacheErr := readCachedBrandImage(cachePath, typePath)
	if cacheErr == nil && time.Since(cachedAt) < remoteBrandImageRefresh {
		return cached, contentType, nil
	}

	data, fetchedType, err := urlutil.FetchRemoteImage(ctx, source, urlutil.DefaultFetchRemoteImageConfig())
	if err != nil {
		log.Printf("WARNING: remote branding image fetch failed; using cached or embedded fallback")
		if cacheErr == nil {
			return cached, contentType, nil
		}
		return nil, "", err
	}
	if _, err := decodeBrandingRaster(data); err != nil {
		log.Printf("WARNING: remote branding image has unsupported or unsafe dimensions; using cached or embedded fallback")
		if cacheErr == nil {
			return cached, contentType, nil
		}
		return nil, "", err
	}
	if err := writeCachedBrandImage(cachePath, typePath, data, fetchedType); err != nil {
		log.Printf("WARNING: remote branding image cache update failed; using cached or embedded fallback")
		if cacheErr == nil {
			return cached, contentType, nil
		}
		return nil, "", err
	}
	return data, fetchedType, nil
}

func readCachedBrandImage(cachePath, typePath string) ([]byte, string, time.Time, error) {
	info, err := os.Lstat(cachePath)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 10*1024*1024 {
		return nil, "", time.Time{}, fmt.Errorf("invalid cached branding image")
	}
	data, err := os.ReadFile(cachePath)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	typeInfo, err := os.Lstat(typePath)
	if err != nil || !typeInfo.Mode().IsRegular() || typeInfo.Size() > 128 {
		return nil, "", time.Time{}, fmt.Errorf("invalid cached branding image type")
	}
	typeBytes, err := os.ReadFile(typePath)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	contentType := strings.TrimSpace(string(typeBytes))
	if !isRasterBrandType(contentType) || !matchesRasterBrandType(data, contentType) {
		return nil, "", time.Time{}, fmt.Errorf("invalid cached branding image type")
	}
	return data, contentType, info.ModTime(), nil
}

func writeCachedBrandImage(cachePath, typePath string, data []byte, contentType string) error {
	if len(data) == 0 || len(data) > 10*1024*1024 || !isRasterBrandType(contentType) || !matchesRasterBrandType(data, contentType) {
		return fmt.Errorf("invalid remote branding image")
	}
	if err := writePrivateAtomic(cachePath, data); err != nil {
		return err
	}
	return writePrivateAtomic(typePath, []byte(contentType+"\n"))
}

func isRasterBrandType(contentType string) bool {
	switch contentType {
	case "image/png", "image/jpeg", "image/gif", "image/webp", "image/x-icon":
		return true
	default:
		return false
	}
}

func matchesRasterBrandType(data []byte, contentType string) bool {
	switch contentType {
	case "image/png":
		return len(data) >= 8 && string(data[:8]) == "\x89PNG\r\n\x1a\n"
	case "image/jpeg":
		return len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff
	case "image/gif":
		return len(data) >= 6 && (string(data[:6]) == "GIF87a" || string(data[:6]) == "GIF89a")
	case "image/webp":
		return len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP"
	case "image/x-icon":
		return len(data) >= 4 && data[0] == 0 && data[1] == 0 && data[2] == 1 && data[3] == 0
	default:
		return false
	}
}

func writePrivateAtomic(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".branding-*")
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
	return os.Rename(tempPath, path)
}

func (h *Handlers) cachedBrandingVariant(source []byte, key string, generate func() ([]byte, error)) ([]byte, string, error) {
	cfg := h.ConfigSnapshot()
	if cfg == nil || cfg.Paths.CacheDir == "" {
		data, err := generate()
		return data, "image/png", err
	}
	sourceHash := sha256.Sum256(source)
	variantDir := filepath.Join(cfg.Paths.CacheDir, "branding", "variants")
	cachePath := filepath.Join(variantDir, hex.EncodeToString(sourceHash[:])+"-"+key+".png")
	h.brandImageMu.Lock()
	defer h.brandImageMu.Unlock()
	if err := os.MkdirAll(variantDir, 0o700); err != nil {
		return nil, "", err
	}
	info, err := os.Lstat(variantDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, "", fmt.Errorf("invalid branding image variant cache directory")
	}
	if err := os.Chmod(variantDir, 0o700); err != nil {
		return nil, "", err
	}
	if info, err := os.Lstat(cachePath); err == nil && info.Mode().IsRegular() && info.Size() > 8 && info.Size() <= 10*1024*1024 {
		if cached, readErr := os.ReadFile(cachePath); readErr == nil && string(cached[:8]) == "\x89PNG\r\n\x1a\n" {
			return cached, "image/png", nil
		}
	}
	data, err := generate()
	if err != nil {
		return nil, "", err
	}
	if len(data) == 0 || len(data) > 10*1024*1024 || string(data[:min(len(data), 8)]) != "\x89PNG\r\n\x1a\n" {
		return nil, "", fmt.Errorf("branding image resize returned invalid PNG data")
	}
	if err := writePrivateAtomic(cachePath, data); err != nil {
		return nil, "", err
	}
	return data, "image/png", nil
}

func brandingVariant(r *http.Request, source []byte, contentType string) ([]byte, string, error) {
	switch r.URL.Path {
	case "/branding/logo":
		rawWidth := r.URL.Query().Get("width")
		if rawWidth == "" {
			return source, contentType, nil
		}
		width, err := strconv.Atoi(rawWidth)
		if err != nil || width != 50 && width != 200 {
			return nil, "", fmt.Errorf("unsupported logo width")
		}
		data, err := ResizeBrandingLogo(source, width)
		return data, "image/png", err
	case "/branding/favicon":
		rawSize := r.URL.Query().Get("size")
		if rawSize == "" {
			return source, contentType, nil
		}
		size, err := strconv.Atoi(rawSize)
		if err != nil || !supportedFaviconSize(size) {
			return nil, "", fmt.Errorf("unsupported favicon size")
		}
		data, err := ResizeBrandingFavicon(source, size)
		return data, "image/png", err
	case "/branding/og":
		data, err := ResizeBrandingOpenGraph(source)
		return data, "image/png", err
	default:
		return source, contentType, nil
	}
}
