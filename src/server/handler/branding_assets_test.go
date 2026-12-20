package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/casman/src/config"
)

func TestCachedRemoteBrandImageUsesFreshCache(t *testing.T) {
	cacheRoot := t.TempDir()
	source := "https://images.example/logo.png"
	digest := sha256.Sum256([]byte(source))
	cacheDir := filepath.Join(cacheRoot, "branding")
	if err := os.Mkdir(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	imagePath := filepath.Join(cacheDir, hex.EncodeToString(digest[:])+".image")
	freshImage := []byte("\x89PNG\r\n\x1a\nvalid")
	if err := writePrivateAtomic(imagePath, freshImage); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateAtomic(imagePath+".type", []byte("image/png\n")); err != nil {
		t.Fatal(err)
	}
	h := &Handlers{cfg: &config.Config{Paths: config.PathConfig{CacheDir: cacheRoot}}}
	body, contentType, err := h.cachedRemoteBrandImage(context.Background(), source)
	if err != nil || contentType != "image/png" || string(body) != string(freshImage) {
		t.Fatalf("cached image = %q, %q, %v", body, contentType, err)
	}
}

func TestBrandingAssetRoutesGenerateRequiredImageSizes(t *testing.T) {
	dataDir, cacheDir := t.TempDir(), t.TempDir()
	assetDir := filepath.Join(dataDir, "assets")
	if err := os.Mkdir(assetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	source := encodeTestPNG(t, image.NewRGBA(image.Rect(0, 0, 10, 5)))
	for _, name := range []string{"logo.png", "favicon.png", "social.png"} {
		if err := os.WriteFile(filepath.Join(assetDir, name), source, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{}
	cfg.Paths.DataDir, cfg.Paths.CacheDir = dataDir, cacheDir
	cfg.Server.Branding.Logo = "logo.png"
	cfg.Server.Branding.Favicon = "favicon.png"
	cfg.Server.SEO.OGImage = "social.png"
	h := &Handlers{cfg: cfg}
	for _, test := range []struct {
		name, path string
		handler    func(http.ResponseWriter, *http.Request)
		width      int
		height     int
	}{
		{name: "logo mobile", path: "/branding/logo?width=50", handler: h.BrandLogo, width: 50, height: 25},
		{name: "favicon apple", path: "/branding/favicon?size=180", handler: h.BrandFavicon, width: 180, height: 180},
		{name: "OpenGraph", path: "/branding/og", handler: h.BrandOGImage, width: ogImageWidth, height: ogImageHeight},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			response := httptest.NewRecorder()
			test.handler(response, request)
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "image/png" {
				t.Fatalf("asset response = %d %q", response.Code, response.Header().Get("Content-Type"))
			}
			decoded, err := png.Decode(bytes.NewReader(response.Body.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			if got := decoded.Bounds().Size(); got.X != test.width || got.Y != test.height {
				t.Fatalf("asset dimensions = %v, want %dx%d", got, test.width, test.height)
			}
		})
	}
}

func TestEmbeddedDefaultLogoSupportsResponsiveVariants(t *testing.T) {
	h := &Handlers{cfg: &config.Config{Paths: config.PathConfig{CacheDir: t.TempDir()}}}
	response := httptest.NewRecorder()
	h.BrandLogo(response, httptest.NewRequest(http.MethodGet, "/branding/logo?width=50", nil))
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("default logo response = %d %q", response.Code, response.Header().Get("Content-Type"))
	}
	decoded, err := png.Decode(bytes.NewReader(response.Body.Bytes()))
	if err != nil {
		t.Fatalf("decode default logo variant: %v", err)
	}
	if got := decoded.Bounds().Dx(); got != 50 {
		t.Fatalf("default logo width = %d, want 50", got)
	}
}

func TestBrandingSVGRouteVariantsAreRasterizedAndCached(t *testing.T) {
	dataDir, cacheDir := t.TempDir(), t.TempDir()
	assetDir := filepath.Join(dataDir, "assets")
	if err := os.Mkdir(assetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	source := []byte(`<svg xmlns="http://www.w3.org/2000/svg" width="10" height="5" viewBox="0 0 10 5"><rect width="10" height="5" fill="#ff0000"/></svg>`)
	if err := os.WriteFile(filepath.Join(assetDir, "logo.svg"), source, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Paths.DataDir, cfg.Paths.CacheDir = dataDir, cacheDir
	cfg.Server.Branding.Logo = "logo.svg"
	h := &Handlers{cfg: cfg}
	for _, path := range []string{"/branding/logo?width=50", "/branding/logo?width=200"} {
		response := httptest.NewRecorder()
		h.BrandLogo(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "image/png" {
			t.Fatalf("SVG variant response = %d %q", response.Code, response.Header().Get("Content-Type"))
		}
		if _, err := png.Decode(bytes.NewReader(response.Body.Bytes())); err != nil {
			t.Fatalf("SVG route did not return PNG: %v", err)
		}
	}
	variantDir := filepath.Join(cacheDir, "branding", "variants")
	entries, err := os.ReadDir(variantDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("cached SVG variants = %d, want 2", len(entries))
	}
}

func TestCachedRemoteBrandImageRetainsStaleCopyOnFetchFailure(t *testing.T) {
	cacheRoot := t.TempDir()
	source := "https://127.0.0.1/logo.png"
	digest := sha256.Sum256([]byte(source))
	cacheDir := filepath.Join(cacheRoot, "branding")
	if err := os.Mkdir(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	imagePath := filepath.Join(cacheDir, hex.EncodeToString(digest[:])+".image")
	staleImage := []byte("\x89PNG\r\n\x1a\nvalid")
	if err := writePrivateAtomic(imagePath, staleImage); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateAtomic(imagePath+".type", []byte("image/png\n")); err != nil {
		t.Fatal(err)
	}
	stale := time.Now().Add(-remoteBrandImageRefresh - time.Minute)
	if err := os.Chtimes(imagePath, stale, stale); err != nil {
		t.Fatal(err)
	}
	h := &Handlers{cfg: &config.Config{Paths: config.PathConfig{CacheDir: cacheRoot}}}
	body, contentType, err := h.cachedRemoteBrandImage(context.Background(), source)
	if err != nil || contentType != "image/png" || string(body) != string(staleImage) {
		t.Fatalf("stale image fallback = %q, %q, %v", body, contentType, err)
	}
}

func TestWritePrivateAtomicUsesPrivateFileMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "image")
	if err := writePrivateAtomic(path, []byte("image")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("cache mode = %04o, want 0600", got)
	}
}
