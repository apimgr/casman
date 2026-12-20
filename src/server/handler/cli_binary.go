package handler

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/apimgr/casman/src/config"
	"github.com/go-chi/chi/v5"
)

// APIClientBinary streams one operator-provisioned, checksum-verified CLI.
func (h *Handlers) APIClientBinary(w http.ResponseWriter, r *http.Request) {
	cfg := h.ConfigSnapshot()
	requireAuth := cfg != nil && cfg.CLI != nil && cfg.CLI.BinaryDownload.RequireAuth
	if requireAuth {
		if _, status := h.tokenFromBearer(r); status != 0 {
			h.tokenAuthFailure(w, r, http.StatusUnauthorized, "A valid bearer token is required")
			return
		}
	}
	filename := chi.URLParam(r, "filename")
	if filepath.Base(filename) != filename || !strings.HasPrefix(filename, config.ProjectName+"-cli-") {
		writeClientBinaryNotFound(w, r, h)
		return
	}
	platform := strings.TrimSuffix(strings.TrimPrefix(filename, config.ProjectName+"-cli-"), ".exe")
	osName, arch, ok := strings.Cut(platform, "-")
	if !ok || osName == "" || arch == "" || strings.ContainsAny(arch, "/\\") {
		writeClientBinaryNotFound(w, r, h)
		return
	}
	release, ok := h.cliVersions()[osName+"-"+arch]
	if !ok {
		writeClientBinaryNotFound(w, r, h)
		return
	}
	dir := cliBinaryDirectory(cfg)
	path := filepath.Join(dir, filename)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		writeClientBinaryNotFound(w, r, h)
		return
	}
	file, err := os.Open(path)
	if err != nil {
		writeClientBinaryNotFound(w, r, h)
		return
	}
	defer func() { _ = file.Close() }()
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		writeClientBinaryNotFound(w, r, h)
		return
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		writeClientBinaryNotFound(w, r, h)
		return
	}
	want, err := hex.DecodeString(release.SHA256)
	if err != nil || subtle.ConstantTimeCompare(hash.Sum(nil), want) != 1 {
		log.Printf("WARN: CLI binary checksum changed after discovery: %s", filename)
		writeClientBinaryNotFound(w, r, h)
		return
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		writeClientBinaryNotFound(w, r, h)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	if requireAuth {
		w.Header().Set("Cache-Control", "private, no-store")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=300")
	}
	http.ServeContent(w, r, filename, info.ModTime(), file)
}

func writeClientBinaryNotFound(w http.ResponseWriter, r *http.Request, h *Handlers) {
	h.apiError(w, r, http.StatusNotFound, "NOT_FOUND")
}
