package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/tor"
	"github.com/go-chi/chi/v5"
)

const maxTorControlBody = 16 << 10

type torControlRequest struct {
	Confirm bool   `json:"confirm,omitempty"`
	Prefix  string `json:"prefix,omitempty"`
	Workers int    `json:"workers,omitempty"`
	Address string `json:"address,omitempty"`
	Path    string `json:"path,omitempty"`
}

func (s *Server) registerTorControlRoutes(r chi.Router) {
	r.Get("/server/tor/status", s.torControlStatus)
	r.Head("/server/tor/status", s.torControlStatus)
	r.Post("/server/tor/validate", s.torControlValidate)
	r.Post("/server/tor/restart", s.torControlRestart)
	r.Post("/server/tor/regenerate", s.torControlRegenerate)
	r.Post("/server/tor/vanity/start", s.torControlVanityStart)
	r.Post("/server/tor/vanity/stop", s.torControlVanityStop)
	r.Post("/server/tor/vanity/apply", s.torControlVanityApply)
	r.Post("/server/tor/import-keys", s.torControlImportKeys)
}

func (s *Server) torControlStatus(w http.ResponseWriter, r *http.Request) {
	if !torControlLoopback(w, r) {
		return
	}
	version := "unknown"
	running := false
	data := map[string]any{"running": false, "version": version, "bootstrap_percent": 0, "circuit_established": false}
	if s.tor != nil {
		version = s.tor.Version(r.Context())
		running = s.tor.IsRunning()
		data["running"], data["version"] = running, version
		if running {
			if pid, ok := s.tor.ProcessID(); ok {
				data["pid"] = pid
			}
			if address := s.tor.OnionAddress(); address != "" {
				data["onion_address"] = address
			}
		}
		data["bootstrap_percent"], data["circuit_established"] = s.tor.NetworkStatus()
		data["vanity"] = s.tor.VanityStatus()
	} else {
		data["vanity"] = tor.VanityProgress{State: "idle", Candidates: []string{}}
	}
	writeTorControlSuccess(w, http.StatusOK, data)
}

func (s *Server) torControlValidate(w http.ResponseWriter, r *http.Request) {
	if !torControlLoopback(w, r) {
		return
	}
	if _, ok := decodeTorControlRequest(w, r); !ok {
		return
	}
	var issues []tor.ValidationIssue
	if s.tor == nil {
		issues = []tor.ValidationIssue{{Field: "service", MessageKey: "errors.tor_service_unavailable"}}
	} else {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		issues = s.tor.Validate(ctx)
		cancel()
	}
	if issues == nil {
		issues = []tor.ValidationIssue{}
	}
	for index := range issues {
		if issues[index].MessageKey != "" {
			issues[index].Message = i18n.Translate(i18n.LangFromRequest(r), issues[index].MessageKey)
		}
	}
	writeTorControlSuccess(w, http.StatusOK, map[string]any{"valid": len(issues) == 0, "errors": issues})
}

func (s *Server) torControlRestart(w http.ResponseWriter, r *http.Request) {
	if !torControlLoopback(w, r) {
		return
	}
	if _, ok := decodeTorControlRequest(w, r); !ok {
		return
	}
	if err := s.restartTorControl(r.Context()); err != nil {
		writeTorControlError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Tor restart failed: "+err.Error())
		return
	}
	writeTorControlSuccess(w, http.StatusOK, map[string]any{"restarted": true, "onion_address": s.tor.OnionAddress()})
}

func (s *Server) torControlRegenerate(w http.ResponseWriter, r *http.Request) {
	if !torControlLoopback(w, r) {
		return
	}
	request, ok := decodeTorControlRequest(w, r, "confirm")
	if !ok {
		return
	}
	if !request.Confirm {
		writeTorControlError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "confirm must be true")
		return
	}
	previous, address, err := s.mutateTorServiceKeys(r.Context(), "", "")
	if err != nil {
		writeTorControlError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Tor key regeneration failed: "+err.Error())
		return
	}
	writeTorControlSuccess(w, http.StatusOK, map[string]any{"onion_address": address, "previous_address": previous})
}

func (s *Server) torControlVanityStart(w http.ResponseWriter, r *http.Request) {
	if !torControlLoopback(w, r) {
		return
	}
	request, ok := decodeTorControlRequest(w, r, "prefix", "workers")
	if !ok {
		return
	}
	if s.tor == nil {
		writeTorControlError(w, r, http.StatusServiceUnavailable, "SERVER_ERROR", "Tor service is unavailable")
		return
	}
	if err := s.tor.StartVanity(request.Prefix, request.Workers); err != nil {
		if strings.Contains(err.Error(), "already running") {
			writeTorControlErrorWithDetails(w, r, http.StatusConflict, "CONFLICT", err.Error(), map[string]any{"prefix": strings.TrimPrefix(err.Error(), "vanity search already running for prefix ")})
			return
		}
		writeTorControlError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
		return
	}
	progress := s.tor.VanityStatus()
	writeTorControlSuccess(w, http.StatusAccepted, map[string]any{"state": "running", "prefix": progress.Prefix, "workers": progress.Workers})
}

func (s *Server) torControlVanityStop(w http.ResponseWriter, r *http.Request) {
	if !torControlLoopback(w, r) {
		return
	}
	if _, ok := decodeTorControlRequest(w, r); !ok {
		return
	}
	if s.tor == nil {
		writeTorControlSuccess(w, http.StatusOK, map[string]any{"stopped": false, "candidates": []string{}})
		return
	}
	before := s.tor.VanityStatus()
	candidates := s.tor.StopVanity()
	writeTorControlSuccess(w, http.StatusOK, map[string]any{"stopped": before.State == "running", "candidates": candidates})
}

func (s *Server) torControlVanityApply(w http.ResponseWriter, r *http.Request) {
	if !torControlLoopback(w, r) {
		return
	}
	request, ok := decodeTorControlRequest(w, r, "confirm", "address")
	if !ok {
		return
	}
	if !request.Confirm {
		writeTorControlError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "confirm must be true")
		return
	}
	if s.tor == nil {
		writeTorControlError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Tor service is unavailable")
		return
	}
	path, expected, err := tor.ResolveVanityCandidate(torDataDirectory(s.cfg), request.Address)
	if err != nil {
		if strings.Contains(err.Error(), "ambiguous") {
			addresses := strings.Split(expected, ",")
			writeTorControlErrorWithDetails(w, r, http.StatusConflict, "CONFLICT", "candidate selector is ambiguous", map[string]any{"candidates": addresses})
			return
		}
		writeTorControlError(w, r, http.StatusNotFound, "NOT_FOUND", "no matching vanity candidate")
		return
	}
	_, address, err := s.mutateTorServiceKeys(r.Context(), path, expected)
	if err != nil {
		writeTorControlError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Tor candidate application failed: "+err.Error())
		return
	}
	if err := os.RemoveAll(path); err != nil {
		writeTorControlError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Tor candidate was applied but could not be removed")
		return
	}
	writeTorControlSuccess(w, http.StatusOK, map[string]any{"onion_address": address})
}

func (s *Server) torControlImportKeys(w http.ResponseWriter, r *http.Request) {
	if !torControlLoopback(w, r) {
		return
	}
	request, ok := decodeTorControlRequest(w, r, "confirm", "path")
	if !ok {
		return
	}
	if !request.Confirm || !filepath.IsAbs(request.Path) {
		writeTorControlError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "confirm must be true and path must be absolute")
		return
	}
	expected, err := tor.ValidateKeyDirectory(request.Path)
	if err != nil {
		writeTorControlError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
		return
	}
	_, address, err := s.mutateTorServiceKeys(r.Context(), request.Path, expected)
	if err != nil {
		writeTorControlError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Tor key import failed: "+err.Error())
		return
	}
	writeTorControlSuccess(w, http.StatusOK, map[string]any{"onion_address": address})
}

func (s *Server) restartTorControl(ctx context.Context) error {
	if s == nil || s.tor == nil {
		return errors.New("tor service is unavailable")
	}
	s.torMu.Lock()
	defer s.torMu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.shutdownTorBackendCheckedLocked(ctx); err != nil {
		return err
	}
	if err := s.startTorControlBackendLocked(ctx); err != nil {
		return err
	}
	return s.waitTorReady(ctx)
}

func (s *Server) startTorControlBackendLocked(ctx context.Context) error {
	if s.tor == nil {
		return errors.New("tor service is unavailable")
	}
	if err := s.tor.Start(ctx); err != nil {
		return err
	}
	s.updateTorMetrics()
	listener := s.tor.BackendListener()
	if listener == nil {
		return errors.New("tor executable is not available")
	}
	torServer := &http.Server{Handler: s.router, ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Minute, IdleTimeout: 60 * time.Second, ConnContext: torConnectionContext}
	s.torHTTPServer = torServer
	go func() {
		if err := torServer.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Printf("WARN: Tor backend listener stopped: %v", err)
		}
	}()
	return nil
}

func (s *Server) mutateTorServiceKeys(ctx context.Context, sourceDirectory, expectedAddress string) (string, string, error) {
	if s == nil || s.tor == nil || !s.tor.Available() {
		return "", "", errors.New("tor executable is unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.torMu.Lock()
	defer s.torMu.Unlock()
	dataDirectory := torDataDirectory(s.cfg)
	siteDirectory := filepath.Join(dataDirectory, "site")
	previousAddress := s.tor.OnionAddress()
	snapshot, err := snapshotTorSiteKeys(siteDirectory)
	if err != nil {
		return previousAddress, "", err
	}
	if err := s.shutdownTorBackendCheckedLocked(ctx); err != nil {
		return previousAddress, "", err
	}
	if sourceDirectory == "" {
		if err := removeTorSiteKeys(siteDirectory); err != nil {
			_ = restoreTorSiteKeys(siteDirectory, snapshot)
			_ = s.startTorControlBackendLocked(ctx)
			return previousAddress, "", err
		}
	} else {
		if _, err := tor.InstallKeyDirectory(sourceDirectory, siteDirectory); err != nil {
			_ = s.startTorControlBackendLocked(ctx)
			return previousAddress, "", err
		}
	}
	s.tor.SetOnionAddressHistory(previousAddress)
	if err := s.startTorControlBackendLocked(ctx); err != nil {
		return previousAddress, "", s.rollbackTorKeyMutation(ctx, siteDirectory, snapshot, previousAddress, err)
	}
	address, err := s.waitTorAddress(ctx, expectedAddress, previousAddress)
	if err != nil {
		return previousAddress, "", s.rollbackTorKeyMutation(ctx, siteDirectory, snapshot, previousAddress, err)
	}
	return previousAddress, address, nil
}

func (s *Server) rollbackTorKeyMutation(ctx context.Context, siteDirectory string, snapshot map[string][]byte, previousAddress string, cause error) error {
	shutdownErr := s.shutdownTorBackendCheckedLocked(ctx)
	restoreErr := restoreTorSiteKeys(siteDirectory, snapshot)
	s.tor.SetOnionAddressHistory(previousAddress)
	startErr := s.startTorControlBackendLocked(ctx)
	return errors.Join(cause, shutdownErr, restoreErr, startErr)
}

func (s *Server) waitTorAddress(ctx context.Context, expected, previous string) (string, error) {
	startup := 60 * time.Second
	bootstrap := 3 * time.Minute
	if configured := s.cfg.Server.Tor; configured != nil {
		if value, err := time.ParseDuration(configured.StartupTimeout); err == nil && value > 0 {
			startup = value
		}
		if value, err := time.ParseDuration(configured.BootstrapTimeout); err == nil && value > 0 {
			bootstrap = value
		}
	}
	operation, cancel := context.WithTimeout(ctx, startup+bootstrap+30*time.Second)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		address := s.tor.OnionAddress()
		if address != "" && (expected == "" && address != previous || expected != "" && address == expected) {
			return address, nil
		}
		select {
		case <-operation.Done():
			if expected != "" && address != "" && address != expected {
				return "", errors.New("tor hostname did not match the requested key directory")
			}
			return "", operation.Err()
		case <-ticker.C:
		}
	}
}

func (s *Server) waitTorReady(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	operation, cancel := context.WithTimeout(ctx, 11*time.Minute)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if s.tor != nil && s.tor.IsRunning() && s.tor.OnionAddress() != "" {
			return nil
		}
		select {
		case <-operation.Done():
			return operation.Err()
		case <-ticker.C:
		}
	}
}

func torDataDirectory(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	return filepath.Join(cfg.Paths.DataDir, "tor")
}

func snapshotTorSiteKeys(directory string) (map[string][]byte, error) {
	snapshot := make(map[string][]byte, 3)
	for _, name := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"} {
		path := filepath.Join(directory, name)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return nil, errors.New("existing Tor key path is not a regular file")
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		snapshot[name] = content
	}
	return snapshot, nil
}

func removeTorSiteKeys(directory string) error {
	for _, name := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"} {
		path := filepath.Join(directory, name)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("existing Tor key path is not a regular file")
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

func restoreTorSiteKeys(directory string, snapshot map[string][]byte) error {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return err
	}
	if err := removeTorSiteKeys(directory); err != nil {
		return err
	}
	for name, content := range snapshot {
		if err := os.WriteFile(filepath.Join(directory, name), content, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func decodeTorControlRequest(w http.ResponseWriter, r *http.Request, allowedFields ...string) (torControlRequest, bool) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeTorControlError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Content-Type must be application/json")
		return torControlRequest{}, false
	}
	body := http.MaxBytesReader(w, r.Body, maxTorControlBody)
	defer func() { _ = body.Close() }()
	if r.ContentLength == 0 {
		return torControlRequest{}, true
	}
	decoder := json.NewDecoder(body)
	var fields map[string]json.RawMessage
	if err := decoder.Decode(&fields); err != nil || fields == nil {
		writeTorControlError(w, r, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON request")
		return torControlRequest{}, false
	}
	allowed := make(map[string]struct{}, len(allowedFields))
	for _, field := range allowedFields {
		allowed[field] = struct{}{}
	}
	for field := range fields {
		if _, ok := allowed[field]; !ok {
			writeTorControlError(w, r, http.StatusBadRequest, "BAD_REQUEST", "unknown request field: "+field)
			return torControlRequest{}, false
		}
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeTorControlError(w, r, http.StatusBadRequest, "BAD_REQUEST", "request must contain one JSON object")
		return torControlRequest{}, false
	}
	encoded, err := json.Marshal(fields)
	if err != nil {
		writeTorControlError(w, r, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON request")
		return torControlRequest{}, false
	}
	var request torControlRequest
	if err := json.Unmarshal(encoded, &request); err != nil {
		writeTorControlError(w, r, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON field value")
		return torControlRequest{}, false
	}
	return request, true
}

func torControlLoopback(w http.ResponseWriter, r *http.Request) bool {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	address, err := netip.ParseAddr(strings.Trim(peer, "[]"))
	if err != nil || !address.IsLoopback() {
		http.Error(w, i18n.Translate(i18n.LangFromRequest(r), "errors.not_found"), http.StatusNotFound)
		return false
	}
	return true
}

func writeTorControlSuccess(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": data})
}

func writeTorControlError(w http.ResponseWriter, r *http.Request, status int, code, _ string) {
	writeTorControlErrorWithDetails(w, r, status, code, "", nil)
}

func writeTorControlErrorWithDetails(w http.ResponseWriter, r *http.Request, status int, code, _ string, details map[string]any) {
	messageKey := "errors.tor_control_server_error"
	switch code {
	case "BAD_REQUEST":
		messageKey = "errors.tor_control_bad_request"
	case "VALIDATION_FAILED":
		messageKey = "errors.tor_control_validation_failed"
	case "CONFLICT":
		messageKey = "errors.tor_control_conflict"
	case "NOT_FOUND":
		messageKey = "errors.tor_control_not_found"
	}
	message := i18n.Translate(i18n.LangFromRequest(r), messageKey)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	response := map[string]any{"ok": false, "error": code, "message": message}
	if details != nil {
		response["details"] = details
	}
	_ = json.NewEncoder(w).Encode(response)
}
