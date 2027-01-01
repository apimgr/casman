// Package handler implements HTTP request handlers for casman.
package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"io/fs"
	"log"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	xhtml "golang.org/x/net/html"

	"github.com/apimgr/casman/src/common/httputil"
	"github.com/apimgr/casman/src/common/i18n"
	commonrequestinfo "github.com/apimgr/casman/src/common/requestinfo"
	"github.com/apimgr/casman/src/common/theme"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/manpage"
	"github.com/apimgr/casman/src/metrics"
	"github.com/apimgr/casman/src/secret"
	"github.com/apimgr/casman/src/server/data"
	serverlogging "github.com/apimgr/casman/src/server/logging"
	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/requestinfo"
	"github.com/apimgr/casman/src/server/static"
	"github.com/apimgr/casman/src/server/store"
	"github.com/apimgr/casman/src/server/template"
	"github.com/apimgr/casman/src/ssl"
	"github.com/apimgr/casman/src/swagger"
)

// Handlers holds the HTTP handlers and their dependencies.
type Handlers struct {
	cfg                    *config.Config
	logger                 *slog.Logger
	runtimeConfig          atomic.Pointer[config.Config]
	version                string
	commitID               string
	buildDate              string
	startTime              time.Time
	db                     atomic.Pointer[store.DB]
	databaseUnavailable    atomic.Bool
	metrics                *metrics.Metrics
	tmpl                   *template.Templates
	routes                 []string
	listedEndpoints        []DiscoveryEndpoint
	contact                *contactEngine
	ownerTokenVault        *secret.Vault
	ownerTokenCookie       string
	ownerTokenCookieAge    int
	ownerTokenViewKeys     func() (current, previous []byte, err error)
	operatorTokenHash      [32]byte
	hasOperatorToken       bool
	cacheStatus            func() string
	cacheClearer           func(context.Context) error
	cacheFallback          func() bool
	mcpHelpTools           []swagger.MCPTool
	mcpOperatorTools       bool
	queryLogger            func(string, time.Duration, int64, int, error)
	securityLogger         func(serverlogging.SecurityEvent) error
	assetRevision          atomic.Pointer[string]
	brandImageMu           sync.Mutex
	cliInventoryMu         sync.Mutex
	cliInventoryKey        string
	cliInventory           map[string]model.CLIReleaseDescriptor
	i2pHealthBackend       I2PHealthBackend
	geoIPHealthBackend     GeoIPHealthBackend
	blocklistHealthBackend GeoIPHealthBackend
	datasetHealthBackend   GeoIPHealthBackend
	maintenanceHealth      func(string) *model.MaintenanceInfo
	databaseSelfHealing    func() model.SelfHealingInfo
}

// SetSecurityLogger routes security events to the configured security log.
func (h *Handlers) SetSecurityLogger(logger func(serverlogging.SecurityEvent) error) {
	if h == nil {
		return
	}
	h.securityLogger = logger
	if h.contact != nil {
		h.contact.securityLog = logger
	}
}

// SetContactCaptchaHTTPClient configures outbound verification for CAPTCHA providers.
func (h *Handlers) SetContactCaptchaHTTPClient(client *http.Client) {
	if h == nil || h.contact == nil || client == nil {
		return
	}
	h.contact.mu.Lock()
	h.contact.captchaClient = client
	h.contact.mu.Unlock()
}

// SetMetrics connects authentication outcomes to the shared metrics registry.
func (h *Handlers) SetMetrics(collector *metrics.Metrics) {
	if h != nil {
		h.metrics = collector
	}
}

// SetQueryLogger enables sanitized database timing events for debug mode.
func (h *Handlers) SetQueryLogger(logger func(string, time.Duration, int64, int, error)) {
	if h != nil {
		h.queryLogger = logger
	}
}

type I2PHealthBackend interface {
	I2PHealthInfo() model.I2PInfo
}

// SetI2PHealthBackend wires the I2P lifecycle into health output.
func (h *Handlers) SetI2PHealthBackend(backend I2PHealthBackend) {
	if h != nil {
		h.i2pHealthBackend = backend
	}
}

type GeoIPHealthBackend interface {
	HealthStatus() map[string]string
}

type criticalHealthBackend interface {
	CriticalHealthChecks() map[string]bool
}

// SetGeoIPHealthBackend connects per-database GeoIP checks to health output.
func (h *Handlers) SetGeoIPHealthBackend(backend GeoIPHealthBackend) {
	if h != nil {
		h.geoIPHealthBackend = backend
	}
}

func (h *Handlers) SetBlocklistHealthBackend(backend GeoIPHealthBackend) {
	if h != nil {
		h.blocklistHealthBackend = backend
	}
}

// SetDatasetHealthBackend connects vulnerability dataset freshness to health output.
func (h *Handlers) SetDatasetHealthBackend(backend GeoIPHealthBackend) {
	if h != nil {
		h.datasetHealthBackend = backend
	}
}

// SetMaintenanceHealth connects non-database recovery state to health output.
func (h *Handlers) SetMaintenanceHealth(provider func(string) *model.MaintenanceInfo) {
	if h != nil {
		h.maintenanceHealth = provider
	}
}

// SetDatabaseSelfHealingHealth connects unavailable-database recovery state to health output.
func (h *Handlers) SetDatabaseSelfHealingHealth(provider func() model.SelfHealingInfo) {
	if h != nil {
		h.databaseSelfHealing = provider
	}
}

func (h *Handlers) i2pInfo() model.I2PInfo {
	if h == nil || h.i2pHealthBackend == nil {
		return model.I2PInfo{Status: "disabled", State: "disabled", Provider: "none"}
	}
	return h.i2pHealthBackend.I2PHealthInfo()
}

func i2pCheckStatus(info model.I2PInfo) string {
	switch info.Status {
	case "starting", "healthy":
		return "ok"
	case "unavailable":
		return "degraded"
	default:
		return ""
	}
}

// SetConfigSnapshot publishes a new immutable configuration for request
// handlers without mutating a config object already in use by another request.
func (h *Handlers) SetConfigSnapshot(cfg *config.Config) {
	if h != nil && cfg != nil {
		h.runtimeConfig.Store(cfg)
	}
}

// SetAssetRevision changes the cache stamp when watched branding assets change.
func (h *Handlers) SetAssetRevision(revision string) {
	if h != nil {
		h.assetRevision.Store(&revision)
	}
}

// ConfigSnapshot returns the active immutable configuration for one handler
// operation, falling back to the constructor config in isolated handler tests.
func (h *Handlers) ConfigSnapshot() *config.Config {
	if h == nil {
		return nil
	}
	if cfg := h.runtimeConfig.Load(); cfg != nil {
		return cfg
	}
	return h.cfg
}

// LanguageForRequest resolves the visitor's supported language using the
// active server configuration.
func (h *Handlers) LanguageForRequest(r *http.Request) string {
	cfg := h.ConfigSnapshot()
	if cfg == nil {
		return i18n.LangFromRequest(r)
	}
	return i18n.LangFromRequestWithFallback(r, cfg.Server.I18N.DefaultLanguage, cfg.Server.I18N.AvailableLanguages)
}

// SetCacheStatus supplies the runtime cache health probe.
func (h *Handlers) SetCacheStatus(check func() string) {
	h.cacheStatus = check
}

// SetCacheClearer supplies the active application cache reset operation.
func (h *Handlers) SetCacheClearer(clear func(context.Context) error) {
	if h != nil {
		h.cacheClearer = clear
	}
}

// SetCacheFallback reports whether rate limits are currently using their
// persistent local fallback after an external cache failure.
func (h *Handlers) SetCacheFallback(check func() bool) {
	h.cacheFallback = check
}

// DiscoveryEndpoint describes an API operation advertised in llms.txt.
type DiscoveryEndpoint struct {
	Method          string
	Path            string
	Summary         string
	Auth            string
	RequestDetails  []string
	ResponseDetails []string
	ResponseModel   string
	PrimaryFields   []string
}

// SetRegisteredRoutes supplies the router's live route inventory for discovery.
func (h *Handlers) SetRegisteredRoutes(routes []string) {
	h.routes = publicDiscoveryRoutes(routes)
}

// SetListedEndpoints supplies API operation metadata from the OpenAPI inventory.
func (h *Handlers) SetListedEndpoints(endpoints []DiscoveryEndpoint) {
	h.listedEndpoints = append([]DiscoveryEndpoint(nil), endpoints...)
}

// SetMCPHelpTools publishes the same registered tool inventory used by MCP.
func (h *Handlers) SetMCPHelpTools(tools []swagger.MCPTool) {
	if h == nil {
		return
	}
	h.mcpHelpTools = make([]swagger.MCPTool, 0, len(tools))
	h.mcpOperatorTools = false
	for _, tool := range tools {
		if tool.OperatorOnly {
			h.mcpOperatorTools = true
			continue
		}
		h.mcpHelpTools = append(h.mcpHelpTools, tool)
	}
}

// ConfigureOwnerTokens supplies the encryption key and cookie policy.
func (h *Handlers) ConfigureOwnerTokens(vault *secret.Vault, cookieName string, cookieAge int) {
	h.ownerTokenVault = vault
	h.ownerTokenCookie = cookieName
	h.ownerTokenCookieAge = cookieAge
}

// SetOwnerTokenViewKeys supplies the current and grace-period cookie signing keys.
func (h *Handlers) SetOwnerTokenViewKeys(provider func() (current, previous []byte, err error)) {
	if h != nil {
		h.ownerTokenViewKeys = provider
	}
}

// ConfigureOperatorToken caches only the operator credential hash.
func (h *Handlers) ConfigureOperatorToken(token string) {
	h.operatorTokenHash = sha256.Sum256([]byte(token))
	h.hasOperatorToken = token != ""
}

// RequireOperatorToken protects diagnostics that must never accept owner credentials.
func (h *Handlers) RequireOperatorToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		defer padAuthenticationResponse(started)
		token, status := h.tokenFromBearerUnrecorded(r)
		if status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Bearer realm="casman"`)
			h.apiError(w, r, http.StatusUnauthorized, "UNAUTHORIZED")
			return
		}
		if status != 0 || token.Kind != "operator" {
			h.tokenAuthFailure(w, r, http.StatusForbidden, "Operator token required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// DebugError500 renders the standard themed error page for diagnostic checks.
func (h *Handlers) DebugError500(w http.ResponseWriter, r *http.Request) {
	h.renderError(w, r, http.StatusInternalServerError, i18n.Translate(h.LanguageForRequest(r), "errors.server_error"))
}

// New creates a new Handlers instance.
func New(cfg *config.Config, version, commitID, buildDate string) *Handlers {
	h := &Handlers{
		cfg:       cfg,
		logger:    slog.New(slog.NewTextHandler(log.Writer(), nil)),
		version:   version,
		commitID:  commitID,
		buildDate: buildDate,
		startTime: time.Now(),
	}

	return h
}

func (h *Handlers) appLogger() *slog.Logger {
	if h != nil && h.logger != nil {
		return h.logger
	}
	return slog.New(slog.NewTextHandler(log.Writer(), nil))
}

// Init initializes the database and templates.
// If dbPath is empty or file doesn't exist, uses embedded database.
func (h *Handlers) Init(dbPath string) error {
	return h.InitWithDatabase(config.DatabaseConfig{Driver: "sqlite", URL: dbPath, Path: dbPath})
}

// InitWithDatabase initializes templates and opens the configured application database.
func (h *Handlers) InitWithDatabase(database config.DatabaseConfig) error {
	if h.tmpl == nil {
		tmpl, err := template.New()
		if err != nil {
			return fmt.Errorf("failed to load templates: %w", err)
		}
		h.tmpl = tmpl
	}

	databasePath := database.Path
	if databasePath == "" {
		databasePath = database.URL
	}
	driver := strings.ToLower(strings.TrimSpace(database.Driver))
	remote := driver != "" && driver != "sqlite" && driver != "sqlite2" && driver != "sqlite3"
	configuredDatabaseExists := remote
	if databasePath != "" && !remote {
		if _, statErr := os.Stat(databasePath); statErr == nil {
			configuredDatabaseExists = true
		} else if !os.IsNotExist(statErr) {
			h.databaseUnavailable.Store(true)
			return fmt.Errorf("checking configured database: %w", statErr)
		}
	}

	// Use the configured database when present. A new or previously empty
	// database is seeded from the bundled catalog before the server serves it.
	if configuredDatabaseExists {
		openedDB, openErr := store.NewWithDatabaseConfig(store.DatabaseConfig{
			Driver: database.Driver, URL: database.URL, Token: database.Token, Path: database.Path,
			Host: database.Host, Port: database.Port, Name: database.Name, Username: database.Username, Password: database.Password,
			SSLMode: database.SSLMode, SSLCA: database.SSLCA, SSLCert: database.SSLCert, SSLKey: database.SSLKey, TLSInvalid: database.TLSInvalid,
			AppReset: config.AppReset, AppResetCutoff: config.AppResetCutoff, AppResetFloor: config.AppResetFloor, SpecVersion: config.SpecVersion,
			AppOwnedPath: config.IsAppOwnedPath(database.Path, h.ConfigSnapshot().Paths.ConfigDir, h.ConfigSnapshot().Paths.DataDir, h.ConfigSnapshot().Paths.DatabaseDir, h.ConfigSnapshot().Paths.CacheDir, h.ConfigSnapshot().Paths.LogDir, h.ConfigSnapshot().Paths.BackupDir), CacheClearer: h.cacheClearer,
			Pool:                     store.DatabasePoolConfig{MaxOpen: database.Pool.MaxOpen, MaxIdle: database.Pool.MaxIdle, MaxLifetime: database.Pool.MaxLifetime, MaxIdleTime: database.Pool.MaxIdleTime},
			Cache:                    store.DatabaseCacheConfig{Path: database.Cache.Path, SyncInterval: database.Cache.SyncInterval, MaxAge: database.Cache.MaxAge},
			SelfHealingRetryInterval: h.ConfigSnapshot().Server.Maintenance.SelfHealing.RetryInterval,
			SelfHealingMaxAttempts:   h.ConfigSnapshot().Server.Maintenance.SelfHealing.MaxAttempts,
		}, store.QueryLogger(h.queryLogger))
		if openErr != nil {
			h.databaseUnavailable.Store(true)
			return fmt.Errorf("opening configured database: %w", openErr)
		}
		stats, err := openedDB.GetStats()
		if err != nil {
			if openedDB.RemoteOffline() {
				h.db.Store(openedDB)
				return nil
			}
			_ = openedDB.Close()
			h.databaseUnavailable.Store(true)
			return fmt.Errorf("reading configured database catalog: %w", err)
		}
		if stats.TotalPages == 0 {
			h.appLogger().Info("seeding configured database catalog")
			catalogPath, err := h.writeEmbeddedCatalogToCache()
			if err != nil {
				_ = openedDB.Close()
				h.databaseUnavailable.Store(true)
				return err
			}
			if err := openedDB.ImportCatalogFrom(catalogPath); err != nil {
				_ = openedDB.Close()
				h.databaseUnavailable.Store(true)
				return fmt.Errorf("seeding configured database catalog: %w", err)
			}
			h.appLogger().Info("configured database catalog seed complete")
			h.appLogger().Info("verifying configured database catalog")
			if err := openedDB.VerifyCatalog(); err != nil {
				_ = openedDB.Close()
				h.databaseUnavailable.Store(true)
				return fmt.Errorf("verifying configured database catalog: %w", err)
			}
			h.appLogger().Info("configured database catalog verification complete")
		}
		h.db.Store(openedDB)
		if current := h.ConfigSnapshot(); current != nil {
			if err := config.RemoveRecordedSpecVersion(current.Paths.ConfigDir); err != nil {
				log.Printf("WARN: could not remove server.spec_version after database initialization: %v", err)
			}
		}
		return nil
	}
	if databasePath != "" {
		if err := h.initWithEmbedded(databasePath); err != nil {
			h.databaseUnavailable.Store(true)
			return err
		}
		if current := h.ConfigSnapshot(); current != nil {
			if err := config.RemoveRecordedSpecVersion(current.Paths.ConfigDir); err != nil {
				log.Printf("WARN: could not remove server.spec_version after database initialization: %v", err)
			}
		}
		return nil
	}

	// Fall back to embedded database
	err := h.initWithEmbedded("")
	if err != nil {
		return fmt.Errorf("failed to initialize database: %w", err)
	}
	if current := h.ConfigSnapshot(); current != nil {
		if err := config.RemoveRecordedSpecVersion(current.Paths.ConfigDir); err != nil {
			log.Printf("WARN: could not remove server.spec_version after database initialization: %v", err)
		}
	}
	return nil
}

// initWithEmbedded extracts and uses the embedded database.
func (h *Handlers) initWithEmbedded(targetPath string) error {
	// Check if we have embedded data
	if len(data.ManPagesDB) == 0 {
		return fmt.Errorf("no embedded database available")
	}

	if targetPath == "" {
		var err error
		targetPath, err = h.writeEmbeddedCatalogToCache()
		if err != nil {
			return err
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(targetPath), 0o700); err != nil {
			return fmt.Errorf("creating database directory: %w", err)
		}
		if err := os.WriteFile(targetPath, data.ManPagesDB, 0o600); err != nil {
			return fmt.Errorf("writing embedded database: %w", err)
		}
	}

	// Open the database
	var err error
	database, err := store.NewWithQueryLogger(targetPath, h.queryLogger)
	if err != nil {
		h.databaseUnavailable.Store(true)
		return fmt.Errorf("opening embedded database: %w", err)
	}
	h.db.Store(database)

	return nil
}

func (h *Handlers) writeEmbeddedCatalogToCache() (string, error) {
	cacheDir := ""
	if h.cfg != nil {
		cacheDir = strings.TrimSpace(h.cfg.Paths.CacheDir)
	}
	if cacheDir == "" {
		cacheRoot := os.TempDir()
		if xdgCache := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdgCache != "" {
			cacheRoot = xdgCache
		} else if home, err := os.UserHomeDir(); err == nil {
			cacheRoot = filepath.Join(home, ".cache")
		}
		cacheDir = filepath.Join(cacheRoot, config.ProjectOrg, config.ProjectName)
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return "", fmt.Errorf("creating cache directory: %w", err)
	}
	if err := os.Chmod(cacheDir, 0o700); err != nil {
		return "", fmt.Errorf("protecting cache directory: %w", err)
	}
	targetPath := filepath.Join(cacheDir, "manpages.db")
	if err := os.WriteFile(targetPath, data.ManPagesDB, 0o600); err != nil {
		return "", fmt.Errorf("writing embedded database: %w", err)
	}
	if err := os.Chmod(targetPath, 0o600); err != nil {
		return "", fmt.Errorf("protecting embedded database cache: %w", err)
	}
	return targetPath, nil
}

// Close closes the database connection.
func (h *Handlers) Close() error {
	if database := h.Database(); database != nil {
		return database.Close()
	}
	return nil
}

// Database exposes the initialized read-only query store to API adapters.
func (h *Handlers) Database() *store.DB {
	if h == nil {
		return nil
	}
	return h.db.Load()
}

func (h *Handlers) DatabaseUnavailable() bool {
	return h != nil && h.databaseUnavailable.Load()
}

// SetDatabaseUnavailable keeps request traffic in maintenance until the
// server has rebound all database-dependent services after recovery.
func (h *Handlers) SetDatabaseUnavailable(unavailable bool) {
	if h != nil {
		h.databaseUnavailable.Store(unavailable)
	}
}

// Response helpers

func (h *Handlers) jsonResponse(w http.ResponseWriter, data interface{}, status int, language ...string) {
	if status >= http.StatusBadRequest {
		switch data.(type) {
		case model.HealthResponse, *model.HealthResponse:
		default:
			lang := "en"
			if len(language) > 0 {
				lang = language[0]
			}
			data = canonicalAPIError(data, status, lang)
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(data)
}

func (h *Handlers) apiError(w http.ResponseWriter, r *http.Request, status int, code string, details ...map[string]any) {
	key := apiErrorMessageKey(code)
	response := model.APIErrorResponse{
		Error:   code,
		Message: i18n.Translate(h.LanguageForRequest(r), key),
	}
	if len(details) > 0 {
		response.Details = details[0]
	}
	h.jsonResponse(w, response, status, h.LanguageForRequest(r))
}

func apiErrorMessageKey(code string) string {
	switch code {
	case "BAD_REQUEST":
		return "errors.bad_request"
	case "PAYLOAD_TOO_LARGE", "CONTENT_TOO_LARGE":
		return "errors.payload_too_large"
	case "VALIDATION_FAILED":
		return "errors.validation_failed"
	case "UNAUTHORIZED":
		return "errors.unauthorized"
	case "TOKEN_EXPIRED":
		return "errors.token_expired"
	case "TOKEN_INVALID":
		return "errors.token_invalid"
	case "FORBIDDEN":
		return "errors.forbidden"
	case "ACCOUNT_LOCKED":
		return "errors.account_locked"
	case "CSRF_FAILED":
		return "errors.csrf_failed"
	case "NOT_FOUND":
		return "errors.not_found"
	case "METHOD_NOT_ALLOWED":
		return "errors.method_not_allowed"
	case "UNSUPPORTED_MEDIA_TYPE":
		return "errors.unsupported_media_type"
	case "CONFLICT":
		return "errors.conflict"
	case "RATE_LIMITED":
		return "errors.rate_limited"
	case "SERVICE_UNAVAILABLE", "MAINTENANCE", "CAPTCHA_UNAVAILABLE":
		return "errors.service_unavailable"
	default:
		return "errors.server_error"
	}
}

func canonicalAPIError(data interface{}, status int, language string) model.APIErrorResponse {
	response := model.APIErrorResponse{OK: false, Error: apiErrorCode(status)}
	switch value := data.(type) {
	case model.APIErrorResponse:
		response = value
	case *model.APIErrorResponse:
		if value != nil {
			response = *value
		}
	case map[string]interface{}:
		if code, ok := value["error"].(string); ok && code != "" {
			if isCanonicalErrorCode(code) {
				response.Error = code
			} else {
				response.Message = code
			}
		}
		if message, ok := value["message"].(string); ok && message != "" {
			response.Message = message
		}
		switch details := value["details"].(type) {
		case map[string]any:
			response.Details = details
		case map[string]string:
			response.Details = make(map[string]any, len(details))
			for key, detail := range details {
				response.Details[key] = detail
			}
		}
	case map[string]string:
		if code := value["error"]; code != "" {
			if isCanonicalErrorCode(code) {
				response.Error = code
			} else {
				response.Message = code
			}
		}
		if message := value["message"]; message != "" {
			response.Message = message
		}
	}
	response.OK = false
	if !isCanonicalErrorCode(response.Error) {
		response.Error = apiErrorCode(status)
	}
	if response.Message == "" {
		response.Message = i18n.Translate(language, apiErrorMessageKey(response.Error))
	}
	return response
}

func isCanonicalErrorCode(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if char != '_' && (char < 'A' || char > 'Z') && (char < '0' || char > '9') {
			return false
		}
	}
	return true
}

func apiErrorCode(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "BAD_REQUEST"
	case http.StatusUnauthorized:
		return "UNAUTHORIZED"
	case http.StatusForbidden:
		return "FORBIDDEN"
	case http.StatusNotFound:
		return "NOT_FOUND"
	case http.StatusMethodNotAllowed:
		return "METHOD_NOT_ALLOWED"
	case http.StatusRequestEntityTooLarge:
		return "CONTENT_TOO_LARGE"
	case http.StatusUnsupportedMediaType:
		return "UNSUPPORTED_MEDIA_TYPE"
	case http.StatusConflict:
		return "CONFLICT"
	case http.StatusGone:
		return "GONE"
	case http.StatusUnprocessableEntity:
		return "VALIDATION_FAILED"
	case http.StatusTooManyRequests:
		return "RATE_LIMITED"
	case http.StatusBadGateway:
		return "BAD_GATEWAY"
	case http.StatusServiceUnavailable:
		return "SERVICE_UNAVAILABLE"
	default:
		if status >= 500 {
			return "INTERNAL_ERROR"
		}
		return "BAD_REQUEST"
	}
}

func (h *Handlers) textResponse(w http.ResponseWriter, text string, status int) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintln(w, text)
}

func setAttachmentDisposition(w http.ResponseWriter, filename string) {
	if disposition := mime.FormatMediaType("attachment", map[string]string{"filename": filename}); disposition != "" {
		w.Header().Set("Content-Disposition", disposition)
	}
}

func (h *Handlers) writeCacheable(w http.ResponseWriter, r *http.Request, contentType string, body []byte) {
	digest := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	lastModified := h.startTime.UTC().Truncate(time.Second)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("ETag", etag)
	w.Header().Set("Last-Modified", lastModified.Format(http.TimeFormat))
	if ifNoneMatch(r, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	} else if since, err := http.ParseTime(r.Header.Get("If-Modified-Since")); err == nil && !lastModified.After(since) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

func ifNoneMatch(r *http.Request, etag string) bool {
	for _, candidate := range strings.Split(r.Header.Get("If-None-Match"), ",") {
		value := strings.TrimSpace(candidate)
		if value == etag || value == "*" {
			return true
		}
	}
	return false
}

func (h *Handlers) renderTemplate(w http.ResponseWriter, r *http.Request, name string, data interface{}, status int) {
	if h.pageSEOWithStatus(r, "", status).NoIndex {
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	} else {
		w.Header().Set("X-Robots-Tag", "index, follow")
	}
	switch data.(type) {
	case template.ContactData, template.SecurityReportStatusData:
		w.Header().Set("Cache-Control", "no-store")
	}
	theme, lang := h.currentPreferences(r)
	if requested := r.URL.Query().Get("lang"); requested != "" {
		if r.Method != http.MethodHead {
			if _, supported := h.canonicalLanguage(requested); supported && h.preferenceConsentAllowed(r) {
				http.SetCookie(w, preferenceCookie(r, "lang", lang))
			}
		}
	}
	stamp := h.assetStamp()
	csrf := r.Header.Get("X-CSRF-Token")
	consentNotice := r.URL.Query().Get("consent_required") == "1"
	switch value := data.(type) {
	case template.HomeData:
		value.Theme = theme
		value.Lang = lang
		value.CSRFToken = csrf
		value.CanonicalURL = h.canonicalURL(r)
		value.AssetStamp, value.Version = stamp, h.version
		value.ConsentNotice = consentNotice
		value.SEO = h.pageSEOWithStatus(r, value.Title, status)
		data = value
	case template.ManPageData:
		value.Theme = theme
		value.Lang = lang
		value.CSRFToken = csrf
		value.CanonicalURL = h.canonicalURL(r)
		value.AssetStamp, value.Version = stamp, h.version
		value.ConsentNotice = consentNotice
		value.SEO = h.pageSEOWithStatus(r, value.Title, status)
		data = value
	case template.SearchData:
		value.Theme = theme
		value.Lang = lang
		value.CSRFToken = csrf
		value.CanonicalURL = h.canonicalURL(r)
		value.AssetStamp, value.Version = stamp, h.version
		value.ConsentNotice = consentNotice
		value.SEO = h.pageSEOWithStatus(r, value.Title, status)
		data = value
	case template.BrowseData:
		value.Theme = theme
		value.Lang = lang
		value.CSRFToken = csrf
		value.CanonicalURL = h.canonicalURL(r)
		value.AssetStamp, value.Version = stamp, h.version
		value.ConsentNotice = consentNotice
		value.SEO = h.pageSEOWithStatus(r, value.Title, status)
		data = value
	case template.CompareData:
		value.Theme = theme
		value.Lang = lang
		value.CSRFToken = csrf
		value.CanonicalURL = h.canonicalURL(r)
		value.AssetStamp, value.Version = stamp, h.version
		value.ConsentNotice = consentNotice
		value.SEO = h.pageSEOWithStatus(r, value.Title, status)
		data = value
	case template.ErrorData:
		value.Theme = theme
		value.Lang = lang
		value.CSRFToken = csrf
		value.CanonicalURL = h.canonicalURL(r)
		value.AssetStamp, value.Version = stamp, h.version
		value.ConsentNotice = consentNotice
		value.SEO = h.pageSEOWithStatus(r, value.Title, status)
		data = value
	case template.WhatisData:
		value.Theme = theme
		value.Lang = lang
		value.CSRFToken = csrf
		value.CanonicalURL = h.canonicalURL(r)
		value.AssetStamp, value.Version = stamp, h.version
		value.ConsentNotice = consentNotice
		value.SEO = h.pageSEOWithStatus(r, value.Title, status)
		data = value
	case template.AproposData:
		value.Theme = theme
		value.Lang = lang
		value.CSRFToken = csrf
		value.CanonicalURL = h.canonicalURL(r)
		value.AssetStamp, value.Version = stamp, h.version
		value.ConsentNotice = consentNotice
		value.SEO = h.pageSEOWithStatus(r, value.Title, status)
		data = value
	case template.ServerPageData:
		value.Theme = theme
		value.Lang = lang
		value.CSRFToken = csrf
		value.CanonicalURL = h.canonicalURL(r)
		value.AssetStamp, value.Version = stamp, h.version
		value.ConsentNotice = consentNotice
		value.SEO = h.pageSEOWithStatus(r, value.Title, status)
		data = value
	case template.PreferencesData:
		value.Theme = theme
		value.Lang = lang
		value.CSRFToken = csrf
		value.CanonicalURL = h.canonicalURL(r)
		value.AssetStamp, value.Version = stamp, h.version
		value.ConsentNotice = consentNotice
		value.SEO = h.pageSEOWithStatus(r, value.Title, status)
		data = value
	case template.BookmarkData:
		value.Theme = theme
		value.Lang = lang
		value.CSRFToken = csrf
		value.CanonicalURL = h.canonicalURL(r)
		value.AssetStamp, value.Version = stamp, h.version
		value.ConsentNotice = consentNotice
		value.SEO = h.pageSEOWithStatus(r, value.Title, status)
		data = value
	case template.ContactData:
		value.Theme = theme
		value.Lang = lang
		value.CSRFToken = csrf
		value.CanonicalURL = h.canonicalURL(r)
		value.AssetStamp, value.Version = stamp, h.version
		value.ConsentNotice = consentNotice
		value.SEO = h.pageSEOWithStatus(r, value.Title, status)
		data = value
	case template.SecurityReportStatusData:
		value.Theme = theme
		value.Lang = lang
		value.CSRFToken = csrf
		value.CanonicalURL = h.canonicalURL(r)
		value.AssetStamp, value.Version = stamp, h.version
		value.ConsentNotice = consentNotice
		value.SEO = h.pageSEOWithStatus(r, value.Title, status)
		data = value
	case template.SecurityThanksData:
		value.Theme = theme
		value.Lang = lang
		value.CSRFToken = csrf
		value.CanonicalURL = h.canonicalURL(r)
		value.AssetStamp, value.Version = stamp, h.version
		value.ConsentNotice = consentNotice
		value.SEO = h.pageSEOWithStatus(r, value.Title, status)
		data = value
	case template.PreferencesSyncData:
		value.Theme = theme
		value.Lang = lang
		value.CSRFToken = csrf
		value.CanonicalURL = h.canonicalURL(r)
		value.AssetStamp, value.Version = stamp, h.version
		value.ConsentNotice = consentNotice
		value.SEO = h.pageSEOWithStatus(r, value.Title, status)
		data = value
	case template.OwnerTokensData:
		value.Theme = theme
		value.Lang = lang
		value.CSRFToken = csrf
		value.CanonicalURL = h.canonicalURL(r)
		value.AssetStamp, value.Version = stamp, h.version
		value.ConsentNotice = consentNotice
		value.SEO = h.pageSEOWithStatus(r, value.Title, status)
		data = value
	case template.HealthData:
		value.Theme = theme
		value.Lang = lang
		value.CSRFToken = csrf
		value.CanonicalURL = h.canonicalURL(r)
		value.AssetStamp, value.Version = stamp, h.version
		value.ConsentNotice = consentNotice
		value.SEO = h.pageSEOWithStatus(r, value.Title, status)
		data = value
	}
	var body bytes.Buffer
	renderStarted := time.Now()
	if err := h.tmpl.RenderWithBaseURL(&body, name, data, requestBaseURLPrefix(r, h.ConfigSnapshot())); err != nil {
		commonrequestinfo.RecordRenderDuration(r.Context(), time.Since(renderStarted))
		http.Error(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.page_render_failed"), http.StatusInternalServerError)
		return
	}
	commonrequestinfo.RecordRenderDuration(r.Context(), time.Since(renderStarted))
	offlineVariant := ""
	if status == http.StatusOK && offlineCacheEligible(r) {
		offlineVariant = offlineVariantKey(theme, lang, r)
		w.Header().Set("X-Offline-Cache", "public")
		w.Header().Set("X-Offline-Variant", offlineVariant)
		marker := `<meta name="offline-variant" content="` + htmltemplate.HTMLEscapeString(offlineVariant) + `">`
		bodyBytes := bytes.Replace(body.Bytes(), []byte("</head>"), []byte(marker+"</head>"), 1)
		body.Reset()
		body.Write(bodyBytes)
	}
	h.versionPurge(w, r, status)
	digest := sha256.Sum256(body.Bytes())
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("ETag", etag)
	w.Header().Add("Vary", "Cookie, Accept-Language")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body.Bytes())
}

func offlineCacheEligible(r *http.Request) bool {
	if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
		return false
	}
	for _, cookie := range r.Cookies() {
		switch cookie.Name {
		case "csrf_token", "theme", "lang", "cookie_consent", "ccpa_opt_out", config.ProjectName + "_build":
		default:
			return false
		}
	}
	path := r.URL.Path
	if path == "/" || path == "/search" || path == "/apropos" {
		return false
	}
	if strings.HasPrefix(path, "/man/") {
		return false
	}
	return template.IsPublicIndexablePath(path, nil)
}

func offlineVariantKey(theme, lang string, r *http.Request) string {
	preferences, analytics := currentConsent(r)
	consent := "p0a0"
	if preferences {
		consent = "p1a0"
		if analytics {
			consent = "p1a1"
		}
	}
	return theme + "." + lang + "." + consent
}

func (h *Handlers) pageSEO(r *http.Request, title string) template.SEOData {
	return h.pageSEOWithStatus(r, title, 200)
}

func (h *Handlers) pageSEOWithStatus(r *http.Request, title string, status int) template.SEOData {
	path := r.URL.Path
	cfg := h.ConfigSnapshot()
	public := template.IsPublicIndexablePath(path, cfg)
	noindex := !public || status >= http.StatusBadRequest
	branding, seo := cfg.Server.Branding, cfg.Server.SEO
	if strings.HasPrefix(strings.ToLower(branding.Logo), "https://") || strings.HasPrefix(branding.Logo, "data:") {
		branding.Logo = "/branding/logo"
	}
	if strings.HasPrefix(strings.ToLower(branding.Favicon), "https://") || strings.HasPrefix(branding.Favicon, "data:") {
		branding.Favicon = "/branding/favicon"
	}
	if seo.OGImage != "" {
		seo.OGImage = h.BuildURL(r, "/branding/og")
	}
	_, language := h.currentPreferences(r)
	data := template.NewSEOData(title, path, branding, seo, h.canonicalURL(r), noindex, language, cfg.Server.I18N.DefaultLanguage, cfg.Server.I18N.AvailableLanguages)
	data.APIVersion = strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(cfg.Server.APIVersion, "/")), "v")
	if data.APIVersion == "" {
		data.APIVersion = "1"
	}
	data.RepositoryURL = fmt.Sprintf("https://github.com/%s/%s", config.ProjectOrg, config.ProjectName)
	data.DocsURL = data.RepositoryURL + "/tree/main/docs"
	toast := effectiveToastConfig(cfg.Server.Notifications.WebUI)
	data.ToastPosition = toast.Position
	data.ToastDuration = toast.Duration
	data.ToastWarningDuration = toast.WarningDuration
	data.RuntimeCSS = true
	if parsed, err := time.Parse(time.RFC3339, h.buildDate); err == nil {
		data.LastUpdated = i18n.FormatTime(r, parsed, language)
	} else {
		data.LastUpdated = h.buildDate
	}
	if cfg.Server.Tor != nil && cfg.Server.Tor.Expose {
		tor := torInfoFor(true)
		if tor.Enabled && tor.Running && onionAddressPattern.MatchString(tor.Hostname) {
			data.OnionAddress = tor.Hostname
		}
	}
	if cfg.Server.I2P != nil && cfg.Server.I2P.Expose {
		i2p := h.i2pInfo()
		if i2p.Enabled && i2p.Running && i2pAddressPattern.MatchString(i2p.Hostname) {
			data.I2PAddress = i2p.Hostname
		}
	}
	consent := cfg.Server.Privacy.Consent
	if !consent.ShowUntilAcknowledged {
		consent.ShowUntilAcknowledged = true
	}
	if consent.Message == "" {
		consent.Message = i18n.Translate(language, "consent.message")
	}
	if consent.MessageIfSold == "" {
		consent.MessageIfSold = i18n.Translate(language, "consent.message_if_sold")
	}
	if consent.Policy.URL == "" {
		consent.Policy.URL = "/server/privacy"
	}
	if consent.Policy.Text == "" {
		consent.Policy.Text = i18n.Translate(language, "consent.policy_text")
	}
	if consent.Buttons.Decline == "" {
		consent.Buttons.Decline = i18n.Translate(language, "consent.decline")
	}
	if consent.Buttons.Accept == "" {
		consent.Buttons.Accept = i18n.Translate(language, "consent.accept")
	}
	if consent.PreferencesText == "" {
		consent.PreferencesText = i18n.Translate(language, "consent.manage")
	}
	if cfg.Sources == nil && !consent.ShowPreferences {
		consent.ShowPreferences = true
	}
	_, consentPresent := readConsent(r)
	dataSold := cfg.Server.Privacy.Data.Sold
	data.ConsentBanner = consent.ShowUntilAcknowledged && !consentPresent && public && path != "/server/preferences"
	data.ConsentMessage = consent.Message
	if dataSold && consent.MessageIfSold != "" {
		data.ConsentMessage = consent.MessageIfSold
	}
	data.ConsentPolicyURL = consent.Policy.URL
	data.ConsentPolicyText = consent.Policy.Text
	data.ConsentDecline = consent.Buttons.Decline
	data.ConsentAccept = consent.Buttons.Accept
	data.ConsentManage = consent.PreferencesText
	data.ConsentShowManage = consent.ShowPreferences
	data.ConsentCSRFToken = r.Header.Get("X-CSRF-Token")
	consentState, _ := readConsent(r)
	cookies := cfg.Server.Privacy.Cookies
	data.ConsentEssentialDescription = i18n.Translate(language, "privacy.cookies.essential")
	data.ConsentPreferencesOffered = cookies.PreferencesEnabled
	data.ConsentPreferences = consentState.Preferences
	data.ConsentPreferencesDescription = i18n.Translate(language, "privacy.cookies.preferences")
	data.ConsentAnalyticsOffered = cookies.AnalyticsEnabled
	data.ConsentAnalytics = consentState.Analytics
	data.ConsentAnalyticsDescription = cfg.Server.Privacy.GetAnalyticsDescription(language)
	data.DataSold = dataSold
	data.Announcements = activeAnnouncementBanners(r, cfg)
	data.Request = template.WithOperatorPageContext(r, cfg, language, h.version)
	if strings.HasPrefix(data.LogoURL, "/branding/") {
		base := data.LogoURL
		data.LogoURL = base + "?width=200&v=" + h.assetStamp()
		data.LogoSrcSet = base + "?width=50&v=" + h.assetStamp() + " 50w, " + base + "?width=200&v=" + h.assetStamp() + " 200w"
	}
	if strings.HasPrefix(data.FaviconURL, "/branding/") || strings.HasPrefix(data.FaviconURL, "/static/") {
		data.FaviconURL += "?size=32&v=" + h.assetStamp()
	}
	if strings.HasPrefix(data.OGImage, h.BuildURL(r, "/branding/og")) {
		data.OGImage += "?v=" + h.assetStamp()
	}
	return data
}

// PageSEO resolves the shared server-rendered metadata for a route.
func (h *Handlers) PageSEO(r *http.Request, title string) template.SEOData {
	return h.pageSEO(r, title)
}

func (h *Handlers) assetStamp() string {
	stamp := h.version
	if h.commitID != "" {
		stamp += "-" + h.commitID
	}
	stamp += "-" + h.apiVersion()
	if revision := h.assetRevision.Load(); revision != nil && *revision != "" {
		stamp += "-" + *revision
	}
	toast := effectiveToastConfig(h.ConfigSnapshot().Server.Notifications.WebUI)
	if toast.Position != "top-right" || toast.Duration != 3 || toast.WarningDuration != 5 {
		stamp += fmt.Sprintf("-toast-%s-%d-%d", toast.Position, toast.Duration, toast.WarningDuration)
	}
	if accent := h.ConfigSnapshot().Web.UI.Accent; accent != "" {
		stamp += "-accent-" + strings.TrimPrefix(strings.ToLower(accent), "#")
	}
	return stamp
}

// AssetStamp returns the public build and asset stamp for response headers.
func (h *Handlers) AssetStamp() string { return h.assetStamp() }

func effectiveToastConfig(cfg config.ToastWebUIConfig) config.ToastWebUIConfig {
	if cfg.Position == "" {
		return config.ToastWebUIConfig{Position: "top-right", Duration: 3, WarningDuration: 5}
	}
	return cfg
}

func (h *Handlers) setBuildResourceHeaders(w http.ResponseWriter, contentType string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", `"`+h.assetStamp()+`"`)
}

func (h *Handlers) writeBuildResource(w http.ResponseWriter, r *http.Request, contentType string, body []byte) {
	h.setBuildResourceHeaders(w, contentType)
	if ifNoneMatch(r, `"`+h.assetStamp()+`"`) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

func (h *Handlers) renderError(w http.ResponseWriter, r *http.Request, code int, _ string) {
	key := "errors.server_error"
	switch code {
	case http.StatusBadRequest:
		key = "errors.bad_request"
	case http.StatusUnauthorized:
		key = "errors.unauthorized"
	case http.StatusForbidden:
		key = "errors.forbidden"
	case http.StatusNotFound:
		key = "errors.not_found"
	case http.StatusMethodNotAllowed:
		key = "errors.method_not_allowed"
	case http.StatusUnsupportedMediaType:
		key = "errors.unsupported_media_type"
	case http.StatusConflict:
		key = "errors.conflict"
	case http.StatusTooManyRequests:
		key = "errors.rate_limited"
	case http.StatusServiceUnavailable:
		key = "errors.service_unavailable"
	}
	data := template.ErrorData{
		Code:    code,
		Message: i18n.Translate(h.LanguageForRequest(r), key),
	}
	h.renderTemplate(w, r, "error.html", data, code)
}

func (h *Handlers) handleRemoteDatabaseError(w http.ResponseWriter, r *http.Request, err error) bool {
	if !errors.Is(err, store.ErrRemoteUnavailable) {
		return false
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		h.apiError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE")
		return true
	}
	h.renderError(w, r, http.StatusServiceUnavailable, i18n.Translate(h.LanguageForRequest(r), "errors.service_unavailable"))
	return true
}

// Health endpoints

func (h *Handlers) databaseMaintenanceInfo(reason, language string) *model.MaintenanceInfo {
	messageKey := "health.maintenance.database_connection"
	switch reason {
	case "database_connection":
		messageKey = "health.maintenance.database_connection"
	case "database_write":
		messageKey = "health.maintenance.database_write"
	}
	message := i18n.Translate(language, messageKey)
	attempts, last, next, exhausted := h.Database().SelfHealingState()
	since := h.Database().SchemaDegradedSince()
	if since.IsZero() {
		since = time.Now().UTC()
	}
	var lastAttempt, nextAttempt *string
	if !last.IsZero() {
		value := last.UTC().Format(time.RFC3339)
		lastAttempt = &value
	}
	if !next.IsZero() && !exhausted {
		value := next.UTC().Format(time.RFC3339)
		nextAttempt = &value
	}
	if exhausted {
		message += " " + i18n.Translate(language, "health.maintenance.retry_exhausted")
	}
	return &model.MaintenanceInfo{
		Reason: reason, Message: message, Since: since.UTC().Format(time.RFC3339),
		SelfHealing: model.SelfHealingInfo{
			Enabled: !exhausted, Exhausted: exhausted, Attempts: attempts, LastAttempt: lastAttempt, NextAttempt: nextAttempt,
		},
	}
}

// buildHealthResponse builds the health response per PART 13.
func (h *Handlers) buildHealthResponse(language ...string) model.HealthResponse {
	lang := "en"
	if len(language) > 0 {
		lang = language[0]
	}
	cacheStatus := "ok"
	if h.cacheStatus != nil {
		cacheStatus = h.cacheStatus()
	}
	cacheFallback := h.cacheFallback != nil && h.cacheFallback()
	if cacheFallback {
		cacheStatus = "ok"
	}
	// Get stats from database
	var stats model.Stats
	var statsErr error
	if h.Database() != nil {
		stats, statsErr = h.Database().GetStats()
	}

	// Check components
	dbStatus := "ok"
	databaseFallback := false
	var databaseFeature *model.DatabaseFeatureInfo
	var maintenance *model.MaintenanceInfo
	if h.Database() == nil {
		dbStatus = "error"
		if h.DatabaseUnavailable() {
			selfHealing := model.SelfHealingInfo{Enabled: true}
			if h.databaseSelfHealing != nil {
				selfHealing = h.databaseSelfHealing()
			}
			message := i18n.Translate(lang, "health.maintenance.database_url_unavailable")
			if selfHealing.Exhausted {
				message += " " + i18n.Translate(lang, "health.maintenance.retry_exhausted")
			}
			maintenance = &model.MaintenanceInfo{
				Reason: "database_connection", Message: message,
				Since:       h.startTime.UTC().Format(time.RFC3339),
				SelfHealing: selfHealing,
			}
		}
	} else {
		database := h.Database()
		if database.HasRemotePrimary() {
			databaseFallback = database.RemoteOffline() && database.HasUsableCache()
			databaseFeature = &model.DatabaseFeatureInfo{Fallback: databaseFallback}
		}
		reason := h.Database().MaintenanceReason()
		if databaseFallback {
			dbStatus = "degraded"
		} else if statsErr != nil || reason != "" {
			dbStatus = "error"
		}
		if !databaseFallback {
			switch reason {
			case "database_connection":
				maintenance = h.databaseMaintenanceInfo(reason, lang)
			case "database_write":
				maintenance = h.databaseMaintenanceInfo(reason, lang)
			}
		}
	}
	if h.maintenanceHealth != nil {
		if filesystemMaintenance := h.maintenanceHealth(lang); filesystemMaintenance != nil {
			maintenance = filesystemMaintenance
		}
	}

	// Calculate overall status
	status := "healthy"
	if maintenance != nil {
		status = "maintenance"
	} else if dbStatus != "ok" {
		status = "degraded"
	}
	if cacheStatus != "ok" {
		status = "degraded"
	}
	torStatus := torCheckStatus()
	if torStatus == "degraded" {
		status = "degraded"
	}
	i2pInfo := h.i2pInfo()
	i2pStatus := i2pCheckStatus(i2pInfo)
	if i2pStatus == "degraded" {
		status = "degraded"
	}
	cfg := h.ConfigSnapshot()
	project := model.ProjectInfo{
		Name:        config.ProjectName,
		Tagline:     i18n.Translate(lang, "footer.tagline"),
		Description: i18n.Translate(lang, "homepage.description"),
	}
	if cfg != nil {
		if value := strings.TrimSpace(cfg.Server.Branding.Title); value != "" {
			project.Name = value
		}
		if value := strings.TrimSpace(cfg.Server.Branding.Tagline.Resolve("tagline", lang, cfg.Server.I18N.DefaultLanguage, cfg.Server.I18N.AvailableLanguages)); value != "" {
			project.Tagline = value
		}
		if value := strings.TrimSpace(cfg.Server.Branding.Description.Resolve("description", lang, cfg.Server.I18N.DefaultLanguage, cfg.Server.I18N.AvailableLanguages)); value != "" {
			project.Description = value
		}
	}
	torExposed := cfg != nil && cfg.Server.Tor != nil && cfg.Server.Tor.Expose
	i2pExposed := cfg != nil && cfg.Server.I2P != nil && cfg.Server.I2P.Expose
	if !i2pExposed || !i2pInfo.Running {
		i2pInfo.Hostname = ""
	}
	geoIPChecks := map[string]string{
		"geoip_asn": "degraded", "geoip_country": "degraded",
		"geoip_city_ipv4": "degraded", "geoip_city_ipv6": "degraded",
	}
	if h.geoIPHealthBackend != nil {
		for key, value := range h.geoIPHealthBackend.HealthStatus() {
			if value == "ok" || value == "degraded" || value == "error" {
				geoIPChecks[key] = value
			}
		}
	}
	for _, check := range geoIPChecks {
		if check != "ok" {
			status = "degraded"
			break
		}
	}
	blocklistChecks := map[string]string{}
	if h.blocklistHealthBackend != nil {
		for key, value := range h.blocklistHealthBackend.HealthStatus() {
			if strings.HasPrefix(key, "blocklist_") && (value == "ok" || value == "degraded" || value == "error") {
				blocklistChecks[key] = value
				if value != "ok" {
					status = "degraded"
				}
			}
		}
	}
	if h.datasetHealthBackend != nil {
		critical := map[string]bool{}
		if backend, ok := h.datasetHealthBackend.(criticalHealthBackend); ok {
			critical = backend.CriticalHealthChecks()
		}
		for key, value := range h.datasetHealthBackend.HealthStatus() {
			if value == "ok" || value == "degraded" || value == "error" {
				blocklistChecks[key] = value
				if value == "error" && critical[key] {
					status = "unhealthy"
				} else if value != "ok" && status != "unhealthy" {
					status = "degraded"
				}
			}
		}
	}
	if cfg != nil && cfg.ConfigurationDegraded {
		status = "degraded"
	}
	if databaseFallback {
		status = "degraded"
	}
	if maintenance != nil {
		status = "maintenance"
	}

	return model.HealthResponse{
		Project:     project,
		Status:      status,
		Maintenance: maintenance,
		Version:     h.version,
		GoVersion:   runtime.Version(),
		Build: model.BuildInfo{
			Commit: h.commitID,
			Date:   h.buildDate,
		},
		Uptime: formatUptime(h.startTime),
		Mode: func() string {
			if cfg == nil {
				return "production"
			}
			return cfg.Server.Mode
		}(),
		Timestamp: time.Now().UTC(),
		Cluster: model.ClusterInfo{
			Enabled: false,
		},
		Features: model.FeaturesInfo{
			Tor:      torInfoFor(torExposed),
			I2P:      i2pInfo,
			GeoIP:    "active",
			Cache:    model.CacheFeatureInfo{Fallback: cacheFallback},
			Database: databaseFeature,
		},
		Checks: model.ChecksInfo{
			Database: dbStatus,
			Cache:    cacheStatus,
			Disk: func() string {
				if maintenance != nil && strings.HasPrefix(maintenance.Reason, "filesystem_") {
					return "error"
				}
				return "ok"
			}(),
			Scheduler:     "ok",
			Tor:           torStatus,
			I2P:           i2pStatus,
			GeoIPASN:      geoIPChecks["geoip_asn"],
			GeoIPCountry:  geoIPChecks["geoip_country"],
			GeoIPCityIPv4: geoIPChecks["geoip_city_ipv4"],
			GeoIPCityIPv6: geoIPChecks["geoip_city_ipv6"],
			Additional:    blocklistChecks,
		},
		Stats: model.HealthStats{
			RequestsTotal: 0,
			Requests24h:   0,
			ActiveConns:   0,
			ManPagesTotal: stats.TotalPages,
			PlatformCount: stats.TotalPlatforms,
			SectionCount:  stats.TotalSections,
		},
		AppData: model.AppDataInfo{
			ManPages:   stats.TotalPages,
			Platforms:  stats.TotalPlatforms,
			Sections:   stats.TotalSections,
			SearchHits: 0,
		},
	}
}

// formatUptime returns a human-readable uptime string.
func formatUptime(start time.Time) string {
	d := time.Since(start)

	days := int(d.Hours() / 24)
	hours := int(d.Hours()) % 24
	minutes := int(d.Minutes()) % 60

	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, minutes)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, minutes)
	}
	return fmt.Sprintf("%dm", minutes)
}

// HealthStatus returns the current public health state for internal event data.
func (h *Handlers) HealthStatus() string {
	if h == nil {
		return "unhealthy"
	}
	return h.buildHealthResponse().Status
}

// Healthz handles the web health check endpoint.
func (h *Handlers) Healthz(w http.ResponseWriter, r *http.Request) {
	// Content negotiation per PART 14
	if httputil.RequestAcceptsMediaType(r, "application/json") {
		h.APIHealthz(w, r)
		return
	}

	if httputil.RequestAcceptsMediaType(r, "text/plain") {
		lang := h.LanguageForRequest(r)
		health := h.buildHealthResponse(lang)
		h.textResponse(w, formatFrontendHealthText(r, health, lang), healthHTTPStatus(health.Status))
		return
	}

	// HTML response
	lang := h.LanguageForRequest(r)
	health := h.buildHealthResponse(lang)
	data := template.HealthData{
		Lang:                       lang,
		Title:                      i18n.Translate(lang, "health.page_title") + " - " + health.Project.Name,
		TimestampText:              i18n.FormatTime(r, health.Timestamp, lang),
		UptimeText:                 i18n.FormatUptime(health.Uptime, lang),
		MaintenanceSinceText:       "",
		MaintenanceNextAttemptText: "",
		Health:                     health,
	}
	if health.Maintenance != nil {
		data.MaintenanceSinceText = formatHealthTimestamp(r, health.Maintenance.Since, lang)
		if next := health.Maintenance.SelfHealing.NextAttempt; next != nil {
			data.MaintenanceNextAttemptText = formatHealthTimestamp(r, *next, lang)
		}
	}
	h.renderTemplate(w, r, "healthz.html", data, healthHTTPStatus(health.Status))
}

func formatHealthTimestamp(r *http.Request, value, lang string) string {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return value
	}
	return i18n.FormatTime(r, parsed, lang)
}

func formatFrontendHealthText(r *http.Request, health model.HealthResponse, lang string) string {
	status := localizedHealthStatus(lang, health.Status)
	checked := i18n.FormatTime(r, health.Timestamp, lang)
	buildDate := health.Build.Date
	if parsed, err := time.Parse(time.RFC3339, buildDate); err == nil {
		buildDate = i18n.FormatTime(r, parsed, lang)
	}
	lines := []string{
		health.Project.Name + " - " + health.Project.Tagline,
		"",
		i18n.Translate(lang, "health.status.label") + ":    " + status,
		i18n.Translate(lang, "health.text.version") + ":   " + health.Version,
		i18n.Translate(lang, "health.text.build") + ":     " + health.Build.Commit + " (" + buildDate + ")",
		i18n.Translate(lang, "health.text.runtime") + ":        " + health.GoVersion,
		i18n.Translate(lang, "health.text.uptime") + ":    " + i18n.FormatUptime(health.Uptime, lang),
		i18n.Translate(lang, "health.text.mode") + ":      " + localizedHealthMode(lang, health.Mode),
		i18n.Translate(lang, "health.text.checked") + ":   " + checked,
	}
	if health.Maintenance != nil {
		lines = append(lines,
			"",
			i18n.Translate(lang, "health.maintenance.title"),
			i18n.Translate(lang, "health.maintenance.reason")+": "+health.Maintenance.Reason,
			i18n.Translate(lang, "health.maintenance.since")+": "+formatHealthTimestamp(r, health.Maintenance.Since, lang),
			i18n.Translate(lang, "health.maintenance.recovery")+": "+health.Maintenance.Message,
		)
		if health.Maintenance.SelfHealing.NextAttempt != nil {
			lines = append(lines, i18n.Translate(lang, "health.maintenance.next_attempt")+": "+formatHealthTimestamp(r, *health.Maintenance.SelfHealing.NextAttempt, lang))
		}
	}
	if health.PendingRestart {
		lines = append(lines, "", i18n.Translate(lang, "health.text.restart_required"))
		lines = append(lines, health.RestartReason...)
	}
	lines = append(lines, "", i18n.Translate(lang, "health.text.features"))
	tor := localizedOverlayStatus(lang, health.Features.Tor.Status)
	if health.Features.Tor.Hostname != "" {
		tor += " - " + health.Features.Tor.Hostname
	}
	lines = append(lines, "  Tor:     "+tor, "  I2P:     "+localizedOverlayStatus(lang, health.Features.I2P.Status))
	lines = append(lines, "", i18n.Translate(lang, "health.text.checks"))
	for _, check := range []struct{ name, value string }{
		{"database", health.Checks.Database}, {"cache", health.Checks.Cache},
		{"disk", health.Checks.Disk}, {"scheduler", health.Checks.Scheduler},
		{"tor", health.Checks.Tor}, {"i2p", health.Checks.I2P},
		{"geoip_asn", health.Checks.GeoIPASN}, {"geoip_country", health.Checks.GeoIPCountry},
		{"geoip_city_ipv4", health.Checks.GeoIPCityIPv4}, {"geoip_city_ipv6", health.Checks.GeoIPCityIPv6},
	} {
		if check.value != "" {
			lines = append(lines, "  "+i18n.Translate(lang, "health.check."+check.name)+": "+localizedHealthStatus(lang, check.value))
		}
	}
	for name, value := range health.Checks.Additional {
		lines = append(lines, "  "+i18n.HealthCheckLabel(lang, name)+": "+localizedHealthStatus(lang, value))
	}
	lines = append(lines, "", i18n.Translate(lang, "health.text.statistics"),
		"  "+i18n.Translate(lang, "health.text.manual_pages")+": "+i18n.FormatInteger(health.Stats.ManPagesTotal, lang),
		"  "+i18n.Translate(lang, "health.text.platforms")+":    "+i18n.FormatInteger(health.Stats.PlatformCount, lang),
		"  "+i18n.Translate(lang, "health.text.sections")+":     "+i18n.FormatInteger(health.Stats.SectionCount, lang),
	)
	return strings.Join(lines, "\n")
}

func localizedHealthStatus(lang, status string) string {
	switch status {
	case "ok":
		return i18n.Translate(lang, "health.status.ok")
	case "degraded":
		return i18n.Translate(lang, "health.status.degraded")
	case "error":
		return i18n.Translate(lang, "health.status.error")
	case "healthy":
		return i18n.Translate(lang, "health.text.healthy")
	case "unhealthy":
		return i18n.Translate(lang, "health.text.unhealthy")
	case "maintenance":
		return i18n.Translate(lang, "health.maintenance.title")
	default:
		return strings.ReplaceAll(status, "_", " ")
	}
}

func localizedHealthMode(lang, mode string) string {
	switch strings.ToLower(mode) {
	case "production":
		return i18n.Translate(lang, "health.text.production")
	case "development":
		return i18n.Translate(lang, "health.text.development")
	default:
		return mode
	}
}

func localizedOverlayStatus(lang, status string) string {
	switch status {
	case "disabled", "starting", "healthy", "unavailable":
		return i18n.Translate(lang, "health.overlay."+status)
	case "ok", "degraded", "error":
		return localizedHealthStatus(lang, status)
	default:
		return status
	}
}

// APIHealthz handles the API health check endpoint.
func (h *Handlers) APIHealthz(w http.ResponseWriter, r *http.Request) {
	health := h.buildHealthResponse(h.LanguageForRequest(r))
	h.jsonResponse(w, health, healthHTTPStatus(health.Status))
}

func healthHTTPStatus(status string) int {
	if status == "maintenance" || status == "unhealthy" || status == "shutting_down" {
		return http.StatusServiceUnavailable
	}
	return http.StatusOK
}

// Homepage

// Home handles the homepage.
func (h *Handlers) Home(w http.ResponseWriter, r *http.Request) {
	_, language := h.currentPreferences(r)
	homepage, homepageErr := homepageData(language)
	if homepageErr != nil {
		h.apiError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR")
		return
	}
	if wantsResponseFormat(r, "json") {
		h.jsonResponse(w, model.APIHomepageResponse{OK: true, Data: homepage}, http.StatusOK)
		return
	}
	if wantsResponseFormat(r, "text") {
		h.textResponse(w, fmt.Sprintf("%s\n%s", homepage.Title, homepage.Description), http.StatusOK)
		return
	}

	data := template.HomeData{
		Title:    fmt.Sprintf("%s - %s", homepage.Title, homepage.Description),
		Homepage: homepage,
		Tagline:  homepage.Description,
	}

	h.renderTemplate(w, r, "home.html", data, http.StatusOK)
}

// NotFound renders the shared server-side error page for unknown routes.
func (h *Handlers) NotFound(w http.ResponseWriter, r *http.Request) {
	message := i18n.Translate(h.LanguageForRequest(r), "errors.not_found")
	if r != nil && r.URL != nil && strings.Contains(r.URL.Path, "/server/reports/") {
		writeBrowserReportError(w, http.StatusNotFound, "NOT_FOUND", message)
		return
	}
	if wantsResponseFormat(r, "json") {
		h.jsonResponse(w, model.APIErrorResponse{Error: "NOT_FOUND", Message: message}, http.StatusNotFound, h.LanguageForRequest(r))
		return
	}
	if wantsResponseFormat(r, "text") {
		h.textResponse(w, message, http.StatusNotFound)
		return
	}
	h.renderError(w, r, http.StatusNotFound, message)
}

func wantsResponseFormat(r *http.Request, format string) bool {
	if strings.EqualFold(r.URL.Query().Get("format"), format) {
		return true
	}
	if format == "json" {
		return httputil.RequestAcceptsMediaType(r, "application/json")
	}
	return format == "text" && httputil.RequestAcceptsMediaType(r, "text/plain")
}

// ServerPage renders public informational pages and returns their paired API representation when requested.
func (h *Handlers) ServerPage(w http.ResponseWriter, r *http.Request) {
	pagePath := strings.TrimPrefix(r.URL.Path, "/server/")
	_, language := h.currentPreferences(r)
	data, ok := template.ServerPageContentForRequest(r, pagePath, h.version, strings.TrimSuffix(h.BuildURL(r, "/"), "/"), h.BuildURL(r, h.apiPath("")), language, h.ConfigSnapshot())
	if !ok {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(language, "errors.not_found"))
		return
	}
	if pagePath == "help" {
		h.appendOverlayAccessSections(&data)
	}
	if pagePath == "privacy" {
		data.ConsentPreferences, data.ConsentAnalytics = currentConsent(r)
		data.PreferencesOffered = cookieCategoryOffered(h, true)
		data.AnalyticsOffered = cookieCategoryOffered(h, false)
	}
	if pagePath == "about" && h.Database() != nil {
		notices, err := h.Database().GetSourceNotices()
		if err != nil {
			h.renderError(w, r, http.StatusInternalServerError, i18n.Translate(language, "errors.server_error"))
			return
		}
		if err := populateSourceLicenseTexts(notices); err != nil {
			h.renderError(w, r, http.StatusInternalServerError, i18n.Translate(language, "errors.server_error"))
			return
		}
		data.SourceNotices = notices
	}
	data.Lang = language
	h.populateMCPHelp(&data)
	data.CCPAOptedOut = h.ccpaOptedOut(r)
	if wantsResponseFormat(r, "json") {
		h.jsonResponse(w, map[string]interface{}{"ok": true, "data": serverPageAPIData(data, pagePath, language)}, http.StatusOK)
		return
	}
	if wantsResponseFormat(r, "text") {
		h.textResponse(w, serverPageText(data, language), http.StatusOK)
		return
	}
	h.renderTemplate(w, r, "server_page.html", data, http.StatusOK)
}

// ServerRoot redirects the frontend namespace root to its public about page.
func (h *Handlers) ServerRoot(w http.ResponseWriter, r *http.Request) {
	h.redirect(w, r, "/server/about", http.StatusMovedPermanently)
}

// APIServerPage returns the same public information page data as its browser route.
func (h *Handlers) APIServerPage(w http.ResponseWriter, r *http.Request) {
	pagePath := strings.TrimPrefix(r.URL.Path, h.apiPath("server/"))
	_, language := h.currentPreferences(r)
	data, ok := template.ServerPageContentForRequest(r, pagePath, h.version, strings.TrimSuffix(h.BuildURL(r, "/"), "/"), h.BuildURL(r, h.apiPath("")), language, h.ConfigSnapshot())
	if !ok {
		h.apiError(w, r, http.StatusNotFound, "NOT_FOUND")
		return
	}
	if pagePath == "help" {
		h.appendOverlayAccessSections(&data)
	}
	if pagePath == "about" && h.Database() != nil {
		notices, err := h.Database().GetSourceNotices()
		if err != nil {
			h.apiError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR")
			return
		}
		if err := populateSourceLicenseTexts(notices); err != nil {
			h.apiError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR")
			return
		}
		data.SourceNotices = notices
	}
	data.Lang = language
	h.populateMCPHelp(&data)
	data.CCPAOptedOut = h.ccpaOptedOut(r)
	if wantsResponseFormat(r, "text") {
		h.textResponse(w, serverPageText(data, language), http.StatusOK)
		return
	}
	h.jsonResponse(w, map[string]interface{}{"ok": true, "data": serverPageAPIData(data, pagePath, language)}, http.StatusOK)
}

func populateSourceLicenseTexts(notices []model.SourceNotice) error {
	for index := range notices {
		text, ok := data.LicenseText(notices[index].License)
		if !ok {
			return fmt.Errorf("missing bundled license text for %q", notices[index].License)
		}
		notices[index].LicenseText = text
	}
	return nil
}

func (h *Handlers) populateMCPHelp(data *template.ServerPageData) {
	if h == nil || data == nil || data.MCPHelp == nil {
		return
	}
	data.MCPHelp.Tools = make([]template.MCPHelpTool, 0, len(h.mcpHelpTools))
	for _, tool := range h.mcpHelpTools {
		localized := swagger.LocalizeMCPTool(data.Lang, tool)
		data.MCPHelp.Tools = append(data.MCPHelp.Tools, template.MCPHelpTool{Name: localized.Name, Description: localized.Description})
	}
	data.MCPHelp.OperatorToolsAvailable = h.mcpOperatorTools
}

func (h *Handlers) apiVersion() string {
	if h != nil && h.ConfigSnapshot() != nil && strings.TrimSpace(h.ConfigSnapshot().Server.APIVersion) != "" {
		return strings.TrimPrefix(strings.TrimSpace(h.ConfigSnapshot().Server.APIVersion), "/")
	}
	return "v1"
}

func (h *Handlers) apiPath(path string) string {
	base := "/api/" + h.apiVersion()
	if path == "" {
		return base
	}
	return base + "/" + strings.TrimLeft(path, "/")
}

func serverPageAPIData(data template.ServerPageData, pagePath, language string) map[string]interface{} {
	if pagePath == "help/mcp" && data.MCPHelp != nil {
		return map[string]interface{}{
			"enabled": data.MCPHelp.Enabled,
			"url":     data.MCPHelp.URL,
			"aliases": data.MCPHelp.Aliases,
			"auth":    map[string]string{"scheme": "Bearer"},
			"tools":   data.MCPHelp.Tools,
			"project": data.MCPHelp.Project,
		}
	}
	if pagePath == "privacy" {
		privacy := data.Privacy
		if privacy.Data.Sharing == nil {
			privacy.Data.Sharing = []config.PrivacySharingConfig{}
		}
		if privacy.ThirdParty.Services == nil {
			privacy.ThirdParty.Services = []config.PrivacyServiceConfig{}
		}
		consentMessage := i18n.Translate(language, "pages.privacy.api_consent_default")
		dataUsage := i18n.Translate(language, "pages.privacy.usage_body")
		if privacy.Data.Sold {
			consentMessage = i18n.Translate(language, "pages.privacy.sold_yes")
		}
		return map[string]interface{}{
			"summary":     map[string]bool{"data_stored_on_server": privacy.Data.StoredOnServer, "data_sold": privacy.Data.Sold, "user_control": true},
			"cookies":     privacy.Cookies,
			"data":        privacy.Data,
			"tracking":    map[string]interface{}{"enabled": false, "type": "", "type_name": ""},
			"retention":   privacy.Retention,
			"third_party": privacy.ThirdParty,
			"ccpa":        map[string]interface{}{"applicable": privacy.Data.Sold, "opt_out_url": "/server/privacy#ccpa-opt-out", "user_opted_out": data.CCPAOptedOut},
			"content":     map[string]string{"consent_message": consentMessage, "data_usage": dataUsage},
		}
	}
	content, format := data.ContentMarkdown, data.ContentFormat
	if data.OperatorContent != "" && (pagePath == "about" || pagePath == "help" || pagePath == "terms") {
		content = data.OperatorContent
		format = data.ContentFormat
	}
	if format == "txt" {
		format = "text"
	}
	result := map[string]interface{}{
		"title":    data.Title,
		"heading":  data.Heading,
		"intro":    data.Intro,
		"sections": data.Sections,
		"content":  content,
		"format":   format,
		"version":  data.Version,
	}
	if pagePath == "about" {
		result["source_notices"] = data.SourceNotices
	}
	if pagePath == "help" {
		result["pages"] = data.HubPages
	}
	if pagePath == "security/policy" {
		if data.PolicyCustom {
			result["policy"] = content
			return result
		}
		var sections []string
		for _, section := range data.Sections {
			sections = append(sections, section.Heading+": "+section.Body)
		}
		result["policy"] = "Coordinated disclosure: " + data.Intro + "\n\n" + strings.Join(sections, "\n\n")
	}
	return result
}

func serverPageText(data template.ServerPageData, language string) string {
	var body strings.Builder
	body.WriteString(data.Heading + "\n\n" + data.Intro)
	for _, section := range data.Sections {
		body.WriteString("\n\n" + section.Heading + "\n" + section.Body)
		for _, link := range section.Links {
			body.WriteString("\n" + link.Label + ": " + link.URL)
		}
	}
	if len(data.SourceNotices) > 0 {
		body.WriteString("\n\n" + i18n.Translate(language, "server_ui.third_party_notices"))
		for _, notice := range data.SourceNotices {
			body.WriteString("\n" + notice.ID + ": " + notice.Publisher + ", " + i18n.Translate(language, "server_ui.version_label") + " " + notice.Version + ", " + i18n.Translate(language, "server_ui.revision_label") + " " + notice.Revision + ", " + i18n.Translate(language, "server_ui.license_label") + " " + notice.License + " (" + notice.LicenseBasis + "), " + i18n.Translate(language, "server_ui.retrieved_label") + " " + notice.RetrievedAt + "; " + i18n.Translate(language, "server_ui.changes") + ": " + notice.Modifications + " — " + notice.URL + "\n" + i18n.Translate(language, "server_ui.license_text") + ":\n" + notice.LicenseText)
		}
	}
	return body.String()
}

// APISecurityPolicy returns the public disclosure page through its paired API route.
func (h *Handlers) APISecurityPolicy(w http.ResponseWriter, r *http.Request) {
	h.APIServerPage(w, r)
}

// Preferences renders and updates guest preferences without server-side storage.
func (h *Handlers) Preferences(w http.ResponseWriter, r *http.Request) {
	h.servePreferences(w, r)
}

// Man page handlers

// ManPage handles /man/{name}
func (h *Handlers) ManPage(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	h.serveManPage(w, r, "", "", name, "page")
}

// ManPageWithFormat handles /man/{name}.{ext}
func (h *Handlers) ManPageWithFormat(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	ext := chi.URLParam(r, "ext")
	h.serveManPage(w, r, "", "", name, ext)
}

// ManPageSection handles /man/{section}/{name}
func (h *Handlers) ManPageSection(w http.ResponseWriter, r *http.Request) {
	section := chi.URLParam(r, "section")
	name := chi.URLParam(r, "name")
	h.serveManPage(w, r, "", section, name, "page")
}

// ManPageSectionWithFormat handles /man/{section}/{name}.{ext}
func (h *Handlers) ManPageSectionWithFormat(w http.ResponseWriter, r *http.Request) {
	section := chi.URLParam(r, "section")
	name := chi.URLParam(r, "name")
	ext := chi.URLParam(r, "ext")
	h.serveManPage(w, r, "", section, name, ext)
}

// ManPageOSSection handles /man/{os}/{section}/{name}
func (h *Handlers) ManPageOSSection(w http.ResponseWriter, r *http.Request) {
	osParam := chi.URLParam(r, "os")
	section := chi.URLParam(r, "section")
	name := chi.URLParam(r, "name")
	h.serveManPage(w, r, osParam, section, name, "page")
}

// ManPageOSSectionWithFormat handles /man/{os}/{section}/{name}.{ext}
func (h *Handlers) ManPageOSSectionWithFormat(w http.ResponseWriter, r *http.Request) {
	osParam := chi.URLParam(r, "os")
	section := chi.URLParam(r, "section")
	name := chi.URLParam(r, "name")
	ext := chi.URLParam(r, "ext")
	h.serveManPage(w, r, osParam, section, name, ext)
}

func (h *Handlers) serveManPage(w http.ResponseWriter, r *http.Request, platform, section, name, format string) {
	if h.Database() == nil {
		h.renderError(w, r, http.StatusServiceUnavailable, i18n.Translate(h.LanguageForRequest(r), "errors.service_unavailable"))
		return
	}

	var page *model.ManPage
	var err error

	if platform != "" && section != "" {
		page, err = h.Database().GetManPage(platform, section, name)
	} else if section != "" {
		page, err = h.Database().GetManPageByName(name, section, "")
	} else {
		page, err = h.Database().GetManPageByName(name, "", "")
	}

	if err != nil {
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
		h.appLogger().Error("man-page lookup failed", "error", err)
		h.renderError(w, r, http.StatusInternalServerError, i18n.Translate(h.LanguageForRequest(r), "errors.server_error"))
		return
	}
	if page == nil {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	if geoIPContentDenied(r, page.GeoIPContentID()) {
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}

	switch format {
	case "txt", "text":
		setAttachmentDisposition(w, page.Name+"."+page.Section+".txt")
		content := page.ContentText
		if strings.HasPrefix(page.SourceLicense, "Linux-man-pages-copyleft") {
			content = manpage.SourceHeader(page.SourceRaw) + "\n" + content
		}
		h.textResponse(w, content, http.StatusOK)
	case "md", "markdown":
		setAttachmentDisposition(w, page.Name+"."+page.Section+".md")
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if strings.HasPrefix(page.SourceLicense, "Linux-man-pages-copyleft") {
			_, _ = fmt.Fprintln(w, manpage.SourceHeader(page.SourceRaw))
		}
		_, _ = fmt.Fprintln(w, page.ContentMarkdown)
	case "raw", "src", "source":
		setAttachmentDisposition(w, page.Name+"."+page.Section+".raw")
		h.textResponse(w, page.ContentRaw, http.StatusOK)
	case "json":
		setAttachmentDisposition(w, page.Name+"."+page.Section+".json")
		h.jsonResponse(w, page, http.StatusOK)
	case "pdf":
		h.servePageExport(w, r, page, "pdf")
	case "epub":
		h.servePageExport(w, r, page, "epub")
	case "mobi":
		h.servePageExport(w, r, page, "mobi")
	case "html":
		h.servePageExport(w, r, page, "html")
	case "shtml", "standalone":
		h.servePagePrint(w, r, page)
	case "page":
		// HTML view
		otherPlatforms, _ := h.Database().GetOtherPlatforms(name, section, platform)
		visiblePlatforms := otherPlatforms[:0]
		for _, otherPlatform := range otherPlatforms {
			otherPage, lookupErr := h.Database().GetManPage(otherPlatform, section, name)
			if lookupErr == nil && otherPage != nil && !geoIPContentDenied(r, otherPage.GeoIPContentID()) {
				visiblePlatforms = append(visiblePlatforms, otherPlatform)
			}
		}
		otherPlatforms = visiblePlatforms

		tldr, _ := h.Database().GetTLDRForLanguage(page.Name, page.Section, h.LanguageForRequest(r))
		if tldr != nil && geoIPContentDenied(r, tldr.ContentID) {
			tldr = nil
		}
		exportLanguage := page.Language
		if exportLanguage == "" {
			exportLanguage = "en"
		}
		data := template.ManPageData{
			Title:               fmt.Sprintf("%s(%s) - casman", page.Name, page.Section),
			Name:                page.Name,
			Section:             page.Section,
			Platform:            page.Platform,
			Version:             page.Version,
			SourceID:            page.SourceID,
			SourceNoticeID:      page.SourceNoticeID,
			SourcePublisher:     page.SourcePublisher,
			SourceURL:           page.SourceURL,
			SourceVersion:       page.SourceVersion,
			SourceRevision:      page.SourceRevision,
			SourceLicense:       page.SourceLicense,
			SourceLicenseURL:    page.SourceLicenseURL,
			SourceLicenseBasis:  page.SourceLicenseBasis,
			SourceRetrievedAt:   page.SourceRetrievedAt,
			SourceModifications: page.SourceModifications,
			SourceHeader:        manpage.SourceHeader(page.SourceRaw),
			PageTitle:           page.Title,
			Synopsis:            page.Synopsis,
			ContentHTML:         htmltemplate.HTML(page.ContentHTML),
			OtherPlatforms:      otherPlatforms,
			SeeAlso:             page.SeeAlso,
			Bookmarked:          false,
			TLDR:                tldr,
			TOC:                 manPageTOC(page.ContentHTML, page.Synopsis != "", h.LanguageForRequest(r)),
			ExportLanguages:     h.exportLanguages(),
			ExportLanguage:      exportLanguage,
		}
		h.renderTemplate(w, r, "manpage.html", data, http.StatusOK)
	default:
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
	}
}

func manPageTOC(content string, includeSynopsis bool, language string) []template.TOCItem {
	items := make([]template.TOCItem, 0)
	if includeSynopsis {
		items = append(items, template.TOCItem{ID: "sec-synopsis", Title: i18n.Translate(language, "server_ui.synopsis")})
	}
	tokenizer := xhtml.NewTokenizer(strings.NewReader(content))
	sectionID := ""
	readingHeading := false
	var title strings.Builder
	for {
		tokenType := tokenizer.Next()
		switch tokenType {
		case xhtml.ErrorToken:
			return items
		case xhtml.StartTagToken, xhtml.SelfClosingTagToken:
			tag, hasAttributes := tokenizer.TagName()
			switch string(tag) {
			case "section":
				for hasAttributes {
					key, value, more := tokenizer.TagAttr()
					if string(key) == "id" {
						sectionID = string(value)
					}
					hasAttributes = more
				}
			case "h2":
				if sectionID != "" {
					readingHeading = true
					title.Reset()
				}
			}
		case xhtml.TextToken:
			if readingHeading {
				title.Write(tokenizer.Text())
			}
		case xhtml.EndTagToken:
			tag, _ := tokenizer.TagName()
			switch string(tag) {
			case "h2":
				if readingHeading {
					if heading := strings.TrimSpace(title.String()); heading != "" {
						items = append(items, template.TOCItem{ID: sectionID, Title: heading})
					}
					readingHeading = false
				}
			case "section":
				sectionID = ""
			}
		}
	}
}

// Search handlers

// Search handles /search
func (h *Handlers) Search(w http.ResponseWriter, r *http.Request) {
	rawQuery := r.URL.Query().Get("q")
	urlSection := r.URL.Query().Get("section")
	urlPlatform := r.URL.Query().Get("platform")
	pageStr := r.URL.Query().Get("page")

	page := 1
	if pageStr != "" {
		if p, err := strconv.Atoi(pageStr); err == nil && p > 0 {
			page = p
		}
	}

	parsed := ParseSearchQuery(rawQuery).MergeURLParams(urlSection, urlPlatform)
	query, section, platform := parsed.Query, parsed.Section, parsed.Platform

	var results []model.SearchResult
	var total int
	var err error

	if h.Database() != nil && query != "" {
		results, total, err = visibleSearch(r, h.Database(), query, section, platform, page, 20)
		if err != nil {
			if h.handleRemoteDatabaseError(w, r, err) {
				return
			}
			results = nil
			total = 0
		}
	}
	results = filterSearchResults(r, results)

	data := template.SearchData{
		Title:       i18n.Translate(h.LanguageForRequest(r), "catalog.search.title"),
		Query:       rawQuery,
		Section:     section,
		Platform:    platform,
		Results:     results,
		Total:       total,
		Page:        page,
		HasPrevious: page > 1,
		HasMore:     total > page*20,
		Sections:    model.LocalizeSections(h.LanguageForRequest(r), model.Sections),
		Platforms:   model.LocalizePlatforms(h.LanguageForRequest(r), model.Platforms),
	}
	if total > 0 {
		pageCount := (total + 19) / 20
		queryValues := r.URL.Query()
		queryValues.Del("page")
		data.PageLinks = searchPageLinks(queryValues, page, pageCount)
		data.PreviousURL = searchPageURL(queryValues, page-1)
		data.NextURL = searchPageURL(queryValues, page+1)
	}

	h.renderTemplate(w, r, "search.html", data, http.StatusOK)
}

// Browse handlers

// Browse handles /browse
func (h *Handlers) Browse(w http.ResponseWriter, r *http.Request) {
	h.serveBrowse(w, r, "", "")
}

// BrowseSection handles /browse/{section}
func (h *Handlers) BrowseSection(w http.ResponseWriter, r *http.Request) {
	section := chi.URLParam(r, "section")
	h.serveBrowse(w, r, section, "")
}

// BrowseOS handles /browse/os/{os}
func (h *Handlers) BrowseOS(w http.ResponseWriter, r *http.Request) {
	platform := chi.URLParam(r, "os")
	h.serveBrowse(w, r, "", platform)
}

func (h *Handlers) serveBrowse(w http.ResponseWriter, r *http.Request, section, platform string) {
	pageStr := r.URL.Query().Get("page")
	page := 1
	if pageStr != "" {
		if p, err := strconv.Atoi(pageStr); err == nil && p > 0 {
			page = p
		}
	}

	var pages []model.ManPageSummary
	var total int
	var err error

	if h.Database() != nil {
		pages, total, err = visibleBrowse(r, h.Database(), section, platform, page, 50)
		if err != nil {
			if h.handleRemoteDatabaseError(w, r, err) {
				return
			}
			pages = nil
			total = 0
		}
	}
	pages = filterManPageSummaries(r, pages)

	// Get section/platform counts
	sections := model.LocalizeSections(h.LanguageForRequest(r), model.Sections)
	platforms := model.LocalizePlatforms(h.LanguageForRequest(r), model.Platforms)

	if h.Database() != nil {
		_, visibleSections, visiblePlatforms, _, err := visibleCatalogMetadata(r, h.Database())
		if err == nil {
			sections, platforms = visibleSections, visiblePlatforms
		} else if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
	}

	data := template.BrowseData{
		Title:     i18n.Translate(h.LanguageForRequest(r), "catalog.browse.title"),
		Section:   section,
		Platform:  platform,
		Pages:     pages,
		Total:     total,
		Page:      page,
		HasMore:   total > page*50,
		Sections:  sections,
		Platforms: platforms,
	}

	h.renderTemplate(w, r, "browse.html", data, http.StatusOK)
}

// Compare handlers

// Compare handles /compare/{name}
func (h *Handlers) Compare(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	h.serveCompare(w, r, "", name)
}

// CompareSection handles /compare/{section}/{name}
func (h *Handlers) CompareSection(w http.ResponseWriter, r *http.Request) {
	section := chi.URLParam(r, "section")
	name := chi.URLParam(r, "name")
	h.serveCompare(w, r, section, name)
}

func (h *Handlers) serveCompare(w http.ResponseWriter, r *http.Request, section, name string) {
	if h.Database() == nil {
		h.renderError(w, r, http.StatusServiceUnavailable, i18n.Translate(h.LanguageForRequest(r), "errors.service_unavailable"))
		return
	}

	result, err := h.Database().Compare(name, section)
	result = filterCompareResult(r, result)
	if err != nil || result == nil {
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}

	data := template.CompareData{
		Title:   i18n.TranslateFormat(h.LanguageForRequest(r), "frontend.compare_title", map[string]string{"name": name}),
		Name:    name,
		Section: section,
		Result:  result,
	}

	h.renderTemplate(w, r, "compare.html", data, http.StatusOK)
}

// Whatis / Apropos handlers

// Whatis handles /whatis/{name}
func (h *Handlers) Whatis(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")

	if h.Database() == nil {
		h.renderError(w, r, http.StatusServiceUnavailable, i18n.Translate(h.LanguageForRequest(r), "errors.service_unavailable"))
		return
	}

	results, err := h.Database().Whatis(name)
	results = filterManPageSummaries(r, results)
	if err != nil || len(results) == 0 {
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
		h.renderError(w, r, http.StatusNotFound, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"))
		return
	}
	if acceptsHTML(r) {
		h.renderTemplate(w, r, "whatis.html", template.WhatisData{
			Title:   i18n.TranslateFormat(h.LanguageForRequest(r), "frontend.whatis_title", map[string]string{"name": name}),
			Name:    name,
			Results: results,
		}, http.StatusOK)
		return
	}

	var lines []string
	for _, r := range results {
		lines = append(lines, fmt.Sprintf("%s(%s) - %s", r.Name, r.Section, r.Title))
	}

	h.textResponse(w, strings.Join(lines, "\n"), http.StatusOK)
}

// Apropos handles /apropos
func (h *Handlers) Apropos(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query().Get("q")

	if query == "" && acceptsHTML(r) {
		h.renderTemplate(w, r, "apropos.html", template.AproposData{
			Title: i18n.Translate(h.LanguageForRequest(r), "frontend.apropos_title"),
		}, http.StatusOK)
		return
	}
	if h.Database() == nil {
		h.renderError(w, r, http.StatusServiceUnavailable, i18n.Translate(h.LanguageForRequest(r), "errors.service_unavailable"))
		return
	}
	if query == "" {
		h.textResponse(w, i18n.Translate(h.LanguageForRequest(r), "frontend.apropos_query_required"), http.StatusBadRequest)
		return
	}

	results, err := h.Database().Apropos(query)
	results = filterManPageSummaries(r, results)
	if h.handleRemoteDatabaseError(w, r, err) {
		return
	}
	if acceptsHTML(r) {
		if err != nil {
			results = nil
		}
		h.renderTemplate(w, r, "apropos.html", template.AproposData{
			Title:   i18n.TranslateFormat(h.LanguageForRequest(r), "frontend.apropos_results_title", map[string]string{"query": query}),
			Query:   query,
			Results: results,
		}, http.StatusOK)
		return
	}
	if err != nil || len(results) == 0 {
		h.textResponse(w, i18n.TranslateFormat(h.LanguageForRequest(r), "frontend.no_descriptions", map[string]string{"query": query}), http.StatusNotFound)
		return
	}

	var lines []string
	for _, r := range results {
		lines = append(lines, fmt.Sprintf("%s(%s) - %s", r.Name, r.Section, r.Title))
	}

	h.textResponse(w, strings.Join(lines, "\n"), http.StatusOK)
}

func acceptsHTML(r *http.Request) bool {
	return len(r.Header.Values("Accept")) == 0 || httputil.RequestAcceptsMediaType(r, "text/html") || httputil.RequestAcceptsMediaType(r, "*/*")
}

// API handlers

// APIBrowse handles the unfiltered catalog browse API.
func (h *Handlers) APIBrowse(w http.ResponseWriter, r *http.Request) {
	h.serveBrowseAPI(w, r, "", "")
}

// APIBrowseSection handles a section-filtered catalog browse API.
func (h *Handlers) APIBrowseSection(w http.ResponseWriter, r *http.Request) {
	h.serveBrowseAPI(w, r, chi.URLParam(r, "section"), "")
}

// APIBrowseOS handles a platform-filtered catalog browse API.
func (h *Handlers) APIBrowseOS(w http.ResponseWriter, r *http.Request) {
	h.serveBrowseAPI(w, r, "", chi.URLParam(r, "os"))
}

func (h *Handlers) serveBrowseAPI(w http.ResponseWriter, r *http.Request, section, platform string) {
	page := 1
	if parsed, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && parsed > 0 {
		page = parsed
	}

	pages := make([]model.ManPageSummary, 0)
	total := 0
	if h.Database() != nil {
		result, count, err := visibleBrowse(r, h.Database(), section, platform, page, 50)
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
		if err == nil {
			pages = filterManPageSummaries(r, result)
			total = count
		}
	}

	sections := model.LocalizeSections(h.LanguageForRequest(r), model.Sections)
	platforms := model.LocalizePlatforms(h.LanguageForRequest(r), model.Platforms)
	if h.Database() != nil {
		_, visibleSections, visiblePlatforms, _, err := visibleCatalogMetadata(r, h.Database())
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
		if err == nil {
			sections, platforms = visibleSections, visiblePlatforms
		}
	}

	h.jsonResponse(w, model.APIBrowseResponse{
		Section: section, Platform: platform, Pages: pages, Total: total,
		Page: page, Limit: 50, HasMore: total > page*50,
		Sections: sections, Platforms: platforms,
	}, http.StatusOK)
}

// APIStats handles /api/v1/stats
func (h *Handlers) APIStats(w http.ResponseWriter, r *http.Request) {
	var stats model.Stats
	if h.Database() != nil {
		var err error
		stats, _, _, _, err = visibleCatalogMetadata(r, h.Database())
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
	}
	h.jsonResponse(w, stats, http.StatusOK)
}

// APISections handles /api/v1/sections
func (h *Handlers) APISections(w http.ResponseWriter, r *http.Request) {
	sections := model.LocalizeSections(h.LanguageForRequest(r), model.Sections)
	if h.Database() != nil {
		var err error
		_, sections, _, _, err = visibleCatalogMetadata(r, h.Database())
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
	}
	h.jsonResponse(w, sections, http.StatusOK)
}

// APIPlatforms handles /api/v1/platforms
func (h *Handlers) APIPlatforms(w http.ResponseWriter, r *http.Request) {
	platforms := model.LocalizePlatforms(h.LanguageForRequest(r), model.Platforms)
	if h.Database() != nil {
		var err error
		_, _, platforms, _, err = visibleCatalogMetadata(r, h.Database())
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
	}
	h.jsonResponse(w, platforms, http.StatusOK)
}

// APILanguages handles /api/v1/languages
func (h *Handlers) APILanguages(w http.ResponseWriter, r *http.Request) {
	languages := make([]model.LanguageCoverage, 0)
	if h.Database() != nil {
		var err error
		_, _, _, languages, err = visibleCatalogMetadata(r, h.Database())
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
	}
	h.jsonResponse(w, languages, http.StatusOK)
}

// APIPopular handles /api/v1/popular
func (h *Handlers) APIPopular(w http.ResponseWriter, r *http.Request) {
	var popular []model.ManPageSummary
	if h.Database() != nil {
		var err error
		popular, err = visiblePopular(r, h.Database(), 20)
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
	}
	popular = filterManPageSummaries(r, popular)
	h.jsonResponse(w, popular, http.StatusOK)
}

// APIManPage handles /api/v1/man/{name}
func (h *Handlers) APIManPage(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	h.serveAPIManPage(w, r, "", "", name)
}

// APIManPageSection handles /api/v1/man/{section}/{name}
func (h *Handlers) APIManPageSection(w http.ResponseWriter, r *http.Request) {
	section := chi.URLParam(r, "section")
	name := chi.URLParam(r, "name")
	h.serveAPIManPage(w, r, "", section, name)
}

// APIManPageOSSection handles /api/v1/man/{os}/{section}/{name}
func (h *Handlers) APIManPageOSSection(w http.ResponseWriter, r *http.Request) {
	osParam := chi.URLParam(r, "os")
	section := chi.URLParam(r, "section")
	name := chi.URLParam(r, "name")
	h.serveAPIManPage(w, r, osParam, section, name)
}

func (h *Handlers) serveAPIManPage(w http.ResponseWriter, r *http.Request, platform, section, name string) {
	if h.Database() == nil {
		h.apiError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE")
		return
	}

	var page *model.ManPage
	var err error

	if platform != "" && section != "" {
		page, err = h.Database().GetManPage(platform, section, name)
	} else if section != "" {
		page, err = h.Database().GetManPageByName(name, section, "")
	} else {
		page, err = h.Database().GetManPageByName(name, "", "")
	}

	if err != nil {
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
		h.appLogger().Error("API man-page lookup failed", "error", err)
		h.apiError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR")
		return
	}
	if page == nil {
		h.apiError(w, r, http.StatusNotFound, "NOT_FOUND")
		return
	}
	if geoIPContentDenied(r, page.GeoIPContentID()) {
		h.apiError(w, r, http.StatusNotFound, "NOT_FOUND")
		return
	}

	h.jsonResponse(w, page, http.StatusOK)
}

// APISearch handles /api/v1/search
func (h *Handlers) APISearch(w http.ResponseWriter, r *http.Request) {
	rawQuery := r.URL.Query().Get("q")
	urlSection := r.URL.Query().Get("section")
	urlPlatform := r.URL.Query().Get("platform")
	pageStr := r.URL.Query().Get("page")
	limitStr := r.URL.Query().Get("limit")

	page := 1
	if pageStr != "" {
		if p, err := strconv.Atoi(pageStr); err == nil && p > 0 {
			page = p
		}
	}
	limit := 20
	if limitStr != "" {
		parsedLimit, err := strconv.Atoi(limitStr)
		if err != nil || parsedLimit < 1 {
			h.apiError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", map[string]any{"field": "limit", "rule": "positive_integer"})
			return
		}
		limit = parsedLimit
	}

	parsed := ParseSearchQuery(rawQuery).MergeURLParams(urlSection, urlPlatform)

	if h.Database() == nil || parsed.Query == "" {
		h.jsonResponse(w, model.SearchResponse{
			Query:   rawQuery,
			Total:   0,
			Page:    page,
			Limit:   limit,
			Results: []model.SearchResult{},
		}, http.StatusOK)
		return
	}

	results, total, err := visibleSearch(r, h.Database(), parsed.Query, parsed.Section, parsed.Platform, page, limit)
	if err != nil {
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
		results = []model.SearchResult{}
		total = 0
	}
	results = filterSearchResults(r, results)

	h.jsonResponse(w, model.SearchResponse{
		Query:   rawQuery,
		Total:   total,
		Page:    page,
		Limit:   limit,
		Results: results,
	}, http.StatusOK)
}

// APIAutocomplete handles /api/v1/autocomplete
func (h *Handlers) APIAutocomplete(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query().Get("q")

	if h.Database() == nil || len(query) < 2 {
		h.jsonResponse(w, map[string]interface{}{"suggestions": []interface{}{}}, http.StatusOK)
		return
	}

	suggestions, err := visibleAutocomplete(r, h.Database(), query, 10)
	if err != nil {
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
		suggestions = []model.ManPageSummary{}
	}
	suggestions = filterManPageSummaries(r, suggestions)

	h.jsonResponse(w, map[string]interface{}{"suggestions": suggestions}, http.StatusOK)
}

// APISuggest handles /api/v1/suggest
func (h *Handlers) APISuggest(w http.ResponseWriter, r *http.Request) {
	h.APIAutocomplete(w, r)
}

// APICompare handles /api/v1/compare/{name}
func (h *Handlers) APICompare(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	section := r.URL.Query().Get("section")

	if h.Database() == nil {
		h.apiError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE")
		return
	}

	result, err := h.Database().Compare(name, section)
	result = filterCompareResult(r, result)
	if err != nil || result == nil {
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
		h.apiError(w, r, http.StatusNotFound, "NOT_FOUND")
		return
	}

	h.jsonResponse(w, result, http.StatusOK)
}

// APIWhatis handles /api/v1/whatis/{name}
func (h *Handlers) APIWhatis(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")

	if h.Database() == nil {
		h.apiError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE")
		return
	}

	results, err := h.Database().Whatis(name)
	results = filterManPageSummaries(r, results)
	if err != nil || len(results) == 0 {
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
		h.apiError(w, r, http.StatusNotFound, "NOT_FOUND")
		return
	}

	h.jsonResponse(w, results, http.StatusOK)
}

// APIApropos handles /api/v1/apropos
func (h *Handlers) APIApropos(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query().Get("q")

	if h.Database() == nil || query == "" {
		h.jsonResponse(w, map[string]interface{}{
			"query":   query,
			"results": []interface{}{},
		}, http.StatusOK)
		return
	}

	results, err := h.Database().Apropos(query)
	if err != nil {
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
		results = []model.ManPageSummary{}
	}
	results = filterManPageSummaries(r, results)

	h.jsonResponse(w, map[string]interface{}{
		"query":   query,
		"results": results,
	}, http.StatusOK)
}

// APITLDR handles /api/v1/tldr/{name}
func (h *Handlers) APITLDR(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	section := r.URL.Query().Get("section")

	if h.Database() == nil {
		h.apiError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE")
		return
	}

	tldr, err := h.Database().GetTLDRForLanguage(name, section, h.LanguageForRequest(r))
	if err != nil || tldr == nil || geoIPContentDenied(r, tldr.ContentID) {
		if h.handleRemoteDatabaseError(w, r, err) {
			return
		}
		h.apiError(w, r, http.StatusNotFound, "NOT_FOUND")
		return
	}

	h.jsonResponse(w, tldr, http.StatusOK)
}

// Feed handlers

// Feed handles /feed.xml
func (h *Handlers) Feed(w http.ResponseWriter, r *http.Request) {
	h.serveFeed(w, r, "", "")
}

// RSS handles /rss.xml with the same entries as the Atom feed.
func (h *Handlers) RSS(w http.ResponseWriter, r *http.Request) {
	homeURL := h.BuildURL(r, "/")
	language := h.LanguageForRequest(r)
	feedTitle := i18n.Translate(language, "server_ui.feed.title")
	feedDescription := i18n.Translate(language, "server_ui.feed.rss_description")

	var entries []model.FeedEntry
	if h.Database() != nil {
		entries, _ = h.Database().GetRecentPages("", "", 50)
	}

	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
	  <title>` + escapeXML(feedTitle) + `</title>
  <link>` + escapeXML(homeURL) + `</link>
  <description>` + escapeXML(feedDescription) + `</description>
`)
	for _, entry := range entries {
		link := h.BuildURL(r, entry.URL)
		sb.WriteString("  <item>\n")
		sb.WriteString("    <title>" + escapeXML(entry.Name) + "(" + escapeXML(entry.Section) + ") - " + escapeXML(entry.Platform) + "</title>\n")
		sb.WriteString("    <link>" + escapeXML(link) + "</link>\n")
		sb.WriteString("    <guid isPermaLink=\"true\">" + escapeXML(link) + "</guid>\n")
		sb.WriteString("    <pubDate>" + entry.CreatedAt.UTC().Format(time.RFC1123Z) + "</pubDate>\n")
		sb.WriteString("    <description>" + escapeXML(entry.Title) + "</description>\n")
		sb.WriteString("  </item>\n")
	}
	sb.WriteString("</channel></rss>\n")
	w.Header().Add("Vary", "Cookie, Accept-Language")
	h.writeCacheable(w, r, "application/rss+xml; charset=utf-8", []byte(sb.String()))
}

// FeedPlatform handles /feed/{platform}.xml
func (h *Handlers) FeedPlatform(w http.ResponseWriter, r *http.Request) {
	platform := chi.URLParam(r, "platform")
	h.serveFeed(w, r, platform, "")
}

// FeedSection handles /feed/section/{section}.xml
func (h *Handlers) FeedSection(w http.ResponseWriter, r *http.Request) {
	section := chi.URLParam(r, "section")
	h.serveFeed(w, r, "", section)
}

func (h *Handlers) serveFeed(w http.ResponseWriter, r *http.Request, platform, section string) {
	feedURL := h.BuildURL(r, "/feed.xml")
	homeURL := h.BuildURL(r, "/")
	language := h.LanguageForRequest(r)
	feedTitle := i18n.Translate(language, "server_ui.feed.title")
	feedSubtitle := i18n.Translate(language, "server_ui.feed.atom_subtitle")

	var entries []model.FeedEntry
	if h.Database() != nil {
		limit := 50
		if len(requestinfo.GeoIPContentRestrictions(r.Context())) != 0 {
			limit = int(^uint(0) >> 1)
		}
		entries, _ = h.Database().GetRecentPages(platform, section, limit)
		entries = visibleFeedEntries(r, entries, 50)
	}

	// Build feed
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>` + escapeXML(feedTitle) + `</title>
  <subtitle>` + escapeXML(feedSubtitle) + `</subtitle>
  <link href="` + escapeXML(feedURL) + `" rel="self"/>
  <link href="` + escapeXML(homeURL) + `" rel="alternate"/>
  <id>` + escapeXML(homeURL) + `</id>
`)

	feedUpdated := h.startTime.UTC()
	for _, entry := range entries {
		if entry.UpdatedAt.After(feedUpdated) {
			feedUpdated = entry.UpdatedAt
		}
	}
	sb.WriteString("  <updated>" + feedUpdated.Format("2006-01-02T15:04:05Z") + "</updated>\n")

	for _, e := range entries {
		sb.WriteString("  <entry>\n")
		sb.WriteString("    <title>" + escapeXML(e.Name) + "(" + escapeXML(e.Section) + ") - " + escapeXML(e.Platform) + "</title>\n")
		pageURL := h.BuildURL(r, e.URL)
		sb.WriteString("    <link href=\"" + escapeXML(pageURL) + "\"/>\n")
		sb.WriteString("    <id>" + escapeXML(pageURL) + "</id>\n")
		sb.WriteString("    <published>" + e.CreatedAt.Format("2006-01-02T15:04:05Z") + "</published>\n")
		sb.WriteString("    <updated>" + e.UpdatedAt.Format("2006-01-02T15:04:05Z") + "</updated>\n")
		sb.WriteString("    <summary>" + escapeXML(e.Title) + "</summary>\n")
		sb.WriteString("    <category term=\"" + escapeXML(e.Platform) + "\"/>\n")
		sb.WriteString("    <category term=\"section-" + escapeXML(e.Section) + "\"/>\n")
		sb.WriteString("  </entry>\n")
	}

	sb.WriteString("</feed>\n")

	w.Header().Add("Vary", "Cookie, Accept-Language")
	h.writeCacheable(w, r, "application/atom+xml; charset=utf-8", []byte(sb.String()))
}

func escapeXML(value string) string {
	var escaped strings.Builder
	if err := xml.EscapeText(&escaped, []byte(value)); err != nil {
		return ""
	}
	return strings.NewReplacer("\"", "&#34;", "'", "&#39;").Replace(escaped.String())
}

// FeedJSON handles /feed.json
func (h *Handlers) FeedJSON(w http.ResponseWriter, r *http.Request) {
	homeURL := h.BuildURL(r, "/")
	language := h.LanguageForRequest(r)

	var entries []model.FeedEntry
	if h.Database() != nil {
		limit := 50
		if len(requestinfo.GeoIPContentRestrictions(r.Context())) != 0 {
			limit = int(^uint(0) >> 1)
		}
		entries, _ = h.Database().GetRecentPages("", "", limit)
		entries = visibleFeedEntries(r, entries, 50)
	}

	items := make([]map[string]interface{}, 0, len(entries))
	for _, e := range entries {
		pageURL := h.BuildURL(r, e.URL)
		items = append(items, map[string]interface{}{
			"id":             pageURL,
			"url":            pageURL,
			"title":          e.Name + "(" + e.Section + ") - " + e.Title,
			"summary":        e.Summary,
			"date_published": e.CreatedAt.Format(time.RFC3339),
			"date_modified":  e.UpdatedAt.Format(time.RFC3339),
			"tags":           []string{e.Platform, "section-" + e.Section},
		})
	}

	feed := map[string]interface{}{
		"version":       "https://jsonfeed.org/version/1.1",
		"title":         i18n.Translate(language, "server_ui.feed.title"),
		"home_page_url": homeURL,
		"feed_url":      h.BuildURL(r, "/feed.json"),
		"items":         items,
	}
	body, err := json.MarshalIndent(feed, "", "  ")
	if err != nil {
		http.Error(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.feed_unavailable"), http.StatusInternalServerError)
		return
	}
	w.Header().Add("Vary", "Cookie, Accept-Language")
	h.writeCacheable(w, r, "application/feed+json; charset=utf-8", body)
}

// SEO handlers

// Sitemap handles /sitemap.xml
func (h *Handlers) Sitemap(w http.ResponseWriter, r *http.Request) {
	pages := h.sitemapPaths(r)
	if len(pages) > sitemapURLLimit {
		var index strings.Builder
		index.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n<sitemapindex xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n")
		for chunk := 1; chunk <= (len(pages)+sitemapURLLimit-1)/sitemapURLLimit; chunk++ {
			index.WriteString("  <sitemap><loc>" + escapeXML(h.BuildURL(r, fmt.Sprintf("/sitemap-%d.xml", chunk))) + "</loc></sitemap>\n")
		}
		index.WriteString("</sitemapindex>\n")
		h.writeCacheable(w, r, "application/xml; charset=utf-8", []byte(index.String()))
		return
	}
	h.writeSitemapChunk(w, r, pages)
}

const sitemapURLLimit = 50000

// SitemapChunk serves one numbered sitemap file for large catalogs.
func (h *Handlers) SitemapChunk(w http.ResponseWriter, r *http.Request) {
	chunk, err := strconv.Atoi(chi.URLParam(r, "n"))
	pages := h.sitemapPaths(r)
	chunkCount := (len(pages) + sitemapURLLimit - 1) / sitemapURLLimit
	if err != nil || chunk < 1 || chunk > chunkCount {
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		h.textResponse(w, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"), http.StatusNotFound)
		return
	}
	start := (chunk - 1) * sitemapURLLimit
	end := start + sitemapURLLimit
	if end > len(pages) {
		end = len(pages)
	}
	h.writeSitemapChunk(w, r, pages[start:end])
}

type sitemapPage struct {
	Path         string
	LastModified time.Time
	Priority     string
	ChangeFreq   string
}

func (h *Handlers) sitemapPaths(requests ...*http.Request) []sitemapPage {
	var request *http.Request
	if len(requests) != 0 {
		request = requests[0]
	}
	paths := []string{"/", "/server/about", "/server/help", "/server/privacy", "/server/terms", "/server/security", "/server/security/policy", "/server/security/thanks", "/server/dpo", "/server/docs/swagger", "/server/docs/graphql", "/search", "/browse"}
	paths = append(paths, template.RegisteredSitemapPaths(h.ConfigSnapshot())...)
	seen := make(map[string]struct{}, len(paths))
	filtered := make([]sitemapPage, 0, len(paths))
	add := func(page string, lastModified time.Time, resource bool) {
		if !h.robotsAllows(page) {
			return
		}
		if _, ok := seen[page]; ok {
			return
		}
		seen[page] = struct{}{}
		priority, changeFreq := "0.8", "weekly"
		switch page {
		case "/":
			priority, changeFreq = "1.0", "daily"
		case "/server/docs/swagger", "/server/docs/graphql":
			priority = "0.7"
		}
		if resource {
			priority = "0.6"
		}
		filtered = append(filtered, sitemapPage{Path: page, LastModified: lastModified, Priority: priority, ChangeFreq: changeFreq})
	}
	for _, page := range paths {
		add(page, time.Time{}, false)
	}
	for _, section := range model.Sections {
		add("/browse/"+section.ID, time.Time{}, false)
	}
	for _, platform := range model.Platforms {
		add("/browse/os/"+platform.ID, time.Time{}, false)
	}
	if h.Database() != nil {
		pages, err := h.Database().GetAllPageURLs()
		if err == nil {
			for _, page := range pages {
				if geoIPContentDenied(request, page.ContentID) {
					continue
				}
				add(page.URL, page.LastModified, true)
			}
		}
	}
	return filtered
}

func (h *Handlers) writeSitemapChunk(w http.ResponseWriter, r *http.Request, pages []sitemapPage) {
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n")
	for _, page := range pages {
		sb.WriteString("  <url>\n    <loc>" + escapeXML(h.BuildURL(r, page.Path)) + "</loc>\n")
		if !page.LastModified.IsZero() && page.LastModified.Unix() > 0 {
			sb.WriteString("    <lastmod>" + page.LastModified.UTC().Format("2006-01-02") + "</lastmod>\n")
		}
		sb.WriteString("    <changefreq>" + page.ChangeFreq + "</changefreq>\n    <priority>" + page.Priority + "</priority>\n  </url>\n")
	}
	sb.WriteString("</urlset>\n")
	h.writeCacheable(w, r, "application/xml; charset=utf-8", []byte(sb.String()))
}

// SitemapPages handles /sitemap-pages.xml
func (h *Handlers) SitemapPages(w http.ResponseWriter, r *http.Request) {
	pages := h.sitemapPaths(r)
	if len(pages) > sitemapURLLimit {
		pages = pages[:sitemapURLLimit]
	}
	h.writeSitemapChunk(w, r, pages)
}

// SitemapSections handles /sitemap-sections.xml
func (h *Handlers) SitemapSections(w http.ResponseWriter, r *http.Request) {
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
`)

	// Add section browse pages
	for _, s := range model.Sections {
		page := "/browse/" + s.ID
		if !h.robotsAllows(page) {
			continue
		}
		sb.WriteString("  <url>\n")
		sb.WriteString("    <loc>" + escapeXML(h.BuildURL(r, page)) + "</loc>\n")
		sb.WriteString("    <changefreq>weekly</changefreq>\n")
		sb.WriteString("    <priority>0.6</priority>\n")
		sb.WriteString("  </url>\n")
	}

	// Add platform browse pages
	for _, p := range model.Platforms {
		page := "/browse/os/" + p.ID
		if !h.robotsAllows(page) {
			continue
		}
		sb.WriteString("  <url>\n")
		sb.WriteString("    <loc>" + escapeXML(h.BuildURL(r, page)) + "</loc>\n")
		sb.WriteString("    <changefreq>weekly</changefreq>\n")
		sb.WriteString("    <priority>0.6</priority>\n")
		sb.WriteString("  </url>\n")
	}

	sb.WriteString("</urlset>\n")

	h.writeCacheable(w, r, "application/xml; charset=utf-8", []byte(sb.String()))
}

// Robots handles /robots.txt
func (h *Handlers) Robots(w http.ResponseWriter, r *http.Request) {
	allow := h.ConfigSnapshot().Web.Robots.Allow
	if allow == nil {
		allow = []string{"/", "/api"}
	}
	var body strings.Builder
	body.WriteString("User-agent: *\n")
	for _, rule := range allow {
		if validRobotsPath(rule) {
			body.WriteString("Allow: " + rule + "\n")
		}
	}
	for _, rule := range h.ConfigSnapshot().Web.Robots.Deny {
		if validRobotsPath(rule) && rule != "/server/contact" {
			body.WriteString("Disallow: " + rule + "\n")
		}
	}
	body.WriteString("Sitemap: " + h.BuildURL(r, "/sitemap.xml"))
	h.textResponse(w, body.String(), http.StatusOK)
}

func (h *Handlers) robotsAllows(page string) bool {
	if !strings.HasPrefix(page, "/") || strings.HasPrefix(page, "/api/") || page == "/api" || page == "/server/contact" {
		return false
	}
	allow := h.ConfigSnapshot().Web.Robots.Allow
	if allow == nil {
		allow = []string{"/", "/api"}
	}
	allowed := false
	for _, rule := range allow {
		if validRobotsPath(rule) && robotsPathMatches(page, rule) {
			allowed = true
			break
		}
	}
	if !allowed {
		return false
	}
	for _, rule := range h.ConfigSnapshot().Web.Robots.Deny {
		if validRobotsPath(rule) && rule != "/server/contact" && robotsPathMatches(page, rule) {
			return false
		}
	}
	return true
}

func validRobotsPath(rule string) bool {
	return strings.HasPrefix(rule, "/") && !strings.ContainsAny(rule, "?#\r\n")
}

func robotsPathMatches(page, rule string) bool {
	return rule == "/" || page == rule || strings.HasPrefix(page, strings.TrimSuffix(rule, "/")+"/")
}

func (h *Handlers) siteBaseURL(r *http.Request) string {
	if isTorRequest(r) {
		return "http://" + torBackend.TorOnionAddress()
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	trustedProxy := requestUsesTrustedProxy(r)
	domains := h.configuredDomains()
	var host, port string
	if trustedProxy {
		for _, header := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
			if candidate := strings.TrimSpace(strings.Split(r.Header.Get(header), ",")[0]); h.validInputRequestHost(candidate) && domainAllowed(candidate, domains) {
				host, port = splitHostPort(candidate)
				break
			}
		}
		for _, candidate := range []string{r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Url-Scheme")} {
			candidate = strings.ToLower(strings.TrimSpace(strings.Split(candidate, ",")[0]))
			if candidate == "http" || candidate == "https" {
				scheme = candidate
				break
			}
		}
		if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Ssl")), "on") || strings.EqualFold(strings.TrimSpace(r.Header.Get("Front-End-Https")), "on") {
			scheme = "https"
		}
		for _, forwardedPort := range []string{r.Header.Get("X-Forwarded-Port"), r.Header.Get("X-Real-Port")} {
			forwardedPort = strings.TrimSpace(strings.Split(forwardedPort, ",")[0])
			if validURLPort(forwardedPort) {
				port = forwardedPort
				break
			}
		}
	}
	if host == "" {
		candidate := strings.TrimSpace(r.Host)
		if h.validInputRequestHost(candidate) && domainAllowed(candidate, domains) {
			host, port = splitHostPort(candidate)
		}
	}
	if host == "" && len(domains) > 0 {
		host = domains[0]
	}
	if host == "" {
		host = ssl.GetFQDN(config.ProjectName, h.developmentMode())
	}
	if host == "" || !validRequestHost(host) {
		return ""
	}
	if port == "80" || port == "443" || !validURLPort(port) {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return (&url.URL{Scheme: scheme, Host: host}).String()
}

// BaseURL returns the public origin resolved for this request.
func (h *Handlers) BaseURL(r *http.Request) string {
	return h.siteBaseURL(r)
}

// BuildURL resolves a local absolute path against the public origin for this
// request, including the trusted proxy and overlay-network rules.
func (h *Handlers) BuildURL(r *http.Request, path string) string {
	baseURL := h.siteBaseURL(r)
	if baseURL == "" {
		return ""
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return h.siteBaseURL(r)
	}
	target, err := url.Parse(path)
	if err != nil || target.IsAbs() || target.Host != "" {
		return base.String()
	}
	if !strings.HasPrefix(target.Path, "/") {
		target.Path = "/" + target.Path
	}
	prefix := requestBaseURLPrefix(r, h.ConfigSnapshot())
	if prefix != "/" && target.Path != prefix && !strings.HasPrefix(target.Path, prefix+"/") {
		target.Path = prefix + target.Path
		target.RawPath = ""
	}
	return base.ResolveReference(target).String()
}

func (h *Handlers) redirect(w http.ResponseWriter, r *http.Request, target string, status int) {
	http.Redirect(w, r, prefixRequestPath(r, h.ConfigSnapshot(), target), status)
}

func prefixRequestPath(r *http.Request, cfg *config.Config, target string) string {
	parsed, err := url.Parse(target)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(parsed.Path, "//") {
		return target
	}
	prefix := requestBaseURLPrefix(r, cfg)
	if prefix == "/" || parsed.Path == prefix || strings.HasPrefix(parsed.Path, prefix+"/") {
		return target
	}
	parsed.Path = prefix + parsed.Path
	parsed.RawPath = ""
	return parsed.String()
}

func requestBaseURLPrefix(r *http.Request, cfg *config.Config) string {
	if r != nil && requestUsesTrustedProxy(r) {
		for _, header := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
			value := strings.TrimSpace(strings.Split(r.Header.Get(header), ",")[0])
			if prefix, err := config.NormalizeBaseURL(value); err == nil && prefix != "/" {
				return prefix
			}
		}
	}
	if cfg != nil {
		if prefix, err := config.NormalizeBaseURL(cfg.Server.BaseURL); err == nil {
			return prefix
		}
	}
	return "/"
}

func requestUsesTrustedProxy(r *http.Request) bool {
	if r == nil {
		return false
	}
	if requestinfo.HasTrustedProxyDecision(r.Context()) {
		return requestinfo.IsTrustedProxy(r.Context())
	}
	return trustedProxyPeer(requestinfo.OriginalPeer(r.Context()))
}

func (h *Handlers) configuredDomains() []string {
	var domains []string
	for _, domain := range ssl.GetAllDomains(config.ProjectName, h.developmentMode()) {
		if validRequestHost(domain) {
			host, _ := splitHostPort(domain)
			domains = append(domains, strings.ToLower(host))
		}
	}
	return domains
}

func (h *Handlers) developmentMode() bool {
	cfg := h.ConfigSnapshot()
	if cfg == nil {
		cfg = h.cfg
	}
	return cfg != nil && (cfg.Server.Mode == "development" || cfg.Server.Mode == "debug")
}

func (h *Handlers) validInputRequestHost(host string) bool {
	if !validRequestHost(host) {
		return false
	}
	name, _ := splitHostPort(host)
	return ssl.IsValidHost(name, h.developmentMode(), config.ProjectName)
}

func domainAllowed(host string, domains []string) bool {
	if len(domains) == 0 {
		return true
	}
	host, _ = splitHostPort(host)
	host = strings.ToLower(host)
	for _, domain := range domains {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

func splitHostPort(host string) (string, string) {
	parsed, err := url.Parse("//" + host)
	if err != nil {
		return host, ""
	}
	return parsed.Hostname(), parsed.Port()
}

func validURLPort(port string) bool {
	if port == "" {
		return false
	}
	value, err := strconv.Atoi(port)
	return err == nil && value > 0 && value <= 65535
}

func trustedProxyPeer(peer string) bool {
	host := peer
	if parsedHost, _, err := net.SplitHostPort(peer); err == nil {
		host = parsedHost
	}
	host, _, _ = strings.Cut(strings.Trim(host, "[]"), "%")
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		ip = ipv4
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

func (h *Handlers) canonicalURL(r *http.Request) string {
	return h.BuildURL(r, r.URL.EscapedPath())
}

func validRequestHost(host string) bool {
	if host == "" || strings.ContainsAny(host, " /\\?#@") {
		return false
	}
	parsed, err := url.Parse("//" + host)
	if err != nil || parsed.Host != host || parsed.User != nil || parsed.Path != "" {
		return false
	}
	name := parsed.Hostname()
	if net.ParseIP(name) != nil {
		return true
	}
	if name == "" || len(name) > 253 || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if !isDomainLabelCharacter(char) {
				return false
			}
		}
	}
	if port := parsed.Port(); port != "" {
		for _, char := range port {
			if char < '0' || char > '9' {
				return false
			}
		}
	}
	return true
}

func isDomainLabelCharacter(char rune) bool {
	switch {
	case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9', char == '-':
		return true
	default:
		return false
	}
}

// SecurityTxt handles /.well-known/security.txt per RFC 9116.
// Per AI.md: ALL projects MUST serve a valid security.txt file.
func (h *Handlers) SecurityTxt(w http.ResponseWriter, r *http.Request) {
	if h.contact != nil {
		h.SecurityText(w, r)
		return
	}
	baseURL := h.siteBaseURL(r)
	parsed, _ := url.Parse(baseURL)
	expiry := time.Now().AddDate(1, 0, 0).UTC().Format(time.RFC3339)
	contact := "Contact: mailto:security@" + parsed.Hostname()
	if isTorRequest(r) {
		contact = "Contact: " + h.BuildURL(r, "/server/contact")
		if h.ConfigSnapshot().Server.Tor != nil && h.ConfigSnapshot().Server.Tor.ContactEmail != "" {
			contact = "Contact: mailto:" + h.ConfigSnapshot().Server.Tor.ContactEmail
		}
	}
	body := contact + "\nExpires: " + expiry + "\nPolicy: " + h.BuildURL(r, "/server/security") + "\nCanonical: " + h.BuildURL(r, "/.well-known/security.txt")
	if preferredLanguages := securityPreferredLanguages(h, r); preferredLanguages != "" {
		body += "\n" + preferredLanguages
	}
	h.textResponse(w, body, http.StatusOK)
}

// LLMsTxt lists public endpoints for machine-readable discovery.
func (h *Handlers) LLMsTxt(w http.ResponseWriter, r *http.Request) {
	language := h.LanguageForRequest(r)
	name := config.ProjectName
	description := i18n.Translate(language, "homepage.description")
	if cfg := h.ConfigSnapshot(); cfg != nil {
		if value := strings.TrimSpace(cfg.Server.Branding.Title); value != "" {
			name = value
		}
		if value := strings.TrimSpace(cfg.Server.Branding.Description.Resolve("description", language, cfg.Server.I18N.DefaultLanguage, cfg.Server.I18N.AvailableLanguages)); value != "" {
			description = value
		}
	}
	var body strings.Builder
	body.WriteString("# " + safeLLMLine(name) + "\n\n> " + safeLLMLine(description) + "\n\n")
	apiURL := h.BuildURL(r, h.apiPath(""))
	tokenURL := h.BuildURL(r, h.apiPath("server/preferences/tokens/primary"))
	tokensPath := h.BuildURL(r, "/server/preferences/tokens")
	body.WriteString(llmsText(language, "api_intro", map[string]string{
		"base_url":       safeLLMLine(apiURL),
		"authentication": llmsText(language, "authentication", map[string]string{"token_url": safeLLMLine(tokenURL), "tokens_path": safeLLMLine(tokensPath)}),
	}))
	limits := config.RateLimitConfig{
		Read:        config.RateLimitWindow{Requests: 120, Window: 60},
		Write:       config.RateLimitWindow{Requests: 10, Window: 60},
		Health:      config.RateLimitWindow{Requests: 120, Window: 60},
		GlobalBurst: 240,
	}
	if snapshot := h.ConfigSnapshot(); snapshot != nil {
		configured := snapshot.Server.RateLimit
		if configured.Read.Requests > 0 && configured.Read.Window > 0 {
			limits.Read = configured.Read
		}
		if configured.Write.Requests > 0 && configured.Write.Window > 0 {
			limits.Write = configured.Write
		}
		if configured.Health.Requests > 0 && configured.Health.Window > 0 {
			limits.Health = configured.Health
		}
		if configured.GlobalBurst > 0 {
			limits.GlobalBurst = configured.GlobalBurst
		}
	}
	body.WriteString(llmsText(language, "rate_limit", map[string]string{"limit": i18n.FormatInteger(limits.GlobalBurst, language)}))
	body.WriteString(llmsText(language, "detailed_limits", map[string]string{
		"read":          i18n.FormatInteger(limits.Read.Requests, language),
		"read_window":   i18n.FormatInteger(limits.Read.Window, language),
		"write":         i18n.FormatInteger(limits.Write.Requests, language),
		"write_window":  i18n.FormatInteger(limits.Write.Window, language),
		"health":        i18n.FormatInteger(limits.Health.Requests, language),
		"health_window": i18n.FormatInteger(limits.Health.Window, language),
		"burst":         i18n.FormatInteger(limits.GlobalBurst, language),
	}))
	body.WriteString(llmsText(language, "mcp", map[string]string{"url": safeLLMLine(h.BuildURL(r, "/mcp"))}))
	body.WriteString(llmsText(language, "endpoints_heading", nil))
	includeEndpoints := h.ConfigSnapshot() == nil || h.ConfigSnapshot().Web.LLMs.IncludeEndpoints == nil || *h.ConfigSnapshot().Web.LLMs.IncludeEndpoints
	if includeEndpoints {
		body.WriteString(llmsText(language, "health_endpoint", nil))
		includeSchemas := h.ConfigSnapshot() != nil && h.ConfigSnapshot().Web.LLMs.IncludeSchemas
		for _, endpoint := range h.listedEndpoints {
			summary := endpoint.Summary
			if summary == "" {
				summary = "API operation"
			}
			body.WriteString("- " + endpoint.Method + " " + endpoint.Path + " - " + safeLLMLine(summary) + " (" + safeLLMLine(endpoint.Auth) + ")\n")
			if includeSchemas {
				if len(endpoint.RequestDetails) > 0 {
					body.WriteString(llmsText(language, "parameters", map[string]string{"details": safeLLMLine(strings.Join(endpoint.RequestDetails, ", "))}))
				}
				if len(endpoint.ResponseDetails) > 0 {
					body.WriteString(llmsText(language, "responses", map[string]string{"details": safeLLMLine(strings.Join(endpoint.ResponseDetails, "; "))}))
				}
				if endpoint.ResponseModel != "" {
					body.WriteString(llmsText(language, "response_model", map[string]string{"model": safeLLMLine(endpoint.ResponseModel)}))
				}
				if len(endpoint.PrimaryFields) > 0 {
					body.WriteString(llmsText(language, "primary_fields", map[string]string{"fields": safeLLMLine(strings.Join(endpoint.PrimaryFields, ", "))}))
				}
			}
		}
	}
	body.WriteString("\n" + llmsText(language, "capabilities", nil))
	var apiContact, securityContact string
	if h.ConfigSnapshot() != nil {
		apiContact = strings.TrimSpace(h.ConfigSnapshot().Server.Contact.General.Email)
		securityContact = strings.TrimSpace(h.ConfigSnapshot().Server.Contact.Security.Email)
	}
	if apiContact != "" || securityContact != "" {
		body.WriteString(llmsText(language, "contact_heading", nil))
		if apiContact != "" {
			body.WriteString(llmsText(language, "api_issues", map[string]string{"email": safeLLMLine(apiContact)}))
		}
		if securityContact != "" {
			body.WriteString(llmsText(language, "security_contact", map[string]string{"email": safeLLMLine(securityContact)}))
		}
	}
	if h.ConfigSnapshot() != nil {
		for _, section := range h.ConfigSnapshot().Web.LLMs.CustomSections {
			body.WriteString("\n## " + safeLLMLine(section.Title) + "\n" + sanitizeLLMSMarkdown(section.Content) + "\n")
		}
	}
	body.WriteString("\n" + llmsText(language, "documentation", map[string]string{"url": safeLLMLine(h.BuildURL(r, "/server/docs/swagger"))}))
	h.textResponse(w, strings.TrimSuffix(body.String(), "\n"), http.StatusOK)
}

func llmsText(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "server_ui.llms."+key, values)
}

// Manifest handles /manifest.json for PWA support per AI.md PART 16.
func (h *Handlers) Manifest(w http.ResponseWriter, r *http.Request) {
	baseURL := requestBaseURLPrefix(r, h.ConfigSnapshot())
	appPath := func(value string) string {
		if baseURL == "/" {
			return value
		}
		return strings.TrimSuffix(baseURL, "/") + value
	}
	iconURL := appPath("/static/favicon.svg") + "?v=" + h.assetStamp()
	iconType := "image/svg+xml"
	favicon := h.ConfigSnapshot().Server.Branding.Favicon
	icons := []map[string]interface{}{}
	brandAsset := false
	switch {
	case favicon == "":
		icons = append(icons, map[string]interface{}{"src": iconURL, "sizes": "any", "type": iconType, "purpose": "any maskable"})
	case strings.HasPrefix(strings.ToLower(favicon), "https://"):
		brandAsset, iconType = true, ""
	case strings.HasPrefix(favicon, "data:"):
		iconURL = appPath("/branding/favicon") + "?v=" + h.assetStamp()
		if comma := strings.IndexByte(favicon, ','); comma > 5 {
			if mediaType, _, err := mime.ParseMediaType(strings.SplitN(favicon[5:comma], ";", 2)[0]); err == nil {
				iconType = strings.ToLower(mediaType)
			}
		}
		if iconType == "image/svg+xml" {
			icons = append(icons, map[string]interface{}{"src": iconURL, "sizes": "any", "type": iconType, "purpose": "any maskable"})
		} else {
			brandAsset = true
		}
	case strings.EqualFold(filepath.Ext(favicon), ".svg"):
		iconURL = appPath("/branding/favicon") + "?v=" + h.assetStamp()
		iconType = "image/svg+xml"
		icons = append(icons, map[string]interface{}{"src": iconURL, "sizes": "any", "type": iconType, "purpose": "any maskable"})
	default:
		brandAsset = true
		iconURL = appPath("/branding/favicon") + "?v=" + h.assetStamp()
		iconType = mime.TypeByExtension(filepath.Ext(favicon))
	}
	if brandAsset {
		original := map[string]interface{}{"src": iconURL, "sizes": "any", "purpose": "any maskable"}
		if iconType != "" {
			original["type"] = iconType
		}
		icons = append(icons, original)
		for _, size := range []int{16, 32, 48, 180, 192, 512} {
			icons = append(icons, map[string]interface{}{
				"src":   fmt.Sprintf("%s?size=%d&v=%s", appPath("/branding/favicon"), size, h.assetStamp()),
				"sizes": fmt.Sprintf("%dx%d", size, size), "type": "image/png", "purpose": "any maskable",
			})
		}
	}
	name := h.ConfigSnapshot().Server.Branding.Title
	if name == "" {
		name = "casman"
	}
	shortName := name
	if len(shortName) > 12 {
		shortName = shortName[:12]
	}

	cfg := h.ConfigSnapshot()
	description := cfg.Server.Branding.Description.Resolve("description", h.LanguageForRequest(r), cfg.Server.I18N.DefaultLanguage, cfg.Server.I18N.AvailableLanguages)
	if description == "" {
		description = i18n.Translate(h.LanguageForRequest(r), "homepage.description")
	}

	manifest := map[string]interface{}{
		"name":             name,
		"short_name":       shortName,
		"description":      description,
		"start_url":        appPath("/"),
		"id":               appPath("/"),
		"scope":            appPath("/"),
		"display":          "standalone",
		"background_color": "#1a1a2e",
		"theme_color":      "#e94560",
		"icons":            icons,
	}
	body, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		http.Error(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.manifest_unavailable"), http.StatusInternalServerError)
		return
	}
	h.writeBuildResource(w, r, "application/manifest+json; charset=utf-8", body)
}

// BrandLogo serves the configured local branding logo.
func (h *Handlers) BrandLogo(w http.ResponseWriter, r *http.Request) {
	h.serveBrandImage(w, r, h.ConfigSnapshot().Server.Branding.Logo)
}

// BrandFavicon serves the configured local branding favicon.
func (h *Handlers) BrandFavicon(w http.ResponseWriter, r *http.Request) {
	h.serveBrandImage(w, r, h.ConfigSnapshot().Server.Branding.Favicon)
}

// BrandOGImage serves the configured OpenGraph image from the validated local cache.
func (h *Handlers) BrandOGImage(w http.ResponseWriter, r *http.Request) {
	h.serveBrandImage(w, r, h.ConfigSnapshot().Server.SEO.OGImage)
}

func (h *Handlers) serveBrandImage(w http.ResponseWriter, r *http.Request, name string) {
	if strings.HasPrefix(strings.ToLower(name), "https://") {
		body, contentType, err := h.cachedRemoteBrandImage(r.Context(), name)
		if err != nil {
			h.serveDefaultBrandImage(w, r)
			return
		}
		h.writeBrandImage(w, r, body, contentType)
		return
	}
	if strings.HasPrefix(name, "data:") {
		body, contentType, err := decodeBrandingDataURI(name)
		if err != nil {
			h.serveDefaultBrandImage(w, r)
			return
		}
		h.writeBrandImage(w, r, body, contentType)
		return
	}
	if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) {
		h.serveDefaultBrandImage(w, r)
		return
	}
	assetPath := filepath.Join(h.ConfigSnapshot().Paths.DataDir, "assets", name)
	info, err := os.Lstat(assetPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 256*1024 {
		h.serveDefaultBrandImage(w, r)
		return
	}
	body, err := os.ReadFile(assetPath)
	if err != nil {
		h.serveDefaultBrandImage(w, r)
		return
	}
	contentType := mime.TypeByExtension(filepath.Ext(name))
	if contentType == "" {
		h.serveDefaultBrandImage(w, r)
		return
	}
	h.writeBrandImage(w, r, body, contentType)
}

func decodeBrandingDataURI(value string) ([]byte, string, error) {
	if !strings.HasPrefix(value, "data:") || len(value) > 400*1024 {
		return nil, "", fmt.Errorf("invalid branding data URI")
	}
	comma := strings.IndexByte(value, ',')
	if comma < 6 {
		return nil, "", fmt.Errorf("invalid branding data URI")
	}
	header := value[5:comma]
	isBase64 := strings.HasSuffix(strings.ToLower(header), ";base64")
	if isBase64 {
		header = header[:len(header)-len(";base64")]
	}
	contentType, _, err := mime.ParseMediaType(header)
	if err != nil {
		return nil, "", fmt.Errorf("invalid branding data URI type")
	}
	contentType = strings.ToLower(contentType)
	switch contentType {
	case "image/png", "image/jpeg", "image/webp", "image/x-icon", "image/svg+xml":
	default:
		return nil, "", fmt.Errorf("unsupported branding data URI type")
	}
	encoded := value[comma+1:]
	var body []byte
	if isBase64 {
		body, err = base64.StdEncoding.DecodeString(encoded)
	} else {
		var decoded string
		decoded, err = url.PathUnescape(encoded)
		body = []byte(decoded)
	}
	if err != nil || len(body) == 0 || len(body) > 256*1024 {
		return nil, "", fmt.Errorf("invalid branding data URI payload")
	}
	return body, contentType, nil
}

func (h *Handlers) writeBrandImage(w http.ResponseWriter, r *http.Request, body []byte, contentType string) {
	if key := brandingVariantCacheKey(r); key != "" {
		variant := func() ([]byte, error) {
			data, _, err := brandingVariant(r, body, contentType)
			return data, err
		}
		var err error
		body, contentType, err = h.cachedBrandingVariant(body, key, variant)
		if err != nil {
			http.Error(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.unsupported_branding_image"), http.StatusUnsupportedMediaType)
			return
		}
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func brandingVariantCacheKey(r *http.Request) string {
	switch r.URL.Path {
	case "/branding/logo":
		width := r.URL.Query().Get("width")
		if width == "50" || width == "200" {
			return "logo-" + width + "-v1"
		}
	case "/branding/favicon":
		size := r.URL.Query().Get("size")
		if size != "" {
			return "favicon-" + size + "-v1"
		}
	case "/branding/og":
		return "og-1200x630-v1"
	}
	return ""
}

// Favicon handles /favicon.ico and preserves the embedded default.
func (h *Handlers) Favicon(w http.ResponseWriter, r *http.Request) {
	value := h.ConfigSnapshot().Server.Branding.Favicon
	if value == "" {
		h.redirect(w, r, "/static/favicon.svg", http.StatusMovedPermanently)
		return
	}
	if r.URL.Query().Get("size") == "" {
		clone := r.Clone(r.Context())
		urlCopy := *r.URL
		query := urlCopy.Query()
		query.Set("size", "32")
		urlCopy.RawQuery = query.Encode()
		clone.URL = &urlCopy
		r = clone
	}
	h.serveBrandImage(w, r, value)
}

func (h *Handlers) serveDefaultBrandImage(w http.ResponseWriter, r *http.Request) {
	body, err := static.Files.ReadFile("favicon.svg")
	if err != nil {
		h.NotFound(w, r)
		return
	}
	h.writeBrandImage(w, r, body, "image/svg+xml")
}

// ServiceWorker handles /service-worker.js for PWA per AI.md PART 16.
func (h *Handlers) ServiceWorker(w http.ResponseWriter, r *http.Request) {
	worker := `const APP_NAME = '__APP__';
const BASE_URL = __BASE_JSON__;
const BASE_PATH = BASE_URL === '/' ? '' : BASE_URL.replace(/\/$/, '');
function appPath(path) { return BASE_PATH + path; }
const BUILD = '__STAMP__';
const CACHE_PREFIX = APP_NAME + '-cache-';
const CACHE_NAME = CACHE_PREFIX + BUILD;
const offlineVariants = new Map();
let clientOnline = true;
const NAV_TIMEOUT_MS = 8000;
const MAX_CACHE_BYTES = 50 * 1024 * 1024;
const STATIC_CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
let cacheWriteQueue = Promise.resolve();
const PRECACHE = [
  appPath('/static/css/common.css?v=' + BUILD),
  appPath('/static/css/components.css?v=' + BUILD),
  appPath('/static/css/public.css?v=' + BUILD),
  appPath('/static/js/app.js?v=' + BUILD),
  appPath('/static/favicon.svg?v=' + BUILD),
  appPath('/manifest.json?v=' + BUILD)
];

function boundedCachePut(cache, request, response) {
  const pending = cacheWriteQueue.then(() => boundedCachePutNow(cache, request, response));
  cacheWriteQueue = pending.catch(() => {});
  return pending;
}

async function boundedCachePutNow(cache, request, response) {
  let body;
  let size = Number(response.headers.get('Content-Length'));
  if (!Number.isSafeInteger(size) || size < 0) {
    body = await response.clone().arrayBuffer();
    size = body.byteLength;
  }
  if (size > MAX_CACHE_BYTES) return false;

  const currentURL = new URL(request.url).href;
  const now = Date.now();
  const existing = [];
  let used = 0;
  for (const key of await cache.keys()) {
    if (new URL(key.url).href === currentURL) continue;
    const cached = await cache.match(key);
    if (!cached) continue;
    const cachedAt = Number(cached.headers.get('X-Casman-Cached-At')) || 0;
    if (key.url.startsWith(self.location.origin + appPath('/static/')) && now - cachedAt > STATIC_CACHE_TTL_MS) {
      await cache.delete(key);
      continue;
    }
    let cachedSize = Number(cached.headers.get('X-Casman-Cache-Size'));
    if (!Number.isSafeInteger(cachedSize) || cachedSize < 0) {
      cachedSize = Number(cached.headers.get('Content-Length'));
      if (!Number.isSafeInteger(cachedSize) || cachedSize < 0) cachedSize = (await cached.clone().arrayBuffer()).byteLength;
    }
    used += cachedSize;
    existing.push({ key, cachedAt, size: cachedSize });
  }

  if (self.navigator && self.navigator.storage && self.navigator.storage.estimate) {
    try {
      const estimate = await self.navigator.storage.estimate();
      if (Number.isFinite(estimate.quota) && Number.isFinite(estimate.usage) && estimate.usage + size > estimate.quota) return false;
    } catch (_) {}
  }

  existing.sort((left, right) => left.cachedAt - right.cachedAt);
  while (used + size > MAX_CACHE_BYTES && existing.length) {
    const oldest = existing.shift();
    await cache.delete(oldest.key);
    used -= oldest.size;
  }
  if (used + size > MAX_CACHE_BYTES) return false;

  const copy = response.clone();
  if (body === undefined) body = await copy.arrayBuffer();
  const headers = new Headers(response.headers);
  headers.set('X-Casman-Cached-At', String(now));
  headers.set('X-Casman-Cache-Size', String(size));
  await cache.put(request, new Response(body, { status: response.status, statusText: response.statusText, headers }));
  return true;
}

async function cachedResponse(cache, request, staticAsset) {
  const response = await cache.match(request);
  if (!response) return null;
  if (staticAsset) {
    const cachedAt = Number(response.headers.get('X-Casman-Cached-At')) || 0;
    if (Date.now() - cachedAt > STATIC_CACHE_TTL_MS) {
      await cache.delete(request);
      return null;
    }
  }
  return response;
}

function withTimeout(promise, milliseconds) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(Object.assign(new Error('network timeout'), { name: 'TimeoutError' })), milliseconds);
    promise.then(value => { clearTimeout(timer); resolve(value); }, error => { clearTimeout(timer); reject(error); });
  });
}

async function fetchNavigation(request) {
  const deadline = Date.now() + NAV_TIMEOUT_MS;
  try {
    return await withTimeout(fetch(request), NAV_TIMEOUT_MS);
  } catch (error) {
    if (error && error.name === 'TimeoutError') throw error;
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw error;
    return withTimeout(fetch(request), remaining);
  }
}

function offlineCacheRequest(url, variant) {
  const key = appPath('/__offline/' + encodeURIComponent(variant) + url.pathname + url.search);
  return new Request(new URL(key, self.location.origin));
}

async function deleteOfflinePath(cache, url) {
  const prefix = appPath('/__offline/');
  for (const key of await cache.keys()) {
    const keyURL = new URL(key.url);
    if (keyURL.pathname.startsWith(prefix) && keyURL.pathname.endsWith(url.pathname) && keyURL.search === url.search) {
      await cache.delete(key);
    }
  }
}

async function cacheOfflineNavigation(cache, url, variant, response) {
  const headers = new Headers(response.headers);
  headers.delete('Vary');
  const stored = new Response(response.clone().body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
  await boundedCachePut(cache, offlineCacheRequest(url, variant), stored);
}

self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE_NAME).then(async cache => {
    await Promise.all(PRECACHE.map(async asset => {
      const response = await fetch(asset);
      if (!response.ok || response.redirected) throw new Error('pre-cache asset unavailable');
      await boundedCachePut(cache, new Request(new URL(asset, self.location.origin)), response);
    }));
  }));
});

self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(
    keys.filter(key => key.startsWith(CACHE_PREFIX) && key !== CACHE_NAME).map(key => caches.delete(key))
  )).then(() => self.clients.claim()));
});

self.addEventListener('message', event => {
  if (event.data && event.data.type === 'SKIP_WAITING') self.skipWaiting();
  if (event.data && event.data.type === 'NETWORK_STATE' && event.source && event.source.id && typeof event.data.online === 'boolean') {
    clientOnline = event.data.online;
    if (event.ports && event.ports[0]) event.ports[0].postMessage({ online: clientOnline });
  }
  if (event.data && event.data.type === 'OFFLINE_VARIANT' && event.source && event.source.id &&
      /^[a-z]+\.[A-Za-z0-9-]+\.p[01]a[01]$/.test(event.data.variant)) {
    offlineVariants.set(event.source.id, event.data.variant);
  }
});

self.addEventListener('fetch', event => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin || url.pathname.startsWith(appPath('/api/')) || url.pathname === appPath('/graphql') || url.pathname.startsWith(appPath('/mcp'))) return;

  if (request.mode === 'navigate') {
    event.respondWith(fetchNavigation(request).then(response => {
      return caches.open(CACHE_NAME).then(async cache => {
        const variant = response.headers.get('X-Offline-Variant') || '';
        if (response.ok && !response.redirected && response.headers.get('X-Offline-Cache') === 'public' && variant) {
          await cacheOfflineNavigation(cache, url, variant, response);
        } else {
          await deleteOfflinePath(cache, url);
        }
        return response;
      }).catch(() => response);
    }).catch(async () => {
      try {
        const variant = offlineVariants.get(event.clientId);
        const cached = variant ? await (await caches.open(CACHE_NAME)).match(offlineCacheRequest(url, variant)) : null;
        if (cached) return cached;
      } catch (_) {}
      return offlineFallbackResponse(url);
    }).catch(() => offlineFallbackResponse(url)));
    return;
  }

  if (url.pathname.startsWith(appPath('/static/'))) {
    event.respondWith(caches.open(CACHE_NAME).then(cache => cachedResponse(cache, request, true).then(cached => cached || fetch(request).then(response => {
      if (response.ok && !response.redirected) event.waitUntil(boundedCachePut(cache, request, response).catch(() => false));
      return response;
    }))).catch(() => new Response('', { status: 504, statusText: 'Gateway Timeout' })));
    return;
  }

  event.respondWith(fetch(request).catch(async () => {
    try {
      return (await caches.match(request)) || new Response('', { status: 504, statusText: 'Gateway Timeout' });
    } catch (_) {
      return new Response('', { status: 504, statusText: 'Gateway Timeout' });
    }
  }));
});

const STRINGS_CACHE = APP_NAME + '-offline-strings';
const DEFAULT_STRINGS = {
  lang: 'en', dir: 'ltr', title: 'Offline', heading: 'You are offline',
  message: 'This page could not be loaded and no cached copy is available. Check your connection and try again.',
  unavailable_title: 'Unavailable', unavailable_heading: 'This page could not be loaded',
  unavailable_message: 'The site did not respond. It may be restarting; this page tries again automatically.',
  reload: 'Reload'
};
function escapeOfflineText(value) {
  return String(value).replace(/[&<>"']/g, character => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[character]));
}
async function offlineFallbackResponse(url) {
  let strings = DEFAULT_STRINGS;
  try {
    const stored = await (await caches.open(STRINGS_CACHE)).match(appPath('/offline-strings.json'));
    if (stored) strings = Object.assign({}, DEFAULT_STRINGS, await stored.json());
  } catch (_) {}
  const offline = self.navigator.onLine === false || clientOnline === false;
  const title = offline ? strings.title : strings.unavailable_title;
  const heading = offline ? strings.heading : strings.unavailable_heading;
  const message = offline ? strings.message : strings.unavailable_message;
  const target = url ? url.pathname + url.search : '/';
  const page = '<!doctype html><html lang="' + escapeOfflineText(strings.lang) + '" dir="' + escapeOfflineText(strings.dir) + '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><meta http-equiv="refresh" content="10"><title>' + escapeOfflineText(title) + '</title></head><body><main><h1>' + escapeOfflineText(heading) + '</h1><p>' + escapeOfflineText(message) + '</p><p><a href="' + escapeOfflineText(target) + '">' + escapeOfflineText(strings.reload) + '</a></p></main><script src="' + escapeOfflineText(appPath('/static/js/app.js?v=' + BUILD)) + '" data-baseurl="' + escapeOfflineText(BASE_URL) + '" data-offline-app="' + escapeOfflineText(APP_NAME) + '" data-offline-lang="' + escapeOfflineText(strings.lang) + '" data-offline-direction="' + escapeOfflineText(strings.dir) + '" data-offline-title="' + escapeOfflineText(strings.title) + '" data-offline-heading="' + escapeOfflineText(strings.heading) + '" data-offline-message="' + escapeOfflineText(strings.message) + '" data-offline-unavailable-title="' + escapeOfflineText(strings.unavailable_title) + '" data-offline-unavailable-heading="' + escapeOfflineText(strings.unavailable_heading) + '" data-offline-unavailable-message="' + escapeOfflineText(strings.unavailable_message) + '" data-offline-reload="' + escapeOfflineText(strings.reload) + '" defer></script></body></html>';
  return new Response(page, { status: 503, statusText: 'Service Unavailable', headers: { 'Content-Type': 'text/html; charset=utf-8' } });
}
`
	worker = strings.ReplaceAll(worker, "__APP__", config.ProjectName)
	baseURL, _ := json.Marshal(requestBaseURLPrefix(r, h.ConfigSnapshot()))
	worker = strings.ReplaceAll(worker, "__BASE_JSON__", string(baseURL))
	worker = strings.ReplaceAll(worker, "__STAMP__", h.assetStamp())
	h.writeBuildResource(w, r, "application/javascript; charset=utf-8", []byte(worker))
}

// APIRoot handles /api/v1/ - API root endpoint per AI.md PART 14.
func (h *Handlers) APIRoot(w http.ResponseWriter, r *http.Request) {
	h.jsonResponse(w, model.APIAutodiscoverResponse{OK: true, Data: h.autodiscoverData(r)}, http.StatusOK)
}

// StaticFiles returns a handler for serving embedded static files.
func (h *Handlers) StaticFiles() http.Handler {
	subFS, err := fs.Sub(static.Files, ".")
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.static_unavailable"), http.StatusInternalServerError)
		})
	}
	return http.StripPrefix("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.method_not_allowed"), http.StatusMethodNotAllowed)
			return
		}
		name := path.Clean(r.URL.Path)
		if !fs.ValidPath(name) {
			h.NotFound(w, r)
			return
		}
		var body []byte
		var readErr error
		if name == "css/runtime.css" {
			cfg := h.ConfigSnapshot()
			toast := effectiveToastConfig(cfg.Server.Notifications.WebUI)
			body = []byte(runtimeToastCSS(toast, cfg.Web.UI.Accent))
		} else {
			body, readErr = fs.ReadFile(subFS, name)
		}
		if readErr != nil {
			h.NotFound(w, r)
			return
		}
		if name == "js/app.js" {
			body = bytes.ReplaceAll(body, []byte("/api/v1"), []byte(h.apiPath("")))
		}
		digest := sha256.Sum256(body)
		etag := `"` + hex.EncodeToString(digest[:]) + `"`
		w.Header().Set("ETag", etag)
		if r.URL.Query().Get("v") == h.assetStamp() {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		if ifNoneMatch(r, etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if contentType := mime.TypeByExtension(path.Ext(name)); contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		http.ServeContent(w, r, name, h.startTime, bytes.NewReader(body))
	}))
}

func runtimeToastCSS(cfg config.ToastWebUIConfig, accent string) string {
	var position string
	switch cfg.Position {
	case "top-left":
		position = `.toast-container[data-toast-position="top-left"] { inset-inline-start: max(var(--space-4), env(safe-area-inset-left)); inset-inline-end: auto; inset-block-start: max(var(--space-4), env(safe-area-inset-top)); inset-block-end: auto; }`
	case "bottom-right":
		position = `.toast-container[data-toast-position="bottom-right"] { inset-inline-start: auto; inset-inline-end: max(var(--space-4), env(safe-area-inset-right)); inset-block-start: auto; inset-block-end: max(var(--space-4), env(safe-area-inset-bottom)); }`
	case "bottom-left":
		position = `.toast-container[data-toast-position="bottom-left"] { inset-inline-start: max(var(--space-4), env(safe-area-inset-left)); inset-inline-end: auto; inset-block-start: auto; inset-block-end: max(var(--space-4), env(safe-area-inset-bottom)); }`
	default:
		position = ""
	}
	return fmt.Sprintf("@layer tokens { :root { --toast-duration: %ds; --toast-duration-warning: %ds; } %s %s }\n", cfg.Duration, cfg.WarningDuration, position, theme.AccentCSS(accent))
}
