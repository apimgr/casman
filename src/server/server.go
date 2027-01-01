// Package server implements the HTTP server for casman.
package server

import (
	"bufio"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/apimgr/casman/src/backup"
	"github.com/apimgr/casman/src/cache"
	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/geoip"
	"github.com/apimgr/casman/src/graphql"
	"github.com/apimgr/casman/src/i2p"
	"github.com/apimgr/casman/src/metrics"
	"github.com/apimgr/casman/src/notify"
	"github.com/apimgr/casman/src/pidfile"
	"github.com/apimgr/casman/src/scheduler"
	"github.com/apimgr/casman/src/secret"
	serverbanner "github.com/apimgr/casman/src/server/banner"
	"github.com/apimgr/casman/src/server/blocklist"
	"github.com/apimgr/casman/src/server/handler"
	serverlogging "github.com/apimgr/casman/src/server/logging"
	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/requestinfo"
	"github.com/apimgr/casman/src/server/securityreport"
	"github.com/apimgr/casman/src/server/store"
	"github.com/apimgr/casman/src/server/vulnerabilitydata"
	"github.com/apimgr/casman/src/smtp"
	"github.com/apimgr/casman/src/ssl"
	"github.com/apimgr/casman/src/swagger"
	"github.com/apimgr/casman/src/tor"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-chi/chi/v5"
	"github.com/shirou/gopsutil/v4/disk"

	_ "modernc.org/sqlite"
)

// Server represents the HTTP server.
type Server struct {
	cfg                          *config.Config
	configManager                *config.ConfigManager
	router                       *chi.Mux
	version                      string
	startupSetupToken            string
	commitID                     string
	buildDate                    string
	handlers                     *handler.Handlers
	swagger                      *swagger.Handler
	graphql                      *graphql.Handler
	metrics                      *metrics.Metrics
	metricsTokens                config.MetricsTokensConfig
	metricsAllowUnauth           bool
	scheduler                    *scheduler.Scheduler
	smtp                         *smtp.Client
	geoip                        *geoip.GeoIP
	backup                       *backup.Manager
	ipBlocks                     *IPBlockManager
	blocklists                   *blocklist.Manager
	vulnerabilityHealth          *datasetHealth
	trustedProxies               *TrustedProxyManager
	originLearner                *proxyOriginLearner
	usersDB                      *store.DB
	securityDB                   *securityreport.Store
	csrfSecret                   []byte
	healthMonitor                *notify.HealthMonitor
	rateLimiter                  *RateLimiter
	submissions                  *submitRegistry
	cache                        *cache.Cache
	secret                       *secret.Vault
	sslVault                     *ssl.Vault
	provisioner                  *ssl.Provisioner
	notifier                     *notify.Notifier
	webhookWorker                *notify.WebhookOutboxWorker
	i2p                          *i2p.Manager
	tor                          *tor.Service
	torHTTPServer                *http.Server
	torMu                        sync.Mutex
	torEnabled                   atomic.Bool
	logsMu                       sync.RWMutex
	httpMu                       sync.Mutex
	httpServer                   *http.Server
	httpListeners                *listenerBroker
	internalHTTPServers          []*http.Server
	sslTimeoutUpdates            chan ssl.HTTPTimeouts
	httpStopping                 bool
	startup                      *StartupPlan
	startedElevated              bool
	updateRestart                chan struct{}
	updateRestartOnce            sync.Once
	debugLogger                  *slog.Logger
	logManager                   *serverlogging.Manager
	reportHMACKey                []byte
	runStartedAt                 time.Time
	runStopOnce                  sync.Once
	databaseRecoveryMu           sync.Mutex
	databaseSelfHealingMu        sync.RWMutex
	databaseRecoveryAttempts     int
	databaseRecoveryLastAttempt  time.Time
	databaseRecoveryNextAttempt  time.Time
	databaseRecoveryExhausted    bool
	databaseRecoveryNotified     bool
	maintenanceStateMu           sync.Mutex
	maintenanceState             *maintenanceEpisode
	maintenanceStateErr          error
	maintenanceRecoveryCause     string
	filesystemMaintenance        *filesystemMaintenance
	sslExpiredDomains            sync.Map
	schedulerNotificationMu      sync.Mutex
	schedulerFailureNotified     map[string]time.Time
	schedulerConsecutiveFailures map[string]int64
}

type listenerBroker struct {
	listener net.Listener
	mu       sync.RWMutex
	active   *brokerListener
	closed   chan struct{}
	once     sync.Once
}

type serverSchedulerObserver struct {
	metrics  *metrics.Metrics
	onFinish func(string, error)
}

func isDedicatedSchedulerFailure(taskName string) bool {
	return taskName == "ssl_renewal" || strings.HasPrefix(taskName, "backup_")
}

func isDatasetSchedulerTask(taskName string) bool {
	switch taskName {
	case "geoip_update", "blocklist_update", "cve_update":
		return true
	default:
		return false
	}
}

func (s *Server) allowSchedulerFailureEmail(taskName string, now time.Time) bool {
	s.schedulerNotificationMu.Lock()
	defer s.schedulerNotificationMu.Unlock()
	if s.schedulerFailureNotified == nil {
		s.schedulerFailureNotified = make(map[string]time.Time)
	}
	if lastSent, ok := s.schedulerFailureNotified[taskName]; ok && now.Sub(lastSent) < 24*time.Hour {
		return false
	}
	s.schedulerFailureNotified[taskName] = now
	return true
}

func (s *Server) schedulerFailureNotificationAllowed(taskName string, consecutiveFailures int64, now time.Time) bool {
	if isDedicatedSchedulerFailure(taskName) || isDatasetSchedulerTask(taskName) && consecutiveFailures < 3 {
		return false
	}
	return s.allowSchedulerFailureEmail(taskName, now)
}

func (s *Server) resetSchedulerFailureNotification(taskName string, err error) {
	if err != nil {
		return
	}
	s.schedulerNotificationMu.Lock()
	delete(s.schedulerFailureNotified, taskName)
	delete(s.schedulerConsecutiveFailures, taskName)
	s.schedulerNotificationMu.Unlock()
}

func (s *Server) nextSchedulerFailureCount(taskName string) int64 {
	s.schedulerNotificationMu.Lock()
	defer s.schedulerNotificationMu.Unlock()
	if s.schedulerConsecutiveFailures == nil {
		s.schedulerConsecutiveFailures = make(map[string]int64)
	}
	s.schedulerConsecutiveFailures[taskName]++
	return s.schedulerConsecutiveFailures[taskName]
}

func (observer serverSchedulerObserver) TaskStarted(name string) {
	if observer.metrics != nil {
		observer.metrics.TaskStarted(name)
	}
}

func (observer serverSchedulerObserver) TaskFinished(name string, duration time.Duration, err error) {
	if observer.metrics != nil {
		observer.metrics.TaskFinished(name, duration, err)
	}
	if observer.onFinish != nil {
		observer.onFinish(name, err)
	}
}

type brokerListener struct {
	broker *listenerBroker
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newListenerBroker(listener net.Listener) *listenerBroker {
	broker := &listenerBroker{listener: listener, closed: make(chan struct{})}
	go broker.accept()
	return broker
}

func (b *listenerBroker) NewListener() *brokerListener {
	return &brokerListener{broker: b, conns: make(chan net.Conn, 128), closed: make(chan struct{})}
}

func (b *listenerBroker) Switch(listener *brokerListener) {
	b.mu.Lock()
	b.active = listener
	b.mu.Unlock()
}

func (b *listenerBroker) accept() {
	for {
		conn, err := b.listener.Accept()
		if err != nil {
			select {
			case <-b.closed:
				return
			default:
				log.Printf("WARNING: HTTP listener accept failed: %v", err)
				return
			}
		}
		b.mu.RLock()
		active := b.active
		b.mu.RUnlock()
		b.dispatch(conn, active)
	}
}

func (b *listenerBroker) dispatch(conn net.Conn, active *brokerListener) {
	for {
		if active == nil {
			_ = conn.Close()
			return
		}
		select {
		case active.conns <- conn:
			return
		case <-active.closed:
			select {
			case <-b.closed:
				_ = conn.Close()
				return
			default:
			}
			b.mu.RLock()
			active = b.active
			b.mu.RUnlock()
		case <-b.closed:
			_ = conn.Close()
			return
		}
	}
}

func (l *brokerListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *brokerListener) Close() error {
	l.once.Do(func() {
		close(l.closed)
		l.broker.mu.Lock()
		if l.broker.active == l {
			l.broker.active = nil
		}
		l.broker.mu.Unlock()
	})
	return nil
}

func (l *brokerListener) Addr() net.Addr { return l.broker.listener.Addr() }

func (b *listenerBroker) Close() error {
	var err error
	b.once.Do(func() {
		close(b.closed)
		err = b.listener.Close()
	})
	return err
}

func (s *Server) initializeSecurityReports(cfg *config.Config) error {
	reports, installationSecret, err := securityreport.OpenOnDatabase(s.handlers.Database())
	if err != nil {
		return fmt.Errorf("initialize security reports: %w", err)
	}
	activeVault, err := reports.RecoverEncryptionKeyRotation(cfg.Paths.ConfigDir, s.secret, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("recover encryption key rotation: %w", err)
	}
	s.secret = activeVault
	if s.sslVault != nil {
		if err := s.sslVault.ReencryptAll(s.secret); err != nil {
			return fmt.Errorf("re-encrypt SSL credentials: %w", err)
		}
	}
	if s.secret != nil {
		cookieAge := cfg.Server.Tokens.CookieMaxAgeDuration()
		if cookieAge <= 0 {
			cookieAge = 365 * 24 * time.Hour
		}
		s.handlers.ConfigureOwnerTokens(s.secret, handler.OwnerTokenCookieName, int(cookieAge.Seconds()))
	}
	if len(installationSecret) > 0 {
		s.reportHMACKey = append(s.reportHMACKey[:0], installationSecret...)
		s.rateLimiter.SetIdentityKey(installationSecret)
	}
	s.securityDB = reports
	s.handlers.SetOwnerTokenViewKeys(func() ([]byte, []byte, error) {
		return reports.CookieSigningKeys(time.Now().UTC())
	})
	csrfSecret, err := reports.AppSecretBytes("csrf_token_secret")
	if err != nil {
		return fmt.Errorf("load CSRF signing secret: %w", err)
	}
	s.csrfSecret = csrfSecret
	if err := securityreport.RecoverInstallationSecretRotation(cfg.Paths.ConfigDir, installationSecret); err != nil {
		return fmt.Errorf("recover installation secret rotation: %w", err)
	}
	if err := securityreport.AdoptPGPMetadataFromPublicKey(cfg.Paths.ConfigDir, reports); err != nil {
		return fmt.Errorf("adopt security report PGP metadata: %w", err)
	}
	if err := securityreport.RecoverPGPRotation(cfg.Paths.ConfigDir, reports); err != nil {
		return fmt.Errorf("recover security report PGP rotation: %w", err)
	}
	if s.secret == nil {
		log.Printf("security reports: encryption is unavailable")
		return nil
	}
	s.handlers.ConfigureContact(cfg.Server.Pages.Contact, cfg.Server.Contact, cfg.Web.Security, reports, installationSecret, s.secret, s.smtp, cfg.Paths.ConfigDir)
	s.handlers.ConfigureContactLanguages(cfg.Server.I18N.DefaultLanguage, cfg.Server.I18N.AvailableLanguages)
	_, previousInstallation, previousUntil, err := reports.InstallationSecretState(time.Now().UTC())
	if err != nil {
		return fmt.Errorf("load installation secret grace state: %w", err)
	}
	if len(previousInstallation) != 0 {
		s.handlers.SetPreviousInstallationSecret(previousInstallation, previousUntil)
	}
	pgpPath := filepath.Join(cfg.Paths.ConfigDir, "security", "pgp.pub.asc")
	if publicKey, readErr := os.ReadFile(pgpPath); readErr == nil {
		if keyErr := s.handlers.ConfigureProjectPGP(string(publicKey)); keyErr != nil {
			log.Printf("security reports: project PGP key is invalid: %v", keyErr)
		}
	} else if !os.IsNotExist(readErr) {
		log.Printf("security reports: could not read project PGP public key: %v", readErr)
	}
	return nil
}

// New creates a new Server instance.
func New(cfg *config.Config, version, commitID, buildDate string) (*Server, error) {
	return NewWithStartup(cfg, version, commitID, buildDate, nil)
}

func storeDatabaseConfig(cfg *config.Config) store.DatabaseConfig {
	database := cfg.Server.Database
	sslMode, sslCA, sslCert, sslKey, tlsInvalid := databaseTLSSettings(database, cfg.Paths.ConfigDir)
	return store.DatabaseConfig{
		Driver: database.Driver, URL: database.URL, Token: database.Token, Path: database.Path,
		Host: database.Host, Port: database.Port, Name: database.Name, Username: database.Username, Password: database.Password,
		SSLMode: sslMode, SSLCA: sslCA, SSLCert: sslCert, SSLKey: sslKey, TLSInvalid: tlsInvalid,
		AppReset: config.AppReset, AppResetCutoff: config.AppResetCutoff, AppResetFloor: config.AppResetFloor, SpecVersion: config.SpecVersion,
		AppOwnedPath: config.IsAppOwnedPath(database.Path, cfg.Paths.ConfigDir, cfg.Paths.DataDir, cfg.Paths.DatabaseDir, cfg.Paths.CacheDir, cfg.Paths.LogDir, cfg.Paths.BackupDir),
		Pool: store.DatabasePoolConfig{
			MaxOpen: database.Pool.MaxOpen, MaxIdle: database.Pool.MaxIdle,
			MaxLifetime: database.Pool.MaxLifetime, MaxIdleTime: database.Pool.MaxIdleTime,
		},
		Cache: store.DatabaseCacheConfig{
			Path: database.Cache.Path, SyncInterval: database.Cache.SyncInterval, MaxAge: database.Cache.MaxAge,
		},
		SelfHealingRetryInterval: cfg.Server.Maintenance.SelfHealing.RetryInterval,
		SelfHealingMaxAttempts:   cfg.Server.Maintenance.SelfHealing.MaxAttempts,
	}
}

func databaseTLSSettings(database config.DatabaseConfig, configDir string) (string, string, string, string, bool) {
	mode, ca, cert, key := database.TLS.Mode, database.TLS.CA, database.TLS.Cert, database.TLS.Key
	if database.SSLMode != "" {
		mode = database.SSLMode
	}
	if database.SSLCA != "" {
		ca = database.SSLCA
	}
	if database.SSLCert != "" {
		cert = database.SSLCert
	}
	if database.SSLKey != "" {
		key = database.SSLKey
	}
	invalid := database.TLSInvalid
	normalizedMode := strings.ToLower(strings.TrimSpace(mode))
	if normalizedMode != "" && normalizedMode != "disable" && normalizedMode != "prefer" && normalizedMode != "require" && normalizedMode != "verify-ca" && normalizedMode != "verify-full" {
		invalid = true
	}
	if strings.ToLower(strings.TrimSpace(database.Driver)) != "libsql" {
		if (cert == "") != (key == "") || (normalizedMode == "disable" && (ca != "" || cert != "" || key != "")) {
			invalid = true
		}
		for _, file := range []*string{&ca, &cert, &key} {
			if *file == "" {
				continue
			}
			if !filepath.IsAbs(*file) {
				if filepath.Base(*file) != *file || strings.Contains(*file, "..") {
					invalid = true
					continue
				}
				*file = filepath.Join(configDir, "ssl", *file)
			} else {
				root, rootErr := filepath.Abs(filepath.Join(configDir, "ssl"))
				resolved, fileErr := filepath.Abs(*file)
				relative, relErr := filepath.Rel(root, resolved)
				if rootErr != nil || fileErr != nil || relErr != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
					invalid = true
				}
			}
		}
		if normalizedMode == "" {
			if ca != "" {
				mode = "verify-full"
			} else if cert != "" || key != "" {
				mode = "require"
			}
		}
	}
	return mode, ca, cert, key, invalid
}

// NewWithStartup initializes server dependencies after startup preparation.
func NewWithStartup(cfg *config.Config, version, commitID, buildDate string, startup *StartupPlan) (*Server, error) {
	if cfg == nil {
		if startup != nil {
			startup.Close()
		}
		return nil, fmt.Errorf("configuration is required")
	}
	contactFQDN := serverbanner.ResolveFQDN(cfg.Server.Mode)
	cfg.Server.Contact = config.ResolveContactDefaults(cfg.Server.Contact, contactFQDN)
	if contactFQDN == "" && cfg.Server.Contact.Admin.Email == "" {
		log.Printf("INFO: contact.admin.email has no FQDN default; operator email delivery is skipped")
	}
	initialized := false
	defer func() {
		if !initialized && startup != nil {
			startup.Close()
		}
	}()
	normalizeListenerPorts(cfg)
	s := &Server{
		cfg:           cfg,
		version:       version,
		commitID:      commitID,
		buildDate:     buildDate,
		startup:       startup,
		updateRestart: make(chan struct{}),
		submissions:   newSubmitRegistry(),
	}
	s.trustedProxies = NewTrustedProxyManager(cfg.Server.TrustedProxies, cfg.Server.Address)
	s.originLearner = newProxyOriginLearner()
	if err := s.trustedProxies.Refresh(context.Background()); err != nil {
		log.Printf("WARNING: trusted proxy DNS initialization incomplete: %v", err)
	}
	s.filesystemMaintenance = newFilesystemMaintenance(cfg.Paths, cfg.Server.Maintenance.SelfHealing.RetryInterval, cfg.Server.Maintenance.SelfHealing.MaxAttempts, cfg.Server.Maintenance.Cleanup)
	s.filesystemMaintenance.setCleanup(s.cleanupDiskPressure)
	s.startedElevated, _ = cfg.RuntimeOverrides["startup.started_elevated"].(bool)
	enforceAuditGroupMode(cfg, s.startedElevated)
	s.reportHMACKey = make([]byte, 32)
	if _, err := cryptorand.Read(s.reportHMACKey); err != nil {
		return nil, fmt.Errorf("initialize browser report rate-limit key: %w", err)
	}
	if manager, ok := cfg.RuntimeOverrides["logging.manager"].(*serverlogging.Manager); ok {
		s.logManager = manager
		s.logManager.SetRemoteHTTPClient(s.OutboundHTTPClientNoRedirect(5 * time.Second))
	}
	if debugEndpointsEnabled(cfg) {
		s.debugLogger = slog.New(slog.NewTextHandler(log.Writer(), &slog.HandlerOptions{Level: slog.LevelDebug}))
	}

	// Create handlers
	s.handlers = handler.New(cfg, version, commitID, buildDate)
	s.handlers.SetSecurityLogger(s.logSecurityEvent)
	s.handlers.SetQueryLogger(s.observeDBQuery)
	s.handlers.SetConfigSnapshot(cfg)
	s.handlers.SetMaintenanceHealth(func(language string) *model.MaintenanceInfo {
		return s.filesystemMaintenance.healthInfo(language)
	})
	s.handlers.SetDatabaseSelfHealingHealth(s.databaseSelfHealingHealthInfo)

	// Initialize handlers (database + templates)
	if err := s.handlers.InitWithDatabase(cfg.Server.Database); err != nil {
		log.Printf("Warning: failed to initialize handlers: %v", err)
		// Continue without database - handlers will return appropriate errors
	}
	log.Print("INFO: server handlers initialized")
	finishStartupCacheUpdate := func() {}
	if db := s.handlers.Database(); db != nil {
		finishStartupCacheUpdate = db.BeginBulkCacheUpdate()
		auditEnabled := cfg.Server.Logs.Audit.Enabled == nil || *cfg.Server.Logs.Audit.Enabled
		db.SetAuditEventPolicy(cfg.Server.Logs.Audit.Events, cfg.Server.Logs.Audit.TokenUsage, auditEnabled)
		db.SetAuditIncludeUserAgent(cfg.Server.Logs.Audit.IncludeUserAgent == nil || *cfg.Server.Logs.Audit.IncludeUserAgent)
	}
	defer finishStartupCacheUpdate()
	if db := s.handlers.Database(); db != nil && strings.TrimSpace(cfg.Paths.LogDir) != "" && (cfg.Server.Logs.Audit.Enabled == nil || *cfg.Server.Logs.Audit.Enabled) {
		if err := db.SetAuditLogWithMode(cfg.AuditLogPath(), auditLogFileMode(cfg)); err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("initialize authoritative audit log: %w", err)
		}
	}
	if db := s.handlers.Database(); db != nil && s.logManager != nil {
		db.SetAuditDelivery(func(entry store.AuditEntry) {
			s.logManager.LogAuditEntry(entry)
		})
	}
	s.ensureWebhookSecrets(cfg)
	blockManager, blockErr := NewIPBlockManager(s.handlers.Database())
	if blockErr != nil {
		log.Printf("WARNING: temporary IP block persistence is unavailable: %v", blockErr)
		blockManager, _ = NewIPBlockManager(nil)
	}
	s.ipBlocks = blockManager
	if removed, err := s.ipBlocks.RemoveAllowlisted(configuredPrefixes(cfg.Server.Security.Allowlist), time.Now()); err != nil {
		log.Printf("WARNING: could not remove allowlisted temporary IP blocks: %v", err)
	} else {
		s.auditUnblockedIPs(removed, "config_file", "allowlisted")
	}

	// Create rate limiter per AI.md PART 11
	s.rateLimiter = NewRateLimiter()
	s.rateLimiter.SetIdentityKey(s.reportHMACKey)
	s.rateLimiter.SetSecurityLogger(s.logSecurityEvent)
	for name, limit := range map[string]config.RateLimitWindow{
		"read":          cfg.Server.RateLimit.Read,
		"write":         cfg.Server.RateLimit.Write,
		"health":        cfg.Server.RateLimit.Health,
		"strict":        cfg.Server.RateLimit.Strict,
		"auth_failures": cfg.Server.RateLimit.AuthFailures,
	} {
		if limit.Requests > 0 && limit.Window > 0 {
			s.rateLimiter.SetLimit(name, limit.Requests, time.Duration(limit.Window)*time.Second)
		}
	}
	if cfg.Server.RateLimit.GlobalBurst > 0 {
		s.rateLimiter.SetLimit("global_burst", cfg.Server.RateLimit.GlobalBurst, time.Minute)
	}
	if cfg.Server.RateLimit.AuthFailures.Window > 0 {
		window := time.Duration(cfg.Server.RateLimit.AuthFailures.Window) * time.Second
		s.rateLimiter.SetLimit("auth_failures_prefix", cfg.Server.RateLimit.PrefixRequests, window)
		s.rateLimiter.SetLimit("auth_failures_global", cfg.Server.RateLimit.GlobalRequests, window)
	}
	s.rateLimiter.SetLimit("reports_minute", cfg.Web.Reports.RateLimitPerMinute, time.Minute)
	s.rateLimiter.SetLimit("reports_burst", cfg.Web.Reports.RateLimitPerIPBurst, 10*time.Second)
	s.rateLimiter.SetOwnerIdentifier(s.handlers.RateLimitOwnerID)
	s.rateLimiter.SetCredentialIdentifier(s.rateLimitCredentialID)
	if db := s.handlers.Database(); db != nil {
		s.rateLimiter.SetBackend(db)
	}
	var rateStore rateLimitBackend
	if db := s.handlers.Database(); db != nil {
		rateStore = db
	}
	cacheClient, err := cache.New(cfg.Database.CacheServer, cfg.Paths.ConfigDir, rateStore)
	if err != nil {
		return nil, fmt.Errorf("initialize cache: %w", err)
	}
	s.cache = cacheClient
	s.handlers.SetCacheClearer(s.cache.Clear)
	if s.debugLogger != nil && cfg.Server.Debug.LogCache {
		s.cache.SetDebugLogger(s.debugLogCache)
	}
	if cfg.Database.CacheServer.Type == "redis" || cfg.Database.CacheServer.Type == "valkey" {
		s.rateLimiter.SetBackend(s.cache)
	}
	s.handlers.SetCacheStatus(func() string {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if s.cache.Ping(ctx) != nil {
			if s.cache.CounterFallback() {
				return "ok"
			}
			return "degraded"
		}
		return "ok"
	})
	s.handlers.SetCacheFallback(s.cache.CounterFallback)

	// Create swagger and graphql handlers
	s.swagger = swagger.NewWithAPIVersion(version, "", serverAPIVersion(cfg))
	s.swagger.SetSEOResolver(s.handlers.PageSEO)
	s.graphql = graphql.NewWithAPIVersion(version, s.handlers.Database(), serverAPIVersion(cfg))
	s.graphql.SetSEOResolver(s.handlers.PageSEO)

	// Create metrics (PART 21)
	metricsCfg := metrics.DefaultConfig()
	if cfg.Server.Metrics != nil {
		metricsCfg.Enabled = cfg.Server.Metrics.Enabled
		metricsCfg.Token = cfg.Server.Metrics.Auth.Tokens.Prometheus
		metricsCfg.IncludeSystem = cfg.Server.Metrics.IncludeSystem
		metricsCfg.IncludeRuntime = cfg.Server.Metrics.IncludeRuntime
		s.metricsTokens = cfg.Server.Metrics.Auth.Tokens
		s.metricsAllowUnauth = cfg.Server.Metrics.Auth.AllowUnauthenticated
	}
	s.metrics = metrics.New(metricsCfg, version, commitID, buildDate)
	s.setLokiDeliveryStatusProvider()
	s.handlers.SetMetrics(s.metrics)
	s.setDBWriteObserver()
	s.rateLimiter.SetMetrics(s.metrics)
	s.cache.SetObserver(func(event string, items int, bytes int64) {
		cacheName := cfg.Database.CacheServer.Type
		switch event {
		case "hit":
			s.metrics.RecordCacheHit(cacheName)
		case "miss":
			s.metrics.RecordCacheMiss(cacheName)
		case "eviction":
			s.metrics.RecordCacheEviction(cacheName)
		case "size":
			s.metrics.SetCacheSize(cacheName, items, bytes)
		}
	})
	if db := s.handlers.Database(); db != nil {
		if stats, err := db.GetStats(); err == nil {
			s.metrics.SetCatalogManPages(stats.TotalPages)
		}
	}
	s.refreshMetricsState()
	log.Print("INFO: server metrics initialized")

	// Create scheduler (PART 19)
	s.scheduler = scheduler.New("America/New_York")
	s.scheduler.SetObserver(serverSchedulerObserver{metrics: s.metrics, onFinish: s.resetSchedulerFailureNotification})
	s.scheduler.SetAuditLogger(func(action, task, reason string) {
		details := map[string]string{"task_name": task}
		if reason != "" {
			details["error"] = reason
		}
		encoded, err := json.Marshal(details)
		if err != nil {
			log.Printf("WARN: scheduler audit details could not be encoded: %v", err)
			return
		}
		level := "warning"
		success := false
		if action == "scheduler.task_manual_run" {
			level = "info"
			success = true
		}
		s.logAudit(store.AuditEvent{Level: level, Category: "system", Action: action, Source: "scheduler", ActorType: "system", Details: string(encoded), Success: success})
		if action == "scheduler.task_failed" && s.notifier != nil {
			if isDedicatedSchedulerFailure(task) {
				return
			}
			consecutiveFailures := s.nextSchedulerFailureCount(task)
			if isDatasetSchedulerTask(task) && consecutiveFailures < 3 {
				log.Printf("WARN: scheduler task %s failed on consecutive run %d; retaining its last-known-good data and delaying notification until the third failure", task, consecutiveFailures)
				return
			}
			if !s.schedulerFailureNotificationAllowed(task, consecutiveFailures, time.Now().UTC()) {
				return
			}
			nextRun := ""
			if scheduledAt, ok := s.scheduler.NextRun(task); ok {
				nextRun = scheduledAt.Format(time.RFC3339)
			}
			s.notifier.SchedulerError(task, reason, nextRun)
		}
	})
	s.registerScheduledTasks()
	s.scheduler.ApplyEnabledSettings(schedulerEnabledSettings(cfg.Scheduler))
	for task, schedule := range schedulerScheduleSettings(cfg.Scheduler) {
		if err := s.scheduler.UpdateSchedule(task, schedule); err != nil {
			log.Printf("WARNING: could not apply schedule for %s: %v", task, err)
		}
	}
	applyScheduledTimeoutSettings(s.scheduler, cfg.Scheduler)
	if db := s.handlers.Database(); db != nil {
		nodeID, err := os.Hostname()
		if err != nil || strings.TrimSpace(nodeID) == "" {
			nodeID = fmt.Sprintf("casman-%d", os.Getpid())
		}
		if err := s.scheduler.ConfigurePersistence(context.Background(), db, nodeID, pidfile.ProcessAlive); err != nil {
			log.Printf("WARNING: scheduler persistence could not be initialized: %v", err)
		}
	}

	// Create SMTP client and auto-detect (PART 18)
	smtpCfg := SMTPConfigFrom(cfg)
	s.smtp = smtp.New(smtpCfg)
	s.refreshSMTP(smtpCfg)

	// Create GeoIP (PART 19)
	geoipCfg := geoip.DefaultConfig()
	geoipCfg.Dir = filepath.Join(cfg.Paths.DataDir, "security", "geoip")
	if cfg.Server.GeoIP != nil {
		geoipCfg.DenyCountries = cfg.Server.GeoIP.DenyCountries
		geoipCfg.AllowCountries = cfg.Server.GeoIP.AllowCountries
	}
	geoipCfg.HTTPClient = s.OutboundHTTPClient(5 * time.Minute)
	s.geoip = geoip.New(geoipCfg)

	// Create backup manager (PART 22)
	backupCfg := backup.DefaultConfig()
	backupCfg.CacheDir = cfg.Paths.CacheDir
	backupCfg.DiskThreshold = float64(cfg.Server.Maintenance.Cleanup.DiskThreshold)
	backupCfg.Compliance = cfg.Server.Compliance.Enabled()
	backupCfg.Restore = backup.RestoreLimitsFromConfig(cfg.Server.Restore)
	if cfg.Server.Backup != nil {
		backupCfg.EncryptionPassword = cfg.Server.Backup.Encryption.Password
		if cfg.Server.Backup.Dir != "" {
			backupCfg.Dir = cfg.Server.Backup.Dir
		} else {
			backupCfg.Dir = cfg.Paths.BackupDir
		}
		backupCfg.Retention = backup.RetentionConfigFromConfig(cfg.Server.Backup.Retention)
		backupCfg.Encryption.Enabled = cfg.Server.Backup.Encryption.Enabled
		backupCfg.Encryption.PasswordHint = cfg.Server.Backup.Encryption.PasswordHint
	} else {
		backupCfg.Dir = cfg.Paths.BackupDir
	}
	s.backup = backup.New(backupCfg, version, cfg.Paths.ConfigDir, cfg.Paths.DataDir)
	s.backup.ConfigureTLSFiles(cfg)
	s.backup.ConfigureRemoteDatabase(cfg.Server.Database)
	if err := s.backup.EnsureBackupDir(); err != nil {
		log.Printf("WARNING: backup directory is not ready at startup: %v", err)
	}
	s.backup.SetAuditLogger(func(action string, details map[string]string, success bool) {
		encoded, err := json.Marshal(details)
		if err != nil {
			log.Printf("WARN: backup audit details could not be encoded: %v", err)
			return
		}
		level := "info"
		if !success {
			level = "error"
		}
		s.logAudit(store.AuditEvent{Level: level, Category: "system", Action: action, Source: "scheduler", ActorType: "system", Details: string(encoded), Success: success})
	})
	if appDB := s.handlers.Database(); appDB != nil {
		s.backup.SetSQLiteSnapshotter(appDB.Path(), "data/db/server.db", appDB.Snapshot)
	}
	log.Printf("Backup: configured (dir=%s, retention=%d)", backupCfg.Dir, backupCfg.Retention.MaxBackups)

	// Open users.db. Per AI.md: users.db is separate from server.db for
	// easier backup/restore.
	usersDBPath := filepath.Join(cfg.Paths.DatabaseDir, "users.db")
	usersDB, err := store.OpenSQLiteFile(usersDBPath)
	if err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("opening users database: %w", err)
	}
	s.usersDB = usersDB
	s.backup.SetSQLiteSnapshotter(usersDB.Path(), "data/db/users.db", usersDB.Snapshot)

	// Build the email notifier (PART 17). The notifier is a no-op when SMTP
	// is not available.
	s.notifier = notify.NewWithEventPolicy(
		s.smtp,
		cfg.Server.Branding.Title,
		func() []string {
			active := cfg
			if s.handlers != nil && s.handlers.ConfigSnapshot() != nil {
				active = s.handlers.ConfigSnapshot()
			}
			email := strings.TrimSpace(active.Server.Contact.Admin.Email)
			if email == "" {
				return nil
			}
			return []string{email}
		},
		func(event string) bool {
			active := cfg
			if s.handlers != nil && s.handlers.ConfigSnapshot() != nil {
				active = s.handlers.ConfigSnapshot()
			}
			switch event {
			case "database_error":
				return active.Server.Notifications.DatabaseError.Enabled
			case "disk_low":
				return active.Server.Notifications.DiskLow.Enabled
			}
			return active.Server.Notifications.Email.Events[event]
		},
	)
	s.notifier.SetTemplateDirectory(filepath.Join(cfg.Paths.ConfigDir, "template", "email"))
	s.notifier.SetReplyToResolver(func() string {
		active := cfg
		if s.handlers != nil && s.handlers.ConfigSnapshot() != nil {
			active = s.handlers.ConfigSnapshot()
		}
		return strings.TrimSpace(active.Server.Notifications.Email.ReplyTo)
	})
	s.notifier.SetLanguageResolver(func() string {
		active := cfg
		if s.handlers != nil && s.handlers.ConfigSnapshot() != nil {
			active = s.handlers.ConfigSnapshot()
		}
		return active.Server.I18N.DefaultLanguage
	})
	s.notifier.SetIdentityResolver(func() (string, string) {
		active := cfg
		if s.handlers != nil && s.handlers.ConfigSnapshot() != nil {
			active = s.handlers.ConfigSnapshot()
		}
		fqdn := strings.TrimSpace(active.Server.FQDN)
		if fqdn == "" {
			fqdn = ssl.GetFQDN(config.ProjectName, active.Server.Mode == "development" || active.Server.Mode == "debug")
		}
		if fqdn == "" {
			return "", ""
		}
		scheme := "http"
		if active.Server.SSL.Enabled || active.Server.SSL.LetsEncrypt.Enabled {
			scheme = "https"
		}
		return fqdn, scheme + "://" + fqdn
	})
	if episode, stateErr := readMaintenanceEpisode(cfg.Paths.DataDir); stateErr != nil {
		s.maintenanceStateErr = stateErr
		log.Printf("ERROR: durable maintenance state is unavailable; maintenance remains active: %v", stateErr)
	} else {
		s.maintenanceState = episode
	}
	webhookTargets := func(role string) []notify.WebhookTarget {
		active := cfg
		if s.handlers != nil && s.handlers.ConfigSnapshot() != nil {
			active = s.handlers.ConfigSnapshot()
		}
		return notify.ResolveWebhookTargets(active.Server.Contact, role)
	}
	if database := s.handlers.Database(); database != nil {
		s.notifier.SetWebhookOutbox(database, config.ProjectName, version, webhookTargets)
		s.webhookWorker = notify.NewWebhookOutboxWorker(database, config.ProjectName, webhookTargets, func() (string, string) {
			active := cfg
			if s.handlers != nil && s.handlers.ConfigSnapshot() != nil {
				active = s.handlers.ConfigSnapshot()
			}
			fqdn := strings.TrimSpace(active.Server.FQDN)
			if fqdn == "" {
				fqdn = ssl.GetFQDN(config.ProjectName, active.Server.Mode == "development" || active.Server.Mode == "debug")
			}
			if fqdn == "" {
				return version, ""
			}
			scheme := "http"
			if active.Server.SSL.Enabled || active.Server.SSL.LetsEncrypt.Enabled {
				scheme = "https"
			}
			return version, scheme + "://" + fqdn
		})
	}
	if cfg.RuntimeOverrides != nil {
		if failure, ok := cfg.RuntimeOverrides["startup.update_failure"].(map[string]string); ok {
			s.recordUpdateFailure(failure["version"], errors.New(failure["reason"]))
		}
		if notice, ok := cfg.RuntimeOverrides["startup.windows_rollback_notice"].(map[string]string); ok {
			s.dispatchWindowsRollbackNotice(notice)
		}
	}
	s.dispatchStartupUpdateNotice()
	s.healthMonitor = notify.NewHealthMonitor(s.notifier)
	if s.filesystemMaintenance != nil {
		s.filesystemMaintenance.setExhaustionObserver(s.recordSelfHealingExhausted)
	}
	if database := s.handlers.Database(); database != nil {
		database.SetSelfHealingObserver(s.recordSelfHealingExhausted)
	}

	// Initialize SSL subsystem (PART 15) — secret vault, credential vault,
	// provisioner. The provisioner is built only when SSL is enabled.
	if err := s.initSSL(); err != nil {
		log.Printf("SSL: %v", err)
	}
	if s.secret != nil {
		cookieAge := cfg.Server.Tokens.CookieMaxAgeDuration()
		if cookieAge <= 0 {
			cookieAge = 365 * 24 * time.Hour
		}
		s.handlers.ConfigureOwnerTokens(s.secret, handler.OwnerTokenCookieName, int(cookieAge.Seconds()))
	}
	if cfg.Server.Database.Path != "" || cfg.Server.Database.URL != "" {
		reports, installationSecret, err := securityreport.OpenOnDatabase(s.handlers.Database())
		if err != nil {
			log.Printf("security reports: initialization failed: %v", err)
		} else {
			activeVault, recoveryErr := reports.RecoverEncryptionKeyRotation(cfg.Paths.ConfigDir, s.secret, time.Now().UTC())
			if recoveryErr != nil {
				_ = s.Close()
				return nil, fmt.Errorf("recover encryption key rotation: %w", recoveryErr)
			}
			s.secret = activeVault
			if s.sslVault != nil {
				if err := s.sslVault.ReencryptAll(s.secret); err != nil {
					_ = s.Close()
					return nil, fmt.Errorf("re-encrypt SSL credentials: %w", err)
				}
			}
			if s.secret != nil {
				cookieAge := cfg.Server.Tokens.CookieMaxAgeDuration()
				if cookieAge <= 0 {
					cookieAge = 365 * 24 * time.Hour
				}
				s.handlers.ConfigureOwnerTokens(s.secret, handler.OwnerTokenCookieName, int(cookieAge.Seconds()))
			}
			if len(installationSecret) > 0 {
				s.reportHMACKey = append(s.reportHMACKey[:0], installationSecret...)
				s.rateLimiter.SetIdentityKey(installationSecret)
			}
			s.securityDB = reports
			s.handlers.SetOwnerTokenViewKeys(func() ([]byte, []byte, error) {
				return reports.CookieSigningKeys(time.Now().UTC())
			})
			csrfSecret, secretErr := reports.AppSecretBytes("csrf_token_secret")
			if secretErr != nil {
				_ = s.Close()
				return nil, fmt.Errorf("load CSRF signing secret: %w", secretErr)
			}
			s.csrfSecret = csrfSecret
			if err := securityreport.RecoverInstallationSecretRotation(cfg.Paths.ConfigDir, installationSecret); err != nil {
				_ = s.Close()
				return nil, fmt.Errorf("recover installation secret rotation: %w", err)
			}
			if err := securityreport.AdoptPGPMetadataFromPublicKey(cfg.Paths.ConfigDir, reports); err != nil {
				_ = s.Close()
				return nil, fmt.Errorf("adopt security report PGP metadata: %w", err)
			}
			if err := securityreport.RecoverPGPRotation(cfg.Paths.ConfigDir, reports); err != nil {
				_ = s.Close()
				return nil, fmt.Errorf("recover security report PGP rotation: %w", err)
			}
			if s.secret != nil {
				cfg.Server.Contact = config.ResolveContactDefaults(
					cfg.Server.Contact,
					serverbanner.ResolveFQDN(cfg.Server.Mode),
				)
				s.handlers.ConfigureContact(cfg.Server.Pages.Contact, cfg.Server.Contact, cfg.Web.Security, reports, installationSecret, s.secret, s.smtp, cfg.Paths.ConfigDir)
				s.handlers.ConfigureContactLanguages(cfg.Server.I18N.DefaultLanguage, cfg.Server.I18N.AvailableLanguages)
				_, previousInstallation, previousUntil, stateErr := reports.InstallationSecretState(time.Now().UTC())
				if stateErr != nil {
					_ = s.Close()
					return nil, fmt.Errorf("load installation secret grace state: %w", stateErr)
				}
				if len(previousInstallation) != 0 {
					s.handlers.SetPreviousInstallationSecret(previousInstallation, previousUntil)
				}
				pgpPath := filepath.Join(cfg.Paths.ConfigDir, "security", "pgp.pub.asc")
				if publicKey, readErr := os.ReadFile(pgpPath); readErr == nil {
					if keyErr := s.handlers.ConfigureProjectPGP(string(publicKey)); keyErr != nil {
						log.Printf("security reports: project PGP key is invalid: %v", keyErr)
					}
				} else if !os.IsNotExist(readErr) {
					log.Printf("security reports: could not read project PGP public key: %v", readErr)
				}
			} else {
				log.Printf("security reports: encryption is unavailable")
			}
		}
	}
	// Initialize Tor hidden service (PART 32). Built unconditionally; will
	// silently no-op at Start() time if no tor binary is reachable.
	s.initTor()
	s.handlers.SetContactCaptchaHTTPClient(s.OutboundHTTPClientNoRedirect(5 * time.Second))
	handler.SetTorBackend(s)
	s.initI2P()
	s.handlers.SetI2PHealthBackend(s)
	s.handlers.SetGeoIPHealthBackend(s.geoip)
	s.blocklists = blocklist.NewManager(blocklistRuntimeConfig(cfg, s.trustedProxies, s.OutboundTorHTTPClient(blocklist.SourceFetchTimeout)))
	if err := s.blocklists.Initialize(context.Background()); err != nil {
		log.Printf("WARNING: blocklist initialization degraded: %v", err)
	}
	s.handlers.SetBlocklistHealthBackend(s.blocklists)
	s.vulnerabilityHealth = newDatasetHealth(cfg.Paths.DataDir, cfg.DataDirectory.Trivy.Enabled)
	s.handlers.SetDatasetHealthBackend(s.vulnerabilityHealth)

	// Initialize router
	s.router = s.setupRouter()
	log.Print("INFO: server routes initialized")
	var mountedOperations []swagger.MountedOperation
	if err := chi.Walk(s.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		mountedOperations = append(mountedOperations, swagger.MountedOperation{Method: method, Path: route})
		return nil
	}); err != nil {
		return nil, fmt.Errorf("inventory mounted routes: %w", err)
	}
	s.swagger.ReconcileMountedRoutes(mountedOperations)
	configManager, err := config.NewConfigManagerFromConfig(cfg.Paths, cfg)
	if err != nil {
		return nil, fmt.Errorf("initialize config manager: %w", err)
	}
	s.configManager = configManager
	s.handlers.SetAssetRevision(configManager.AssetRevision())
	if database := s.handlers.Database(); database != nil {
		database.SetRemoteOfflineObserver(func(message string, since time.Time) {
			if s.notifier != nil {
				s.notifier.DatabaseError(since.Format(time.RFC3339), message)
			}
		})
		database.SetRemoteRecoveryObserver(func() error {
			if err := s.initializeSecurityReports(cfg); err != nil {
				return err
			}
			s.recordRemoteDatabaseRecovery(database)
			return nil
		})
		if database.RemoteOffline() {
			since, _, _ := database.RemoteRecoveryStats()
			if s.notifier != nil {
				s.notifier.DatabaseError(since.Format(time.RFC3339), "remote connection probe failed")
			}
		}
	}

	initialized = true
	return s, nil
}

func auditLogFileMode(cfg *config.Config) os.FileMode {
	if cfg == nil {
		return 0o600
	}
	directory, err := os.Stat(cfg.Paths.LogDir)
	if err != nil {
		return 0o600
	}
	return auditLogFileModeForDirectory(cfg, directory.Mode())
}

func auditLogFileModeForDirectory(cfg *config.Config, directoryMode os.FileMode) os.FileMode {
	if cfg == nil || strings.TrimSpace(cfg.Server.Logs.Audit.Group) == "" || directoryMode&os.ModeSetgid == 0 {
		return 0o600
	}
	return 0o640
}

func normalizeListenerPorts(cfg *config.Config) {
	if cfg == nil || cfg.Server.Port == "" {
		return
	}
	ports, err := config.ParsePortSpec(cfg.Server.Port)
	if err != nil {
		return
	}
	if len(ports) == 2 {
		cfg.Server.SSL.Enabled = true
		cfg.Server.HTTPRedirectPort = ""
		if ports[0] > 0 {
			cfg.Server.HTTPRedirectPort = fmt.Sprint(ports[0])
		}
		cfg.Server.HTTPSPort = fmt.Sprint(ports[1])
		if ports[0] == 0 && cfg.Server.SSL.LetsEncrypt.Challenge == string(ssl.HTTP01) {
			if cfg.Sources["ssl.letsencrypt.challenge"] != "" {
				log.Print("WARN: HTTP-01 requires an HTTP listener; using TLS-ALPN-01 for HTTPS-only mode")
			}
			cfg.Server.SSL.LetsEncrypt.Challenge = string(ssl.TLSALPN01)
		}
		return
	}
	if ports[0] == 443 {
		cfg.Server.SSL.Enabled = true
	}
	if cfg.Server.SSL.Enabled {
		cfg.Server.HTTPRedirectPort = ""
		cfg.Server.HTTPSPort = fmt.Sprint(ports[0])
		if cfg.Server.SSL.LetsEncrypt.Challenge == string(ssl.HTTP01) {
			if cfg.Sources["ssl.letsencrypt.challenge"] != "" {
				log.Print("WARN: HTTP-01 requires an HTTP listener; using TLS-ALPN-01 for HTTPS-only mode")
			}
			cfg.Server.SSL.LetsEncrypt.Challenge = string(ssl.TLSALPN01)
		} else if ports[0] == 443 && cfg.Sources["ssl.letsencrypt.challenge"] == "" {
			cfg.Server.SSL.LetsEncrypt.Challenge = string(ssl.TLSALPN01)
		}
	}
}

func (s *Server) rateLimitCredentialID(r *http.Request) string {
	if s == nil || r == nil {
		return ""
	}
	if s.handlers != nil {
		if id := s.handlers.RateLimitCredentialID(r); id != "" {
			return id
		}
	}
	bearer := bearerTokenForRateLimit(r.Header.Get("Authorization"))
	if bearer == "" {
		return ""
	}
	candidate := sha256.Sum256([]byte(bearer))
	for _, configured := range []string{s.metricsTokens.Prometheus, s.metricsTokens.Grafana, s.metricsTokens.Loki} {
		if configured == "" {
			continue
		}
		expected := sha256.Sum256([]byte(configured))
		if subtle.ConstantTimeCompare(candidate[:], expected[:]) == 1 {
			return "token:" + fmt.Sprintf("%x", candidate[:])
		}
	}
	return ""
}

func serverAPIVersion(cfg *config.Config) string {
	if cfg == nil {
		return "v1"
	}
	version := strings.TrimSpace(strings.TrimPrefix(cfg.Server.APIVersion, "/"))
	if len(version) < 2 || version[0] != 'v' || strings.Trim(version[1:], "0") == "" {
		return "v1"
	}
	for _, char := range version[1:] {
		if char < '0' || char > '9' {
			return "v1"
		}
	}
	return version
}

// SMTPConfigFrom applies configured and environment SMTP settings for server
// startup and maintenance email checks.
func SMTPConfigFrom(cfg *config.Config) smtp.Config {
	smtpCfg := smtp.DefaultConfig()
	if cfg != nil {
		email := cfg.Server.Notifications.Email
		smtpCfg.Host = email.SMTP.Host
		smtpCfg.Port = email.SMTP.Port
		smtpCfg.Username = email.SMTP.Username
		smtpCfg.Password = email.SMTP.Password
		smtpCfg.TLS = email.SMTP.TLS.Mode
		smtpCfg.FromName = email.From.Name
		if smtpCfg.FromName == "" {
			smtpCfg.FromName = cfg.Server.Branding.Title
		}
		smtpCfg.FromAddr = email.From.Email
		smtpCfg.FQDN = ssl.GetFQDN(config.ProjectName, cfg.Server.Mode == "development" || cfg.Server.Mode == "debug")
		if smtpCfg.FromAddr == "" && smtpCfg.FQDN != "" {
			smtpCfg.FromAddr = "no-reply@" + smtpCfg.FQDN
		}
	}
	smtp.LoadFromEnv(&smtpCfg)
	return smtpCfg
}

func (s *Server) refreshSMTP(cfg smtp.Config) {
	if s == nil || s.smtp == nil {
		return
	}
	s.smtp.SetConfig(cfg)
	if cfg.FQDN == "" {
		log.Printf("WARNING: email features disabled because no FQDN could be resolved")
		return
	}
	if cfg.Host == "" {
		if host, port, found := s.smtp.AutoDetect(cfg.FQDN); found {
			log.Printf("SMTP: Auto-detected server at %s:%d", host, port)
		} else {
			log.Printf("SMTP: No server found - email features disabled")
		}
		return
	}
	if s.smtp.TestConnection() {
		log.Printf("SMTP: Connected to %s:%d", cfg.Host, cfg.Port)
	} else {
		log.Printf("SMTP: Failed to connect to %s:%d - email features disabled", cfg.Host, cfg.Port)
	}
}

func (s *Server) ensureWebhookSecrets(cfg *config.Config) {
	keys, err := config.EnsureWebhookSecrets(cfg)
	if err != nil {
		log.Printf("WARNING: webhook signing secrets could not be persisted; affected webhooks may be disabled")
		return
	}
	for _, key := range keys {
		details, _ := json.Marshal(map[string]string{"key": key})
		s.logAudit(store.AuditEvent{
			Level: "info", Category: "config", Action: "config.secret_generated", Source: "startup",
			ActorType: "system", TargetType: "config", TargetID: key, Details: string(details), Success: true,
		})
	}
}

func (s *Server) applyConfigReload(change config.ConfigChange) {
	if s == nil || change.Config == nil {
		return
	}
	enforceAuditGroupMode(change.Config, s.startedElevated)
	if s.handlers != nil && s.handlers.DatabaseUnavailable() {
		s.recoverUnavailableDatabase(change.Config)
	}
	s.ensureWebhookSecrets(change.Config)
	if s.backup != nil {
		s.backup.SetCompliance(change.Config.Server.Compliance.Enabled())
		s.backup.SetDiskThreshold(float64(change.Config.Server.Maintenance.Cleanup.DiskThreshold))
		if hasLogConfigChange(change.Changed) || hasBackupTLSConfigChange(change.Changed) {
			s.backup.ConfigureTLSFiles(change.Config)
		}
	}
	if s.filesystemMaintenance != nil {
		maintenance := change.Config.Server.Maintenance.SelfHealing
		if err := s.filesystemMaintenance.updatePolicy(maintenance.RetryInterval, maintenance.MaxAttempts, change.Config.Server.Maintenance.Cleanup); err != nil {
			log.Printf("WARNING: could not apply filesystem maintenance recovery policy reload: %v", err)
		}
	}
	if s.handlers != nil && s.handlers.Database() != nil {
		maintenance := change.Config.Server.Maintenance.SelfHealing
		if err := s.handlers.Database().UpdateSelfHealingPolicy(maintenance.RetryInterval, maintenance.MaxAttempts); err != nil {
			log.Printf("WARNING: could not apply maintenance recovery policy reload: %v", err)
		}
	}
	if s.ipBlocks != nil && hasIPAllowlistChange(change.Changed) {
		removed, err := s.ipBlocks.RemoveAllowlisted(configuredPrefixes(change.Config.Server.Security.Allowlist), time.Now())
		if err != nil {
			log.Printf("WARNING: could not remove allowlisted temporary IP blocks: %v", err)
		} else {
			s.auditUnblockedIPs(removed, "config_file", "allowlisted")
		}
	}
	for _, event := range configReloadAuditEvents(change) {
		s.logAudit(event)
	}
	if s.handlers != nil && s.handlers.Database() != nil {
		auditEnabled := change.Config.Server.Logs.Audit.Enabled == nil || *change.Config.Server.Logs.Audit.Enabled
		database := s.handlers.Database()
		if auditEnabled && strings.TrimSpace(change.Config.Paths.LogDir) != "" && !database.HasAuditLog() {
			if err := database.SetAuditLogWithMode(change.Config.AuditLogPath(), auditLogFileMode(change.Config)); err != nil {
				log.Printf("ERROR: could not enable authoritative audit log after configuration reload: %v", err)
				auditEnabled = false
			}
		}
		database.SetAuditEventPolicy(change.Config.Server.Logs.Audit.Events, change.Config.Server.Logs.Audit.TokenUsage, auditEnabled)
		database.SetAuditIncludeUserAgent(change.Config.Server.Logs.Audit.IncludeUserAgent == nil || *change.Config.Server.Logs.Audit.IncludeUserAgent)
	}
	if s.logManager != nil && hasLogConfigChange(change.Changed) {
		if err := s.logManager.Apply(change.Config); err != nil {
			log.Printf("WARNING: could not apply logging configuration reload: %v", err)
		} else {
			s.logsMu.Lock()
			s.cfg.Server.Logs = change.Config.Server.Logs
			s.logsMu.Unlock()
		}
	}
	if s.scheduler != nil && hasSchedulerConfigChange(change.Changed) {
		s.scheduler.ApplyEnabledSettings(schedulerEnabledSettings(change.Config.Scheduler))
		for task, schedule := range schedulerScheduleSettings(change.Config.Scheduler) {
			if err := s.scheduler.UpdateSchedule(task, schedule); err != nil {
				log.Printf("WARNING: could not apply schedule for %s: %v", task, err)
			}
		}
		applyScheduledTimeoutSettings(s.scheduler, change.Config.Scheduler)
	}
	if s.trustedProxies != nil && hasTrustedProxyConfigChange(change.Changed) {
		if err := s.trustedProxies.Configure(change.Config.Server.TrustedProxies, change.Config.Server.Address); err != nil {
			log.Printf("WARNING: could not apply trusted proxy configuration reload: %v", err)
		}
	}
	if s.blocklists != nil && (hasBlocklistConfigChange(change.Changed) || hasTrustedProxyConfigChange(change.Changed)) {
		if err := s.blocklists.Reconfigure(blocklistRuntimeConfig(change.Config, s.trustedProxies, s.OutboundTorHTTPClient(blocklist.SourceFetchTimeout))); err != nil {
			log.Printf("WARNING: could not apply blocklist configuration reload: %v", err)
		}
	}
	if s.handlers != nil {
		if len(change.HotReload) > 0 || len(change.GracefulReload) > 0 {
			s.handlers.SetConfigSnapshot(change.Config)
		}
		if change.AssetsChanged {
			s.handlers.SetAssetRevision(change.AssetRevision)
		}
	}
	if hasHTTPTimeoutChange(change.GracefulReload) {
		s.replaceHTTPServer(change.Config)
	}
	if hasTorConfigChange(change.GracefulReload) {
		s.restartTorForConfig(change.Config)
		s.syncTorHealthTask(s.torAvailable())
	}
	if s.provisioner != nil && hasACMEConfigChange(change.HotReload) {
		if err := s.applyACMEConfig(change.Config); err != nil {
			log.Printf("WARNING: could not apply ACME configuration reload: %v", err)
		}
	}
	for _, key := range change.GracefulReload {
		if strings.HasPrefix(key, "i2p.") && s.i2p != nil {
			if err := s.i2p.UpdateConfig(context.Background(), i2pConfigFrom(change.Config), s.router); err != nil {
				log.Printf("WARN: could not apply I2P configuration reload: %v", err)
			}
			break
		}
	}
	if hasI2PEnabledConfigChange(change.GracefulReload) && change.Config.Server.I2P != nil {
		s.syncI2PHealthTask(change.Config.Server.I2P.Enabled)
	}
	if len(change.HotReload) == 0 {
		return
	}
	for _, key := range change.HotReload {
		if strings.HasPrefix(key, "notify.email.") {
			s.refreshSMTP(SMTPConfigFrom(change.Config))
			break
		}
	}
	for _, key := range change.HotReload {
		if strings.HasPrefix(key, "limit.") && s.rateLimiter != nil {
			limits := change.Config.Server.RateLimit
			for name, limit := range map[string]config.RateLimitWindow{
				"read": limits.Read, "write": limits.Write, "health": limits.Health,
				"strict": limits.Strict, "auth_failures": limits.AuthFailures,
			} {
				s.rateLimiter.SetLimit(name, limit.Requests, time.Duration(limit.Window)*time.Second)
			}
			if limits.AuthFailures.Window > 0 {
				window := time.Duration(limits.AuthFailures.Window) * time.Second
				s.rateLimiter.SetLimit("auth_failures_prefix", limits.PrefixRequests, window)
				s.rateLimiter.SetLimit("auth_failures_global", limits.GlobalRequests, window)
			}
			s.rateLimiter.SetLimit("global_burst", limits.GlobalBurst, time.Minute)
			break
		}
	}
	for _, key := range change.HotReload {
		if strings.HasPrefix(key, "web.reports.") && s.rateLimiter != nil {
			reports := change.Config.Web.Reports
			s.rateLimiter.SetLimit("reports_minute", reports.RateLimitPerMinute, time.Minute)
			s.rateLimiter.SetLimit("reports_burst", reports.RateLimitPerIPBurst, 10*time.Second)
			break
		}
	}
	log.Printf("Hot-reloaded configuration settings: %s", strings.Join(change.HotReload, ", "))
}

func (s *Server) retryUnavailableDatabase(ctx context.Context) {
	for {
		if s == nil || s.handlers == nil || !s.handlers.DatabaseUnavailable() {
			return
		}
		var cfg *config.Config
		if s.configManager != nil {
			cfg = s.configManager.Current()
		}
		if cfg != nil {
			s.recoverUnavailableDatabase(cfg)
		}
		if s.databaseSelfHealingHealthInfo().Exhausted {
			return
		}
		interval := selfHealingRetryInterval(cfg)
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func selfHealingRetryInterval(cfg *config.Config) time.Duration {
	if cfg != nil {
		if interval, err := time.ParseDuration(cfg.Server.Maintenance.SelfHealing.RetryInterval); err == nil && interval > 0 {
			return interval
		}
	}
	return 30 * time.Second
}

func (s *Server) databaseSelfHealingHealthInfo() model.SelfHealingInfo {
	if s == nil {
		return model.SelfHealingInfo{Enabled: true}
	}
	s.databaseSelfHealingMu.RLock()
	defer s.databaseSelfHealingMu.RUnlock()
	state := model.SelfHealingInfo{
		Enabled:   !s.databaseRecoveryExhausted,
		Exhausted: s.databaseRecoveryExhausted,
		Attempts:  s.databaseRecoveryAttempts,
	}
	if !s.databaseRecoveryLastAttempt.IsZero() {
		value := s.databaseRecoveryLastAttempt.UTC().Format(time.RFC3339)
		state.LastAttempt = &value
	}
	if !s.databaseRecoveryNextAttempt.IsZero() && !state.Exhausted {
		value := s.databaseRecoveryNextAttempt.UTC().Format(time.RFC3339)
		state.NextAttempt = &value
	}
	return state
}

func (s *Server) beginUnavailableDatabaseAttempt(cfg *config.Config) bool {
	maxAttempts := cfg.Server.Maintenance.SelfHealing.MaxAttempts
	s.databaseSelfHealingMu.Lock()
	if s.databaseRecoveryExhausted {
		s.databaseSelfHealingMu.Unlock()
		return false
	}
	if maxAttempts > 0 && s.databaseRecoveryAttempts >= maxAttempts {
		s.databaseRecoveryExhausted = true
		s.databaseRecoveryNextAttempt = time.Time{}
		notify := !s.databaseRecoveryNotified
		s.databaseRecoveryNotified = true
		attempts := s.databaseRecoveryAttempts
		s.databaseSelfHealingMu.Unlock()
		if notify {
			s.recordSelfHealingExhausted(attempts, "database_connection")
		}
		return false
	}
	now := time.Now().UTC()
	s.databaseRecoveryAttempts++
	s.databaseRecoveryLastAttempt = now
	s.databaseRecoveryNextAttempt = now.Add(selfHealingRetryInterval(cfg))
	s.databaseSelfHealingMu.Unlock()
	return true
}

func (s *Server) finishUnavailableDatabaseAttempt(cfg *config.Config) {
	if s == nil || s.handlers == nil {
		return
	}
	if !s.handlers.DatabaseUnavailable() {
		s.databaseSelfHealingMu.Lock()
		s.databaseRecoveryAttempts = 0
		s.databaseRecoveryLastAttempt = time.Time{}
		s.databaseRecoveryNextAttempt = time.Time{}
		s.databaseRecoveryExhausted = false
		s.databaseRecoveryNotified = false
		s.databaseSelfHealingMu.Unlock()
		return
	}
	maxAttempts := cfg.Server.Maintenance.SelfHealing.MaxAttempts
	if maxAttempts <= 0 {
		return
	}
	s.databaseSelfHealingMu.Lock()
	if s.databaseRecoveryAttempts < maxAttempts {
		s.databaseSelfHealingMu.Unlock()
		return
	}
	s.databaseRecoveryExhausted = true
	s.databaseRecoveryNextAttempt = time.Time{}
	notify := !s.databaseRecoveryNotified
	s.databaseRecoveryNotified = true
	attempts := s.databaseRecoveryAttempts
	s.databaseSelfHealingMu.Unlock()
	if notify {
		s.recordSelfHealingExhausted(attempts, "database_connection")
	}
}

func (s *Server) recoverUnavailableDatabase(cfg *config.Config) {
	if s == nil || cfg == nil || s.handlers == nil || !s.handlers.DatabaseUnavailable() {
		return
	}
	s.databaseRecoveryMu.Lock()
	defer s.databaseRecoveryMu.Unlock()
	if !s.handlers.DatabaseUnavailable() {
		return
	}
	if !s.beginUnavailableDatabaseAttempt(cfg) {
		return
	}
	defer s.finishUnavailableDatabaseAttempt(cfg)
	if s.handlers.Database() == nil {
		if err := s.handlers.InitWithDatabase(cfg.Server.Database); err != nil {
			log.Printf("WARNING: configured database connection is still unavailable; retrying")
			return
		}
	}
	database := s.handlers.Database()
	if database == nil {
		log.Printf("WARNING: database recovery did not produce a connection; retrying")
		return
	}
	maintenance := cfg.Server.Maintenance.SelfHealing
	if err := database.UpdateSelfHealingPolicy(maintenance.RetryInterval, maintenance.MaxAttempts); err != nil {
		log.Printf("WARNING: could not apply database recovery policy: %v", err)
		return
	}
	auditEnabled := cfg.Server.Logs.Audit.Enabled == nil || *cfg.Server.Logs.Audit.Enabled
	database.SetAuditEventPolicy(cfg.Server.Logs.Audit.Events, cfg.Server.Logs.Audit.TokenUsage, auditEnabled)
	database.SetAuditIncludeUserAgent(cfg.Server.Logs.Audit.IncludeUserAgent == nil || *cfg.Server.Logs.Audit.IncludeUserAgent)
	if auditEnabled && strings.TrimSpace(cfg.Paths.LogDir) != "" && !database.HasAuditLog() {
		if err := database.SetAuditLogWithMode(cfg.AuditLogPath(), auditLogFileMode(cfg)); err != nil {
			log.Printf("ERROR: could not restore authoritative audit logging after database recovery: %v", err)
			return
		}
	}
	if s.rateLimiter != nil {
		s.rateLimiter.SetBackend(database)
	}
	s.graphql = graphql.NewWithAPIVersion(s.version, database, serverAPIVersion(cfg))
	s.graphql.SetSEOResolver(s.handlers.PageSEO)
	s.setDBWriteObserver()
	if s.backup != nil {
		s.backup.SetSQLiteSnapshotter(database.Path(), "data/db/server.db", database.Snapshot)
	}
	if s.ipBlocks != nil {
		blockManager, err := NewIPBlockManager(database)
		if err != nil {
			log.Printf("WARNING: IP-block persistence remains degraded after database recovery: %v", err)
		} else {
			s.ipBlocks = blockManager
		}
	}
	if s.securityDB == nil {
		if err := s.initializeSecurityReports(cfg); err != nil {
			log.Printf("WARNING: security-report storage remains degraded after database recovery")
			return
		}
	}
	if s.notifier != nil {
		webhookTargets := func(role string) []notify.WebhookTarget {
			active := cfg
			if current := s.handlers.ConfigSnapshot(); current != nil {
				active = current
			}
			return notify.ResolveWebhookTargets(active.Server.Contact, role)
		}
		s.notifier.SetWebhookOutbox(database, config.ProjectName, s.version, webhookTargets)
		s.webhookWorker = notify.NewWebhookOutboxWorker(database, config.ProjectName, webhookTargets, func() (string, string) {
			active := cfg
			if current := s.handlers.ConfigSnapshot(); current != nil {
				active = current
			}
			fqdn := strings.TrimSpace(active.Server.FQDN)
			if fqdn == "" {
				fqdn = ssl.GetFQDN(config.ProjectName, active.Server.Mode == "development" || active.Server.Mode == "debug")
			}
			if fqdn == "" {
				return s.version, ""
			}
			scheme := "http"
			if active.Server.SSL.Enabled || active.Server.SSL.LetsEncrypt.Enabled {
				scheme = "https"
			}
			return s.version, scheme + "://" + fqdn
		})
	}
	if database.RemoteOffline() {
		database.SetRemoteRecoveryObserver(func() error {
			if err := s.initializeSecurityReports(cfg); err != nil {
				return err
			}
			s.recordRemoteDatabaseRecovery(database)
			return nil
		})
	}
	s.handlers.SetDatabaseUnavailable(false)
	log.Printf("INFO: configured database connection recovered")
}

func hasSchedulerConfigChange(keys []string) bool {
	for _, key := range keys {
		if strings.HasPrefix(key, "scheduler.") {
			return true
		}
	}
	return false
}

func hasBlocklistConfigChange(keys []string) bool {
	for _, key := range keys {
		if strings.HasPrefix(key, "security.blocklists") {
			return true
		}
	}
	return false
}

func hasTrustedProxyConfigChange(keys []string) bool {
	for _, key := range keys {
		if strings.HasPrefix(key, "proxy.") || key == "server.address" {
			return true
		}
	}
	return false
}

func blocklistRuntimeConfig(cfg *config.Config, proxies *TrustedProxyManager, outboundClient *http.Client) blocklist.Config {
	if cfg == nil {
		return blocklist.Config{}
	}
	sources := make([]blocklist.Source, 0, len(cfg.Server.Security.Blocklists.ExtraSources))
	for _, source := range cfg.Server.Security.Blocklists.ExtraSources {
		if source.Enabled != nil && !*source.Enabled {
			continue
		}
		sources = append(sources, blocklist.Source{ID: source.ID, Type: blocklist.SourceType(source.Type), URL: source.URL, Format: blocklist.Format(source.Format), Enabled: true})
	}
	result := blocklist.Config{
		Directory:  filepath.Join(cfg.Paths.DataDir, "security", "blocklists"),
		Enabled:    cfg.Server.Security.Blocklists.Enabled,
		AutoUpdate: cfg.Server.Security.Blocklists.AutoUpdate,
		Sources:    sources,
		Trusted: func() []netip.Prefix {
			if proxies == nil {
				return nil
			}
			return proxies.TrustedPrefixes()
		}(),
	}
	if cfg.Server.Tor != nil && cfg.Server.Tor.UseNetwork {
		result.HTTPClient = outboundClient
	}
	return result
}

func hasIPAllowlistChange(keys []string) bool {
	for _, key := range keys {
		if key == "security.allowlist" {
			return true
		}
	}
	return false
}

func configuredPrefixes(entries []config.IPNetworkEntry) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(entries))
	for _, entry := range entries {
		if prefix, err := netip.ParsePrefix(entry.CIDR); err == nil {
			prefixes = append(prefixes, prefix.Masked())
		}
	}
	return prefixes
}

func (s *Server) auditUnblockedIPs(blocks []store.IPBlock, source, reason string) {
	for _, block := range blocks {
		details, _ := json.Marshal(map[string]string{"ip": block.IP, "reason": reason})
		s.logAudit(store.AuditEvent{Level: "info", Category: "security", Action: "security.ip_unblocked", Source: source, ActorType: "system", TargetType: "ip", TargetID: block.IP, Details: string(details), Success: true})
	}
}

func schedulerEnabledSettings(schedulerValues map[string]interface{}) map[string]bool {
	settings := make(map[string]bool)
	for id, value := range schedulerValues {
		item, _ := value.(map[string]interface{})
		if enabled, ok := item["enabled"].(bool); ok {
			settings[id] = enabled
		}
	}
	return settings
}

func schedulerScheduleSettings(schedulerValues map[string]interface{}) map[string]string {
	schedules := make(map[string]string)
	for id, value := range schedulerValues {
		item, _ := value.(map[string]interface{})
		if schedule, ok := item["schedule"].(string); ok && scheduler.ValidateSchedule(schedule) == nil {
			schedules[id] = schedule
		}
	}
	return schedules
}

func schedulerTimeoutSettings(schedulerValues map[string]interface{}) (map[string]time.Duration, error) {
	timeouts := make(map[string]time.Duration)
	for id, value := range schedulerValues {
		item, _ := value.(map[string]interface{})
		text, exists := item["timeout"]
		if !exists {
			continue
		}
		timeoutText, ok := text.(string)
		if !ok {
			return nil, fmt.Errorf("scheduler task %s timeout must be a duration string", id)
		}
		timeout, err := time.ParseDuration(strings.TrimSpace(timeoutText))
		if err != nil || timeout < 10*time.Second {
			return nil, fmt.Errorf("scheduler task %s timeout must be at least 10s", id)
		}
		timeouts[id] = timeout
	}
	return timeouts, nil
}

func applyScheduledTimeoutSettings(sched *scheduler.Scheduler, schedulerValues map[string]interface{}) {
	if sched == nil {
		return
	}
	settings, err := schedulerTimeoutSettings(schedulerValues)
	if err != nil {
		log.Printf("WARNING: could not load scheduler timeout settings: %v", err)
		return
	}
	for _, task := range sched.GetTasks() {
		if err := sched.UpdateTimeout(task.ID, 0); err != nil {
			log.Printf("WARNING: could not reset timeout for %s: %v", task.Name, err)
		}
	}
	for task, timeout := range settings {
		if err := sched.UpdateTimeout(task, timeout); err != nil {
			log.Printf("WARNING: could not apply timeout for %s: %v", task, err)
		}
	}
}

func (s *Server) addI2PHealthTask() {
	if s.scheduler == nil {
		return
	}
	if _, exists := s.scheduler.GetTask("i2p_health"); exists {
		return
	}
	s.scheduler.AddTask("i2p_health", "@every 10m", true, func(ctx context.Context) error {
		if s.i2p == nil {
			return nil
		}
		return s.i2p.HealthCheck(ctx)
	})
}

func (s *Server) syncTorHealthTask(available bool) {
	if s.scheduler == nil {
		return
	}
	if !available {
		s.scheduler.RemoveTask("tor_health")
		return
	}
	if _, exists := s.scheduler.GetTask("tor_health"); !exists {
		s.scheduler.AddTask("tor_health", "@every 10m", true, func(ctx context.Context) error {
			s.torMu.Lock()
			defer s.torMu.Unlock()
			if s.tor == nil {
				return nil
			}
			return s.tor.HealthCheck(ctx)
		})
	}
	applyScheduledTaskSettings(s.scheduler, s.cfg.Scheduler, "tor_health")
}

func (s *Server) syncI2PHealthTask(enabled bool) {
	if s.scheduler == nil {
		return
	}
	if !enabled {
		s.scheduler.RemoveTask("i2p_health")
		return
	}
	s.addI2PHealthTask()
	applyScheduledTaskSettings(s.scheduler, s.cfg.Scheduler, "i2p_health")
}

func applyScheduledTaskSettings(sched *scheduler.Scheduler, schedulerValues map[string]interface{}, taskName string) {
	if value, ok := schedulerEnabledSettings(schedulerValues)[taskName]; ok {
		if value {
			sched.EnableTask(taskName)
		} else {
			sched.DisableTask(taskName)
		}
	}
	if schedule, ok := schedulerScheduleSettings(schedulerValues)[taskName]; ok {
		if err := sched.UpdateSchedule(taskName, schedule); err != nil {
			log.Printf("WARNING: could not apply %s schedule: %v", taskName, err)
		}
	}
	if timeouts, err := schedulerTimeoutSettings(schedulerValues); err == nil {
		if timeout, ok := timeouts[taskName]; ok {
			if err := sched.UpdateTimeout(taskName, timeout); err != nil {
				log.Printf("WARNING: could not apply %s timeout: %v", taskName, err)
			}
		} else if err := sched.UpdateTimeout(taskName, 0); err != nil {
			log.Printf("WARNING: could not reset %s timeout: %v", taskName, err)
		}
	}
}

func hasI2PEnabledConfigChange(keys []string) bool {
	for _, key := range keys {
		if key == "i2p.enabled" {
			return true
		}
	}
	return false
}

func (s *Server) torAvailable() bool {
	s.torMu.Lock()
	defer s.torMu.Unlock()
	return s.torEnabled.Load() && s.tor != nil && s.tor.Available()
}

func hasLogConfigChange(keys []string) bool {
	for _, key := range keys {
		if strings.HasPrefix(key, "logging.") || strings.HasPrefix(key, "metric.") {
			return true
		}
	}
	return false
}

func hasBackupTLSConfigChange(keys []string) bool {
	for _, key := range keys {
		if strings.HasPrefix(key, "cache.tls_") || strings.HasPrefix(key, "ssl.") {
			return true
		}
	}
	return false
}

func hasACMEConfigChange(keys []string) bool {
	for _, key := range keys {
		if strings.HasPrefix(key, "ssl.letsencrypt.") {
			return true
		}
	}
	return false
}

func (s *Server) applyACMEConfig(cfg *config.Config) error {
	if s == nil || s.provisioner == nil || cfg == nil {
		return nil
	}
	credentials, err := secret.ProtectDNSCredentials(cfg.Paths.ConfigDir, s.secret, cfg.Server.SSL.LetsEncrypt.DNSCredentials)
	if err != nil {
		return fmt.Errorf("protecting DNS credentials: %w", err)
	}
	if cfg.Server.SSL.LetsEncrypt.Challenge == string(ssl.DNS01) {
		if err := ssl.ValidateDNSCredentials(s.sslDNSProviderFor(cfg), credentials); err != nil {
			return fmt.Errorf("validating DNS provider credentials: %w", err)
		}
	}
	dataDir := cfg.Server.SSL.DataDir
	if dataDir == "" {
		dataDir = filepath.Join(cfg.Paths.DataDir, "ssl")
	}
	caDir := lego.LEDirectoryProduction
	if cfg.Server.SSL.LetsEncrypt.Staging {
		caDir = lego.LEDirectoryStaging
	}
	email := cfg.Server.SSL.LetsEncrypt.Email
	if email == "" {
		if fqdn := ssl.GetFQDN(config.ProjectName, cfg.Server.Mode == "development" || cfg.Server.Mode == "debug"); fqdn != "" {
			email = "noreply@" + fqdn
		}
	}
	return s.provisioner.UpdateConfig(ssl.ProvisionerConfig{
		DataDir: dataDir, Email: email,
		Challenge:   ssl.ChallengeType(cfg.Server.SSL.LetsEncrypt.Challenge),
		DNSProvider: s.sslDNSProviderFor(cfg), DNSCredentials: credentials,
		CADirURL: caDir, HTTPPort: cfg.Server.HTTPRedirectPort, TLSPort: cfg.Server.HTTPSPort,
	})
}

func hasHTTPTimeoutChange(keys []string) bool {
	for _, key := range keys {
		switch key {
		case "limit.max_body_size", "limit.max_active_requests", "limit.timeout.read", "limit.timeout.write":
			return true
		}
	}
	return false
}

func hasTorConfigChange(keys []string) bool {
	for _, key := range keys {
		if strings.HasPrefix(key, "tor.") {
			return true
		}
	}
	return false
}

func httpServerForConfig(cfg *config.Config, handler http.Handler, addr string) *http.Server {
	timeouts := httpTimeoutsForConfig(cfg)
	return &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: timeouts.ReadHeader, IdleTimeout: timeouts.Idle}
}

func httpTimeoutsForConfig(cfg *config.Config) ssl.HTTPTimeouts {
	timeouts := ssl.HTTPTimeouts{Read: 30 * time.Second, Write: 30 * time.Second, Idle: 120 * time.Second, ReadHeader: 10 * time.Second, Stall: 60 * time.Second}
	if cfg == nil {
		return timeouts
	}
	limits := cfg.Limit
	if value, err := time.ParseDuration(limits.Timeout.Read); err == nil && value > 0 {
		timeouts.Read = value
	}
	if value, err := time.ParseDuration(limits.Timeout.Write); err == nil && value > 0 {
		timeouts.Write = value
	}
	return timeouts
}

func (s *Server) replaceHTTPServer(cfg *config.Config) {
	s.httpMu.Lock()
	if s.httpStopping {
		s.httpMu.Unlock()
		return
	}
	if s.sslTimeoutUpdates != nil {
		updates := s.sslTimeoutUpdates
		timeouts := httpTimeoutsForConfig(cfg)
		select {
		case updates <- timeouts:
		default:
			select {
			case <-updates:
			default:
			}
			updates <- timeouts
		}
		s.httpMu.Unlock()
		return
	}
	defer s.httpMu.Unlock()
	if s.httpListeners == nil || s.httpServer == nil {
		return
	}
	previous := s.httpServer
	next := httpServerForConfig(cfg, s.router, previous.Addr)
	nextListener := s.httpListeners.NewListener()
	s.httpServer = next
	go func() {
		if err := next.Serve(nextListener); err != nil && err != http.ErrServerClosed {
			log.Printf("WARNING: reloaded HTTP server stopped: %v", err)
		}
	}()
	s.httpListeners.Switch(nextListener)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := previous.Shutdown(ctx); err != nil {
			log.Printf("WARNING: previous HTTP server shutdown: %v", err)
		}
	}()
}

// initTor builds the Tor hidden-service wrapper and applies tor.enabled.
func (s *Server) initTor() {
	s.torEnabled.Store(s.cfg != nil && s.cfg.Server.Tor != nil && s.cfg.Server.Tor.Enabled)
	s.tor = s.newTorService(s.cfg)
	s.syncTorHealthTask(s.torAvailable())
	s.updateTorMetrics()
}

func (s *Server) newTorService(serverConfig *config.Config) *tor.Service {
	torConfig := torConfigFrom(serverConfig)
	torConfig.OnionAddressChanged = s.auditTorAddressRegenerated
	return tor.New(torConfig)
}

func (s *Server) updateTorMetrics() {
	if s == nil || s.metrics == nil {
		return
	}
	if s.tor == nil {
		s.metrics.SetTorStatus(false, false, false)
		return
	}
	if !s.torEnabled.Load() {
		s.metrics.SetTorStatus(false, false, false)
		return
	}
	running := s.tor.IsRunning()
	s.metrics.SetTorStatus(s.tor.Available(), running, running)
}

func (s *Server) refreshMetricsState() {
	if s == nil || s.metrics == nil {
		return
	}
	if s.logManager != nil {
		s.metrics.SetRemoteLogDroppedEvents(s.logManager.RemoteLokiDropped(), s.logManager.RemoteSyslogDropped())
	}
	s.updateTorMetrics()
	if s.handlers == nil {
		return
	}
	db := s.handlers.Database()
	if db == nil {
		return
	}
	stats := db.ConnectionStats()
	s.metrics.SetDBConnections(stats.OpenConnections, stats.InUse)
	if primary, linked, err := db.ActiveOwnerTokenCounts(time.Now().UTC()); err == nil {
		s.metrics.SetOwnerTokensActive(primary, linked)
	}
}

func (s *Server) metricsServiceHandler(service, token string) http.Handler {
	serviceHandler := s.metrics.ServiceHandler(service, token, s.metricsAllowUnauth)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.metricsAllowUnauth || metricsBearerAuthorized(r, token) {
			s.refreshMetricsState()
		}
		serviceHandler.ServeHTTP(w, r)
	})
}

func metricsBearerAuthorized(r *http.Request, token string) bool {
	if token == "" {
		return false
	}
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return false
	}
	provided := strings.TrimPrefix(header, "Bearer ")
	return len(provided) == len(token) && subtle.ConstantTimeCompare([]byte(provided), []byte(token)) == 1
}

func torConfigFrom(serverConfig *config.Config) tor.Config {
	cfg := tor.DefaultConfig()
	if serverConfig == nil {
		return cfg
	}
	if c := serverConfig.Server.Tor; c != nil {
		if c.Binary != "" {
			cfg.Binary = c.Binary
		}
		if c.VirtualPort != 0 {
			cfg.VirtualPort = c.VirtualPort
		}
		if c.BootstrapTimeout != "" {
			if d, err := time.ParseDuration(c.BootstrapTimeout); err == nil {
				cfg.BootstrapTimeout = d
			}
		}
		if c.StartupTimeout != "" {
			if d, err := time.ParseDuration(c.StartupTimeout); err == nil {
				cfg.StartupTimeout = d
			}
		}
		if c.SafeLogging != nil {
			cfg.SafeLogging = *c.SafeLogging
		}
		cfg.UseNetwork = c.UseNetwork
		cfg.MaxCircuits = c.MaxCircuits
		if c.CircuitTimeout != "" {
			if d, err := time.ParseDuration(c.CircuitTimeout); err == nil {
				cfg.CircuitTimeout = d
			}
		}
		cfg.MaxStreamsPerCircuit = c.MaxStreamsPerCircuit
		if c.CloseCircuitOnStreamLimit != nil {
			cfg.CloseCircuitOnStreamLimit = *c.CloseCircuitOnStreamLimit
		}
		cfg.BandwidthRate = c.BandwidthRate
		cfg.BandwidthBurst = c.BandwidthBurst
		cfg.MaxMonthlyBandwidth = c.MaxMonthlyBandwidth
		cfg.NumIntroPoints = c.NumIntroPoints
		cfg.Debug = c.Debug
	}
	cfg.ConfigDir = filepath.Join(serverConfig.Paths.ConfigDir, "tor")
	cfg.DataDir = filepath.Join(serverConfig.Paths.DataDir, "tor")
	return cfg
}

func (s *Server) initI2P() {
	s.i2p = i2p.New(i2pConfigFrom(s.cfg))
	s.syncI2PHealthTask(s.cfg.Server.I2P != nil && s.cfg.Server.I2P.Enabled)
}

func i2pConfigFrom(cfg *config.Config) i2p.Config {
	result := i2p.DefaultConfig()
	if cfg == nil {
		return result
	}
	if configured := cfg.Server.I2P; configured != nil {
		result.Enabled = configured.Enabled
		result.Expose = configured.Expose
		result.Binary = configured.Binary
		result.SAMAddress = configured.SAMAddress
		result.VirtualPort = configured.VirtualPort
		result.InboundLength = configured.InboundLength
		result.OutboundLength = configured.OutboundLength
		result.InboundQuantity = configured.InboundQuantity
		result.OutboundQuantity = configured.OutboundQuantity
		result.SignatureType = configured.SignatureType
		if timeout, err := time.ParseDuration(configured.BootstrapTimeout); err == nil {
			result.BootstrapTimeout = timeout
		}
	}
	result.ConfigDir = cfg.Paths.ConfigDir
	result.DataDir = cfg.Paths.DataDir
	result.LogDir = cfg.Paths.LogDir
	return result
}

// I2PHealthInfo exposes the eepsite state without disclosing private paths.
func (s *Server) I2PHealthInfo() model.I2PInfo {
	if s == nil || s.i2p == nil {
		return model.I2PInfo{Status: "disabled", State: "disabled", Provider: "none"}
	}
	info := s.i2p.Info()
	if info.State == "no_provider" || (info.State == "starting" && info.Provider == "none") {
		info.Enabled = false
		info.Running = false
		info.Status = "disabled"
		info.Hostname = ""
	}
	activeConfig := s.cfg
	if s.handlers != nil && s.handlers.ConfigSnapshot() != nil {
		activeConfig = s.handlers.ConfigSnapshot()
	}
	if activeConfig == nil || activeConfig.Server.I2P == nil || !activeConfig.Server.I2P.Expose {
		info.Hostname = ""
	}
	return model.I2PInfo{
		Enabled: info.Enabled, Running: info.Running, Status: info.Status,
		State: info.State, Hostname: info.Hostname, Provider: info.Provider,
	}
}

// initSSL wires the secrets file, DNS credential vault, and (when
// enabled in config) the ACME provisioner. Errors are non-fatal — HTTPS just
// stays disabled if any step fails.
func (s *Server) initSSL() error {
	sealer, operatorToken, generated, err := secret.LoadOrCreateWithOperator(s.cfg.Paths.ConfigDir)
	if err != nil {
		return fmt.Errorf("loading secrets: %w", err)
	}
	s.secret = sealer
	metricTokens, metricGenerated, err := secret.LoadOrCreateMetricsTokens(s.cfg.Paths.ConfigDir)
	if err != nil {
		return fmt.Errorf("loading metrics credentials: %w", err)
	}
	generated = append(generated, metricGenerated...)
	s.metricsTokens = config.MetricsTokensConfig{Prometheus: metricTokens["prometheus"], Grafana: metricTokens["grafana"], Loki: metricTokens["loki"]}
	if s.cfg.Server.Metrics != nil {
		s.cfg.Server.Metrics.Auth.Tokens = s.metricsTokens
		cfg := metrics.DefaultConfig()
		cfg.Enabled = s.cfg.Server.Metrics.Enabled
		cfg.IncludeSystem = s.cfg.Server.Metrics.IncludeSystem
		cfg.IncludeRuntime = s.cfg.Server.Metrics.IncludeRuntime
		s.metrics = metrics.New(cfg, s.version, s.commitID, s.buildDate)
		s.setLokiDeliveryStatusProvider()
		s.setDBWriteObserver()
		if s.rateLimiter != nil {
			s.rateLimiter.SetMetrics(s.metrics)
		}
		if db := s.handlers.Database(); db != nil {
			if stats, err := db.GetStats(); err == nil {
				s.metrics.SetCatalogManPages(stats.TotalPages)
			}
		}
		if s.scheduler != nil {
			s.scheduler.SetObserver(serverSchedulerObserver{metrics: s.metrics, onFinish: s.resetSchedulerFailureNotification})
		}
		s.metricsAllowUnauth = s.cfg.Server.Metrics.Auth.AllowUnauthenticated
	}
	s.refreshMetricsState()
	if s.handlers != nil {
		s.handlers.ConfigureOperatorToken(operatorToken)
	}
	for _, key := range generated {
		if key == "server.operator_token" {
			s.startupSetupToken = operatorToken
		}
		if s.handlers != nil {
			if db := s.handlers.Database(); db != nil {
				s.recordAudit(store.AuditEvent{Level: "info", Category: "config", Action: "config.secret_generated", ActorType: "system", TargetType: "config", TargetID: key, Details: fmt.Sprintf(`{"key":%q}`, key), Success: true})
			}
		}
	}
	if s.usersDB != nil {
		v, err := ssl.NewVault(s.usersDB, sealer)
		if err != nil {
			return fmt.Errorf("ssl vault: %w", err)
		}
		s.sslVault = v
	}
	dnsCredentials, err := secret.ProtectDNSCredentials(s.cfg.Paths.ConfigDir, sealer, s.cfg.Server.SSL.LetsEncrypt.DNSCredentials)
	if err != nil {
		return fmt.Errorf("protecting DNS credentials: %w", err)
	}
	s.cfg.Server.SSL.LetsEncrypt.DNSCredentials = dnsCredentials
	if s.cfg.Server.SSL.LetsEncrypt.Challenge == string(ssl.DNS01) {
		if err := ssl.ValidateDNSCredentials(s.cfg.Server.SSL.LetsEncrypt.DNSProvider, dnsCredentials); err != nil {
			return fmt.Errorf("validating DNS provider credentials: %w", err)
		}
	}

	if !s.cfg.Server.SSL.Enabled {
		return nil
	}

	caDir := lego.LEDirectoryProduction
	if s.cfg.Server.SSL.LetsEncrypt.Staging {
		caDir = lego.LEDirectoryStaging
	}

	dataDir := s.cfg.Server.SSL.DataDir
	if dataDir == "" {
		dataDir = s.cfg.Paths.DataDir + "/ssl"
	}
	provCfg := ssl.ProvisionerConfig{
		DataDir:        dataDir,
		Email:          s.cfg.Server.SSL.LetsEncrypt.Email,
		Challenge:      ssl.ChallengeType(s.cfg.Server.SSL.LetsEncrypt.Challenge),
		DNSProvider:    s.sslDNSProvider(),
		DNSCredentials: s.cfg.Server.SSL.LetsEncrypt.DNSCredentials,
		CADirURL:       caDir,
		HTTPPort:       s.cfg.Server.HTTPRedirectPort,
		TLSPort:        s.cfg.Server.HTTPSPort,
	}
	if provCfg.Email == "" {
		// Static cert deployments don't need ACME; provisioner is still
		// useful for serving the cert via GetCertificate.
		if fqdn := ssl.GetFQDN(config.ProjectName, s.cfg.Server.Mode == "development" || s.cfg.Server.Mode == "debug"); fqdn != "" {
			provCfg.Email = "noreply@" + fqdn
		}
	}

	prov, err := ssl.NewProvisioner(provCfg, s.sslVault)
	if err != nil {
		return fmt.Errorf("ssl provisioner: %w", err)
	}
	s.provisioner = prov

	if cert, key := s.cfg.Server.SSL.Cert, s.cfg.Server.SSL.Key; cert != "" && key != "" {
		if err := prov.LoadStaticCert(cert, key); err != nil {
			log.Printf("SSL: static cert %s: %v", cert, err)
		} else {
			log.Printf("SSL: loaded operator-provided cert from %s", cert)
		}
	}
	return nil
}

func (s *Server) setLokiDeliveryStatusProvider() {
	if s == nil || s.metrics == nil {
		return
	}
	s.metrics.SetLokiDeliveryStatusProvider(func() metrics.LokiDeliveryStatus {
		if s.logManager == nil {
			return metrics.LokiDeliveryStatus{State: "disabled"}
		}
		enabled, state, queueDepth, lastSuccess, failureCode := s.logManager.RemoteLokiStatus()
		return metrics.LokiDeliveryStatus{
			Enabled: enabled, State: state, QueueDepth: queueDepth,
			LastSuccessAt: lastSuccess, LastFailureCode: failureCode,
		}
	})
}

// TorAvailable / TorRunning / TorOnionAddress satisfy the handler package's
// TorBackend interface, mirroring the *tor.Service accessors so /healthz and
// /admin/server/network/tor both surface the live status.
func (s *Server) TorAvailable() bool { return s.tor != nil && s.tor.Available() }

func (s *Server) TorStatus() string {
	if s == nil || s.tor == nil {
		return "disabled"
	}
	return s.tor.Status()
}
func (s *Server) TorRunning() bool { return s.TorStatus() == "healthy" }
func (s *Server) TorOnionAddress() string {
	if s == nil || s.tor == nil {
		return ""
	}
	return s.tor.OnionAddress()
}

// OutboundHTTPClient is the canonical client for app-determined outbound
// requests. It consults the active Tor setting for each request and never
// falls back to clearnet when Tor routing is enabled but unavailable.
func (s *Server) OutboundHTTPClient(timeout time.Duration) *http.Client {
	return s.outboundHTTPClient(timeout, false, false)
}

// OutboundTorHTTPClient always uses Tor and fails if its SOCKS listener is unavailable.
func (s *Server) OutboundTorHTTPClient(timeout time.Duration) *http.Client {
	return s.outboundHTTPClient(timeout, true, true)
}

// OutboundHTTPClientNoRedirect rejects redirects for destinations with fixed endpoints.
func (s *Server) OutboundHTTPClientNoRedirect(timeout time.Duration) *http.Client {
	return s.outboundHTTPClient(timeout, false, true)
}

func (s *Server) outboundHTTPClient(timeout time.Duration, forceTor, noRedirect bool) *http.Client {
	client := &http.Client{
		Timeout:   timeout,
		Transport: serverOutboundRoundTripper{server: s, forceTor: forceTor},
	}
	if noRedirect {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return client
}

type serverOutboundRoundTripper struct {
	server   *Server
	forceTor bool
}

func (r serverOutboundRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	if r.server == nil || (!r.forceTor && !r.server.outboundTorEnabled()) {
		return http.DefaultTransport.RoundTrip(request)
	}
	if r.server.tor == nil || !r.server.tor.IsRunning() {
		return nil, errors.New("outbound Tor routing is enabled but the Tor SOCKS listener is unavailable")
	}
	transport, err := r.server.tor.HTTPTransport()
	if err != nil {
		return nil, fmt.Errorf("create Tor outbound transport: %w", err)
	}
	defer transport.CloseIdleConnections()
	return transport.RoundTrip(request)
}

func (s *Server) outboundTorEnabled() bool {
	if s == nil {
		return false
	}
	cfg := s.cfg
	if s.handlers != nil {
		if snapshot := s.handlers.ConfigSnapshot(); snapshot != nil {
			cfg = snapshot
		}
	}
	return cfg != nil && cfg.Server.Tor != nil && cfg.Server.Tor.UseNetwork
}

// sslDNSProvider returns the configured DNS-01 provider name. The current
// config schema only stores one provider id; future expansion can route per
// domain. Empty string means dns-01 is not configured.
func (s *Server) sslDNSProvider() string {
	return s.sslDNSProviderFor(s.cfg)
}

func (s *Server) sslDNSProviderFor(cfg *config.Config) string {
	if s == nil {
		return ""
	}
	if cfg != nil {
		if configured := cfg.Server.SSL.LetsEncrypt.DNSProvider; configured != "" {
			return configured
		}
	}
	if s.sslVault == nil {
		return ""
	}
	names, err := s.sslVault.List()
	if err != nil || len(names) == 0 {
		return ""
	}
	// Prefer the first non-manual provider so credentialed automation wins
	// over the manual fallback.
	for _, n := range names {
		if n != ssl.Manual {
			return n
		}
	}
	return names[0]
}

func mustDuration(value string, fallback time.Duration) time.Duration {
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return fallback
	}
	return duration
}

func diskVolumeKey(directory string, partitions []disk.PartitionStat) string {
	absDirectory, err := filepath.Abs(directory)
	if err != nil {
		return filepath.Clean(directory)
	}
	bestMount := ""
	bestKey := ""
	for _, partition := range partitions {
		mount, err := filepath.Abs(partition.Mountpoint)
		if err != nil {
			continue
		}
		relative, err := filepath.Rel(mount, absDirectory)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			continue
		}
		if len(mount) > len(bestMount) {
			bestMount = mount
			bestKey = partition.Device
			if bestKey == "" {
				bestKey = mount
			}
		}
	}
	if bestKey == "" {
		return absDirectory
	}
	return bestKey
}

func (s *Server) cleanupDiskPressure() {
	if s == nil {
		return
	}
	active := s.cfg
	if s.handlers != nil && s.handlers.ConfigSnapshot() != nil {
		active = s.handlers.ConfigSnapshot()
	}
	if active == nil {
		return
	}
	backupDir := active.Paths.BackupDir
	if active.Server.Backup != nil && strings.TrimSpace(active.Server.Backup.Dir) != "" {
		backupDir = active.Server.Backup.Dir
	}
	directories := []string{active.Paths.ConfigDir, active.Paths.DataDir, active.Paths.DatabaseDir, active.Paths.LogDir, backupDir}
	before := diskFreeSnapshot(directories)
	retentionDays := active.Server.Maintenance.Cleanup.LogRetentionDays
	if retentionDays < 1 {
		retentionDays = 7
	}
	if s.logManager != nil {
		if _, err := s.logManager.CleanupArchivedLogs(retentionDays); err != nil {
			log.Printf("WARNING: disk-pressure log cleanup failed: %v", err)
		}
	}
	if s.backup != nil {
		if err := s.backup.ApplyRetention(); err != nil {
			log.Printf("WARNING: disk-pressure backup cleanup failed: %v", err)
		}
	}
	after := diskFreeSnapshot(directories)
	var freed uint64
	for volume, previous := range before {
		if current, ok := after[volume]; ok && current > previous {
			freed += current - previous
		}
	}
	log.Printf("INFO: disk-pressure cleanup freed %d bytes", freed)
}

func diskFreeSnapshot(directories []string) map[string]uint64 {
	partitions, err := disk.Partitions(false)
	if err != nil {
		return nil
	}
	free := make(map[string]uint64)
	for _, directory := range directories {
		if strings.TrimSpace(directory) == "" {
			continue
		}
		usage, err := disk.Usage(directory)
		if err != nil {
			continue
		}
		key := diskVolumeKey(directory, partitions)
		if current, exists := free[key]; !exists || usage.Free < current {
			free[key] = usage.Free
		}
	}
	return free
}

// registerScheduledTasks registers default scheduled tasks per PART 19.
func (s *Server) registerScheduledTasks() {
	s.scheduler.AddTask("webhook_delivery", "@every 1m", true, func(ctx context.Context) error {
		if s.webhookWorker == nil {
			return nil
		}
		return s.webhookWorker.Run(ctx)
	})
	s.scheduler.AddTask("update_check", "0 6 * * *", true, func(ctx context.Context) error {
		return s.runUpdateCheck(ctx, true)
	})
	s.scheduler.AddTask("cve_update", "0 5 * * *", true, func(ctx context.Context) error {
		active := s.cfg
		if snapshot := s.handlers.ConfigSnapshot(); snapshot != nil {
			active = snapshot
		}
		cveDir := filepath.Join(active.Paths.DataDir, "security", "cve")
		nvd := &vulnerabilitydata.NVDUpdater{Config: vulnerabilitydata.NVDConfig{
			Source: active.DataDirectory.CVE.Source,
			Dir:    cveDir,
		}}
		var updateErr error
		if err := nvd.Update(ctx); err != nil {
			s.vulnerabilityHealth.MarkFailure("cve_nvd", filepath.Join(cveDir, "nvd.json"))
			updateErr = errors.Join(updateErr, fmt.Errorf("update NVD vulnerability data: %w", err))
		} else {
			s.vulnerabilityHealth.RefreshFromFiles("cve_nvd", filepath.Join(cveDir, "nvd.json"), filepath.Join(cveDir, "nvd.last_updated"))
		}
		if active.DataDirectory.Trivy.Enabled {
			securityDir := filepath.Join(active.Paths.DataDir, "security")
			trivy := &vulnerabilitydata.TrivyUpdater{Config: vulnerabilitydata.TrivyConfig{
				Source: active.DataDirectory.Trivy.Source,
				Dir:    securityDir,
			}}
			if _, err := trivy.Update(ctx); err != nil {
				s.vulnerabilityHealth.MarkFailure("trivy_db", filepath.Join(securityDir, "trivy", "trivy.db"))
				updateErr = errors.Join(updateErr, fmt.Errorf("update Trivy vulnerability data: %w", err))
			} else {
				s.vulnerabilityHealth.RefreshFromFiles("trivy_db", filepath.Join(securityDir, "trivy", "trivy.db"), filepath.Join(securityDir, "trivy.last_updated"))
			}
		}
		return updateErr
	})
	s.scheduler.AddTask("public_ip_refresh", "@every 12h", true, func(ctx context.Context) error {
		return s.refreshPublicIPs(ctx)
	})
	s.scheduler.AddTask("database_check", "@every 1m", true, func(ctx context.Context) error {
		if s.handlers == nil {
			return nil
		}
		database := s.handlers.Database()
		if database == nil || s.healthMonitor == nil {
			return nil
		}
		active := s.cfg
		if snapshot := s.handlers.ConfigSnapshot(); snapshot != nil {
			active = snapshot
		}
		if !active.Server.Notifications.DatabaseError.Enabled {
			return nil
		}
		probeContext, cancel := context.WithTimeout(ctx, 2*time.Second)
		writeErr := database.PingWriteContext(probeContext)
		cancel()
		if writeErr == nil {
			probeContext, cancel = context.WithTimeout(ctx, 2*time.Second)
			writeErr = database.PingContext(probeContext)
			cancel()
		}
		s.healthMonitor.DatabaseProbe(time.Now().UTC(), writeErr,
			active.Server.Notifications.DatabaseError.Failures,
			mustDuration(active.Server.Notifications.DatabaseError.Repeat, 24*time.Hour))
		return nil
	})
	s.scheduler.AddTask("disk_check", "@every 5m", true, func(ctx context.Context) error {
		if s.healthMonitor == nil || s.handlers == nil {
			return nil
		}
		active := s.cfg
		if snapshot := s.handlers.ConfigSnapshot(); snapshot != nil {
			active = snapshot
		}
		if !active.Server.Notifications.DiskLow.Enabled {
			return nil
		}
		paths := []string{active.Paths.DataDir, active.Paths.LogDir, active.Paths.BackupDir}
		partitions, err := disk.Partitions(false)
		if err != nil {
			return fmt.Errorf("list disk partitions: %w", err)
		}
		volumes := make([]notify.DiskVolumeUsage, 0, len(paths))
		for _, path := range paths {
			if strings.TrimSpace(path) == "" {
				continue
			}
			usage, err := disk.Usage(path)
			if err != nil {
				return fmt.Errorf("check disk usage for %s: %w", path, err)
			}
			volumes = append(volumes, notify.DiskVolumeUsage{
				Key: diskVolumeKey(path, partitions), Path: path, UsedPercent: usage.UsedPercent,
				FreeBytes: usage.Free, ThresholdPercent: active.Server.Notifications.DiskLow.ThresholdPercent,
			})
		}
		s.healthMonitor.DiskUsage(time.Now().UTC(), volumes,
			mustDuration(active.Server.Notifications.DiskLow.Repeat, 24*time.Hour))
		return nil
	})
	// Remove unused CAPTCHA challenges on the same cadence as token cleanup.
	s.scheduler.AddTask("token_cleanup", "@every 15m", true, func(ctx context.Context) error {
		if s.handlers != nil && s.handlers.Database() != nil {
			if err := s.handlers.Database().CleanupTokenViewNonces(ctx, time.Now().UTC()); err != nil {
				return err
			}
		}
		if s.securityDB != nil {
			return s.securityDB.CleanupCaptchas(time.Now().UTC())
		}
		return nil
	})
	s.scheduler.AddTask("cookie_key_rotation", "30 3 * * *", true, func(ctx context.Context) error {
		return s.rotateCookieSigningKey(ctx)
	})
	s.scheduler.AddTask("ip_block_cleanup", "@every 1m", true, func(ctx context.Context) error {
		if s.ipBlocks == nil {
			return nil
		}
		expired, err := s.ipBlocks.CleanupExpired(time.Now())
		if err != nil {
			return err
		}
		for _, block := range expired {
			s.auditUnblockedIPs([]store.IPBlock{block}, "scheduler", "duration_expired")
		}
		return nil
	})
	s.scheduler.AddTask("security_cleanup", "30 3 * * *", true, func(ctx context.Context) error {
		now := time.Now().UTC()
		if s.securityDB != nil {
			retentionDays := s.cfg.Server.Security.Reports.RetentionDays
			if retentionDays <= 0 {
				retentionDays = 365
			}
			if _, err := s.securityDB.CleanupClosed(time.Duration(retentionDays) * 24 * time.Hour); err != nil {
				return err
			}
			if err := s.securityDB.CleanupExpiredSecrets(now); err != nil {
				return err
			}
		}
		if database := s.handlers.Database(); database != nil {
			cfg := s.handlers.ConfigSnapshot()
			if cfg == nil {
				cfg = s.cfg
			}
			if _, err := database.CleanupAuditMirror(now, auditMirrorKeepPolicy(cfg)); err != nil {
				return err
			}
		}
		return securityreport.CleanupRetiredPrivateKey(s.cfg.Paths.ConfigDir, now)
	})
	s.scheduler.AddTask("keyserver_retry", "@every 15m", true, func(ctx context.Context) error {
		keyPath := filepath.Join(s.cfg.Paths.ConfigDir, "security", "pgp.pub.asc")
		publicKey, err := os.ReadFile(keyPath)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read project PGP public key: %w", err)
		}
		fingerprint, err := securityreport.PublicKeyFingerprint(string(publicKey))
		if err != nil {
			return fmt.Errorf("parse project PGP public key: %w", err)
		}
		publishErr := securityreport.PublishKeyWithClient(s.cfg.Paths.ConfigDir, s.cfg.Web.Security.Keyservers, publicKey, fingerprint, time.Now().UTC(), s.OutboundHTTPClientNoRedirect(20*time.Second))
		published, stateErr := securityreport.ReadPublishedKeyservers(s.cfg.Paths.ConfigDir, fingerprint)
		if stateErr != nil {
			return errors.Join(publishErr, stateErr)
		}
		if s.securityDB == nil {
			return errors.Join(publishErr, errors.New("security report store is unavailable for PGP keyserver metadata"))
		}
		return errors.Join(publishErr, s.securityDB.SetPGPKeyserversPublished(fingerprint, published))
	})
	s.scheduler.AddTask("audit_log_rotation", "@every 1m", true, func(ctx context.Context) error {
		if strings.TrimSpace(s.cfg.Paths.LogDir) == "" {
			return nil
		}
		logPath := s.cfg.AuditLogPath()
		now := time.Now().UTC()
		auditConfig := s.auditLogConfig()
		current := s.handlers.ConfigSnapshot()
		compliance := config.ComplianceConfig{}
		if current != nil {
			compliance = current.Server.Compliance
			if auditConfig.Keep == "" {
				auditConfig.Keep = current.Server.Logs.Defaults.Keep
			}
		}
		auditConfig.Keep = config.EffectiveAuditRetention(auditConfig.Keep, compliance)
		if auditConfig.Enabled == nil || !*auditConfig.Enabled {
			return nil
		}
		due, err := auditLogRotationDuePolicy(logPath, now, auditConfig.Rotate)
		if err != nil {
			return err
		}
		if !due {
			return nil
		}
		if database := s.handlers.Database(); database != nil {
			return database.RotateAuditLog(now, auditConfig.Keep, s.auditLogCompression())
		}
		return nil
	})

	// Self health check - every 5 minutes
	s.scheduler.AddTask("healthcheck_self", "@every 5m", true, func(ctx context.Context) error {
		return s.healthcheckSelf(ctx)
	})

	// Daily backup - at 02:00. Backup admins via PART 17 notifier on both
	// success (backup_complete) and failure (backup_failed); the notifier
	// is a no-op when SMTP is unavailable.
	s.scheduler.AddTask("backup_daily", "0 2 * * *", true, func(ctx context.Context) error {
		log.Println("Running daily backup...")
		if s.backup == nil {
			return nil
		}
		skip, checkErr := s.backup.ShouldSkipForDiskSpace()
		if checkErr != nil {
			return checkErr
		}
		if skip {
			log.Println("Daily backup skipped because backup volume space is below policy thresholds")
			return nil
		}
		path, err := s.backup.BackupDaily(ctx, "", "scheduler")
		if err != nil {
			log.Printf("Backup failed: %v", err)
			if s.notifier != nil && s.allowSchedulerFailureEmail("backup_daily", time.Now().UTC()) {
				s.notifier.BackupFailed(err.Error())
			}
			return err
		}
		var size int64
		if info, statErr := os.Stat(path); statErr == nil {
			size = info.Size()
		}
		if err := s.backup.ApplyRetention(); err != nil {
			log.Printf("Backup retention cleanup failed: %v", err)
		}
		s.notifier.BackupComplete(path, size)
		log.Println("Daily backup completed successfully")
		return nil
	})
	s.scheduler.AddTask("backup_hourly", "@hourly", false, func(ctx context.Context) error {
		if s.backup == nil {
			return nil
		}
		skip, err := s.backup.ShouldSkipForDiskSpace()
		if err != nil {
			return err
		}
		if skip {
			return nil
		}
		path, err := s.backup.BackupHourly(ctx, "", "scheduler")
		if err != nil {
			return err
		}
		if path != "" {
			return s.backup.ApplyRetention()
		}
		return nil
	})

	// SSL renewal check - daily at 03:00. For each cached domain, parse the
	// leaf cert's NotAfter and re-obtain via the provisioner when within the
	// 30-day renewal window. Static (non-ACME) certs are still inspected so
	// operators get an early-warning log before expiry.
	s.scheduler.AddTask("ssl_renewal", "0 3 * * *", true, func(ctx context.Context) error {
		if s.provisioner == nil {
			return nil
		}
		const renewWithin = 30 * 24 * time.Hour
		domains := s.provisioner.CachedDomains()
		if len(domains) == 0 {
			return nil
		}
		log.Printf("SSL renewal: inspecting %d cached cert(s)", len(domains))
		var renewalFailure error
		// Notify at every threshold; send email only at 7, 3, and 1 days.
		logThresholds := []int{30, 14, 7, 3, 1}
		emailThresholds := []int{7, 3, 1}
		for _, d := range domains {
			expiry, err := s.provisioner.CertExpiry(d)
			if err != nil {
				log.Printf("SSL renewal: %s: read cert: %v", d, err)
				continue
			}
			now := time.Now()
			s.recordSSLCertificateExpiry(d, expiry, now)
			until := expiry.Sub(now)
			daysLeft := int(until.Hours() / 24)
			if until > renewWithin {
				log.Printf("SSL renewal: %s ok (expires in %s)", d, until.Round(time.Hour))
				continue
			}
			for _, t := range logThresholds {
				if daysLeft == t {
					log.Printf("SSL certificate for %s expires in %d day(s)", d, daysLeft)
					break
				}
			}
			for _, t := range emailThresholds {
				if daysLeft == t {
					s.notifier.SSLExpiring(d, daysLeft, expiry)
					break
				}
			}
			activeConfig := s.cfg
			if s.handlers != nil && s.handlers.ConfigSnapshot() != nil {
				activeConfig = s.handlers.ConfigSnapshot()
			}
			if activeConfig == nil || !activeConfig.Server.SSL.LetsEncrypt.Enabled {
				log.Printf("SSL renewal: %s expires in %s, but Let's Encrypt is disabled — manual renewal required", d, until.Round(time.Hour))
				continue
			}
			log.Printf("SSL renewal: %s expires in %s, re-provisioning", d, until.Round(time.Hour))
			if _, err := s.provisioner.Provision(ctx, []string{d}); err != nil {
				safeErr := s.provisioner.SanitizeError(err)
				if renewalFailure == nil {
					renewalFailure = fmt.Errorf("renew %s: %s", d, safeErr)
				}
				log.Printf("SSL renewal: %s: %s", d, safeErr)
				nextRetry, ok := s.scheduler.NextRunAfter("ssl_renewal", time.Now())
				if !ok {
					nextRetry = time.Now().Add(24 * time.Hour)
				}
				if s.notifier != nil && s.allowSchedulerFailureEmail("ssl_renewal", time.Now().UTC()) {
					s.notifier.SSLRenewalFailed(d, safeErr, daysLeft, expiry, nextRetry)
				}
				continue
			}
			renewedExpiry, expiryErr := s.provisioner.CertExpiry(d)
			if expiryErr != nil {
				log.Printf("SSL renewal: %s renewed but expiry could not be read for notification: %v", d, expiryErr)
			} else {
				s.sslExpiredDomains.Delete(d)
				s.notifier.SSLRenewed(d, renewedExpiry)
			}
			log.Printf("SSL renewal: %s renewed", d)
		}
		return renewalFailure
	})

	// GeoIP update - weekly on Sunday at 03:00
	s.scheduler.AddTask("geoip_update", "0 3 * * 0", true, func(ctx context.Context) error {
		log.Println("Updating GeoIP database...")
		if s.geoip != nil {
			if err := s.geoip.Update(ctx); err != nil {
				log.Printf("GeoIP update failed: %v", err)
				return err
			}
			log.Println("GeoIP database updated successfully")
		}
		return nil
	})
	s.scheduler.AddTask("trusted_proxy_refresh", "*/5 * * * *", true, func(ctx context.Context) error {
		if s.trustedProxies == nil {
			return nil
		}
		previous := s.trustedProxies.TrustedPrefixes()
		refreshErr := s.trustedProxies.Refresh(ctx)
		current := s.trustedProxies.TrustedPrefixes()
		var blocklistErr error
		if s.blocklists != nil && !sameTrustedPrefixes(previous, current) {
			if active := s.handlers.ConfigSnapshot(); active != nil {
				blocklistErr = s.blocklists.Reconfigure(blocklistRuntimeConfig(active, s.trustedProxies, s.OutboundTorHTTPClient(blocklist.SourceFetchTimeout)))
			}
		}
		return errors.Join(refreshErr, blocklistErr)
	})

	// Blocklist update - daily at 04:00
	s.scheduler.AddTask("blocklist_update", "0 4 * * *", true, func(ctx context.Context) error {
		log.Println("Updating blocklists...")
		active := s.handlers.ConfigSnapshot()
		if s.blocklists == nil || active == nil || !active.Server.Security.Blocklists.AutoUpdate {
			return nil
		}
		return s.blocklists.Update(ctx, scheduler.IsManualRun(ctx))
	})
}

func (s *Server) rotateCookieSigningKey(_ context.Context) error {
	if s == nil || s.securityDB == nil || s.handlers == nil || s.handlers.Database() == nil || s.handlers.Database().RemoteOffline() {
		return nil
	}
	rotated, invalidTimestamp, timestampInvalid, err := s.securityDB.RotateCookieSigningKeyIfDue(time.Now().UTC())
	if err != nil {
		log.Printf("WARN: cookie signing key rotation failed: %v", err)
		return nil
	}
	if timestampInvalid {
		log.Printf("WARN: app_secrets.cookie_signing_key updated_at %q is invalid; rotating the key", invalidTimestamp)
	}
	if rotated {
		s.logAudit(store.AuditEvent{
			Level: "info", Category: "security", Action: "security.cookie_signing_key_rotated",
			ActorType: "scheduler", Details: `{"reason":"scheduled 90-day rotation","recovered":false}`, Success: true,
		})
	}
	return nil
}

func sameTrustedPrefixes(left, right []netip.Prefix) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func (s *Server) auditLogConfig() config.LogKindConfig {
	s.logsMu.RLock()
	defer s.logsMu.RUnlock()
	return s.cfg.Server.Logs.Audit
}

func auditMirrorKeepPolicy(cfg *config.Config) string {
	if cfg == nil {
		return "none"
	}
	keep := strings.TrimSpace(cfg.Server.Logs.Audit.Keep)
	if keep == "" {
		keep = strings.TrimSpace(cfg.Server.Logs.Defaults.Keep)
	}
	if keep == "" {
		keep = "none"
	}
	return config.EffectiveAuditRetention(keep, cfg.Server.Compliance)
}

func (s *Server) auditLogCompression() bool {
	s.logsMu.RLock()
	defer s.logsMu.RUnlock()
	logs := s.cfg.Server.Logs
	if logs.Audit.Compress != nil {
		return *logs.Audit.Compress
	}
	return logs.Defaults.Compress
}

func auditLogRotationDue(path string, now time.Time) (bool, error) {
	return auditLogRotationDuePolicy(path, now, "daily")
}

func auditLogRotationDuePolicy(path string, now time.Time, policy string) (bool, error) {
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("stat audit log for rotation: %w", err)
	}
	if info.Size() == 0 {
		return false, nil
	}
	for _, part := range strings.Split(strings.ToLower(strings.TrimSpace(policy)), ",") {
		part = strings.TrimSpace(part)
		if part == "never" || part == "" {
			continue
		}
		if limit, ok := logSizeLimit(part); ok && info.Size() >= limit {
			return true, nil
		}
		modified := auditLogStartTime(path, info.ModTime()).UTC()
		utc := now.UTC()
		switch part {
		case "daily":
			return modified.Year() != utc.Year() || modified.YearDay() != utc.YearDay(), nil
		case "weekly":
			return auditWeekStart(modified) != auditWeekStart(utc), nil
		case "monthly":
			return modified.Year() != utc.Year() || modified.Month() != utc.Month(), nil
		case "yearly":
			return modified.Year() != utc.Year(), nil
		}
	}
	return false, nil
}

func auditWeekStart(value time.Time) time.Time {
	value = value.UTC()
	daysSinceMonday := (int(value.Weekday()) + 6) % 7
	return time.Date(value.Year(), value.Month(), value.Day()-daysSinceMonday, 0, 0, 0, 0, time.UTC)
}

func auditLogStartTime(path string, fallback time.Time) (start time.Time) {
	file, err := os.Open(path)
	if err != nil {
		return fallback
	}
	defer func() {
		if err := file.Close(); err != nil {
			start = fallback
		}
	}()
	start = fallback
	scanner := bufio.NewScanner(file)
	if !scanner.Scan() {
		return fallback
	}
	var entry struct {
		Time string `json:"time"`
	}
	if json.Unmarshal(scanner.Bytes(), &entry) != nil {
		return fallback
	}
	if parsed, err := time.Parse(time.RFC3339Nano, entry.Time); err == nil {
		return parsed
	}
	return fallback
}

func logSizeLimit(value string) (int64, bool) {
	value = strings.ToUpper(strings.TrimSpace(value))
	unit := int64(0)
	if strings.HasSuffix(value, "GB") {
		unit, value = 1<<30, strings.TrimSuffix(value, "GB")
	}
	if strings.HasSuffix(value, "MB") {
		unit, value = 1<<20, strings.TrimSuffix(value, "MB")
	}
	if unit == 0 {
		return 0, false
	}
	n, err := strconv.ParseInt(value, 10, 64)
	return n * unit, err == nil && n > 0
}

// Close cleans up server resources.
func (s *Server) Close() error {
	s.recordServerStopped("closed")
	s.stopDebugProfiling()
	s.shutdownInternalHTTPServer()
	if s.startup != nil {
		s.startup.Close()
	}
	var lastErr error
	if s.i2p != nil {
		if err := s.i2p.Close(); err != nil {
			lastErr = err
		}
	}
	if s.geoip != nil {
		if err := s.geoip.Close(); err != nil {
			lastErr = err
		}
	}
	if s.cache != nil {
		if err := s.cache.Close(); err != nil {
			lastErr = err
		}
	}
	if s.handlers != nil {
		if err := s.handlers.Close(); err != nil {
			lastErr = err
		}
	}
	if s.securityDB != nil {
		if err := s.securityDB.Close(); err != nil {
			lastErr = err
		}
	}
	if s.usersDB != nil {
		if err := s.usersDB.Close(); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

func (s *Server) recordServerStopped(reason string) {
	if s == nil {
		return
	}
	s.httpMu.Lock()
	startedAt := s.runStartedAt
	s.httpMu.Unlock()
	if startedAt.IsZero() {
		return
	}
	s.runStopOnce.Do(func() {
		if reason == "shutdown" && s.notifier != nil {
			s.notifier.Shutdown(s.version, reason)
		}
		success := reason != "serve_error"
		level := "info"
		if !success {
			level = "error"
		}
		s.logAudit(store.AuditEvent{Level: level, Category: "system", Action: "server.stopped", ActorType: "system", Details: fmt.Sprintf(`{"reason":%q,"uptime_seconds":%d}`, reason, int64(time.Since(startedAt).Seconds())), Success: success})
	})
}

func (s *Server) completePreviousMaintenanceRecovery() {
	if s == nil || s.handlers == nil {
		return
	}
	s.completeMaintenanceRecovery("operator_restart", time.Now().UTC())
}

func (s *Server) criticalMaintenanceHealthPassed() bool {
	if s == nil || s.handlers == nil {
		return false
	}
	s.maintenanceStateMu.Lock()
	stateErr := s.maintenanceStateErr
	s.maintenanceStateMu.Unlock()
	if stateErr != nil {
		return false
	}
	database := s.handlers.Database()
	if s.handlers.DatabaseUnavailable() || database == nil || database.SchemaDegraded() || database.RemoteOffline() {
		return false
	}
	return s.filesystemMaintenance == nil || !s.filesystemMaintenance.degraded()
}

func (s *Server) ensureMaintenanceEpisode(reason string, since time.Time) (bool, bool) {
	if s == nil {
		return false, false
	}
	s.maintenanceStateMu.Lock()
	defer s.maintenanceStateMu.Unlock()
	if s.maintenanceStateErr != nil {
		return false, false
	}
	if s.maintenanceState != nil {
		return s.maintenanceState.Phase == "open", false
	}
	episode, err := newMaintenanceEpisode(reason, since)
	if err == nil {
		err = writeMaintenanceEpisode(s.cfg.Paths.DataDir, episode)
	}
	if err != nil {
		s.maintenanceStateErr = err
		log.Printf("ERROR: could not persist maintenance state; maintenance remains active: %v", err)
		return false, false
	}
	s.maintenanceState = episode
	return true, true
}

func (s *Server) maintenanceEpisodeActive() bool {
	if s == nil {
		return false
	}
	s.maintenanceStateMu.Lock()
	stateErr := s.maintenanceStateErr
	episodeActive := s.maintenanceState != nil
	cause := s.maintenanceRecoveryCause
	s.maintenanceStateMu.Unlock()
	if stateErr != nil {
		return true
	}
	if episodeActive && s.criticalMaintenanceHealthPassed() {
		if cause == "" {
			cause = "self_healing"
		}
		s.completeMaintenanceRecovery(cause, time.Now().UTC())
	}
	s.maintenanceStateMu.Lock()
	defer s.maintenanceStateMu.Unlock()
	return s.maintenanceStateErr != nil || s.maintenanceState != nil
}

func (s *Server) completeMaintenanceRecovery(cause string, ended time.Time) {
	if s == nil || s.handlers == nil || !s.criticalMaintenanceHealthPassed() {
		return
	}
	if ended.IsZero() {
		ended = time.Now().UTC()
	}
	s.maintenanceStateMu.Lock()
	defer s.maintenanceStateMu.Unlock()
	episode := s.maintenanceState
	if episode == nil {
		return
	}
	if s.maintenanceRecoveryCause == "" {
		s.maintenanceRecoveryCause = cause
	}
	cause = s.maintenanceRecoveryCause
	if episode.Phase != "open" {
		if err := removeMaintenanceEpisode(s.cfg.Paths.DataDir); err != nil {
			log.Printf("ERROR: could not remove terminal maintenance state: %v", err)
			return
		}
		s.maintenanceState = nil
		s.maintenanceRecoveryCause = ""
		return
	}
	active := s.handlers.ConfigSnapshot()
	if active == nil {
		active = s.cfg
	}
	event := maintenanceExitAuditEvent(episode, ended, cause)
	if _, err := appendMaintenanceExitAudit(active, event, episode.EpisodeID); err != nil {
		log.Printf("ERROR: could not persist maintenance recovery audit event: %v", err)
		return
	}
	if s.notifier == nil || !s.notifier.MaintenanceRecoveryAvailable() {
		episode.Phase = "notification_suppressed"
		if err := writeMaintenanceEpisode(s.cfg.Paths.DataDir, episode); err != nil {
			s.maintenanceStateErr = err
			log.Printf("ERROR: could not persist maintenance notification decision: %v", err)
			return
		}
	} else {
		episode.Phase = "notification_attempted"
		if err := writeMaintenanceEpisode(s.cfg.Paths.DataDir, episode); err != nil {
			s.maintenanceStateErr = err
			log.Printf("ERROR: could not persist maintenance notification attempt: %v", err)
			return
		}
		s.notifier.MaintenanceRecovered(ended.UTC().Format(time.RFC3339), s.handlers.HealthStatus(), cause)
	}
	if err := removeMaintenanceEpisode(s.cfg.Paths.DataDir); err != nil {
		log.Printf("ERROR: could not remove completed maintenance state: %v", err)
		return
	}
	s.maintenanceState = nil
	s.maintenanceRecoveryCause = ""
}

func (s *Server) logAudit(event store.AuditEvent) {
	if s == nil || s.handlers == nil {
		return
	}
	if securityEvent, ok := securityLogEventFromAudit(event); ok && s.logManager != nil {
		if err := s.logManager.LogSecurity(securityEvent); err != nil {
			log.Printf("WARN: write security log event %s: %v", event.Action, err)
		}
	}
	s.recordAudit(event)
}

func (s *Server) recordRemoteDatabaseRecovery(database *store.DB) {
	since, replayed, conflicts := database.RemoteRecoveryStats()
	ended := time.Now().UTC()
	duration := "unknown"
	if !since.IsZero() {
		duration = ended.Sub(since).Round(time.Second).String()
	}
	details, _ := json.Marshal(map[string]any{
		"duration": duration, "replayed_writes": replayed, "conflicts": conflicts,
	})
	s.logAudit(store.AuditEvent{
		Level: "info", Category: "system", Action: "db.recovered",
		ActorType: "system", Details: string(details), Success: true,
	})
	if s.notifier != nil {
		s.notifier.DatabaseRecovered(duration, replayed, conflicts)
	}
}

func (s *Server) recordSelfHealingExhausted(attempts int, reason string) {
	details, _ := json.Marshal(map[string]any{"reason": reason, "attempts": attempts})
	s.logAudit(store.AuditEvent{
		Level: "error", Category: "system", Action: "server.self_healing_exhausted",
		ActorType: "system", Details: string(details), Success: false,
	})
	if s.notifier != nil {
		s.notifier.DatabaseError(time.Now().UTC().Format(time.RFC3339), "Automatic recovery is exhausted after "+strconv.Itoa(attempts)+" failed attempts. Operator action is needed: resolve the cause and restart the server.")
	}
}

func (s *Server) recordSSLCertificateExpiry(domain string, expiry, now time.Time) {
	if s == nil || strings.TrimSpace(domain) == "" {
		return
	}
	if expiry.After(now) {
		s.sslExpiredDomains.Delete(domain)
		return
	}
	if _, alreadyReported := s.sslExpiredDomains.LoadOrStore(domain, struct{}{}); alreadyReported {
		return
	}
	details, _ := json.Marshal(map[string]string{"domain": domain})
	s.logAudit(store.AuditEvent{
		Level: "error", Category: "config", Action: "config.ssl_expired", Source: "scheduler",
		ActorType: "system", TargetType: "domain", TargetID: domain, Details: string(details), Success: false,
	})
}

func (s *Server) auditTorAddressRegenerated(oldAddress, newAddress string) {
	if s == nil || oldAddress == "" || newAddress == "" || oldAddress == newAddress {
		return
	}
	oldPrefix := oldAddress
	newPrefix := newAddress
	if len(oldPrefix) > 8 {
		oldPrefix = oldPrefix[:8]
	}
	if len(newPrefix) > 8 {
		newPrefix = newPrefix[:8]
	}
	details, _ := json.Marshal(map[string]string{"old_prefix": oldPrefix, "new_prefix": newPrefix})
	s.logAudit(store.AuditEvent{
		Level: "info", Category: "config", Action: "config.tor_address_regenerated",
		ActorType: "system", TargetType: "tor", Details: string(details), Success: true,
	})
}

func databaseMaintenanceAuditEvent(entered bool, since, ended time.Time, reason, recoveryCause string) store.AuditEvent {
	name := "server.maintenance_entered"
	if reason == "" {
		reason = "database_connection"
	}
	details := map[string]any{"reason": reason, "since": since.UTC().Format(time.RFC3339Nano)}
	if !entered {
		name = "server.maintenance_exited"
		details["duration_seconds"] = int64(ended.Sub(since).Seconds())
		if recoveryCause != "" {
			details["recovery_cause"] = recoveryCause
		}
	}
	encoded, _ := json.Marshal(details)
	return store.AuditEvent{
		Level: "info", Category: "system", Action: name, ActorType: "system",
		Details: string(encoded), Success: true,
	}
}

func (s *Server) recordAudit(event store.AuditEvent) {
	if s == nil || s.handlers == nil {
		return
	}
	if database := s.handlers.Database(); database != nil {
		if err := database.LogAudit(event); err != nil {
			log.Printf("WARN: audit event %s could not be recorded: %v", event.Action, err)
		}
		return
	}
	active := s.handlers.ConfigSnapshot()
	if active == nil {
		active = s.cfg
	}
	if active == nil || strings.TrimSpace(active.Paths.LogDir) == "" ||
		active.Server.Logs.Audit.Enabled != nil && !*active.Server.Logs.Audit.Enabled {
		return
	}
	if enabled, configured := active.Server.Logs.Audit.Events[event.Category]; configured && !enabled {
		return
	}
	writer, err := store.OpenAuditLogWithMode(active.AuditLogPath(), auditLogFileMode(active))
	if err != nil {
		log.Printf("WARN: audit event %s could not be recorded without a database: %v", event.Action, err)
		return
	}
	if err := writer.RecordChainIssue(active.AuditLogPath()); err != nil {
		log.Printf("WARN: audit chain issue could not be recorded without a database: %v", err)
		return
	}
	entry, err := writer.Append(event)
	if err != nil {
		log.Printf("WARN: audit event %s could not be recorded without a database: %v", event.Action, err)
		return
	}
	if s.logManager != nil {
		s.logManager.LogAuditEntry(entry)
	}
}

func (s *Server) logSecurityEvent(event serverlogging.SecurityEvent) error {
	if s == nil {
		return nil
	}
	var loggingErr error
	if s.logManager != nil {
		loggingErr = s.logManager.LogSecurity(event)
	}
	s.recordAudit(securityAuditEvent(event))
	if s.notifier != nil && event.Name == "security.ip_blocked" {
		if event.Reason == "request_flood" {
			s.notifier.SecurityAlertWithPolicy("security_alert", "Abuse Detection", event.RemoteIP, event.Reason)
		} else {
			s.notifier.SecurityAlertWithPolicy("ip_blocked", event.Name, event.RemoteIP, event.Reason)
		}
	} else if s.notifier != nil && event.Name == "security.alert" {
		s.notifier.SecurityAlert(event.Name, event.RemoteIP, event.Reason)
	}
	return loggingErr
}

func securityLogEventFromAudit(event store.AuditEvent) (serverlogging.SecurityEvent, bool) {
	switch event.Action {
	case "security.ip_blocked", "security.ip_unblocked", "security.ip_allowlisted", "security.ip_allowlist_removed":
	default:
		return serverlogging.SecurityEvent{}, false
	}
	details := make(map[string]string)
	if event.Details != "" {
		if err := json.Unmarshal([]byte(event.Details), &details); err != nil {
			return serverlogging.SecurityEvent{}, false
		}
	}
	endpoint := "maintenance/ip"
	if event.Source == "config_file" {
		endpoint = "configuration"
	}
	return serverlogging.SecurityEvent{
		Name: event.Action, RemoteIP: event.ActorIP, Endpoint: endpoint,
		Reason: details["reason"], Details: details,
	}, true
}

func securityAuditEvent(event serverlogging.SecurityEvent) store.AuditEvent {
	details := make(map[string]string, len(event.Details)+1)
	for key, value := range event.Details {
		details[key] = value
	}
	if event.Reason != "" {
		details["reason"] = event.Reason
	}
	action := event.Name
	if event.Name == "security.alert" && event.Reason == "api_abuse" {
		action = "security.suspicious_activity"
		details["activity_type"] = "api_abuse"
	}
	encoded, _ := json.Marshal(details)
	source := "web"
	switch {
	case event.Endpoint == "/mcp" || event.Endpoint == "/api/mcp" || strings.HasSuffix(event.Endpoint, "/server/mcp"):
		source = "mcp"
	case strings.HasPrefix(event.Endpoint, "/api/"):
		source = "api"
	}
	actorIP := event.RemoteIP
	return store.AuditEvent{
		Level: "warning", Category: "security", Action: action, Source: source,
		ActorType: "anonymous", ActorIP: actorIP, TargetType: "endpoint", TargetID: event.Endpoint,
		Details: string(encoded), Success: false,
	}
}

func requestAuditSource(r *http.Request) string {
	if source := requestinfo.Source(r.Context()); source != "" {
		return source
	}
	if isMCPRequestPath(r.URL.Path) {
		return "mcp"
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		return "api"
	}
	return "web"
}

func privacySignalAuditEvent(source, signal, ip string) store.AuditEvent {
	action := "compliance.gpc_honored"
	if signal == "dnt" {
		action = "compliance.dnt_honored"
	}
	return store.AuditEvent{
		Level: "info", Category: "compliance", Action: action,
		Source: source, ActorType: "anonymous", ActorIP: ip,
		Details: fmt.Sprintf(`{"signal":%q}`, signal), Success: true,
	}
}

func configReloadAuditEvents(change config.ConfigChange) []store.AuditEvent {
	events := make([]store.AuditEvent, 0, len(change.Rejected)+5)
	for _, rejection := range change.Rejected {
		details, _ := json.Marshal(map[string]any{"file": rejection.SourceFile, "rejected_keys": rejection.Keys})
		events = append(events, store.AuditEvent{Level: "warning", Category: "config", Action: "config.reload_rejected", Source: "config_file", ActorType: "system", TargetType: "config", TargetID: rejection.SourceFile, Details: string(details), Success: false})
	}
	if len(change.Changed) > 0 {
		details, _ := json.Marshal(map[string]any{"changed_keys": change.Changed})
		events = append(events, store.AuditEvent{Level: "info", Category: "config", Action: "config.file_changed", Source: "config_file", ActorType: "system", TargetType: "config", Details: string(details), Success: true})
		for _, family := range []struct {
			action string
			prefix string
		}{
			{action: "config.smtp_updated", prefix: "notify.email.smtp."},
			{action: "config.ssl_updated", prefix: "ssl."},
			{action: "config.branding_updated", prefix: "branding."},
		} {
			keys := make([]string, 0)
			for _, key := range change.Changed {
				if strings.HasPrefix(key, family.prefix) {
					keys = append(keys, key)
				}
			}
			if len(keys) == 0 {
				continue
			}
			familyDetails, _ := json.Marshal(map[string]any{"changed_keys": keys})
			events = append(events, store.AuditEvent{Level: "info", Category: "config", Action: family.action, Source: "config_file", ActorType: "system", TargetType: "config", Details: string(familyDetails), Success: true})
		}
	}
	if change.Previous != nil && change.Config != nil {
		events = append(events, ipConfigAuditEvents(change.Previous.Server.Security, change.Config.Server.Security)...)
		events = append(events, complianceConfigAuditEvents(change.Previous.Server.Compliance, change.Config.Server.Compliance)...)
	}
	return events
}

func complianceConfigAuditEvents(previous, current config.ComplianceConfig) []store.AuditEvent {
	previousEnabled := make(map[string]bool)
	currentEnabled := make(map[string]bool)
	for _, name := range previous.EnabledStandards() {
		previousEnabled[name] = true
	}
	for _, name := range current.EnabledStandards() {
		currentEnabled[name] = true
	}
	standards := []string{"gdpr", "ccpa", "hipaa", "soc2", "pci_dss", "iso27001", "fedramp", "lgpd", "pipeda", "appi", "pdpa"}
	events := make([]store.AuditEvent, 0)
	for _, name := range standards {
		if previousEnabled[name] == currentEnabled[name] {
			continue
		}
		action := "compliance.standard_disabled"
		if currentEnabled[name] {
			action = "compliance.standard_enabled"
		}
		details, _ := json.Marshal(map[string]string{"standard": name, "enabled_by": "config_file"})
		events = append(events, store.AuditEvent{
			Level: "info", Category: "compliance", Action: action, Source: "config_file",
			ActorType: "system", TargetType: "compliance_standard", TargetID: name,
			Details: string(details), Success: true,
		})
	}
	return events
}

func ipConfigAuditEvents(previous, current config.ServerSecurityConfig) []store.AuditEvent {
	events := make([]store.AuditEvent, 0)
	appendChanges := func(oldEntries, newEntries []config.IPNetworkEntry, addedAction, removedAction string, allowlist bool) {
		oldByCIDR := make(map[string]config.IPNetworkEntry, len(oldEntries))
		newByCIDR := make(map[string]config.IPNetworkEntry, len(newEntries))
		for _, entry := range oldEntries {
			oldByCIDR[entry.CIDR] = entry
		}
		for _, entry := range newEntries {
			newByCIDR[entry.CIDR] = entry
		}
		for cidr, entry := range newByCIDR {
			if _, exists := oldByCIDR[cidr]; exists {
				continue
			}
			details := map[string]string{"cidr": cidr}
			if allowlist {
				details["description"] = entry.Description
			} else {
				details["ip"] = cidr
				details["reason"] = "configured_permanent_block"
				details["duration"] = "permanent"
			}
			encoded, _ := json.Marshal(details)
			events = append(events, store.AuditEvent{Level: "info", Category: "security", Action: addedAction, Source: "config_file", ActorType: "system", TargetType: "ip_network", TargetID: cidr, Details: string(encoded), Success: true})
		}
		for cidr := range oldByCIDR {
			if _, exists := newByCIDR[cidr]; exists {
				continue
			}
			details := map[string]string{"cidr": cidr}
			if !allowlist {
				details["ip"] = cidr
				details["reason"] = "removed_from_configuration"
			}
			encoded, _ := json.Marshal(details)
			events = append(events, store.AuditEvent{Level: "info", Category: "security", Action: removedAction, Source: "config_file", ActorType: "system", TargetType: "ip_network", TargetID: cidr, Details: string(encoded), Success: true})
		}
	}
	appendChanges(previous.Allowlist, current.Allowlist, "security.ip_allowlisted", "security.ip_allowlist_removed", true)
	appendChanges(previous.IPBlock.Addresses, current.IPBlock.Addresses, "security.ip_blocked", "security.ip_unblocked", false)
	return events
}

// setupRouter creates and configures the chi router.
func (s *Server) setupRouter() *chi.Mux {
	r := chi.NewRouter()
	s.router = r
	h := s.handlers
	r.Use(BuildStampMiddleware(h.AssetStamp))
	r.Use(ServerTimingMiddleware(h.ConfigSnapshot, func() bool {
		return debugEndpointsEnabled(h.ConfigSnapshot())
	}))
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		if isAPIClassRoute(r.URL.Path) {
			if allowed := apiAllowedMethods(s.swagger.Registry(), r.URL.Path); allowed != "" {
				w.Header().Set("Allow", allowed)
			}
		}
		if isGraphQLRoutePath(r.URL.Path) {
			writeRequestError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.method_not_allowed"))
			return
		}
		if isTorControlRoutePath(r.URL.Path) {
			http.Error(w, i18n.Translate(h.LanguageForRequest(r), "errors.not_found"), http.StatusNotFound)
			return
		}
		if isAPIClassRoute(r.URL.Path) {
			writeCanonicalAPIError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.method_not_allowed"))
			return
		}
		http.Error(w, i18n.Translate(h.LanguageForRequest(r), "server_ui.http_errors.method_not_allowed"), http.StatusMethodNotAllowed)
	})

	// Middleware order follows AI.md: normalize paths and attach request IDs
	// before validation, then apply policy before request logging.
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if cfg := h.ConfigSnapshot(); cfg != nil {
				r = r.WithContext(i18n.WithRequestLanguageFallback(
					r.Context(), cfg.Server.I18N.DefaultLanguage, cfg.Server.I18N.AvailableLanguages,
				))
			}
			next.ServeHTTP(w, r)
		})
	})
	r.Use(MetricsMiddleware(s.metrics))
	r.Use(BaseURLPrefixMiddleware(func() string {
		if current := h.ConfigSnapshot(); current != nil {
			return current.Server.BaseURL
		}
		return "/"
	}))
	r.Use(URLNormalizeMiddleware)
	r.Use(RequestIDMiddleware)
	// Resolve trusted proxy metadata before absolute URLs and scheme-sensitive
	// security headers are generated. The original peer remains in request context.
	r.Use(realIPMiddlewareWithTrustedProxies(s.trustedProxies, h.ConfigSnapshot))
	r.Use(TorHostDetectionMiddleware(s.TorOnionAddress))
	r.Use(PrivacySignalMiddlewareWithConfigProvider(h.ConfigSnapshot, func(signal string, request *http.Request) {
		s.logAudit(privacySignalAuditEvent(requestAuditSource(request), signal, clientIP(request)))
	}))
	r.Use(SecFetchValidationMiddleware(h.ConfigSnapshot, s.logSecurityEvent))
	r.Use(PathSecurityMiddleware)
	r.Use(MaxBodySizeMiddlewareProvider(func() int64 {
		return h.ConfigSnapshot().Limit.MaxBodySizeBytes()
	}))
	r.Use(MaxActiveRequestsMiddlewareProvider(func() int {
		return h.ConfigSnapshot().Limit.ActiveRequestLimit()
	}))
	r.Use(RobotsDirectiveMiddlewareWithConfigProvider(func() bool { return h.ConfigSnapshot().Server.SEO.NoIndex }, h.ConfigSnapshot))
	r.Use(ContentNegotiationMiddlewareWithRegistry(s.swagger.Registry()))
	r.Use(func(next http.Handler) http.Handler {
		return SecurityHeadersMiddlewareWithConfigProviderAndLearner(next, serverAPIVersion(s.cfg), h.BuildURL, h.ConfigSnapshot, s.originLearner)
	})
	var corsRouteMethods sync.Map
	r.Use(func(next http.Handler) http.Handler {
		return CORSMiddlewareWithRuntimeConfigProviderAndRouteMethods(next, func() *config.Config {
			return h.ConfigSnapshot()
		}, s.originLearner, func(request *http.Request) []string {
			if cached, ok := corsRouteMethods.Load(request.URL.Path); ok {
				return cached.([]string)
			}
			methods := []string{"GET", "POST", "PUT", "PATCH", "DELETE"}
			allowed := make([]string, 0, len(methods)+2)
			for _, method := range methods {
				if r.Match(chi.NewRouteContext(), method, request.URL.Path) {
					allowed = append(allowed, method)
					if method == http.MethodGet {
						allowed = append(allowed, http.MethodHead)
					}
				}
			}
			if len(allowed) > 0 {
				allowed = append(allowed, http.MethodOptions)
			}
			corsRouteMethods.Store(request.URL.Path, allowed)
			return allowed
		})
	})
	r.Use(RecoveryMiddleware)
	r.Use(RedactSecurityQueryMiddleware)
	if s.debugLogger != nil {
		r.Use(s.debugMiddleware)
	}
	r.Use(AccessLogMiddleware(s.logManager))
	r.Use(IPAccessMiddlewareWithBlockManager(h.ConfigSnapshot, s.ipBlocks, s.logSecurityEvent))
	r.Use(RequestClassTimeoutMiddlewareProvider(s.swagger.Registry(), func() config.RequestLimitConfig {
		if current := h.ConfigSnapshot(); current != nil {
			return current.Limit
		}
		return config.RequestLimitConfig{}
	}))
	r.Use(TransferLimitMiddlewareProvider(s.swagger.Registry(), func() config.RequestLimitConfig {
		if current := h.ConfigSnapshot(); current != nil {
			return current.Limit
		}
		return config.RequestLimitConfig{}
	}, h.RateLimitOwnerID))
	r.Use(BlocklistMiddleware(s.blocklists, h.ConfigSnapshot, s.logSecurityEvent))
	r.Use(RateLimitMiddleware(s.rateLimiter))
	var geoIPMiddlewareSource geoIPSource
	if s.geoip != nil {
		geoIPMiddlewareSource = s.geoip
	}
	r.Use(GeoIPPolicyMiddleware(geoIPMiddlewareSource, h.ConfigSnapshot, s.TorOnionAddress, s.logSecurityEvent))
	var maintenanceReasonMu sync.Mutex
	maintenanceReason := "database_connection"
	r.Use(DatabaseMaintenanceMiddlewareWithRequestPolicyAndHealing(
		func() bool {
			database := h.Database()
			return s.maintenanceEpisodeActive() || s.filesystemMaintenance.degraded() || s.handlers.DatabaseUnavailable() || database != nil && (database.SchemaDegraded() || database.RemoteOffline())
		},
		func() string {
			database := h.Database()
			if database != nil && database.RemoteRecoveryRunning() {
				return "database_sync"
			}
			if reason := s.filesystemMaintenance.reasonCode(); reason != "" {
				return reason
			}
			if s.handlers.DatabaseUnavailable() {
				return "database_connection"
			}
			if database != nil && database.RemoteOffline() {
				return "database_connection"
			}
			if database != nil {
				if reason := database.MaintenanceReason(); reason != "" {
					return reason
				}
			}
			return "database_connection"
		},
		func(request *http.Request) bool {
			database := h.Database()
			return database != nil && database.RemoteOffline() && database.HasUsableCache() && !database.RemoteRecoveryRunning()
		},
		func(reason string) bool {
			if strings.HasPrefix(reason, "filesystem_") {
				info := s.filesystemMaintenance.healthInfo()
				return info != nil && info.SelfHealing.Enabled
			}
			database := h.Database()
			if database != nil {
				_, _, _, exhausted := database.SelfHealingState()
				return !exhausted
			}
			return true
		},
		func(entered bool, since, ended time.Time) {
			database := h.Database()
			maintenanceReasonMu.Lock()
			if entered {
				maintenanceReason = "database_connection"
				if reason := s.filesystemMaintenance.reasonCode(); reason != "" {
					maintenanceReason = reason
				}
				if database != nil && database.MaintenanceReason() != "" {
					maintenanceReason = database.MaintenanceReason()
				}
				if s.handlers.DatabaseUnavailable() {
					maintenanceReason = "database_connection"
				}
				if database != nil && database.RemoteOffline() {
					maintenanceReason = "database_connection"
				}
			}
			reason := maintenanceReason
			maintenanceReasonMu.Unlock()
			cause := ""
			if !entered {
				cause = "self_healing"
			}
			if entered {
				ready, created := s.ensureMaintenanceEpisode(reason, since)
				if !ready {
					return
				}
				if !created {
					return
				}
			} else {
				s.completeMaintenanceRecovery(cause, ended)
				return
			}
			s.logAudit(databaseMaintenanceAuditEvent(entered, since, ended, reason, cause))
			active := h.ConfigSnapshot()
			if active == nil || s.notifier == nil {
				return
			}
			if entered && active.Server.Maintenance.Notify.OnEnter {
				reason := "a database operation failed"
				switch maintenanceReason {
				case "database_connection":
					reason = "the remote database connection failed"
				case "database_write":
					reason = "a critical database write failed"
				case "filesystem_read":
					reason = "a required server file could not be read"
				case "filesystem_write":
					reason = "a required server directory could not be written"
				}
				s.notifier.DatabaseError(since.UTC().Format(time.RFC3339), "The server entered read-only maintenance mode because "+reason+".")
			}
		},
	))
	r.Use(s.submissions.Middleware)
	r.Use(CSRFMiddlewareWithConfigProviderAndSecret(h.ConfigSnapshot, func() []byte { return s.csrfSecret }, s.logManager))
	r.Use(h.OwnerTokenCookieMiddleware)

	if debugEndpointsEnabled(s.cfg) {
		s.registerDebugRoutes(r)
	}

	// Health endpoints
	if s.cfg.Server.Healthz.RootAlias {
		r.Get("/healthz", h.Healthz)
		r.Head("/healthz", h.Healthz)
	}

	// Homepage
	r.Get("/", h.Home)
	r.Head("/", h.Home)
	r.Get("/server", h.ServerRoot)
	r.Head("/server", h.ServerRoot)
	r.Get("/server/healthz", h.Healthz)
	r.Head("/server/healthz", h.Healthz)
	r.Get("/server/about", h.ServerPage)
	r.Head("/server/about", h.ServerPage)
	r.Get("/server/privacy", h.ServerPage)
	r.Head("/server/privacy", h.ServerPage)
	r.Post("/server/ccpa", h.CCPA)
	r.Get("/server/contact", h.Contact)
	r.Head("/server/contact", h.Contact)
	r.Post("/server/contact", h.Contact)
	r.Get("/server/dpo", h.ServerPage)
	r.Head("/server/dpo", h.ServerPage)
	r.Get("/server/help", h.ServerPage)
	r.Head("/server/help", h.ServerPage)
	r.Get("/server/help/mcp", h.ServerPage)
	r.Head("/server/help/mcp", h.ServerPage)
	r.Get("/server/terms", h.ServerPage)
	r.Head("/server/terms", h.ServerPage)
	r.Get("/server/security", h.SecurityOverview)
	r.Head("/server/security", h.SecurityOverview)
	r.Get("/server/security/report/{tracking_id}", h.SecurityReportStatus)
	r.Head("/server/security/report/{tracking_id}", h.SecurityReportStatus)
	r.Get("/server/security/thanks", h.SecurityThanks)
	r.Head("/server/security/thanks", h.SecurityThanks)
	r.Get("/server/security/policy", h.ServerPage)
	r.Head("/server/security/policy", h.ServerPage)
	r.Get("/server/preferences", h.Preferences)
	r.Head("/server/preferences", h.Preferences)
	r.Post("/server/preferences", h.Preferences)
	r.Get("/server/preferences/bookmarks", h.Bookmarks)
	r.Head("/server/preferences/bookmarks", h.Bookmarks)
	r.Post("/server/preferences/bookmarks/import", h.ImportBookmarks)
	r.Post("/server/preferences/bookmarks/manage", h.ManageBookmarks)
	r.Post("/server/consent", h.Consent)
	r.Post("/server/announcements/dismiss", h.DismissAnnouncement)
	s.registerTorControlRoutes(r)
	r.Get("/server/preferences/sync", h.PreferencesSync)
	r.Head("/server/preferences/sync", h.PreferencesSync)
	r.Post("/server/preferences/sync", h.PreferencesSync)
	r.Get("/server/preferences/sync/import", h.PreferencesSyncImport)
	r.Head("/server/preferences/sync/import", h.PreferencesSyncImport)
	r.Get("/server/preferences/tokens", h.OwnerTokens)
	r.Head("/server/preferences/tokens", h.OwnerTokens)
	r.Post("/server/preferences/token/reveal", h.RevealOwnerToken)
	r.Post("/server/preferences/token/rotate", h.RotatePrimaryToken)
	r.Post("/server/preferences/token/revoke", h.RevokePrimaryToken)
	r.Post("/server/preferences/token/restore", h.RestoreOwnerToken)
	r.Post("/server/preferences/token/forget", h.ForgetOwnerToken)
	r.Post("/server/preferences/token/create", h.CreateOwnerToken)
	r.Post("/server/preferences/tokens", h.CreateLinkedToken)
	r.Post("/server/preferences/tokens/{id}/reveal", h.RevealLinkedToken)
	r.Post("/server/preferences/tokens/{id}/rotate", h.RotateLinkedToken)
	r.Post("/server/preferences/tokens/{id}/update", h.UpdateLinkedToken)
	r.Post("/server/preferences/tokens/{id}/revoke", h.RevokeLinkedToken)

	// Man page routes
	r.Route("/man", func(r chi.Router) {
		r.Get("/{lang}/{os}/{section}/{name}", h.ManPageLang)
		r.Head("/{lang}/{os}/{section}/{name}", h.ManPageLang)
		// /man/{name} - best match
		r.Get("/{name}", h.ManPage)
		r.Head("/{name}", h.ManPage)
		// /man/{name}.{ext} - with format extension
		r.Get("/{name}.{ext}", h.ManPageWithFormat)
		r.Head("/{name}.{ext}", h.ManPageWithFormat)
		// /man/{section}/{name} - specific section
		r.Get("/{section}/{name}", h.ManPageSection)
		r.Head("/{section}/{name}", h.ManPageSection)
		// /man/{section}/{name}.{ext}
		r.Get("/{section}/{name}.{ext}", h.ManPageSectionWithFormat)
		r.Head("/{section}/{name}.{ext}", h.ManPageSectionWithFormat)
		// /man/{os}/{section}/{name} - specific OS
		r.Get("/{os}/{section}/{name}", h.ManPageOSSection)
		r.Head("/{os}/{section}/{name}", h.ManPageOSSection)
		// /man/{os}/{section}/{name}.{ext}
		r.Get("/{os}/{section}/{name}.{ext}", h.ManPageOSSectionWithFormat)
		r.Head("/{os}/{section}/{name}.{ext}", h.ManPageOSSectionWithFormat)
	})

	// Search
	r.Get("/search", h.Search)
	r.Head("/search", h.Search)

	// Browse
	r.Get("/browse", h.Browse)
	r.Head("/browse", h.Browse)
	r.Get("/browse/{section}", h.BrowseSection)
	r.Head("/browse/{section}", h.BrowseSection)
	r.Get("/browse/os/{os}", h.BrowseOS)
	r.Head("/browse/os/{os}", h.BrowseOS)

	// Compare
	r.Route("/compare", func(r chi.Router) {
		r.Get("/{name}", h.Compare)
		r.Head("/{name}", h.Compare)
		r.Get("/{section}/{name}", h.CompareSection)
		r.Head("/{section}/{name}", h.CompareSection)
	})

	// Whatis / Apropos
	r.Get("/whatis/{name}", h.Whatis)
	r.Head("/whatis/{name}", h.Whatis)
	r.Get("/apropos", h.Apropos)
	r.Head("/apropos", h.Apropos)

	apiPrefix := "/api/" + serverAPIVersion(s.cfg)
	graphQLArgumentName := func(name string) string {
		if name == "" {
			return name
		}
		return strings.ToLower(name[:1]) + name[1:]
	}
	serveOpenAPISpec := func(w http.ResponseWriter, r *http.Request) {
		request := r.WithContext(i18n.WithRequestLanguage(r.Context(), h.LanguageForRequest(r)))
		s.swagger.ServeSpecAt(w, request, h.BaseURL(r))
	}
	serveGraphQL := func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		language := h.LanguageForRequest(r)
		ctx = i18n.WithRequestLanguage(ctx, language)
		for _, contract := range s.swagger.Registry().Routes() {
			if contract.GraphQLField == "" || contract.Method != http.MethodGet || !strings.HasPrefix(contract.Path, apiPrefix) {
				continue
			}
			if contract.GraphQLField == "health" && contract.Path != apiPrefix+"/server/healthz" {
				continue
			}
			contract := contract
			ctx = graphql.WithPublicReadResolver(ctx, contract.GraphQLField, func(request *http.Request) (interface{}, error) {
				requestCopy := request.Clone(request.Context())
				requestCopy = requestCopy.WithContext(context.WithValue(requestCopy.Context(), chi.RouteCtxKey, chi.NewRouteContext()))
				urlCopy := *request.URL
				graphqlArgs := request.URL.Query()
				path := contract.Path
				rawPath := contract.Path
				for name := range contract.PathParams {
					value := graphqlArgs.Get(graphQLArgumentName(name))
					if value == "" {
						message := i18n.Translate(language, "errors.graphql_missing_path_argument")
						return nil, graphql.NewResolverError(message, "BAD_REQUEST", http.StatusBadRequest)
					}
					placeholder := "{" + name + "}"
					path = strings.ReplaceAll(path, placeholder, value)
					rawPath = strings.ReplaceAll(rawPath, placeholder, url.PathEscape(value))
				}
				query := url.Values{}
				for _, parameter := range contract.Parameters {
					if parameter.In != "query" {
						continue
					}
					value, exists := graphqlArgs[graphQLArgumentName(parameter.Name)]
					if exists {
						query[parameter.Name] = append([]string(nil), value...)
					}
				}
				urlCopy.Path = path
				urlCopy.RawPath = rawPath
				urlCopy.RawQuery = query.Encode()
				requestCopy.URL = &urlCopy
				requestCopy.Method = http.MethodGet
				requestCopy.RequestURI = urlCopy.EscapedPath()
				if urlCopy.RawQuery != "" {
					requestCopy.RequestURI += "?" + urlCopy.RawQuery
				}
				requestCopy.Header.Set("Accept", "application/json")
				response := httptest.NewRecorder()
				s.router.ServeHTTP(response, requestCopy)
				var value interface{}
				if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
					message := i18n.Translate(language, "errors.server_error")
					return nil, graphql.NewResolverError(message, "INTERNAL_SERVER_ERROR", http.StatusInternalServerError)
				}
				if response.Code >= http.StatusBadRequest {
					apiError, ok := value.(map[string]interface{})
					code, _ := apiError["error"].(string)
					message, _ := apiError["message"].(string)
					if message == "" {
						message = i18n.Translate(language, "errors.server_error")
					}
					if !ok || code == "" {
						code = "INTERNAL_SERVER_ERROR"
					}
					return nil, graphql.NewResolverError(message, code, response.Code)
				}
				if envelope, ok := value.(map[string]interface{}); ok {
					if success, isSuccess := envelope["ok"].(bool); isSuccess && success {
						if data, exists := envelope["data"]; exists {
							return data, nil
						}
					}
				}
				return value, nil
			})
		}
		s.graphql.ServeGraphQL(w, r.WithContext(ctx))
	}

	// The operation registry owns API paths and methods; handlers are bound by
	// operation ID so route templates are not repeated in the router setup.
	apiHandlers := map[string]http.HandlerFunc{
		"get": h.APIRoot, "getHomepage": h.APIHomepage, "getAutodiscover": h.APIAutodiscover,
		"getHealthzAlias": h.APIHealthz, "getServerHealthz": h.APIHealthz,
		"getServerAuthCheck": h.APIAuthCheck, "getStats": h.APIStats,
		"getBrowse": h.APIBrowse, "getBrowseOS": h.APIBrowseOS, "getBrowseSection": h.APIBrowseSection,
		"getSections": h.APISections, "getPlatforms": h.APIPlatforms, "getLanguages": h.APILanguages,
		"getPopular": h.APIPopular, "getClientBinary": h.APIClientBinary,
		"getManName": h.APIManPage, "getManSectionName": h.APIManPageSection,
		"getManOsSectionName": h.APIManPageOSSection, "getManLangOsSectionName": h.APIManPageLang,
		"getSearch": h.APISearch, "getAutocomplete": h.APIAutocomplete, "getSuggest": h.APISuggest,
		"getCompareName": h.APICompare, "getCompareSectionName": h.APICompareSection,
		"getWhatisName": h.APIWhatis, "getApropos": h.APIApropos, "getTldrName": h.APITLDR,
		"getExportFormats": h.APIExportFormats,
		"getServerSwagger": serveOpenAPISpec, "getSwagger": serveOpenAPISpec,
		"getServerGraphql": serveGraphQL, "postServerGraphql": serveGraphQL,
		"getGraphql": serveGraphQL, "postGraphql": serveGraphQL,
		"getServerSecurityPolicy": h.APISecurityPolicy, "getServerAbout": h.APIServerPage,
		"getServerPrivacy": h.APIServerPage, "getServerContact": h.ContactAPI,
		"postServerContact": h.ContactAPI, "postServerReportsName": h.BrowserReport,
		"getServerDpo": h.APIDPO, "getServerHelp": h.APIServerPage,
		"getServerHelpMcp": h.APIServerPage, "getServerTerms": h.APIServerPage,
		"getServerSecurity": h.APISecurityOverview, "getServerSecurityThanks": h.APISecurityThanks,
		"getServerPreferences": h.APIPreferences, "postServerPreferences": h.APIPreferences,
		"getServerPreferencesBookmarks":            h.APIBookmarks,
		"postServerPreferencesBookmarksImport":     h.APIImportBookmarks,
		"postServerPreferencesBookmarksManage":     h.APIManageBookmarks,
		"getServerPreferencesTokens":               h.APIOwnerTokens,
		"getServerPreferencesSync":                 h.APIPreferencesSync,
		"getServerPreferencesSyncImport":           h.PreferencesSyncImport,
		"postServerPreferencesTokensPrimary":       h.APICreateOwnerToken,
		"deleteServerPreferencesTokensPrimary":     h.APIRevokePrimaryToken,
		"postServerPreferencesTokensPrimaryReveal": h.APIRevealOwnerToken,
		"postServerPreferencesTokensPrimaryRotate": h.APIRotatePrimaryToken,
		"postServerPreferencesTokens":              h.APICreateLinkedToken,
		"postServerPreferencesTokensIdReveal":      h.APIRevealLinkedToken,
		"postServerPreferencesTokensIdRotate":      h.APIRotateLinkedToken,
		"patchServerPreferencesTokensId":           h.APIUpdateLinkedToken,
		"deleteServerPreferencesTokensId":          h.APIRevokeLinkedToken,
	}
	registry := s.swagger.Registry()
	for _, route := range registry.Routes() {
		if !strings.HasPrefix(route.Path, "/api/") || route.Internal ||
			route.OperationID == "postServerMcp" || route.OperationID == "postApiMcpAlias" || route.OperationID == "postMcpAlias" {
			continue
		}
		routeHandler, ok := apiHandlers[route.OperationID]
		if !ok {
			panic(fmt.Sprintf("API route %s %s has no handler for operation %s", route.Method, route.Path, route.OperationID))
		}
		if route.OperationID == "postServerReportsName" {
			limiter := BrowserReportsRateLimitMiddleware(s.rateLimiter, s.reportHMACKey)
			routeHandler = func(w http.ResponseWriter, request *http.Request) {
				limiter(http.HandlerFunc(h.BrowserReport)).ServeHTTP(w, request)
			}
		}
		contract, err := registry.BindHandler(route.Method, route.Path, routeHandler)
		if err != nil {
			panic(fmt.Sprintf("mount API route %s %s: %v", route.Method, route.Path, err))
		}
		r.Method(contract.Method, contract.Path, contract.Handler)
		if route.Method == http.MethodGet {
			r.Method(http.MethodHead, contract.Path, contract.Handler)
		}
	}

	// Bulk export per IDEA.md "Export (PDF/EPUB)"
	r.Get("/export/section/{section}", h.ExportSection)
	r.Head("/export/section/{section}", h.ExportSection)
	r.Get("/export/platform/{platform}", h.ExportPlatform)
	r.Head("/export/platform/{platform}", h.ExportPlatform)

	// Feeds
	r.Get("/feed.xml", h.Feed)
	r.Head("/feed.xml", h.Feed)
	r.Get("/rss.xml", h.RSS)
	r.Head("/rss.xml", h.RSS)
	r.Get("/feed/{platform}.xml", h.FeedPlatform)
	r.Head("/feed/{platform}.xml", h.FeedPlatform)
	r.Get("/feed/section/{section}.xml", h.FeedSection)
	r.Head("/feed/section/{section}.xml", h.FeedSection)
	r.Get("/feed/{platform}/{section}", h.FeedCombined)
	r.Head("/feed/{platform}/{section}", h.FeedCombined)
	r.Get("/feed.json", h.FeedJSON)
	r.Head("/feed.json", h.FeedJSON)

	// SEO
	r.Get("/sitemap.xml", h.Sitemap)
	r.Head("/sitemap.xml", h.Sitemap)
	r.Get("/sitemap-{n}.xml", h.SitemapChunk)
	r.Head("/sitemap-{n}.xml", h.SitemapChunk)
	r.Get("/sitemap-pages.xml", h.SitemapPages)
	r.Head("/sitemap-pages.xml", h.SitemapPages)
	r.Get("/sitemap-sections.xml", h.SitemapSections)
	r.Head("/sitemap-sections.xml", h.SitemapSections)
	r.Get("/sitemap-platforms.xml", h.SitemapPlatforms)
	r.Head("/sitemap-platforms.xml", h.SitemapPlatforms)
	r.Get("/robots.txt", h.Robots)
	r.Head("/robots.txt", h.Robots)

	// Well-known files per AI.md PART 12
	r.Route("/.well-known", func(r chi.Router) {
		r.Get("/security.txt", h.SecurityTxt)
		r.Head("/security.txt", h.SecurityTxt)
		r.Get("/llms.txt", h.LLMsTxt)
		r.Head("/llms.txt", h.LLMsTxt)
		r.Get("/pgp-key.asc", h.ProjectPGPKey)
		r.Head("/pgp-key.asc", h.ProjectPGPKey)
		r.Get("/openpgpkey/hu/{hash}", h.ProjectPGPWebKey)
		r.Head("/openpgpkey/hu/{hash}", h.ProjectPGPWebKey)
		r.Get("/openpgpkey/policy", h.ProjectPGPWebKeyPolicy)
		r.Head("/openpgpkey/policy", h.ProjectPGPWebKeyPolicy)
	})
	r.Get("/llms.txt", h.LLMsTxt)
	r.Head("/llms.txt", h.LLMsTxt)

	// PWA manifest per AI.md PART 16
	r.Get("/manifest.json", h.Manifest)
	r.Head("/manifest.json", h.Manifest)
	r.Get("/service-worker.js", h.ServiceWorker)
	r.Head("/service-worker.js", h.ServiceWorker)

	// Favicon per AI.md PART 16
	r.Get("/favicon.ico", h.Favicon)
	r.Head("/favicon.ico", h.Favicon)
	r.Get("/branding/logo", h.BrandLogo)
	r.Head("/branding/logo", h.BrandLogo)
	r.Get("/branding/favicon", h.BrandFavicon)
	r.Head("/branding/favicon", h.BrandFavicon)
	r.Get("/branding/og", h.BrandOGImage)
	r.Head("/branding/og", h.BrandOGImage)

	// OpenAPI / Swagger
	serveOpenAPIUI := func(w http.ResponseWriter, r *http.Request) {
		request := r.WithContext(i18n.WithRequestLanguage(r.Context(), h.LanguageForRequest(r)))
		s.swagger.ServeUI(w, request)
	}
	r.Get("/server/docs/swagger", serveOpenAPIUI)
	r.Head("/server/docs/swagger", serveOpenAPIUI)

	// GraphQL
	serveGraphQLUI := func(w http.ResponseWriter, r *http.Request) {
		request := r.WithContext(i18n.WithRequestLanguage(r.Context(), h.LanguageForRequest(r)))
		s.graphql.ServeUI(w, request)
	}
	r.Get("/server/docs/graphql", serveGraphQLUI)
	r.Head("/server/docs/graphql", serveGraphQLUI)

	// Metrics are internal and require distinct per-service credentials.
	if s.cfg.Server.Metrics == nil || s.cfg.Server.Metrics.Enabled {
		prometheusHandler := s.metricsServiceHandler("prometheus", s.metricsTokens.Prometheus)
		grafanaHandler := s.metricsServiceHandler("grafana", s.metricsTokens.Grafana)
		lokiHandler := s.metricsServiceHandler("loki", s.metricsTokens.Loki)
		for _, route := range []struct {
			path    string
			handler http.Handler
		}{
			{path: "/server/metrics", handler: prometheusHandler},
			{path: "/server/metrics/prometheus", handler: prometheusHandler},
			{path: "/server/metrics/grafana", handler: grafanaHandler},
			{path: "/server/metrics/loki", handler: lokiHandler},
			{path: apiPrefix + "/server/metrics", handler: prometheusHandler},
			{path: apiPrefix + "/server/metrics/prometheus", handler: prometheusHandler},
			{path: apiPrefix + "/server/metrics/grafana", handler: grafanaHandler},
			{path: apiPrefix + "/server/metrics/loki", handler: lokiHandler},
			{path: "/api/metrics", handler: prometheusHandler},
			{path: "/api/metrics/prometheus", handler: prometheusHandler},
			{path: "/api/metrics/grafana", handler: grafanaHandler},
			{path: "/api/metrics/loki", handler: lokiHandler},
		} {
			r.Get(route.path, route.handler.ServeHTTP)
			r.Head(route.path, route.handler.ServeHTTP)
		}
		rootEnabled := s.cfg.Server.Metrics == nil || s.cfg.Server.Metrics.Root.Enabled == nil || *s.cfg.Server.Metrics.Root.Enabled
		if rootEnabled {
			for _, route := range []struct {
				path    string
				handler http.Handler
			}{
				{path: "/metrics", handler: prometheusHandler},
				{path: "/metrics/prometheus", handler: prometheusHandler},
				{path: "/metrics/grafana", handler: grafanaHandler},
				{path: "/metrics/loki", handler: lokiHandler},
			} {
				r.Get(route.path, route.handler.ServeHTTP)
				r.Head(route.path, route.handler.ServeHTTP)
			}
		}
	}

	// Static files (embedded)
	r.Handle("/static/*", h.StaticFiles())
	r.NotFound(h.NotFound)

	// Mount MCP from its canonical operation contract before the live router
	// inventory is reconciled against the OpenAPI operation set.
	mcpTools := s.swagger.MCPTools()
	h.SetMCPHelpTools(mcpTools)
	mcpHandler := h.MCPHandler(mcpTools, r)
	mcpContract, err := s.swagger.Registry().BindHandler(http.MethodPost, apiPrefix+"/server/mcp", mcpHandler.ServeHTTP)
	if err != nil {
		panic(fmt.Sprintf("mount API route %s %s: %v", http.MethodPost, apiPrefix+"/server/mcp", err))
	}
	r.Method(http.MethodPost, mcpContract.Path, mcpContract.Handler)
	for _, route := range []string{"/api/mcp", "/mcp"} {
		r.Method(http.MethodPost, route, mcpHandler)
	}

	var registeredRoutes []string
	if err := chi.Walk(r, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		registeredRoutes = append(registeredRoutes, method+" "+route)
		return nil
	}); err == nil {
		sort.Strings(registeredRoutes)
		s.swagger.SyncRoutes(registeredRoutes)
		registeredRoutes = registeredRoutes[:0]
		if err := chi.Walk(r, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
			registeredRoutes = append(registeredRoutes, method+" "+route)
			return nil
		}); err == nil {
			sort.Strings(registeredRoutes)
			h.SetRegisteredRoutes(registeredRoutes)
			listed := make([]handler.DiscoveryEndpoint, 0)
			for _, endpoint := range s.swagger.ListedEndpoints() {
				listed = append(listed, handler.DiscoveryEndpoint{
					Method: endpoint.Method, Path: endpoint.Path, Summary: endpoint.Summary, Auth: endpoint.Auth,
					RequestDetails: endpoint.RequestDetails, ResponseDetails: endpoint.ResponseDetails,
					ResponseModel: endpoint.ResponseModel, PrimaryFields: endpoint.PrimaryFields,
				})
			}
			h.SetListedEndpoints(listed)
		}
	}

	return r
}

func isGraphQLRoutePath(path string) bool {
	return path == "/api/graphql" || strings.HasPrefix(path, "/api/") && strings.HasSuffix(path, "/server/graphql")
}

func apiAllowedMethods(registry *swagger.RouteRegistry, path string) string {
	methods := make(map[string]struct{})
	for _, route := range registry.Routes() {
		if _, ok := registry.Lookup(route.Method, path); ok {
			methods[route.Method] = struct{}{}
		}
	}
	if _, hasGet := methods[http.MethodGet]; hasGet {
		methods[http.MethodHead] = struct{}{}
	}
	ordered := make([]string, 0, len(methods))
	for method := range methods {
		ordered = append(ordered, method)
	}
	sort.Strings(ordered)
	return strings.Join(ordered, ", ")
}

func debugEndpointsEnabled(cfg *config.Config) bool {
	if cfg == nil || cfg.RuntimeOverrides == nil {
		return false
	}
	enabled, _ := cfg.RuntimeOverrides["debug.enabled"].(bool)
	return enabled
}

// Run starts the HTTP server and handles graceful shutdown.
func (s *Server) Run() error {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	return s.RunContext(ctx, nil)
}

// RunContext serves HTTP until ctx is canceled or the listener fails. A
// supplied listener makes startup deterministic in tests and embedding apps.
func (s *Server) RunContext(ctx context.Context, listener net.Listener) error {
	return s.RunContextReady(ctx, listener, nil)
}

// RunContextReady is RunContext with an optional signal emitted once the HTTP
// serving goroutine has been started.
func (s *Server) RunContextReady(ctx context.Context, listener net.Listener, ready chan<- struct{}) error {
	if ctx == nil {
		return fmt.Errorf("server context is required")
	}
	if os.Geteuid() == 0 && s.startup == nil {
		return fmt.Errorf("root startup requires a prepared startup plan before full configuration is loaded")
	}
	if s.provisioner != nil && listener != nil {
		return fmt.Errorf("injected listener is not supported with HTTPS provisioning")
	}
	ctx, cancelSignals := context.WithCancel(ctx)
	stopSignals := s.watchRuntimeSignals(ctx, cancelSignals)
	defer func() {
		cancelSignals()
		stopSignals()
	}()
	managerContext, stopManager := context.WithCancel(ctx)
	managerDone := make(chan struct{})
	managerStarted := false
	defer func() {
		stopManager()
		if managerStarted {
			<-managerDone
		}
	}()
	ctx = managerContext
	if s.filesystemMaintenance != nil {
		if err := s.filesystemMaintenance.probe(); err != nil {
			log.Printf("ERROR: initial filesystem health check failed: %v", err)
		}
		go s.filesystemMaintenance.run(ctx.Done())
	}

	addr := s.cfg.Server.Address
	if addr == "" {
		addr = "[::]"
	}

	if s.provisioner != nil {
		return s.runHTTPSContext(ctx, addr, ready)
	}

	port := s.cfg.Server.Port
	generatedPort := port == "" || generatedServerPort(s.cfg)
	if port == "" {
		if config.IsApplicationContainer() {
			port = "80"
		} else {
			port = s.getRandomPort()
		}
		if port == "" {
			_ = s.Close()
			return fmt.Errorf("no available server port in 64000-64999")
		}
	}
	if port == "0" {
		log.Printf("WARNING: invalid server.port %q; selecting a random port in 64000-64999", port)
		port = s.getRandomPort()
		if port == "" {
			_ = s.Close()
			return fmt.Errorf("no available server port in 64000-64999")
		}
		generatedPort = true
	}
	listenAddr := net.JoinHostPort(listenHost(addr), port)
	if listener == nil {
		if s.startup != nil {
			listener = s.startup.Take(port)
		}
	}
	if listener == nil {
		var err error
		listener, err = listenTCPWithIPv6Fallback(listenAddr, net.Listen)
		if err != nil {
			if s.scheduler != nil {
				s.scheduler.Stop()
			}
			_ = s.Close()
			return fmt.Errorf("server listen: %w", err)
		}
	}
	listenAddr = listener.Addr().String()
	_, selectedPort, err := net.SplitHostPort(listenAddr)
	if err != nil {
		_ = listener.Close()
		return fmt.Errorf("read selected server port: %w", err)
	}
	internalListener, internalAddr, err := s.bindInternalLoopbackListener(addr, selectedPort)
	if err != nil {
		_ = listener.Close()
		_ = s.Close()
		return err
	}
	persistPort := generatedPort || port == "0"
	if selectedPort != s.cfg.Server.Port {
		s.cfg.Server.Port = selectedPort
	}
	serverConfigPath := filepath.Join(s.cfg.Paths.ConfigDir, "server.yml")
	if _, err := os.Stat(serverConfigPath); os.IsNotExist(err) || persistPort {
		if err := s.cfg.Save(); err != nil {
			log.Printf("WARNING: could not save initial server configuration: %v", err)
		}
	}
	if s.configManager != nil {
		managerStarted = true
		go func() {
			defer close(managerDone)
			if err := s.configManager.Run(managerContext, s.applyConfigReload); err != nil {
				log.Printf("WARNING: config manager stopped: %v", err)
			}
		}()
		if s.handlers != nil && s.handlers.DatabaseUnavailable() {
			go s.retryUnavailableDatabase(managerContext)
		}
	}
	if s.scheduler != nil {
		s.scheduler.Start()
	}
	var systemCollector *metrics.SystemCollector
	if s.metrics != nil && s.metrics.CollectionEnabled() {
		systemCollector = metrics.NewSystemCollector(s.metrics, s.cfg.Paths.DataDir, 30*time.Second)
		systemCollector.Start()
		defer systemCollector.Stop()
	}

	broker := newListenerBroker(listener)
	activeListener := broker.NewListener()
	srv := httpServerForConfig(s.cfg, s.router, listenAddr)
	s.httpMu.Lock()
	s.httpServer, s.httpListeners, s.httpStopping = srv, broker, false
	s.httpMu.Unlock()

	serveErr := make(chan error, 2)
	s.serveInternalLoopback(ctx, internalListener, internalAddr, false, serveErr)
	go func() {
		if err := srv.Serve(activeListener); err != nil && err != http.ErrServerClosed {
			serveErr <- err
		}
	}()
	broker.Switch(activeListener)
	s.httpMu.Lock()
	s.runStartedAt = time.Now().UTC()
	s.httpMu.Unlock()
	s.logAudit(store.AuditEvent{Level: "info", Category: "system", Action: "server.started", ActorType: "system", Details: fmt.Sprintf(`{"version":%q,"mode":%q}`, s.version, s.cfg.Server.Mode), Success: true})
	s.completePreviousMaintenanceRecovery()
	if s.notifier != nil {
		s.notifier.Startup(s.version, s.cfg.Server.Mode)
	}
	if ready != nil {
		close(ready)
	}

	s.startTorBackend()
	go func() {
		refreshContext, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err := s.refreshPublicIPs(refreshContext); err != nil {
			log.Printf("WARNING: startup public IP refresh failed: %v", err)
		}
	}()
	if s.geoip != nil {
		go func() {
			initContext, cancel := context.WithTimeout(ctx, 5*time.Minute)
			defer cancel()
			if err := s.geoip.Init(initContext); err != nil {
				log.Printf("GeoIP: initialization failed: %v", err)
			}
			log.Print("INFO: GeoIP initialized")
		}()
	}
	s.startI2PBackend(ctx)
	s.printStartupBanner(ctx, "http", listenAddr)
	log.Print(serverStatusMessage(s.cfg.Server.I18N.DefaultLanguage, "listening", map[string]string{"address": listenAddr}))
	log.Print(serverStatusMessage(s.cfg.Server.I18N.DefaultLanguage, "mode", map[string]string{"mode": s.cfg.Server.Mode}))

	select {
	case <-ctx.Done():
	case <-s.updateRestart:
	case err := <-serveErr:
		s.recordServerStopped("serve_error")
		s.httpMu.Lock()
		s.httpStopping = true
		s.httpMu.Unlock()
		if s.scheduler != nil {
			s.scheduler.Stop()
		}
		s.shutdownTorBackend(context.Background())
		s.shutdownI2PBackend()
		_ = broker.Close()
		_ = s.Close()
		return fmt.Errorf("server serve: %w", err)
	}

	log.Print(serverStatusMessage(s.cfg.Server.I18N.DefaultLanguage, "shutdown", nil))
	s.httpMu.Lock()
	s.httpStopping = true
	s.httpMu.Unlock()
	if s.scheduler != nil {
		s.scheduler.Stop()
	}
	s.shutdownTorBackend(context.Background())
	s.shutdownI2PBackend()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	s.httpMu.Lock()
	activeServer := s.httpServer
	s.httpMu.Unlock()
	if activeServer == nil {
		activeServer = srv
	}
	if err := activeServer.Shutdown(ctx); err != nil {
		return fmt.Errorf("server shutdown: %w", err)
	}
	s.recordServerStopped("shutdown")
	_ = broker.Close()
	s.httpMu.Lock()
	s.httpServer, s.httpListeners = nil, nil
	s.httpMu.Unlock()
	if err := s.Close(); err != nil {
		log.Printf("Warning: error closing resources: %v", err)
	}
	log.Print(serverStatusMessage(s.cfg.Server.I18N.DefaultLanguage, "stopped", nil))
	if s.updateRestartRequested() {
		return ErrUpdateRestart
	}
	return nil
}

func (s *Server) refreshPublicIPs(ctx context.Context) error {
	if s.outboundTorEnabled() {
		return ssl.RefreshPublicIPsWithClient(ctx, s.OutboundHTTPClientNoRedirect(5*time.Second))
	}
	return ssl.RefreshPublicIPs(ctx)
}

func serverStatusMessage(language, key string, values map[string]string) string {
	translationKey := "cli.server_output." + key
	if len(values) == 0 {
		return i18n.Translate(language, translationKey)
	}
	return i18n.TranslateFormat(language, translationKey, values)
}

func (s *Server) printStartupBanner(ctx context.Context, proto, listenAddr string, additionalListeners ...string) {
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		log.Printf("WARN: unable to resolve startup banner port: %v", err)
		return
	}
	started := time.Now()
	info := serverbanner.BuildInfo(s.version, s.cfg.Server.Mode, proto, port, s.cfg.Server.BaseURL, s.cfg.Server.I18N.DefaultLanguage, started)
	info.Debug = s.cfg.Server.Mode == "debug"
	if s.cfg.RuntimeOverrides != nil {
		if color, ok := s.cfg.RuntimeOverrides["cli.color"].(string); ok && color != "auto" {
			forceColor := color == "yes"
			info.ForceColor = &forceColor
		}
		if emoji, ok := s.cfg.RuntimeOverrides["output.emoji"].(bool); ok {
			info.ForceEmoji = &emoji
		}
	}
	info.AdminToken = s.startupSetupToken
	s.startupSetupToken = ""
	for _, listener := range additionalListeners {
		_, additionalPort, splitErr := net.SplitHostPort(listener)
		if splitErr == nil {
			if address := serverbanner.PublicURL("http", serverbanner.ResolveFQDN(s.cfg.Server.Mode), additionalPort, s.cfg.Server.BaseURL); address != "" {
				info.URLs = append([]string{address}, info.URLs...)
			}
		}
	}
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if s.tor != nil && s.tor.IsRunning() {
			info.OnionAddress = s.TorOnionAddress()
		}
		if s.i2p != nil && s.i2p.Info().Running {
			info.I2PAddress = s.i2p.Address()
		}
		if info.OnionAddress != "" && (s.i2p == nil || !s.i2p.Info().Enabled || info.I2PAddress != "") {
			break
		}
		select {
		case <-ctx.Done():
			goto resolved
		case <-deadline.C:
			goto resolved
		case <-ticker.C:
		}
	}
resolved:
	if len(info.URLs) == 0 {
		log.Printf("WARN: public server host is unresolved; startup banner has no URL")
	}
	var writer interface{ WriteBanner([]byte) error } = startupBannerLogger{manager: s.logManager}
	if err := serverbanner.WriteServerStartupBanner(info, writer); err != nil {
		log.Printf("WARN: could not write startup banner: %v", err)
	}
}

type startupBannerLogger struct {
	manager *serverlogging.Manager
}

func (w startupBannerLogger) WriteBanner(value []byte) error {
	if w.manager != nil {
		return w.manager.WriteBanner(value)
	}
	_, err := os.Stderr.Write(value)
	return err
}

func (s *Server) dumpStatus() {
	if s == nil {
		return
	}
	mode := "unknown"
	if s.cfg != nil && strings.TrimSpace(s.cfg.Server.Mode) != "" {
		mode = s.cfg.Server.Mode
	}
	s.httpMu.Lock()
	started := s.runStartedAt
	s.httpMu.Unlock()
	if started.IsZero() {
		log.Printf("Status: version=%s mode=%s state=starting", s.version, mode)
		return
	}
	log.Printf("Status: version=%s mode=%s uptime=%s", s.version, mode, time.Since(started).Round(time.Second))
}

func (s *Server) startTorBackend() {
	s.torMu.Lock()
	defer s.torMu.Unlock()
	s.startTorBackendLocked()
}

func (s *Server) startTorBackendLocked() {
	if !s.torEnabled.Load() || s.tor == nil {
		s.updateTorMetrics()
		return
	}
	if err := s.tor.Start(context.Background()); err != nil {
		s.updateTorMetrics()
		log.Printf("WARN: Tor startup unavailable: %v", err)
		return
	}
	s.updateTorMetrics()
	listener := s.tor.BackendListener()
	if listener == nil {
		return
	}
	torServer := &http.Server{
		Handler:           s.router,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       60 * time.Second,
		ConnContext:       torConnectionContext,
	}
	s.torHTTPServer = torServer
	go func() {
		if err := torServer.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Printf("WARN: Tor backend listener stopped: %v", err)
		}
	}()
}

func torConnectionContext(ctx context.Context, conn net.Conn) context.Context {
	ctx = requestinfo.WithTorRequest(ctx)
	if circuitID, ok := tor.CircuitID(conn); ok {
		ctx = requestinfo.WithTorCircuitID(ctx, fmt.Sprintf("tor:%d", circuitID))
	}
	return ctx
}

func (s *Server) startI2PBackend(ctx context.Context) {
	if s.i2p != nil {
		s.i2p.Start(ctx, s.router)
	}
}

func (s *Server) shutdownI2PBackend() {
	if s.i2p != nil {
		if err := s.i2p.Close(); err != nil {
			log.Printf("WARN: I2P shutdown: %v", err)
		}
	}
}

func (s *Server) shutdownTorBackend(ctx context.Context) {
	s.torMu.Lock()
	defer s.torMu.Unlock()
	s.shutdownTorBackendLocked(ctx)
}

func (s *Server) shutdownTorBackendLocked(ctx context.Context) {
	if err := s.shutdownTorBackendCheckedLocked(ctx); err != nil {
		log.Printf("WARN: Tor backend shutdown: %v", err)
	}
}

func (s *Server) shutdownTorBackendCheckedLocked(ctx context.Context) error {
	var shutdownErr error
	if s.torHTTPServer != nil {
		if err := s.torHTTPServer.Shutdown(ctx); err != nil {
			log.Printf("WARN: Tor HTTP backend shutdown: %v", err)
			shutdownErr = err
		}
		s.torHTTPServer = nil
	}
	if s.tor != nil {
		if err := s.tor.Stop(ctx); err != nil {
			log.Printf("WARN: Tor process shutdown: %v", err)
			shutdownErr = errors.Join(shutdownErr, err)
		}
	}
	return shutdownErr
}

func (s *Server) restartTorForConfig(cfg *config.Config) {
	s.torMu.Lock()
	defer s.torMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s.shutdownTorBackendLocked(ctx)
	s.torEnabled.Store(cfg != nil && cfg.Server.Tor != nil && cfg.Server.Tor.Enabled)
	s.tor = s.newTorService(cfg)
	s.startTorBackendLocked()
	log.Printf("INFO: restarted Tor after configuration change")
}

// parsePort returns the int representation of a port string. Falls back to 0
// for non-numeric input — callers that need a real port (Tor hidden service)
// should treat 0 as "no Tor".
func listenHost(address string) string {
	if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
		return strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
	}
	return address
}

func loopbackHostForBind(address string) string {
	ip := net.ParseIP(listenHost(address))
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() {
		return ""
	}
	if ip.To4() != nil {
		return "127.0.0.1"
	}
	return "::1"
}

func loopbackListenerKey(host, port string) string {
	return "loopback:" + net.JoinHostPort(host, port)
}

func internalHealthPort(portSpec string) string {
	ports, err := config.ParsePortSpec(portSpec)
	if err != nil || len(ports) == 0 {
		return ""
	}
	if len(ports) == 2 && ports[0] == 0 {
		return strconv.Itoa(ports[1])
	}
	return strconv.Itoa(ports[0])
}

func (s *Server) healthcheckSelf(parent context.Context) error {
	if s == nil || s.cfg == nil {
		return errors.New("health check: server configuration is unavailable")
	}
	port := s.cfg.Server.Port
	useTLS := s.cfg.Server.SSL.Enabled
	if useTLS && s.cfg.Server.HTTPSPort != "" {
		port = s.cfg.Server.HTTPSPort
	}
	port = internalHealthPort(port)
	if port == "" {
		return errors.New("health check: bound listener port is unavailable")
	}
	bindAddress := strings.TrimSpace(s.cfg.Server.Address)
	loopbackHost := loopbackHostForBind(bindAddress)
	if loopbackHost == "" {
		if strings.Contains(bindAddress, ":") {
			loopbackHost = "::1"
		} else {
			loopbackHost = "127.0.0.1"
		}
	}
	baseURL, err := config.NormalizeBaseURL(s.cfg.Server.BaseURL)
	if err != nil {
		return fmt.Errorf("health check: invalid base URL: %w", err)
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	endpoint := scheme + "://" + net.JoinHostPort(loopbackHost, port) + strings.TrimSuffix(baseURL, "/") + "/api/" + serverAPIVersion(s.cfg) + "/server/healthz"
	transport := &http.Transport{Proxy: nil}
	// #nosec G402 -- certificate verification is disabled only for this loopback request.
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: useTLS}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("health check: build request: %w", err)
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("health check: request failed: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusServiceUnavailable {
		return fmt.Errorf("health check: unexpected status %d", response.StatusCode)
	}
	return nil
}

func internalRoutesOnly(handler http.Handler, baseURL, apiVersion string) http.Handler {
	prefix, err := config.NormalizeBaseURL(baseURL)
	if err != nil {
		prefix = "/"
	}
	root := strings.TrimSuffix(prefix, "/")
	healthPaths := map[string]struct{}{
		root + "/healthz":        {},
		root + "/server/healthz": {},
		root + "/api/" + serverAPIVersion(&config.Config{Server: config.ServerConfig{APIVersion: apiVersion}}) + "/server/healthz": {},
	}
	torPrefix := root + "/server/tor"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, allowed := healthPaths[r.URL.Path]; allowed || r.URL.Path == torPrefix || strings.HasPrefix(r.URL.Path, torPrefix+"/") {
			handler.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

func (s *Server) bindInternalLoopbackListener(publicAddress, port string) (net.Listener, string, error) {
	host := loopbackHostForBind(publicAddress)
	if host == "" {
		return nil, "", nil
	}
	address := net.JoinHostPort(host, port)
	if s.startup != nil {
		if listener := s.startup.TakeLoopback(publicAddress, port); listener != nil {
			return listener, address, nil
		}
	}
	listener, err := listenTCPWithIPv6Fallback(address, net.Listen)
	if err != nil {
		return nil, "", fmt.Errorf("bind internal loopback listener %s: %w", address, err)
	}
	return listener, address, nil
}

func (s *Server) serveInternalLoopback(ctx context.Context, listener net.Listener, address string, useTLS bool, serveErrors chan<- error) {
	if listener == nil {
		return
	}
	server := httpServerForConfig(s.cfg, internalRoutesOnly(s.router, s.cfg.Server.BaseURL, s.cfg.Server.APIVersion), address)
	serveListener := listener
	if useTLS {
		tlsConfig := ssl.DefaultTLSConfig()
		tlsConfig.GetCertificate = s.provisioner.GetCertificate
		tlsConfig.NextProtos = append(tlsConfig.NextProtos, "h2", "http/1.1", "acme-tls/1")
		server.TLSConfig = tlsConfig
		serveListener = tls.NewListener(listener, tlsConfig)
	}
	s.httpMu.Lock()
	s.internalHTTPServers = append(s.internalHTTPServers, server)
	s.httpMu.Unlock()
	finished := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = server.Shutdown(shutdownCtx)
		case <-finished:
		}
	}()
	go func() {
		defer close(finished)
		if err := server.Serve(serveListener); err != nil && err != http.ErrServerClosed {
			select {
			case serveErrors <- fmt.Errorf("internal loopback server: %w", err):
			default:
			}
		}
	}()
}

func (s *Server) shutdownInternalHTTPServer() {
	s.httpMu.Lock()
	servers := s.internalHTTPServers
	s.internalHTTPServers = nil
	s.httpMu.Unlock()
	if len(servers) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, server := range servers {
		if err := server.Shutdown(ctx); err != nil {
			log.Printf("WARN: internal loopback server shutdown: %v", err)
		}
	}
}

var unsupportedIPv6ListenWarning sync.Once

func listenTCPWithIPv6Fallback(address string, listen func(string, string) (net.Listener, error)) (net.Listener, error) {
	listener, err := listen("tcp", address)
	if err == nil {
		return listener, nil
	}
	host, port, splitErr := net.SplitHostPort(address)
	if splitErr != nil || host != "::" || !isUnsupportedIPv6Error(err) {
		return nil, err
	}
	listener, fallbackErr := listen("tcp", net.JoinHostPort("0.0.0.0", port))
	if fallbackErr != nil {
		return nil, fmt.Errorf("IPv6 listen failed (%v), IPv4 fallback failed: %w", err, fallbackErr)
	}
	unsupportedIPv6ListenWarning.Do(func() {
		log.Printf("WARNING: IPv6 is unavailable; listening on IPv4 address 0.0.0.0")
	})
	return listener, nil
}

func isUnsupportedIPv6Error(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "address family not supported") ||
		strings.Contains(message, "address family not available") ||
		strings.Contains(message, "address incompatible with the requested protocol") ||
		strings.Contains(message, "protocol not supported")
}

func parsePort(p string) int {
	if p == "" {
		return 0
	}
	n := 0
	for _, c := range p {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func (s *Server) runHTTPSContext(ctx context.Context, addr string, ready chan<- struct{}) error {
	httpsPort := s.cfg.Server.HTTPSPort
	httpPort := s.cfg.Server.HTTPRedirectPort
	generatedPort := s.cfg.Server.Port == "" || s.cfg.Server.Port == "0" || generatedServerPort(s.cfg)
	if generatedPort {
		if s.cfg.Server.Port == "0" {
			log.Printf("WARNING: invalid server.port %q; selecting a random port in 64000-64999", s.cfg.Server.Port)
		}
		if s.cfg.Server.Port != "" && s.cfg.Server.Port != "0" {
			httpsPort = s.cfg.Server.Port
		} else if s.cfg.Server.Port == "" && config.IsApplicationContainer() {
			httpsPort = "80"
		} else {
			httpsPort = s.getRandomPort()
		}
		if httpsPort == "" {
			_ = s.Close()
			return fmt.Errorf("no available server port in 64000-64999")
		}
		s.cfg.Server.Port = httpsPort
		s.cfg.Server.HTTPSPort = httpsPort
		httpPort = ""
	}
	if httpsPort == "" {
		_ = s.Close()
		return fmt.Errorf("HTTPS listener port is not configured")
	}

	httpsAddr := net.JoinHostPort(listenHost(addr), httpsPort)
	httpAddr := ""
	if httpPort != "" {
		httpAddr = net.JoinHostPort(listenHost(addr), httpPort)
	}

	var httpListener, httpsListener net.Listener
	if s.startup != nil {
		if httpPort != "" {
			httpListener = s.startup.Take(httpPort)
		}
		httpsListener = s.startup.Take(httpsPort)
	}
	closeListeners := func() {
		if httpListener != nil {
			_ = httpListener.Close()
		}
		if httpsListener != nil {
			_ = httpsListener.Close()
		}
	}
	bind := func(address, protocol string) (net.Listener, error) {
		listener, err := listenTCPWithIPv6Fallback(address, net.Listen)
		if err != nil {
			return nil, fmt.Errorf("%s listen: %w", protocol, err)
		}
		return listener, nil
	}
	if httpPort != "" && os.Geteuid() == 0 && parsePort(httpPort) < 1024 {
		var err error
		httpListener, err = bind(httpAddr, "http")
		if err != nil {
			_ = s.Close()
			return err
		}
	}
	if os.Geteuid() == 0 && parsePort(httpsPort) < 1024 {
		var err error
		httpsListener, err = bind(httpsAddr, "https")
		if err != nil {
			closeListeners()
			_ = s.Close()
			return err
		}
	}
	if httpPort != "" && httpListener == nil {
		var err error
		httpListener, err = bind(httpAddr, "http")
		if err != nil {
			closeListeners()
			_ = s.Close()
			return err
		}
	}
	if httpsListener == nil {
		var err error
		httpsListener, err = bind(httpsAddr, "https")
		if err != nil {
			closeListeners()
			_ = s.Close()
			return err
		}
	}
	internalPort := httpPort
	internalTLS := false
	if internalPort == "" {
		internalPort = httpsPort
		internalTLS = true
	}
	internalListeners := make([]struct {
		listener net.Listener
		address  string
		useTLS   bool
	}, 0, 2)
	seenInternalPorts := make(map[string]struct{}, 2)
	for _, internal := range []struct {
		port   string
		useTLS bool
	}{{port: internalPort, useTLS: internalTLS}, {port: httpsPort, useTLS: true}} {
		if _, exists := seenInternalPorts[internal.port]; exists {
			continue
		}
		seenInternalPorts[internal.port] = struct{}{}
		listener, address, bindErr := s.bindInternalLoopbackListener(addr, internal.port)
		if bindErr != nil {
			for _, opened := range internalListeners {
				_ = opened.listener.Close()
			}
			closeListeners()
			_ = s.Close()
			return bindErr
		}
		if listener != nil {
			internalListeners = append(internalListeners, struct {
				listener net.Listener
				address  string
				useTLS   bool
			}{listener: listener, address: address, useTLS: internal.useTLS})
		}
	}
	serverConfigPath := filepath.Join(s.cfg.Paths.ConfigDir, "server.yml")
	_, statErr := os.Stat(serverConfigPath)
	if generatedPort || os.IsNotExist(statErr) {
		if err := s.cfg.Save(); err != nil {
			log.Printf("WARNING: could not save initial server configuration: %v", err)
		}
	}

	updates := make(chan ssl.HTTPTimeouts, 1)
	s.httpMu.Lock()
	s.sslTimeoutUpdates = updates
	s.httpStopping = false
	s.httpMu.Unlock()
	serveContext, cancelServe := context.WithCancel(ctx)
	defer cancelServe()
	errCh := make(chan error, len(internalListeners)+1)
	for _, internal := range internalListeners {
		s.serveInternalLoopback(serveContext, internal.listener, internal.address, internal.useTLS, errCh)
	}
	go func() {
		if httpListener == nil {
			errCh <- ssl.ServeTLSOnListenerWithTimeoutUpdates(serveContext, httpsAddr, httpsListener, s.router, s.provisioner, httpTimeoutsForConfig(s.cfg), updates, ready)
			return
		}
		errCh <- ssl.ServeBothOnListenersWithRedirectOptions(serveContext, httpAddr, httpsAddr, httpListener, httpsListener, s.router, s.provisioner, httpTimeoutsForConfig(s.cfg), updates, ready, ssl.HTTPRedirectOptions{
			HTTPSPort: httpsPort, ResolveHost: s.httpRedirectHost, ServePlain: s.httpRedirectOverlay,
			UnavailableHostMessage: func(r *http.Request) string {
				return i18n.Translate(i18n.LangFromRequest(r), "server_ui.http_errors.https_host_unavailable")
			},
		})
	}()
	s.httpMu.Lock()
	s.runStartedAt = time.Now().UTC()
	s.httpMu.Unlock()
	s.logAudit(store.AuditEvent{Level: "info", Category: "system", Action: "server.started", ActorType: "system", Details: fmt.Sprintf(`{"version":%q,"mode":%q}`, s.version, s.cfg.Server.Mode), Success: true})
	if s.notifier != nil {
		s.notifier.Startup(s.version, s.cfg.Server.Mode)
	}

	s.startTorBackend()
	s.startI2PBackend(ctx)
	if httpAddr != "" {
		s.printStartupBanner(ctx, "https", httpsAddr, httpAddr)
	} else {
		s.printStartupBanner(ctx, "https", httpsAddr)
	}
	log.Print(serverStatusMessage(s.cfg.Server.I18N.DefaultLanguage, "listening", map[string]string{"address": httpsAddr}))
	log.Print(serverStatusMessage(s.cfg.Server.I18N.DefaultLanguage, "mode", map[string]string{"mode": s.cfg.Server.Mode}))

	var serveErr error
	select {
	case <-ctx.Done():
		log.Print(serverStatusMessage(s.cfg.Server.I18N.DefaultLanguage, "shutdown", nil))
		if err := <-errCh; err != nil {
			log.Printf("HTTPS server shutdown: %v", err)
			serveErr = err
		}
	case <-s.updateRestart:
		log.Print(serverStatusMessage(s.cfg.Server.I18N.DefaultLanguage, "staged_update", nil))
		if err := <-errCh; err != nil {
			log.Printf("HTTPS server shutdown: %v", err)
			serveErr = err
		}
	case err := <-errCh:
		if err != nil {
			log.Printf("HTTPS server: %v", err)
			serveErr = err
		}
	}
	cancelServe()
	s.shutdownInternalHTTPServer()
	if serveErr != nil {
		s.recordServerStopped("serve_error")
	} else {
		s.recordServerStopped("shutdown")
	}

	s.httpMu.Lock()
	s.httpStopping = true
	updates = s.sslTimeoutUpdates
	s.sslTimeoutUpdates = nil
	s.httpMu.Unlock()
	if updates != nil {
		close(updates)
	}
	if s.scheduler != nil {
		s.scheduler.Stop()
	}
	s.shutdownTorBackend(context.Background())
	s.shutdownI2PBackend()

	if err := s.Close(); err != nil {
		log.Printf("Warning: error closing resources: %v", err)
	}
	log.Print(serverStatusMessage(s.cfg.Server.I18N.DefaultLanguage, "stopped", nil))
	if serveErr == nil && s.updateRestartRequested() {
		return ErrUpdateRestart
	}
	return serveErr
}

func (s *Server) httpRedirectHost(r *http.Request) string {
	if s != nil && s.handlers != nil && r != nil {
		if resolved, err := url.Parse(s.handlers.BuildURL(r, "/")); err == nil && resolved.Hostname() != "" {
			return resolved.Hostname()
		}
	}
	development := s != nil && s.cfg != nil && strings.EqualFold(s.cfg.Server.Mode, "development")
	return ssl.GetFQDN(config.ProjectName, development)
}

func (s *Server) httpRedirectOverlay(r *http.Request) bool {
	return r != nil && (requestinfo.IsTorRequest(r.Context()) || i2p.IsI2PRequest(r))
}

// getRandomPort returns a random available port in the 64000-64999 range.
func (s *Server) getRandomPort() string {
	return SelectAvailablePort()
}

func generatedServerPort(cfg *config.Config) bool {
	if cfg == nil || cfg.RuntimeOverrides == nil {
		return false
	}
	generated, _ := cfg.RuntimeOverrides["server.port.generated"].(bool)
	return generated
}

// SelectAvailablePort returns a currently unused port from the server range.
func SelectAvailablePort() string {
	// Start at a random point and inspect the full range so selection does not
	// favor the lowest available port while still finding a free port reliably.
	start := rand.Intn(1000)
	for offset := 0; offset < 1000; offset++ {
		port := 64000 + (start+offset)%1000
		addr := fmt.Sprintf(":%d", port)
		listener, err := net.Listen("tcp", addr)
		if err == nil {
			_ = listener.Close()
			return fmt.Sprintf("%d", port)
		}
	}
	return ""
}
