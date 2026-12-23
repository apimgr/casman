// Package metrics implements Prometheus-compatible metrics for casman.
// See AI.md PART 21 for details.
package metrics

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const namespace = "casman"

// Config holds metrics configuration.
type Config struct {
	Enabled        bool
	Endpoint       string
	Token          string
	IncludeSystem  bool
	IncludeRuntime bool
}

// DefaultConfig returns the default metrics configuration.
func DefaultConfig() Config {
	return Config{
		Enabled:        true,
		Endpoint:       "/metrics",
		IncludeSystem:  true,
		IncludeRuntime: true,
	}
}

// Metrics holds all Prometheus metrics.
type Metrics struct {
	config             Config
	registry           *prometheus.Registry
	startTime          time.Time
	lokiStatusMu       sync.RWMutex
	lokiStatusProvider func() LokiDeliveryStatus

	// Version info
	version   string
	commit    string
	buildDate string
	goVersion string

	// Application metrics
	appInfo           *prometheus.GaugeVec
	appUptime         prometheus.Gauge
	appStartTimestamp prometheus.Gauge

	// Go runtime metrics
	goGoroutines   prometheus.Gauge
	goMemAlloc     prometheus.Gauge
	goMemSys       prometheus.Gauge
	goGCRuns       prometheus.Counter
	goGCPauseTotal prometheus.Counter
	runtimeMu      sync.Mutex
	lastGC         uint32
	lastPause      uint64

	// HTTP metrics
	httpRequestsTotal   *prometheus.CounterVec
	httpRequestDuration *prometheus.HistogramVec
	httpRequestSize     *prometheus.HistogramVec
	httpResponseSize    *prometheus.HistogramVec
	httpActiveRequests  prometheus.Gauge

	// Database metrics
	dbQueriesTotal     *prometheus.CounterVec
	dbQueryDuration    *prometheus.HistogramVec
	dbConnectionsOpen  prometheus.Gauge
	dbConnectionsInUse prometheus.Gauge
	dbErrorsTotal      *prometheus.CounterVec
	dbBusyTotal        prometheus.Counter
	dbWriteWait        prometheus.Histogram

	// Cache metrics
	cacheHitsTotal      *prometheus.CounterVec
	cacheMissesTotal    *prometheus.CounterVec
	cacheEvictionsTotal *prometheus.CounterVec
	cacheSize           *prometheus.GaugeVec
	cacheBytes          *prometheus.GaugeVec

	// Auth metrics
	authAttemptsTotal *prometheus.CounterVec
	ownerTokensActive *prometheus.GaugeVec

	// Rate-limit metrics
	rateLimitRequestsTotal *prometheus.CounterVec
	rateLimitBlockedTotal  *prometheus.CounterVec

	// Tor metrics
	torEnabled            prometheus.Gauge
	torRunning            prometheus.Gauge
	torCircuitEstablished prometheus.Gauge
	torRequestsTotal      prometheus.Counter

	// Scheduler metrics
	schedulerTasksTotal   *prometheus.CounterVec
	schedulerTaskDuration *prometheus.HistogramVec
	schedulerTasksRunning *prometheus.GaugeVec
	schedulerLastRun      *prometheus.GaugeVec

	// Business metrics
	catalogManPages         prometheus.Gauge
	manPageAPIRequestsTotal prometheus.Counter
	remoteLogDroppedEvents  *prometheus.GaugeVec

	// System metrics
	systemCPUUsage    prometheus.Gauge
	systemMemoryUsage prometheus.Gauge
	systemMemoryUsed  prometheus.Gauge
	systemMemoryTotal prometheus.Gauge
	systemDiskUsage   *prometheus.GaugeVec
	systemDiskUsed    *prometheus.GaugeVec
	systemDiskTotal   *prometheus.GaugeVec
}

// LokiDeliveryStatus contains only non-sensitive outbound delivery state.
type LokiDeliveryStatus struct {
	Enabled         bool       `json:"enabled"`
	State           string     `json:"state"`
	QueueDepth      int        `json:"queue_depth"`
	LastSuccessAt   *time.Time `json:"last_success_at"`
	LastFailureCode *string    `json:"last_failure_code"`
}

// New creates a new Metrics instance.
func New(cfg Config, version, commit, buildDate string) *Metrics {
	m := &Metrics{
		config:    cfg,
		registry:  prometheus.NewRegistry(),
		startTime: time.Now(),
		version:   version,
		commit:    commit,
		buildDate: buildDate,
		goVersion: runtime.Version(),
	}

	m.initMetrics()
	var runtimeStats runtime.MemStats
	runtime.ReadMemStats(&runtimeStats)
	m.lastGC = runtimeStats.NumGC
	m.lastPause = runtimeStats.PauseTotalNs

	// Register Go runtime metrics if enabled
	if cfg.IncludeRuntime {
		m.registry.MustRegister(collectors.NewGoCollector())
	}

	// Set app info
	m.appInfo.WithLabelValues(m.version, m.commit, m.buildDate, m.goVersion).Set(1)
	m.appStartTimestamp.Set(float64(m.startTime.Unix()))
	for _, kind := range []string{"primary", "linked"} {
		m.ownerTokensActive.WithLabelValues(kind).Set(0)
	}
	for _, limit := range []string{"global", "per_ip", "per_user", "per_endpoint"} {
		for _, status := range []string{"allowed", "limited"} {
			m.rateLimitRequestsTotal.WithLabelValues(limit, status).Add(0)
		}
		m.rateLimitBlockedTotal.WithLabelValues(limit).Add(0)
	}

	return m
}

// initMetrics initializes all metric collectors.
func (m *Metrics) initMetrics() {
	// HTTP duration buckets
	durationBuckets := []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}
	// Size buckets
	sizeBuckets := []float64{100, 1000, 10000, 100000, 1000000, 10000000}
	// DB query buckets
	dbBuckets := []float64{0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1}

	// Application metrics
	m.appInfo = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: namespace,
			Name:      "app_info",
			Help:      "Application build information",
		},
		[]string{"version", "commit", "build_date", "go_version"},
	)

	m.appUptime = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "app_uptime_seconds",
		Help:      "Seconds since application start",
	})

	m.appStartTimestamp = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "app_start_timestamp",
		Help:      "Unix timestamp when application started",
	})

	// These project-prefixed runtime metrics provide stable names for dashboards.
	m.goGoroutines = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Name: "go_goroutines", Help: "Number of goroutines",
	})
	m.goMemAlloc = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Name: "go_mem_alloc_bytes", Help: "Bytes allocated and in use",
	})
	m.goMemSys = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Name: "go_mem_sys_bytes", Help: "Total bytes obtained from the system",
	})
	m.goGCRuns = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Name: "go_gc_runs_total", Help: "Total number of garbage collection runs",
	})
	m.goGCPauseTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Name: "go_gc_pause_total_seconds", Help: "Total time spent in garbage collection pauses",
	})

	// HTTP metrics
	m.httpRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "http_requests_total",
			Help:      "Total HTTP requests processed",
		},
		[]string{"method", "path", "status"},
	)

	m.httpRequestDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: namespace,
			Name:      "http_request_duration_seconds",
			Help:      "Request latency distribution",
			Buckets:   durationBuckets,
		},
		[]string{"method", "path"},
	)

	m.httpRequestSize = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: namespace,
			Name:      "http_request_size_bytes",
			Help:      "Request body size distribution",
			Buckets:   sizeBuckets,
		},
		[]string{"method", "path"},
	)

	m.httpResponseSize = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: namespace,
			Name:      "http_response_size_bytes",
			Help:      "Response body size distribution",
			Buckets:   sizeBuckets,
		},
		[]string{"method", "path"},
	)

	m.httpActiveRequests = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "http_active_requests",
		Help:      "Number of requests currently being processed",
	})

	// Database metrics
	m.dbQueriesTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "db_queries_total",
			Help:      "Total database queries",
		},
		[]string{"operation", "table"},
	)

	m.dbQueryDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: namespace,
			Name:      "db_query_duration_seconds",
			Help:      "Query latency distribution",
			Buckets:   dbBuckets,
		},
		[]string{"operation", "table"},
	)

	m.dbConnectionsOpen = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "db_connections_open",
		Help:      "Number of open connections in pool",
	})

	m.dbConnectionsInUse = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "db_connections_in_use",
		Help:      "Number of connections actively in use",
	})

	m.dbErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "db_errors_total",
			Help:      "Total database errors",
		},
		[]string{"operation", "error_type"},
	)
	m.dbBusyTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "db_busy_total",
		Help:      "SQLite writes that encountered and retried a busy or locked error",
	})
	m.dbWriteWait = prometheus.NewHistogram(prometheus.HistogramOpts{
		Namespace: namespace,
		Name:      "db_write_wait_seconds",
		Help:      "Time SQLite writes waited for the serialized writer and file lock",
		Buckets:   []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
	})

	// Cache metrics
	m.cacheHitsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "cache_hits_total",
			Help:      "Total cache hits",
		},
		[]string{"cache"},
	)

	m.cacheMissesTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "cache_misses_total",
			Help:      "Total cache misses",
		},
		[]string{"cache"},
	)

	m.cacheEvictionsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "cache_evictions_total",
			Help:      "Total cache evictions",
		},
		[]string{"cache"},
	)

	m.cacheSize = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: namespace,
			Name:      "cache_size",
			Help:      "Current number of items in cache",
		},
		[]string{"cache"},
	)

	m.cacheBytes = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: namespace,
			Name:      "cache_bytes",
			Help:      "Current cache size in bytes",
		},
		[]string{"cache"},
	)

	// Auth metrics
	m.authAttemptsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "auth_attempts_total",
			Help:      "Total authentication attempts",
		},
		[]string{"method", "status"},
	)

	m.ownerTokensActive = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "owner_tokens_active",
		Help:      "Number of active owner tokens by kind",
	}, []string{"kind"})
	m.rateLimitRequestsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "ratelimit_requests_total",
		Help:      "Rate-limited requests by limit and outcome",
	}, []string{"limit", "status"})
	m.rateLimitBlockedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "ratelimit_blocked_total",
		Help:      "Requests blocked by rate limiter",
	}, []string{"limit"})
	m.torEnabled = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Name: "tor_enabled", Help: "Whether a Tor binary was found",
	})
	m.torRunning = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Name: "tor_running", Help: "Whether the Tor process is running",
	})
	m.torCircuitEstablished = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Name: "tor_circuit_established", Help: "Whether a Tor circuit is established",
	})
	m.torRequestsTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Name: "tor_requests_total", Help: "Total requests served through the Tor hidden service",
	})

	m.schedulerTasksTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "scheduler_tasks_total", Help: "Total number of scheduled tasks executed",
	}, []string{"task", "status"})
	m.schedulerTaskDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace, Name: "scheduler_task_duration_seconds", Help: "Scheduled task duration in seconds",
		Buckets: []float64{0.1, 0.5, 1, 5, 10, 30, 60, 300, 600},
	}, []string{"task"})
	m.schedulerTasksRunning = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Name: "scheduler_tasks_running", Help: "Number of currently running scheduled tasks",
	}, []string{"task"})
	m.schedulerLastRun = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Name: "scheduler_last_run_timestamp", Help: "Timestamp of the last scheduled task run",
	}, []string{"task"})
	m.catalogManPages = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Name: "catalog_man_pages_total", Help: "Number of man pages available in the catalog",
	})
	m.manPageAPIRequestsTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Name: "man_page_api_requests_total", Help: "Successful requests for man page API resources",
	})
	m.remoteLogDroppedEvents = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "remote_log_dropped_events",
		Help:      "Cumulative remote log events dropped by bounded delivery sinks",
	}, []string{"sink"})

	// System metrics
	m.systemCPUUsage = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "system_cpu_usage_percent",
		Help:      "Current CPU usage percentage (0-100)",
	})

	m.systemMemoryUsage = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "system_memory_usage_percent",
		Help:      "Current memory usage percentage (0-100)",
	})

	m.systemMemoryUsed = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "system_memory_used_bytes",
		Help:      "Memory currently in use",
	})

	m.systemMemoryTotal = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "system_memory_total_bytes",
		Help:      "Total system memory",
	})

	m.systemDiskUsage = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: namespace,
			Name:      "system_disk_usage_percent",
			Help:      "Disk usage percentage for data directory",
		},
		[]string{"path"},
	)

	m.systemDiskUsed = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: namespace,
			Name:      "system_disk_used_bytes",
			Help:      "Disk space used",
		},
		[]string{"path"},
	)

	m.systemDiskTotal = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: namespace,
			Name:      "system_disk_total_bytes",
			Help:      "Total disk space",
		},
		[]string{"path"},
	)

	// Register all metrics
	m.registry.MustRegister(
		m.appInfo,
		m.appUptime,
		m.appStartTimestamp,
		m.httpRequestsTotal,
		m.httpRequestDuration,
		m.httpRequestSize,
		m.httpResponseSize,
		m.httpActiveRequests,
		m.dbQueriesTotal,
		m.dbQueryDuration,
		m.dbConnectionsOpen,
		m.dbConnectionsInUse,
		m.dbErrorsTotal,
		m.dbBusyTotal,
		m.dbWriteWait,
		m.cacheHitsTotal,
		m.cacheMissesTotal,
		m.cacheEvictionsTotal,
		m.cacheSize,
		m.cacheBytes,
		m.authAttemptsTotal,
		m.ownerTokensActive,
		m.rateLimitRequestsTotal,
		m.rateLimitBlockedTotal,
		m.torEnabled,
		m.torRunning,
		m.torCircuitEstablished,
		m.torRequestsTotal,
		m.schedulerTasksTotal,
		m.schedulerTaskDuration,
		m.schedulerTasksRunning,
		m.schedulerLastRun,
		m.catalogManPages,
		m.manPageAPIRequestsTotal,
		m.remoteLogDroppedEvents,
	)

	// Register system metrics if enabled
	if m.config.IncludeSystem {
		m.registry.MustRegister(
			m.systemCPUUsage,
			m.systemMemoryUsage,
			m.systemMemoryUsed,
			m.systemMemoryTotal,
			m.systemDiskUsage,
			m.systemDiskUsed,
			m.systemDiskTotal,
		)
	}
	if m.config.IncludeRuntime {
		m.registry.MustRegister(m.goGoroutines, m.goMemAlloc, m.goMemSys, m.goGCRuns, m.goGCPauseTotal)
	}
}

// SetRemoteLogDroppedEvents updates the cumulative drop count per remote sink.
func (m *Metrics) SetRemoteLogDroppedEvents(loki, syslog uint64) {
	if m == nil || m.remoteLogDroppedEvents == nil {
		return
	}
	m.remoteLogDroppedEvents.WithLabelValues("loki").Set(float64(loki))
	m.remoteLogDroppedEvents.WithLabelValues("syslog").Set(float64(syslog))
}

// Handler returns the HTTP handler for the /metrics endpoint.
func (m *Metrics) Handler() http.Handler {
	// Create handler that updates uptime before serving
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Check token authentication if configured
		if m.config.Token == "" || !bearerMatches(r, m.config.Token) {
			http.Error(w, i18n.Translate(i18n.LangFromRequest(r), "errors.unauthorized"), http.StatusUnauthorized)
			return
		}

		// Update uptime
		m.appUptime.Set(time.Since(m.startTime).Seconds())
		m.updateRuntimeMetrics()

		// Serve metrics
		promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{}).ServeHTTP(w, r)
	})
}

// ServiceHandler returns one of the internally authenticated metrics services.
// Tokens are service-specific; the root Prometheus service shares the exact
// same handler as the prometheus sub-endpoint.
func (m *Metrics) ServiceHandler(service, token string, allowUnauthenticated bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowUnauthenticated && (token == "" || !bearerMatches(r, token)) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
			http.Error(w, i18n.Translate(i18n.LangFromRequest(r), "errors.unauthorized"), http.StatusUnauthorized)
			return
		}
		switch service {
		case "prometheus":
			m.appUptime.Set(time.Since(m.startTime).Seconds())
			m.updateRuntimeMetrics()
			promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{}).ServeHTTP(w, r)
		case "grafana":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(grafanaDashboard())
		case "loki":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(m.lokiDeliveryStatus())
		default:
			http.Error(w, i18n.Translate(i18n.LangFromRequest(r), "errors.not_found"), http.StatusNotFound)
		}
	})
}

func (m *Metrics) updateRuntimeMetrics() {
	if !m.config.IncludeRuntime {
		return
	}
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	m.goGoroutines.Set(float64(runtime.NumGoroutine()))
	m.goMemAlloc.Set(float64(stats.Alloc))
	m.goMemSys.Set(float64(stats.Sys))

	m.runtimeMu.Lock()
	if stats.NumGC > m.lastGC {
		m.goGCRuns.Add(float64(stats.NumGC - m.lastGC))
		m.lastGC = stats.NumGC
	}
	if stats.PauseTotalNs > m.lastPause {
		m.goGCPauseTotal.Add(float64(stats.PauseTotalNs-m.lastPause) / float64(time.Second))
		m.lastPause = stats.PauseTotalNs
	}
	m.runtimeMu.Unlock()
}

// SetLokiDeliveryStatusProvider supplies local outbound sink state for the Loki status endpoint.
func (m *Metrics) SetLokiDeliveryStatusProvider(provider func() LokiDeliveryStatus) {
	if m == nil {
		return
	}
	m.lokiStatusMu.Lock()
	m.lokiStatusProvider = provider
	m.lokiStatusMu.Unlock()
}

func (m *Metrics) lokiDeliveryStatus() LokiDeliveryStatus {
	status := LokiDeliveryStatus{State: "disabled"}
	m.lokiStatusMu.RLock()
	provider := m.lokiStatusProvider
	m.lokiStatusMu.RUnlock()
	if provider == nil {
		return status
	}
	status = provider()
	if status.State == "" {
		status.State = "disabled"
	}
	if status.QueueDepth < 0 {
		status.QueueDepth = 0
	}
	return status
}

func bearerMatches(r *http.Request, token string) bool {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return false
	}
	got := strings.TrimPrefix(header, "Bearer ")
	return len(got) == len(token) && subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

type dashboardPanelDefinition struct {
	title      string
	expression string
	panelType  string
}

func grafanaDashboard() map[string]any {
	series := func(title, expression string) dashboardPanelDefinition {
		return dashboardPanelDefinition{title: title, expression: expression, panelType: "timeseries"}
	}
	stat := func(title, expression string) dashboardPanelDefinition {
		return dashboardPanelDefinition{title: title, expression: expression, panelType: "stat"}
	}
	gauge := func(title, expression string) dashboardPanelDefinition {
		return dashboardPanelDefinition{title: title, expression: expression, panelType: "gauge"}
	}
	definitions := []dashboardPanelDefinition{
		series("HTTP requests per second", "sum(rate(casman_http_requests_total[5m]))"),
		series("HTTP server error rate", "sum(rate(casman_http_requests_total{status=~\"5..\"}[5m])) / clamp_min(sum(rate(casman_http_requests_total[5m])), 1)"),
		series("HTTP p95 latency", "histogram_quantile(0.95, sum(rate(casman_http_request_duration_seconds_bucket[5m])) by (le))"),
		series("HTTP p95 request size", "histogram_quantile(0.95, sum(rate(casman_http_request_size_bytes_bucket[5m])) by (le))"),
		series("HTTP p95 response size", "histogram_quantile(0.95, sum(rate(casman_http_response_size_bytes_bucket[5m])) by (le))"),
		gauge("Active HTTP requests", "casman_http_active_requests"),
		series("Database queries per second", "sum(rate(casman_db_queries_total[5m]))"),
		series("Database p95 query latency", "histogram_quantile(0.95, sum(rate(casman_db_query_duration_seconds_bucket[5m])) by (le))"),
		series("Database busy retries", "rate(casman_db_busy_total[5m])"),
		series("Database p95 write wait", "histogram_quantile(0.95, rate(casman_db_write_wait_seconds_bucket[5m]))"),
		gauge("Open database connections", "casman_db_connections_open"),
		gauge("Database connections in use", "casman_db_connections_in_use"),
		series("Database errors per second", "sum(rate(casman_db_errors_total[5m]))"),
		series("Cache hits per second", "sum(rate(casman_cache_hits_total[5m]))"),
		series("Cache misses per second", "sum(rate(casman_cache_misses_total[5m]))"),
		series("Cache evictions per second", "sum(rate(casman_cache_evictions_total[5m]))"),
		gauge("Cached item count", "sum(casman_cache_size)"),
		gauge("Cache bytes", "sum(casman_cache_bytes)"),
		series("Authentication attempts per second", "sum(rate(casman_auth_attempts_total[5m]))"),
		gauge("Active primary owner tokens", `casman_owner_tokens_active{kind="primary"}`),
		gauge("Active linked owner tokens", `casman_owner_tokens_active{kind="linked"}`),
		series("Rate-limited requests per second", "sum(rate(casman_ratelimit_requests_total[5m])) by (limit, status)"),
		series("Blocked requests per second", "sum(rate(casman_ratelimit_blocked_total[5m])) by (limit)"),
		series("Scheduled task runs", "sum(rate(casman_scheduler_tasks_total[5m]))"),
		series("Scheduled task p95 duration", "histogram_quantile(0.95, sum(rate(casman_scheduler_task_duration_seconds_bucket[5m])) by (le))"),
		gauge("Scheduled tasks running", "sum(casman_scheduler_tasks_running)"),
		series("Last scheduled task run", "max(casman_scheduler_last_run_timestamp)"),
		stat("Catalog man pages", "casman_catalog_man_pages_total"),
		series("Man page API requests", "sum(rate(casman_man_page_api_requests_total[5m]))"),
		series("Remote log delivery drops", "sum(casman_remote_log_dropped_events) by (sink)"),
		gauge("System CPU usage", "casman_system_cpu_usage_percent"),
		gauge("System memory usage", "casman_system_memory_usage_percent"),
		series("System memory used", "casman_system_memory_used_bytes"),
		series("System memory total", "casman_system_memory_total_bytes"),
		series("System disk usage", "casman_system_disk_usage_percent"),
		series("System disk used", "casman_system_disk_used_bytes"),
		series("System disk total", "casman_system_disk_total_bytes"),
		stat("Application uptime", "casman_app_uptime_seconds"),
		stat("Application start time", "casman_app_start_timestamp"),
		stat("Application build info", "casman_app_info"),
		gauge("Go goroutines", "casman_go_goroutines"),
		series("Go memory allocated", "casman_go_mem_alloc_bytes"),
		series("Go memory obtained", "casman_go_mem_sys_bytes"),
		series("Go GC runs", "rate(casman_go_gc_runs_total[5m])"),
		series("Go GC pause time", "rate(casman_go_gc_pause_total_seconds[5m])"),
		gauge("Tor enabled", "casman_tor_enabled"),
		gauge("Tor running", "casman_tor_running"),
		gauge("Tor circuit established", "casman_tor_circuit_established"),
		series("Tor requests per second", "rate(casman_tor_requests_total[5m])"),
	}
	panels := make([]any, 0, len(definitions))
	for index, definition := range definitions {
		panels = append(panels, grafanaPanel(index+1, definition.title, definition.expression, definition.panelType))
	}
	return map[string]any{
		"id": nil, "uid": "casman", "title": "casman metrics", "schemaVersion": 42,
		"tags": []string{"casman"}, "timezone": "browser", "editable": true, "graphTooltip": 1,
		"version": 1, "refresh": "30s", "time": map[string]string{"from": "now-1h", "to": "now"},
		"templating": map[string]any{"list": []any{map[string]any{"name": "DS_PROMETHEUS", "type": "datasource", "query": "prometheus", "current": map[string]string{"text": "Prometheus", "value": "Prometheus"}}}},
		"panels":     panels,
	}
}

func grafanaPanel(id int, title, expr, panelType string) map[string]any {
	height := 8
	if panelType == "stat" || panelType == "gauge" {
		height = 5
	}
	return map[string]any{"id": id, "title": title, "type": panelType, "datasource": map[string]string{"type": "prometheus", "uid": "${DS_PROMETHEUS}"}, "targets": []any{map[string]any{"refId": "A", "expr": expr, "legendFormat": "{{method}}"}}, "gridPos": map[string]int{"h": height, "w": 12, "x": ((id - 1) % 2) * 12, "y": ((id - 1) / 2) * 8}}
}

// RecordHTTPRequest records metrics for an HTTP request.
func (m *Metrics) RecordHTTPRequest(method, path string, status int, duration time.Duration, reqSize, respSize int64) {
	method = normalizeMethod(method)
	// Normalize path to reduce cardinality
	normalizedPath := normalizePath(path)
	if status >= http.StatusOK && status < http.StatusMultipleChoices && isManPageAPIPath(path) {
		m.manPageAPIRequestsTotal.Inc()
	}

	m.httpRequestsTotal.WithLabelValues(method, normalizedPath, strconv.Itoa(status)).Inc()
	m.httpRequestDuration.WithLabelValues(method, normalizedPath).Observe(duration.Seconds())
	m.httpRequestSize.WithLabelValues(method, normalizedPath).Observe(float64(reqSize))
	m.httpResponseSize.WithLabelValues(method, normalizedPath).Observe(float64(respSize))
}

func isManPageAPIPath(path string) bool {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	return len(parts) >= 4 && parts[0] == "api" && parts[1] != "" && parts[2] == "man"
}

func normalizeMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions, http.MethodHead:
		return method
	default:
		return "OTHER"
	}
}

// IncActiveRequests increments the active requests gauge.
func (m *Metrics) IncActiveRequests() {
	m.httpActiveRequests.Inc()
}

// DecActiveRequests decrements the active requests gauge.
func (m *Metrics) DecActiveRequests() {
	m.httpActiveRequests.Dec()
}

// RecordDBQuery records metrics for a database query.
func (m *Metrics) RecordDBQuery(operation, table string, duration time.Duration) {
	m.dbQueriesTotal.WithLabelValues(operation, table).Inc()
	m.dbQueryDuration.WithLabelValues(operation, table).Observe(duration.Seconds())
}

// RecordDBError records a database error.
func (m *Metrics) RecordDBError(operation, errorType string) {
	m.dbErrorsTotal.WithLabelValues(operation, errorType).Inc()
}

// RecordDBBusyRetry counts one SQLite write retry after a busy or locked error.
func (m *Metrics) RecordDBBusyRetry() {
	m.dbBusyTotal.Inc()
}

// ObserveDBWriteWait records time spent waiting for SQLite's serialized writer.
func (m *Metrics) ObserveDBWriteWait(wait time.Duration) {
	if wait < 0 {
		return
	}
	m.dbWriteWait.Observe(wait.Seconds())
}

// SetDBConnections sets the database connection metrics.
func (m *Metrics) SetDBConnections(open, inUse int) {
	m.dbConnectionsOpen.Set(float64(open))
	m.dbConnectionsInUse.Set(float64(inUse))
}

// RecordCacheHit records a cache hit.
func (m *Metrics) RecordCacheHit(cache string) {
	m.cacheHitsTotal.WithLabelValues(cache).Inc()
}

// RecordCacheMiss records a cache miss.
func (m *Metrics) RecordCacheMiss(cache string) {
	m.cacheMissesTotal.WithLabelValues(cache).Inc()
}

// RecordCacheEviction records a cache eviction.
func (m *Metrics) RecordCacheEviction(cache string) {
	m.cacheEvictionsTotal.WithLabelValues(cache).Inc()
}

// SetCacheSize sets the cache size metrics.
func (m *Metrics) SetCacheSize(cache string, items int, bytes int64) {
	m.cacheSize.WithLabelValues(cache).Set(float64(items))
	m.cacheBytes.WithLabelValues(cache).Set(float64(bytes))
}

// RecordAuthAttempt records an authentication attempt.
func (m *Metrics) RecordAuthAttempt(method, status string) {
	if method != "owner_token" && method != "api_token" {
		return
	}
	if status != "success" && status != "failed" {
		return
	}
	m.authAttemptsTotal.WithLabelValues(method, status).Inc()
}

// SetOwnerTokensActive updates active owner-token counts without exporting IDs.
func (m *Metrics) SetOwnerTokensActive(primary, linked int) {
	m.ownerTokensActive.WithLabelValues("primary").Set(float64(max(0, primary)))
	m.ownerTokensActive.WithLabelValues("linked").Set(float64(max(0, linked)))
}

// RecordRateLimitRequest records only bounded, documented rate-limit labels.
func (m *Metrics) RecordRateLimitRequest(limit, status string) {
	switch limit {
	case "global", "per_ip", "per_user", "per_endpoint":
	default:
		return
	}
	if status != "allowed" && status != "limited" {
		return
	}
	m.rateLimitRequestsTotal.WithLabelValues(limit, status).Inc()
	if status == "limited" {
		m.rateLimitBlockedTotal.WithLabelValues(limit).Inc()
	}
}

// SetTorStatus publishes Tor lifecycle and circuit state as zero or one.
func (m *Metrics) SetTorStatus(enabled, running, circuitEstablished bool) {
	m.torEnabled.Set(boolGauge(enabled))
	m.torRunning.Set(boolGauge(running))
	m.torCircuitEstablished.Set(boolGauge(circuitEstablished))
}

// RecordTorRequest counts requests served through the Tor hidden service.
func (m *Metrics) RecordTorRequest() {
	m.torRequestsTotal.Inc()
}

func boolGauge(value bool) float64 {
	if value {
		return 1
	}
	return 0
}

// TaskStarted records a scheduled task entering its running state.
func (m *Metrics) TaskStarted(name string) {
	m.schedulerTasksRunning.WithLabelValues(name).Inc()
}

// TaskFinished records the outcome and duration of a scheduled task.
func (m *Metrics) TaskFinished(name string, duration time.Duration, err error) {
	m.schedulerTasksRunning.WithLabelValues(name).Dec()
	m.schedulerTaskDuration.WithLabelValues(name).Observe(duration.Seconds())
	m.schedulerLastRun.WithLabelValues(name).Set(float64(time.Now().Unix()))
	status := "success"
	if err != nil {
		status = "error"
	}
	m.schedulerTasksTotal.WithLabelValues(name, status).Inc()
}

// SetCatalogManPages records the current catalog size.
func (m *Metrics) SetCatalogManPages(count int) {
	m.catalogManPages.Set(float64(count))
}

// SystemMetricsEnabled reports whether host-resource metrics are exported.
func (m *Metrics) SystemMetricsEnabled() bool {
	return m.config.IncludeSystem
}

// CollectionEnabled reports whether any periodic resource metrics are enabled.
func (m *Metrics) CollectionEnabled() bool {
	return m != nil && (m.config.IncludeSystem || m.config.IncludeRuntime)
}

// SetSystemMetrics sets system resource metrics.
func (m *Metrics) SetSystemMetrics(cpuPercent, memPercent float64, memUsed, memTotal uint64) {
	if !m.config.IncludeSystem {
		return
	}
	m.systemCPUUsage.Set(cpuPercent)
	m.systemMemoryUsage.Set(memPercent)
	m.systemMemoryUsed.Set(float64(memUsed))
	m.systemMemoryTotal.Set(float64(memTotal))
}

// SetDiskMetrics sets disk usage metrics.
func (m *Metrics) SetDiskMetrics(path string, usagePercent float64, used, total uint64) {
	if !m.config.IncludeSystem {
		return
	}
	m.systemDiskUsage.WithLabelValues(path).Set(usagePercent)
	m.systemDiskUsed.WithLabelValues(path).Set(float64(used))
	m.systemDiskTotal.WithLabelValues(path).Set(float64(total))
}

// normalizePath reduces path cardinality by replacing IDs with :id.
func normalizePath(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		// Replace UUIDs
		if isUUID(part) {
			parts[i] = ":id"
			continue
		}
		// Replace numeric IDs
		if isNumericID(part) {
			parts[i] = ":id"
			continue
		}
	}
	return strings.Join(parts, "/")
}

// isUUID checks if a string looks like a UUID.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	// Check format: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else {
			if !isHexDigit(byte(c)) {
				return false
			}
		}
	}
	return true
}

// isHexDigit checks if a byte is a hex digit.
func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// isNumericID checks if a string is a numeric ID (all digits, 1-20 chars).
func isNumericID(s string) bool {
	if len(s) == 0 || len(s) > 20 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
