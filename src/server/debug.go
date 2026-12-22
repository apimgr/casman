package server

import (
	"encoding/json"
	"expvar"
	"fmt"
	"html"
	"net/http"
	httpPprof "net/http/pprof"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/server/template"
	"github.com/go-chi/chi/v5"
)

func (s *Server) registerDebugRoutes(r chi.Router) {
	if s.cfg.Server.Debug.PProf {
		runtime.SetBlockProfileRate(s.cfg.Server.Debug.BlockProfileRate)
		runtime.SetMutexProfileFraction(s.cfg.Server.Debug.MutexProfileFraction)
	}
	r.Route("/debug", func(debug chi.Router) {
		debug.Use(s.handlers.RequireOperatorToken)
		if s.cfg.Server.Debug.PProf {
			debug.HandleFunc("/pprof", httpPprof.Index)
			debug.HandleFunc("/pprof/", httpPprof.Index)
			debug.HandleFunc("/pprof/cmdline", debugCmdline)
			debug.HandleFunc("/pprof/profile", httpPprof.Profile)
			debug.HandleFunc("/pprof/symbol", httpPprof.Symbol)
			debug.HandleFunc("/pprof/trace", httpPprof.Trace)
			for _, profile := range []string{"heap", "goroutine", "allocs", "block", "mutex", "threadcreate"} {
				debug.Handle("/pprof/"+profile, httpPprof.Handler(profile))
			}
		}
		if s.cfg.Server.Debug.RuntimeEndpoints {
			debug.Get("/vars", debugVars)
			debug.Get("/config", s.debugConfig)
			debug.Get("/routes", s.debugRoutes)
			debug.Get("/cache", s.debugCache)
			debug.Get("/db", s.debugDB)
			debug.Get("/scheduler", s.debugScheduler)
			debug.Get("/memory", s.debugMemory)
			debug.Get("/goroutines", s.debugGoroutines)
		}
		debug.Get("/error500", s.handlers.DebugError500)
		debug.Get("/components", s.debugComponents)
	})
}

func (s *Server) stopDebugProfiling() {
	if s != nil && s.cfg != nil && debugEndpointsEnabled(s.cfg) && s.cfg.Server.Debug.PProf {
		runtime.SetBlockProfileRate(0)
		runtime.SetMutexProfileFraction(0)
	}
}

func debugCmdline(w http.ResponseWriter, _ *http.Request) {
	binary := ""
	if len(os.Args) > 0 {
		binary = filepath.Base(os.Args[0])
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = fmt.Fprint(w, binary, "\x00")
}

func debugVars(w http.ResponseWriter, _ *http.Request) {
	values := make(map[string]json.RawMessage)
	expvar.Do(func(kv expvar.KeyValue) {
		if kv.Key == "cmdline" {
			binary := ""
			if len(os.Args) > 0 {
				binary = filepath.Base(os.Args[0])
			}
			encoded, _ := json.Marshal([]string{binary})
			values[kv.Key] = encoded
			return
		}
		values[kv.Key] = json.RawMessage(kv.Value.String())
	})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(values)
}

func (s *Server) debugConfig(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.configManager == nil || s.configManager.Current() == nil {
		writeDebugErrorJSON(w, http.StatusServiceUnavailable, s, r, "server_ui.http_errors.configuration_unavailable")
		return
	}
	message := debugErrorMessage(s, r, "server_ui.http_errors.configuration_unavailable")
	writeDebugJSON(w, http.StatusOK, redactDebugValue(s.configManager.Current(), message))
}

func (s *Server) debugRoutes(w http.ResponseWriter, r *http.Request) {
	routes := make([]map[string]string, 0)
	err := chi.Walk(s.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		routes = append(routes, map[string]string{"method": method, "path": route})
		return nil
	})
	if err != nil {
		writeDebugErrorJSON(w, http.StatusInternalServerError, s, r, "server_ui.http_errors.route_inventory_unavailable")
		return
	}
	writeDebugJSON(w, http.StatusOK, map[string]any{"count": len(routes), "routes": routes})
}

func (s *Server) debugCache(w http.ResponseWriter, r *http.Request) {
	if s.cache == nil {
		writeDebugErrorJSON(w, http.StatusServiceUnavailable, s, r, "server_ui.http_errors.cache_unavailable")
		return
	}
	writeDebugJSON(w, http.StatusOK, s.cache.Diagnostics())
}

func (s *Server) debugDB(w http.ResponseWriter, r *http.Request) {
	db := s.handlers.Database()
	if db == nil {
		writeDebugErrorJSON(w, http.StatusServiceUnavailable, s, r, "server_ui.http_errors.database_unavailable")
		return
	}
	stats := db.ConnectionStats()
	writeDebugJSON(w, http.StatusOK, map[string]any{
		"open_connections": stats.OpenConnections, "in_use": stats.InUse, "idle": stats.Idle,
		"wait_count": stats.WaitCount, "wait_duration_ms": stats.WaitDuration.Milliseconds(),
		"max_idle_closed": stats.MaxIdleClosed, "max_lifetime_closed": stats.MaxLifetimeClosed,
	})
}

func (s *Server) debugScheduler(w http.ResponseWriter, r *http.Request) {
	if s.scheduler == nil {
		writeDebugErrorJSON(w, http.StatusServiceUnavailable, s, r, "server_ui.http_errors.scheduler_unavailable")
		return
	}
	tasks := s.scheduler.GetTasks()
	result := make([]map[string]any, 0, len(tasks))
	for _, task := range tasks {
		result = append(result, map[string]any{
			"id": task.ID, "name": task.Name, "schedule": task.Schedule, "enabled": task.Enabled,
			"last_run": task.LastRun, "last_status": task.LastStatus, "next_run": task.NextRun,
			"run_count": task.RunCount, "fail_count": task.FailCount, "running": task.Running,
		})
	}
	writeDebugJSON(w, http.StatusOK, result)
}

func (s *Server) debugMemory(w http.ResponseWriter, _ *http.Request) {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	writeDebugJSON(w, http.StatusOK, map[string]any{
		"alloc_bytes": stats.Alloc, "total_alloc_bytes": stats.TotalAlloc, "sys_bytes": stats.Sys,
		"heap_objects": stats.HeapObjects, "num_gc": stats.NumGC, "goroutines": runtime.NumGoroutine(),
	})
}

func (s *Server) debugGoroutines(w http.ResponseWriter, _ *http.Request) {
	buffer := make([]byte, 1<<20)
	used := runtime.Stack(buffer, true)
	stacks := make([]map[string]any, 0)
	var current map[string]any
	for _, line := range strings.Split(string(buffer[:used]), "\n") {
		if strings.HasPrefix(line, "goroutine ") {
			state := "unknown"
			if start := strings.IndexByte(line, '['); start >= 0 {
				if end := strings.IndexByte(line[start+1:], ']'); end >= 0 {
					state = line[start+1 : start+1+end]
				}
			}
			current = map[string]any{"state": state, "functions": []string{}}
			stacks = append(stacks, current)
			continue
		}
		if current == nil || line == "" || line[0] == '\t' || strings.HasPrefix(line, "created by ") {
			continue
		}
		function := line
		if start := strings.IndexByte(function, '('); start >= 0 {
			function = function[:start]
		}
		function = strings.TrimSpace(function)
		if function != "" {
			functions := current["functions"].([]string)
			current["functions"] = append(functions, function)
		}
	}
	writeDebugJSON(w, http.StatusOK, map[string]any{"count": len(stacks), "stacks": stacks})
}

func (s *Server) debugComponents(w http.ResponseWriter, r *http.Request) {
	theme := strings.ToLower(r.URL.Query().Get("theme"))
	if theme != "light" && theme != "auto" {
		theme = "dark"
	}
	direction := strings.ToLower(r.URL.Query().Get("dir"))
	if direction != "rtl" {
		direction = "ltr"
	}
	lang := s.handlers.LanguageForRequest(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	markup := fmt.Sprintf(`<!doctype html>
<html lang="%s" class="theme-%s" data-theme="%s" dir="%s">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Component gallery</title>
<link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/public.css"></head>
<body><a class="skip-link" href="#gallery-main">Skip to content</a><main id="gallery-main" class="container"><header class="page-header"><h1>Component gallery</h1><nav aria-label="Gallery appearance">
<a href="/debug/components?theme=light&dir=ltr">Light LTR</a> · <a href="/debug/components?theme=dark&dir=ltr">Dark LTR</a> · <a href="/debug/components?theme=light&dir=rtl">Light RTL</a> · <a href="/debug/components?theme=dark&dir=rtl">Dark RTL</a> · <a href="/debug/components?theme=auto&dir=ltr">Automatic</a></nav></header>
<section class="section-card"><h2>Buttons</h2><div class="cluster">
<button class="btn btn-primary" data-gallery-focus>Primary</button><button class="btn btn-secondary">Secondary</button><button class="btn btn-danger">Danger</button><button class="btn btn-ghost">Ghost</button><button class="btn btn-icon" aria-label="Icon button">＋</button><button class="btn" disabled title="Unavailable in this fixture">Disabled</button><button class="btn" aria-busy="true" disabled><span class="spinner" aria-hidden="true"></span>Saving…</button><button class="btn" aria-pressed="true">Pressed</button><button class="btn" aria-pressed="false">Unpressed</button><button class="btn btn-sm">Small</button><button class="btn btn-lg">Large</button><button class="btn btn-xl">Extra large</button><button class="btn btn-primary btn--block">Block</button></div><div class="cluster" aria-label="Button size state matrix">
<button class="btn" data-gallery-button-interaction="md" data-gallery-focus>Medium interaction states</button><button class="btn" data-gallery-button-disabled data-gallery-button-size="md" disabled title="Unavailable in this fixture">Medium disabled</button><button class="btn" data-gallery-button-loading data-gallery-button-size="md" aria-busy="true" disabled><span class="spinner" aria-hidden="true"></span>Saving…</button>
<button class="btn btn-sm" data-gallery-button-interaction="sm" data-gallery-focus>Small interaction states</button><button class="btn btn-sm" data-gallery-button-disabled data-gallery-button-size="sm" disabled title="Unavailable in this fixture">Small disabled</button><button class="btn btn-sm" data-gallery-button-loading data-gallery-button-size="sm" aria-busy="true" disabled><span class="spinner" aria-hidden="true"></span>Saving…</button>
<button class="btn btn-lg" data-gallery-button-interaction="lg" data-gallery-focus>Large interaction states</button><button class="btn btn-lg" data-gallery-button-disabled data-gallery-button-size="lg" disabled title="Unavailable in this fixture">Large disabled</button><button class="btn btn-lg" data-gallery-button-loading data-gallery-button-size="lg" aria-busy="true" disabled><span class="spinner" aria-hidden="true"></span>Saving…</button>
<button class="btn btn-xl" data-gallery-button-interaction="xl" data-gallery-focus>Extra large interaction states</button><button class="btn btn-xl" data-gallery-button-disabled data-gallery-button-size="xl" disabled title="Unavailable in this fixture">Extra large disabled</button><button class="btn btn-xl" data-gallery-button-loading data-gallery-button-size="xl" aria-busy="true" disabled><span class="spinner" aria-hidden="true"></span>Saving…</button>
<button class="btn" data-gallery-button-pressed="md" aria-pressed="true">Medium pressed</button><button class="btn" data-gallery-button-unpressed="md" aria-pressed="false">Medium unpressed</button>
<button class="btn btn-sm" data-gallery-button-pressed="sm" aria-pressed="true">Small pressed</button><button class="btn btn-sm" data-gallery-button-unpressed="sm" aria-pressed="false">Small unpressed</button>
<button class="btn btn-lg" data-gallery-button-pressed="lg" aria-pressed="true">Large pressed</button><button class="btn btn-lg" data-gallery-button-unpressed="lg" aria-pressed="false">Large unpressed</button>
<button class="btn btn-xl" data-gallery-button-pressed="xl" aria-pressed="true">Extra large pressed</button><button class="btn btn-xl" data-gallery-button-unpressed="xl" aria-pressed="false">Extra large unpressed</button></div></section>
<section class="section-card"><h2>Links</h2><div class="cluster"><a href="/" data-gallery-link-interaction data-gallery-focus>Default and interaction states</a><a href="/" aria-current="page">Current page</a></div></section>
<section class="section-card"><h2>Inputs and form groups</h2><div class="grid">
<label class="form-group"><span class="form-group-label">Text input</span><input class="input" value="Default" data-gallery-focus></label><label class="form-group"><span class="form-group-label">Small input</span><input class="input input-sm" value="Small"></label><label class="form-group"><span class="form-group-label">Large input</span><input class="input input-lg" value="Large"></label><label class="form-group"><span class="form-group-label">Select</span><select class="input"><option>Default option</option></select></label><label class="form-group"><span class="form-group-label">Textarea</span><textarea class="input">Example text</textarea></label><label class="form-group form-group--error"><span class="form-group-label">Invalid</span><input class="input" aria-invalid="true" aria-describedby="gallery-error" value="Invalid"><span class="form-group-error" id="gallery-error">Correct this value.</span></label><label class="form-group form-group--success"><span class="form-group-label">Valid</span><input class="input" value="Valid"><span class="form-group-help">This value is valid.</span></label><label class="form-group"><span class="form-group-label">Read only</span><input class="input" readonly value="Read only"></label><label class="form-group"><span class="form-group-label">Disabled</span><input class="input" disabled value="Disabled"></label><label class="form-group"><span class="form-group-label">Help text</span><input class="input" aria-describedby="gallery-help"><span class="form-group-help" id="gallery-help">Helpful field instructions.</span></label></div></section>
<section class="section-card"><h2>Toggles, checks, radios</h2><div class="stack">
<label class="toggle"><input type="checkbox" data-gallery-toggle="md-off" data-gallery-focus><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Medium off and focus</span></label><label class="toggle"><input type="checkbox" checked data-gallery-toggle="md-on"><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Medium on</span></label><label class="toggle"><input type="checkbox" disabled data-gallery-toggle="md-off-disabled"><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Medium off and disabled</span></label><label class="toggle"><input type="checkbox" checked disabled data-gallery-toggle="md-on-disabled"><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Medium on and disabled</span></label>
<label class="toggle toggle-sm"><input type="checkbox" data-gallery-toggle="sm-off" data-gallery-focus><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Small off and focus</span></label><label class="toggle toggle-sm"><input type="checkbox" checked data-gallery-toggle="sm-on"><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Small on</span></label><label class="toggle toggle-sm"><input type="checkbox" disabled data-gallery-toggle="sm-off-disabled"><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Small off and disabled</span></label><label class="toggle toggle-sm"><input type="checkbox" checked disabled data-gallery-toggle="sm-on-disabled"><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Small on and disabled</span></label>
<label class="toggle toggle-lg"><input type="checkbox" data-gallery-toggle="lg-off" data-gallery-focus><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Large off and focus</span></label><label class="toggle toggle-lg"><input type="checkbox" checked data-gallery-toggle="lg-on"><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Large on</span></label><label class="toggle toggle-lg"><input type="checkbox" disabled data-gallery-toggle="lg-off-disabled"><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Large off and disabled</span></label><label class="toggle toggle-lg"><input type="checkbox" checked disabled data-gallery-toggle="lg-on-disabled"><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Large on and disabled</span></label>
<label class="check"><input class="check-box" type="checkbox" data-gallery-focus><span class="check-label">Unchecked</span></label><label class="check"><input class="check-box" type="checkbox" checked><span class="check-label">Checked</span></label><label class="check"><input class="check-box" id="gallery-indeterminate" type="checkbox" aria-checked="mixed"><span class="check-label">Indeterminate</span></label><label class="check"><input class="check-box" type="radio" name="gallery-radio" data-gallery-focus><span class="check-label">Radio unchecked and focus</span></label><label class="check"><input class="check-box" type="radio" name="gallery-radio-checked" checked><span class="check-label">Radio checked</span></label><label class="check"><input class="check-box" type="radio" name="gallery-radio-disabled" disabled><span class="check-label">Radio disabled and unchecked</span></label><label class="check"><input class="check-box" type="radio" name="gallery-radio-disabled-checked" checked disabled><span class="check-label">Radio disabled and checked</span></label><label class="check"><input class="check-box" type="checkbox" checked disabled><span class="check-label">Checkbox disabled and checked</span></label><label class="check"><input class="check-box" type="checkbox" disabled><span class="check-label">Checkbox disabled and unchecked</span></label></div></section>
<section class="section-card"><h2>Tiles</h2><div class="grid"><button class="tile" data-gallery-tile-interaction="md" data-gallery-focus aria-checked="false"><span class="tile-icon">□</span><span class="tile-label">Medium default tile</span></button><button class="tile tile-sm" data-gallery-tile-interaction="sm" data-gallery-focus aria-checked="false"><span class="tile-icon">□</span><span class="tile-label">Small default tile</span></button><button class="tile tile-lg" data-gallery-tile-interaction="lg" data-gallery-focus aria-checked="false"><span class="tile-icon">□</span><span class="tile-label">Large default tile</span></button><button class="tile tile-xl" data-gallery-tile-interaction="xl" data-gallery-focus aria-checked="false"><span class="tile-icon">□</span><span class="tile-label">Extra large default tile</span></button></div><div class="grid" aria-label="Tile selected and disabled size matrix"><button class="tile" data-gallery-tile-size="md" aria-checked="true"><span class="tile-icon" aria-hidden="true">✓</span><span class="tile-label">Medium selected</span></button><button class="tile" data-gallery-tile-size="md" disabled aria-checked="false"><span class="tile-label">Medium disabled</span></button><button class="tile tile-sm" data-gallery-tile-size="sm" aria-checked="true"><span class="tile-icon" aria-hidden="true">✓</span><span class="tile-label">Small selected</span></button><button class="tile tile-sm" data-gallery-tile-size="sm" disabled aria-checked="false"><span class="tile-label">Small disabled</span></button><button class="tile tile-lg" data-gallery-tile-size="lg" aria-checked="true"><span class="tile-icon" aria-hidden="true">✓</span><span class="tile-label">Large selected</span></button><button class="tile tile-lg" data-gallery-tile-size="lg" disabled aria-checked="false"><span class="tile-label">Large disabled</span></button><button class="tile tile-xl" data-gallery-tile-size="xl" aria-checked="true"><span class="tile-icon" aria-hidden="true">✓</span><span class="tile-label">Extra large selected</span></button><button class="tile tile-xl" data-gallery-tile-size="xl" disabled aria-checked="false"><span class="tile-label">Extra large disabled</span></button></div></section>
<section class="section-card"><h2>Badges and status</h2><div class="cluster"><span class="badge badge-ok">OK</span><span class="badge badge-warning">Warning</span><span class="badge badge-error">Error</span><span class="badge badge-info">Information</span><span class="badge badge-neutral">Neutral</span><span class="badge badge-production">Production</span><span class="badge badge-development">Development</span><span class="badge badge-debug">Debug</span><span class="badge badge-sm">Small</span><span class="badge badge-lg">Large</span>
<span class="badge badge-ok" data-gallery-badge-size-state="md-ok">OK</span><span class="badge badge-warning" data-gallery-badge-size-state="md-warning">Warning</span><span class="badge badge-error" data-gallery-badge-size-state="md-error">Error</span><span class="badge badge-info" data-gallery-badge-size-state="md-info">Information</span><span class="badge badge-neutral" data-gallery-badge-size-state="md-neutral">Neutral</span>
<span class="badge badge-sm badge-ok" data-gallery-badge-size-state="sm-ok">OK</span><span class="badge badge-sm badge-warning" data-gallery-badge-size-state="sm-warning">Warning</span><span class="badge badge-sm badge-error" data-gallery-badge-size-state="sm-error">Error</span><span class="badge badge-sm badge-info" data-gallery-badge-size-state="sm-info">Information</span><span class="badge badge-sm badge-neutral" data-gallery-badge-size-state="sm-neutral">Neutral</span>
<span class="badge badge-lg badge-ok" data-gallery-badge-size-state="lg-ok">OK</span><span class="badge badge-lg badge-warning" data-gallery-badge-size-state="lg-warning">Warning</span><span class="badge badge-lg badge-error" data-gallery-badge-size-state="lg-error">Error</span><span class="badge badge-lg badge-info" data-gallery-badge-size-state="lg-info">Information</span><span class="badge badge-lg badge-neutral" data-gallery-badge-size-state="lg-neutral">Neutral</span>
<span class="status status-ok">Success</span><span class="status status-warning">Warning</span><span class="status status-error">Error</span><span class="status status-info">Information</span><span class="status status-neutral">Unknown</span></div></section>
<section class="section-card"><h2>Alerts and toasts</h2><div class="stack"><p class="alert alert-info" role="status"><strong class="alert-title">Information</strong> Informational message.</p><p class="alert alert-success" role="status"><strong class="alert-title">Success</strong> Successful message.</p><p class="alert alert-warning" role="alert"><strong class="alert-title">Warning</strong> Warning message.</p><p class="alert alert-error" role="alert"><strong class="alert-title">Error</strong> Error message.</p><div class="toast-container"><div class="toast toast-success" role="status"><span class="toast-icon">✓</span><span class="toast-message">Success toast</span><span class="toast-progress"></span><button class="toast-close" aria-label="Close">×</button></div><div class="toast toast-info" role="status"><span class="toast-icon">i</span><span class="toast-message">Information toast</span><span class="toast-progress"></span><button class="toast-close" aria-label="Close">×</button></div><div class="toast toast-warning" role="alert"><span class="toast-icon">!</span><span class="toast-message">Warning toast</span><span class="toast-progress"></span><button class="toast-close" aria-label="Close">×</button></div><div class="toast toast-error toast-removing" role="alert"><span class="toast-icon">×</span><span class="toast-message">Closing error toast</span><span class="toast-progress"></span><button class="toast-close" aria-label="Close">×</button></div></div></div></section>
<section class="section-card"><h2>Dialogs and popovers</h2><button class="btn btn-secondary" type="button" data-js-modal-open="gallery-dialog">Open dialog</button><dialog id="gallery-dialog" class="modal" aria-labelledby="gallery-dialog-title"><div class="modal-body"><h3 id="gallery-dialog-title">Open dialog</h3><p>Dialog content and backdrop fixture.</p><div class="modal-actions"><form method="dialog"><button class="btn btn-secondary">Cancel</button></form><form method="dialog"><button class="btn btn-primary" autofocus>Save</button></form></div></div></dialog><button popovertarget="gallery-popover">Open popover</button><div id="gallery-popover" class="modal" popover="manual">Popover content</div><div class="modal-preview" data-gallery-component="modal" data-gallery-state="closing" aria-hidden="true" inert>Dialog closing preview</div><div class="modal-preview" data-gallery-component="popover" data-gallery-state="closing" aria-hidden="true" inert>Popover closing preview</div><p class="text-muted">Open the dialog and popover to inspect their native modal and open states; the faded panels preview their closing appearance.</p></section>
<section class="section-card section-card--flush"><h2>Tables</h2><div class="table-wrapper" tabindex="0"><table class="data-table" data-gallery-table="empty"><caption>Empty table</caption><thead><tr><th scope="col">Name</th><th scope="col">State</th></tr></thead><tbody></tbody></table></div><p class="empty-state empty-state-lg"><span class="empty-state-icon" aria-hidden="true">□</span><span class="empty-state-title">Empty table</span><span class="empty-state-message">No rows are available.</span></p><div class="table-wrapper" tabindex="0"><table class="data-table data-table-sm" data-gallery-table="one"><caption>One row</caption><thead><tr><th scope="col" aria-sort="ascending">Name</th><th scope="col">State</th></tr></thead><tbody><tr><td>First item</td><td>Ready</td></tr></tbody></table></div><div class="table-wrapper" tabindex="0"><table class="data-table" data-gallery-table="many"><caption>Many rows</caption><thead><tr><th scope="col">Name</th><th scope="col">State</th></tr></thead><tbody><tr><td>First item</td><td>Ready</td></tr><tr><td>Second item</td><td>Pending</td></tr><tr><td>Third item</td><td>Complete</td></tr></tbody></table></div></section>
<section class="section-card"><h2>Navigation, header, footer</h2><nav class="nav-links" aria-label="Example"><a class="nav-link" href="/" aria-current="page" data-gallery-focus>Current</a><a class="nav-link" href="/browse">Browse</a></nav><input class="nav-checkbox visually-hidden" id="gallery-nav" type="checkbox" aria-expanded="true" checked><label class="nav-toggle" for="gallery-nav">Menu</label><div class="nav-overlay"></div><nav class="nav-panel" aria-label="Drawer"><button class="nav-close" aria-label="Close">×</button><a class="nav-link" href="/">Home</a></nav><header class="site-header"><a class="site-brand" href="/">Brand</a><div class="site-header-actions"><a class="site-header-link" href="/server/about">About</a></div></header><footer class="site-footer"><span>Footer</span><a class="footer-onion" href="/">Tor</a><a class="footer-i2p" href="/">I2P</a></footer></section>
<section class="section-card"><h2>Hub, info, empty, banner, icons</h2><ul class="hub-list"><li class="hub-item"><a class="hub-link" href="/browse" data-gallery-focus><span class="hub-title">Browse</span><span class="hub-desc">Explore the catalog.</span></a></li></ul><dl class="info-list"><dt class="info-label">Version</dt><dd class="info-value">1.0</dd></dl><div class="empty-state empty-state-xl"><span class="empty-state-icon" aria-hidden="true">□</span><span class="empty-state-title">No results</span><span class="empty-state-message">Try another search.</span></div><aside class="site-banner site-banner-info"><span class="site-banner-icon" aria-hidden="true">i</span><span class="site-banner-text">Information banner</span><button class="site-banner-dismiss" aria-label="Dismiss"><span class="site-banner-close">×</span></button></aside><aside class="site-banner site-banner-warning"><span class="site-banner-text">Warning banner</span></aside><aside class="site-banner site-banner-error"><span class="site-banner-text">Error banner</span></aside><aside class="site-banner site-banner-success"><span class="site-banner-text">Success banner</span></aside><span class="icon icon-sm" aria-hidden="true">•</span><span class="icon" aria-hidden="true">●</span><span class="icon icon-lg" aria-hidden="true">◆</span><span class="icon icon-xl" aria-hidden="true">★</span></section>

<section class="section-card"><h2>Search, results and pagination</h2><form class="search-form" role="search" action="/search" method="get"><div class="search-form-row"><label class="visually-hidden" for="gallery-man-search">Search man pages</label><input class="input" id="gallery-man-search" type="search" name="q" placeholder="Enter a command or keyword"><button class="btn btn-primary" type="submit" data-loading-text="Searching...">Search</button></div><div class="filter-bar"><div class="filter-bar-field"><label class="form-group-label" for="gallery-search-section">Section</label><select class="input input-sm" id="gallery-search-section"><option>Any section</option></select></div></div></form><ol class="result-list result-list--grid"><li class="result-item"><a class="result-title" href="/man/ls">ls(1)</a><p class="result-meta">Linux · section 1</p><p class="result-desc">List directory contents.</p><div class="result-actions"><a class="btn btn-secondary btn-sm" href="/man/ls">Open page</a></div><ul class="tag-list"><li class="tag">Linux</li><li class="tag tag--removable"><a href="/search?q=ls">ls</a><span class="tag-meta">recent</span><button class="tag-remove" type="button" aria-label="Remove recent search">×</button></li></ul></li></ol><nav class="pagination" aria-label="Search results"><a class="pagination-link" aria-disabled="true">Previous</a><span class="pagination-link" aria-current="page">1</span><a class="pagination-link" href="/search?q=ls&amp;page=2">2</a><span class="pagination-info text-muted">Page 1</span></nav><progress class="progress progress-sm" value="40" max="100">40%%</progress><progress class="progress progress-lg"></progress></section>
<section class="section-card"><h2>Feature components</h2><div class="stack">
<aside class="cookie-banner" aria-label="Cookie preferences"><div class="cookie-banner-content"><span class="cookie-message">Choose whether optional preferences may be stored. <a class="policy-link" href="/server/privacy">Privacy policy</a></span><div class="cookie-buttons"><form method="post" action="/server/consent"><input type="hidden" name="choice" value="decline"><button type="submit" class="btn btn-secondary btn-sm">Decline</button></form><form method="post" action="/server/consent"><input type="hidden" name="choice" value="accept"><button type="submit" class="btn btn-primary btn-sm">Accept</button></form></div></div></aside>
<div class="cluster" aria-label="Status states"><span class="status status-ok">✓ Operational</span><span class="status status-warning">! Degraded</span><span class="status status-error">× Unavailable</span><span class="status-banner status-ok"><span class="status-icon" aria-hidden="true">✓</span><span class="status-text">Service is operational</span></span><span class="spinner" role="status" aria-label="Loading"></span></div>
<ul class="node-list"><li><div class="code-block"><code class="code-content">https://node.example.invalid</code><button class="copy-btn" data-js-copy data-copy="https://node.example.invalid" type="button" aria-label="Copy node address"><span class="copy-icon" aria-hidden="true">▣</span><span class="copy-text">Copy</span></button></div><span class="badge badge-info">Primary</span></li><li><span class="code-block"><code class="copy-value long-string">aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</code></span><span class="monospace-data ip-address">192.0.2.10</span></li><li><span class="code-block"><code class="copy-value onion-address">exampleonionaddress.onion</code></span><span class="code-block"><code class="copy-value i2p-address">example.i2p</code></span></li><li><code class="api-token">own_00000000000000000000000000000000</code><code class="hash">sha256:0000000000000000</code></li></ul>
<dl class="stats-grid grid"><div class="stat"><dt class="stat-label">Pages</dt><dd class="stat-value">1,234</dd></div><div class="stat"><dt class="stat-label">Requests</dt><dd class="stat-value">56,789</dd></div></dl><ul class="feature-list"><li class="feature-enabled">✓ Search enabled</li><li class="feature-disabled">– Optional export disabled</li></ul>
<div class="admin-shell"><header class="topbar"><span class="avatar" aria-hidden="true">OP</span><button class="notification-bell" type="button" aria-label="Notifications">♧</button><details class="profile-menu"><summary>Operator</summary><a class="dropdown-item" href="/server/preferences">Preferences</a></details></header><aside class="sidebar" aria-label="Operator navigation"><a href="/server">Overview</a><a href="/server/preferences">Preferences</a></aside><footer class="admin-footer">Operator tools</footer></div>
<form class="theme-toggle-form" action="/server/preferences" method="get"><button class="theme-button" type="submit" name="theme" value="light">Light theme</button><button class="theme-button" type="submit" name="theme" value="dark">Dark theme</button></form>
</div></section>
%s
</main>%s</body></html>`, html.EscapeString(lang), theme, theme, direction, renderGalleryControlMatrix(lang), debugAppScript(lang))
	markup = localizeDebugGallery(markup, lang)
	page := template.AddSubmitLoadingLabels([]byte(markup))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(page)
}

func debugAppScript(lang string) string {
	return `<script defer src="/static/js/app.js" data-baseurl="/" data-messages="` + html.EscapeString(template.FrontendMessages(lang)) + `"></script>`
}

func renderGalleryControlMatrix(lang string) string {
	var markup strings.Builder
	markup.WriteString(`<section class="section-card"><h2>` + galleryText(lang, "matrix_title") + `</h2><div class="grid">`)
	for _, control := range []struct {
		name  string
		label string
	}{
		{name: "input", label: galleryText(lang, "text_input")},
		{name: "select", label: galleryText(lang, "select")},
		{name: "textarea", label: galleryText(lang, "textarea")},
	} {
		for _, size := range []string{"md", "sm", "lg"} {
			className := "input"
			if size != "md" {
				className += " input-" + size
			}
			for _, state := range []string{"default", "invalid", "disabled", "readonly"} {
				if control.name == "select" && state == "readonly" {
					id := control.name + "-" + size + "-" + state
					fmt.Fprintf(&markup, `<div class="form-group"><span class="form-group-label" id="%s-label">%s</span><span class="%s" role="combobox" aria-labelledby="%s-label" aria-readonly="true" aria-expanded="false" tabindex="0" data-gallery-focus data-gallery-control="%s">%s</span></div>`, id, galleryFormat(lang, "matrix_readonly", map[string]string{"control": galleryText(lang, "select"), "size": gallerySize(lang, size)}), className, id, id, galleryText(lang, "readonly_option"))
					continue
				}
				id := control.name + "-" + size + "-" + state
				groupClass := "form-group"
				if state == "invalid" {
					groupClass += " form-group--error"
				}
				fmt.Fprintf(&markup, `<label class="%s"><span class="form-group-label">`, groupClass)
				markup.WriteString(galleryFormat(lang, "matrix_control_state", map[string]string{"control": control.label, "size": gallerySize(lang, size), "state": galleryText(lang, "state_"+state)}))
				markup.WriteString(`</span>`)
				stateAttrs := ""
				switch state {
				case "invalid":
					stateAttrs = ` aria-invalid="true" aria-describedby="` + id + `-error"`
				case "disabled":
					stateAttrs = ` disabled`
				case "readonly":
					stateAttrs = ` readonly`
				}
				switch control.name {
				case "input":
					fmt.Fprintf(&markup, `<input class="%s" type="text" value="%s" data-gallery-control="%s"%s>`, className, galleryText(lang, "sample_value"), id, stateAttrs)
				case "select":
					fmt.Fprintf(&markup, `<select class="%s" data-gallery-control="%s"%s><option>%s</option></select>`, className, id, stateAttrs, galleryText(lang, "sample_option"))
				case "textarea":
					fmt.Fprintf(&markup, `<textarea class="%s" data-gallery-control="%s"%s>%s</textarea>`, className, id, stateAttrs, galleryText(lang, "sample_text"))
				}
				if state == "invalid" {
					message := galleryText(lang, "correct_value")
					if control.name == "select" {
						message = galleryText(lang, "choose_valid_option")
					}
					fmt.Fprintf(&markup, `<span class="form-group-error" id="%s-error">%s</span>`, id, message)
				}
				markup.WriteString(`</label>`)
			}
			if control.name == "select" {
				fmt.Fprintf(&markup, `<label class="form-group"><span class="form-group-label">%s</span><select class="%s" data-gallery-control-interaction="select-%s" data-gallery-focus><option>%s</option></select></label>`, galleryFormat(lang, "matrix_focus_hover", map[string]string{"control": control.label, "size": gallerySize(lang, size)}), className, size, galleryText(lang, "focus_hover_option"))
			} else {
				fmt.Fprintf(&markup, `<label class="form-group"><span class="form-group-label">%s</span><%s class="%s" data-gallery-control-interaction="%s-%s" data-gallery-focus>%s</%s></label>`, galleryFormat(lang, "matrix_focus_hover", map[string]string{"control": control.label, "size": gallerySize(lang, size)}), control.name, className, control.name, size, galleryText(lang, "focus_hover_value"), control.name)
			}
		}
	}
	markup.WriteString(`</div></section>`)
	return markup.String()
}

func gallerySize(lang, size string) string {
	key := map[string]string{"md": "size_medium", "sm": "size_small", "lg": "size_large", "xl": "size_extra_large"}[size]
	if key == "" {
		return size
	}
	return i18n.Translate(lang, "debug_gallery."+key)
}

func galleryFormat(lang, key string, values map[string]string) string {
	return html.EscapeString(i18n.TranslateFormat(lang, "debug_gallery.templates."+key, values))
}

func galleryText(lang, key string) string {
	return html.EscapeString(i18n.Translate(lang, "debug_gallery."+key))
}

var debugGalleryLabels = map[string]string{
	"Component gallery": "component_gallery", "Skip to content": "skip_to_content", "Gallery appearance": "gallery_appearance",
	"Light LTR": "light_ltr", "Dark LTR": "dark_ltr", "Light RTL": "light_rtl", "Dark RTL": "dark_rtl", "Automatic": "automatic",
	"Buttons": "buttons", "Primary": "primary", "Secondary": "secondary", "Danger": "danger", "Ghost": "ghost", "Icon button": "icon_button",
	"Unavailable in this fixture": "unavailable_fixture", "Disabled": "disabled", "Saving…": "saving", "Pressed": "pressed", "Unpressed": "unpressed", "Block": "block",
	"Button size state matrix": "button_size_state_matrix", "Links": "links", "Default and interaction states": "default_interaction_states", "Current page": "current_page",
	"Inputs and form groups": "inputs_form_groups", "Text input": "text_input", "Small input": "small_input", "Large input": "large_input", "Select": "select", "Textarea": "textarea",
	"Default": "default", "Default option": "default_option", "Invalid": "invalid", "Correct this value.": "correct_value", "Valid": "valid", "This value is valid.": "valid_value",
	"Read only": "read_only", "Help text": "help_text", "Helpful field instructions.": "helpful_field_instructions", "Toggles, checks, radios": "toggles_checks_radios",
	"Unchecked": "unchecked", "Checked": "checked", "Indeterminate": "indeterminate", "Radio unchecked and focus": "radio_unchecked_focus", "Radio checked": "radio_checked",
	"Radio disabled and unchecked": "radio_disabled_unchecked", "Radio disabled and checked": "radio_disabled_checked", "Checkbox disabled and checked": "checkbox_disabled_checked",
	"Checkbox disabled and unchecked": "checkbox_disabled_unchecked", "Tiles": "tiles", "Tile selected and disabled size matrix": "tile_state_matrix", "Badges and status": "badges_status",
	"OK": "ok", "Warning": "warning", "Error": "error", "Information": "information", "Neutral": "neutral", "Production": "production", "Development": "development", "Debug": "debug",
	"Success": "success", "Unknown": "unknown", "Alerts and toasts": "alerts_toasts", "Informational message.": "informational_message", "Successful message.": "successful_message",
	"Warning message.": "warning_message", "Error message.": "error_message", "Success toast": "success_toast", "Information toast": "information_toast", "Warning toast": "warning_toast",
	"Closing error toast": "closing_error_toast", "Close": "close", "Dialogs and popovers": "dialogs_popovers", "Open dialog": "open_dialog", "Dialog content and backdrop fixture.": "dialog_fixture",
	"Cancel": "cancel", "Save": "save", "Open popover": "open_popover", "Popover content": "popover_content", "Dialog closing preview": "dialog_closing_preview",
	"Popover closing preview": "popover_closing_preview", "Open the dialog and popover to inspect their native modal and open states; the faded panels preview their closing appearance.": "dialog_popover_instructions",
	"Tables": "tables", "Empty table": "empty_table", "Name": "name", "State": "state", "No rows are available.": "no_rows", "One row": "one_row", "First item": "first_item",
	"Ready": "ready", "Many rows": "many_rows", "Second item": "second_item", "Pending": "pending", "Third item": "third_item", "Complete": "complete",
	"Navigation, header, footer": "navigation_header_footer", "Example": "example", "Current": "current", "Browse": "browse", "Menu": "menu", "Drawer": "drawer", "Home": "home",
	"Brand": "brand", "About": "about", "Footer": "footer", "Hub, info, empty, banner, icons": "hub_info_empty_banner_icons", "Explore the catalog.": "explore_catalog",
	"Version": "version", "No results": "no_results", "Try another search.": "try_another_search", "Information banner": "information_banner", "Warning banner": "warning_banner",
	"Error banner": "error_banner", "Success banner": "success_banner", "Dismiss": "dismiss", "Search, results and pagination": "search_results_pagination", "Search man pages": "search_man_pages",
	"Enter a command or keyword": "search_placeholder", "Searching...": "searching", "Any section": "any_section", "List directory contents.": "list_directory_contents", "Open page": "open_page",
	"Previous": "previous", "Feature components": "feature_components", "Cookie preferences": "cookie_preferences", "Choose whether optional preferences may be stored.": "cookie_message",
	"Privacy policy": "privacy_policy", "Decline": "decline", "Accept": "accept", "Operational": "operational", "Degraded": "degraded", "Unavailable": "unavailable",
	"Service is operational": "service_operational", "Loading": "loading", "Copy node address": "copy_node_address", "Copy": "copy", "Pages": "pages", "Requests": "requests",
	"Search enabled": "search_enabled", "Optional export disabled": "optional_export_disabled", "Notifications": "notifications", "Operator": "operator", "Preferences": "preferences",
	"Operator navigation": "operator_navigation", "Overview": "overview", "Operator tools": "operator_tools", "Light theme": "light_theme", "Dark theme": "dark_theme",
	"Status states": "status_states", "Search results": "search_results", "Remove recent search": "remove_recent_search", "Search": "search", "Section": "section",
		"Example text": "example_text", "Sample value": "sample_value", "Sample option": "sample_option", "Sample text": "sample_text", "OP": "operator_abbr",
}

func localizeDebugGallery(markup, lang string) string {
	pairs := make([]string, 0, len(debugGalleryLabels)*2+96)
	for source, key := range debugGalleryLabels {
		pairs = append(pairs, source, html.EscapeString(i18n.Translate(lang, "debug_gallery."+key)))
	}
	for _, size := range []struct{ code, source string }{{"md", "Medium"}, {"sm", "Small"}, {"lg", "Large"}, {"xl", "Extra large"}} {
		translatedSize := gallerySize(lang, size.code)
		pairs = append(pairs, size.source, html.EscapeString(translatedSize))
		for _, state := range []struct{ source, key string }{{"interaction states", "interaction_states"}, {"disabled", "size_disabled"}, {"pressed", "size_pressed"}, {"unpressed", "size_unpressed"}} {
			pairs = append(pairs, size.source+" "+state.source, html.EscapeString(galleryFormat(lang, state.key, map[string]string{"size": translatedSize})))
		}
		for _, state := range []struct{ source, key string }{{"off and focus", "toggle_off_focus"}, {"on", "toggle_on"}, {"off and disabled", "toggle_off_disabled"}, {"on and disabled", "toggle_on_disabled"}} {
			pairs = append(pairs, size.source+" "+state.source, html.EscapeString(galleryFormat(lang, state.key, map[string]string{"size": translatedSize})))
		}
		for _, state := range []struct{ source, key string }{{"default tile", "tile_default"}, {"selected", "tile_selected"}} {
			pairs = append(pairs, size.source+" "+state.source, html.EscapeString(galleryFormat(lang, state.key, map[string]string{"size": translatedSize})))
		}
	}
	pairs = append(pairs,
		"Page 1", html.EscapeString(galleryFormat(lang, "page", map[string]string{"page": i18n.FormatInteger(1, lang)})),
		"Linux · section 1", html.EscapeString(galleryFormat(lang, "sample_page_meta", map[string]string{"platform": "Linux", "section": i18n.FormatInteger(1, lang)})),
		"1,234", i18n.FormatInteger(1234, lang),
		"56,789", i18n.FormatInteger(56789, lang),
		"40%", i18n.FormatPercent(0.4, lang),
		"recent", html.EscapeString(i18n.Translate(lang, "debug_gallery.recent")),
	)
	ordered := make([]int, len(pairs)/2)
	for i := range ordered {
		ordered[i] = i
	}
	sort.Slice(ordered, func(i, j int) bool {
		left, right := pairs[ordered[i]*2], pairs[ordered[j]*2]
		if len(left) != len(right) {
			return len(left) > len(right)
		}
		return left < right
	})
	orderedPairs := make([]string, 0, len(pairs))
	for _, index := range ordered {
		orderedPairs = append(orderedPairs, pairs[index*2], pairs[index*2+1])
	}
	localized := strings.NewReplacer(orderedPairs...).Replace(markup)
	localized = strings.Replace(localized, `<span class="pagination-link" aria-current="page">1</span>`, `<span class="pagination-link" aria-current="page">`+i18n.FormatInteger(1, lang)+`</span>`, 1)
	localized = strings.Replace(localized, `<a class="pagination-link" href="/search?q=ls&amp;page=2">2</a>`, `<a class="pagination-link" href="/search?q=ls&amp;page=2">`+i18n.FormatInteger(2, lang)+`</a>`, 1)
	return localized
}

func writeDebugJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeDebugErrorJSON(w http.ResponseWriter, status int, s *Server, r *http.Request, key string) {
	writeDebugJSON(w, status, map[string]string{"error": debugErrorMessage(s, r, key)})
}

func debugErrorMessage(s *Server, r *http.Request, key string) string {
	if s != nil && s.handlers != nil {
		return i18n.Translate(s.handlers.LanguageForRequest(r), key)
	}
	return i18n.Translate(i18n.LangFromRequest(r), key)
}

func redactDebugValue(value any, unavailableMessage string) any {
	encoded, err := json.Marshal(value)
	if err != nil {
		return map[string]string{"error": unavailableMessage}
	}
	var decoded any
	if json.Unmarshal(encoded, &decoded) != nil {
		return map[string]string{"error": unavailableMessage}
	}
	return redactDebugJSON(decoded)
}

func redactDebugJSON(value any) any {
	switch current := value.(type) {
	case map[string]any:
		for key, child := range current {
			lower := strings.ToLower(key)
			if lower == "webhooks" || strings.HasPrefix(lower, "webhooks_") {
				if webhooks, ok := child.(map[string]any); ok {
					for transport := range webhooks {
						webhooks[transport] = "[redacted]"
					}
					current[key] = webhooks
				} else {
					current[key] = "[redacted]"
				}
			} else if strings.Contains(lower, "secret") || strings.Contains(lower, "password") || strings.Contains(lower, "token") || strings.Contains(lower, "credential") || strings.Contains(lower, "private_key") || lower == "tlskey" || lower == "key" || lower == "url" {
				current[key] = "[redacted]"
			} else {
				current[key] = redactDebugJSON(child)
			}
		}
	case []any:
		for index, child := range current {
			current[index] = redactDebugJSON(child)
		}
	}
	return value
}
