# AI.md Alignment Backlog

The work is grouped by dependency: implement server preference and content
behavior before updating its browser forms; complete route and static-file
coverage before synchronizing the sitemap and user documentation.

## High (P1)

- [ ] Reconcile the December 16–18 AI.md acceptance additions against code,
  tests, configuration, docs, and CI. The recent checklist adds explicit
  criteria for declared webhook transports and unknown-key handling; all
  required remote database drivers and per-driver adoption; undecorated log
  records, debug-only `Server-Timing`,
  cause-free `cli.token_rejected` events, and Loki/syslog debug routing;
  listener profiles; scoped JavaScript and EventSource updates; label and tile
  sizing; Tor/I2P external-link rendering; `Auto-Submitted` behavior; staged
  update version-selector lifecycle; stable tag-prefix detection; GitLab
  `SCHEDULE_TARGET`; and GUI-unavailable mode resolution. Record each criterion
  as complete only after checking its full AI.md contract and the relevant
  implementation and acceptance coverage. `Server-Timing` collects
  request-scoped database and template-render durations and is gated by debug
  mode, config, and production mode; the full Docker test gate passes. Stable
  previous-tag selection now handles bare, `v`, and `V` stable tags and excludes
  beta tags in the GitHub/Gitea/Forgejo release workflows; hosted GitHub release
  and Docker workflows pass. The global `app.js` feature inventory is split
  into scoped component and page scripts, declared in IDEA.md, and covered by
  static asset and page-shell tests. GitLab's binary test/build/SBOM/release
  jobs require `SCHEDULE_TARGET=binary`, and its devel image job skips schedules
  unless `SCHEDULE_TARGET=image`; hosted schedule execution still needs
  verification. Unknown configuration keys now produce a warning naming the
  key once per load, including secret-migration reloads. Undeclared webhook
  transports are removed with one warning; contact webhooks use AI.md's flat
  `webhooks_*` keys and only Telegram, Discord, Slack, and generic adapters are
  built in. The pre-bind peek now reads and normalizes `update.branch` (default
  stable), and both staged updater implementations check the active channel;
  regressions cover defaults, aliases, and mismatched staged channels. The
  latest pushed GitHub CI run passed tests, lint, vulnerability, workflow
  policy, and image scanning; the Devel Build run passed. The Docker Build's
  standard image build was still running at last check. The previous image
  scan findings were resolved by the runtime Dockerfile's Alpine package
  upgrade. The earlier wrapped Docker `make test` and full browser E2E suite
  passed, including backup temp-path and nested audit-actor coverage;
  golangci-lint reported zero issues. The latest full gate passed unit
  coverage at 65.1% and the binary/API/browser/CLI checks, but remote recovery
  remained degraded after sqld returned. The recovery path now uses a dedicated
  probe connection while sync is active. The current wrapped Docker `make test`
  passes, including sqld recovery, journal replay, health, browser, CLI, Tor,
  and I2P checks. Focused store, security-report, i18n, and template tests pass.
  `act --list --strict` parsed every GitHub workflow, and GitLab YAML
  plus Jenkinsfile Groovy syntax validation pass. Hosted CI for this follow-up
  must be checked after push. The remaining
  inventory includes canonical `db.*` configuration, PostgreSQL, MySQL/MariaDB,
  and MSSQL connectivity, schema, backup/restore, and adoption coverage;
  the canonical `db.*` root now loads, saves, and classifies restart-required
  changes, and legacy root/nested database settings migrate to it. Driver alias
  and URL-scheme normalization is unit-tested. First-run `DB_*` field seeding
  now covers separate SQL fields, native PostgreSQL/SQL Server connection
  strings, secret-safe password persistence, and AI.md's raw URL password
  decoding rules. The store now opens PostgreSQL, MySQL/MariaDB and MSSQL
  handles and has initial placeholder, type/timestamp, idempotent-DDL, typed
  duplicate-column handling, and common MySQL/PostgreSQL/MSSQL upsert rewrites.
  Live PostgreSQL/MySQL/MSSQL coverage now exercises schema initialization,
  SQLite archive seeding, page read/upsert/search, mirror reads, and application
  secret export/restore. SQL Server `MERGE` statements now use `HOLDLOCK`, and
  the live matrix exercises concurrent same-key page writes. MySQL now preserves
  the one-active-primary-token invariant with a generated nullable owner key
  and unique index; SQLite archive seeding skips only the replaced partial
  index, and live integration verifies duplicate rejection and replacement
  after revocation. The latest wrapped full `make test` gate passes at 65.3%
  coverage, including PostgreSQL/MySQL/MSSQL integrations and sqld recovery;
  repository-wide `golangci-lint run` reports zero issues. Broad domain-query,
  mirror recovery, and restore coverage remains incomplete. Complete this work
  in dependency order: (1) finish per-driver SQL primitives, including
  identifier, type and function rules and the remaining upsert cases; built-in
  migration column discovery now uses PRAGMA for SQLite/libSQL and
  information_schema for PostgreSQL, MySQL/MariaDB and MSSQL, with driver
  placeholder rebinding for metadata lookups. Remote mirror
  table discovery now uses information_schema for SQL drivers, and unit tests
  cover MSSQL keyset and offset pagination. (2) Port schema creation, remaining
  migrations and metadata inspection; security-report column-presence
  migrations now use the shared dialect-aware metadata reader. Security-report
  schemas now use the specified credit-name limits on all five dialects, and
  the MSSQL schema step widens a legacy `VARCHAR(100)` column while preserving
  its nullability, default, and rows; live migration acceptance is in tests.
  The repository history has no legacy `credit_name NOT NULL` schema, so the
  separate one-time adoption is not applicable to tracked database versions.
  The `admins.id` adoption is not applicable because IDEA.md defines no
  account or admin table. The `app_secrets.updated_at` now has PostgreSQL,
  MySQL/MariaDB, and MSSQL
  conversions with startup-safe normalization of legacy epoch strings; focused
  migration tests pass. (3) port
  application query paths and domain stores; (4) adapt remote mirror, journal,
  replay and sync; then (5) complete backup/restore and server wiring. Main
  seams: `src/server/store/`,
  `src/server/securityreport/store.go`, `src/backup/` and
  `src/server/server.go`. Extend the live PostgreSQL, MySQL/MariaDB and MSSQL
  matrix to cover remaining domain operations and restore behavior before
  marking support complete. GitLab scheduled-run verification is also pending. Canonical
  `log.syslog.forward_debug` and `metrics.loki.debug`
  now load into independent sink switches, and debug events are no longer
  gated by a global setting. Canonical Loki and syslog settings, including
  credential paths, are mapped to their runtime configuration and documented;
  tests cover bearer and Basic authentication from `secrets.yml`. Loki plain
  HTTP now accepts only loopback/private IPs or hostnames whose complete DNS
  answer set is loopback/private; lookup failures fail closed. Focused Docker
  tests cover mixed public/private DNS answers and URL validation. Canonical
  syslog/Loki keys are now the only accepted config shape; legacy
  `server.logs.remote` paths are ignored with the key-specific unknown-config
  warning. The full Docker test gate passes remote recovery integration;
  recovery observers now write to the recovered primary before maintenance can
  clear. Broad cross-driver data operations, backup/restore and adoption
  coverage remain unfinished; GitLab scheduled-run verification is also
  pending. Canonical logging keys now map to
  runtime paths for levels, formats, file names, rotation, retention, audit
  enablement, and audit group/file settings. Global and per-audit compression
  inheritance, the `log.audit.include_user_agent` policy, sanitized User-Agent
  values nested in `actor.user_agent` and capped at 256 UTF-8 bytes, and
  warnings for unsupported legacy `server.logs.*` keys are implemented and
  covered. Remaining PART 11 logging
  work includes IDEA-driven policy tightening and the full audit-event
  integration matrix.
  Relevant AI.md checklist sections:
  PARTS 5, 8, 10–12, 16–17,
  22, 27, and 32; relevant files include `src/config/`, `src/server/`,
  `src/smtp/`, `src/client/`, `.gitlab-ci.yml`, and `IDEA.md`.

- [ ] Finish PART 8 startup sequencing across every entry path. The CLI now
  freezes paths, prepares root-owned directories and private modes before the
  early config peek, daemonizes before binding, binds privileged HTTP sockets,
  drops and verifies privileges, initializes the startup log, acquires the PID
  file, then loads full config and initializes server dependencies. Prepared
  listeners and resolved paths are carried into server construction. Root
  startup through `app.RunWithReady` and `Server.RunContextReady` now fails
  early without a prepared plan; post-load privilege setup fallbacks have been
  removed. PID detection matches the exact project executable name on Unix and
  Windows; tests start a project-named child process and the Windows package
  cross-compiles. The full Docker test gate and compiled server/client binary
  checks pass. After full config load, `log.level` now follows the
  selected mode unless explicitly configured, and typed per-kind settings
  apply to application, error, access, security, and optional debug files.
  Application records use text or JSON formats; recognized warning/error/debug
  records are routed by severity, writes enforce size/time rotation with
  count and age retention, optional compression, and `log.*` changes
  apply on reload. Unix runtime signals now ignore SIGHUP, reopen logs on
  SIGUSR1, dump safe status on SIGUSR2, and gracefully stop on SIGQUIT and the
  Linux container stop signal. The former seven-day deletion task
  is removed. The authoritative audit store now honors its enabled flag,
  configured time/size rotation, retention policy, and compression option.
  Tor shutdown closes the control socket, sends the platform termination
  signal, and kills the child within the configured ten-second deadline.
  Incus now asserts successful systemd stop results; the complete systemd and
  OpenRC lifecycle suites pass without a service-stop timeout.
  The access middleware now emits Apache, Nginx, JSON, or custom records with
  redacted query credentials, and suppresses every successful GET health probe;
  failed probes also reach `error.log`. Application archives support count and
  age retention with optional gzip compression, while audit archives honor
  configured count retention without treating the lock file as an archive.
  Focused Docker logging/config/server/store tests pass. Configured security
  formats now receive IP block, unblock, allowlist, and allowlist-removal audit
  events; a regression verifies a configuration-driven event. CLI audit tests
  now cover installation-secret rotation, encryption-key rotation, private-key
  export, local operator identity, and the typed reason; the confirmed
  vulnerability-report flow also asserts its audit event and sanitized
  metadata. Every required security event in AI.md's event table is now
  exercised by a test. Production server startup routes through the CLI's
  prepared startup plan; direct app and server root-start guards have tests.
  The initial prescribed Docker `make test` gate passed on 2026-12-01 at
  62.9% coverage, including staticcheck, govulncheck, shell checks, and
  binary/API/Tor/I2P validation. The latest prescribed Docker `make test` run
  passes on 2026-12-03 at 63.6% coverage with binary/API/Tor/I2P checks, the
  operator-route and linked-token CLI matrices, and remote libSQL recovery. Direct Docker
  golangci-lint passes with zero issues after the handler logging update.
  The complete wrapped `make test` gate passed again on 2026-12-03 after
  preserving conditional Linux license headers, adding its live-server E2E
  regression, standardizing E2E Go caches, and formatting the VM test script.
  The full gate passed again after the configured audit-filename startup
  regression and duplicate restore-manifest regression were added.
  The current debug and production eight-platform matrices pass, and release
  SHA-256/SHA-512 verification passes.
  The full browser E2E suite passes on 2026-12-03, including the complete
  Part 16 browser matrix, SSR, no-JavaScript checks, form flows, accessibility,
  responsive layouts, and localized light/dark server pages.
  The production `make release` matrix initially exposed Go's implicit
  FreeBSD filename constraint on a shared Darwin/FreeBSD startup file; neutral
  `_bsd` filenames now let the shared implementation and its tests compile on
  Darwin and FreeBSD. The latest eight-platform server/client debug and
  production release matrices, source archive, and SHA-256/SHA-512 verification
  pass after the webhook worker update. The release source
  archive excludes `.codex-validation`, an ignored dependency/build cache that
  otherwise inflated the archive with non-source artifacts.
  `make release` now passes after the configured audit-filename startup change;
  all 16 binaries, the source archive, and both checksum manifests verify.
  After the GUI first-run, TUI status-line, and translation-fallback changes,
  the full wrapped Docker `make test` gate and repository-wide golangci-lint
  pass on 2026-12-03; strict MkDocs validation also passes. The current
  production release rebuild passes for all 16 binaries across eight targets,
  and both checksum manifests verify the binaries, source archive, and version
  file. After moving the PWA install card from the homepage to `/server/help`,
  the full wrapped `make test` gate passes; the PWA E2E verifies static browser
  instructions, prompt lifecycle, and the standalone stylesheet rule. The
  updated suite, repository-wide golangci-lint, strict MkDocs build, and fresh
  eight-target production release all pass. Native Darwin, FreeBSD, and Windows
  runtime acceptance is still open. On 2026-12-05, the wrapped full `make test`
  gate passes at 64.0% coverage, repository-wide `golangci-lint` reports zero
  issues, strict MkDocs and the complete browser E2E suite pass, both Incus
  systemd/OpenRC lifecycle suites pass, and the fresh 16-binary release plus
  source archive pass SHA-256 and SHA-512 verification.
  Root-mode audit group ownership and `2750`/`0640` permissions are implemented
  and pass focused Docker tests. The current AI.md confines the early audit
  group read to system mode and ignores a configured group in user mode. Darwin
  startup now creates or
  reuses the canonical account even when the prior underscore account exists,
  migrates paths owned by that legacy UID across config, data, logs, and cache
  once, records the migration, and warns the operator to remove the
  old account manually. The migration is covered by a filesystem test and the
  service test package cross-compiles for Darwin, FreeBSD, and Windows; native
  Darwin and FreeBSD runtime behavior still requires platform execution.
  The latest startup pass now warns when a non-root user supplies an ignored
  audit group. Host/system-container default ports are selected from
  64000-64999 before privilege drop, carried into server construction, and
  tagged as generated so first-run configuration persistence is retained.
  BSD backup-probe failures now capture path, owner, mode, and cause for the
  startup diagnostic. Focused Docker CLI/server tests pass; BSD runtime
  behavior still requires native platform execution. The pre-bind path
  resolver now honors merged `data.dir`, `log.dir`, `cache.dir`, and
  `backup.dir` values after flags and environment variables. Existing systemd,
  OpenRC, and launchd service definitions now refresh during root startup;
  unchanged definitions are left in place, systemd reloads only after a change,
  and missing definitions are not installed. The early audit group/file read
  now runs only in system mode; focused CLI/server tests pass in Docker.
  The server also now
  implements PART 8's `--baseurl` through config validation and hot reload,
  prefix-aware route dispatch, redirects, generated links, HTML templates,
  browser requests, the web manifest, and the service worker. The CLI/config/
  server/handler/template Docker suites pass with prefix regression coverage.
  The separate server startup banner package now resolves the startup FQDN,
  builds base-path-aware public URLs, selects a responsive layout, and writes
  the banner in one stdout write under the application logger lock for HTTP
  and HTTPS.
  Banner, logger, handler, server, and app package suites pass in Docker, and
  the latest full prescribed `make test`, zero-issue golangci-lint, debug build,
  production release matrix, and strict documentation build pass. The release
  SHA-256 and SHA-512 manifests also verify. The banner now exposes the exact
  `PrintServerStartupBanner(info)` entry point, carries language/debug/setup
  token and color inputs, writes through a single-output helper, renders the
  ASCII logo only in the wide layout, and includes the plain-mode timestamp.
  Startup language and debug mode are supplied from effective server config;
  dual HTTP-redirect/HTTPS mode lists both resolved URLs, and I2P's address is
  read before tunnel health rather than being hidden until it is running. Emoji
  selection now follows `NO_COLOR`/`TERM` independently of `--color=no`, so
  disabling ANSI does not force a plain banner on a normal terminal.
  Startup labels now exist in all six locale catalogues and the server passes
  its effective language into the banner renderer; dual-listener and localized
  label regressions are included. Wide/compact layouts now distinguish
  application, mode, protocol, overlay, SMTP, and timestamp icons, and Tor/I2P
  destinations always render with `http://`; dual mode lists HTTP before HTTPS.
  First-run operator tokens are held until the banner and disclosed only when
  stdout is an interactive terminal; the token is consumed after one startup
  attempt, and no second standalone token line is emitted. A Docker PTY run at
  80 columns confirms `--color=no` keeps the icon/art layout, prints one setup
  token line, and shuts down cleanly; layout tests cover 80, 60, 40, and narrow
  widths. Tor now logs an address only once per distinct hostname, including
  when its process restarts with the same address; I2P already suppresses
  duplicate-address logs and exposes a generated address before tunnel health.
  Focused Tor, I2P, and server tests pass. The Docker binary suite and full
  Incus systemd/OpenRC suites now verify live Tor and i2pd startup, health,
  persistence, and missing-provider behavior. The latest Incus lifecycle run
  passes on 2026-12-03 under both systemd and OpenRC, including service restart,
  boot persistence, disable/reinstall, declined and confirmed uninstall, and
  live and missing-provider Tor/I2P behavior. Native Darwin, FreeBSD, and
  Windows runtime acceptance is still outstanding.
  Required by AI.md PART 8, PART 12,
  PART 14, PART 23, and PART 25.

- [ ] Complete the PART 32 CLI configuration contract. Server and token
  resolution now reads `cli.yml`, supports `--config`, validates URLs, keeps
  config files private, honors explicit flags and environment settings, and
  avoids an implicit localhost server. API version, timeout, retry count and
  delay, `--token-file`, and config token-file loading now reach both the
  command runner and TUI; the
  CLI reference documents these settings. Normal startup creates the
  user-scope config, data, cache, and log directories with Unix mode `0700`;
  startup verifies current-user ownership and private permissions; existing
  config, cache, log, and rotation-marker files also reject foreign owners.
  Docker client tests and golangci-lint pass, and the client test binary
  cross-compiles for Windows. Post-update audit logging runs only after the
  runtime paths are secured. The documented
  settings and applicable flag/environment/config precedence are implemented
  and covered across `src/client/config_test.go`. Windows `~\` expansion for
  config and logging paths is implemented and tested. Remaining work includes
  native config/profile acceptance across supported OSes and complete
  CLI/TUI/GUI acceptance. Output format uses AI.md's canonical `--format`
  flag and `table`, `json`, or `plain` values; there is no output-format
  `--output` alias, and unsupported global `--quiet`, `--verbose`, `--pager`,
  and `--no-pager` flags have been removed. Command-specific `--output FILE`
  remains available for exports. Pager, quiet, and verbose remain configurable
  through `cli.yml` and their environment variables, as specified.
  CLI help, shell completions,
  serializers, tests, and `docs/cli.md` now use this same contract. Both server
  and client binaries support PowerShell Core `pwsh`; POSIX `sh`, `dash`, and
  `ksh` completion requests fail with usage errors while their init output is
  a safe no-op comment. Unsupported shells fail explicitly. Focused Docker
  tests pass for both command surfaces. Color
  preferences honor `--color`, `output.color`, `NO_COLOR`, and
  `TERM=dumb`; quiet and verbose preferences honor environment values and
  `cli.yml`. Table headings receive color, quiet mode omits nonessential
  search/man-page framing, and verbose mode reports the request server on
  stderr. TUI theme, mouse, and Unicode settings now configure the Bubble Tea
  interface; its command menu covers all eight commands exposed by `--help`
  with man-page, search, whatis, apropos, statistics, section, platform, and
  health views. Response caching now honors `cache.enabled`, `cache.ttl`, and
  `cache.max_size`, scopes entries by server and token, and keeps private files
  under the user cache directory. The logger now honors its configured level
  and path, uses AI.md's `weekly,50MB` rotation and `keep: none` defaults,
  validates daily/weekly/monthly/yearly and size-based rotation, retains
  archives by count or age when configured, and writes private plain-text
  logs. Rotation state persists across restarts. New config files contain the
  documented defaults. `update.auto` and `CASMAN_UPDATE_AUTO` now use the
  shared configuration truthy/falsey parser, with the environment value taking
  precedence and CLI documentation matching the behavior.
  Explicit `--token` persistence now requires successful server validation
  and an empty or `401`-rejected stored token; indeterminate checks preserve
  existing config. Regression coverage and CLI documentation were added.
  Interactive first-run setup now prompts for a server and
  optional owner token in Bubble Tea, checks reachability/authentication,
  preserves existing valid values, and saves the initial config only after
  successful checks. CLI errors now map to the specified usage, validation,
  not-found, connection, auth/permission, and config exit codes; `health`
  returns failure for a degraded server. Search now honors `defaults.limit`,
  `CASMAN_LIMIT`, and `--limit` (default 20) in the command runner, TUI, and
  GUI, passes the value to the API, and documents the precedence. The optional
  GUI client now localizes its window title, setup labels, command names,
  validation, progress, health results, and dialogs through the shared six-
  language catalogue. GUI command results now render localized text for search,
  whatis, apropos, statistics, sections, and platforms; statistics have stable
  ordering. First-run GUI setup is now separate from the command menu, and
  configured launches open the command menu with a connection-settings action.
  TUI operation errors render on the bottom status line without replacing the
  active view. The translation scanner checks literal GUI/TUI wrapper calls,
  and missing runtime translations use a localized fallback rather than
  exposing catalog keys. GUI/TUI/i18n package tests pass in Docker. The GUI's
  eight-command inventory and Tab/Shift+Tab navigation are implemented; README
  and CLI docs identify the toolkit's lack of a native screen-reader bridge
  and point screen-reader users to direct CLI commands; the full-screen TUI
  redraws the screen and is not the screen-reader path. Native desktop runtime
  acceptance remains unverified. CLI output/display/limit/API-version/server-URL/token-file
  validation now uses the selected locale, with configuration language
  precedence and Spanish validation regressions. Focused client and locale
  tests pass in Docker. The CLI guide now documents localized GUI result text.
  Relevant
  files: `src/client/`,
  `docs/`. The server now exposes `/api/autodiscover` with the resolved API
  version, public origins, optional minimum CLI version, and explicitly
  exposed running overlay addresses. It verifies operator-provisioned CLI
  checksums before discovery and rechecks them before download;
  `cli.binary_download.require_auth` gates downloads with a valid Bearer token.
  The route contracts, config decoding, checksum rejection, and auth gate pass
  focused Docker tests. The client now checks the configured server on each
  start, compares stable/beta/devel versions by their declared formats,
  prompts in interactive runs, honors non-interactive `update.auto` consent,
  enforces the server minimum, downloads over HTTPS, verifies the published
  digest, uses the shared platform replacement and restart implementation, and
  records local update audit events. `--update check` and `--update yes` are
  implemented and documented. Loopback HTTP is allowed for autodiscovery in
  local development, while binary downloads remain HTTPS-only; both behaviors
  have regression coverage and the CLI guide documents the distinction.
  HTTPS install acceptance now verifies the checksum before replacement,
  checks the installed bytes and restart handoff, preserves the old binary on
  checksum or permission failure, and checks the actionable permission error.
  Inline setup now handles dumb and narrow interactive terminals, masks token
  input, tests server reachability and authentication, and honors the save and
  set-as-default choices. Interactive command runs without a resolved server
  now launch setup; headless runs retain setup guidance. Public-site metadata
  is no longer used as a connection fallback; invalid `--server` values warn
  and continue through normal resolution. Tests cover these selection and
  persistence behaviors. The full-screen wizard also exposes save-to-config
  and set-as-default choices. `tui.enabled: false` disables both GUI and TUI,
  overriding configured `display.mode: gui` or `tui`; command mode remains
  available, and first-run setup uses inline prompts instead of the full-screen
  wizard. The CLI guide documents this and regression tests cover the routing.
  Forced TUI mode on a dumb terminal now reports `tui_unavailable`; automatic
  mode stays plain and an available forced GUI remains usable. Regression
  coverage passes in the Docker client suite.
  The optional GUI theme regression now checks light and dark colors against
  the shared palette; the GUI-tagged tests pass in Docker, and GUI test binaries
  cross-compile for macOS/arm64 and Windows/amd64.
  The full `go test ./src/client/... -count=1` suite and
  `golangci-lint run ./src/client/...` pass in Docker after the current
  configuration, setup, and accessibility changes.
  The README and CLI documentation state that the optional GUI toolkit does
  not yet provide a native screen-reader bridge, that the full-screen TUI is
  not the screen-reader path, and that direct CLI commands are supported.
  Remaining: complete CLI/TUI/GUI acceptance and audit the install path across
  supported OSes. The GUI now builds one
  command-specific view for each of the
  eight help-listed server commands; its setup screen exposes configurable
  save/default choices and per-user login autostart on supported desktop OSes.
  Command inventory/input requirements and platform autostart file behavior
  have regression tests. Native desktop interaction acceptance remains
  outstanding.
  The server-side PART 22 updater now has
  release-channel selection, persisted scheduled/manual check results,
  privileged Unix startup verification and replacement, protected rollback
  snapshots, manual update and rollback commands, operator notifications,
  failure recording, and local-only `--status` reporting. Tests now exercise
  successful Unix installation, failed replacement preserving the installed
  binary and prior rollback slot, snapshot integrity, system sidecar storage,
  stale status, and interrupted snapshot activation recovery before and after
  executable replacement. A durable journal restores the prior metadata and
  snapshot when the old executable remains installed, and finalizes cleanup
  when the verified candidate is installed. User-slot and system-sidecar
  recovery regressions pass in Docker. System rollback uses protected
  executable sidecars and user rollback uses
  `{config_dir}/update/rollback/`; Windows has matching journal recovery tests
  for interrupted activation, partially completed cleanup, and preservation of
  recovery evidence on restore failure; recovery removes its journal before a
  system backup so a second recovery remains possible. The updater test binary
  cross-compiles for amd64 and arm64. The Windows VSA handoff now grants access
  only on the pending-record files, pre-creates the consumed form, and atomically
  renames it over the record so the service does not need Program Files directory
  write access. The elevated manual updater now waits up to 60 seconds for the
  VSA candidate's readiness marker, finalizes on success, and restores/restarts
  the prior service on timeout; the CLI records `update.installed` and
  `update.failed` audit events. Windows runtime acceptance of the VSA ACL and
  recovery lifecycle, the required operator notification for this standalone
  manual-update path, and the complete prescribed test, lint, build and
  documentation gates remain required. The SCM dispatcher
  reports pending/running/stopping states, uses a cancellable server context,
  and signals Running after listener readiness; runtime acceptance is pending.
- [ ] Complete validation and parity review of the required five-provider CI/CD
  set. GitHub, GitLab, Gitea, Forgejo, and Jenkins configurations now exist;
  a local parity review found and fixed two gaps: GitLab coverage tests now run
  on merge-request pipelines, and Jenkins secret scans now use the AI.md
  range/full-history result policy for ordinary, scheduled, and manual runs.
  CI coverage output now uses the `{project_org}/{internal_name}` temp path on
  every provider, `tests/e2e.sh` uses the same canonical mod/build cache paths
  as the other test tiers, Jenkins runs the coverage test once, and the GitHub GUI
  compile uses a cleaned project-scoped temp directory. Actionlint v1.7.12
  validates the GitHub workflows with its outdated runner-label warning for
  the AI.md-required `ubuntu-26.04` ignored; YAML parsing passes for all 16
  GitHub/GitLab/Gitea/Forgejo workflow files, and the workflow pin policy
  passes locally. Manual stable and beta release runs now require an existing
  correctly formatted tag; devel dispatch is limited to `main`, and Docker
  dispatch cannot publish from an arbitrary branch and validates release tags.
  Standard and `:devel` Docker pipelines across all five providers now load a
  host-platform candidate and run `tests/check-image.sh` before publishing the
  multi-platform image. After these edits, actionlint passes with the
  AI.md-required `ubuntu-26.04` runner label warning ignored, all 16 provider
  workflow YAML files parse, and the workflow pin policy passes. Local
  production and `:devel` image builds both pass the required command and Tor
  health check. The policy checks now match ordinary `- uses:` entries across
  all providers; GitLab policy errors use `ERROR:` and Gitea/Forgejo restored
  the GUI CLI compile gate with project-scoped temp output. The updated
  workflows pass YAML parsing, actionlint with only the required
  `ubuntu-26.04` label warning ignored, and the workflow pin policy. Unsafe
  `pull_request_target` trigger detection now runs from GitLab and
  Jenkins policy stages as well as the GitHub, Gitea, and Forgejo stages.
  Parsing the edited Jenkinsfile in Groovy exposed an invalid interpolation in
  its policy shell block; the block now uses a literal Groovy string and the
  Jenkinsfile parses successfully. All 16 provider YAML files parse as well.
  The first hosted GitHub run on 2026-12-05 exposed a Go-container
  `safe.directory` failure and a normalized 0BSD license-text hash mismatch.
  The job-scoped Git config fixed the ownership failure. A follow-up hosted run
  confirmed that the generic byte-preserving attribute still checked out the
  0BSD text with LF endings, so the file now explicitly uses CRLF checkout
  behavior. The next hosted run passed test, secret scan, vulnerability scan,
  workflow policy, and image scan, confirming the 0BSD checkout fix. Hosted
  lint then found missing `LICENSE.md` attribution rows for shipped Go
  packages; the ANTLR, coder/websocket, libSQL, x/exp, and x/mod rows are now
  present, and the wrapped local license verifier passes. Await hosted
  confirmation for this correction. The first commit's secret scan had also
  found unverified URI/FTP examples in imported manuals and the embedded
  catalog; current hosted secret scans pass.
  Review each provider's full build/test, security, release, and coverage
  behavior, then confirm on the
  respective hosted/self-hosted runners. Keep provider-specific limitations
  documented and resolve any drift. On 2026-12-18, the CI static review also
  corrected GitLab and Jenkins truffleHog exclusions, aligned Jenkins stage
  order with AI.md, and aligned the GitHub beta release action pin with the
  AI.md v3.0.3 pin used by the other release workflows. `act --list --strict`
  parses all GitHub workflows; the full wrapped Docker `make test` gate passed
  at 65.3% coverage on 2026-12-19, Go lint passed with zero issues, and the
  full browser E2E suite passed, including the PART 16 matrix. GitHub hosted CI
  remains pending a push; GitLab and Jenkins
  hosted execution is unavailable from this GitHub remote.
- [ ] Finish verification of the AI.md contact and security-report flows.
  `/server/contact` now renders configured abuse, DMCA, privacy, and security
  forms with field descriptors, CAPTCHA/form tokens, validation, antispam,
  two-step confirmation, encrypted security-report storage, and API mirrors.
  Configured reCAPTCHA v2 and hCaptcha now verify server-side with bounded
  requests, keep provider secrets in `secrets.yml`, and fail closed when a
  provider rejects or cannot be reached. Their web forms and API descriptors
  include a single-use simple challenge fallback; Tor and I2P always use the
  built-in provider. CSP adds only the selected provider's endpoints to
  clearnet requests. Configuration, failure, fallback, overlay, and CSP tests
  cover this implementation.
  The public `/server/dpo` page and `/api/{api_version}/server/dpo` JSON mirror
  now follow the DPO-to-general email fallback and never expose the admin
  address; the privacy URL resolves from each request. Both routes are in SEO,
  sitemap, OpenAPI, API reference, and regression coverage.
  The privacy page now applies the configured data-sale wording and renders the
  no-JavaScript consent fallback with the current optional-category state.
  Its public contact uses the DPO-to-general fallback without exposing the
  administrator address.
  `/server/security` and `security.txt` now render configured reporting
  contacts, expiry, and the project-key fingerprint. PGP encryption is wired
  for stored reports and maintainer notification; the AES fallback now sends
  an encrypted MIME attachment with a warning. PGP key generation, import,
  export, delete, rotation, keyserver publication/retries, startup crash
  recovery, and security report list/show/update/export CLI flows are now
  implemented. Report updates notify researchers with status-only messages;
  `security_thanks` now stores visibility and credit handles. Daily report/key
  cleanup and 15-minute keyserver retries are registered and covered by
  focused task-registration tests. Docker package tests now pass for
  `securityreport`, `cli`, `server`, `handler`, and `swagger`, including the
  DB-backed CAPTCHA lifecycle. Installation-secret and encryption-key
  rotation now stage and recover safely, preserve grace readers, and migrate
  the PGP private key, owner-token copies, AES report bodies and contacts, DNS
  credentials in `secrets.yml`, and stored SSL credentials; same-key PGP import
  is audited. Focused regression tests cover rotation and migration, but the
  contact, securityreport, and client packages pass the Docker test wrapper on
  2026-12-02. Added regressions cover markup/link host policy, security-link
  exceptions, reported-route checks, token age/forgery, required fields,
  subject header injection, the per-IP threshold, and the honeypot review to
  silent-confirmation flow. The no-JavaScript privacy form now has a valid
  challenge/review/confirmation regression that verifies unavailable SMTP is
  reported as delivery failure while preserving the entered values; its
  focused E2E test passes on 2026-12-03. The full browser E2E suite passed on
  2026-12-19, including descriptor-driven security-contact fields, the
  synthesized offline fallback, contact delivery failure, and the PART 16
  browser review matrix. Security-page rendering now permits only the signed
  16-hex `/server/contact?security_id=...` route through the server-page link
  sanitizer. The offline-worker E2E waits for worker acknowledgment of the
  browser's offline state before checking its synthesized page. The remaining
  SMTP, PGP, keyserver, authorization, and
  rotation failure cases below still need full acceptance verification. A cross-process
  lock now serializes final report submissions with PGP key mutations, and a
  running server reloads the active
  public key after acquiring that lock. The researcher status route now has a
  regression for the emailed one-use token, rendered triage state, private
  content exclusion, and no-store/no-referrer headers; the store tests also
  cover token expiry 30 days after closure. Reports now store the canonical
  researcher locale, and acknowledgement/status embedded templates use the
  stored or submitted locale; status notices send only the tracking ID and
  status after a status transition. CVE assignment notices include the
  tracking ID, status, and assigned CVE identifier once per change.
  `security update --cve` validates and persists assignments, preserves them
  across status changes, records only the specified audit fields, and renders
  localized researcher email and webhook notices. Focused Docker tests pass
  for storage, CLI parsing and notice content, server handler, and email
  templates. HTTPS-submitted researcher keys
  are now normalized and stored encrypted with the contact record, allowing
  later CLI status notices to encrypt the subject and body to the researcher's
  key; a focused encryption regression was added. Overrides remain literal
  and hot-reloaded. Remaining: verify PGP behavior, keyserver retry/restart
  recovery, token-authorized CLI command output, and rotation failure recovery
  across the full documented failure matrix. Root-authorized security CLI
  regressions now verify six safe list columns, body-free show output,
  ciphertext-only mode-0600 export with an ID-only audit entry, and rejection
  before database opening. The
  shared SMTP sender now builds RFC 5322 multipart/alternative messages with
  encoded headers and scoped private-relay certificate handling. The
  `server.notifications.email` SMTP, sender, reply-to, and event settings
  now load from config, validate malformed port/TLS values to defaults, honor
  `SMTP_*` overrides, and hot-reload through the SMTP client and notifier. The
  notifier now passes the active `reply_to` value into RFC 5322 message
  construction for every recipient; regression coverage checks updates between
  sends. Sender
  defaults use the runtime FQDN resolver; unresolved FQDNs stay empty and
  disable email with a warning. Existing backup, SSL-expiry, SSL-renewal, and
  scheduler-failure notifications now consult the configured per-event switch
  and resolve the current admin recipient on dispatch; a focused notifier
  regression covers disabled and hot-reloaded event switches. The 19-template
  embedded inventory now lives under `src/server/template/email/`, validates
  the `{variable}` format, falls back from invalid overrides to embedded
  defaults, and reloads valid overrides on each send. Existing backup, SSL,
  scheduler, startup, and shutdown notifications use it, with the latter two
  honoring their event switches and resolving recipients at dispatch time.
  Shutdown mail is sent after graceful HTTP draining and is suppressed for
  serve errors. `--maintenance email test --dry-run` now validates and previews
  the full inventory, reports every invalid override, and exits `65`; the real
  test-send command checks SMTP, supports `--to`, uses the configured Reply-To
  fallback, and audits successful delivery. CLI and admin docs describe both
  modes. All 19 embedded email defaults now use server-resolved translation
  keys in all six interface languages; the dispatcher, test-send path, and
  preview localize embedded defaults while valid operator-authored overrides
  remain verbatim. Cross-locale template rendering and override-preservation
  regressions pass. Notification defaults now include resolved app/FQDN/URL
  identity; security alerts carry event, source IP, and detail fields, and SSL
  renewal failures carry certificate expiry and the next daily retry; scheduler
  failures include their next scheduled run. Researcher
  status URLs remain the final link in acknowledgements. Configuration docs
  describe these defaults. Role-based contact/security webhook delivery now has
  signed Telegram, Discord, Slack, and generic adapters; UUIDv7 delivery IDs;
  atomic mode-0600 signing-secret generation;
  per-transport role fallbacks; summary-only contact, security receipt, and
  security status events; and a leased SQLite outbox with restart recovery,
  bounded batches, six scheduled retries, and rate-limited failure logs. Admin
  notifications queue summaries independently of SMTP and email event
  switches. Security report notices are stored atomically with the encrypted
  report, while confirmed non-security forms queue only short summaries after
  antispam review and successful email delivery. The full test gate now covers adapter formats, exact-body
  signatures, secret storage, role resolution, encrypted report storage,
  outbox leases/retries, webhook-only security reports, email-plus-summary
  contact delivery, payload redaction, and failure/restart delivery through a
  newly constructed worker.
  A deterministic regression now fails a webhook attempt, closes and reopens
  SQLite, then proves a newly constructed worker delivers the due retry with
  the stable delivery ID. A server-level integration regression also exercises
  delivery failure, database restart, and successful retry through the
  scheduled `webhook_delivery` task. Remaining: complete provider acceptance
  and production event-source coverage.
  Database and disk-space notification producers now run as configurable
  scheduler checks: read/write database probes use separate two-second
  deadlines, threshold and repeat notices are deduplicated, recovery resets
  state, and disk volumes are deduplicated with the required recovery margin.
  Defaults, validation, hot reload, localized embedded messages, and focused
  monitor/config/server tests are in place; the configuration guide describes
  the thresholds and schedules. Update availability, installation, staging,
  and failure notifications are connected to the server updater. Security
  alert emails now dispatch for IP-block and explicit security-alert events;
  rate-limit events remain log-only as required by AI.md, with a regression
  covering both paths. SMTP auto mode now has a local protocol-level success
  test proving it speaks plaintext EHLO, upgrades with STARTTLS, then submits
  the message; a companion test proves authentication is never sent without
  that upgrade. Schema migration recovery now has configurable retry pacing
  and caps, health attempt state, exhaustion audit events, and an operator
  notice. Database connection, critical write, and required filesystem failure
  detection/recovery are implemented with focused coverage; filesystem recovery
  also passes live HTTP E2E, and remote database disconnect/recovery passes its
  sqld integration. Live SQLite write-failure recovery, disk-pressure cleanup,
  and one-time exhaustion notification now have focused acceptance coverage.
  The complete provider delivery acceptance matrix remains open.
  Relevant files:
  `src/server/handler/contact*.go`, `src/server/securityreport/`,
  `src/config/`, `src/smtp/`.
- [ ] Implement the PART 11 audit-log contract. The current SQLite `audit_log`
  table remains a queryable mirror. The authoritative JSONL writer now appends
  ULID entries with a SHA-256 chain, verifies current-file and anchor integrity,
  rotates with a filename-stem `.anchor`, and supports count/age retention and
  compression. `log.audit` enabled, time/size policy, keep, and
  compress settings are wired; startup cleanup skips the active audit file.
  Rotation uses UTC calendar boundaries and count retention filters archive
  names so it cannot delete the lock file. Security log formatting now supports
  fail2ban, syslog, CEF, JSON, and text. CSRF failures, rate-limit hits, invalid
  security IDs, received reports, and CLI report/PGP operations now reach the
  configured security log while retaining their audit events. Browser CSP, NEL,
  and Reporting API intake now has shared HMAC-keyed sliding limits, sanitized
  event logging, reporting headers, version-aware OpenAPI contracts, and API,
  configuration, and security documentation. HSTS, NEL, CSP and cross-origin
  header settings now load from `web.yml`; development CSP defaults to
  report-only, report URLs resolve through trusted proxy metadata, and consent
  withdrawal/token revocation honor `Clear-Site-Data` settings. `server.csrf`
  now supports enabled state, `auto|true|false` Secure-cookie posture, frontend
  glob exemptions, Bearer/WebSocket bypasses, and hot reload. Sec-Fetch
  validation honors exemptions, checks iframe destinations against the
  configured frame-ancestor policy, and rejects `?0` on sensitive token
  actions. Config and middleware tests cover these contracts. Token create,
  rotate, update, and revoke events now accept request audit metadata at the
  store boundary; web/API/MCP source, actor identity, and client IP are carried
  through those handlers, and a regression checks anonymous API issuance.
  Audit category switches and the disabled-by-default token-usage switch now
  load from configuration, apply at the shared store boundary (including
  direct handler writes), and hot-reload. Disabling audit logging now suppresses
  both JSONL and SQLite mirror writes; re-enabling through configuration reload
  initializes the authoritative writer if needed. Focused configuration/store tests
  cover the defaults and filtering behavior. Audit detail fields whose names
  indicate secrets, passwords, credentials, tokens, keys, SMTP values, DSNs,
  connection strings, email addresses, or financial data are now redacted
  recursively at the store boundary and in
  direct JSONL writes; malformed or non-object details are replaced with a safe
  marker. Configuration changed-key names and the permitted short token-prefix
  hash remain available. Regression coverage checks the authoritative JSONL
  entry, SQLite mirror, sensitive-field redaction, and malformed details.
  Root-mode audit directory/file group ownership and `2750`/`0640` permissions
  use AI.md's narrow early-config peek and pass focused tests. A producer audit
  verified request-driven source, actor, and client-IP metadata across token,
  contact/security, consent, and middleware events; autonomous scheduler,
  configuration, startup/shutdown, and security-report failures use system
  identity without client IP. Tor circuit IDs remain in `actor.ip` while
  sensitive details stay sanitized. System actors now omit actor IP in the
  authoritative entry, and token/consent handler audit write failures emit
  sanitized warnings when audit writes fail, including generated-secret,
  SSL-vault, and security-report events. The writer now compares the active
  tail with the digest accepted at open/last append; a changed tail now records
  one critical `security.audit_chain_broken` event and appends subsequent events.
  Regression coverage checks runtime tampering and the startup alert path.
  Database-degraded write requests now carry the required maintenance reason,
  `Retry-After` and `X-Maintenance-*` headers; GraphQL and MCP preserve their
  protocol error shapes. Focused middleware tests cover the API, GraphQL, MCP,
  read-only health access, and recovery behavior. The schema-migration
  maintenance path emits one system `server.maintenance_entered` and one
  `server.maintenance_exited` event per observed transition; tests verify the
  system identity, omitted client IP, and recovery duration. Maintenance state
  is observed on requests. Schema-migration recovery now uses configured retry
  pacing and caps, exposes real attempt timestamps/counts in health, and emits
  the required one-time exhaustion audit event plus database-error notice.
  `maintenance.notify.on_enter` controls the database maintenance notice;
  recovery retry interval and cap now apply on configuration reload without
  resetting attempt history. Same-process maintenance exit and successful
  startup after an unclosed maintenance entry now honor
  `maintenance.notify.on_exit`, audit the recovery cause, and send its localized
  name. Focused Docker tests cover the persisted transition query, notification,
  and audit event. SQLite storage-level write failures (`FULL`, `IOERR`,
  `READONLY`, `CANTOPEN`, `PERM`, `CORRUPT`, or `NOTADB`) now enter maintenance
  with reason `database_write`; constraint and other application errors do not.
  Configured retry pacing re-runs idempotent schema checks and a write probe,
  then clears maintenance after recovery. Store tests cover automatic recovery
  and verify a constraint error does not trigger maintenance; middleware tests
  cover the reason and protocol response. Required filesystem read/write
  failures now enter maintenance with `filesystem_read` or `filesystem_write`;
  retries probe `server.yml`, `server.d/*`, and writes in configured config, data,
  database, log, backup, SSL, and security directories. Health reports filesystem
  failures under the disk check, and middleware rejects writes with 503. Focused
  tests cover filesystem detection, exhaustion, recovery, health, and the
  protocol response. API documentation lists these reasons. The focused Docker
  E2E test now replaces the isolated data path with a file, observes the
  `filesystem_write` maintenance health response and active retry state, restores
  the directory, and verifies automatic recovery over HTTP. The remote sqld
  integration covers database connection loss and recovery. A live SQLite
  write-failure regression verifies HTTP maintenance entry, health visibility,
  automatic recovery, and audit transitions. Disk-pressure regressions verify
  threshold/cooldown behavior and log, EPUB-temp, and backup retention. An SMTP
  capture regression verifies the exhaustion notice is delivered once and
  explicitly requests operator action. Remaining maintenance acceptance is the
  complete provider delivery matrix.
  Disk-pressure cleanup now uses configurable threshold and log retention,
  removes managed expired log archives, EPUB export temp directories older than
  24 hours, and backups beyond their configured retention, then reports bytes
  freed. Daily and hourly backup preflight also uses the configured disk
  threshold instead of a hardcoded 90%; CLI and server manager construction
  share the setting, hot reload updates it atomically, and invalid values fall
  back to the documented 90%.
  EPUB temp output now uses the project-scoped OS temp path. When a
  configured write path fails, the server checks an isolated temporary
  alternate location and exposes that result in operator guidance without
  redirecting authoritative data writes. Retry exhaustion is audited and
  notified once; exhausted write responses omit `Retry-After` and report
  `self_healing: false`.
  Startup update notices now emit AI.md's `server.updated` event (the prior
  `update.installed` name was not in the required event table); an integration
  test verifies the authoritative log entry, system identity, versions, notice
  consumption, and operator notification.
  AI.md's SSL-expiry and Tor-address-regeneration events now have production
  emitters with sanitized details and event tests. Additional event-specific
  regressions now cover self-healing exhaustion audit and notification, backup disk-space skipping
  and archive-verification failure, and scheduler-task disable. Remote database
  degradation, journal conflicts, and recovery now emit the canonical `db.*`
  event names from AI.md; focused store/server tests verify all three. The focused
  Docker server, Tor, backup, and CLI package tests pass. The full prescribed
  `make test` gate also passes, including vet, staticcheck, govulncheck,
  license/script checks, all packages at 64.8% total coverage, and Docker
  binary/API/browser/CLI plus Tor, I2P, and remote libSQL checks. Remaining:
  apply IDEA-driven policy tightening and complete the audit-event integration
  matrix.
  The scheduler suppresses its generic failure event for daily and hourly
  backup tasks, whose backup manager already records `backup.failed`; tests
  cover both task names.
  Daily `security_cleanup` now trims the `audit_log` query mirror using the
  effective `log.audit.keep` policy after compliance minima: `none` and count
  retention use 90 days, age retention uses its configured age, and `forever`
  retains all rows. The store cleanup and policy mapping have regression tests.
  Audit access remains local-file-only as AI.md specifies. The configured
  `log.audit.file` defaults to `audit.log`, rejects path separators
  and traversal names, and is used by runtime and CLI audit writers. The JSONL
  writer now derives its integrity-anchor filename from the configured audit
  filename; its rotation/reopen regression passes in the full Docker
  `make test` gate, and the post-change golangci-lint run reports zero issues.
  The pre-drop settings peek and Linux/BSD startup permission setup now honor
  the configured audit filename; unsafe early filenames fall back to
  `audit.log`. Focused tests cover configured-name permissions and unsafe-name
  fallback. End-to-end maintenance transitions pass for filesystem failure and
  remote database disconnect/recovery. A new HTTP integration regression
  triggers an actual SQLite `SQLITE_READONLY` write through the store, verifies
  the `database_write` 503 response and health read path, waits for automatic
  recovery, then confirms the write path and both authoritative audit events.
  Disk-pressure cleanup now has regressions for threshold/cooldown and for
  configured log, temporary EPUB, and backup retention; expired files are
  removed while active files are preserved. Exhaustion-notification delivery
  is covered by the one-time SMTP capture acceptance above. Remaining audit
  work is IDEA-driven policy tightening and the full audit-event integration
  matrix. Optional remote Loki and RFC 5424 syslog delivery now use independent
  bounded asynchronous queues, secret redaction, retries, drop counters, and
  per-sink debug forwarding. The Loki metrics endpoint is status-only, and
  syslog TLS material is backed up and restored at its configured path.
  Focused tests cover config, logging, backup, metrics, and server integration;
  the full test gate passed after the implementation.
  Relevant files:
  `src/server/store/`,
  `src/server/requestinfo/`, `src/server/handler/`, `src/cli/`, and
  `src/config/`.
- [ ] Complete catalog provenance and coverage from the IDEA.md source
  inventory. `scripts/build_catalog.sh` already omits the top-level `_shared`
  tree. The loader now fails closed per page: records without a complete
  source notice, publisher, pinned origin/version/revision, supported SPDX or
  canonical license terms, license basis/reference, retrieval date, and
  modification description are excluded from a rebuilt database. Separate GPL, LGPL, and
  GFDL works remain under their own terms when exact redistribution permission
  and notices are established. The schema and public page/client model carry
  those provenance fields; `/server/about` reports notice keys actually
  referenced by catalog rows and displays pinned source, full license text,
  license basis, retrieval date, and modifications. Per-page views retain a
  raw-source link for original copyright and author notices. Pre-rendered
  terminal text is retained byte-for-byte as source while display, Markdown,
  and search content normalizes roff-style backspace overstrikes. The active
  database was rebuilt from eligible records only: 1,495 Linux man-pages rows,
  108 GNU coreutils rows, 73 systemd rows, 3,138 FreeBSD rows, two DragonFly
  rows, 661 OpenBSD rows, and 1,478 NetBSD
  rows, all with complete provenance and bundled license text. The
  former 18,414-row database had no source metadata and is preserved outside
  the repository as an unverified working artifact; it is not distributable.
  Old pre-gate GNU/util-linux generated files remain in the corpus for safe
  curation; rows carrying `NOASSERTION` must not enter the new database. A
  `scripts/loader --verify-only` now rejects rows without complete provenance,
  preserved source, or bundled license text; passing that check is not evidence
  of full source-family coverage or freshness. On 2026-12-02, the committed
  6,955-row database passed `catalog-loader --verify-only` using a writable
  project-scoped temporary copy.
  Legacy BSD download entry points now route to the pinned, page-level
  provenance importer; the old FreeBSD binary-archive manifest row is removed.
  Legacy Debian, Ubuntu, Alpine, and macOS download paths fail closed until
  their source-package snapshots and page-level licensing are implemented.
  The legacy loader `--download` mode also fails closed: it previously fetched
  rendered HTML from man7.org and stored it as trusted catalog HTML when raw
  source lookup failed. That path bypassed the pinned-source provenance gate
  and could create stored XSS. A regression confirms the command returns
  pinned-source guidance without inserting mirror content; supported catalog
  updates use `scripts/build_catalog.sh`. MSSQL catalog imports now size each
  multi-row INSERT against a 2,000-parameter cap, below SQL Server's 2,100
  parameter ceiling; SQLite retains its existing batch size.

  Current source decisions and blockers:
  * GNU coreutils 9.12 is pinned to the latest signed stable release; the
    official `.tar.xz` archive checksum matches its detached GPG signature.
    Each of the 108 help2man pages carries an explicit GPLv3-or-later statement.
    The importer records that page-level license basis, preserves upstream
    sources and attribution metadata, and includes all 108 verified rows in the
    embedded database. The previous 9.11 pages without exact license evidence
    remain under `_sources/gnu_coreutils/unverified/` and excluded.
    References:
    [coreutils 9.12 release](https://github.com/coreutils/coreutils/releases/tag/v9.12),
    [Coreutils manual](https://www.gnu.org/software/coreutils/manual/coreutils.html)
    and [GNU man-page licensing guidance](https://www.gnu.org/prep/standards/standards.html).
  * util-linux 2.42.4 is pinned and its `README.licensing` default covers code,
    not manuals. The primary import examined 167 native manual candidates and
    found no page with a supported exact SPDX license, so it failed closed and
    imported none. The current raw corpus contains 161 source/metadata pairs;
    reconcile the six candidates not represented there before closing this
    family. The importer requires each `.so`-included component to
    carry the same established license as its parent and rejects unresolved,
    mixed-license, or out-of-archive includes. See the
    [pinned licensing policy](https://github.com/util-linux/util-linux/blob/v2.42.4/README.licensing).
  * systemd 262.2 is pinned to an immutable release commit and verified as the
    latest stable upstream release. The pinned Meson man target generated 1,177
    candidates; the importer retained 73 LGPL-2.1-or-later pages with exact
    source XML and provenance, excluded 1,103 pages with unrepresented MIT-0
    example or included components, and excluded one synthetic index without
    an original source file. The imported pages are in the rebuilt,
    integrity-checked database, and their license text is embedded and shown
    with source attribution. The family remains partial until the excluded
    component terms can be represented accurately. See the
    [pinned systemd license policy](https://github.com/systemd/systemd/blob/63511d7283d7d0e2a2fc28075481afaf1a7be8f5/LICENSES/README.md).
  * DragonFly BSD 6.4.2 is pinned to its release commit. The primary importer
    preserved source notices and imported two pages with exact per-file SPDX
    licenses; repository COPYRIGHT does not prove a blanket manual license,
    so unmarked manuals remain excluded.
    See [pinned DragonFly copyright terms](https://github.com/DragonFlyBSD/DragonFlyBSD/blob/54d7118100cb99b741fe92cfd8d542c623b6f8d0/COPYRIGHT).
  * Linux man-pages 6.20 is pinned; the checksum-verified primary import
    examined the release archive and imported 1,496 licensed source pages.
    A provenance-gated rebuild produced 1,495 unique Linux rows after one
    same-platform duplicate-path collision. The importer excluded 1,638 pages
    without established terms and 18 with unsupported or compound identifiers.
    The importer and notice list now recognize
    `Linux-man-pages-copyleft`, `Linux-man-pages-copyleft-var`, and
    `Linux-man-pages-copyleft-2-para`; `Linux-man-pages-1-para` remains excluded.
    Its license permits modified copies only when the page header is preserved
    verbatim and nontrivial modifications add the author and date to that
    header. The importer preserves raw roff, and the server-rendered page plus
    plain-text, Markdown, HTML, PDF, EPUB, and MOBI outputs now retain the
    leading notice verbatim. Regression tests verify exact header extraction
    and the translated French HTML export label; focused live-server E2E
    verifies the rendered `intro(1)` copyright and SPDX header. The focused
    parser, export, template, handler, i18n, and E2E Docker suites pass on
    2026-12-03. Nontrivial source
    modifications remain excluded
    unless their required author and date are recorded in the header.
    Upstream license files and notices are preserved under
    `src/data/man/_sources/linux_manpages/`; exact applicable license texts
    are embedded in the server binary and displayed on `/server/about`.
    Processed pages retain their individual upstream raw source and link to it
    beside the rendered content. man7.org is only a mirror and is not an
    independent source of redistribution permission.
  * FreeBSD 15.1 source is pinned to immutable releng commit
    `bb03631fe3b7a8bfa8071e8063f554528d4e4618`. The importer resolves exact
    SPDX tags and canonical BSD-2-Clause/BSD-3-Clause notice clauses from
    native source pages, rejects unmarked and noncanonical pages, and retains
    upstream notice files and each page's original roff source. The official
    policy makes individual file terms govern; it does not authorize unrelated
    third-party content or POSIX/IEEE excerpts. The pinned import examined
    eligible source pages, and the verified database contains 3,138 unique
    FreeBSD rows after preserving existing same-name corpus entries. It
    excluded 2,948 pages without established terms and 115 with unsupported or
    compound identifiers. The 3,155 imported source files include path
    collisions with existing rows. OpenBSD 8.0's signed SHA256 manifest and
    archive checksum were verified. Its importer retained 661 eligible pages
    (350 BSD-2-Clause and 311 BSD-3-Clause), each with raw roff source,
    metadata, and preserved in-source notices. It excluded 2,206 pages without
    established terms and 44 pages whose included roff components did not
    establish compatible terms. The per-page import is partial; project-wide
    redistribution summaries do not establish blanket terms for every manual.
    NetBSD 11.1's official SHA512 manifest and archive digest were verified.
    The importer retained 1,777 eligible pages at their original archive paths
    with metadata and license-bearing source notices. The database contains
    1,478 unique NetBSD rows after 299 page-name/section collisions (2 0BSD,
    1,014 BSD-2-Clause, and 462 BSD-3-Clause). It excluded 997 pages without
    established terms and 1 with unsupported terms; no included-component
    license mismatches were found. NetBSD source coverage remains partial.
  * Apple OSS packages use immutable commits, but their repositories lack a
    family-wide SPDX license; per-file terms and notices are unresolved, and
    package commits do not identify one macOS point release. `developer_cmds` now has its latest upstream tag pinned, but per-file
    license and notice review remains unresolved, so it stays excluded.
  * Ubuntu 26.10, Debian 13.8, and Alpine 3.25.0 are the latest stable
    release inputs confirmed by their upstream release pages. Their package
    sets still require immutable snapshots, exact package versions,
    source-package copyright metadata, and per-file license evaluation. The
    Alpine 3.25-stable aports tree is pinned to commit
    `e15def72c31f60e6e3c9baa649c3ecb41b20e182`, with verified archive digest
    `8e6dd990219955607cb278f9c7f1df83bc386b804d0c7a754e539081da772540` in the
    source manifest. The Incus and VM OpenRC defaults plus README and
    development instructions now use Alpine 3.25. Void remains rolling; its
    current package-template tree
    is pinned to commit `8f4fa614461590f066db7482a5e3fc2bc111e449`, with the
    archive digest recorded, but package revisions and license evaluation are
    still unresolved. These snapshots do not yet have source-package importers.
    The live manfetch helper now targets the current stable FreeBSD 15.1,
    OpenBSD 8.0, and NetBSD 11.1 release selectors; regression tests cover
    each listing and page URL. NetBSD listing parsing now matches the stable
    release link and has a fixture regression. Upstream release pages
    reconfirmed those versions on 2026-12-03. The helper's online-page scraping
    remains outside the licensed embedded-catalog import path.
    Upstream evidence: [Ubuntu releases](https://wiki.ubuntu.com/Releases),
    [Debian releases](https://www.debian.org/releases/),
    [Alpine releases](https://www.alpinelinux.org/releases/),
    [FreeBSD releases](https://www.freebsd.org/releases/),
    [OpenBSD 8.0](https://www.openbsd.org/80.html),
    [NetBSD formal releases](https://www.netbsd.org/releases/formal.html),
    [pinned Alpine package sources](https://gitlab.alpinelinux.org/alpine/aports/-/commit/e15def72c31f60e6e3c9baa649c3ecb41b20e182),
    [pinned Void package sources](https://github.com/void-linux/void-packages/commit/8f4fa614461590f066db7482a5e3fc2bc111e449).
  * Die.net and Mankier are aggregating mirrors with mixed origins and no
    standalone redistribution grant; do not scrape them. POSIX/IEEE material
    has unresolved redistribution permission and remains excluded.

  No source family has yet been verified as end-to-end complete with eligible
  page counts, preserved notices, and active database rows. The active
  verified database has 6,955 rows across Linux man-pages, GNU coreutils,
  systemd, FreeBSD, DragonFly, OpenBSD, and NetBSD.
  Latest stable release
  evidence, immutable refs/checksums, licensing scope,
  and implementation status must remain in `scripts/catalog-sources.tsv`.
  Finish source-specific eligible imports, preserve exact upstream notices,
  keep `LICENSE.md` and runtime attribution synchronized, rebuild the DB from
  only eligible records, and account for every IDEA.md source family with
  eligible imports or a documented exclusion reason; unresolved redistribution
  rights never permit importing a source.
  Relevant files: `src/server/data/manpages.db`, `src/data/man/`,
  `scripts/loader/`, `scripts/download_*.sh`, `scripts/catalog-sources.tsv`,
  `scripts/build_catalog.sh`, `LICENSE.md`, and `/server/about`.
- [ ] Complete guest preferences and the owner-token surface. Theme and
  language cookies, consent controls, reset, and stateless sync flows now
  exist with no-JavaScript forms. Owner-token storage, primary issue/restore,
  masked listing, linked-token CRUD, rotation, expiry, revocation, and API
  mirrors are implemented. One-page reveals now use the PART 17 signed
  `cookie_signing_key` cookie, atomically consumed nonce, and one-minute expiry;
  the nonce table is cleaned by `token_cleanup`. A daily 90-day key rotation
  stores a seven-day verifier grace key and emits the PART 11 event. Focused
  Docker tests cover signature validation, replay rejection, grace verification,
  nonce expiry, rotation, and its audit entry. Continue
  checking the full AI.md UI/API contract, audit details,
  CSRF, consent banner and `/server/consent` behavior, and preference
  consent/data validation before
  closing this item. Strict token actions now use configurable
  `server.rate_limit.strict` limits (10 requests per 900 seconds by default),
  bucket valid credentials by owner and otherwise use the resolved client
  address, and count invalid attempts. API throttles return the documented
  `RATE_LIMITED` JSON envelope with `Retry-After`. Focused tests cover the
  strict route matrix, owner bucketing, API error output, and config defaults
  and validation. Linked-token `read`/`read-write` scopes are persisted and
  returned by the API, primary scopes are `global`, and legacy rows are
  migrated. Scope cannot be changed after creation, and read-only credentials
  cannot list or call write tools over MCP. The migration, handler, and MCP
  regressions pass; scope labels are translated in all six locales. The latest
  full `make test` gate passes its coverage threshold and includes staticcheck,
  `go vet`, govulncheck, license/script checks, Docker browser/API/binary,
  Tor/I2P, and remote libSQL validation; golangci-lint reports zero issues.
  When `server.privacy.data.sold` is true, privacy and preferences pages now
  expose the CCPA opt-out control; `/server/ccpa` shares the same CSRF-protected
  cookie path, and the privacy API returns structured policy and opt-out data.
  Focused handler tests and the no-JavaScript CCPA POST pass. The consent
  banner now renders from configuration on server pages until a valid cookie
  exists, skips `/server/preferences`, uses localized fallback strings, and
  submits accept/decline to the CSRF-protected `/server/consent` endpoint.
  Invalid cookies are treated as absent; category-off settings constrain both
  banner choices and preference controls; consent writes policy-version audit
  events with a masked client address. Tests cover the banner, cookie parsing,
  accepted state, route redirect, category defaults and preference saving.
  JavaScript may fetch the same form POST as progressive enhancement, while
  the server remains the only code that sets the consent cookie. The privacy
  page form and `/server/consent` now support `choice=save` with independent
  preference and analytics values, including withdrawal. The banner now opens
  a CSRF-protected granular dialog; URL-encoded progressive enhancement
  preserves CSRF validation, and the no-JavaScript link opens the privacy page's
  inline consent form. Focused browser tests verify both flows, including
  independent preference and analytics values and banner dismissal. Remaining:
  complete the full preference acceptance matrix.
  Keep preferences browser-local
  and preserve the no-login
  product model. Relevant files: `src/server/server.go`, `src/server/handler/`,
  `src/server/store/`, `src/server/ownertoken/`, `src/server/template/`,
  `src/server/static/`.
- [ ] Complete AI.md's remote libSQL/Turso storage and cache contract
  (PART 2, PART 10, and PART 14), then finish its integration with PART 21.
  Runtime storage now opens remote libSQL with configured pools, maps
  application tables/indexes into the shared `srv_` namespace, and supports
  remote application-secret export and restore callbacks. The optional private
  SQLite cache now synchronizes rows and deletions atomically, respects table
  freshness, rebuilds the local man-page FTS index, persists dirty generations,
  supports offline startup, and defers secret initialization until recovery.
  Focused tests cover synchronization, age and sensitivity gates, offline startup,
  recovery callbacks, and concurrent invalidation. `DB.Read` now stays on the
  remote connection while offline because callback SQL cannot be safely checked
  against cache exclusions; its regression test prevents unsafe fallback.
  Configuration docs cover cache defaults, modes, freshness, and this query
  policy. A Docker integration test now starts upstream sqld, verifies catalog
  startup and paged cache synchronization, serves a man page while sqld is
  stopped, and verifies health after recovery. Remote timestamp scans now accept
  both SQLite `time.Time` values and libSQL text/integer values. The offline
  test waits for both the table watermark and the global dirty marker to clear
  before taking sqld offline. Successful remote writes now synchronously
  refresh the cache before returning; a cache-sync failure does not change the
  remote success response and leaves a durable dirty marker that prevents
  stale reads until the next sync. A regression verifies the cached row is
  current before `DB.Write` returns; a forced local schema mismatch confirms
  the remote write still succeeds and the dirty marker blocks stale reads when
  cache refresh fails. The failure path now makes a best-effort local cache
  cleanup and the regression verifies stale rows are removed. If a full cache
  reconciliation already holds the sync lock, a successful remote write no
  longer waits for a second full-catalog pass or clears rows being rebuilt; it
  leaves the cache dirty and queues the follow-up reconciliation. A regression
  verifies the write returns promptly while a sync is active and that the next
  pass refreshes the row. The full Docker test gate passes this case at 63.5%
  coverage. The remote cache monitor probes through an isolated connection
  while a full sync query is active, avoiding libSQL stream collisions while
  still detecting outages promptly. It honors caller deadlines while waiting
  for the cache sync lock. The full Docker `make test` gate passes, including
  the direct sqld recovery, journal replay, and health integration; focused
  store tests pass as well.
  The journal now records `base_row` and `new_row`, compares complete rows for
  tables without `updated_at`, and detects an already-committed replay before
  removing its journal entry; a regression simulates a crash between those two
  operations. Remote row scans now convert byte slices to text for non-BLOB
  columns before comparing them with journal snapshots, so MySQL text values
  do not become false replay conflicts; a mixed TEXT/BLOB regression covers
  the distinction. Rate limiting switches to its in-memory counters while the remote
  database is offline, so uncached per-request counters do not block cached
  public reads. The Docker sqld integration now verifies a cached man-page
  read returns 200, token listing, reveal, and creation return 503, health
  enters maintenance, and health plus catalog reads recover after sqld returns.
  SQLite archive seeding now stages the backup privately, checks that every
  remote `srv_` and `usr_` table is empty, creates missing schema and indexes,
  and copies rows in foreign-key order; tests cover the shared namespace and
  parent-first insertion. Empty-database and existing-secret discovery now use
  each SQL driver's metadata catalog, and destination table/column quoting
  follows its SQL dialect. Live service tests verify missing-table key
  inspection returns empty without initializing application tables on
  PostgreSQL, MySQL/MariaDB, and MSSQL, then seed SQLite archives and
  application secrets into those empty databases and verify application reads
  through the initialized remote store and its mirror. Broader PART 21 restore
  acceptance remains open. Remote key
  material is compared with live `app_secrets` before file
  extraction; mismatches are logged as `restore.key_material_kept` and archived
  `pgp.*` files are skipped. The real sqld integration test now also verifies
  cache sync and database recovery. Recovery initialization temporarily routes
  observer writes to the recovered primary after journal replay and full sync;
  a regression verifies that write reaches the primary before degraded state
  clears. Loki HTTP URL validation rejects public IPs, mixed public/private DNS
  answers, empty answers, and lookup failures while allowing loopback/private
  destinations.
  Latest AI.md alignment moves libSQL auth tokens out of legacy URL queries,
  supplies them through connector options, rejects URL token/TLS parameters,
  limits plain HTTP to private addresses, and prevents invalid database URLs
  from silently falling back to SQLite. Failed remote initialization now marks
  server health as `database_connection` maintenance and yields HTTP 503 on the
  health endpoint. The updated configuration, store, handler, and static CSS
  focused Docker tests pass. Database URL changes now remain restart-required
  during maintenance as PART 5 and PART 14 specify; a regression proves the
  corrected URL is used when a new config manager loads after restart. Startup
  recovery now honors the configured `maintenance.self_healing.retry_interval`,
  tracks no-database recovery attempts, stops at `max_attempts`, and reports
  exhausted state through health, audit, and notification paths. A regression
  covers exhaustion, health output, and the operator-restart requirement.
  A hot-reload regression also proves that lowering `max_attempts` at the
  current attempt count exhausts recovery before another connection attempt.
  Verify connector behavior with the full remote libSQL integration matrix
  before closing this item.
  Relevant files: `src/server/store/`, `src/server/server.go`,
  `src/server/handler/`, `src/server/securityreport/`, `src/ssl/`, and
  `src/backup/`.

- [ ] Complete AI.md PART 21 Backup & Restore. The backup manager now writes
  verified archives through temporary files, calculates the canonical
  `sha256` from sorted file-hash/path lines, snapshots SQLite databases and
  runs `PRAGMA integrity_check`, supports daily and hourly cumulative
  incrementals, applies exclusive retention categories and size pruning,
  caches/probes the backup directory, and enforces configured restore limits
  before modifying live files. Encrypted restore now rejects Argon2id archive
  parameters above AI.md's 65,536 KiB, 3-iteration, and 4-lane ceilings before
  deriving a key, with boundary regression coverage. Backups include `server.d/`
  and `assets/`, store `secrets.yml` with the operator token and backup
  encryption password blanked, always collect referenced cache TLS files and
  external listener certificates, and support `--include-ssl` and
  `--include-data`; external certificate restore rewrites `server.ssl` paths
  and protects the key as `0600`. Local SQLite backups now export every
  `app_secrets` row to `app_secrets.json` and restore those rows after the
  database archive is extracted. Restore now refuses when the service manager
  reports an active service, logs a warning when the archive application version
  differs, and prints a detected service start command after success (or reports
  that no supported manager was detected). Admin documentation covers this
  stopped-service behavior. Restore authorization now follows the first-run,
  root, and service-account contract: only the service account can use an
  operator token, a random user cannot authorize restore with a valid token,
  and the token is checked once before typed confirmation. Restore rejects
  non-regular tar entries, duplicate manifests, unsupported archive roots, and
  invalid deletion paths before extracting any files; regressions now cover
  duplicate manifests and verify an invalid deletion path cannot change live
  configuration. It also validates `app_secrets.json` structure and
  timestamps during archive preflight; a regression confirms malformed secret
  data cannot modify live configuration. Root restores now reapply runtime
  service-account ownership and required permissions after restoring files and
  reconciling the operator token. Local restore roots now remain recoverable
  until remote operations finish: the filesystem swap occurs before remote
  writes, remote failures roll the local roots back, and a regression verifies
  restored files are visible before remote seeding and unchanged after a seed
  failure. Remote SQLite data and archived `app_secrets` rows now seed in one
  remote transaction; existing remote secret rows remain authoritative. A
  remote restore without a SQLite archive still applies secrets in its own
  transaction only when the live table is empty. Encrypted CLI restores now
  require the separate new scheduled-backup password from
  `CASMAN_BACKUP_PASSWORD_NEW` or secure matching prompts, encrypt it into
  restored `secrets.yml` as `enc:v1:`, and abort before applying staged files if
  it is missing or invalid. External certificate and key files with the same
  basename now restore to distinct paths, and config rewrites wait until all
  archive files have been extracted. Remote archives now record normalized
  `source_driver` metadata, exclude the remote SQLite mirror and sidecars, and
  seed an empty remote database only from SQLite-source archives; regression
  tests cover source inference and file exclusion. Live PostgreSQL,
  MySQL/MariaDB, and MSSQL integrations now verify security-report schema
  creation, remote application-secret export, and non-overwriting restore
  without a SQLite archive. `make test` runs this backup round-trip matrix
  after the store service integration in its single Go toolchain container.
  Dialect-aware SQLite archive seeding
  and the rest of PART 21 restore acceptance remain open. Remaining: complete restore acceptance
  against the full PART 21 contract and resolve any gaps found. Remote
  key-mismatch handling compares the archived installation secret and PGP
  fingerprint with live remote rows, emits one `restore.key_material_kept`
  warning, and skips archived `pgp.*` files; unit tests cover comparison and
  file preservation. The CLI now
  implements `--maintenance backup test [file]`: no file checks the newest
  full plus existing daily/hourly incrementals and each incremental's full
  base; an explicit file checks only that archive. Encrypted tests use the
  documented environment variable or terminal prompt, and the verifier reads
  without restoring live data. Relevant AI.md sections: PART 21 “Backup Command,”
  “Backup Contents,” “Backup Format,” “Backup Retention,” “Backup Cleanup
  Logic,” “Incremental Backup Contract,” “Restore Authorization,” “Restore
  Verification,” and “Restore Behavior.” Relevant files: `src/backup/`,
  `src/cli/`, `src/server/`, `src/config/`.

## Medium (P2)

- [ ] Finish overlay-network compliance. Tor uses the PART 32 torrc and
  control-port process with a dedicated PROXY-protocol backend listener, and
  Docker runtime health checks cover its hidden service. I2P now has a SAM
  client, eepsite key persistence, tunnel/status lifecycle, and configuration;
  finish checking the documented container/VM/host defaults and runtime health.
  Server-owned GeoIP, scheduled update, public-IP, CAPTCHA, PGP keyserver,
  remote Loki, and operator-configured blocklist HTTP requests now use the
  shared Tor-aware client when `tor.use_network` is enabled; fixed-endpoint
  requests reject redirects, and blocklist Tor downloads leave DNS resolution
  to Tor. Caller-controlled destinations remain on their separate direct path.
  AI.md PART 31.1 loopback-only Tor control endpoints and the
  `--maintenance tor` CLI are implemented, including config validation,
  restart, key regeneration/import, and persisted vanity-key search/apply.
  CLI localization and reference documentation have been added; status reports
  control-protocol bootstrap percentage and circuit readiness. Focused Docker
  tests pass. `i2p.sam_address` now remains empty by default in both the server
  config and I2P manager, and validation accepts the unset value while still
  rejecting malformed configured addresses; regression coverage and the
  configuration example match AI.md. The surrounding I2P host-default,
  runtime-health, and complete verification review is still open.
  `tests/virt.sh` now implements Incus, libvirt, and VirtualBox backends,
  cloud-init SSH provisioning for non-Incus images, exact-name cleanup, and the
  complete shared guest service/overlay lifecycle from `tests/incus.sh`; the
  guest suite was extracted to `tests/incus_guest.sh` so both runners use the
  same checks. `make test INCUS_ONLY=1` passes both systemd and OpenRC after the
  extraction. `make test VIRT_ONLY=1` on 2026-12-03 confirms the launcher
  reports exit `69` when Incus cannot find `qemu-system-x86_64`; libvirt and
  VirtualBox are unavailable locally. Successful cold-boot VM acceptance on
  any supported backend remains unverified and requires a host with that
  backend and its required image inputs. The Incus runner falls back to the
  previous Alpine image and upgrades it through the official 3.25 repositories
  when the configured remote lacks the stable alias; the full wrapped
  `make test INCUS_ONLY=1` gate passes on 2026-12-19 under both systemd and
  OpenRC. OpenRC debug-route acceptance injects `DEBUG=true` before a direct
  `rc-service` restart so root CLI service refresh cannot overwrite the
  test-only setting.
  Docker and Incus now test every operator route with missing, wrong, owner,
  linked, operator, and query-string credentials; both also run health, two
  read commands, and the expected unknown-page failure with a linked CLI token.
  The Incus suite passes under systemd and OpenRC. Relevant files: `src/tor/`,
  `src/i2p/`, `src/server/`, `src/config/`, `tests/docker.sh`, `tests/incus.sh`.
- [ ] Complete PART 30 i18n and accessibility across the server, CLI, API,
  GraphQL, email, and documentation. The shared embedded package, six required
  locale files, locale JSON endpoint, preference selector, and shared-layout
  translations now exist. Typed `server.i18n.default_language` and
  `available_languages` settings use the six embedded catalogues, normalize
  invalid entries, and keep English as the final fallback. Server language
  resolution now honors quality-weighted `Accept-Language`, regional tags,
  configured availability, and the configured default; the language selector
  and `/locales/{lang}.json` honor the configured set. OpenAPI and GraphQL
  documentation pages carry the resolved language through the shared page
  shell. The server binary now parses `--lang`, resolves its output-language
  precedence, and includes the option in shell completions; the client uses
  `LC_ALL` before `LANG` in automatic mode and unsupported languages fall back
  to English. Locale tests now check metadata, non-empty message values, regular
  placeholder parity, plural categories, and plural placeholder parity. The
  translator guide and configuration reference list the six embedded
  languages and distinguish interface catalogues from stored man-page
  translations. README, configuration, CLI, and translator documentation now
  list the same six supported interface languages.
  The translator guide now states AI.md's full-coverage and locale-key parity
  requirements instead of suggesting that a locale may be partially supported.
  Metrics authentication failures now use the request-language
  `errors.unauthorized` message in both handlers; Spanish response regressions
  pass in Docker. Plain-text homepage output now translates the description and
  labels and formats counts for the resolved locale; the Spanish response
  regression passes in Docker. The saved-bookmarks HTML export now uses the
  page language and translated title, heading, and contents label; its static
  asset regression passes in Docker. Atom, RSS, JSON Feed, and static `llms.txt`
  discovery strings now use locale keys, and feed caches vary by language
  inputs. The health response sources project branding from `server.branding.*`,
  and its HTML title uses the request language. Runtime description and
  response-string audits remain open. Route-registry summaries in `llms.txt`
  remain fixed English as PART 30 requires; the surrounding discovery headings
  and instructions follow the request language.
  Contact form titles, field labels, displayed enum labels, validation failures,
  security overview content, preference-sync plain-text labels, man-page TOC
  synopsis, and Tor/I2P access sections now use the selected locale. Contact
  webhook summaries and public security-report acknowledgments are localized;
  Spanish regressions cover the form, security page, plain-text preference
  export, and empty `apropos` query. Remaining audits include other
  handler/export response strings and complete accessibility acceptance.
  OpenAPI operations, tags, parameters, request bodies, responses, and nested
  schemas now expose translated `x-description` values alongside their
  descriptions. A locale-key regression audit covers every generated human
  description and each supported specific/shared key fallback. GraphQL custom
  types, fields, arguments, and the JSON scalar now all have localized schema
  descriptions; regressions verify them in all six required languages. A
  full E2E run once recorded a homepage mobile-390 dark/en CLS value of
  0.110; the targeted homepage matrix and a subsequent full E2E run both
  passed. Accessibility acceptance remains open for the other page states
  and checks.
  Section and platform catalogue names/descriptions now resolve through the
  request language for REST metadata, browse/search pages, GraphQL queries, and
  visible-catalogue metadata. Client configuration diagnostics for invalid
  boolean values now use localized messages in all six catalogues. Spanish
  regressions cover REST, GraphQL, search pages, and each boolean setting; the
  E2E CAPTCHA checks now derive answers from the rendered label so localized
  challenge wording does not break the browser flows. Focused tests, full
  `make test`, lint, strict documentation build, and the full Docker browser
  suite pass for this batch. PART 30 remains open for the audits listed above
  and the remaining accessibility acceptance work.
  A build-time regression scans literal Go translation calls and embedded HTML
  template keys for references missing from `en.json`.
  The scanner now also checks literal JavaScript `tr()` calls against the
  frontend catalogue. Bookmark export failure messages and the localized
  missing-translation fallback are present in all six locales; runtime
  fallbacks do not expose raw keys. Locale parity tests reject printf and
  positional placeholders, and the focused i18n/template Docker tests pass.
  Default enabled-language settings and server bash/zsh/fish/PowerShell
  completions now derive their language codes from the embedded registry;
  regressions check generated completions and config defaults against it.
  Embedded email defaults now have subject/body keys in all six locale files;
  notification dispatch, CLI test sends, and previews resolve them before
  rendering, while valid operator overrides stay verbatim. Cross-locale key
  presence and rendering regressions cover all 19 defaults. Notification
  defaults include the app name, resolved FQDN and URL; security alerts include
  event/IP/details, SSL notices identify the certificate domain separately
  from the server host and include expiry/renewal dates, and scheduler errors
  include the next run. Remaining i18n and accessibility acceptance work is
  still open below.
  Locale files now define reference-time layouts, localized day periods, and
  digit sets in all six languages. Shared formatters use `golang.org/x/text`
  for numbers, percentages, and currencies; request timestamps use `TZ` with
  a deterministic default and trusted Tor requests use UTC. Focused tests cover
  English, German, Arabic, explicit zones, invalid-zone fallback, and all
  locale format metadata. Health-page timestamps and maintenance times use the
  shared locale formatter while retaining canonical ISO values in
  machine-readable fields. Translation, API, and configuration docs describe
  the formatting contract. Client help now renders from the shared embedded
  locale in all six required languages. Bootstrap help resolves explicit
  `--lang`, `LC_ALL`, then `LANG` without loading configuration; normal
  no-command help uses the configured language. Help flag scanning preserves
  `--lang` regardless of its position, and regressions cover locale selection,
  fallback, and both flag orders.
  Server top-level help also renders from the shared locale in all six
  languages. Bootstrap resolution honors explicit `--lang`, `LC_ALL`, then
  `LANG` without loading configuration; regressions cover explicit-language
  precedence and environment fallback. Both binaries' top-level `--version`
  output now translates its metadata labels through the same locale registry.
  Server `--status`, persisted update status, and shell-integration help now
  resolve and render through the same locale registry; focused Spanish output
  regressions cover the status and shell-help paths.
  Service, maintenance, and update help now use shared locale keys in all six
  catalogues, selected through the server CLI's `--lang` resolution; regression
  tests cover all three help screens in every required language.
  Client network and authentication error summaries now use shared translations
  in all six locales; regressions cover each locale's network error and Spanish
  authentication guidance. Noninteractive missing-server guidance also uses
  all six locales and has coverage for both setup message variants. Client
  table output for search, statistics, section/platform lists, and health now
  uses locale keys; platform statistics and client command error prefixes now
  use the same translations, with Spanish output coverage. The optional GUI
  setup labels, command names, validation, progress, health results, and dialogs
  also use the shared six-language catalogue; search, whatis, apropos, statistics,
  sections, and platform results render localized text with deterministic
  statistics ordering. GUI-tagged tests cover all six locale labels and
  validation messages. Client output/display/limit/API-version/server-URL and
  token-file validation now resolve the selected language before reporting
  errors; configuration language precedence has regression coverage. Command
  usage errors and the accessible-menu dependency error now use locale keys in
  all six files, with a Spanish stderr regression. Focused client, GUI-tagged,
  and i18n package suites pass in Docker. Server CLI parse and validation
  guidance for port, mode, base URL, color, and unexpected arguments now uses
  shared keys in all six locales; tests verify each translated port error.
  Email maintenance prompts, SMTP/template errors, recipient/template labels,
  and preview status messages now use six-language keys; parser and locale
  regressions pass in Docker. Security maintenance usage/errors and the
  researcher status webhook subject/body now use all six locales; a Spanish
  webhook regression and the CLI/i18n package tests pass in Docker. Other server
  startup/maintenance output and the full CLI surface remain to be localized.
  Zsh completion option descriptions now derive from the selected locale's
  server CLI help; the six-locale regression and focused Docker CLI/i18n suites
  pass.
  Security-report maintenance list/show output now formats stored timestamps
  using the selected locale's datetime layout and configured CLI timezone;
  six-locale format regressions and the focused Docker CLI/i18n suites pass.
  Token inventory output now localizes token kinds, states, and never-used
  values, and formats created/last-used timestamps with the same locale layout;
  all six locales pass the inventory regression in the focused Docker suites.
  CLI status/compliance timestamps and security-report email dates now use the
  selected locale's datetime layout. Email previews use the CLI language, and
  notifier, report-acknowledgment, and maintenance email regressions pass in
  Docker across the focused CLI, notify, handler, and i18n packages.
  Service start/stop/restart/reload/status/install/disable/uninstall output,
  prompts, and invalid-command guidance now use the resolved CLI language; six-
  locale message tests and CLI/i18n package tests pass in Docker. Uninstall
  confirmation accepts the localized affirmative in Spanish, French, German,
  and Italian as well as English; these cases pass in Docker.
  Private-key export rate limits, reason prompts, storage/key/decryption/write
  errors, and audit-failure messages now use six locale catalogues; focused CLI
  and i18n tests pass in Docker. Maintenance confirmation prompts and PGP/secret/
  restore confirmation phrases, plus operator-token prompts, now use the
  resolved language; a Spanish confirmation interaction regression passes.
  All `--maintenance pgp` usage, authorization, key generation, publication,
  public/private export, import, deletion warning, and rotation messages now
  use six locales. Confirmation warnings, mismatch handling, rollback/recovery
  output, and placeholder rendering have locale regressions; CLI and i18n
  package suites pass in Docker.
  Server `--update` status, branch, rollback, check, selection, persistence,
  installation, and guidance output now use locale messages; download sizes
  use the locale number formatter. A six-locale helper regression was added
  and the focused CLI/i18n Docker suites pass.
  Server process startup errors from staged-update handling through logger
  shutdown now use the selected locale; a six-locale placeholder regression
  and focused CLI/i18n Docker suites pass. Pre-config startup errors use the
  explicit language or process locale; errors after configuration load use
  the resolved server language. Startup-log text and invalid PORT/MODE
  environment warnings now use those localized messages; the Linux/BSD
  privilege-drop notice uses the resolved startup language. Maintenance config
  errors/unknown commands, update usage, PGP keyserver deferral, and backup
  audit warnings also use localized messages. Atom, RSS, and
  JSON Feed metadata now use request-language keys and vary caches by Cookie
  and Accept-Language, with Spanish output coverage. The health response now
  sources project name, tagline, and description from branding config as PART
  13 requires, and the health page title is localized. Focused CLI, server,
  handler, template, and locale Docker tests pass for these changes.
  Health text output now localizes headings, known status/check/mode labels,
  statistics, and uptime units; filesystem-maintenance messages follow the
  request language in health responses. Cluster status labels, privacy API
  consent/data-use content, and plain-text source-notice labels are also
  localized, with Spanish regressions. The focused handler, template, server,
  and locale Docker tests pass. The wider PART 30 response-string audit remains
  open. Full `make test` and `make test E2E_ONLY=1` both pass on 2026-12-05;
  the direct Docker `golangci-lint run` reports zero issues. The operator guide
  now documents language behavior for HTML, plain-text, and JSON health output.
  Registered server-page templates resolve their visible text through the
  locale catalogue. CCPA/consent, bookmark, static, feed, manifest, branding,
  template-render, and locale-route HTTP errors now use request-language keys.
  Unknown-route JSON, plain-text, HTML, and browser-report error responses use
  the six-locale `errors.not_found` key; Spanish API-message regression passes
  in Docker.
  GraphQL and Swagger documentation pages localize their shell text, tool
  labels, and rendering errors; Spanish/French regressions and focused Docker
  package suites pass. GraphQL's request validation and missing-query error
  messages now also use six locale keys with a Spanish regression. Swagger now
  has localized metadata for all 65 registered operations, 270 stable schema
  field keys, route-specific parameter/response descriptions, and request-body
  descriptions in all six catalogues. The primary-session full Docker test
  gate passed at 64.5% coverage with an 8 GiB limit after these changes; direct
  repository-wide golangci-lint reports zero issues, and strict MkDocs
  validation passes after the
  API error example update. CLI help now names the translated screen-reader
  path (direct CLI commands; the full-screen TUI redraws the screen) in all six
  catalogues; README and CLI documentation explain that the GUI is optional
  and has no verified native screen-reader adapter.
  The help-path regression verifies all six locale strings.
  The server now maps common middleware
  and handler API failures to canonical, localized error responses, including
  configured language fallback and protocol-specific GraphQL/MCP messages;
  remaining human-facing API/CLI strings still require a complete surface
  audit and regression coverage.
  Backup creation and verification usage, status, errors, password guidance,
  progress, and results now use all six locales. A Spanish malformed-backup
  verification regression plus the CLI/i18n package tests pass in Docker.
  First-run setup results, safety/recovery guidance, and errors now use all six
  locale catalogues; Spanish config-creation and root/non-root existing-data
  regressions pass in Docker.
  Restore authorization, cancellation, integrity, token-recovery, completion,
  and service-start guidance now also use all six locales; focused locale
  regressions cover every supported language. Maintenance-mode validation,
  authorization, token prompts, warnings, save errors, and success guidance
  now use the configured CLI language; Spanish missing/invalid-mode regressions
  pass. Scheduler authorization, configuration/audit errors, usage, and task
  state output now use six locale catalogues; the existing root-only scheduler
  command test now verifies Spanish output.
  Client GUI/TUI/headless display-mode diagnostics now render translated text
  while retaining internal error codes; Spanish diagnostics tests and separate
  Docker `src/client` and `src/common/i18n` package runs pass.
  The client’s invalid `--server` warning now uses the selected locale; a
  Spanish `resolveClientConfig` regression and separate Docker client/i18n
  package runs pass. Invalid duration and byte-size configuration now reports
  localized setting-specific errors for config and environment values; Spanish
  regressions and separate Docker client/i18n package runs pass. Unsupported
  programmatic output formats and JSON serialization failures now use locale
  catalogue messages; a Spanish format-error regression and separate Docker
  client-command/i18n package runs pass.
  Client locale resolution now follows AI.md exactly: `--lang`, configured
  `defaults.lang`, then `LC_ALL`/`LANG` for `auto` or unset; the undocumented
  `CASMAN_LANG` override was removed from code and docs. Precedence regressions
  pass in Docker. First-run setup results, safety/recovery guidance, and setup
  errors now use six locale messages; Spanish creation and non-root/root
  recovery regressions pass in Docker.
  CLI, TUI, and GUI catalog statistics and section/platform listings now format
  integer counts through the locale-aware number formatter, including
  localized digits; all six formatter locales and Spanish CLI/GUI regressions
  pass in Docker.
  Client automatic-update discovery/install messages and errors now resolve
  through the selected language; interactive prompts accept localized yes
  answers. Spanish discovery-status and six-locale affirmative regressions
  pass in focused Docker tests; the full `src/client/...` and i18n package
  suites also pass in Docker after fixing two assertion mismatches found by
  the initial run.
  Client shell-flag parse failures, duplicate flags, required values, and
  invalid update commands now use six locale messages. A six-locale invalid
  `--shell` regression and Docker client/i18n package runs pass.
  Server Fish and PowerShell completion descriptions now reuse their
  selected-language help text instead of hard-coded English; six-locale Fish
  and Spanish PowerShell output regressions pass in Docker.
  The full-screen TUI uses shared translations for its menu and command
  descriptions in all six locales. The TUI setup wizard and inline setup prompts now use
  shared translations, preserve both setup flows, and send the chosen language
  on setup health/auth requests; Spanish prompt and request-header regressions
  pass. GUI setup now supports per-user login autostart on Linux, macOS, and
  Windows, with state detection/removal and failure handling. Setup persistence
  now writes the entered URL and token to the selected profile, including
  clearing an existing token when the new token is empty; saving to a named
  profile and setting the default are covered. These GUI and persistence
  changes now pass the full wrapped `make test` gate on 2026-12-03, including
  server, browser E2E, runtime, CLI, and GUI-tagged coverage; repository-wide
  `golangci-lint` reports zero issues. Strict MkDocs validation passes after
  the CLI and integrations guide updates. The full wrapped `make test` gate and repository-wide `golangci-lint`
  both pass on 2026-12-03 after the prior client localization changes, including
  Go, security, script,
  binary, API, Tor/I2P, and remote libSQL checks; lint reports zero issues.
  Later server CLI, email-maintenance, security-maintenance, service-command,
  backup-maintenance, restore-maintenance, mode-maintenance, and scheduler
  maintenance edits pass focused Docker tests. `src/cli` and `src/common/i18n`
  pass as separate package runs on 2026-12-03;
  combining them in one invocation returned a failure marker without package
  output, while each separate run passes. The full Docker test gate passed on
  2026-12-03 at 64.5% coverage after the CLI, maintenance, and localized
  screen-reader help changes. The repository-wide Go linter reports zero
  issues, and strict MkDocs validation passes after the README and CLI guide
  update. One earlier 4 GiB invocation was killed during coverage (`Error
  137`) without a test failure report; the 8 GiB run passed.
  Remaining: the `gogpu/ui` toolkit does not provide native OS accessibility
  adapters; follow AI.md's interim rule and complete screen-reader behavior
  through direct CLI commands without forcing the GUI. Also localize
  all other human-facing CLI output; translate and audit every human-facing
  server, client, API, GraphQL, and email string; wire language selection
  through all binary and API response paths; integrate the
  locale formatters across every user-facing timestamp and number output. The
  full E2E suite passes its PART 16 responsive and RTL checks across 28 routes,
  14 viewport sizes, both
  themes, and English/Arabic; axe-core reports no WCAG 2.1 A/AA violations on
  the mobile viewport matrix. Contact-form validation now marks only affected
  fields with `aria-invalid`, links them to the localized error text with
  `aria-describedby`, and has field-identification and template regressions.
  Automated browser checks now also assert a skip link and target, main and
  navigation landmarks, image alt attributes, one visible `h1`, and no skipped
  heading levels on registered HTML routes; the updated browser matrix remains
  to be rerun.
  Manual screen-reader acceptance and full WCAG conformance are not claimed
  complete.
  Relevant files: `src/common/i18n/`, `src/server/`, `src/client/`,
  `src/graphql/`, `src/config/`, `docs/`, `README.md`.

## Unresolved AI.md conflicts

- PART 11's scheduled cookie-key rotation requires actor type `scheduler`, but
  the audit format permits only `owner`, `operator`, `anonymous`, or `system`
  and separately requires scheduler tasks to use `system`. Define the event's
  actor type before changing either contract or its existing event assertion.
- PART 10 says the `audit_log` mirror is cleaned after a fixed 90 days, while
  its mirror-retention rule derives retention from `log.audit.keep` and
  compliance minima, including `forever`; PART 18 repeats fixed 90-day cleanup.
  Define one retention rule before changing cleanup behavior or its tests.
