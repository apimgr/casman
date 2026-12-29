# AI.md Alignment Backlog

The work is grouped by dependency: implement server preference and content
behavior before updating its browser forms; complete route and static-file
coverage before synchronizing the sitemap and user documentation.

## High (P1)

- [ ] Finish PART 8 startup sequencing across every entry path. The CLI now
  freezes paths, prepares root-owned directories and private modes before the
  early config peek, daemonizes before binding, binds privileged HTTP sockets,
  drops and verifies privileges, initializes the startup log, acquires the PID
  file, then loads full config and initializes server dependencies. Prepared
  listeners and resolved paths are carried into server construction. Root
  startup through `app.RunWithReady` and `Server.RunContextReady` now fails
  early without a prepared plan; post-load privilege setup fallbacks have been
  removed. The canonical PID toggle is now `server.pid`; legacy
  `server.pidfile` values migrate to it, and the pre-load peek honors either
  spelling with canonical-key precedence. PID detection matches the exact
  project executable name on Unix and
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
  metadata. Every required security event in AI.md's event table is exercised
  by a test; startup-generated secrets assert six key-only events and exclude
  webhook URLs and secret values. Production server startup routes through the CLI's
  prepared startup plan; direct app and server root-start guards have tests.
  The 2026-12-21 wrapped `make test` run exposed a remote-mirror failover race:
  an in-flight SQLite sync could still own the cache writer when a degraded
  write began, returning HTTP 500 instead of journaling locally. The cache now
  cancels that sync and serializes offline writes behind its release; a focused
  regression was added. The full wrapped `make test` and Go lint gates now pass;
  `TestStartupSequence_PermissionsBeforePrivilegeDrop` now records service
  identity, directory creation, ownership, permissions, privileged binding,
  and privilege-drop order with fake operations on empty and previous-release
  fixtures. The root-container binary test verifies the running service UID
  and that the service account owns and can write each runtime directory,
  including the configured backup path. Focused startup tests, Docker binary
  integration, Darwin/FreeBSD server test cross-compilation, full wrapped
  `make test`, Go lint, and ShellCheck pass.
  `TestStartupSequence_EmptyAndPreviousReleaseFixtures` exercises the complete
  CLI phase sequence with the production phase builder and fake effects against
  both empty and previous-release fixtures. Help, version, shell
  help/completion/init, service help,
  maintenance help, update help, and invalid arguments are verified to skip
  server startup. The wrapped full `make test` gate and Docker Go lint pass
  after the expanded action matrix. Native BSD runtime acceptance remains
  open.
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
  Windows runtime acceptance is still outstanding. On 2026-12-20, the full
  wrapped Incus systemd/OpenRC lifecycle suite passed again, including reboot
  persistence, disable/reinstall, declined and confirmed uninstall, and live
  and missing-provider Tor/I2P checks.
  The canonical top-level `limit.*` settings now include the CPU-scaled active
  request ceiling; overflow returns 503 with `Retry-After: 1`, and all five
  settings apply through graceful HTTP reload. Regression coverage verifies
  the default/invalid override behavior, immediate rejection, reload behavior,
  and graceful listener replacement.
  Required by AI.md PART 8, PART 12,
  PART 14, PART 23, and PART 25.
  On 2026-12-28, the wrapped full `make test` and Go lint gate passed, the
  complete browser E2E suite passed, and the wrapped systemd/OpenRC Incus
  lifecycle suite passed. The lifecycle checks now verify that the running
  post-drop process retains `HOME` equal to `DATA_DIR` and that the service
  account owns that directory. Native BSD startup acceptance remains open.
  The reload classifier now treats typed configuration keys outside the
  explicit graceful/restart lists as hot, matching PART 5's all-settings
  reload rule and PART 8's route-mount condition behavior. New config tests
  assert every default typed setting has a classification and cover
  representative formerly unclassified categories. On 2026-12-28 the wrapped
  full `make test` gate passed at 66.4% coverage, including those regressions,
  and containerized `golangci-lint run --timeout=30m ./...` reported zero
  issues. The full browser E2E suite passed on 2026-12-28. Native BSD startup
  acceptance remains outstanding.

- [ ] Complete the PART 32 CLI configuration contract. Server and token
  resolution now reads `cli.yml`, supports `--config`, validates URLs, keeps
  config files private, honors explicit flags and environment settings, and
  avoids an implicit localhost server. API version, timeout, retry count and
  delay, `--token-file`, and config token-file loading now reach both the
  command runner and TUI. `CASMAN_TOKEN` now precedes its documented `TOKEN`
  fallback, and neither environment value is saved to `cli.yml`. All six
  localized CLI help messages and the CLI reference document the fallback.
  Normal startup creates the
  user-scope config, data, cache, and log directories with Unix mode `0700`;
  the implicit default `cli.yml` is now created on first use with mode `0600`,
  while a missing explicitly selected config still errors. Native macOS and
  Windows client tests passed in CI, including config/profile regressions.
  startup verifies current-user ownership and private permissions; existing
  config, cache, log, and rotation-marker files also reject foreign owners.
  Docker client tests and golangci-lint pass, and the client test binary
  cross-compiles for Windows. Post-update audit logging runs only after the
  runtime paths are secured. The documented
  settings and applicable flag/environment/config precedence are implemented
  and covered across `src/client/config_test.go`. Windows `~\` expansion for
  config and logging paths is implemented and tested. FreeBSD config/profile
  acceptance and complete CLI/TUI/GUI acceptance remain open. Output format
  uses AI.md's canonical `--format`
  flag and `table`, `json`, or `plain` values; there is no output-format
  `--output` alias, and unsupported global `--quiet`, `--verbose`, `--pager`,
  and `--no-pager` flags have been removed. Command-specific `--output FILE`
  remains available for exports. Pager remains configurable through `cli.yml`;
  quiet and verbose use `cli.yml` and their documented environment variables.
  Pager mode
  now preserves `auto`, `always`, and `never`: auto invokes less/more only for
  interactive output taller than the terminal, while explicit modes retain
  their behavior. Client tests cover short/long output, redirected output,
  dumb terminals, and missing terminal dimensions.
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
  interface; its command menu covers all nine commands exposed by `--help`
  with man-page, search, paginated catalog listing, whatis, apropos, statistics,
  section, platform, and health views. The IDEA.md `casman-cli list` command
  uses the paginated browse API and is available in CLI, TUI, and GUI modes;
  localized help/output, completions, and focused regression coverage are
  included. Response caching now honors `cache.enabled`, `cache.ttl`, and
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
  nine-command inventory and Tab/Shift+Tab navigation are implemented; README
  and CLI docs identify the toolkit's lack of a native screen-reader bridge
  and point screen-reader users to direct CLI commands; the full-screen TUI
  redraws the screen and is not the screen-reader path. Native desktop runtime
  acceptance remains unverified. CLI output/display/limit/API-version/server-URL/token-file
  validation now uses the selected locale, with configuration language
  precedence and Spanish validation regressions. Config read and write failures
  now translate their security and I/O context while preserving underlying
  error causes. The wrapped full Docker `make test` and repository-wide
  `golangci-lint run ./...` gates pass on 2026-12-22. The CLI guide now documents
  localized GUI result text.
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
  nine help-listed server commands; its setup screen exposes configurable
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
  cross-compiles for amd64 and arm64. The Windows VSA handoff writes a service-
  owned `{new_version}.attempt` marker in the data update directory before SCM
  restart; the candidate consumes it with one atomic rename to `.attempt.consumed`
  and runs the readiness watchdog. The elevated manual updater waits 90 seconds
  for readiness, finalizes on success, or restores and restarts the prior
  service on failure. The CLI records `update.rollback_started` and either
  `update.rolled_back` or `update.rollback_failed` with both versions, stage,
  and a sanitized reason. A `.rolled_back` marker carries the same safe details
  to the restarted service, which sends `update_failed` once and removes the
  marker. Tests cover marker validation, one-shot consumption, notification
  content, and acknowledgement; the full Docker test and lint gates pass, and
  Windows updater test binaries cross-compile for amd64 and arm64. Windows
  runtime acceptance of VSA ACLs and the complete hosted CI/CD and documentation
  gates remain required. The SCM dispatcher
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
  full browser E2E suite passed, including the PART 16 matrix. Hosted acceptance
  remains open for GitLab and Jenkins because this checkout has only a GitHub
  origin; GitLab binary and image schedules (`SCHEDULE_TARGET=binary` and
  `image`) have not been run. On 2026-12-20, GitLab CI removed workspace-local
  cache overrides and its cache declaration, resolves Go caches under the
  canonical project temp path, and reads only the first `site.txt` line before
  validating and passing `OFFICIAL_SITE`. Ruby YAML parsing and
  `git diff --check` pass; the full wrapped Docker test and lint gates pass.
  GitLab hosted-pipeline acceptance remains open. GitHub CI, Devel Build, and
  Docker Build passed for commit `2adb51b91b28` on 2026-12-21.
  On 2026-12-21, Jenkins release staging was moved from the forbidden
  workspace `.ci-tmp` tree to disposable `binaries/`, with cleanup after
  archival, and GitLab's main/MR build gate gained the Linux amd64 GUI-tag
  compile. Ruby parsing of all provider workflow YAML, `act --list --strict`,
  Groovy parsing of the Jenkinsfile, and `git diff --check` pass for these
  edits. Hosted acceptance remains open where runner access is unavailable.
  A further review found GitLab's daily devel schedules also selected the
  generic security/image-scan jobs and the main-branch compile gate, and a
  schedule without a target could start those jobs. The pipeline now admits
  only `binary` or `image` targets; general CI/security and image-scan jobs
  skip scheduled runs, leaving binary-only and devel-image-only schedules.
  On 2026-12-21, Ruby parsed all 16 GitHub/Gitea/Forgejo workflow files and
  `.gitlab-ci.yml`, and `act --list --strict` parsed the GitHub workflow graph.
  The wrapped full `make test` and Docker Go lint gates pass after these
  workflow and webhook test changes. GitLab hosted pipeline acceptance remains
  open.
  On 2026-12-25, the wrapped full `make test` gate passes at 66.6% coverage,
  including the `/server` 301 redirect regression. The eight-target debug and
  release builds, repository-wide Go lint, strict MkDocs build, and complete
  browser E2E suite pass; the browser suite includes the PART 16 review matrix
  and PART 30 locale/accessibility checks. Hosted acceptance remains open for
  providers without configured runners or credentials.
  The first GitHub CI run for commit `3403a9d3eff2` found one unverified
  credential-shaped URI in the embedded database's imported Linux `uri(7)`
  example, which targets the reserved `example.org` domain. The shared
  TruffleHog exclusion list now names only the embedded database path for this
  reviewed imported-content false positive, and GitHub, Gitea, and Forgejo CI
  pass that list to the scanner, matching GitLab and Jenkins. The local range
  scan reports zero verified or unverified findings. On 2026-12-26, GitHub CI,
  Devel Build, Docker Build, and License Verification all completed
  successfully for commit `20854407a484`, including the updated secret scan
  and both standard and devel multi-platform image publication. Hosted
  acceptance remains open for providers without configured runners or
  credentials.
  On 2026-12-28, the PART 27 parity review confirmed that all 15 GitHub, Gitea,
  and Forgejo artifact/image build-info steps, the Jenkins build-info stage,
  and GitLab's five build-info steps already validate `OFFICIAL_SITE` before
  environment-file, build-argument, or linker use. They read the first
  `site.txt` line when present, otherwise the provider value, and reject
  values outside the HTTP(S) URL character contract. Workflow syntax and
  provider-hosted acceptance still need primary-session verification; hosted
  runner availability remains provider-specific.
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
  cover this implementation. The provider regression matrix now verifies
  success, rejection, and non-2xx fail-closed behavior for both reCAPTCHA and
  hCaptcha.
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
  implemented. Rotation recovery tests verify the installed detached signature
  with the retiring public key and reject an unrelated key; generated-key
  generation sets a two-year expiry for both keys, and tests assert Ed25519
  signing, Curve25519 encryption, and both expiry values.
  Report updates notify researchers with status-only messages;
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
  browser's offline state before checking its synthesized page. SMTP private
  relay TLS verification, private-address coverage, and refusal of plaintext
  fallback after STARTTLS failure now pass the full Go gate. PGP keyserver
  transient/permanent failure handling, the eight-attempt exponential retry
  cap, restart durability, crash-safe attempt reservation, and serialization
  across concurrent publishers also pass. Remaining contact/security-report
  acceptance covers other documented PGP behavior and the broader provider
  matrix. CLI lifecycle regressions now cover successful PGP key generation,
  import, rotation, publication, deletion, and retired-key grace-period cleanup.
  Token-authorized PGP deletion removes active, retired, and staged key
  material. CLI output regressions cover private-key re-prompt, protected
  export permissions, audit
  identity/reason, authorization rejection, concurrent one-per-hour rate
  limiting, and explicit override of an imported-key identity mismatch. Import
  checks all PGP user IDs in stable order, with regressions for a matching
  secondary identity and deterministic sorting. A cross-process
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
  and hot-reloaded. PGP rotation recovery now has regressions for crashes after
  retiring the old private key, after installing the new private key, and after
  renaming the new public key but before installing its detached signature.
  These verify the active key pair, preserved retired key, and signature
  installation. A second-rotation regression confirms the prior retired key is
  replaced by the key being retired and the new public/private pair becomes
  active. Durable `security_pgp_key_metadata` now owns the fingerprint,
  lifecycle dates, published keyservers, and revoked state. Startup adopts
  existing public keys, generate/import/rotate/delete update the metadata,
  remote and local backups snapshot compatibility fields, and restore migrates
  them back into the metadata row. Focused Docker tests pass for the report,
  backup, CLI, and server packages. Generate and initial import now remove
  uncommitted key files when metadata persistence fails, with a forced failure
  regression. The full Docker test gate passed at 65.5% coverage, including
  live remote SQL and service checks; the CI-equivalent Docker lint job passed.
  The Web Key Directory direct method now serves the PGP key only for the
  configured security email local-part hash on its matching public host; its
  key is served as the unarmored transferable OpenPGP key, its policy response
  is empty, and both endpoints return 404 when the key is absent or the
  address, host, or hash does not match. IDEA route inventory
  and security documentation record the feature, with focused route tests.
  Remaining: verify other documented PGP behavior and the broader provider
  matrix.
  Root-authorized security CLI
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
  A worker-level adapter matrix now exercises Telegram, Discord, Slack, and
  generic delivery across a transient 503 and successful retry. It checks
  exact-body signing, stable delivery IDs, fresh per-attempt timestamps, the
  immutable generic event timestamp, Telegram query delivery, and outbox
  removal. The focused test and full wrapped `make test` and Go lint gates pass
  on 2026-12-21. Request Flood now normalizes configured class limits to the
  fixed 60-second abuse window before applying its multiplier; a regression
  covers a 15-minute configured read window and rounded-up per-minute limit.
  API Abuse now counts valid-token requests by endpoint class in the fixed
  60-second window, including requests already rejected by other rate limits.
  Crossing 10 times the normalized class limit starts a token-only one-hour
  throttle and emits a `security.alert`; a regression verifies the alert and
  that another token on the same IP remains usable. AI.md's fixed abuse
  `block_duration` supplies the one-hour throttle duration.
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
of full source-family coverage or freshness. On 2026-12-24, the committed
  6,955-row database passed `catalog-loader --verify-only` after the GNU
  coreutils 9.13 import.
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
  * GNU coreutils 9.13 is pinned to the latest signed stable release; the
    official `.tar.xz` archive checksum matches its detached GPG signature.
    Each of the 108 help2man pages carries an explicit GPLv3-or-later statement.
    The importer records that page-level license basis, preserves upstream
    sources and attribution metadata, and includes all 108 verified 9.13 rows
    in the embedded database. The previous verified 9.12 pages and metadata are
    archived under `_sources/gnu_coreutils/superseded/9.12/`; the 9.11 pages
    without exact license evidence remain under `_sources/gnu_coreutils/unverified/`
    and excluded.
    References:
    [coreutils 9.13 release](https://lists.gnu.org/archive/html/info-gnu/2026-12/msg00009.html),
    [Coreutils manual](https://www.gnu.org/software/coreutils/manual/coreutils.html)
    and [GNU man-page licensing guidance](https://www.gnu.org/prep/standards/standards.html).
  * util-linux 2.42.4 is pinned and its `README.licensing` default covers code,
    not manuals. The checksum-verified archive contains 162 actual manual
    files; the earlier count of 167 also matched one license file and four
    test fixtures with section-like suffixes. The current corpus has 161
    source/metadata pairs, five for those nonmanual files and 156 for manuals.
    Six actual manual pages are absent: `libuuid/man/uuid_generate_random.3`,
    `libuuid/man/uuid_generate_time.3`, `libuuid/man/uuid_generate_time_safe.3`,
    `login-utils/lastb.1`, `login-utils/vigr.8`, and `sys-utils/swapoff.8`.
    Their source headers have no SPDX or explicit license statement, and no
    supported per-page terms are established for the family, so all 162 pages
    remain excluded. The importer now filters the license file and test
    fixtures before counting candidates. It requires each `.so`-included
    component to carry the same established license as its parent and rejects
    unresolved, mixed-license, or out-of-archive includes. The Docker
    catalog-license test rejects the false license-file candidate; targeted
    ShellCheck and shfmt checks pass. See the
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
  `scripts/catalog_license_test.sh` now requires every source named in the
  IDEA.md online archive, official repository, and intended coverage tables to
  map to a unique registry entry with a dated import or exclusion status; this
  inventory check does not grant redistribution rights. IDEA.md now names the
  OpenBSD 8.0 and NetBSD 11.1 official manual archives separately from their
  live mirrors, so both imported release inputs have explicit provenance.
  The third-party copyleft verifier now checks complete numbered license text
  and its ending marker, not only a title/version heading; attribution tests
  cover missing text and a later complete version allowed by an `or-later`
  grant.
  `src/server/data/embed_test.go` now verifies both directions of the active
  catalog/registry relationship: active source IDs must be marked imported,
  and every registry entry marked imported must have active database rows.
  Focused coverage passes in the Docker Go container.
  Finish source-specific eligible imports, preserve exact upstream notices,
  keep `LICENSE.md` and runtime attribution synchronized, rebuild the DB from
  only eligible records, and account for every IDEA.md source family with
  eligible imports or a documented exclusion reason; unresolved redistribution
  rights never permit importing a source.
  Relevant files: `src/server/data/manpages.db`, `src/data/man/`,
  `scripts/loader/`, `scripts/download_*.sh`, `scripts/catalog-sources.tsv`,
  `scripts/build_catalog.sh`, `LICENSE.md`, and `/server/about`.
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
  control-protocol bootstrap percentage and circuit readiness. Tor mutations
  without a running server now print AI.md's exact English error and return
  `69` (`EX_UNAVAILABLE`), with a regression test. Focused Docker tests pass.
  `i2p.sam_address` now remains empty by default in both the server
  config and I2P manager, and validation accepts the unset value while still
  rejecting malformed configured addresses; regression coverage and the
  configuration example match AI.md. The application-container default enables
  I2P while service-managed system containers and hosts leave it opt-in. The
  built-in `i2p_health` task is registered every ten minutes only while I2P is
  enabled; missing providers wait for that task, and i2pd SAM startup failures
  get the specified 30/60/120-second retries before scheduled recovery. The
  `tor_health` task is registered every ten minutes only when Tor is available
  and can restart an unavailable service. Both task overrides are retained by
  scheduler migration and applied on config reload. Config, manager, scheduler,
  server, and Tor tests pass; the wrapped full Docker test gate passed on
  2026-12-22 at 66.1% coverage, including healthy Tor and I2P runtime checks.
  VM default and cold-boot acceptance still require a usable VM backend. A new
  table-driven I2P health test covers disabled, starting, healthy (exposed and
  hidden), and unavailable responses, including check omission, overall
  degradation, and suppression of a non-running provider's error-shaped
  hostname. The focused handler test passes.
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
  test-only setting. On 2026-12-22, `tests/virt.sh` was corrected to attach
  Incus VMs to a unique isolated project network, remove it through the cleanup
  trap, and use the AI.md-required `{project_name}-XXXXXXXX-{init}` VM names.
  The wrapped `make test VIRT_ONLY=1` reached the VM launch but exited `69`
  because the local Incus daemon cannot find `qemu-system-x86_64`; it removed
  the test network and left no VM. Cold-boot acceptance remains open until a
  usable QEMU/KVM backend is available.
  Docker and Incus now test every operator route with missing, wrong, owner,
  linked, operator, and query-string credentials; both also run health, two
  read commands, and the expected unknown-page failure with a linked CLI token.
  The Incus suite passes under systemd and OpenRC. Relevant files: `src/tor/`,
  `src/i2p/`, `src/server/`, `src/config/`, `tests/docker.sh`, `tests/incus.sh`.
- [ ] Complete PART 30 i18n and accessibility across the server, CLI, API,
  GraphQL, email, and documentation. The shared embedded package, six required
  locale files, preference selector, and shared-layout
  translations now exist. Typed `server.i18n.default_language` and
  `available_languages` settings use the six embedded catalogues, normalize
  invalid entries, and keep English as the final fallback. Server language
  resolution now honors quality-weighted `Accept-Language`, regional tags,
  configured availability, and the configured default; the language selector
  uses the configured set. OpenAPI and GraphQL documentation pages carry the
  resolved language through the shared page shell. The server binary now
  parses `--lang`, resolves its output-language
  precedence, and includes the option in shell completions; the client uses
  `LC_ALL` before `LANG` in automatic mode and unsupported languages fall back
  to English. Invalid explicit server URLs and failed autodiscovery checks now
  use locale keys, with French and Spanish regressions. Locale tests now check
  metadata, non-empty message values, regular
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
  asset regression passes in Docker. The startup banner now formats its date
  in the resolved language and server timezone; linked-token labels and dates
  use the request locale, with Spanish and timezone regressions. The strict
  MkDocs build passed in a Python 3.14 Docker container. Atom, RSS, JSON Feed,
  and static `llms.txt`
  discovery strings now use locale keys, and feed caches vary by language
  inputs. The health response sources project branding from `server.branding.*`,
  and its HTML title uses the request language. Runtime response-string audits
  remain open. Branding tagline and description now
  accept locale maps and resolve request language, configured default, English,
  then the first supported entry for health, page metadata, `llms.txt`, and the
  manifest; the About page keeps its visible content separate. Regressions
  cover request-language and fallback output paths. The remaining
  response-string audit stays open. Generated TLDR option and example
  descriptions now use localized keys for man-page HTML, REST API, and
  GraphQL responses; Spanish regressions cover each response path and the
  store generator. The full wrapped Docker `make test` gate passed at 65.8%
  coverage on 2026-12-21. Route-registry summaries in `llms.txt`
  remain fixed English as PART 30 requires; the surrounding discovery headings
  and instructions follow the request language.
  The user-facing `apropos` and `whatis` result headings now have Spanish,
  French, German, Italian, and Arabic translations, with a regression that
  rejects English-identical values in those locales. The broader runtime
  response-string audit remains open.
  Cookie-consent and privacy-page descriptions now use the six-language
  `privacy.cookies` catalogue; analytics disclosure follows the configured
  data-sale state, and configuration exposes only the two category switches
  allowed by AI.md. English and Spanish regressions cover the dialog and the
  sold/not-sold privacy-page disclosure.
  Maintenance email counts and durations, disk percentages and sizes, backup
  sizes, and SSL day counts now use locale-aware number formatting; machine
  log and webhook timestamps remain RFC 3339 UTC.
  Contact form titles, field labels, displayed enum labels, validation failures,
  security overview content, preference-sync plain-text labels, man-page TOC
  synopsis, and Tor/I2P access sections now use the selected locale. Contact
  webhook summaries and public security-report acknowledgments are localized;
  Spanish regressions cover the form, security page, plain-text preference
  export, and empty `apropos` query. Plain-text API responses now resolve
  route success messages through the same localized Swagger operation keys,
  translate default success messages, and use localized HTTP-status fallbacks;
  Spanish serializer regressions cover route, default, and error output. The
  plain-text API error prefix now uses a translated locale key in both
  structured and malformed-body fallback responses, with Spanish regressions.
  Unknown metrics services, static asset misses, out-of-prefix requests, and
  hidden Tor control method mismatches and remote Tor control access now use
  the localized not-found message; regressions cover Spanish static, metrics,
  and routing responses.
  Windows rollback notification context now uses localized email keys for the
  previous version and failure stage, with a Spanish email regression.
  A targeted audit of handler and export response builders found no remaining
  untranslated user-facing strings; literals passed through locale resolvers
  or are fixed protocol/product text under AI.md. Broader runtime response
  audits and complete accessibility acceptance remain open.
  Continued review on 2026-12-26 found hardcoded English in four GraphQL
  resolver branches: missing path arguments, malformed API responses, empty
  API error messages, and unavailable read resolvers. They now use localized
  `errors.graphql_missing_path_argument` or `errors.server_error` messages;
  all six locale files define the new path-argument key. Spanish regressions
  cover the missing-argument and unavailable-resolver paths. The full wrapped
  `make test` gate and repository-wide Go lint pass after these changes.
  MCP `tools/list` responses now localize tool descriptions, summary fallbacks,
  and input-schema property descriptions for the request language without
  changing tool schemas used for dispatch. A Spanish regression covers the
  search tool and its query parameter description. Public MCP help now retains
  the base tool metadata and localizes the displayed descriptions per request;
  Spanish regressions cover both its HTML and JSON API responses.
  Standalone HTML, EPUB, and MOBI exports now translate table-of-contents,
  synopsis, and TLDR headings; the HTML generated-by footer also uses locale
  keys.
  Standalone HTML language metadata now follows the normalized locale used by
  its labels; unsupported values fall back to English in both document
  metadata and visible content.
  EPUB document, package, and page language metadata now use the same resolved
  locale as its translated content; MOBI language metadata also derives from
  the supported locale with English fallback. Spanish regressions cover the
  HTML heading/ARIA label, synopsis, TLDR, and footer; EPUB synopsis/TLDR
  headings and language metadata; MOBI chapter synopsis/TLDR headings and
  language-tag helper.
  OpenAPI operations, tags, parameters, request bodies, responses, and nested
  schemas now expose translated `x-description` values alongside their
  descriptions. A locale-key regression audit covers every generated human
  description and each supported specific/shared key fallback. GraphQL custom
  types, fields, arguments, and the JSON scalar now all have localized schema
  descriptions; regressions verify them in all six required languages. A
  full E2E run once recorded a homepage mobile-390 dark/en CLS value of
  0.110; the targeted homepage matrix and a subsequent full E2E run both
  passed. The review matrix now covers the required auto theme as well as dark
  and light, using an emulated dark system preference; the full browser suite
  passed across every registered page, both locales, and every configured
  viewport. The E2E runner accepts `CASMAN_E2E_NETWORK_SUBNET` to avoid local
  Docker subnet conflicts while retaining the existing default. The full
  wrapped `./tests/e2e.sh` suite passed on 2026-12-22. Focused browser tests
  also run axe WCAG 2.1 A/AA checks on the open cookie-preferences dialog and
  invalid contact form; both passed. Every PART 16 browser-review route also
  passed axe WCAG 2.1 A/AA checks at a 390px mobile viewport in all six
  registered languages, with matching document language and direction, on
  2026-12-22. On 2026-12-28, the full PART 16 matrix found CLS above 0.1 on
  `/server/help` at 375px and `/server/dpo` at 320px, attributed to the fixed
  banner dock. `components.css` now applies AI.md's dock reserve rule; both
  targeted route matrices and the complete wrapped browser E2E suite pass.
  The full wrapped `make test` gate also passes, including the Docker remote
  database startup, offline mirror and recovery checks. Manual WAVE,
  Lighthouse, NVDA/VoiceOver, and remaining page-state acceptance remain open.
  Section and platform catalogue names/descriptions now resolve through the
  request language for REST metadata, browse/search pages, GraphQL queries, and
  visible-catalogue metadata. Client configuration diagnostics for invalid
  boolean values now use localized messages in all six catalogues. Spanish
  client GUI startup banners and the TUI home header now translate the server
  label through the existing locale key; Spanish regressions cover both.
  contact validation now maps the generic validation error to the existing
  translated key, and credential-config permission warnings use the resolved
  client language, including an explicit `--lang` override. Regressions cover
  Spanish contact validation and French client warning output.
  regressions cover REST, GraphQL, search pages, and each boolean setting; the
  E2E CAPTCHA checks now derive answers from the rendered label so localized
  challenge wording does not break the browser flows. Focused tests, full
  `make test`, lint, strict documentation build, and the full Docker browser
  suite pass for this batch. PART 30 remains open for the audits listed above
  and the remaining accessibility acceptance work. Server-rendered contact
  validation responses now focus the first enabled, visible invalid field;
  browser coverage verifies focus after a real invalid submission and skips a
  hidden invalid control when finding the first field to focus.
  The cookie-preferences dialog now has browser checks for initial focus,
  Tab/Shift+Tab containment, Escape, and focus restoration. Bookmark clearing
  uses the required non-modal light-dismiss popover, with browser checks for
  Escape, outside-click dismissal, and trigger focus restoration. The focused
  consent and bookmark browser tests pass. The no-JavaScript bookmark working
  copy also confirms clear through a native popover and CSRF-protected POST;
  full browser acceptance remains.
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
  webhook regression and the CLI/i18n package tests pass in Docker. The
  HTTP/HTTPS listening address, mode, shutdown, staged-update shutdown, and
  stopped status messages now use the configured language, with Spanish
  regressions; other server startup/maintenance output and the full CLI surface
  remain to be localized.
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
  template-render HTTP errors now use request-language keys.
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
  audit and regression coverage. Security report receipt and confirmation
  email status messages now use localized keys in all six catalogues and
  preserve the tracking ID; response-language regressions verify `?lang=`
  overrides a conflicting cookie and `Accept-Language` header for both
  email-delivery outcomes.
  Operator debug JSON unavailable responses now use translated locale keys;
  regressions verify query-language precedence for configuration, cache,
  database, scheduler, route-inventory, and redaction failures.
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
  locale formatters across every user-facing timestamp and number output.
  Client API autodiscovery now translates invalid server URLs, malformed
  discovery responses, and project-identity failures in all six locales.
  Malformed JSON retains its wrapped syntax error for diagnostics, and
  regressions cover all three error classes in each locale; CLI, TUI, and GUI
  setup consume the localized API error.
  Response-cache configuration failures now use localized messages in all six
  locales, including filesystem failures that retain wrapped causes without
  exposing operating-system text to users. The command runner sets its output
  language before configuring the cache; regressions cover the validation and
  filesystem error paths.
  CLI runtime-directory preparation, TUI logger startup, and persistence of a
  validated server flag now return localized errors while retaining underlying
  causes. Regressions cover runtime-directory and logger filesystem failures.
  Server status now formats the health endpoint's compact uptime with shared
  locale plural keys in CLI and both HTML/text health output, with unit and
  Spanish CLI and HTML regressions.
  Plain-text API route and default messages now use request-language keys,
  including localized HTTP-status and list-count messages; list sizes use
  locale-aware digits. CLI and GUI search totals plus token-maintenance counts
  now use locale-aware integer formatting. The
  full E2E suite passes its PART 16 responsive and RTL checks across 28 routes,
  14 viewport sizes, both
  themes, and English/Arabic; axe-core reports no WCAG 2.1 A/AA violations on
  the mobile viewport matrix. Contact-form validation now marks only affected
  fields with `aria-invalid`, links them to the localized error text with
  `aria-describedby`, and has field-identification and template regressions.
  The health page's JavaScript auto-refresh now starts paused for
  `prefers-reduced-motion: reduce`, synchronizes its button state and Resume
  label, and keeps the countdown still; a browser regression checks reduced
  and normal motion. The focused browser regression, full Docker `make test`,
  and repository-wide Go lint pass.
  Automated browser checks now also assert a skip link and target, main and
  navigation landmarks, image alt attributes, one visible `h1`, and no skipped
  heading levels on registered HTML routes. The full browser E2E suite passed
  on 2026-12-21; the updated matrix verifies both skip links in Tab order and
  activation of the navigation link with Enter. Axe WCAG 2.1 A/AA audits now
  run at all three mobile viewports (320, 375, and 390 pixels); the full
  containerized `make test E2E_ONLY=1` suite passed on 2026-12-21 after this
  expansion.
  Manual screen-reader acceptance and full WCAG conformance are not claimed
  complete.
  Startup CLI, daemon, and root service-directory ownership messages have
  been moved into all six locale catalogues; the full locale-key and test
  gates pass. Missing Windows APPDATA and LOCALAPPDATA errors now use all six
  locale catalogues, with regression coverage for both environment variables.
  CLI config load and save rejections for directories and symlinks also use the
  selected language, with Spanish regressions. Missing explicitly selected
  config files now preserve the file-not-found cause and display a localized
  error in Spanish, including profiles under the default config directory;
  implicit default config initialization still falls back to defaults.
  Admin notification webhook subjects and summary bodies now use the resolved
  interface language; the Spanish regression checks both fields. Accessibility
  acceptance remains open.
  The operator-only `/debug/components` gallery now resolves its visible
  labels, accessible names, form samples, and generated size/state labels from
  the shared six-locale catalogue. Generated phrases use translated templates,
  and the gallery's example counts use locale-aware digits. Spanish and Arabic
  regressions cover localized labels and reject English gallery leakage.
  Relevant files: `src/common/i18n/`, `src/server/`, `src/client/`,
  `src/graphql/`, `src/config/`, `docs/`, `README.md`.
