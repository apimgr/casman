# Configuration

## Config File

The file is named `server.yml` in the selected configuration directory. The
default directory is `/etc/apimgr/casman` for root, `/config` in a container,
and the platform's user configuration directory for an unprivileged process.
The `--config` and `--data` flags override the corresponding directories.
The `server` section contains only process identity and listener settings;
other settings use their own top-level sections, such as `db`, `ssl`, `web`,
`page`, `tor`, and `limit`.
Configuration merges built-in defaults, `server.yml`, byte-wise sorted
`server.d/*.yml` and `server.d/*.yaml` drop-ins, then `secrets.yml`. `server.yml`
is the base and every drop-in may override any non-credential setting. Maps merge
recursively; a later scalar or list replaces the earlier value. Null,
duplicate, or wrongly typed keys reset to defaults with a file and line
warning. An unparseable file keeps its last known good contents during reload;
when no good copy exists, it is ignored and the error is logged. Files are
loaded in byte-wise filename order, with later values winning. The startup log
lists loaded drop-ins, and debug logging identifies overridden keys without
logging secret values. Config files use mode `0600` and `server.d/` uses mode
`0700`.

### Vulnerability data sources

`data.cve.source` is the base URL for NVD JSON 2.0 data feeds and defaults to
`https://nvd.nist.gov/feeds/json/cve/2.0`. The server downloads annual feed
metadata and compressed files plus the rolling `modified` feed. It does not
use the NVD API and has no NVD API key setting. Verified uncompressed feeds are
cached below `{data_dir}/security/cve/feeds/`; the merged database is
`nvd.json`.

Trivy updates are disabled by default. Set `data.trivy.enabled: true` to turn
them on. `data.trivy.source` defaults to
`ghcr.io/aquasecurity/trivy-db:2`. The source is an OCI image reference whose
Trivy database layer is extracted into `{data_dir}/security/trivy/`. Its
`metadata.json` `NextUpdate` value controls when the next pull is needed.

The first configuration load saves separate randomized schedules for
`geoip_update`, `blocklist_update`, `cve_update`, and `update_check` in
`server.yml`, between 03:00 and 05:59. GeoIP runs on Sunday; the other three
run daily. Existing operator schedules are retained.

### File ownership

Any non-credential setting may be kept in `server.yml` or in a drop-in. Drop-ins
are optional; choose descriptive names such as these when they help organize
operator-managed configuration:

| File | Settings |
|------|----------|
| `branding.yml` | `branding`, `seo`, `web.ui` |
| `web.yml` | `web.*` except `web.ui`; CORS, CSRF, URL detection, compression, and health checks |
| `pages.yml` | `page` |
| `i18n.yml` | `i18n` |
| `contact.yml` | `contact` |
| `privacy.yml` | `privacy`, `compliance`, `tracking` |
| `security.yml` | `security`, `limit`, `geoip`, `token`, and `data.*` |
| `logging.yml` | `logging` |
| `metric.yml` | `metric` |
| `notifications.yml` | `notify` |
| `tor.yml` | `tor` |
| `i2p.yml` | `i2p` |
| `maintenance.yml` | Maintenance, scheduler, update, backup, restore, import, and top-level `cli` settings |
| `app.yml` | Other project-defined settings |
| `secrets.yml` | Credentials only; managed by the server |

The server creates `server.yml` and `secrets.yml` on first run and never
creates a drop-in. This project enables a destructive reset at startup for
installations whose recorded specification version is older than the cutoff in
`AI.md`. The reset drops application tables from remote and SQLite databases;
remote databases and their non-application tables remain. SQLite files and
journals inside app-owned directories are deleted with those directories, while
an external configured database path is left untouched. It clears data, cache,
log, backup, and configuration contents. It
preserves database connection settings, `{config_dir}/ssl/`, the config and
data `tor/` and `i2p/` directories, and the audit log files and directory. It
makes no backup, asks for no confirmation, and cannot be undone. Operators
must reconfigure all other settings after the reset. Configured config, data,
cache, log, database, and backup paths outside the app-owned tree remain
untouched and are named in one warning. Older configuration names, file
layouts, database schemas, and data formats are not migrated. The header on a
new `server.yml` is documented in AI.md; edits to an existing file preserve
its own header.

The server holds a shared advisory lock at `{config_dir}/instance.lock` for
its full process lifetime. A stale installation must acquire that lock
exclusively before reset; if another server is running, startup stops with an
already-running error. Reset keeps the lock file and writes the current
`server.spec_version` after wiping the installation, so an interrupted wipe
remains stale and can be retried safely.

A secret operator-set in `server.yml` or a drop-in is moved to
`secrets.yml` on startup under the credential hand-off rules. Other settings
are never moved between files.

The loader reads YAML files directly in `server.d/` and reads symlinked files
through their links; `server.d/` may itself be a symlink. Hidden
files, backup files, other extensions, and subdirectories are ignored. The
watcher observes `server.yml`, `server.d/`, and `secrets.yml`; changes are
re-merged, and malformed files retain their last good content. Branding assets
are stored under `{data_dir}/assets/` and watched for changes.

### Audit log access

System-mode deployments can grant one existing group read-only access to the
compliance audit log through `server.d/logging.yml`:

```yaml
logging:
  audit_log:
    file: audit.log
    group: auditors
```

The filename must be a single file name inside the log directory; path
separators and traversal names are rejected. Startup reads only the group
setting before dropping privileges. With a valid group, the log directory is
`2750` and the configured audit file is `0640`; unrelated log files are not
recursively changed. An unknown group leaves the audit log private and
produces one warning. Without a group, system-mode audit files remain `0600`.
User-mode deployments keep the log directory at `0700` and the configured audit
file at `0600`.

### Remote log delivery

Remote delivery is optional and disabled by default. Local files remain the
canonical record. Loki and syslog use independent bounded queues, retry
transient failures, and redact configured credentials before forwarding.
Queue overflow drops the newest event and increments a drop counter. Debug
events are excluded unless the individual sink enables its switch:
`logging.syslog.debug` for syslog and `metric.loki.debug` for Loki. These
switches are independent and default to `false`.

```yaml
logging:
  syslog:
    debug: false
metric:
  loki:
    debug: false
```

```yaml
logging:
  syslog:
    enabled: true
    debug: false
    address: logs.example.com
    transport: tls
    tls:
      verify: true
      ca: collector-ca.pem
metric:
  loki:
    enabled: true
    debug: false
    url: https://logs.example.com/loki/api/v1/push
    tenant: production
    environment: production
```

Store Loki bearer or Basic credentials in `secrets.yml` using
`metric.loki.push_token`, or `metric.loki.user` and
`metric.loki.password`. Never put credentials in `metric.loki.url`. Loki push
URLs must end in `/loki/api/v1/push`; labels are restricted to low-cardinality
service and environment values. HTTPS is recommended for Loki; plain HTTP is
accepted only for loopback or private-network addresses. A hostname is accepted
only when every resolved address is loopback or private, and lookup failures
disable Loki delivery. Syslog supports
UDP (port 514), octet-counted TCP (port 514), and TLS (port 6514). TLS verifies
the peer by default, requires TLS 1.2 or newer, and can use an optional CA and
mutual TLS client certificate. TLS files are resolved under
`{config_dir}/ssl/`, the private key is mode `0600`, and backups preserve
referenced files at their configured paths. Plain UDP/TCP do not authenticate
or encrypt the collector connection.

The server generates `metric.loki.status_token` in `secrets.yml` for the
read-only Loki delivery-status endpoint. It is separate from the push token.

Audit logging is required and has no switch. Every event category is recorded;
per-token usage events are disabled. The supported `logging.audit_log.*` file,
format, rotation, retention, masking, and access settings are documented below.

## Compliance standards and audit retention

All standards are disabled by default in `compliance` under
`server.d/privacy.yml`. Enabling GDPR, CCPA, HIPAA, SOC 2, PCI-DSS, or ISO 27001
enforces its minimum audit retention even when the configured audit retention
is shorter or count-based. The strictest enabled minimum applies: one year for
GDPR, CCPA, SOC 2, and PCI-DSS; three years for ISO 27001; and six years for
HIPAA. A longer age-based retention or `forever` remains in effect. Compliance
mode also requires encrypted backups, so configure
`backup.encryption.password` in `secrets.yml` before enabling a standard.

Operators can run `casman --maintenance compliance report` to inspect enabled
standards, effective audit retention, aggregate data counts, recent compliance
events, the latest backup, and audit-chain integrity. Owner data export and
deletion use `casman --maintenance data export` and
`casman --maintenance data delete`; see the [CLI reference](cli.md#data-export-deletion-and-compliance-report).

## Interface languages

The interface catalogue is embedded in both the server and CLI. Configure the
automatic server-language fallback and the languages shown in Preferences with
`i18n`:

```yaml
i18n:
  default_language: en
  available_languages: [en, es, fr, de, it, ar]
```

The available language codes must name embedded catalogues. English remains
available as the last fallback. Requests resolve `?lang=`, the `lang` cookie,
the best `Accept-Language` match, then `default_language` and English.
Unsupported explicit `?lang=` values silently use English. The CLI language is
selected separately with `--lang`, then `defaults.lang` in `cli.yml`; when that
setting is `auto` or unset, the CLI checks `LC_ALL` before `LANG`. Unsupported
language values silently fall back to English.

Server-rendered pages and email notifications use the process `TZ` environment
variable as an IANA timezone, defaulting to `America/New_York` when unset or
invalid. Requests served through the trusted Tor listener always receive UTC
timestamps. CLI and TUI timestamps use the client machine's local timezone.
Locale date, time, number, percentage, and currency formatting comes from the
embedded language catalogue and CLDR formatting data.

The MCP help page includes built-in project guidance for casman's search, page
retrieval, and comparison tools. An operator may extend it with
`page.help.mcp` in `server.yml` or any drop-in. The server does not
create a drop-in for this default; an empty value uses the built-in guidance.

```yaml
# Optional operator-authored drop-in, for example server.d/help.yml
page:
  help:
    mcp: |
      ### casman catalog

      Use the registered `getSearch` tool to find manual pages and `getCompareName` to compare stored platform versions.
```

Operator-authored help content may be one Markdown string for every language
or a language map in `server.yml` or a drop-in. A map selects the resolved request
language, then its `default` entry; if neither is present, the built-in help
remains available. The same selected content is returned by the help API.

```yaml
# Optional operator-authored drop-in, for example server.d/help.yml
page:
  help:
    content:
      en: "Search with `GET /api/v1/search?q=ls`."
      es: "Busca con `GET /api/v1/search?q=ls`."
      default: "Browse and search the public manual-page catalog."
```

`web.csrf` controls browser-form double-submit validation. It is enabled by
default; `secure: auto` marks the CSRF cookie Secure only for effective HTTPS
requests. `exempt_paths` accepts frontend path globs for operator-declared
callbacks. API and compatibility routes stay outside this middleware.

The public report form uses a built-in challenge by default. An operator may
select a clearnet provider in `server.yml` or a drop-in; provider credentials are kept
in `secrets.yml`:

```yaml
# Optional operator-authored drop-in, for example server.d/contact.yml
page:
  contact:
    enabled: true
    # Accepted values: simple, recaptcha, or hcaptcha.
    captcha: hcaptcha
    captcha_site_key: "provider-site-key"
```

```yaml
# secrets.yml
page:
  contact:
    captcha_secret_key: "provider-secret-key"
```

Selecting `recaptcha` or `hcaptcha` requires both keys. If either is missing,
the application logs a warning and starts with the built-in challenge. Provider
verification fails closed and has a short timeout. The form also carries a
simple challenge inside `<noscript>` for browsers without JavaScript, and the
API form descriptor includes the same fallback. Requests served over Tor or
I2P always use the built-in challenge and do not contact clearnet providers.
When selecting a third-party provider, update the privacy page's third-party
service disclosure to describe the provider and data sent.

Contact antispam thresholds are fixed in code and are not configurable: five
submissions per IP, three per email, 60 globally per hour, a three-second
minimum fill time, a 12-hour form token, ten links, markup rejection, three
strikes before a 24-hour ban, a review delay of two to 900 seconds, and a
24-hour duplicate window.

Browser reporting and response security headers are configured under `web` in
`server.d/web.yml`. Both weighted report windows apply to every attempt across
all report types and are shared through the configured rate-limit backend:

```yaml
web:
  csrf:
    enabled: true
    secure: auto
    exempt_paths: []
  ui:
    theme: dark
    accent: ""
  reports:
    rate_limit_per_minute: 60
    rate_limit_per_ip_burst: 10
  hsts:
    enabled: true
    max_age_seconds: 63072000
    include_subdomains: true
    preload: true
  csp:
    enabled: true
    mode: enforce
    script_src_extra: "https://widgets.example"
    reports_enabled: true
    reports_sample_rate: 1.0
  headers:
    coop: unsafe-none
    coep: unsafe-none
    corp: cross-origin
    origin_agent_cluster: true
    cross_domain_policies: none
    dns_prefetch_control: ""
    honor_sec_gpc: true
    honor_dnt: false
    sec_fetch_validation: true
    server_timing_in_debug_only: true
    clear_site_data:
      on_token_revocation: true
      on_consent_withdrawal: true
      execution_contexts: false
    nel:
      enabled: true
      max_age_seconds: 2592000
      include_subdomains: true
      sample_rate: 1.0
```

The minute ceiling uses a 60-second window; the burst ceiling uses a 10-second
window. Each identity is derived from the client IP with an installation-keyed
HMAC. Requests that exceed either ceiling receive an empty `429` response and
`Retry-After`. HSTS is sent only on effective HTTPS requests; set its max age
to zero to disable it. CSP mode accepts `enforce` or `report-only`; development
mode defaults to report-only unless `web.csp.mode` is explicitly set to
`enforce`. Add sources per directive with `*_src_extra` and replace a directive
with its matching `*_override` value. `web.headers.nel.sample_rate` controls
reported network failures; zero disables NEL reporting by sample, while
`enabled: false` removes the NEL policy and endpoint advertisement.
`web.csp.reports_sample_rate` samples logged CSP violations; supported browser
report requests still receive the same empty `204` response.

`web.headers.server_timing_in_debug_only` defaults to `true`. The server emits
`Server-Timing` with database, template-render, and total request durations only
when debug behavior is enabled outside production. Set it to `false` to omit
the header even in debug mode; production responses always remove it.

`web.ui.theme` sets the default visitor theme (`dark`, `light`, or `auto`) when
no preference cookie is present. `web.ui.accent` accepts `#RRGGBB`; invalid
values are ignored with a warning. The server derives dark and light accent
colors that meet 4.5:1 contrast and serves them with toast timing in the always
generated `/static/css/runtime.css` stylesheet.

## Privacy consent

The server renders the consent banner on public pages until a valid
`cookie_consent` cookie exists. Accept and decline forms submit to
`POST /server/consent`; the banner's Manage Preferences dialog saves granular
choices to the same route. When JavaScript is unavailable, its link opens
`/server/privacy#cookie-preferences`, where the same CSRF-protected save form
is available. The preferences page also keeps those controls available after
the banner is dismissed.
Configure the banner under `privacy.consent` with `message`,
`message_if_sold`, `policy.text`, `policy.url`, `policy.version`, button labels,
and preference-link settings. `show_until_acknowledged: false` is invalid and
resets to `true`. `privacy.cookies.preferences_enabled` and
`privacy.cookies.analytics_enabled` control whether those categories are
offered. Their descriptions come from the request-language catalogue.
`web.headers.honor_sec_gpc` defaults to honoring `Sec-GPC: 1`; the opt-out is
audited and optional preference cookies are suppressed. `honor_dnt` defaults
to false and enables the same behavior for `DNT: 1` when set to true.

```yaml
server:
  address: "[::]"
  port: "64580"
  fqdn: ""
  mode: production
  api_version: v1
debug:
  pprof: true
  log_queries: true
  log_cache: true
  log_bodies: false
  max_body_log_size: 10KB
  block_profile_rate: 1
  mutex_profile_fraction: 1
  runtime_endpoints: true
db:
  driver: sqlite
  url: "{data_dir}/db/db"
  pool:
    max_open: 25
    max_idle: 5
    max_lifetime: 5m
    max_idle_time: 1m
  cache:
    type: memory
    url: ""
    host: localhost
    port: 6379
    username: ""
    password: ""
    db: 0
    tls: false
    tls_skip_verify: true
    tls_ca: ""
    tls_cert: ""
    tls_key: ""
    pool_size: 10
    min_idle: 2
    timeout: 5s
    prefix: casman:
    ttl: 1h
  ssl:
    enabled: false
    min_version: TLS1.2
    cert: ""
    key: ""
    data_dir: ""
    letsencrypt:
      enabled: false
      email: ""
      challenge: http-01
      staging: false

```

All non-credential settings may be written in `server.yml` or a drop-in. The
`server` section contains only node identity and listener settings; database,
cache, SSL, and debug use their own top-level sections. Debug endpoints remain
off unless the run explicitly
enables them with `--debug`, `DEBUG=true`, or `MODE=debug` (unless `DEBUG` is
explicitly set to false). Every enabled `/debug/*` route requires the operator
token as a Bearer credential. `debug.pprof` gates pprof routes and
`runtime_endpoints` gates runtime diagnostics; query, cache, body logging, and
profiling settings apply only while debug is enabled. Unavailable debug JSON
responses use the resolved request language. Branding and SEO belong
in any configuration layer, including `server.yml` and drop-ins. Descriptive
drop-in filenames such as `branding.yml`, `web.yml`, `security.yml`,
`pages.yml`, `maintenance.yml`, and `notifications.yml` are conventions only;
each may contain any setting. The `server.fqdn` field is an
operator reference value; public URL and email identity use the runtime FQDN
resolver and never fall back to `localhost`. Credentials belong in
`secrets.yml`. Every file uses the same dotted YAML paths as the merged
configuration.

## Public WebUI toasts

Visitor-facing toast placement and dismissal timing belong in
`notify.webui` in `server.d/notifications.yml`:

```yaml
notify:
  webui:
    position: top-right
    duration: 3
    warning_duration: 5
```

`position` accepts `top-right`, `top-left`, `bottom-right`, or `bottom-left`.
`duration` controls success and info toasts; `warning_duration` controls
warnings. A duration of `0` leaves that toast visible until dismissed. Error
toasts always require manual dismissal. Configuration changes update the
runtime stylesheet and asset stamp without storing visitor notification state.

## Email notifications

Configure the SMTP relay and sender under `notify.email` in
`server.d/notifications.yml`. `SMTP_*` environment variables override matching
file settings. The SMTP password is stored in `secrets.yml`; do not put it in
the notification area file.

```yaml
notify:
  email:
    smtp:
      host: ""
      port: 587
      username: ""
      tls: auto
    from:
      name: ""
      email: ""
    reply_to: ""
    events:
      startup: false
      shutdown: false
      backup_complete: false
      backup_failed: true
      ssl_expiring: true
      ssl_renewed: false
      ssl_renewal_failed: true
      security_alert: true
      ip_blocked: false
      scheduler_error: true
      update_available: false
      update_installed: true
      update_failed: true
      update_staged: true
```

Each `events` value controls delivery of that event's email. Operator
notifications use `contact.admin.email`; an empty address or unavailable
SMTP relay means no notification email is sent.

## Contact email addresses

Contact addresses use the startup FQDN resolver. The defaults are
`webmaster@{fqdn}` for operator mail, `security@{fqdn}` for vulnerability
reports, `abuse@{fqdn}` for abuse reports, and `postmaster@{fqdn}` for
mail-system problems. Configure them under `contact` in `server.yml` or a
`server.d` drop-in:

```yaml
contact:
  admin:
    email: webmaster@example.com
  security:
    email: security@example.com
  abuse:
    email: abuse@example.com
  general:
    email: ""
  postmaster:
    email: postmaster@example.com
```

An empty admin address uses the `webmaster@{fqdn}` default. Empty security,
abuse, or postmaster addresses opt out of that role's direct address and use
the fallback defined for the role; the admin address is never shown publicly.
General contact is empty by default. If the startup FQDN cannot be resolved,
the role-address defaults remain empty and mail to those roles is skipped;
their configured webhook transports remain available. `contact.postmaster.email`
is never public and has no webhook settings.

## Role webhooks

Contact notification roles may each have multiple signed webhook transports.
Webhook URLs and sibling signing secrets belong only in `secrets.yml`; the
server generates a missing 32-byte signing secret at startup and writes it
atomically with mode `0600`. A supplied secret is preserved. Built-in
transports are `telegram`, `discord`, `slack`, and `generic` (raw JSON POST to
an HTTPS URL). An additional transport exists only when `IDEA.md` declares it
by name and its adapter is implemented; undeclared `webhooks_*` keys are
ignored with one warning naming the key.

For example, configure a security webhook in `secrets.yml`:

```yaml
contact:
  security:
    webhooks_generic: https://hooks.example.invalid/security
    webhooks_generic_secret: ""
```

The empty secret is generated before the server serves requests. Copy its
value from `secrets.yml` to the receiving service. Never publish webhook URLs
or signing secrets in API responses, logs, screenshots, or support messages.
Security webhooks carry only a report summary, tracking ID, component, and the
maintenance command used to read the encrypted report. Other contact webhooks
carry a short event summary; sender details and message bodies are sent only
through the configured email path.

Each role falls back per transport: security to admin, abuse to general then
admin, general to admin, and privacy submissions to general then admin.
Every webhook request includes an HMAC-SHA256 signature, a per-attempt Unix
timestamp, a stable UUIDv7 delivery ID, an event name, and the project
User-Agent. Non-2xx responses are retried after 1 minute, 5 minutes, 15
minutes, 1 hour, 6 hours, and 24 hours; the delivery is then dropped. Delivery
state survives restarts. Failure logs omit URLs and response bodies and are
limited to one line per role and transport each minute.

Database and disk checks have their own settings and are enabled by default.
The database task probes the write and read handles every minute and sends a
notice after three consecutive failures, then at most once every 24 hours
until recovery. The disk task checks the filesystems holding the data, log,
and backup directories every five minutes; it sends one notice per volume at
85% use and repeats at most every 24 hours. Disk recovery is recorded when use
falls five percentage points below the configured threshold. These checks can
be adjusted in the same area file:

```yaml
notify:
  database_error:
    enabled: true
    failures: 3
    repeat: 24h
  disk_low:
    enabled: true
    threshold_percent: 85
    repeat: 24h
```

Their cadence is configured under `scheduler.database_check` and
`scheduler.disk_check` in `server.d/maintenance.yml`; defaults are
`@every 1m` and `@every 5m`, respectively.

Email templates are embedded and can be overridden with files in
`{config_dir}/template/email/`. Name each override `{template}.txt`; for
example, `backup_failed.txt`. Valid overrides are loaded when each message is
sent, so edits apply without restarting the server. An invalid override is
ignored and the embedded default is used. Templates use `Subject: ...`, a
`---` separator, and `{variable}` placeholders.

Built-in template names are `security_alert`, `security_report_ack`,
`security_report_status` (status changes and CVE assignment), `backup_complete`, `backup_failed`, `ssl_expiring`,
`ssl_renewed`, `ssl_renewal_failed`, `scheduler_error`, `startup`, `shutdown`,
`disk_low`, `database_error`, `update_available`, `update_installed`,
`update_failed`, `update_staged`, `maintenance_recovered`, and `test`.

Embedded defaults are translated into `i18n.default_language` before
rendering, with English used when a translation is unavailable. A valid
operator-authored override is sent verbatim and is not translated.
Server notification defaults include the application name, resolved FQDN, and
application URL where applicable. Security alerts include the event, source IP,
and details; SSL renewal failures include days until expiry and the next
scheduled retry. The `maintenance_recovered` template also supports
`{recovery_cause}`, localized as automatic self-healing or an operator restart.

An empty SMTP host enables upstream autodetection. Email stays disabled when
no relay is available or the runtime FQDN cannot be resolved. A configured
relay is checked at startup and retried after notification settings reload.

The maintenance area controls the server release channel, scheduled update
policy, CLI release publication, and the minimum client version accepted by
the server:

```yaml
maintenance:
  self_healing:
    retry_interval: 30s
    max_attempts: 0
  cleanup:
    disk_threshold: 90
    log_retention_days: 7
  notify:
    on_enter: true
    on_exit: true
update:
  branch: stable
  auto_install: false
  defer_days: 0
  cli_min_version: ""
cli:
  binary_download:
    dir: "{data_dir}/cli"
    require_auth: false
```

Database connection and write failures, plus required configuration and
storage path read/write failures, enter maintenance. The server keeps health
checks available and rejects writes with `503`; reads continue where the
remaining dependencies can serve them. Filesystem probes cover `server.yml`,
`server.d/*`, and configured config, data, database, log, backup, SSL, and
security directories. Health reports filesystem incidents under `checks.disk`
and keeps the database result independent.

When a configured volume reaches `cleanup.disk_threshold`, maintenance cleanup
removes managed log archives older than `cleanup.log_retention_days` and
backups beyond the configured backup retention. EPUB exports are assembled in
memory and leave no persistent temporary directories. Cleanup logs the space
recovered and does not move application data to a different directory.

Self-healing retries every `retry_interval` (a positive Go duration; default
`30s`). `max_attempts: 0` retries forever. A positive cap stops retries after
that many failed attempts; health then reports `exhausted: true` and an
operator must resolve the cause and restart the server. Changes to the retry
interval and cap apply when configuration reloads.

`notify.on_enter` sends a maintenance notice, and `notify.on_exit` sends a
localized recovery notice after self-healing or a successful restart.

`branch` accepts `stable`, `beta`, or `devel` (`daily`, `rolling`, `dev`, and
`development` are normalized to `devel`). Scheduled checks only install when
`auto_install` is true; `defer_days` delays stable and beta releases from
scheduled checks and ranges from 0 to 365. Manual update checks and installs
ignore the defer window. A normal user account receives an update notice
without automatic replacement.

With debug enabled, request logs include sanitized request metadata. Request
and response bodies are omitted unless `debug.log_bodies` is true; then
only bounded JSON or form bodies are logged, with sensitive fields and token
values redacted. Unsupported and invalid body formats are omitted. SQL logs
never include bound parameter values and redact quoted literals. Cache keys are
hashed before they reach the log.

Existing installs below the reset cutoff are reset during server startup.
Operators must reconfigure all settings other than the preserved database
connection settings.

`server.api_version` defaults to `v1`; set it to a positive version such as
`v2` to move the canonical API routes, OpenAPI document, MCP endpoint, and
generated links to `/api/v2`. Keep the CLI's `server.api_version` setting in
`cli.yml` in sync with the server.

`cache.type` defaults to `memory`; choose `none`, `valkey`, or `redis`
to change it. For an external cache, configure either `url` or the host,
port, credentials, and database fields. `rediss://` and `valkeys://` URLs
enable TLS; `tls_ca`, `tls_cert`, and `tls_key` name files in
`{config_dir}/ssl/`. A cache URL takes precedence over individual connection
fields. Rate-limit counters remain in SQLite unless an external cache is
selected.

`limit` in `server.d/security.yml` configures per-IP or per-Bearer-token
read and write windows, a health endpoint window, a stricter owner-token action
window, and an absolute burst ceiling per IP or valid Bearer token. Repeated invalid Bearer credentials are
counted per IP and lock that IP out for the `auth_failures.window` duration
after `auth_failures.requests` failures. Windows are seconds.

`limit` belongs at the top level of `server.d/security.yml`:

```yaml
limit:
  max_body_size: 10MB
  max_active_requests: 128
  timeout:
    read: 30s
    write: 30s
```

Body-size values use byte units (`B`, `KB`, `MB`, `GB`, or `TB`) with 1024-based
scaling. Missing, malformed, zero, and negative values use the defaults above
and emit a warning when explicitly configured. Omit `max_active_requests` to
use `max(32, min(4096, logical CPUs × 64))`; valid overrides range from 1 to
65,536. At the active request ceiling, new work receives `503 Service
Unavailable` and `Retry-After: 1` immediately, without waiting in a queue.
Changes to any `limit.*` setting gracefully replace the active HTTP server on
its existing listener and drain existing requests without a restart.
The only configurable timeout keys are `limit.timeout.read` and
`limit.timeout.write`, used by `standard` routes. The server allows 10 seconds
for headers, 120 seconds for idle keep-alive connections, and 60 seconds
without transfer progress; these values are fixed. Upload, download, and
stream routes have no total deadline. One client may hold up to eight such
transfers at once, counted by token owner when authenticated or by client IP
otherwise; allowlisted clients are exempt.

Site-wide announcements are configured in `server.d/web.yml` under
`web.announcements`. Active messages render above the site header; `start` and
`end` are optional UTC RFC 3339 timestamps. Dismissals are stored in the
visitor's `dismissed_announcements` cookie. A message can be shown again by
changing its `id` or clearing that cookie.

```yaml
web:
  announcements:
    enabled: true
    messages:
      - id: maintenance-2026-12
        type: warning
        title: Scheduled maintenance
        message: The service will be unavailable during the maintenance window.
        start: "2026-12-10T02:00:00Z"
        end: "2026-12-10T03:00:00Z"
        dismissible: true
```

Types are `info`, `warning`, `error`, and `success`; omitted types default to
`info`. Invalid entries and duplicate IDs are ignored with a warning.
Each message ID is required, unique within the list, and 1–64 characters from
`a-z`, `0-9`, and `-`. Missing, malformed, and duplicate IDs are skipped with
one warning that identifies the message position.
Dismissal uses a server-rendered form, so it works without JavaScript. The
form is omitted on `/server/preferences` to preserve that page's form contract.

`web.llms.include_endpoints` controls whether `llms.txt` lists API operations
(default `true`). `include_schemas` adds the available parameter and response
details. Up to ten `custom_sections` may be appended; each section has a title
of 1–80 characters and Markdown content of at most 4096 characters. HTML is
escaped, and links may use HTTPS or relative paths.

Branding and SEO settings may be placed in `server.yml` or any drop-in. For
example, an operator may use `server.d/branding.yml`:

```yaml
branding:
  title: casman
  tagline:
    en: Universal Man Pages
    es: Páginas de manual universales
  description:
    en: Browse the verified Linux and DragonFly BSD manual page catalog.
    es: Explora el catálogo verificado de páginas de manual de Linux y DragonFly BSD.
  logo: ""
  favicon: ""
seo:
  keywords: [manuals, man pages]
  author: apimgr
  og_image: ""
  twitter_handle: ""
  title_separator: " - "
  meta_tags: {}
  canonical: ""
  noindex: false
  opengraph: {enabled: true, type: website, site_name: ""}
  twitter: {enabled: true, card: summary_large_image, creator: ""}
  verification: {google: "", bing: "", yandex: "", baidu: "", pinterest: "", facebook: "", custom: []}
```

`branding.title` controls the visible application name. `tagline` and
`description` accept one string for every language or a map keyed by configured
language codes. A map resolves the request language, configured default,
English, then its first configured entry; unsupported keys are ignored with a
warning. The tagline may appear as visible branding. The description is used
for page metadata, the manifest, `llms.txt`, and health data, not as About page
content.
`seo` controls keywords, author, the canonical URL prefix, OpenGraph
and Twitter cards, custom meta tags, noindex mode, and search-provider
verification tags. Unknown or unsafe meta names and invalid verification
values are ignored; verification content is HTML-escaped. Unlisted and
private pages default to `noindex,nofollow`, while the public home, browse,
search, page, and informational routes are explicitly indexable. Setting
`seo.noindex: true` marks every HTML page noindex and emits the matching
`X-Robots-Tag` header.

`branding.content.header` optionally adds a sanitized HTML fragment as
the final child of the shared header. `branding.content.footer` adds a
sanitized fragment immediately before the standard application footer. Both
fragments are HTML-only, appear across the shared page shell, and can be
localized with language keys and a `default` value:

```yaml
branding:
  content:
    header:
      format: html
      body: '<p class="brand-note">Example service</p>'
    footer:
      format: html
      body: '<p>Powered by <strong>Example</strong></p>'
```

Header fragments allow only the documented formatting, link, and image
elements. Scripts, forms, event handlers, inline styles, unsafe URLs, and the
`/server/contact` route are stripped. Both fragments expand supported project
variables, including the project name and version. An empty or absent fragment
uses the built-in page chrome without additional branding.

`branding.content.about`, `privacy`, and `terms` customize the public
information pages. About and Privacy content extends
the built-in page; Privacy content appears after the rights and consent
controls and before Contact. Terms content replaces the built-in terms. Each
entry accepts `md` (the default), `html`, or `txt`; header and footer remain
HTML-only. Markdown and HTML headings are shifted down two levels so the page
keeps its heading hierarchy. Content is sanitized before rendering, supports
the project name and version placeholders, and is limited to 256 KiB per
localized body. Unsupported formats and oversized bodies are ignored, leaving
the built-in content in place.

Use one body string for every language or a language map. A map selects the
resolved request language, then `default`, then the built-in content:

```yaml
branding:
  content:
    about:
      format: md
      body:
        default: "Operated by the Example team."
        fr: "Géré par l'équipe Example."
    privacy:
      format: md
      body: "Deployment contact: privacy@example.test"
    terms:
      format: md
      body: "These terms apply to this deployment."
```

The About and Terms APIs return the selected source content and its format.
The Privacy API returns structured deployment privacy facts; the HTML Privacy
page includes the configured extension.

`branding.logo`, `branding.favicon`, and
`seo.og_image` accept a filename in `{data_dir}/assets/`, an HTTPS
URL, or a bounded image data URI. Local files are limited to 2 MiB and must
use an allowed image extension. Remote images are fetched server-side with
public-address and redirect validation, a 10 MiB limit, and a 30-second
timeout; only validated raster formats are accepted. They are served from a
private local cache and refreshed after 24 hours. A failed refresh keeps the
last cached image; without a cached copy, the embedded favicon is used. Local
SVG files and SVG data URIs are accepted only by the bounded, static SVG
rasterizer; scripts, event attributes, external references, XML directives,
and unsupported elements are rejected. Remote SVG remains disabled. Original
SVG assets are served as images, and resized variants are PNGs. Raster logos
generate 50 px and 200 px variants, favicons generate 16, 32, 48, 180, 192,
and 512 px square variants, and OpenGraph images generate a centered 1200 by
630 variant. Generated variants are cached locally.

## Privacy settings

`privacy` in `server.d/privacy.yml` describes the deployment's data
handling. `privacy.data.sold` defaults to `false`; when it is `true`,
the privacy page and preferences page show a CCPA opt-out control. Both forms
update the same browser-local `ccpa_opt_out` cookie through a CSRF-protected
POST. The value is not part of preference export or the preference API.

The privacy page also reports the configured cookie categories, data-sharing
conditions, retention statement, and third-party services. These values are
available from `/api/v1/server/privacy` as structured JSON. Set
`contact.dpo.name` and `contact.dpo.email` to publish a Data
Protection Officer contact. The public email falls back to
`contact.general.email`; it never falls back to the administrator email.
The `/server/dpo` page and the privacy page use this same public contact. If no
public email is configured, those pages link to `/server/security`. See
[`docs/security.md`](security.md) for the consent, cookie, and privacy-signal
behavior.

## IP and domain blocklists

Configure blocklists in `server.d/security.yml`:

```yaml
security:
  blocklists:
    enabled: true
    auto_update: true
    action: reject
    reject_message: ""
    log_blocked: true
    extra_sources:
      - id: example_domains
        type: domain
        url: https://example.org/domains.txt
        format: auto
        enabled: true
```

The built-in `firehol_level1` source is always included when enforcement is
enabled. Extra source IDs must be unique lowercase names; source types are
`ip` or `domain`, and formats are `auto`, `plain`, `cidr`, or `hosts` (`cidr`
and `hosts` are IP-only). URLs must use HTTPS. Downloads are limited to 64 MiB
transferred and 256 MiB expanded. Sources refresh daily, with a one-hour
per-source attempt throttle and a 72-hour freshness limit. Failed updates keep
the last good file and report a degraded source check without preventing
startup. `auto_update: false` disables scheduled refreshes but does not prevent
the first download of a missing source. `action: drop` closes matching
connections; `reject` returns 403. See [Security](security.md) for filtering
and domain-matching behavior.

## Trusted proxies

`proxy` is a node setting in `server.yml`:

```yaml
proxy:
  additional:
    - 198.51.100.0/24
    - edge.internal.example
  client_ip_header: auto
```

Loopback, private, unique-local, and link-local proxy networks are trusted by
default, along with the `/24` or `/64` containing a specific configured listen
address. `additional` accepts individual IPs, CIDRs, and DNS names; DNS results
are loaded at startup and refreshed every five minutes. `client_ip_header`
is `auto` (the first present header in the documented order) or a pinned
`X-Forwarded-For`, `Forwarded`, `CF-Connecting-IP`, `True-Client-IP`,
`X-Real-IP`, or `X-Client-IP` header. Forwarded chains are walked from the
nearest proxy toward the client, skipping only trusted hops, with at most the
rightmost 32 hops examined. Invalid hops stop the walk at the nearest valid
address. Proxy headers from other peers are ignored. DNS refresh failures
preserve the last successful addresses. If the default `[::]` listener cannot
be created because IPv6 is unavailable, the server logs one warning and falls
back to `0.0.0.0`; an explicit IPv4 address remains IPv4-only. See
[Security](security.md) for the trust boundary.

## Secrets

On first startup, the server creates `{config_dir}/secrets.yml` with an
operator token (`server.operator_token`, `adm_` prefix) and an AES-256 encryption key
(`security.encryption_key`). The file is written atomically with mode
`0600`; keep it in the deployment's private configuration storage. The
operator token is printed once to the first-start console output. Later starts
show only its masked suffix. `GET /api/v1/server/auth/check` validates a
presented Bearer token and reports its kind without returning the credential.

An installation below the reset cutoff is reset during server startup. Its
operator must configure a new encryption key and all other current settings;
the reset does not preserve secrets other than database connection settings.

## Startup mode

The server runs in the foreground by default. For a manual Unix start, pass
`--daemon` or set `server.daemonize: true` to detach it from the terminal. The
flag takes precedence over the config setting. Service manager starts and
application containers stay in the foreground, and Windows keeps the process
in the foreground with a warning when daemonization is requested. The setting
is read at startup and requires a restart to change.

## SSL/TLS

Per AI.md PART 15, casman ships built-in Let's Encrypt support and an
encrypted DNS provider credential vault. The wiring is:

- Set `ssl.enabled: true` with a single `server.port` value to serve
  HTTPS on that port. A pair separated by `,` or `:` uses the first port for
  HTTP and the second for HTTPS; HTTP redirects to HTTPS. A falsey first half
  such as `0` or `none` opens only the HTTPS listener. Port `443` selects
  HTTPS-only mode and enables TLS-ALPN-01 by default. The HTTPS listener uses
  a tightened TLS profile (TLS 1.2+, ECDHE+AES/ChaCha20, X25519/P256).
- For an operator-supplied cert, set `ssl.cert` and `ssl.key`. The cert is
  loaded into the in-memory cache at startup and served via SNI.
- For automated issuance, set `ssl.letsencrypt.enabled: true`,
  `ssl.letsencrypt.email` and `ssl.letsencrypt.challenge` to one of `http-01`,
  `tls-alpn-01`, or `dns-01`. Use `staging: true` while testing to avoid
  Let's Encrypt rate limits.
- ACME host names must be bare public host names. Schemes, ports, paths, queries,
  user information and surrounding whitespace are rejected.
- DNS-01 accepts the provider name in `ssl.letsencrypt.dns_provider`
  and the provider's flat credential map in
  `ssl.letsencrypt.dns_credentials` in `secrets.yml`. Credential values
  are encrypted at rest and are never logged.
- A daily scheduler task (03:00) parses each cached cert's `NotAfter` and
  re-provisions any cert with less than 30 days of life remaining. Static
  (non-ACME) certs are inspected too so operators get an early-warning
  log entry before expiry.
- HTTP-01 is answered on the HTTP listener and TLS-ALPN-01 on the HTTPS
  listener. Set `server.port` to a pair such as `"80,443"` or `"80:443"`
  when both listeners are needed, or `"none:443"` for HTTPS only.

## Environment Variables

Directory variables are applied on every startup and use flag, environment,
then platform-default precedence. Listener and mode variables are also read at
startup; their flags take precedence when supplied:

| Variable | Flag | Purpose |
|----------|------|---------|
| `CONFIG_DIR` | `--config` | Configuration files |
| `DATA_DIR` | `--data` | Application and database data |
| `LOG_DIR` | `--log` | Log files |
| `BACKUP_DIR` | `--backup` | Backup files |
| `CACHE_DIR` | `--cache` | Cache files |
| `DATABASE_DIR` | — | SQLite database directory |
| `DOMAIN` | — | Comma-separated host names for generated URLs, own-origin checks, and email identity. Names are validated for the active mode; production rejects IP literals and development-only suffixes, while development permits `localhost` and internal suffixes. `localhost` remains in the own-origin set but is skipped when resolving `{fqdn}`. Invalid entries and overlay-network suffixes are ignored. |
| `HOSTNAME` | — | System/container hostname fallback after `os.Hostname()`; it is read-only input, mode-validated, and never treated as an operator override |
| `PORT` | `--port` | One listener port, an HTTP/HTTPS pair separated by `,` or `:`, or a falsey HTTP half followed by the HTTPS port for HTTPS-only mode |
| `LISTEN` | `--address` | Listener bind address |
| `MODE` | `--mode` | Application mode (`production`, `development`, or `debug`) |
| `DEBUG` | `--debug` | Enable debug behavior independently of application mode |
| `PID_FILE` | `--pid` | PID file path |
| `I2P_ENABLED` | — | Seed `i2p.enabled` on first run only |

The connection and branding variables below are init-only: they seed the
configuration on first run, then the saved file value wins. Edit the files to
change a saved connection. `PORT` and `LISTEN` are read at every startup and
take precedence over saved port and address values unless their CLI flags are
set. `I2P_ENABLED` seeds `i2p.enabled` on first run only; change the saved
setting in `server.d/i2p.yml` afterward.

| Variable | Purpose |
|----------|---------|
| `DATABASE_URL` | Full database connection string; takes precedence over the separate database variables below |
| `DB_TYPE` | First-run database driver: `sqlite` (`sqlite3`), `libsql` (`turso`), `postgres` (`pgsql`, `postgresql`), `mysql` (`mariadb`), or `mssql`; case-insensitive |
| `DB_HOST` | First-run host for a remote database, libSQL hostname, Unix socket, or an absolute path / `file:` URL for SQLite |
| `DB_PORT`, `DB_NAME`, `DB_USER` | First-run database port, name, and username |
| `DB_PASSWORD` | First-run database password; stored only in `secrets.yml` |
| `DB_TOKEN` | First-run libSQL token; stored only in `secrets.yml` |
| `CACHE_URL` | Full `redis://`, `rediss://`, `valkey://`, `valkeys://`, or Unix-socket `unix://` connection string; takes precedence over separate cache variables |
| `CACHE_TYPE` | First-run cache type: `valkey`, `redis`, `memory`, or `none` |
| `CACHE_HOST` | First-run cache host or Unix socket |
| `CACHE_PORT` | First-run cache port; defaults to `6379` when unset |
| `CACHE_DB` | First-run cache database index; defaults to `0` when unset |
| `CACHE_USER` | First-run cache ACL username |
| `CACHE_PASSWORD` | First-run cache password; stored only in `secrets.yml` |
| `APPLICATION_NAME`, `APPLICATION_TAGLINE` | First-run branding title and tagline |

SQLite is the default database. Database settings live under the root `db:`
key. For a remote libSQL/Turso database, set `db.driver: libsql`, provide a
`libsql://` or `https://` URL, and store its token as `db.token` in
`secrets.yml`. A self-hosted
`http://` URL is accepted only for loopback or private-network addresses.
URL tokens (`authToken`, `auth_token`, or `jwt`) move to `db.token` in
`secrets.yml` when no token is already configured, and are removed from the
saved URL. If an explicit secret token already exists, it wins and one warning
names `db.token` without exposing either value. The driver also rejects `tls`
in its URL.
Private CA certificates for HTTPS libSQL endpoints must be in the operating system
trust store; `tls_ca` does not configure the pure-Go libSQL driver. The
`turso` driver name is an alias. Connection-pool settings apply to both drivers;
invalid values use the defaults shown above. Remote libSQL connections are
recycled after at most five seconds to avoid reusing expired Hrana streams.
Local database files are created under `{data_dir}/db/` with owner-only
permissions.

Every remote libSQL/Turso primary uses a local SQLite mirror for reads and
writes during an outage. There is no enable or offline-mode switch. The mirror
includes all standard schema tables except in-memory rate-limit counters;
application secrets remain encrypted in the mirror. Its directory is mode
`0700` and the database file is mode `0600`.

```yaml
db:
  driver: libsql
  url: ${DATABASE_URL}
  cache:
    path: "{data_dir}/db/cache.db"
    sync_interval: 30s
    max_age: 1h
```

The mirror keeps every mirrored table synchronized in the background. While
the remote is reachable, writes go to the remote first and update the mirror;
if that mirror update fails, the remote success remains successful and stale
local rows are removed or marked dirty. If the remote becomes unreachable and
a complete mirror is available, the server enters `degraded` and serves reads
and writes locally. Each local write and its `mirror_journal` entry commit in
the same SQLite transaction. With no complete mirror, the server stays in
maintenance until the remote recovers.

When the remote returns, journal entries replay in sequence order, each in a
separate remote transaction. A local change applies only if the remote row's
`updated_at` still matches the recorded base value; otherwise the remote value
wins and a `database.sync_conflict` audit entry records the table, row key, and
timestamps without storing secret values. After the journal empties, the
server fully refreshes the mirror. Writes receive HTTP `503` with
`details.reason: database_sync` and `Retry-After: 5` during that refresh. The
server leaves degraded mode only after the refresh succeeds.

Other supported process settings include:

```bash
MODE=development
PORT=8080
DEBUG=true
```

## CLI Flags

```bash
casman --port 8080 --mode development --debug
```

| Flag | Description | Default |
|------|-------------|---------|
| `--port` | One port, an HTTP/HTTPS pair separated by `,` or `:`, or `0:8443` / `none:8443` for HTTPS-only mode | Random 64xxx; 80 in an application container |
| `--address` | Listen address | `[::]` |
| `--baseurl` | Public URL path prefix used for routing and generated absolute links | `/` |
| `--mode` | production/development/debug | production |
| `--config` | Config directory | OS-specific |
| `--data` | Data directory | OS-specific |
| `--debug` | Enable diagnostics without changing application mode | false |

`--baseurl` is the public deployment prefix, such as `/manuals`. It scopes
server routes and prefixes generated absolute URLs; trusted reverse-proxy
prefix headers take precedence for request-specific URLs. The setting can be
changed through configuration reload without restarting the server.

## Optional features

The server configuration also supports metrics, GeoIP, backup, Tor, and I2P
settings. GeoIP is always active and starts with country blocking disabled.
Its ASN, country, and IPv4/IPv6 city databases are downloaded from ip-location-db
into `{data_dir}/security/geoip` and refreshed by the weekly scheduler. Missing,
stale, or invalid data degrades GeoIP only; it does not prevent startup or block
requests. `geoip.unknown` and `geoip.tor` each
default to `allow` and can be set to `block`; these policies are independent of
the known-country allow/deny lists. Empty `presets` and
`content_restrictions` maps are operator-authored, with no bundled country
lists. Content IDs use `manpage:` plus the unpadded base64url encoding of the
page name, section, platform, and language joined with NUL bytes. Restrictions
filter matching pages across listings, full-page responses, exports, feeds, and
sitemaps; visible totals and section, platform, and language counts exclude
restricted rows. They cannot grant access. GeoIP country rules can reject
requests but never replace authentication or authorization. The
server also attempts Tor startup when the
`tor` executable is available on `PATH`. I2P is enabled by default in an
application container and disabled on the local platform or a VM; set `i2p.enabled`,
`I2P_ENABLED` on first run, or edit `i2p.enabled` in `server.d/i2p.yml` later.
There is no I2P command-line flag. When enabled, casman manages an
available `i2pd` process or uses a reachable SAM bridge, and stores the
destination key under `{data_dir}/i2p/site/`. Both overlay addresses remain
private by default. Set `tor.publish_address: true` or
`i2p.publish_address: true`
to publish the corresponding address through discovery, health, and the Help
page. See the comments and defaults in `src/config/config.go`. There is no
admin web UI.

Tor address publication is opt-in:

```yaml
tor:
  publish_address: false
```

The I2P settings are under `i2p`. The built-in `enabled` default is
computed from container detection; writing `enabled: false` explicitly turns
the eepsite off even in an application container. `publish_address` defaults to false,
so the address is not included in autodiscovery unless requested.

```yaml
i2p:
  enabled: false
  publish_address: false
  binary: ""
  sam_address: ""
  virtual_port: 80
  inbound_length: 3
  outbound_length: 3
  inbound_quantity: 5
  outbound_quantity: 5
  signature_type: 7
  bootstrap_timeout: 300s
```

`binary` is auto-detected when empty. If `i2pd` is unavailable, the service
uses the external SAM bridge at `sam_address`. Tunnel lengths accept 0–7,
quantities 1–16, `virtual_port` 1–65535, and `bootstrap_timeout` 30–600
seconds. The destination key and eepsite directories are derived from the data
and configuration paths; they are not separately configurable. I2P uses plain
HTTP at its `.b32.i2p` address and does not use TLS or HSTS.

### Metrics

Metrics are served internally at `/server/metrics` and `/server/metrics/{service}`.
The root `/metrics` aliases are enabled by default and can be disabled with
`metric.root_alias: false`. Prometheus, Grafana, and Loki each use a
separate Bearer token, generated into `{config_dir}/secrets.yml` on startup.
Keep those credentials private and restrict metrics paths to trusted monitoring
clients at the firewall or reverse proxy. `metric.allow_unauthenticated` is only
for firewalled deployments.

```yaml
metric:
  root_alias: true
  enabled: true
  allow_unauthenticated: false
  include_system: true
  include_runtime: true
```

`/server/metrics/loki` is a read-only delivery-status endpoint for the outbound
Loki sink, not a query or push API. It reports `enabled`, `state`, `queue_depth`,
`last_success_at`, and `last_failure_code`; it performs no network probe and
never returns log content, a target URL, tenant ID, credentials, or raw errors.
Prometheus exposes the cumulative dropped-event count for each remote sink.

When enabled, a system-resource collector samples CPU, memory, and the filesystem
containing the configured data directory every 30 seconds. Runtime metrics use
the Go Prometheus collector. Scheduler metrics report run status, duration,
currently running tasks, and last-run timestamps. Business metrics expose the
catalog page count and successful man-page API requests. These values are also
included in the generated Grafana dashboard.

### CORS

`web.cors` defaults to `"*"`, which allows every origin without credentials.
Use a comma-separated origin list, `fqdn`, or `remote` to enable an allow-list.
List policies also include normalized `DOMAIN` hosts and hosts learned from
trusted reverse proxies. Credentials are enabled when the request origin
matches a list policy. Set `web.cors: ""` to disable CORS headers. The
preflight max age is fixed at 86400 seconds.

```yaml
web:
  cors: "https://app.example.com,https://admin.example.com"
```

### Trusted proxy URL learning

`url_detection.learning` enables request-time domain learning from trusted
reverse proxies. A host is learned after `url_detection.min_samples` requests
within `url_detection.sample_window`; the defaults are `3` and `5m`. Counts
are per host and reset on restart. `url_detection.log_changes` controls
application log entries, and `url_detection.live_reload` controls whether the
learned request-time origin set updates without a restart.

```yaml
url_detection:
  learning: true
  min_samples: 3
  sample_window: 5m
  log_changes: true
  live_reload: true
```
