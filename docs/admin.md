# Server Operations

casman is a read-only public man page service. It has no admin web UI, user
accounts, setup wizard, or admin API endpoints. Configure the node-specific
settings in `server.yml`, shared and feature settings in `server.d/`, and
credentials in `secrets.yml`; environment variables and supported `casman`
command-line flags override the corresponding settings.
Versioned API examples use the default `/api/v1` prefix; `server.api_version`
in `server.yml` controls the canonical versioned routes.

`/server` permanently redirects to `/server/about`. Public information pages
are available at `/server/about`, `/server/dpo`,
`/server/help`, `/server/help/mcp`, `/server/privacy`, `/server/terms`,
`/server/security`, `/server/security/policy`, `/server/security/thanks`, and
`/server/contact`.
Security-report status pages use the private link sent to the reporter at
`/server/security/report/{tracking_id}`; the link token is rate-limited to one
view per UTC day and expires 30 days after the report is closed. Visitors can
save browser-only display and consent preferences at `/server/preferences`,
export or import them at `/server/preferences/sync`, manage bookmarks at
`/server/preferences/bookmarks`, and manage owner and
linked API tokens at `/server/preferences/tokens`. These pages do not change
server configuration or create user accounts.

## Startup output

In foreground mode, startup writes one responsive banner to stdout, followed
by plain log messages on stderr. Its startup date and time use the configured
interface language and server timezone. The banner's public URLs use the first valid
`DOMAIN` entry, then a valid system hostname, a valid `HOSTNAME`, or a public
IP. If no public host resolves, it omits the URL instead of displaying the bind address.
In dual HTTP/HTTPS mode it lists both public URLs. `--color=no` disables ANSI
colors while retaining the terminal layout; `NO_COLOR` selects plain output.
Available Tor and I2P destinations appear as `http://` links because their
overlay networks provide transport encryption.

When first-run setup generates the operator token, the server includes it once
in the startup output only when stdout is an interactive terminal. A service or
container start does not print the token; it remains in the private
`secrets.yml` file for authorized recovery.

## Public status and statistics

- `/server/healthz` is canonical and serves HTML to browsers and supports JSON
  or plain text through content negotiation. `/healthz` is a direct alias when
  `server.healthz.root.enabled` is true.
- HTML and plain-text health labels and maintenance guidance use the request
  language. JSON status and check values remain stable identifiers, while
  maintenance messages use the request language.
- `/api/v1/server/healthz` and `/api/healthz` return health data as JSON.
- `/api/v1/stats` returns embedded database statistics.
- `/server/metrics` and `/metrics` serve Prometheus exposition. The
  `/server/metrics/{prometheus,grafana,loki}` paths, root aliases under
  `/metrics`, and API aliases at `/api/v1/server/metrics` and `/api/metrics`
  use separate Bearer tokens stored in `secrets.yml`.
  Restrict access to monitoring clients. The Loki endpoint returns only local
  outbound delivery status (`enabled`, `state`, `queue_depth`,
  `last_success_at`, and `last_failure_code`); it never exposes log content,
  destination details, or credentials. Prometheus also
  exports system-resource, scheduler, catalog-size, and man-page API request
  metrics, plus Go runtime and garbage-collection totals when enabled; the
  generated Grafana dashboard includes panels for those families.

### Application logs

`log.level` defaults to `info` in production and `debug` in development
or debug mode; an explicit value overrides that mode default. Application and
error records use text or JSON in `server.log` and `error.log`. HTTP requests
use Apache combined, Nginx common, JSON, or the configured custom template in
`access.log`. Sensitive query fields, credential-shaped values, terminal
controls, and ANSI sequences are redacted or removed before file output.
Successful GET health checks are always suppressed; failed health checks are
written to both access and error logs.

Log rotation is built in. Each log can rotate by calendar interval, size, or
both; `keep` accepts a count, an age such as `30d` or `12m`, `none`, or
`forever`. Retained archives can be gzip-compressed. On Unix, `SIGUSR1` reopens
log files after external rotation, `SIGUSR2` writes a safe status summary, and
`SIGHUP` is ignored because configuration files reload automatically.

Optional remote Loki and RFC 5424 syslog sinks deliver selected local log
events asynchronously. Each sink has a bounded queue, redacts configured
secrets, retries transient failures, and drops new events when its queue is
full. Remote delivery never delays an application request. See
[Configuration](configuration.md) for setup and TLS options.

## Configuration and maintenance

See [Configuration](configuration.md) for server, database, TLS, metrics,
backup, GeoIP, and Tor settings. Use the documented CLI flags and maintenance
commands for operations; there is no browser-based administration or
configuration restore page.

When a database connection or write fails, or a required filesystem read or
write fails, the server keeps health checks available and retries recovery.
Write requests receive `503 Service Unavailable`; the health response reports
the cause, retry state, and component check. Retries use
`maintenance.self_healing.retry_interval` (default `30s`) and stop at
`max_attempts` when it is positive (`0` means unlimited). When the cap is
reached, health reports exhausted retries and the audit log records
`server.self_healing_exhausted`; resolve the cause and restart the server.
Maintenance transition events are recorded when a request observes a state
change.
See [API maintenance responses](api.md#maintenance-responses) for response
headers and protocol-specific error bodies.

### Server self-updates

Check for an update without installing it, install the newest release on the
configured channel, switch channels, or restore the saved rollback binary:

```sh
casman --update check
casman --update yes
casman --update branch beta
casman --update rollback
```

The channel is stored in `server.d/update.yml`. Scheduled checks run at a
random saved time between 03:00 and 05:59 and honor `update.defer_days`; manual checks and installs
always use the newest eligible channel release. Automatic installation is
disabled by default. On Unix, only a server that started as root can stage an
automatic install; its supervisor restarts the process to apply it. Windows
services only notify and require a manual update from an elevated prompt.
Manual updates never escalate privileges and require an owned, writable user
installation or an elevated administrator prompt. The verified prior binary
remains in the protected rollback slot until a later update replaces it. For a
system install, the snapshot and metadata sit beside the executable as
`{binary}.previous` and `{binary}.previous.json`, with owner-only permissions;
they are not stored under the service data directory. A user-owned install
stores its snapshot under `{config_dir}/update/rollback/` with a private
directory and file. On Windows, user rollback storage is restricted by ACL to
the owning account, SYSTEM, and Administrators. `--update rollback` verifies
the saved metadata and digest before replacing the installed binary.

`--status` shows the last successful update check from local persisted state.
It reports `unknown` when the result is older than 48 hours or belongs to a
different running version. Update status does not change the health result or
its exit code.

Create a manual backup with `casman --maintenance backup [filename]`. Verify
the newest full backup and any rolling incrementals, including each
incremental's base, without restoring data with
`casman --maintenance backup test`. Pass a file to verify only that archive:
`casman --maintenance backup test backup-file.tar.gz`. Encrypted archives use
`CASMAN_BACKUP_PASSWORD` or an interactive password prompt. The test command
only reads archives and does not change live configuration or database files.
Backups include configuration drop-ins, branding assets, referenced cache TLS
files, external listener certificates, and local SQLite `app_secrets` rows.
The `secrets.yml` copy blanks the operator token and backup encryption
password. Add `--include-ssl` to include the complete SSL directory and
`--include-data` to include all data files:

```sh
casman --maintenance backup --include-ssl --include-data
```

With libSQL/Turso configured, the remote database is not archived; all remote
`app_secrets` rows are included in `app_secrets.json`. Restore applies them
only when the remote database has no secret rows. A SQLite archive seeds an
empty remote database, and restore stages that archive outside the runtime
data directory. If its installation secret or PGP fingerprint differs from
the live remote key material, restore keeps the live keys, logs
`restore.key_material_kept`, and skips the archive's `pgp.*` files.

Restored external listener certificates are placed in the config SSL
directory, and their `ssl` paths are updated. Restored private keys use
mode `0600`.

Restore requires the server service to be stopped and never starts it. After a
successful restore, the CLI prints a start command when it detects a supported
service definition; otherwise it reports that no supported service manager was
detected. An empty first-run database permits restoration, root can restore
after typing the archive confirmation, and the service account must provide the
operator token before that confirmation. Other accounts cannot authorize a
restore with the token.
Root restores also reapply the service account's runtime directory ownership
and required private permissions before reporting success.

### Security reports and OpenPGP keys

Security reports and the instance's encryption keys are managed through the
CLI. Maintenance commands require the operator token or root authorization.
The common report workflow is:

```bash
casman --maintenance security list
casman --maintenance security show TRACKING_ID
casman --maintenance security export TRACKING_ID --output report.asc
casman --maintenance security update TRACKING_ID --status triaged
casman --maintenance security update TRACKING_ID --cve CVE-2026-12345
```

Use `--status` to filter the list. `show` does not display the report body;
`export` writes the encrypted report for decryption with the project key.
Updates can also set `--comment`, `--disclosure-date YYYY-MM-DD`, and
`--severity`, and `--cve CVE-YYYY-NNNN`. A malformed CVE ID is a usage error
with exit code 2. A status change sends the researcher a status notice, and a
new or changed CVE ID sends a CVE assignment notice, only when SMTP is
available. The notices contain the tracking ID, current status, and assigned
CVE ID when present; report content, operator comments, and disclosure dates
are never included. If the researcher submitted an OpenPGP key, the complete
notice (including its subject) is encrypted to that key. Notices use the locale
stored with the report and the `security_report_status` template.

Manage the project OpenPGP key with `casman --maintenance pgp generate`,
`publish`, `rotate`, `export public`, `export private PATH`, `import FILE`, or
`delete`. Configure `contact.security.email` before generation or
rotation. Import, delete, rotation, and private-key export require typed
confirmation; private-key exports also require a reason and are rate-limited.
The private key is encrypted in `{config_dir}/security/`. Keep that directory
and the application database in the same protected backup set. See
[Security](security.md#operator-workflow) for the reporting and key lifecycle.

### Email templates

Preview and validate all embedded and customized notification templates without
sending email:

```bash
casman --maintenance email test --dry-run
```

Send a test message using the configured Reply-To address, or choose a
recipient explicitly:

```bash
casman --maintenance email test
casman --maintenance email test --to operator@example.com
```

Both commands require root or the operator token. A real test send requires a
working SMTP relay and is recorded in the audit log. Templates can be
overridden in `{config_dir}/template/email/`; see
[Configuration](configuration.md#email-notifications) for the names and format.
Signed role webhook configuration, retry behavior, and secret handling are
documented in [Role webhooks](configuration.md#role-webhooks).
Researcher acknowledgements and status notices use the report's stored language
for embedded defaults. Operator-authored overrides are sent verbatim.
