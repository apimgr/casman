# Security

## Vulnerability database updates

NVD data is loaded from the public JSON 2.0 data feeds, not the rate-limited
NVD API. The loader verifies each feed's uncompressed SHA-256 and advertised
sizes before caching it. The merged CVE database is replaced atomically, so a
failed download keeps the last valid copy available.

The optional Trivy database uses the OCI registry protocol and the Trivy DB
layer media type. Enable it with `data.trivy.enabled`; the loader validates
`trivy.db` and `metadata.json` before swapping the database directory. Registry
bearer tokens are held only in memory for the request and are never logged.

## Service model

casman serves a read-only public man page collection. It does not provide user
accounts, an admin web UI, page editing, or browser-based server configuration.
Visitors can manage browser-only display and consent preferences at
`/server/preferences`; those preferences do not create an account or change
server settings. Configure the server through `server.yml` and the command
line. Do not expose private configuration, backup, or data directories through
the web server.
Versioned API paths in this guide use `/api/v1` by default; `server.api_version`
in `server.yml` controls the configured prefix.

## Network protection

### Bearer credentials

The server generates its global `adm_` operator token and encryption key into
`{config_dir}/secrets.yml` on first startup. The file is written with mode
`0600`; the operator token is disclosed once in the startup banner only when
stdout is an interactive terminal. Service and background starts never print
it, and later starts keep it masked. Keep the configuration directory private.
The token is not stored in the database. `GET /api/v1/server/auth/check` reports whether
a supplied Bearer credential is an operator or owner token without returning
the credential.

Installation-secret rotation state is stored in the `app_secrets` table in
`server.db`, alongside its previous value and expiry. Legacy
`server.security.installation_secret*` and previous-encryption-key rotation
values are imported only when the corresponding database row is absent; after
the database write succeeds, the imported YAML keys are removed from their
source file. Keep the database private and include it in protected backups
with the rest of the application state. Backups take consistent SQLite
snapshots through each database's writer and archive them under their
canonical `data/db/` paths; they never copy a live database file directly.

Anonymous owners receive `own_` primary tokens, and may create linked tokens
for integrations. Owner tokens grant access only to that owner's resources;
the primary token also manages its linked tokens. The browser stores its owner
credential in an HttpOnly, SameSite=Strict cookie for token-management forms.
The `Secure` attribute is set for normal and Tor requests and omitted for I2P
requests, whose browser-facing HTTP origin cannot store Secure cookies. API
and MCP authentication uses the Bearer header and ignores cookies.
See [API Reference](api.md) for token routes and the MCP transport.

- Use the built-in TLS configuration or place casman behind a trusted TLS
  reverse proxy. TLS settings and ACME options are documented in
  [Configuration](configuration.md).
- The server applies request rate limits and security middleware. Keep the
  service and its embedded dependencies updated. Responses include a restrictive
  Content Security Policy, cross-origin protections, and configurable HSTS on
  effective HTTPS requests. In development, CSP is report-only unless its mode
  is explicitly set to `enforce`. See [Configuration](configuration.md) for
  CSP, HSTS, and NEL settings.
- Browser security reports are accepted at the versioned
  `/api/v1/server/reports/csp`, `/api/v1/server/reports/nel`, and
  `/api/v1/server/reports/default` API endpoints. Payloads
  are never reflected; logs retain only sanitized CSP fields or report route,
  media type, and count. Both configured sliding-window limits apply per
  HMAC-derived client identity. See [API Reference](api.md) and
  [Configuration](configuration.md).
- Token revocation and consent withdrawal send `Clear-Site-Data: "cache",
  "storage"` by default. They preserve cookies; the application expires the
  specific owner or preference cookies directly. `executionContexts` is opt-in.
- `Sec-GPC: 1` is honored by default as an opt-out; optional preference and
  analytics cookies are suppressed for that request, and the Preferences page
  shows that the signal was received. Each honored signal is recorded in the
  compliance audit log. `DNT: 1` is ignored unless `web.headers.honor_dnt` is
  enabled.
- Browser forms use double-submit CSRF tokens by default. Bearer-authenticated
  requests, API and compatibility routes, WebSocket upgrades, and configured
  frontend `web.csrf.exempt_paths` bypass token validation. The CSRF cookie
  uses `SameSite=Strict`; `web.csrf.secure: auto` enables Secure on HTTPS.
- Frontend POST, PUT, PATCH, and DELETE requests with
  `Sec-Fetch-Site: cross-site` are rejected before CSRF token validation when
  no Bearer token is supplied. Missing Fetch Metadata headers pass through for
  older clients; API and compatibility routes are excluded.
- Metrics endpoints are internal and use separate Bearer credentials for
  Prometheus, Grafana, and Loki. Tokens are generated into the private
  `secrets.yml` file. Restrict these paths to trusted monitoring clients at the
  firewall or reverse proxy as a second layer of protection. The Loki metrics
  endpoint exposes only outbound delivery status and never returns log content,
  target details, or credentials. Optional outbound Loki and syslog sinks use
  bounded asynchronous queues and redact configured secrets before delivery;
  Loki credentials belong only in `secrets.yml`.
- CORS uses one policy across routes. Wildcard origins never allow credentials;
  matching list origins, including resolved `fqdn`, `remote`, DOMAIN, and
  trusted proxy origins, receive credentials.
- Forwarded host, scheme, port, path, and client-IP headers are honored only
  from the original TCP peer when it belongs to `proxy`.
  Client-IP chains are normalized and walked from right to left; untrusted
  peers fall back to their socket address. See [Configuration](configuration.md)
  for the default trusted ranges and the `additional` IP, CIDR, and DNS list.

### IP and domain blocklists

The server maintains the built-in FireHOL Level 1 IP list and any enabled
sources in `security.blocklists` from `server.d/security.yml`. Sources
must use HTTPS. IP entries that overlap private, loopback, link-local, shared
carrier-grade NAT, or trusted proxy ranges are skipped. Domain entries support
exact hosts and `*.example.com` subdomain rules; public-suffix wildcards are
discarded. Domain checks cover the request Origin (or Referer when Origin is
absent), submitted email domains, and URL fields in request bodies. They never
use the server's Host header or client reverse DNS.

Updates run daily and are independently cached under
`{data_dir}/security/blocklists/`. Each source has a 72-hour freshness window,
an hourly attempt throttle, bounded compressed and expanded download sizes,
and an atomic replacement. A failed refresh keeps the last good rules active
and marks only that source degraded. Missing or stale lists fail open, so a
list outage does not prevent startup. The master `enabled` switch controls
enforcement; `auto_update: false` disables scheduled refreshes but still allows
the first download of a missing source. The default action is a translated
403 response; `drop` closes the connection. `log_blocked` controls security
event logging. See [Configuration](configuration.md) for the YAML fields and
source formats.

## Reporting vulnerabilities

Source-code vulnerabilities belong in [GitHub private vulnerability
reporting](https://github.com/apimgr/casman/security/advisories/new). This is the
repository channel; it is distinct from reporting a problem with a particular
deployed service instance.

For a deployed instance, `/.well-known/security.txt` lists the configured
source-report URL, the instance's coordinated-disclosure form, and the
configured security mailbox in preference order. The dynamic overview at
`/server/security` shows those channels and the policy link. The instance form
is available from its security contact URL
(`/server/contact?security_id=…`); an expired or invalid ID returns the
ordinary abuse, DMCA, and privacy form. `/server/contact` is not linked
elsewhere, is not indexed, and returns `404` when disabled by configuration.

The form defaults to a built-in CAPTCHA and a two-step submit/review/confirm
flow. Operators may opt into reCAPTCHA v2 or hCaptcha. Each provider token is
verified server-side, with provider failures rejected as retryable errors;
provider secrets stay in `secrets.yml` and are never returned to clients.
The form includes a built-in challenge inside `<noscript>`, and API clients get
the same fallback in the form descriptor. Tor and I2P requests always use the
built-in challenge. Built-in answers are stored only as hashes in the
application database; challenges expire after ten minutes and are single-use.
The first submit never delivers a message.
Confirmed non-security reports are mailed to the configured role recipient,
with the submitter's address in `Reply-To`. When configured, role webhooks
receive only short summaries and never sender details, report bodies, or
security-report contacts. Security report bodies are encrypted with the project
PGP key when configured and otherwise with the server's configured AES-256 key;
researcher contact details use AES-256 encryption before database storage. The
full encrypted report is emailed only to an explicitly configured security
mailbox. The admin role receives a separate summary email when configured, or
serves as the summary-only fallback when the security mailbox is empty. That
summary contains only the tracking ID, severity, component, and maintenance
command. The same summary can be queued to the security and admin webhook roles
in the same database transaction as the encrypted report. The report remains
stored if notification delivery is unavailable. The acknowledgment contains
only a tracking ID and status link; if
a researcher key was submitted, the message is encrypted to that key. The
browser's submission receipt follows the resolved request language and states
whether a confirmation email was sent.
Status-change notices contain only the tracking ID and status, are encrypted to
the submitted researcher key when available, and use the report's stored locale.
The status link reveals triage state only, is marked `no-store` and
`no-referrer`, and its token can be used once per UTC day. A `HEAD` request
checks the link without consuming that day's use. Invalid security IDs
are recorded in `security.log` with a short hash of the supplied value in the
structured audit log; the ID itself is not logged. Security events are written
to the configured security log.

The public security pages are `/server/security/policy` and
`/server/security/thanks`. Reports about source-code vulnerabilities should
use GitHub private vulnerability reporting instead of public issues.

### Operator workflow

There is no browser-based report or key administration page. Operators use the
`casman --maintenance` commands from the configured installation and must
authorize them with the operator token or run as root:

```bash
casman --maintenance pgp generate
casman --maintenance pgp publish
casman --maintenance pgp rotate
casman --maintenance pgp export public
casman --maintenance security list
casman --maintenance security show TRACKING_ID
casman --maintenance security export TRACKING_ID --output report.asc
casman --maintenance security update TRACKING_ID --status triaged --comment "Review started"
casman --maintenance security update TRACKING_ID --cve CVE-2026-12345
casman --maintenance secret rotate installation_secret
casman --maintenance secret rotate encryption_key
```

Configure `contact.security.email` before generating or rotating a key.
Generation creates an OpenPGP keypair; the encrypted private key and public
key are kept under `{config_dir}/security/`. The public key is served at
`/.well-known/pgp-key.asc` and is advertised by `security.txt` when available.
When the configured security email uses the served host, the same key is also
available through the Web Key Directory direct method at
`/.well-known/openpgpkey/hu/{hash}`, where `{hash}` is z-base-32 of the SHA-1
of the lowercased email local part. WKD serves the unarmored transferable
public key. The matching `policy` endpoint returns an empty response; other
addresses and hosts are not disclosed.
Rotation re-encrypts retained PGP-protected reports with the new key and keeps
the retired key encrypted for in-flight messages. Import and delete operations
are sensitive operations and require typed confirmation. Private-key export
requires a reason and typed confirmation, writes a mode-`0600` file, and is
limited to once per hour per operator. Back up the configuration directory and
database together; losing the private key prevents decrypting PGP-encrypted
reports.

The report commands list metadata without exposing report bodies. `show`
displays report metadata, the assigned CVE ID, and the researcher's comment;
`export` writes only the encrypted message. Update report status, comment,
disclosure date, severity, or CVE ID with `--maintenance security update`.
CVE IDs must match `CVE-YYYY-NNNN` (four or more digits in the final field); a
malformed ID is a usage error with exit code 2. A newly assigned or changed ID
sends the researcher a CVE notice when SMTP and the encrypted contact are
available. The notice contains only the tracking ID, current status, and CVE ID.
These maintenance actions are recorded in the file configured by
`logging.audit_log.file` (default `{log_dir}/audit.log`).

Rotate the PGP private-key wrapping secret or the at-rest AES key with
`casman --maintenance secret rotate installation_secret` or
`casman --maintenance secret rotate encryption_key`. Both operations require
operator authorization and typed confirmation. Installation-secret rotation
re-encrypts the PGP private key and preserves seven days of validation for
in-flight security-report links. Encryption-key rotation re-encrypts stored
owner-token copies, AES-encrypted report bodies and contacts, DNS provider
credentials, and SSL credential records; the previous key remains available
for a 30-day migration grace period. PGP-encrypted report bodies are unchanged.
The server resumes interrupted encryption-key migrations on startup.

## Audit trail

The server writes security and operational audit events to the file configured
by `logging.audit_log.file` (default `{log_dir}/audit.log`) as append-only
JSON Lines. Entries carry ULID identifiers and a SHA-256 chain; a sibling
`{log_dir}/{audit filename stem}.anchor` preserves the chain across daily
rotation (`audit.log` uses `audit.anchor`). On startup,
the server verifies the active file and records a critical audit event when it
detects a broken chain. With the current default `keep: none`, the closed file
is deleted after the anchor is persisted. Read and filter the file locally,
for example with `jq`; it is not exposed through a web route. The SQLite
`audit_log` table is a best-effort query mirror; the JSONL file remains
authoritative if the records differ, and the mirror can be dropped without
altering the file.

PGP key and security-report maintenance events use the same writer. Keep the
log directory private and include it in the deployment's operational
monitoring. Use `casman --maintenance --help` for the complete command
reference.

Owner-token lifecycle events record their request source (`web`, `api`, or
`mcp`), actor identity when available, and client IP. Initial owner-token
issuance records an anonymous actor. Audit entries never contain the raw
token value. System-generated events omit the actor IP and ID; local CLI
events identify the operator and `cli` source without inventing a network
address.

Expired TLS certificates emit `config.ssl_expired` with the affected domain.
When a Tor hidden-service address changes, `config.tor_address_regenerated`
records only the first eight characters of the old and new addresses.

## Data and privacy

Bookmarks, browsing history, display preferences, and consent choices do not
require an account. In normal browser use, bookmark records and browsing
history stay in browser storage. The optional no-JavaScript bookmark editor
and bookmark JSON APIs process only the document and action working copy a
visitor submits, in request memory; they store no bookmark data. The
preferences page can reset its site cookies
and browser storage. Server request logs and operational data are managed by
the deployment. Review the deployment's log retention and backup settings
before making the service available to users.

Until consent is recorded, server-rendered public pages display a cookie
banner. Its accept and decline forms work without JavaScript and post to
`/server/consent`; preference and analytics cookies remain off until accepted.
The server treats missing, malformed, or invalid consent cookies as no consent.
Consent changes are recorded in the compliance audit log with the policy
version and a masked client address. Declining optional categories clears
browser cache and storage and expires withdrawn preference cookies without
deleting the consent choice or owner credentials. The `/server/privacy` page
also exposes the granular preference form inline; it posts to
`/server/consent` and works without JavaScript. Its public contact section uses
the configured DPO email, falling back to the general contact email, or links
to `/server/security` when neither is configured. The administrator email is
never shown there.
