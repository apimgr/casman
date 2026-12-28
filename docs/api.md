# API Reference

## REST API

Base path: `/api/v1` by default (without a trailing slash). Set
`server.api_version` in the server's `server.yml` to select another version
prefix; routes, OpenAPI, MCP, and discovery use that configured value. The CLI
selects the matching client prefix in its own `cli.yml`. The public man-page
collection is read-only. JSON is the default API representation; clients
may request the shared plain-text representation as described below.

### Response Formats

API responses are JSON by default. Append `.txt` to an API route or send
`Accept: text/plain` to request the shared plain-text representation. The
`.txt` suffix takes precedence over `Accept`; otherwise, an explicit
`Accept: application/json` selects JSON. Non-interactive clients whose `Accept`
is absent or `*/*` receive text. Unsupported values such as `text/html` are not
explicit API format choices: HTTP tools and text browsers receive text, while
graphical browsers default to JSON. Only exact `application/json` and
`text/plain` media types count as explicit choices; parameters are supported
and entries with `q=0` are ignored. Text objects use an `OK:` line followed by
`key: value` fields, lists identify the item count, and errors use
`ERROR: CODE: message`. Binary responses retain their original media type and
bytes for normal requests, including `Accept: text/plain`; binary routes do not
have a `.txt` representation and return `404 NOT_FOUND` for that suffix.

### Error Responses

JSON API errors use `ok: false`, an uppercase machine-readable `error` code, a
safe, localized `message`, and optional structured `details`. The HTTP status
carries the status; it is not repeated in the body. The request ID is returned
in the `X-Request-ID` response header, not as a JSON field. Rate-limit
responses use the `Retry-After` header. Validation details use stable field and
rule identifiers; an input value is included only when it is safe to disclose.

```json
{
  "ok": false,
  "error": "VALIDATION_FAILED",
  "message": "Validation failed.",
  "details": {
    "field": "limit",
    "rule": "positive_integer"
  }
}
```

Health endpoints return their bare health object. GraphQL uses its GraphQL
error map; authentication and rate-limit failures use the canonical API error.
MCP uses JSON-RPC errors for parsed requests; an unparseable MCP request uses
the canonical API error. Browser Reporting API rate limits return an empty
`429` response. Text-negotiated API errors use the `ERROR: CODE: message`
format.

### Maintenance responses

When the database or a required filesystem path is in maintenance, write
requests receive `503` with `error: "MAINTENANCE"` and a `details.reason` of
`database_schema_migration`, `database_connection`, `database_write`,
`database_sync`, `filesystem_read`, or `filesystem_write`. During a remote
database mirror's recovery full sync, writes receive `database_sync` and
`Retry-After: 5`; other maintenance retries use `Retry-After: 30` while
available. `details.self_healing` is `true` while
retries remain and `false` after the configured attempt limit is exhausted.
After retries are exhausted, the header is omitted. Responses always include
`X-Maintenance-Mode: true` and `X-Maintenance-Reason` with the same reason.
Health checks remain available;
read operations continue where the remaining database and filesystem paths
can serve them. The health response marks the database and disk checks
independently. GraphQL reports the maintenance code in `errors[].extensions`;
MCP returns a JSON-RPC error with the same details in its `data` field.

### Man Page Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/man/{name}` | GET | Get man page by name |
| `/api/v1/man/{section}/{name}` | GET | Get man page by section and name |
| `/api/v1/man/{os}/{section}/{name}` | GET | Get man page for specific OS |
| `/api/v1/man/{lang}/{os}/{section}/{name}` | GET | Get an exact stored translation; 404 if unavailable |
| `/api/v1/compare/{name}` | GET | Compare across platforms |
| `/api/v1/compare/{section}/{name}` | GET | Compare within a section |
| `/api/v1/tldr/{name}` | GET | Get a quick summary and examples |
| `/api/v1/whatis/{name}` | GET | One-line description |
| `/api/v1/apropos?q={term}` | GET | Search descriptions |
| `/api/v1/search?q={term}` | GET | Search man pages |
| `/api/v1/autocomplete?q={term}` | GET | Autocomplete suggestions |
| `/api/v1/suggest?q={term}` | GET | Related page suggestions |
| `/api/v1/browse?page={page}` | GET | Browse catalog entries with available filters |
| `/api/v1/browse/{section}?page={page}` | GET | Browse a manual section |
| `/api/v1/browse/os/{os}?page={page}` | GET | Browse an operating-system platform |
| `/api/v1/export/formats` | GET | List supported export formats |

### System Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/autodiscover` | GET | Unversioned discovery document with verified CLI release hashes and opt-in overlay addresses |
| `/api/v1/homepage` | GET | Localized homepage title, description, actions, and sections rendered at `/`; uses the same resolved language as the HTML page |
| `/api/v1/server/healthz` | GET | Canonical versioned health API |
| `/api/healthz` | GET | Unversioned health API alias |
| `/api/v1/server/auth/check` | GET | Validate a Bearer token and return its kind; requires `Authorization: Bearer` |
| `/api/v1/stats` | GET | Database statistics |
| `/api/v1/browse` | GET | Browse catalog entries with pagination and available filters |
| `/api/v1/browse/{section}` | GET | Browse a manual section; accepts the optional `page` query parameter |
| `/api/v1/browse/os/{os}` | GET | Browse a platform; accepts the optional `page` query parameter |
| `/api/v1/sections` | GET | List sections |
| `/api/v1/platforms` | GET | List platforms |
| `/api/v1/languages` | GET | List language metadata |
| `/api/v1/popular` | GET | List popular pages |
| `/api/v1/cli/binaries/{filename}` | GET | Download an operator-provisioned, checksum-verified CLI binary; optional Bearer authentication |
| `/api/v1/server/metrics` | GET | Prometheus metrics; requires its service Bearer token unless unauthenticated access is explicitly configured |
| `/api/v1/server/metrics/prometheus` | GET | Explicit Prometheus service endpoint; same exposition and token as `/api/v1/server/metrics` |
| `/api/v1/server/metrics/grafana` | GET | Grafana dashboard JSON; requires the Grafana service Bearer token |
| `/api/v1/server/metrics/loki` | GET | Read-only outbound Loki delivery status; requires the Loki service Bearer token |
| `/api/metrics` | GET | Unversioned Prometheus metrics alias |
| `/api/metrics/{prometheus,grafana,loki}` | GET | Unversioned metrics service aliases |
| `/api/v1/server/swagger` | GET | OpenAPI document |
| `/api/v1/server/graphql` | GET, POST | GraphQL query endpoint |
| `/api/swagger` | GET | OpenAPI compatibility alias |
| `/api/graphql` | GET, POST | GraphQL compatibility alias |
| `/api/v1/server/about` | GET | Public service information |
| `/api/v1/server/privacy` | GET | Privacy information |
| `/api/v1/server/contact` | GET, POST | Report form descriptors and two-step abuse, DMCA, privacy, or security submission |
| `/api/v1/server/reports/{name}` | POST | Browser report intake for `csp`, `nel`, `default`, `deprecation`, `intervention`, `crash`, or `error` |
| `/api/v1/server/dpo` | GET | Public DPO contact; DPO email falls back to the general contact email, never the admin email |
| `/api/v1/server/help` | GET | Help Markdown and registered help-page links, localized to the resolved request language |
| `/api/v1/server/help/mcp` | GET | MCP endpoint and aliases, Bearer authentication, live standard-token tools, and project guidance |
| `/api/v1/server/mcp` | POST | MCP Streamable HTTP endpoint; `/api/mcp` and `/mcp` are direct aliases |
| `/api/mcp` | POST | Direct alias of the versioned MCP endpoint |
| `/mcp` | POST | Root alias of the versioned MCP endpoint |
| `/api/v1/server/terms` | GET | Terms of service |
| `/api/v1/server/security` | GET | Dynamic RFC 9116 contacts, expiry, PGP availability, policy, thanks, and report URLs |
| `/api/v1/server/security/policy` | GET | Public security disclosure policy |
| `/api/v1/server/security/thanks` | GET | Public researcher acknowledgments |
| `/api/v1/server/preferences` | GET, POST | Read or update guest theme, language, and validated `casman_pref_{key}` cookies |
| `/api/v1/server/preferences/bookmarks` | GET | Describe browser-local bookmark storage and import/manage paths |
| `/api/v1/server/preferences/bookmarks/import` | POST | Validate and normalize a submitted bookmark document as a browser-owned working copy |
| `/api/v1/server/preferences/bookmarks/manage` | POST | Add, remove, clear, upload, or export a submitted browser-owned working copy |
| `/api/v1/server/preferences/sync` | GET | Export guest preferences as a URL and short code |
| `/api/v1/server/preferences/sync/import` | GET | Import guest preferences from query parameters or a short code |
| `/api/v1/server/preferences/tokens` | GET | List masked owner and linked token metadata; requires the primary bearer token |
| `/api/v1/server/preferences/tokens/primary` | POST, DELETE | Issue an owner token publicly, or revoke the current owner with its primary bearer token |
| `/api/v1/server/preferences/tokens/primary/reveal` | POST | Reveal the encrypted primary token; requires the primary bearer token |
| `/api/v1/server/preferences/tokens/primary/rotate` | POST | Rotate the primary token without changing its owner; requires the primary bearer token |
| `/api/v1/server/preferences/tokens` | POST | Create a linked token; requires the primary bearer token |
| `/api/v1/server/preferences/tokens/{id}` | PATCH, DELETE | Update or revoke a linked token; requires the primary bearer token |
| `/api/v1/server/preferences/tokens/{id}/reveal` | POST | Reveal a linked token; requires the primary bearer token |
| `/api/v1/server/preferences/tokens/{id}/rotate` | POST | Rotate a linked token; requires the primary bearer token |
| `/api/v1` | GET | Discovery-only API root; returns the same discovery envelope as `/api/autodiscover`; `/api/v1/` redirects here |

The Loki metrics resource reports exactly `enabled`, `state`, `queue_depth`,
`last_success_at`, and `last_failure_code`. It never returns log lines, target
URLs, tenant identifiers, credentials, or raw error text. The versioned and
unversioned service aliases use the same status handler.

The homepage endpoint returns the localized, validated contract declared in
`IDEA.md`: `title`, `description`, `actions`, and `sections`. An action has a
stable `id`, localized `label`, `url`, and `primary` flag. A section has a
stable `id`, localized `title` and `description`, and either `items` or a
declared functional `component`. The root page renders the same contract in the
same resolved language; catalog statistics and popular pages are not additional
homepage content.

`GET /api/autodiscover` and `GET /api/v1` return the same standard
`{"ok":true,"data":{...}}` discovery envelope. The data includes the server
name and version, `api.current_version`, the request origin followed by
configured public origins, and `cli_versions` entries containing a release
version and a recomputed SHA-256 checksum. Empty or invalid CLI release
directories produce an empty `cli_versions` object.
`cli_min_version` is omitted when unset. The `onion` and `i2p` fields are
omitted unless the service is running and its matching `server.*.expose` option
is true. Overlay requests receive an empty `urls` list.

CLI release binaries are served from `{data_dir}/cli` by default. The server
publishes only files whose SHA-256 matches `sha256.txt`; configure
`cli.binary_download.require_auth: true` in `server.d/cli.yml` to require
a valid Bearer token for downloads.

`GET /api/v1/server/privacy` returns the deployment's cookie categories, data
sharing and storage facts, retention statement, third-party services, tracking
status, CCPA applicability and opt-out state, plus the policy's consent and
data-usage messages. The `ccpa_opt_out` value is read from the browser cookie;
the API never writes or exports it. When `privacy.data.sold` is true,
the HTML privacy and preferences pages expose the CSRF-protected opt-out form.

Security-report status pages have no API mirror. The reporter receives a
private status link at `/server/security/report/{tracking_id}`; its token can
be used once per UTC day and expires 30 days after the report is closed.

There is no `/api/v1/man/{lang}/{name}` route. Translated retrieval requires
language, platform, section, and page name so it can match one stored row.
Metrics credentials are separate service tokens generated into
`secrets.yml`; they are not owner or operator tokens. Metrics routes are
internal and do not appear in OpenAPI or MCP tool listings.

### MCP Streamable HTTP

Connect an MCP client to `/api/v1/server/mcp` (or either direct alias
`/api/mcp` and `/mcp`). The endpoint accepts JSON-RPC 2.0 POST requests using
protocol revision `2026-07-28`. Every request requires an existing API owner or
linked token in `Authorization: Bearer <token>`; cookies are ignored. Include
`MCP-Protocol-Version` matching `_meta.io.modelcontextprotocol/protocolVersion`
and `Mcp-Method` matching the JSON-RPC `method`. `tools/call` additionally
requires `Mcp-Name` matching `params.name`. Read-only linked tokens see only
GET tools in `tools/list`; attempting a write tool returns HTTP `403` with
`WWW-Authenticate: Bearer error="insufficient_scope"`. Unsupported protocol
revisions and legacy `initialize` handshakes return HTTP `400` with error code
`-32022` and the supported revision; missing or mismatched metadata headers
return HTTP `400` with `-32020`. Token issue, reveal, rotation, and revocation
are not available as MCP tools. Create a separate linked credential for each
client on the running instance's `/server/preferences/tokens` page. The server
currently returns a single JSON response per request and has no session state.

Catalog tools include `getBrowse`, `getBrowseSection`, and `getBrowseOS` for
paginated catalog listings, alongside search, page retrieval, and comparison.
`GET /api/v1/server/help/mcp` returns the resolved MCP endpoint URL, direct
aliases, Bearer authentication scheme, live tool names and descriptions visible
to a standard token, and the project guidance Markdown shown on
`/server/help/mcp`.

The public help endpoint returns the resolved language's configured Markdown
from `page.help.content`, falling back to its `default` entry and then
the built-in help text. Operators may set it in `server.yml` or any
`server.d/` drop-in. See [configuration](configuration.md#interface-languages)
for the YAML format.

### Search Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `q` | string | Search query |
| `section` | string | Filter by section (1-9, `n`, or `x`) |
| `platform` | string | Filter by platform |
| `page` | int | Page number (default: 1) |
| `limit` | positive int | Results per page (default: 20) |

## OpenAPI

Server-rendered Swagger UI: `/server/docs/swagger` on a running instance.
The machine-readable OpenAPI document is available from
`/api/v1/server/swagger`, with `/api/swagger` as the unversioned compatibility
alias.

## GraphQL

The server-rendered GraphQL query form is at `/server/docs/graphql` on a running
instance. It shares the application chrome and
provides a no-JavaScript link to the GraphQL endpoint. Requests use
`/api/v1/server/graphql`; `/api/graphql` is the unversioned compatibility alias.
POST accepts a JSON object with required `query` and optional `variables` and
`operationName`. GET uses the same names as query parameters; `variables` is a
JSON-encoded object. These fields are also published as the GraphQL operation's
OpenAPI and MCP input schemas.
A GET without `query` returns `422 Unprocessable Content` with
`Content-Type: application/graphql-response+json` and an error stating
`Missing required query parameter: query`; the response has no `data` field.
The schema is read-only and exposes these query fields:
The committed SDL snapshot is generated from the public route registry by running
`go generate` in `src/graphql` inside the project Docker toolchain.

| Field | Arguments | Result |
|-------|-----------|--------|
| `get` | — | API service information and route links; release maps are key/value entries |
| `homepage` | — | Localized homepage response with title, description, actions, and sections |
| `health` | — | Public health response |
| `stats` | — | Catalog totals and per-section/platform counts; dynamic maps are key/value entries |
| `browse` | optional `page` | Paginated catalog summaries and available section/platform filters |
| `browseSection` | `section: String!`, optional `page` | Manual pages in the requested section |
| `browseOS` | `os: String!`, optional `page` | Manual pages for the requested platform |
| `sections` | — | Catalog sections and counts |
| `platforms` | — | Catalog platforms and counts |
| `languages` | — | Stored language coverage and page counts |
| `popular` | — | Most-viewed page summaries |
| `manName` | `name: String!` | Best matching manual page |
| `manSectionName` | `section: String!`, `name: String!` | Manual page in a section |
| `manOsSectionName` | `os: String!`, `section: String!`, `name: String!` | Manual page for a platform and section |
| `manLangOsSectionName` | `lang: String!`, `os: String!`, `section: String!`, `name: String!` | Exact translated manual page |
| `search` | `q: String!`, optional `section`, `platform`, `page`, `limit` | Search metadata and matching pages |
| `apropos` | `q: String!` | Description search results |
| `autocomplete` | `q: String!` | Matching page summaries |
| `suggest` | `q: String!` | Related page summaries |
| `compareName` | `name: String!`, optional `section` | Cross-platform page comparison |
| `compareSectionName` | `section: String!`, `name: String!` | Section-scoped page comparison |
| `whatisName` | `name: String!` | One-line descriptions |
| `tldrName` | `name: String!` | Stored quick summary and examples |
| `exportFormats` | — | Supported export formats |
| `serverSecurityPolicy` | — | Public vulnerability-disclosure policy |
| `serverAbout` | — | Public service information |
| `serverPrivacy` | — | Public privacy and data-use information |
| `serverDpo` | — | Public data-protection contact information |
| `serverHelp` | — | Localized help content and registered help-page links |
| `serverHelpMcp` | — | MCP endpoint, authentication, and tool guidance |
| `serverTerms` | — | Public terms of service |
| `serverSecurity` | — | Public security contact and disclosure information |
| `serverSecurityThanks` | — | Public researcher acknowledgments |

### Example Query

```graphql
query {
  browseSection(section: "1", page: 1) {
    page
    pages { name section platform }
  }
  manName(name: "ls") {
    name
    section
    title
    synopsis
    description
  }
  serverAbout {
    title
    heading
    content
    format
  }
}
```

## Browser routes

The server renders the homepage, man pages, search results, browse pages,
cross-platform comparisons, `whatis`/`apropos` lookups, and owner-token
management at `/server/preferences/tokens`. Man pages also
support `.txt`, `.md`, `.json`, `.raw`, `.pdf`, `.epub`, `.mobi`, `.html`, and
`.shtml` (print-friendly HTML) suffixes. MOBI output uses KF8 and requires a
KF8-compatible reader. Downloadable formats return attachment filenames;
`.html` downloads standalone HTML and `.shtml` renders inline for printing.
Unsupported man page suffixes return `404`.

The man-page export form uses a native GET request and works with JavaScript
disabled. It submits `format={pdf|epub|mobi|html}`, optional `toc=1`,
`tldr=1`, `see_also=1`, and `all_platforms=1` parameters, and `lang={code}`
to the current page's `.pdf` route. TOC and TLDR are enabled by default; the
other options are off. The language selector lists languages available in the
catalog, with the current page language selected.

### Browser form actions

These server-rendered actions use same-origin protections and the applicable
CSRF token. The primary-token forms use the HttpOnly browser credential; API
token routes require a Bearer header and ignore cookies.

| Method | Route | Purpose |
|--------|-------|---------|
| POST | `/server/ccpa` | Save or revoke the CCPA opt-out choice |
| POST | `/server/consent` | Save cookie-consent choices |
| POST | `/server/contact` | Submit and confirm a contact or abuse report |
| POST | `/server/preferences` | Save display preferences and reset optional cookies |
| POST | `/server/announcements/dismiss` | Dismiss a configured announcement by its `id` and redirect to the same-site `return_to` path |
| POST | `/server/preferences/bookmarks/import` | Import a bookmark file; `Accept: application/json` uses `/api/v1/server/preferences/bookmarks/import` |
| POST | `/server/preferences/bookmarks/manage` | Edit a submitted working copy; `Accept: application/json` uses `/api/v1/server/preferences/bookmarks/manage` |
| POST | `/server/preferences/sync` | Import preferences from a URL or short code |
| GET | `/server/preferences/sync/import` | Open the preference import confirmation |
| POST | `/server/preferences/token/reveal` | Reveal the primary owner token |
| POST | `/server/preferences/token/rotate` | Rotate the primary owner token |
| POST | `/server/preferences/token/revoke` | Revoke the primary owner token |
| POST | `/server/preferences/token/restore` | Restore a recoverable primary token |
| POST | `/server/preferences/token/forget` | Permanently forget a revoked token |
| POST | `/server/preferences/token/create` | Create a primary owner token |
| POST | `/server/preferences/tokens` | Create a linked owner token |
| POST | `/server/preferences/tokens/{id}/reveal` | Reveal a linked token |
| POST | `/server/preferences/tokens/{id}/rotate` | Rotate a linked token |
| POST | `/server/preferences/tokens/{id}/update` | Update linked-token metadata |
| POST | `/server/preferences/tokens/{id}/revoke` | Revoke a linked token |

Bulk exports are available at
`/export/section/{section}.{format}` and
`/export/platform/{platform}.{format}`. Stored translations are rendered at
`/man/{lang}/{os}/{section}/{name}`.

`/server/healthz` negotiates HTML, JSON, or plain text. When
`server.healthz.root.enabled` is true, `/healthz` is a direct alias with the
same content negotiation. `/feed.xml` is Atom, `/rss.xml` is RSS 2.0, and
`/feed.json` is JSON Feed; per-platform and per-section Atom feeds are also
available.

The health JSON always reports `features.geoip` as the string `active` and
reports `geoip_asn`, `geoip_country`, `geoip_city_ipv4`, and `geoip_city_ipv6`
checks. Each check is `ok` or `degraded`; a missing or stale database degrades
overall health while GeoIP remains fail-open. GeoIP has no disabled state.
When blocklists are enabled, `checks` also includes one `blocklist_{id}` field
per active source. Missing, stale, or recently failed sources report
`degraded` and make overall health degraded while requests continue using any
last-known-good rules.
When Redis or Valkey is unavailable and persistent rate-limit counters are
serving requests, `checks.cache` remains `ok` and `features.cache.fallback` is
`true`; without that fallback, cache failure degrades health.
When a remote database is unreachable and its complete local mirror serves
reads and writes, health reports `status: degraded`,
`checks.database: degraded`, and `features.database.fallback: true`. During the
recovery full sync, requests receive `503` with `details.reason: database_sync`
and `Retry-After: 5`; after the full sync, the database check returns to `ok`.

`/server` permanently redirects to `/server/about`. Public information pages
are available under `/server/about`, `/server/dpo`,
`/server/help`, `/server/privacy`, `/server/terms`, `/server/security`,
`/server/security/policy`, `/server/security/thanks`, and `/server/contact`.
The privacy page's contact section links to the configured public DPO email,
falling back to the general contact email; if neither is set, it links to
`/server/security`. The administrator email is never shown as a public contact.
The report form is intentionally unlinked outside the security overview and
`security.txt`. Its HTML responses are `no-store` and `noindex,nofollow`.
`GET /api/v1/server/contact` returns the form field descriptors, a signed form
token, available report types, and public security and abuse contact links. Its
`captcha` descriptor uses the configured provider. The default simple challenge
is stored as a hash in the application database for ten minutes and consumed
once. Third-party providers include a simple `fallback` challenge for clients
that cannot complete a widget; API clients submit either `captcha_response` or
the fallback's `captcha_id` and `captcha_answer`. Browser forms use the provider's
native response field. Supply a `type` query value to get the fields for an
abuse, DMCA, or privacy form. Submit the fields with
`step=submit` to receive a review token; repeat the fields with
`step=confirm`, that token, and `confirmed=true` to deliver the report.
Security submissions require a valid `security_id` from the instance's
security contact URL. The security overview is available from
`GET /api/v1/server/security` and `/.well-known/security.txt`. A successful
security submission returns its `tracking_id`; its emailed status link is a
one-use-per-UTC-day page at `/server/security/report/{tracking_id}` and has no
public API mirror. Source-code vulnerabilities should use the repository's
[GitHub private vulnerability reporting](https://github.com/apimgr/casman/security/advisories/new),
not a deployed-instance form.
Browser reports use `application/csp-report` or `application/reports+json`
for `csp`, `application/json` for `error`, and
`application/reports+json` for `nel`, `default`, `deprecation`,
`intervention`, and `crash`.
Malformed supported reports are discarded with `204`; unsupported media types
receive `415`, and per-IP report limits receive an empty `429` with
`Retry-After`. The configured `server.api_version` replaces `v1` in these paths.

Visitor display preferences are saved at `/server/preferences`. The server has
no administration dashboard or user account system. The preferences page stores
theme and language choices, consent categories, and validated optional
`casman_pref_{key}` cookies, and offers a reset action. API preference
reads return those optional cookies under `prefs`; sync exports them in the
canonical URL and code, and imports apply valid values additively. The
`?lang=` query parameter selects a supported language for that response; it
persists as the one-year `lang` cookie only when that language is enabled and
the visitor has accepted the Preferences cookie category. Without that consent,
the query affects only the current response. Automatic selection then checks
the `lang` cookie, the best supported `Accept-Language` value, and the configured
default. Section and platform names and descriptions in REST and GraphQL metadata
use that resolved language; their IDs remain stable. CLI requests send the
client's selected language with `Accept-Language`. The
separate `/server/preferences/tokens` page manages anonymous owner credentials;
the browser uses an HttpOnly primary-token cookie, while API routes require a
Bearer header and ignore cookies. Token list responses stay masked, and explicit
reveal responses are marked `no-store`. The separate
`/server/preferences/sync` page exports a URL and code and accepts an import;
its POST form is usable without JavaScript. The API mirrors are listed above.
The `/server/preferences/bookmarks` page lists and manages browser-local
bookmarks. JavaScript reads and writes the documented localStorage array and
merges validated imports into this browser. Export is available only after
JavaScript attaches its handler and the visitor explicitly selects Export; the
JSON file is generated in the browser. Tags and timestamps remain local; only
the public page paths needed to build the separate bundle are requested after
the visitor starts that action. The separate bookmarked-pages HTML book is
also generated in the browser after an explicit action. It requests each
public man-page URL without credentials, then removes active elements, event
attributes, and external images from the standalone document. Native multipart
POST forms include a CSRF token and enforce a 1 MiB bookmark-file limit. With
JavaScript, a selected file is validated and merged into localStorage. Without
JavaScript, a visitor can select a JSON file for a stateless working copy and
use server-rendered add, remove, clear, and export forms. The server processes
the explicit upload in memory, returns the updated file, and retains no
bookmark data. The JSON API accepts only the document and action working copy
submitted by the caller and returns its normalized result; it does not read or
store browser bookmark records. A man page also offers a no-JavaScript form to add that page to
a new file or an explicitly selected existing file. Transfer responses are
not cached and set `Referrer-Policy: no-referrer` and
`X-Content-Type-Options: nosniff`.
Interface text is rendered by the server from the embedded locale files.
These catalogues are separate from stored man-page translations returned by
`/api/v1/languages`.

### Owner Tokens

Owner tokens are anonymous credentials, not user accounts. `POST
/api/v1/server/preferences/tokens/primary` creates an owner and returns its
primary credential in `data.owner_token`. A valid owner or linked bearer on
that request returns `409`. All other token-management API routes require the
primary token as `Authorization: Bearer own_...`; linked tokens receive `403`,
and API routes ignore browser cookies. Token list results contain masked values
only. Explicit reveal, rotate, and creation responses carry the raw credential
in the JSON body and use `Cache-Control: no-store`.

Create a linked token with `POST /api/v1/server/preferences/tokens` and
`{"name":"mcp-client","scope":"read-write","expires":"30d"}`. Scope is
`read` or `read-write` (default); `global` is reserved for the primary token.
Read-only linked credentials see only GET tools over MCP. A token's scope cannot
be changed after creation. Supported expiries are
`never`, `7d`, `30d`, `90d`, and `1y`; a chosen UTC calendar date uses
`expires_on: "YYYY-MM-DD"`. The web token page is
`/server/preferences/tokens`; it uses the HttpOnly primary-token cookie and
CSRF-protected POST forms. API token routes have no unversioned aliases.
