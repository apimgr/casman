# Integrations

## HTTP APIs

The versioned API examples below use the default `/api/v1` prefix. Set
`server.api_version` in `server.yml` to use another version.

- REST API: `/api/v1/`; see [API Reference](api.md).
- OpenAPI JSON: `/api/v1/server/swagger`.
- Server-rendered API documentation: `/server/docs/swagger`.
- GraphQL query form: `/server/docs/graphql`; queries use `/api/v1/server/graphql`.
- Atom updates: `/feed.xml`, with platform and section filters.
- RSS 2.0 updates: `/rss.xml`.
- JSON Feed: `/feed.json`.

## MCP Streamable HTTP

The server exposes JSON-RPC tools at `/api/v1/server/mcp`, with direct aliases
at `/api/mcp` and `/mcp`. Send `POST` requests with a Bearer token and protocol
revision `2026-07-28` in both `MCP-Protocol-Version` and
`_meta.io.modelcontextprotocol/protocolVersion`; `Mcp-Method` must match the
JSON-RPC method. Tool calls also send `Mcp-Name` matching `params.name`.
Requests are stateless and return one JSON response. Cookies are not used for
MCP authentication. See [API Reference](api.md#mcp-streamable-http) for the
request contract and token-management exclusions. The public
`/server/help/mcp` page shows the resolved endpoint, client
configuration examples, and live tool list. Built-in guidance describes
casman's catalog operations. Operators may extend it through
`page.help.mcp` in `server.yml` or any `server.d/` drop-in; the server
does not generate a drop-in for the default content.

## Browser and discovery

- `/manifest.json` provides the installable web app; `/service-worker.js` is registered only by installed apps
  metadata and static asset caching. The home page offers the browser's native
  install prompt when available and displays iOS Add to Home Screen guidance on
  supported Apple devices. Previously viewed public man pages and
  public information pages can be used offline in the installed app when requested without a
  visitor cookie or Authorization header. The worker synthesizes a translated
  offline page when no eligible cached page is available; there is no static
  offline HTML page, and API responses are never cached. The worker caps its
  versioned cache at 50 MiB, expires cached static assets after seven days, and
  checks available browser storage quota before writing cache entries.
- `/robots.txt` identifies the sitemap at `/sitemap.xml`.
- `/sitemap.xml` lists public pages and catalog entries, honoring the configured
  `web.robots.allow` and `web.robots.deny` paths. More than 50,000 public URLs
  use an index at `/sitemap.xml` and numbered files (`/sitemap-1.xml`,
  `/sitemap-2.xml`, and so on), each containing at most 50,000 URLs.
- `/sitemap-pages.xml`, `/sitemap-sections.xml`, and
  `/sitemap-platforms.xml` remain available as focused sitemap views.
- `/.well-known/security.txt` publishes vulnerability reporting information.
- `/.well-known/pgp-key.asc` publishes the instance's OpenPGP security-report
  encryption key when one is configured.
- `/.well-known/openpgpkey/` serves direct-method WKD only when the security
  contact address belongs to the served host.
- `/.well-known/llms.txt` and `/llms.txt` list live API operations with their
  OpenAPI summaries and request-specific API/MCP URLs for machine clients.
- Feed and sitemap responses support `ETag`, `Last-Modified`, and conditional
  `304 Not Modified` responses.

## Optional network features

Tor hidden-service startup is enabled by `tor.enabled` (default `true`) and
attempted when a `tor` executable is available on `PATH`; without the binary,
Tor stays disabled and allocates no backend port. Its data directory, virtual
port, and bootstrap timeout are configured in `server.d/tor.yml`. The server
owns an isolated Tor process with a loopback-only automatic control port and a
dedicated loopback backend; unexpected process or control failures get three
restart attempts at 5, 15, and 45 seconds, then wait for a later health or
configuration restart trigger. I2P serves an eepsite at an `http://`
`.b32.i2p` address. Configure its settings in
`server.d/i2p.yml`; `i2p.enabled` opts in on the local platform or a VM.
`I2P_ENABLED` seeds this key only on first run; there is no `--i2p` flag. It
defaults on in an application container and off elsewhere. When enabled,
casman manages a dedicated `i2pd` process if available, otherwise it can use a
reachable SAM bridge. The destination key persists under `{data_dir}/i2p/site/`.
The I2P backend port is allocated only after an `i2pd` or SAM provider is
available, so a missing provider creates no tunnel configuration or listener.
The `.b32.i2p` address is shown in health and help when the service is running;
autodiscovery advertises it only when `i2p.publish_address` is enabled. I2P
addresses do not use HTTPS or HSTS. GeoIP is always active and downloads the
ASN, country, and IPv4/IPv6 city databases from ip-location-db.
Missing or stale data degrades GeoIP lookups without blocking normal requests.
GeoIP is a risk signal and is never the sole basis for access decisions. See
[Configuration](configuration.md).

The city databases are sourced from DB-IP under CC BY 4.0; ASN and country
data use ip-location-db's PDDL sources. The About page displays the required
DB-IP attribution: [IP Geolocation by DB-IP](https://db-ip.com/). The project
does not use MaxMind GeoLite2.

casman supports signed outbound role webhooks for contact notifications; it
does not expose inbound webhook endpoints. Configure webhook transports and
signing secrets as described in [Configuration](configuration.md#role-webhooks).
OAuth/OIDC, federation, and native application association endpoints are not
currently enabled.
