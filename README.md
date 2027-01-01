# casman

[![Build](https://github.com/apimgr/casman/actions/workflows/ci.yml/badge.svg)](https://github.com/apimgr/casman/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/apimgr/casman)](https://github.com/apimgr/casman/releases)
[![License](https://img.shields.io/badge/license-MIT%20source%20%7C%20GPL--3.0%20binaries-blue.svg)](LICENSE.md)
[![Docs](https://img.shields.io/badge/docs-repository-blue)](https://github.com/apimgr/casman/tree/main/docs)

## About

casman is a self-contained man page application with an embedded collection of 7,123 license-reviewed manual pages: 1,495 from Linux man-pages 6.20, 108 from GNU coreutils 9.13, 73 from systemd 262.2, 3,138 from FreeBSD 15.1, 661 from OpenBSD 8.0, 1,478 from NetBSD 11.1, two from DragonFly BSD 6.4.2, and 168 from pinned Apple OSS sources for macOS. It provides a responsive browser interface, read-only REST and GraphQL endpoints, and a terminal client.

## Features

- **Embedded Man Pages** - The provenance- and license-verified catalog is compiled into the server binary
- **Current Sources** - Linux man-pages, GNU coreutils, systemd, FreeBSD, OpenBSD, NetBSD, DragonFly BSD, and pinned Apple OSS manual sources for macOS; additional IDEA.md source families are being reviewed before import
- **Sections** - Browse sections and platform availability present in the current catalog
- **Multiple Formats** - HTML, plain text, Markdown, JSON, raw source
- **Search** - Full-text search with autocomplete, section/platform filters, and server-rendered numbered pages
- **Compare** - Side-by-side comparison across platforms
- **TLDR Summaries** - Auto-generated concise examples
- **Whatis/Apropos** - Traditional man page utilities
- **Bookmarks** - Save and clear favorites locally after confirmation (no account required)
- **History** - Track recently viewed pages
- **Export** - Download PDF, EPUB, MOBI, or standalone HTML with a no-JavaScript options form for TOC, TLDR, SEE ALSO pages, platform bundles, and catalog languages; create a local HTML book from bookmarked pages already saved for offline use
- **Update Feeds** - Atom and JSON feeds
- **PWA Support** - Installable; installed apps cache eligible public pages and use a synthesized offline fallback
- **Theme** - Dark by default, with light and system-following modes
- **Guest Preferences** - Cookie-backed theme, language, and consent settings, with reset and cross-device sync
- **Reliable Forms** - State-changing browser forms work without JavaScript and prevent duplicate actions while showing submission progress
- **Interface Locale Catalogues** - Built-in English, Spanish, French, German, Italian, and Arabic (`en`, `es`, `fr`, `de`, `it`, `ar`) for server pages, APIs, CLI output and errors, notification emails and webhook summaries, and human-facing dates and numbers, including the server startup banner
- **Translations** - View exact translated man page rows when the database contains them
- **API Interfaces** - Versioned REST, GraphQL, and authenticated MCP Streamable HTTP
- **Security Reporting** - RFC 9116 security contacts, disclosure policy, encrypted private reports with localized submission confirmations, and same-host Web Key Directory discovery
- **Operator Branding** - Localized branding metadata, sanitized About and Privacy additions, configurable Terms, and shared header/footer content
- **API Documentation** - Localized OpenAPI schema descriptions and GraphQL type, field, and argument documentation

Rebuild the embedded SQLite catalog by running `scripts/build_catalog.sh` from
the repository checkout with Docker available. The script builds and runs the
loader inside the maintained Go toolchain container. It imports the tracked,
pre-rendered platform directories, normalizes catalog timestamps from `SOURCE_DATE_EPOCH` (default
`0`), compacts the SQLite database with `VACUUM`, and verifies its integrity
before replacing `src/server/data/manpages.db`. This reconstructs the database
from the repository snapshot; it does not fetch or update upstream pages. Two
consecutive builds of the current tracked snapshot produced byte-identical
databases. The active snapshot contains only pages with complete provenance
and supported redistribution terms. It is intentionally a partial catalog:
some IDEA.md source families remain unimported, and a successful integrity
check does not establish coverage or freshness. See the [development guide](docs/development.md).
Because trustworthy per-page source dates are unavailable, catalog timestamps
use `SOURCE_DATE_EPOCH` for repeatable builds and default to `0` when unset.

The source versions, immutable references, archive checksums, license
references, and unresolved coverage are recorded in
[`scripts/catalog-sources.tsv`](scripts/catalog-sources.tsv). The downloader
scripts consume this inventory; it pins Linux man-pages 6.20, FreeBSD 15.1,
OpenBSD 8.0, NetBSD 11.1, GNU coreutils 9.13, util-linux 2.42.4, systemd 262.2,
and DragonFly BSD 6.4.2, and uses immutable Apple OSS commits. The project
source importer handles native roff pages for Linux man-pages, FreeBSD,
OpenBSD, NetBSD, Apple OSS, GNU coreutils, util-linux, and DragonFly, and generates systemd's XML manuals with
its pinned Meson `./man/man` target. It records publisher, source version and revision, source URL, exact
SPDX license, license basis, retrieval time, modifications, notice key, and
upstream notice files or in-page notices. A page is imported only when its file contains an exact
supported SPDX identifier, a canonical BSD-2-Clause or BSD-3-Clause notice is
recognized, or a documented upstream default explicitly covers it; native roff
pages also require every `.so` component to be present inside the pinned source
and covered by the same license. Unknown, mixed, and compound expressions are
skipped. GPL, LGPL, and GFDL
works remain under their own licenses and are never relicensed as MIT.
For Linux man-pages conditional copyleft licenses, the original leading roff
notice is retained verbatim in the rendered page and generated exports, as well
as in the raw-source download.
GNU coreutils pages and sidecars generated before this license gate remain in
the working corpus but are excluded from the embedded database and are not
license-approved. The importer does not run as part of
`scripts/build_catalog.sh`: run it to refresh `src/data/man/`, then rebuild the
database. Linux man-pages checks its archive against the [signed upstream sums
file](https://kernel.org/pub/linux/docs/man-pages/sha256sums.asc), and the BSD
archive scripts verify published checksums. Apple commits do not map to one
macOS point release. IDEA.md sources that remain unlocked, unimported, or
unresolved for licensing are listed in the manifest. See the
[development guide](docs/development.md) for source import commands and
dependencies.

## Production

### Docker (Recommended)

```bash
docker run -d \
  --name casman \
  -p 172.17.0.1:64580:80 \
  -v ./volumes/config:/config:z \
  -v ./volumes/data:/data:z \
  ghcr.io/apimgr/casman:latest
```

### Docker Compose

```bash
curl -O https://raw.githubusercontent.com/apimgr/casman/main/docker/docker-compose.yml
docker compose up -d
```

### Binary

```bash
# Download latest release
curl -LO https://github.com/apimgr/casman/releases/latest/download/casman-linux-amd64
chmod +x casman-linux-amd64
sudo mv casman-linux-amd64 /usr/local/bin/casman

# Run
casman

# Or install as service
sudo casman --service --install
```

## Client

The `casman-cli` client provides terminal access to man pages.

```bash
# View man page
casman-cli man intro

# Search
casman-cli search "file permission"

# List available pages
casman-cli list

# Interactive TUI
casman-cli --server https://your-server.example.com
casman-cli
```

For screen-reader use, run the direct CLI commands. The full-screen TUI redraws
the screen and is not the screen-reader path. The optional GUI is never
required, and its toolkit does not yet provide a native screen-reader bridge.
See the
[CLI guide](docs/cli.md#interactive-ui-mode).

CLI settings are stored separately from server settings in a user-scoped
`cli.yml`. See the [CLI configuration reference](docs/cli.md#configuration).

## Configuration

Configuration file: `/etc/apimgr/casman/server.yml` when running as root,
`/config/server.yml` in a container, or the user's OS configuration directory
when running unprivileged. Use `--config` to select another configuration
directory.

Server environment-variable names, first-run behavior, and precedence are
documented in the [configuration guide](docs/configuration.md#environment-variables).

**Existing installations below the reset cutoff in AI.md are destructively
reset at server startup.** A remote database keeps its database and
non-application tables; the reset drops the application's tables. A local
SQLite database gets the same application-table reset. SQLite files and
journals inside app-owned directories are then deleted with those directories;
an external configured database path is left untouched. The reset clears
configuration, data, cache, logs, and backups. It preserves database connection settings,
`{config_dir}/ssl/`, the config and data `tor/` and `i2p/` directories, and the
audit log. There is no backup or confirmation, and the reset cannot be undone.
Configured config, data, cache, log, database, and backup paths outside the
app-owned tree remain untouched and are named in one warning. Operators must
reconfigure all other settings and credentials.

```yaml
server:
  port: "64580"
  fqdn: casman.example.com
ssl:
  enabled: false
  letsencrypt:
    enabled: false
    email: admin@example.com
db:
  driver: sqlite
  url: "{data_dir}/db/server.db"
```

## API

The versioned API examples below use the default `/api/v1` prefix. Configure
`server.api_version` in `server.yml` to select a different prefix; the web
search and man-page helpers follow the configured API prefix.

| Endpoint | Description |
|----------|-------------|
| `GET /man/{name}` | Get man page (HTML) |
| `GET /man/{section}/{name}` | Get man page by section |
| `GET /man/{os}/{section}/{name}` | Get man page for specific OS |
| `GET /man/{lang}/{os}/{section}/{name}` | Get an exact stored translation |
| `GET /search?q={term}` | Search man pages |
| `GET /whatis/{name}` | One-line description |
| `GET /apropos?q={term}` | Search descriptions |
| `GET /compare/{name}` | Compare across platforms |
| `GET /api/v1/*` | JSON API endpoints |
| `GET /api/v1/server/metrics` | Prometheus metrics (service Bearer token required by default) |
| `GET /server/healthz` | Public HTML, JSON, or plain-text health status; visible labels and human-readable uptime follow the request language |
| `GET /api/v1/server/healthz` | Public health data with stable JSON status and check identifiers |
| `GET, POST /api/v1/server/graphql` | Read-only GraphQL query endpoint |
| `POST /api/v1/server/mcp` | Bearer-authenticated MCP tools |
| `GET /server/docs/swagger` | Server-rendered OpenAPI documentation |
| `GET /server/docs/graphql` | GraphiQL; send GraphQL queries to `/api/v1/server/graphql` |
| `GET /server/security` | Security contacts, disclosure policy, and report instructions |
| `GET /server/contact` | Configured contact forms; security reports use a private link from `/server/security` |
| `GET /server/preferences` | Edit browser theme, language, and consent settings |
| `GET /server/preferences/sync` | Export or import browser preferences |
| `GET /server/preferences/tokens` | Manage anonymous owner and linked API tokens (protected actions use the browser's primary-token cookie) |

Full references: [API](docs/api.md), [security](docs/security.md), and
[administration](docs/admin.md). The live API description is available at
`/server/docs/swagger` on a running instance. The service has no admin web UI or
user accounts; configure and maintain it through `server.yml` and the command
line.

## Other

### Troubleshooting

- Check `/server/healthz` for service health and maintenance status.
- For startup, logs, and configuration issues, see the
  [server operations](docs/admin.md) and
  [configuration](docs/configuration.md) guides.

---

## Development

### Prerequisites

- Docker (required for building)
- Make

### Build

```bash
# Debug build for all supported platforms
make build

# Production binaries and source archive (build only; does not publish)
make release

# Run tests
make test

# Build and verify the local container image, list targets, or remove build artifacts
make docker
make help
make clean

# Run the basic Docker binary-validation tier
./tests/run_tests.sh

# Run full service-lifecycle tests on both Incus init systems (default)
./tests/incus.sh

# Or select one init system
./tests/incus.sh systemd
./tests/incus.sh openrc

# Require Tor and I2P to bootstrap; otherwise an unavailable overlay is skipped
REQUIRE_OVERLAY=1 ./tests/incus.sh all

# Run clean-OS VM tests (auto-detects Incus, libvirt, or VirtualBox)
./tests/virt.sh

# Or select a VM backend explicitly
VIRT_BACKEND=incus ./tests/virt.sh
VIRT_BACKEND=libvirt VIRT_IMAGE_SYSTEMD=/path/debian.qcow2 VIRT_IMAGE_OPENRC=/path/alpine.qcow2 ./tests/virt.sh
VIRT_BACKEND=virtualbox VIRT_IMAGE_SYSTEMD=/path/debian.ova VIRT_IMAGE_OPENRC=/path/alpine.ova ./tests/virt.sh

# Run browser end-to-end tests (on demand; requires Docker, Python 3, and Git)
./tests/e2e.sh
```

The browser end-to-end harness runs the application and headless Chromium in
an isolated Docker network. It pulls its configured Go and browser images
before each run and is separate from `make test`.
`make docker` checks the built image for the required runtime commands and
waits for Tor health for up to its configured bootstrap timeout (180 seconds
by default). On a runner without outbound network, `starting` or `unavailable`
Tor status prints a skip; set `REQUIRE_OVERLAY=1` to require healthy Tor.

`tests/run_tests.sh` runs the basic Docker tier. `tests/incus.sh` requires
Docker and Incus. Its default `all` mode runs the full service lifecycle in a
Debian Trixie systemd container and an Alpine 3.25 OpenRC container, one after
the other. Pass `systemd` or `openrc` to run only one. The service checks cover
installation, enable/start, restart, stop/start, container restart persistence,
disable, re-install, and uninstall. The containers also check the Tor and
opt-in I2P overlay contracts. They need outbound network access for overlay
bootstrap; without it, the test reports a skip while still checking the
contract. Set `REQUIRE_OVERLAY=1` to make unsuccessful Tor or I2P bootstrap a
test failure.
`tests/virt.sh` runs the full service lifecycle and overlay checks in a clean
Debian Trixie systemd VM and Alpine 3.25 OpenRC VM, including a cold power
cycle. It auto-detects Incus with QEMU/KVM, libvirt, or VirtualBox, or accepts
`VIRT_BACKEND=incus|libvirt|virtualbox`. Libvirt requires readable qcow2
images in `VIRT_IMAGE_SYSTEMD` and `VIRT_IMAGE_OPENRC`; VirtualBox requires
readable OVA images in those variables and `cloud-localds` to create the SSH
cloud-init seed. Libvirt and VirtualBox also require `ssh`, `scp`, and
`ssh-keygen`. Set `VIRT_SECUREBOOT=off` only for an image that cannot boot with
the hypervisor's default Secure Boot setting. The runner exits with status 69
and the detected reasons when no requested backend is usable.
Both tiers run the operator-route credential matrix and check the linked-token
CLI health, two read commands, and unknown-page failure. They build only the
local-platform debug server and client in the Go toolchain container, using a
private binary directory for each run.
`make test` runs the static-analysis and vulnerability gates, Go tests, the
60% coverage threshold, and the basic binary checks. It also provisions
PostgreSQL, MariaDB, and SQL Server containers for live remote-SQL integration
tests, then removes those containers and their network. The Docker tier builds
the local-platform server and CLI debug binaries directly in the Go toolchain
container, then checks their binaries and HTTP behavior in Alpine. Runtime test
data lives under a project-scoped OS temporary directory that the script
removes when it exits. The Incus tier also needs Docker for
the local-platform build and runs service checks in Debian/systemd and
Alpine/OpenRC containers by default.

### Container-Only Development

All development uses containers. Never run Go directly on your machine.

```bash
# Build debug binaries in Docker
make build
```

## Disclaimer

This software is provided "as is" without warranty of any kind. Use it at your
own risk.

- **No warranty:** The authors are not responsible for damages, data loss, or
  issues arising from use of this software.
- **Not professional advice:** This software does not provide legal, financial,
  medical, or other professional advice.
- **Third-party services:** External services have their own terms of service.
- **Security:** No software can be guaranteed free of vulnerabilities.
- **Production use:** Evaluate the software for your environment before
  deploying it.

By using this software, you acknowledge that you have read and understood this
disclaimer.

## License

MIT License - see [LICENSE.md](LICENSE.md)
