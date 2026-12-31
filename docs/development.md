# Development Guide

## Prerequisites

- Docker (required for building)
- Make
- Git

## Clone

```bash
git clone https://github.com/apimgr/casman casman
cd casman
```

`src/server/data/manpages.db` must be a real SQLite database before building
or running the application. Rebuild it from the tracked, pre-rendered platform
directories by running the catalog script from the repository checkout; it
starts the Go toolchain container itself:

```bash
bash scripts/build_catalog.sh
```

This imports the repository's source snapshot,
normalizes catalog timestamps from `SOURCE_DATE_EPOCH` (default `0`), compacts
the SQLite database with `VACUUM`, and then verifies its integrity. This
normalizes timestamps and removes unused database pages. Two consecutive
builds of the current tracked snapshot produced byte-identical databases. The
command does not download or refresh upstream content. The active database
contains 7,123 provenance- and license-verified rows: 1,495 from Linux
man-pages 6.20, 108 from GNU coreutils 9.13, 73 from systemd 262.2, 3,138
from FreeBSD 15.1, 661 from OpenBSD 8.0, 1,478 from NetBSD 11.1, two from
DragonFly BSD 6.4.2, and 168 from pinned Apple OSS repositories for macOS. It
is a partial catalog;
some IDEA.md source families remain unlocked, unimported, or under license
review. `scripts/loader --verify-only` checks SQLite integrity, every page's
complete provenance and preserved source, and bundled license text. It does
not establish catalog coverage or freshness.
No trustworthy per-page source dates are available, so catalog timestamps use
`SOURCE_DATE_EPOCH` for repeatable builds and default to `0` when it is unset.

The source inventory at `scripts/catalog-sources.tsv` is the downloader version
and provenance record. Source refreshes select the latest stable upstream
release available when reviewed, then pin its immutable archive or revision;
rolling sources use a dated immutable snapshot. It pins Linux man-pages 6.20,
FreeBSD 15.1, OpenBSD 8.0,
NetBSD 11.1, GNU coreutils 9.13, util-linux 2.42.4, systemd 262.2, and
DragonFly BSD 6.4.2, and identifies Apple OSS inputs by immutable commit. The
project-source importer handles native roff manuals from Linux man-pages,
FreeBSD, OpenBSD, NetBSD, Apple OSS, GNU coreutils, util-linux, and DragonFly,
and generates systemd's XML manuals through the pinned source's Meson
`./man/man` target. Run it in a network-enabled Linux container with `bash`,
`ca-certificates`, core utilities, `curl`, `git`, `jq`, `gzip`, `bzip2`, `xz`,
`tar`, and `groff` or `mandoc`; systemd imports also require Meson and Ninja:

```bash
bash scripts/download_project_manpages.sh gnu_coreutils
bash scripts/download_project_manpages.sh util_linux
bash scripts/download_project_manpages.sh systemd
bash scripts/download_project_manpages.sh dragonfly_bsd
bash scripts/download_project_manpages.sh freebsd_src
bash scripts/download_project_manpages.sh openbsd_man
bash scripts/download_project_manpages.sh netbsd_man
bash scripts/download_macos_manpages.sh
```

The `linux_manpages`, `gnu_coreutils`, `util_linux`, `systemd`, `dragonfly_bsd`,
`freebsd_src`, `openbsd_man`, and `netbsd_man` family names can be passed to
`scripts/download_project_manpages.sh`. `scripts/download_all_manpages.sh`
accepts an optional output directory and family name; the BSD family aliases
are `freebsd`, `openbsd`, and `netbsd`; `macos` imports the nine pinned Apple
OSS repositories. The platform-specific BSD downloaders are compatibility
entry points to that license-aware importer; they do not
scrape installed or binary package manuals. Debian, Ubuntu, and Alpine families
fail closed until pinned, page-level licensing importers are complete.
Sources without a pinned, page-level licensing path are rejected with an
actionable error instead of being imported without provenance. The importer
writes native roff sources (and generated roff for systemd XML), per-page
metadata sidecars, and upstream
notices under `src/data/man/`; it does not update the database. The generated
`systemd.index.7` page has no original XML source, so the importer intentionally
skips it and reports it separately from unresolved source mappings. Each
imported page must have an exact supported SPDX identifier on its source file, a
recognized canonical BSD-2-Clause or BSD-3-Clause notice, or a documented
upstream default that explicitly covers that file. Unknown and compound
license expressions are skipped and counted. Native roff imports also require
every `.so` component to resolve inside the pinned source and carry the same
established license; unresolved or mixed-license components are skipped. GPL,
LGPL, and GFDL
pages may remain independent works under their own terms when redistribution
is permitted and all conditions and notices are retained. GNU coreutils 9.13's
108 imported help pages each carry the page-level GPL-3.0-or-later statement;
the earlier 9.11 pages remain preserved as excluded, unverified source data.
The importer records
the publisher, origin, version, revision, license identifier and reference,
retrieval time, modifications, and stable notice key. `/server/about` lists
each notice referenced by records in the active database, along with its
license text and provenance. A repository-wide
license notice is preserved but is not treated as a page's license. Existing
unrelated rows are not assigned guessed provenance. Rebuild the
database only after any deliberate corpus refresh using the Go-container
command above.
For Linux man-pages conditional copyleft licenses, the page's original
leading roff notice is preserved verbatim in rendered pages and generated
exports as well as the raw-source download.

Linux man-pages checks its archive against the [signed upstream sums
file](https://kernel.org/pub/linux/docs/man-pages/sha256sums.asc); BSD archive
checksums are checked against upstream checksum files. The Apple commits are
not mapped to one macOS point release. The manifest also marks IDEA.md sources
that remain unpinned, unimported, or unresolved for licensing. These source
downloaders are separate from the catalog rebuild; only records that pass the
provenance and license gate enter the active snapshot.

## Build

All builds use containers - no local Go installation required.

```bash
# Debug binaries for all supported platforms
make build

# Production binaries, source archive, and checksums (does not publish)
make release

# Build and verify the local container image, run the complete gate, or inspect targets
make docker
make test
make help
make clean
```

`make docker` checks the built image for `bash`, `curl`, `tor`, `i2pd`, and
`tini`, then polls the JSON API health endpoint for Tor to become healthy
within the configured bootstrap timeout (180 seconds by default). A runner
without outbound network may report `starting` or `unavailable`; the check
prints `SKIP: no outbound network` unless `REQUIRE_OVERLAY=1` requires Tor to
be healthy.

## Run

```bash
# Run the Docker binary-validation tier or Incus service-lifecycle tier
./tests/run_tests.sh
./tests/incus.sh
```

## Testing

```bash
# Run tests
make test

# Run the Debian/systemd and Alpine/OpenRC service-lifecycle tier through the gate
make test INCUS_ONLY=1

# Run the optional clean-OS VM tier through the gate
make test VIRT_ONLY=1

# Run browser end-to-end tests through the gate
make test E2E_ONLY=1

# Run the basic Docker binary-validation tier
./tests/run_tests.sh

# Run full service-lifecycle tests in Debian/systemd and Alpine/OpenRC (default)
./tests/incus.sh

# Run one init system only
./tests/incus.sh systemd
./tests/incus.sh openrc

# Fail if Tor or I2P cannot bootstrap
REQUIRE_OVERLAY=1 ./tests/incus.sh all

# Run clean-OS VM tests on Incus, libvirt, or VirtualBox
./tests/virt.sh

# Run browser end-to-end tests (on demand)
./tests/e2e.sh
```

The routine `make test` gate starts isolated PostgreSQL, MariaDB, and SQL
Server containers for live remote-database schema, cache, archive-seeding, and
backup-secret checks, then removes those containers and their network.

The browser end-to-end harness builds the application in Docker and runs it
against a headless Chromium browser in an isolated Docker network. It requires
Docker, Python 3, and Git, and pulls the configured Go and browser images
before each run. If the default Docker subnet overlaps an existing network,
set `CASMAN_E2E_NETWORK_SUBNET` to an unused CIDR for the run. This check is on
demand and is not part of `make test`.
`tests/run_tests.sh` runs the basic Docker binary-validation tier.
`tests/incus.sh` requires both Docker and Incus. Its default `all` mode runs
the full service lifecycle in Debian Trixie with systemd and Alpine 3.25 with
OpenRC, sequentially; pass `systemd` or `openrc` to run one mode. Each mode
checks service installation and enablement, start, restart, stop/start,
container restart persistence, disable, re-install, and uninstall. Overlay
checks cover Tor and opt-in I2P. The containers need outbound network access
for Tor/I2P bootstrap; by default, an unavailable overlay is reported as a
skip while its health contract is still checked. Set `REQUIRE_OVERLAY=1` to
make unsuccessful bootstrap fail the test.
`tests/virt.sh` is the standalone clean-OS VM tier. It supports Incus with
QEMU/KVM, libvirt, and VirtualBox; auto-detects the first usable backend or
accepts `VIRT_BACKEND=incus|libvirt|virtualbox`. Incus downloads Debian Trixie
and Alpine 3.25 images. libvirt and VirtualBox require readable cloud-init
images in `VIRT_IMAGE_SYSTEMD` and `VIRT_IMAGE_OPENRC`; VirtualBox also requires
`cloud-localds` to create SSH seed media. A VM run shares the full Incus guest
service and overlay suite, checks the guest kernel and I2P default, then runs a
cold power cycle. Missing VM support or images fail with an error rather than
being skipped. VM image boot and Secure Boot settings are backend dependent.
Both Docker and Incus tiers test every operator route with missing, wrong,
owner, linked, and server credentials, plus a token in the query string. They
also exercise linked-token CLI health, two read commands, and an unknown-page
failure. Each script builds only the local-platform debug binaries in the Go
toolchain container and uses a private per-run binary directory.
`make test` runs vet, static analysis, vulnerability checks, shell checks, and
the Go unit suite in the Go container, enforces at least 60% total coverage,
then runs the basic binary checks. The Docker tier builds the local-platform
server and CLI debug binaries directly in the Go toolchain container and
exercises them in Alpine. Runtime test data lives under a
project-scoped OS temporary directory that the script removes when it exits.
The Incus tier uses Docker for the local-platform build and the Debian/systemd
plus Alpine/OpenRC containers for service checks.

## Project Structure

```
src/                    # Go source code
├── main.go             # Server entry point
├── config/             # Configuration
├── server/             # HTTP server
├── client/             # CLI client
└── ...

docker/                 # Docker files
├── Dockerfile          # Multi-stage build
└── docker-compose.yml  # Production compose

docs/                   # Documentation (MkDocs)
tests/                  # Test scripts
scripts/                # Production scripts
```

## Contributing

1. Fork the repository
2. Create feature branch (`git checkout -b feature/amazing`)
3. Make changes
4. Run tests (`make test`)
5. Submit pull request

## Code Style

- Follow Go standard formatting (`gofmt`)
- Comments above code, never inline
- Add tests for new features
- Update documentation
