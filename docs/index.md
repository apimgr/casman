# CASMAN

7,123 license-reviewed Linux, GNU coreutils, systemd, FreeBSD, OpenBSD, NetBSD, DragonFly, and macOS manual pages embedded in a single binary. Additional source families remain under review.

## Quick Start

```bash
# Docker
docker run --rm --name "casman-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
  -p 172.17.0.1:64580:80 ghcr.io/apimgr/casman:latest

# Binary
./casman-linux-amd64
```

## Features

- **Embedded Man Pages** - The verified catalog is embedded in the binary; see the [development guide](development.md) for current source coverage and provenance gaps
- **Current Sources** - Linux man-pages, GNU coreutils, systemd, FreeBSD, OpenBSD, NetBSD, and DragonFly BSD; additional IDEA.md source families are being reviewed before import
- **Sections** - Browse sections and platform availability present in the current catalog
- **Multiple Formats** - HTML, plain text, Markdown, JSON, and preserved raw source
- **Full-Text Search** - Search the embedded catalog with highlighting
- **Compare** - Side-by-side comparison across platforms
- **Export** - Download individual man pages or platform/section bundles as PDF, EPUB, MOBI, or standalone HTML, with no-JavaScript export options
- **Bookmarks** - Save pages in this browser and build a standalone HTML book from explicitly fetched public pages
- **REST API** - Programmatic access to the embedded catalog
- **GraphQL** - Read-only query endpoint with JSON and browser form access
- **CLI Client** - Terminal interface with TUI mode
- **PWA Support** - Installed apps cache static assets and eligible public pages for offline use
- **Translations** - Exact stored translations by language, platform, section, and page
- **Interface languages** - Embedded English, Spanish, French, German, Italian, and Arabic catalogues
- **Guest Preferences** - Cookie-backed theme, language, and consent settings, with cross-device sync and reset
- **Owner Tokens** - Anonymous primary and linked credentials for protected integrations
- **MCP Streamable HTTP** - Bearer-authenticated API tools at `/api/v1/server/mcp` with `/api/mcp` and `/mcp` aliases
- **Security Reporting** - Instance-specific security contacts, disclosure policy, and encrypted private reports

Versioned API examples use `/api/v1` by default; `server.api_version` in
`server.yml` selects the canonical versioned prefix.

## Documentation

- [Installation](installation.md) - How to install and run
- [Configuration](configuration.md) - All configuration options
- [API Reference](api.md) - REST API, Swagger, GraphQL
- [CLI Reference](cli.md) - Command-line client
- [Server Operations](admin.md) - Configuration and command-line operations
- [Security](security.md) - Security boundaries and reporting
- [Integrations](integrations.md) - Public protocols and integrations
- [Translating](translating.md) - Translation status and contribution guidance
- [Development](development.md) - Contributing guide

## Links

- [Repository](https://github.com/apimgr/casman)
- API Documentation: `/server/docs/swagger` on a running instance
- GraphQL query form: `/server/docs/graphql` on a running instance

## License

MIT - See [LICENSE.md](https://github.com/apimgr/casman/blob/main/LICENSE.md)
