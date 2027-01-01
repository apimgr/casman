## Project description

**casman** is a self-contained man page application with a growing catalog of license-reviewed pages from multiple operating systems and distributions. Unlike traditional `man` commands that rely on locally installed pages, casman embeds its eligible catalog in a single binary; coverage is partial and expands as source and redistribution terms are verified.

Think `man.cgi` but:
- Eligible catalog pages built-in (no runtime page-source dependency)
- Multi-platform coverage across BSD, macOS, Linux, Void, and other systems
- Modern web interface with search
- API for programmatic access
- Single static binary deployment

## Project variables

project_name: casman
project_org: apimgr
internal_name: casman
internal_org: apimgr
app_name: casman
owner_token: "generated at runtime"
resource_label_plural: man pages

## Business logic

### Product scope & non-goals

casman is a read-only public catalog of Unix and operating-system manual pages. It provides browser browsing and search, man-page format views, cross-platform comparisons, local bookmarks and history, exact stored translations, export, and public read APIs. The catalog is embedded and available without a runtime connection to a page source. The product does not provide user accounts, page editing, arbitrary uploads, or an administration dashboard.

Operators can configure a shared or language-specific branding tagline and metadata description. The description appears in discovery and health metadata and does not replace visible About page content.

Notification email counts, durations, and sizes use locale-aware number formatting. Admin notification webhook subjects and summary text follow the resolved interface language. Machine-readable timestamps in API responses, logs, audit entries, and webhook payloads remain RFC 3339 UTC.

User-facing dates and times use locale layouts. Server requests use the resolved timezone, and startup output uses the configured interface language and server timezone.

CLI validation and configuration errors use the resolved interface language.

The `/server/preferences/bookmarks` page is titled “Bookmarks”; it explains the browser-local bookmark list and its import and export data.

### Roles & permissions

- Visitors can read public catalog pages, search and browse, compare pages, export content, manage their own browser-only preferences, bookmarks, and history, and submit browser forms safely with or without JavaScript.
- Server operators install and configure the service and control its optional integrations outside the browser administration surface.
- Translators and source maintainers can contribute through the upstream man-page projects; casman does not offer an in-product editing role.
- No user account or role grants permission to edit catalog content.

### Data model & sensitivity

A catalog page is identified by its name, section, platform, and language. This durable public entity is the registered `manpage` content resource for GeoIP restrictions; its canonical ID is `manpage:` followed by the unpadded base64url encoding of those four identity fields joined by NUL bytes. It may include distro and source-version metadata, title, synopsis, description, raw source, rendered HTML/text/Markdown, cross-references, and update time. Catalog pages and their metadata are public. Page-view data is operational input for aggregate popularity and statistics. Bookmarks, history, theme, language, and consent choices belong to the visitor's browser and are not account records. Operator configuration, credentials, logs, and backups are private deployment data.

### Trust boundaries & external services

Man-page repositories and archives listed in the source inventory are external sources; imported content is untrusted data and must not execute as browser code. Normal page reads use the embedded catalog and do not fetch a source at request time. Optional operator-configured integrations such as SMTP, certificate issuance, Tor, and I2P are external dependencies; GeoIP is built in and downloads its data at runtime. None of these services or datasets is a prerequisite for reading the embedded catalog. Browser requests and all query, path, and header values are untrusted.

### Threat model & abuse cases

The protected assets are the embedded catalog, private operator data, service availability, and visitor privacy. Relevant abuse includes high-volume scraping or search that exhausts CPU or memory, malformed paths and query strings, Host or forwarded-header injection, malicious markup embedded in imported pages, and attempts to expose configuration or backup files. Public source content and network requests are untrusted. The service must bound requests, validate inputs, escape or safely render source text, generate public URLs only from trusted request context, and keep private deployment files outside the served tree. Browser-only preferences and history must not become server-side visitor profiles.

### Security decisions & exceptions

The catalog is intentionally read-only and public. The product has no user accounts, public uploads, or browser-based server administration. Preferences, bookmarks, and history remain in the visitor's browser. Optional network integrations are controlled by server configuration and must not make the built-in catalog unavailable when disabled or unreachable.

Cookie consent keeps essential cookies enabled and lets visitors opt in to preference and analytics categories. Cookie descriptions use the selected interface language, and the analytics notice reflects the deployment's data-sharing policy.

### API routes

All catalog reads are public and return JSON on `/api/` routes. The browser preference API is limited to visitor preference data; it does not manage server configuration. GraphQL is read-only. The route inventory below records project-defined API routes and compatibility aliases.

| Method | Path | Auth | Purpose and request/response summary | GraphQL field / exclusion reason |
|--------|------|------|-------------------------------------|----------------------------------|
| GET | `/api/v1/stats` | Public | Catalog and usage statistics. | `stats` |
| GET | `/api/v1/sections` | Public | Section list and counts. | `sections` |
| GET | `/api/v1/platforms` | Public | Platform list and counts. | `platforms` |
| GET | `/api/v1/browse` | Public | First page of the catalog with available section and platform filters. | `browse` |
| GET | `/api/v1/browse/{section}` | Public | Paginated catalog entries for one manual section. | `browseSection` |
| GET | `/api/v1/browse/os/{os}` | Public | Paginated catalog entries for one operating-system platform. | `browseOS` |
| GET | `/api/v1/languages` | Public | Stored language codes and page counts. | `languages` |
| GET | `/api/v1/popular` | Public | Popular catalog pages. | `popular` |
| GET | `/api/v1/man/{name}` | Public | Best matching page by name. | `manName` |
| GET | `/api/v1/man/{section}/{name}` | Public | Page by section and name. | `manSectionName` |
| GET | `/api/v1/man/{os}/{section}/{name}` | Public | Page by platform, section, and name. | `manOsSectionName` |
| GET | `/api/v1/man/{lang}/{os}/{section}/{name}` | Public | Exact stored translation; unavailable rows return not found. | `manLangOsSectionName` |
| GET | `/api/v1/search?q={term}` | Public | Search with query and optional section, platform, page, and limit filters. | `search` |
| GET | `/api/v1/autocomplete?q={term}` | Public | Name suggestions. | `autocomplete` |
| GET | `/api/v1/suggest?q={term}` | Public | Related page suggestions. | `suggest` |
| GET | `/api/v1/compare/{name}` | Public | Compare a page across platforms. | `compareName` |
| GET | `/api/v1/compare/{section}/{name}` | Public | Compare a page within a section. | `compareSectionName` |
| GET | `/api/v1/whatis/{name}` | Public | One-line page descriptions. | `whatisName` |
| GET | `/api/v1/apropos?q={term}` | Public | Search page descriptions. | `apropos` |
| GET | `/api/v1/tldr/{name}` | Public | Short page summary and examples. | `tldrName` |
| GET | `/api/v1/export/formats` | Public | Supported page export formats. | `exportFormats` |
| GET | `/export/section/{section}` | Public | Download all pages in a section; the section path value ends in the requested format suffix (`.pdf`, `.epub`, `.mobi`, or `.html`), and the response is an attachment. | N/A — binary document downloads are not representable in GraphQL. |
| GET | `/export/platform/{platform}` | Public | Download all pages for a platform; the platform path value ends in the requested format suffix (`.pdf`, `.epub`, `.mobi`, or `.html`), and the response is an attachment. | N/A — binary document downloads are not representable in GraphQL. |
| GET | `/api/v1/server/preferences/bookmarks` | Public | Describe browser-local bookmark storage and its import/manage API paths; saved records remain in the browser. | `serverPreferencesBookmarks` |
| POST | `/api/v1/server/preferences/bookmarks/import` | Public | Validate and normalize a submitted bookmark document as a browser-owned working copy without storing it. | `postServerPreferencesBookmarksImport` |
| POST | `/api/v1/server/preferences/bookmarks/manage` | Public | Apply add, remove, clear, upload, or export to a submitted browser-owned working copy without storing it. | `postServerPreferencesBookmarksManage` |
### Page routes

The public catalog pages and browser-owned bookmark actions are the
project-defined server-rendered routes. Template server pages and preference
forms are inventoried in AI.md.

| Path | Method | Page or action | Auth | Purpose | Form fields | Paired API route |
|------|--------|---------------|------|---------|-------------|------------------|
| `/search` | GET | Search | Public | Search the catalog. | N/A | N/A |
| `/browse` | GET | Browse catalog | Public | Browse the first page of the catalog. | N/A | N/A |
| `/browse/{section}` | GET | Browse section | Public | Browse a manual section. | N/A | N/A |
| `/browse/os/{os}` | GET | Browse platform | Public | Browse pages for an operating system. | N/A | N/A |
| `/man/{name}` | GET | Manual page | Public | Read the best matching manual page. | N/A | N/A |
| `/man/{section}/{name}` | GET | Manual page | Public | Read a manual page by section and name. | N/A | N/A |
| `/man/{os}/{section}/{name}` | GET | Manual page | Public | Read a manual page for one operating system. | N/A | N/A |
| `/man/{lang}/{os}/{section}/{name}` | GET | Translated manual page | Public | Read an exact stored translation. | N/A | N/A |
| `/compare/{name}` | GET | Compare pages | Public | Compare a manual page across platforms. | N/A | N/A |
| `/compare/{section}/{name}` | GET | Compare pages | Public | Compare a manual page within one section. | N/A | N/A |
| `/whatis/{name}` | GET | What is | Public | Show a one-line manual page description. | N/A | N/A |
| `/apropos` | GET | Apropos | Public | Search manual page descriptions. | N/A | N/A |
| `/server/preferences/bookmarks` | GET | Bookmarks | Public | Explain browser-local bookmarks and import/export controls. | N/A | N/A |
| `/server/preferences/bookmarks/import` | POST | Import bookmark document | Public | Validate and return the submitted browser-owned working-copy document as a normalized download without storing it. | `csrf_token`, `file` | `/api/v1/server/preferences/bookmarks/import` |
| `/server/preferences/bookmarks/manage` | POST | Manage bookmark working copy | Public | Apply an action to only the submitted browser-owned working copy. | `csrf_token`, `action`, `bookmarks`, optional `file`, `key`, `name`, `section`, `platform` | `/api/v1/server/preferences/bookmarks/manage` |

### Well-known routes

| Path | Methods | Availability and behavior |
|------|---------|---------------------------|
| `/.well-known/pgp-key.asc` | GET, HEAD | Serve the generated security-report PGP public key while a keypair exists; otherwise return 404. |
| `/.well-known/openpgpkey/hu/{hash}` | GET, HEAD | Serve the unarmored transferable WKD key only when the PGP key exists and the configured security contact domain matches the served host. `{hash}` is z-base-32(SHA-1(lowercase email local part)); every other hash or host returns 404. |
| `/.well-known/openpgpkey/policy` | GET, HEAD | Return an empty `application/octet-stream` response only when the PGP key exists and the configured security contact domain matches the served host; otherwise return 404. |

### MCP integration

The remote MCP Streamable HTTP endpoint exposes eligible API operations as
tools, using the same Bearer credentials and token scope as REST. Catalog
workflows use the registered `getBrowse`, `getBrowseSection`, `getBrowseOS`,
`getSearch`, `getManName`, `getManSectionName`, `getCompareName`, and
`getCompareSectionName` tools. A visitor can ask an assistant to browse a
section or platform, find `ls(1)` entries for Linux and FreeBSD, retrieve a
matching manual page, and compare stored platform versions. Search can be
narrowed by section or platform and paged; page retrieval and comparison return
only entries present in the embedded catalog. MCP exposes no separate
resources or prompts. Operator-only tools remain limited to operator
credentials.

#### Core Features

#### Man Page Database
- **Embedded pages**: Every license-eligible page in the verified catalog is
  compiled into the binary; the catalog is intentionally partial and expands
  only when source provenance and redistribution terms are established.
- **Multi-platform**: BSD (FreeBSD, OpenBSD, NetBSD), macOS, Linux (various distros), Void Linux
- **All sections**: 1-9 (User commands, System calls, Library functions, etc.)
- **Versioned**: Track which OS version each page comes from
- **Searchable**: Full-text search across all pages

#### Web Interface
- Browse by section, OS, or alphabetically
- Full-text search with highlighting
- Responsive design (mobile-friendly)
- Syntax highlighting for code examples
- Cross-references (see also) as clickable links
- Dark/light theme support
- Public service pages explain the catalog, privacy practices, contact routes,
  and how to browse, search, compare, and read pages. Security report receipts
  follow the visitor's resolved interface language. Help links to the REST and
  GraphQL references and registered MCP guidance.

#### API
- REST API for programmatic access
- Search endpoint with filters (OS, section, keyword)
- Get specific man page by name/section/OS
- List available pages with pagination
- GraphQL endpoint for complex queries
- Operator debug diagnostics use the resolved request language for error messages.

#### CLI Client
- `casman-cli man <page>` - view man page
- `casman-cli search <term>` - search pages
- `casman-cli list [page]` - list a page of available pages
- TUI mode for interactive browsing
- CLI messages, including configuration warnings and validation errors, follow the selected interface language.

### Man Page Sources

**Strategy:** Prefer official source repositories and releases. Online archives may help locate or compare pages, but their presence does not grant redistribution rights; aggregated mirrors are not import sources without an explicit license grant.

**Content licensing decision:** The owner selected a third-party manual-page corpus and permits bundling individual pages only when the exact page-level license terms permit copying, modification, packaging, and redistribution. Every bundled page must retain its own license, source provenance, and required notices; unknown terms are excluded. This decision does not treat attribution as permission or relicense third-party pages under the project's MIT license.

#### Online Archives
| Source | URL | Coverage |
|--------|-----|----------|
| **man7.org** | man7.org/linux/man-pages/ | Linux man-pages project |
| **manpages.ubuntu.com** | manpages.ubuntu.com | Ubuntu/Debian packages |
| **manpages.debian.org** | manpages.debian.org | Debian stable |
| **FreeBSD Man** | man.freebsd.org | FreeBSD all versions |
| **OpenBSD Man** | man.openbsd.org | OpenBSD current |
| **NetBSD Man** | man.netbsd.org | NetBSD releases |
| **OpenBSD 8.0 manual set** | cdn.openbsd.org/pub/OpenBSD/8.0/amd64/man80.tgz | Official OpenBSD 8.0 manual archive; import only pages with verified per-file terms |
| **NetBSD 11.1 manual set** | cdn.NetBSD.org/pub/NetBSD/NetBSD-11.1/amd64/binary/sets/man.tar.xz | Official NetBSD 11.1 manual archive; import only pages with verified per-file terms |
| **die.net** | linux.die.net/man/ | Linux aggregated |
| **mankier.com** | mankier.com | Multi-distro |

#### Official Repositories
| Source | Repository | Description |
|--------|------------|-------------|
| **man-pages** | kernel.org/doc/man-pages | Linux kernel/libc docs |
| **GNU coreutils** | git.savannah.gnu.org | Core utilities (ls, cp, mv) |
| **util-linux** | github.com/util-linux | System utilities |
| **systemd** | github.com/systemd/systemd | systemd man pages |
| **FreeBSD src** | github.com/freebsd/freebsd-src | FreeBSD base system |
| **OpenBSD src** | github.com/openbsd/src | OpenBSD base system |
| **NetBSD src** | github.com/NetBSD/src | NetBSD base system |
| **Apple OSS** | opensource.apple.com | Darwin/XNU pages |
| **Void Linux** | github.com/void-linux | Void-specific pages |
| **Alpine** | gitlab.alpinelinux.org | Alpine/musl pages |

#### Intended Coverage by Platform
| Platform | Sources |
|----------|---------|
| **Linux** | man-pages, GNU, util-linux, systemd, distro packages |
| **FreeBSD** | FreeBSD src, man.freebsd.org |
| **OpenBSD** | OpenBSD src, OpenBSD 8.0 manual set, man.openbsd.org |
| **NetBSD** | NetBSD src, NetBSD 11.1 manual set, man.netbsd.org |
| **DragonFly** | DragonFly gitweb |
| **macOS** | Apple OSS, BSD heritage |
| **Void Linux** | Void packages |
| **Alpine** | Alpine packages |
| **POSIX** | IEEE Std 1003.1 (where available) |

### Data Model

#### Man Page
```yaml
page:
  name: "ls"
  section: 1
  title: "list directory contents"
  os: "linux"
  distro: "debian"
  version: "bookworm"

  # Source
  source_format: "groff"          # groff, mdoc, markdown
  source_raw: "<original content>"
  source_url: "https://..."

  # Pre-rendered formats (all generated at build time)
  rendered:
    html: "<html with colorization>"
    txt: "plain text output"
    md: "# ls(1)\n\n**NAME**\n..."

  # Metadata
  see_also: ["dir(1)", "vdir(1)"]
  synopsis: "ls [OPTION]... [FILE]..."
  description_short: "list directory contents"
  updated_at: "2024-01-15"

  # Search indexing
  search_text: "normalized searchable text"
```

#### Section Definitions
| Section | Name | Description |
|---------|------|-------------|
| 1 | User Commands | Executable programs, shell commands |
| 2 | System Calls | Kernel system calls |
| 3 | Library Functions | C library functions |
| 4 | Devices | Device files, special files (/dev/*) |
| 5 | File Formats | Configuration file formats |
| 6 | Games | Games and screensavers |
| 7 | Miscellaneous | Conventions, protocols, standards |
| 8 | Admin Commands | System administration commands |
| 9 | Kernel | Kernel routines (Linux-specific) |
| n | New/Tcl | New documentation, Tcl/Tk commands |
| x | X Window System | X11/Xorg related documentation |

Section and platform names and descriptions are translated in interface and
API metadata using the selected interface language. Their identifiers remain
canonical so clients can filter and join catalog data consistently.
OpenAPI operation, tag, parameter, request, response, and schema descriptions,
along with GraphQL type, field, and argument descriptions, use that language too.

### URL Structure

#### Web Routes
| Route | Description |
|-------|-------------|
| `/` | Homepage with search |
| `/man/{name}` | Show page (best match) |
| `/man/{section}/{name}` | Show page in section |
| `/man/{os}/{section}/{name}` | Show specific OS page |
| `/man/{lang}/{os}/{section}/{name}` | Full path with language |
| `/search?q={term}` | Search results |
| `/browse` | Browse all pages |
| `/browse/{section}` | Browse by section |
| `/browse/os/{os}` | Browse by OS |
| `/compare/{name}` | Compare page across platforms |
| `/compare/{section}/{name}` | Compare within section |
| `/whatis/{name}` | One-line description |
| `/apropos?q={term}` | Search descriptions |
| `/export/{type}/{id}` | Bulk export (section, platform) |
| `/sitemap.xml` | Sitemap index |
| `/robots.txt` | Crawler instructions |
| `/feed.xml` | Atom feed (all updates) |
| `/feed/{platform}.xml` | Platform-specific feed |
| `/feed/section/{num}.xml` | Section-specific feed |

#### API Routes
| Route | Description |
|-------|-------------|
| `/api/v1/man/{name}` | Get page (JSON) |
| `/api/v1/man/{section}/{name}` | Get page in section |
| `/api/v1/man/{os}/{section}/{name}` | Get specific OS page |
| `/api/v1/man/{lang}/{os}/{section}/{name}` | Full path with language |
| `/api/v1/search?q={term}` | Full search with results |
| `/api/v1/autocomplete?q={term}` | Quick autocomplete (name matches only) |
| `/api/v1/suggest?q={term}` | "Did you mean..." suggestions |
| `/api/v1/sections` | List sections with counts |
| `/api/v1/platforms` | List platforms/OS with counts |
| `/api/v1/browse` | Browse catalog entries with pagination |
| `/api/v1/browse/{section}` | Browse entries in a section |
| `/api/v1/browse/os/{os}` | Browse entries for a platform |
| `/api/v1/languages` | List available languages |
| `/api/v1/popular` | Popular/trending pages |
| `/api/v1/stats` | Database statistics |
| `/api/v1/compare/{name}` | Compare page across platforms |
| `/api/v1/compare/{section}/{name}` | Compare within section |
| `/api/v1/whatis/{name}` | One-line description |
| `/api/v1/apropos?q={term}` | Search descriptions |
| `/api/v1/tldr/{name}` | Get TLDR summary only |
| `/api/v1/export/formats` | List available export formats |

#### Search API Parameters
| Parameter | Type | Description |
|-----------|------|-------------|
| `q` | string | Search query (required) |
| `section` | int | Filter by section (1-9) |
| `os` | string | Filter by OS (linux, freebsd, etc.) |
| `distro` | string | Filter by distro (debian, ubuntu, etc.) |
| `type` | string | Search type: `name`, `content`, `all` (default) |
| `page` | int | Page number (default: 1) |
| `limit` | int | Results per page (default: 25, max: 100) |
| `sort` | string | Sort: `relevance`, `name`, `section` |

#### Search Response Format
```json
{
  "query": "ls",
  "total": 127,
  "page": 1,
  "limit": 25,
  "results": [
    {
      "name": "ls",
      "section": 1,
      "title": "list directory contents",
      "os": "linux",
      "distro": "debian",
      "snippet": "...list information about <mark>files</mark>...",
      "score": 0.95,
      "url": "/man/linux/1/ls"
    }
  ],
  "suggestions": ["lsof", "lsblk", "lscpu"],
  "filters": {
    "sections": [{"id": 1, "count": 45}, {"id": 8, "count": 32}],
    "platforms": [{"id": "linux", "count": 67}, {"id": "freebsd", "count": 28}]
  }
  }
```

### Search Features

### Search Box
- **Prominent placement**: Center of homepage, sticky header on other pages
- **Autocomplete**: Live suggestions as you type (debounced, 150ms)
- **Recent searches**: Show user's recent searches (localStorage)
- **Popular searches**: Show trending/popular searches
- **Keyboard shortcut**: `/` or `Ctrl+K` to focus search

### Search Types
| Type | Trigger | Example | Behavior |
|------|---------|---------|----------|
| **Quick** | Just type | `ls` | Search names first, then content |
| **Name only** | `name:` prefix | `name:ls` | Only match page names |
| **Content** | `content:` prefix | `content:directory` | Full-text content search |
| **Section** | `section:` or number | `1 ls` or `section:1 ls` | Filter by section |
| **OS** | `os:` prefix | `os:freebsd ls` | Filter by OS/platform |
| **Combined** | Multiple | `os:linux section:1 copy` | All filters combined |

### Search Results
- **Grouped by relevance**: Exact name match → partial name → content match
- **Snippets**: Show matching context with highlighted terms
- **Metadata shown**: Section, OS, short description
- **Pagination**: 20 results per page with numbered links that preserve filters
- **Sort options**: Relevance, name (A-Z), section, OS

### Autocomplete Dropdown
```
┌─────────────────────────────────────────────┐
│ 🔍 ls                                    ✕  │
├─────────────────────────────────────────────┤
│ 📄 ls(1)         - list directory contents  │
│ 📄 lsof(8)       - list open files          │
│ 📄 lsattr(1)     - list file attributes     │
│ 📄 lsblk(8)      - list block devices       │
│ 📄 lscpu(1)      - display CPU info         │
├─────────────────────────────────────────────┤
│ 🔎 Search all for "ls"                      │
└─────────────────────────────────────────────┘
```

### User Interface

### Global Header
```
┌─────────────────────────────────────────────────────────────────┐
│ 🔧 casman    [🔍 Search...          ]  [Section ▼] [OS ▼] [☀/🌙]│
└─────────────────────────────────────────────────────────────────┘
```

### Dropdown Menus

#### Section Dropdown
```
┌──────────────────────────┐
│ All Sections          ▼ │
├──────────────────────────┤
│ ○ All Sections           │
│ ─────────────────────────│
│ ○ 1 - User Commands      │
│ ○ 2 - System Calls       │
│ ○ 3 - Library Functions  │
│ ○ 4 - Special Files      │
│ ○ 5 - File Formats       │
│ ○ 6 - Games              │
│ ○ 7 - Miscellaneous      │
│ ○ 8 - System Admin       │
│ ○ 9 - Kernel             │
└──────────────────────────┘
```

#### OS/Platform Dropdown
```
┌──────────────────────────┐
│ All Platforms         ▼ │
├──────────────────────────┤
│ ○ All Platforms          │
│ ─────────────────────────│
│ ▸ Linux                  │
│   ├ Debian/Ubuntu        │
│   ├ RHEL/Fedora          │
│   ├ Arch                 │
│   ├ Alpine               │
│   └ Void                 │
│ ▸ BSD                    │
│   ├ FreeBSD              │
│   ├ OpenBSD              │
│   ├ NetBSD               │
│   └ DragonFly            │
│ ○ macOS                  │
│ ○ POSIX                  │
└──────────────────────────┘
```

#### Format Dropdown (on man page view)
```
┌──────────────────────────┐
│ View as: HTML         ▼ │
├──────────────────────────┤
│ ● HTML (formatted)       │
│ ○ Plain Text             │
│ ○ Markdown               │
│ ○ Raw Source             │
│ ─────────────────────────│
│ ⬇ Download as...         │
│   └ PDF                  │
└──────────────────────────┘
```

### Homepage

- Title: Search manual pages.
- Description: Browse and search the Unix manual page catalog.
- Actions: none.
- Lead component: `search-form`, a GET form that searches the catalog without JavaScript.
- The homepage contains no catalog statistics, popular-page list, browse list, badges, or feature claims. Catalog browsing remains available from the site navigation.

### Search

Visitors search the embedded manual catalog by command name or text. The
search page supports platform and manual-section filters. The homepage exposes
the primary query field; catalog browsing remains available in the site
navigation.

### Man Page View Layout
```
┌─────────────────────────────────────────────────────────────────┐
│ 🔧 casman    [🔍 Search...          ]  [Section ▼] [OS ▼] [☀/🌙]│
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ← Back    ls(1) - list directory contents    [View as ▼] [📋]  │
│                                                                  │
│  ┌─────────────────────────────────────────────────────────────┐│
│  │ Also available: FreeBSD │ OpenBSD │ NetBSD │ macOS          ││
│  └─────────────────────────────────────────────────────────────┘│
│                                                                  │
│  ┌──────────────┐  ┌───────────────────────────────────────────┐│
│  │ Contents     │  │ NAME                                      ││
│  │ ──────────── │  │   ls - list directory contents            ││
│  │ • NAME       │  │                                           ││
│  │ • SYNOPSIS   │  │ SYNOPSIS                                  ││
│  │ • DESCRIPTION│  │   ls [OPTION]... [FILE]...                ││
│  │ • OPTIONS    │  │                                           ││
│  │ • EXAMPLES   │  │ DESCRIPTION                               ││
│  │ • SEE ALSO   │  │   List information about the FILEs...     ││
│  │              │  │                                           ││
│  └──────────────┘  │ OPTIONS                                   ││
│                    │   -a, --all                                ││
│                    │       do not ignore entries starting...    ││
│                    │                                           ││
│                    │   -l  use a long listing format           ││
│                    │                                           ││
│                    └───────────────────────────────────────────┘│
│                                                                  │
│  SEE ALSO: dir(1), vdir(1), chmod(1), chown(1)                  │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

### Interactive Features

#### Table of Contents (Sidebar)
- Auto-generated from page sections
- Sticky sidebar on desktop
- Collapsible on mobile (hamburger menu)
- Highlight current section on scroll
- Click to jump to section

#### Cross-References
- All `SEE ALSO` entries are clickable links
- Hover preview (tooltip with short description)
- Links to same OS version when available, fallback to best match

#### Copy Features
- Copy button on code blocks
- Copy entire page (plain text)
- Copy link to specific section (`#SYNOPSIS`)

#### Keyboard Navigation
| Key | Action |
|-----|--------|
| `/` or `Ctrl+K` | Focus search |
| `Escape` | Close dropdown/modal |
| `↑` / `↓` | Navigate autocomplete |
| `Enter` | Select/submit |
| `j` / `k` | Scroll (vim-style) |
| `g` `g` | Go to top |
| `G` | Go to bottom |
| `[` / `]` | Previous/next section |
| `?` | Show keyboard shortcuts |

### Mobile Responsive
- Hamburger menu for navigation
- Fixed consent and update banners preserve footer clearance
- The server renders `.has-banner-dock` on `<body>` before first paint when the
  consent banner is present. JavaScript adds the class while offline or while
  an installed-app update banner is visible, then removes it when the last dock
  banner is dismissed, so the fixed dock never covers page content.
- Full-width search
- Collapsible TOC
- Swipe gestures for navigation
- Touch-friendly dropdowns

### Theme Support
- Dark mode (default)
- Light mode
- Auto (follow system preference)
- Persist choice using the server-readable theme preference cookie

### Compare Feature

Compare the same man page across different platforms side-by-side.

### Compare URL Structure
| Route | Description |
|-------|-------------|
| `/compare/{name}` | Compare page across all available platforms |
| `/compare/{name}?platforms=linux,freebsd,macos` | Compare specific platforms |
| `/compare/{section}/{name}` | Compare within specific section |

### Compare Layout
```
┌─────────────────────────────────────────────────────────────────┐
│  Compare: ls(1)                              [Add Platform ▼]   │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌─────────────────┐ ┌─────────────────┐ ┌─────────────────┐   │
│  │ Linux (GNU)     │ │ FreeBSD         │ │ macOS           │   │
│  │ ───────────────│ │ ───────────────│ │ ───────────────│   │
│  │ NAME            │ │ NAME            │ │ NAME            │   │
│  │  ls - list...   │ │  ls - list...   │ │  ls - list...   │   │
│  │                 │ │                 │ │                 │   │
│  │ SYNOPSIS        │ │ SYNOPSIS        │ │ SYNOPSIS        │   │
│  │  ls [OPTION]... │ │  ls [-ABCFGHILPRSTUWZabcd... │ │  ls [-@ABCFGHILOPRSTUWabcd... │   │
│  │                 │ │                 │ │                 │   │
│  │ ⚠ GNU-specific: │ │ ✓ BSD standard  │ │ ✓ BSD + Apple   │   │
│  │ --color=auto    │ │                 │ │ -@ (extended)   │   │
│  └─────────────────┘ └─────────────────┘ └─────────────────┘   │
│                                                                  │
│  Legend: 🟢 Common  🔵 Platform-specific  🔴 Missing            │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

### Compare Features
- Side-by-side scrolling (synchronized or independent)
- Highlight differences (options that exist on one platform but not others)
- Show platform-specific flags/options
- Collapsible sections
- Export comparison as PDF/HTML

### TLDR Summaries

Auto-generated concise summaries shown above full man pages.

### TLDR Generation
- Extract SYNOPSIS for quick command format
- Pull key examples from EXAMPLES section
- Identify most common options (based on usage frequency data)
- Generate 3-5 practical one-liners

### TLDR Display
```
┌─────────────────────────────────────────────────────────────────┐
│  📋 Quick Summary                                    [Collapse] │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ls - list directory contents                                   │
│                                                                  │
│  Common usage:                                                   │
│  ┌─────────────────────────────────────────────────────────────┐│
│  │ ls -la                 # List all files with details        ││
│  │ ls -lh                 # Human-readable sizes               ││
│  │ ls -lt                 # Sort by modification time          ││
│  │ ls -R                  # Recursive listing                  ││
│  │ ls *.txt               # List only .txt files               ││
│  └─────────────────────────────────────────────────────────────┘│
│                                                                  │
│  Key options: -a (all), -l (long), -h (human), -R (recursive)   │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
│                                                                  │
│  📖 Full Man Page                                               │
│  ───────────────                                                │
│  NAME                                                           │
│      ls - list directory contents                               │
│  ...                                                            │
```

### TLDR Data Model
```yaml
tldr:
  name: "ls"
  section: 1
  one_liner: "list directory contents"
  common_examples:
    - cmd: "ls -la"
      desc: "List all files with details"
    - cmd: "ls -lh"
      desc: "Human-readable sizes"
  key_options:
    - flag: "-a"
      desc: "all"
    - flag: "-l"
      desc: "long"
  generated_at: "2025-01-15"
  source: "auto"  # auto-generated vs manual
```

### Bookmarks (localStorage)

Save favorite man pages locally without requiring an account.

### Bookmark Features
- Add/remove bookmarks with one click (star icon)
- Bookmarks stored in localStorage (persists across sessions)
- Bookmark list accessible from header dropdown
- Export/import bookmarks as JSON
- Organize bookmarks with tags (optional)

### Bookmark Storage
```javascript
// localStorage structure
{
  "casman_bookmarks": [
    {
      "name": "ls",
      "section": "1",
      "platform": "linux",
      "added": "2025-01-15T10:30:00Z",
      "tags": ["files", "common"]
    },
    {
      "name": "grep",
      "section": "1",
      "platform": "linux",
      "added": "2025-01-14T15:20:00Z",
      "tags": ["search", "common"]
    }
  ]
}
```

### Bookmark UI
```
┌─────────────────────────────────────────────────────────────────┐
│  ⭐ Bookmarks (5)                                               │
├─────────────────────────────────────────────────────────────────┤
│  📄 ls(1) - Linux                              [✕]              │
│  📄 grep(1) - Linux                            [✕]              │
│  📄 ssh(1) - Linux                             [✕]              │
│  📄 zfs(8) - FreeBSD                           [✕]              │
│  📄 launchd(8) - macOS                         [✕]              │
├─────────────────────────────────────────────────────────────────┤
│  [Export JSON]  [Import]  [Clear All]                           │
└─────────────────────────────────────────────────────────────────┘
```

Bookmark export is available only when JavaScript can read localStorage. After
the visitor explicitly selects Export JSON, the browser creates the file
locally. This browser-local export never sends bookmark data to the server.
Clearing browser-local bookmarks uses a confirmation popover and requires
JavaScript because the server cannot access localStorage. Without JavaScript,
an uploaded bookmark file's in-memory working copy can be cleared through a
native confirmation popover and CSRF-protected form.
Without JavaScript, visitors can explicitly select a JSON bookmark file and
edit that request's working copy using server-rendered forms. The server
validates and processes the selected file in memory, returns the updated file,
and retains no bookmark data. A visitor can also add the current manual page to
a new file or a selected existing file.

### Whatis / Apropos

Traditional man page utilities for quick lookups.

### Whatis
One-line descriptions for man pages (like `whatis` command).

| Route | Description |
|-------|-------------|
| `/whatis/{name}` | Show one-line description |
| `/api/v1/whatis/{name}` | JSON response |

```
$ curl casman.local/whatis/ls
ls(1) - list directory contents

$ curl casman.local/whatis/grep
grep(1) - print lines that match patterns
```

### Apropos
Search man page descriptions (like `apropos` command).

| Route | Description |
|-------|-------------|
| `/apropos?q={term}` | Search descriptions for term |
| `/api/v1/apropos?q={term}` | JSON response |

```
$ curl "casman.local/apropos?q=directory"
ls(1) - list directory contents
mkdir(1) - make directories
rmdir(1) - remove empty directories
cd(1) - change the working directory
pwd(1) - print name of current/working directory
tree(1) - list contents of directories in a tree-like format
```

### Apropos Web UI
```
┌─────────────────────────────────────────────────────────────────┐
│  Apropos: Search man page descriptions                          │
│                                                                  │
│  Search: [directory_____________] [Search]                      │
│                                                                  │
│  Results for "directory":                                       │
│  ─────────────────────────                                      │
│  • ls(1) - list directory contents                              │
│  • mkdir(1) - make directories                                  │
│  • rmdir(1) - remove empty directories                          │
│  • cd(1) - change the working directory                         │
│  • pwd(1) - print name of current/working directory             │
│  • tree(1) - list contents of directories in a tree-like format │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

### Translations (i18n)

Support localized man pages where available.

### Locale Availability

The database's `language` field identifies the language of each stored page.
`/api/v1/languages` reports only language codes and page counts present in the
active database. Availability varies by deployment; no coverage percentage
is guaranteed.

### Translation Routes

The API route `/api/v1/man/{lang}/{platform}/{section}/{name}` returns a
page only when a matching translated row is stored. It returns 404 when that
translation is unavailable; it does not label English content as translated.

### Translation Sources
- Linux: man-pages-l10n project
- FreeBSD: FreeBSD doc translations
- Community contributions

### Export (PDF/EPUB)

Download man pages in various formats for offline use.

### Export Formats
| Format | Extension | Use Case |
|--------|-----------|----------|
| PDF | .pdf | Print, archive |
| EPUB | .epub | E-readers (Kindle, Kobo) |
| MOBI | .mobi | Kindle readers that support KF8 |
| Single HTML | .html | Offline browser viewing |

### Export URL Structure
```
/man/ls.pdf           → Download PDF
/man/ls.epub          → Download EPUB
/man/1/ls.pdf         → Section 1, PDF
/export/section/1.pdf → All section 1 pages as single PDF
/export/platform/linux.epub → All Linux pages as EPUB
```

### Export Options Dialog
```
┌─────────────────────────────────────────────────────────────────┐
│  Export: ls(1)                                                  │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  Format:  ○ PDF  ○ EPUB  ○ MOBI  ○ HTML                        │
│                                                                  │
│  Include: ☑ Table of contents                                  │
│           ☑ TLDR summary                                        │
│           ☐ SEE ALSO pages (bundle related pages)              │
│           ☐ All platforms (comparison bundle)                   │
│                                                                  │
│  Language: [English ▼]                                          │
│                                                                  │
│  [Download]  [Cancel]                                           │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

### Bulk Export
- Export entire sections as single file
- Export by platform
- Export bookmarked pages as bundle
- Generate "man page book" with TOC

### History (localStorage)

Track recently viewed man pages for quick access.

### History Features
- Automatically track viewed pages
- Store last 50 pages (configurable)
- Clear history option
- No account required (localStorage)
- Disable tracking option (privacy)

### History Storage
```javascript
// localStorage structure
{
  "casman_history": [
    {
      "name": "ls",
      "section": "1",
      "platform": "linux",
      "viewed": "2025-01-15T10:30:00Z"
    },
    {
      "name": "grep",
      "section": "1",
      "platform": "linux",
      "viewed": "2025-01-15T10:25:00Z"
    }
  ],
  "casman_history_enabled": true,
  "casman_history_max": 50
}
```

### History UI
```
┌─────────────────────────────────────────────────────────────────┐
│  🕐 History                                         [Clear All] │
├─────────────────────────────────────────────────────────────────┤
│  Today                                                          │
│  • ls(1) - Linux                              10:30 AM          │
│  • grep(1) - Linux                            10:25 AM          │
│  • ssh(1) - Linux                             10:20 AM          │
│                                                                  │
│  Yesterday                                                       │
│  • chmod(1) - Linux                           3:45 PM           │
│  • zfs(8) - FreeBSD                           2:30 PM           │
├─────────────────────────────────────────────────────────────────┤
│  ☐ Disable history tracking                                     │
└─────────────────────────────────────────────────────────────────┘
```

### Print Stylesheet

Optimized CSS for printing man pages.

### Print Features
- Clean, readable layout without navigation
- Proper page breaks (avoid breaking code blocks)
- Monospace font for code/synopsis
- Headers with page name and section
- Page numbers in footer
- QR code with URL (optional)
- Hide interactive elements (buttons, dropdowns)

### Print CSS
```css
@media print {
  /* Hide navigation, search, buttons */
  header, nav, .search-form, .sidebar,
  .bookmark-btn, .copy-btn, footer {
    display: none !important;
  }

  /* Clean layout */
  body {
    font-size: 11pt;
    line-height: 1.4;
    color: #000;
    background: #fff;
  }

  /* Code blocks */
  pre, code, .manpage-synopsis {
    font-family: "Courier New", monospace;
    font-size: 10pt;
    page-break-inside: avoid;
  }

  /* Page breaks */
  h1, h2 { page-break-after: avoid; }
  pre, blockquote { page-break-inside: avoid; }

  /* Header on each page */
  .man-header {
    position: running(header);
    font-weight: bold;
  }

  @page {
    margin: 2cm;
    @top-center { content: element(header); }
    @bottom-center { content: counter(page); }
  }
}
```

### Print Preview
- "Print this page" button
- Print preview modal
- Options: include TLDR, include SEE ALSO descriptions

### Sitemap & SEO

Search engine optimization for discoverability.

### Sitemap Files
| File | Description |
|------|-------------|
| `/sitemap.xml` | Main sitemap index |
| `/sitemap-pages.xml` | All man pages |
| `/sitemap-sections.xml` | Section browse pages |
| `/sitemap-platforms.xml` | Platform browse pages |
| `/robots.txt` | Crawler instructions |

### Sitemap Structure
```xml
<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://casman.example.com/man/ls</loc>
    <lastmod>2025-01-15</lastmod>
    <changefreq>monthly</changefreq>
    <priority>0.8</priority>
  </url>
  <!-- ... thousands more ... -->
</urlset>
```

### robots.txt
```
User-agent: *
Allow: /

# Sitemaps
Sitemap: https://casman.example.com/sitemap.xml

# Rate limiting hint
Crawl-delay: 1

# Exclude admin, API (except docs)
Disallow: /admin/
Disallow: /api/
Allow: /api
```

### SEO Meta Tags
```html
<head>
  <title>ls(1) - list directory contents | casman</title>
  <meta name="description" content="Linux man page for ls - list directory contents. View synopsis, options, examples, and related commands.">
  <meta name="keywords" content="ls, man page, linux, directory, list files, command">

  <!-- Open Graph -->
  <meta property="og:title" content="ls(1) - list directory contents">
  <meta property="og:description" content="Linux man page for ls command">
  <meta property="og:type" content="article">
  <meta property="og:url" content="https://casman.example.com/man/linux/1/ls">

  <!-- Twitter -->
  <meta name="twitter:card" content="summary">
  <meta name="twitter:title" content="ls(1) - list directory contents">

  <!-- Canonical URL -->
  <link rel="canonical" href="https://casman.example.com/man/linux/1/ls">

  <!-- JSON-LD structured data -->
  <script type="application/ld+json">
  {
    "@context": "https://schema.org",
    "@type": "TechArticle",
    "name": "ls(1)",
    "headline": "ls - list directory contents",
    "description": "List information about the FILEs...",
    "operatingSystem": "Linux",
    "applicationCategory": "Command Line Tool"
  }
  </script>
</head>
```

### URL Structure for SEO
- Human-readable URLs: `/man/linux/1/ls` not `/man?id=12345`
- Consistent canonical URLs
- Proper redirects (301) for alternate paths
- Language alternates with hreflang

### RSS/Atom Feeds

Subscribe to updates for new and modified man pages.

### Feed URLs
| Feed | URL | Description |
|------|-----|-------------|
| All updates | `/feed.xml` | All new/updated pages |
| By platform | `/feed/linux.xml` | Linux updates only |
| By section | `/feed/section/1.xml` | Section 1 updates |
| Combined | `/feed/linux/1.xml` | Linux section 1 |

### Feed Content
```xml
<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>casman - Man Page Updates</title>
  <subtitle>New and updated Unix/Linux man pages</subtitle>
  <link href="https://casman.example.com/feed.xml" rel="self"/>
  <link href="https://casman.example.com/"/>
  <updated>2025-01-15T10:30:00Z</updated>
  <id>https://casman.example.com/</id>

  <entry>
    <title>ls(1) updated - Linux</title>
    <link href="https://casman.example.com/man/linux/1/ls"/>
    <id>https://casman.example.com/man/linux/1/ls#2025-01-15</id>
    <updated>2025-01-15T10:30:00Z</updated>
    <summary>list directory contents - Updated options documentation</summary>
    <category term="linux"/>
    <category term="section-1"/>
    <author>
      <name>man-pages project</name>
    </author>
  </entry>

  <entry>
    <title>zfs(8) added - FreeBSD</title>
    <link href="https://casman.example.com/man/freebsd/8/zfs"/>
    <id>https://casman.example.com/man/freebsd/8/zfs#2025-01-14</id>
    <updated>2025-01-14T15:00:00Z</updated>
    <summary>ZFS file system - New page added from FreeBSD 14</summary>
    <category term="freebsd"/>
    <category term="section-8"/>
  </entry>
</feed>
```

### Feed Discovery
```html
<head>
  <!-- Auto-discovery -->
  <link rel="alternate" type="application/atom+xml"
        title="casman Updates" href="/feed.xml">
  <link rel="alternate" type="application/atom+xml"
        title="Linux Updates" href="/feed/linux.xml">
</head>
```

### Feed Options
- Filter by platform, section, or both
- "New pages only" vs "All updates"
- JSON Feed format alternative (`/feed.json`)

### Page Rendering

The catalog preserves each eligible page's original source and stores prepared
HTML, terminal text, and Markdown for consistent display. Requests do not rely
on the visitor's local man-page tools. Standalone HTML, PDF, EPUB, and MOBI
exports are generated when requested from the stored page content.

### Input Formats
- **groff/troff**: Traditional man page format (Linux standard)
- **mdoc**: BSD mandoc format (BSD/macOS standard)
- **Markdown**: Some modern pages (converted to internal format)

### Rendering Pipeline
```
Source (groff/mdoc/md)
    │
    ├─► mandoc parser (primary - handles both formats well)
    │
    ├─► groff parser (fallback - for complex groff macros)
    │
    └─► Standardized Internal Format (AST/JSON)
            │
            ├─► HTML (full colorization, syntax highlighting)
            ├─► Plain text (.txt)
            ├─► Markdown (.md - pretty formatted)
            └─► [Extensible for future formats]
```

### Output Formats (via URL extension)
| Extension | Format | Content-Type | Use Case |
|-----------|--------|--------------|----------|
| (none) | HTML | text/html | Web browser |
| `.html` | Standalone HTML download | text/html | Offline viewing |
| `.shtml` | Print-friendly HTML | text/html | Inline browser printing |
| `.txt` | Plain text | text/plain | Terminal, curl |
| `.md` | Markdown | text/markdown | Documentation, copy-paste |
| `.json` | JSON (metadata + content) | application/json | API integration |
| `.raw` | Original source | text/plain | View raw groff/mdoc |
| `.pdf` | PDF download | application/pdf | Printing and offline reading |
| `.epub` | EPUB download | application/epub+zip | E-book readers |
| `.mobi` | KF8 MOBI download | application/x-mobipocket-ebook | Compatible Kindle readers |

### URL Examples
```
/man/ls              → HTML (default)
/man/ls.html         → Standalone HTML download
/man/ls.shtml        → Print-friendly HTML, displayed inline
/man/ls.txt          → Plain text
/man/ls.md           → Markdown
/man/ls.json         → JSON with metadata
/man/ls.raw          → Original groff source
/man/ls.pdf          → PDF download
/man/ls.epub         → EPUB download
/man/ls.mobi         → KF8 MOBI download
/man/1/ls.txt        → Section 1, plain text
/man/freebsd/1/ls.md → FreeBSD section 1, markdown
```

### HTML Rendering Features
- Full colorization (section headers, options, examples)
- Syntax highlighting for code blocks
- Clickable cross-references (SEE ALSO → links)
- Collapsible sections (optional)
- Copy-to-clipboard for commands
- Responsive tables

### Prepared Catalog Content and Exports
Catalog ingestion prepares HTML, terminal text, and Markdown from the source
page and stores those forms with the original source. The regular page view and
text/Markdown/raw routes serve the corresponding stored form; JSON adds catalog
metadata to the selected page. Standalone HTML, PDF, EPUB, and MOBI responses
are generated on demand. Downloadable formats use attachment responses, while
the print-friendly `.shtml` response stays inline.

### Build Process

### Man Page Collection
1. Download/clone man page sources
2. Parse groff/mdoc into structured data
3. Render to HTML and plain text
4. Store in embedded database (SQLite compiled in)
5. Index for full-text search

### Embedding Strategy
- Use Go `embed` for static assets
- Compress man page content (gzip)
- SQLite database embedded as binary blob
- Build-time generation of search index

### Future Considerations

- **Updates**: Mechanism to update embedded pages
- **User contributions**: Allow corrections/additions
- **API rate limiting**: For public deployments
- **Caching**: CDN-friendly responses

### Non-Features (Out of Scope)

- User accounts (read-only public service)
- Admin web UI, dashboard, and browser-based server settings
- Page editing through web UI
- Custom page uploads
- Real-time page fetching from external sources

### JavaScript features

| File | Page or component | User action | Why HTML, CSS, and the server cannot do it |
|------|------------------|-------------|-------------------------------------------|
| `static/js/app.js` | Shared page shell | Copy values, submit forms with feedback, dismiss toasts, manage consent/theme/banner forms, install the app, and handle service-worker updates | Clipboard access, browser install prompts, asynchronous enhancement of the same server forms, and service-worker lifecycle events require browser APIs; every underlying page and form works without this file. |
| `static/js/components/search.js` | Search autocomplete component | Type a query, navigate suggestions, and revisit recent searches | Suggestions depend on the visitor's current input and fetched catalog results; HTML forms remain the search path without JavaScript. |
| `static/js/components/bookmarks.js` | Browser bookmarks component | Add or remove a bookmark, edit its tags, and record or manage local history | These actions update browser-owned storage and depend on the current manual page; server-rendered working-copy forms remain available without JavaScript. |
| `static/js/pages/bookmarks.js` | Bookmarks page | Review, clear, import, export, and bundle browser-owned bookmarks | The browser must read a user-selected file, manage local storage, fetch saved pages, and create downloadable Blobs; server-rendered working-copy forms remain the no-JavaScript path. |
| `static/js/pages/manpage.js` | Manual page | Navigate headings with keyboard and touch gestures and open shortcut help | Heading positions and touch gestures depend on the rendered page and live viewport; links and the table of contents remain usable without JavaScript. |
| `static/js/components/code-clipboard.js` | Code and clipboard controls | Copy code blocks, section links, and rendered page text | The browser clipboard API requires a user gesture and browser permission; the original content remains readable and selectable without JavaScript. |
| `static/js/components/manual-page.js` | Manual page component | Show stale-translation guidance and previews for cross-references | Cross-reference descriptions are fetched on demand and positioned next to the hovered link; the linked pages remain available without JavaScript. |
| `static/js/components/comparison.js` | Comparison component | Compare options across platform cards | The symmetric difference is computed from the server-rendered platform lists and improves their presentation; the page already shows all platform options without JavaScript. |
| `static/js/components/contact-form.js` | Contact form component | Show fields and mark them required from their published descriptors, and apply conditional character limits | Field visibility and limits depend on live form values; all fields remain available and server validated without JavaScript. |

### UI components

| Component | Block and elements | Variants | States |
|-----------|--------------------|----------|--------|
| Shared search, results and pagination | `.search-form`, `.search-form-row`, `.filter-bar`, `.filter-bar-field`, `.result-list`, `.result-list--grid`, `.result-item`, `.result-title`, `.result-meta`, `.result-desc`, `.result-actions`, `.pagination`, `.pagination-link`, `.pagination-info` | lead, filtered results | submit, empty, current page, disabled page, focus |
| Search autocomplete | `.autocomplete-dropdown`, `.autocomplete-section`, `.autocomplete-item`, `.autocomplete-platform`, `.autocomplete-search-all` | none | `[hidden]`, `:hover`, `:focus-visible` |
| Manual page | `.manpage`, `.manpage-header`, `.manpage-subtitle`, `.manpage-meta`, `.manpage-platform`, `.manpage-version`, `.manpage-other-platforms`, `.manpage-attribution`, `.manpage-synopsis`, `.manpage-content`, `.manpage-see-also`, `.manpage-see-also-link`, `.tldr-card`, `.tldr-summary`, `.tldr-one-liner`, `.tldr-examples`, `.tldr-options` | none | `[open]` |
| Whatis and apropos | `.lookup-intro`, `.lookup-form`, `.lookup-results`, `.lookup-result`, `.lookup-result-link`, `.lookup-result-platform` | none | none |
| Comparison | `.compare-grid`, `.compare-card`, `.compare-card-header`, `.compare-card-title`, `.compare-synopsis`, `.compare-options`, `.compare-option`, `.compare-legend`, `.legend-dot`, `.legend-common`, `.legend-specific`, `.legend-missing` | none | `[data-compare-state]` |
| Dialog lifecycle preview | `.modal-preview` | none | `[data-gallery-state="closing"]` |
| TLDR summary | `.tldr-card`, `.tldr-one-liner`, `.tldr-examples`, `.tldr-options` | none | `[open]` |
| Browser bookmarks | `.bookmark-btn`, `.bookmark-tags` | none | `[aria-pressed]` |
| Table of contents | `.toc-sidebar`, `.toc-list`, `.toc-item`, `.toc-link`, `.toc-toggle` | none | `[aria-expanded]`, `[aria-current]` |
| Code and clipboard controls | `.code-block`, `.code-content`, `.copy-btn`, `.clipboard-fallback`, `.copy-link` | none | `:hover`, `:focus-visible`, `:disabled` |
| Update notice | `.update-banner`, `.update-banner-message` | none | `[hidden]` |
| Stale translation notice | `.i18n-stale-banner` | none | none |
| Preference notice | `.preference-notice` | none | none |
| What-is tooltip | `.whatis-tooltip` | none | `[hidden]`, `[popover]` |
| Selectable values | `.selectable-value` | none | `[aria-selected]` |
| Cookie management control | `.cookie-manage` | none | `:hover`, `:focus-visible` |
| Cookie preferences dialog | `.cookie-preferences-modal`, `.cookie-preferences-content`, `.cookie-preferences-heading`, `.cookie-preferences-essential`, `.cookie-preferences-category`, `.cookie-preferences-label`, `.cookie-preferences-description`, `.cookie-preferences-actions`, `.cookie-preferences-form`, `.cookie-preferences-button` | none | `[open]`, `:focus-visible` |
| Preferences form actions | `.form-actions`, `.preferences-reset-group`, `.preferences-reset-trigger` | reset action aligned after save and cancel actions | hover, focus-visible |
| Header brand mark | `.site-brand-mark` | none | none |
| Icon theme control | `.theme-icon` | none | none |
| Status icon | `.status-icon` | none | none |
| Shared stats, tags and progress | `.stats-grid`, `.stat`, `.stat-label`, `.stat-value`, `.tag-list`, `.tag`, `.tag-meta`, `.tag-remove`, `.progress` | removable tag, progress sizes | hover, focus, determinate, indeterminate |
| Lookup form | `.lookup-form` | none | none |
| Cluster node list | `.node-list`, `.node-item` | none | none |
