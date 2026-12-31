# CLI Reference

## Installation

The CLI client is released as a separate binary:

```bash
# Download CLI
curl -LO https://github.com/apimgr/casman/releases/latest/download/casman-cli-linux-amd64
chmod +x casman-cli-linux-amd64
mv casman-cli-linux-amd64 /usr/local/bin/casman-cli
```

## Usage

```bash
# Configure the server on first use. The valid address is saved to cli.yml
casman-cli --server https://your-server.example.com health

# Auto-detected GUI or TUI mode
casman-cli

# View man page
casman-cli man intro

# Search
casman-cli search "file permission"

# List available pages (50 per page)
casman-cli list
casman-cli list 2
casman-cli --limit 10 search "file permission"

# Other commands
casman-cli whatis chmod
casman-cli apropos permission
casman-cli stats
```

## Commands

| Command | Description |
|---------|-------------|
| `man [SECTION] NAME` | View man page |
| `search QUERY` | Search man pages |
| `whatis NAME` | One-line description |
| `apropos QUERY` | Search descriptions |
| `stats` | Database statistics |
| `sections` | List sections |
| `platforms` | List platforms |
| `health` | Check server health |

## Global Options

| Option | Description |
|--------|-------------|
| `--server URL` | Explicit server candidate for this invocation; it must pass `/api/autodiscover` and is saved only when `server.url` is empty or invalid |
| `--token TOKEN` | API token |
| `--token-file FILE` | Read an API token from a file for this invocation |
| `--config PATH` | Select a config file or profile |
| `--update COMMAND` | Check for CLI updates (`check`) or install one (`yes`) |
| `--debug` | Enable debug logging |
| `--lang CODE` | Select a supported output language or `auto` |
| `--format FORMAT` | `table`, `json`, or `plain` output |
| `--limit NUMBER` | Maximum search results (default: `20`) |
| `--color auto\|yes\|no` | Color table headings; automatic mode respects `NO_COLOR`, `TERM=dumb`, and terminal detection |
| `-h, --help` | Show help |
| `-v, --version` | Show version |

## Environment Variables

| Variable | Description |
|----------|-------------|
| `CASMAN_SERVER_PRIMARY` | Default server URL |
| `DOMAIN` | Server host or full URL when `CASMAN_SERVER_PRIMARY` is unset; a host uses HTTPS, or HTTP when `PORT=80` |
| `PORT` | Port used with a host in `DOMAIN`; ignored without `DOMAIN` or when it is a full URL |
| `CASMAN_SERVER_TIMEOUT` | Per-request timeout; accepts Go durations or integer seconds |
| `CASMAN_TOKEN` | Default API token |
| `TOKEN` | Fallback API token when `CASMAN_TOKEN` is unset |
| `CASMAN_OUTPUT_FORMAT` | Output format (`table`, `json`, `plain`) |
| `CASMAN_OUTPUT_COLOR` | Color preference (`auto`, `yes`, `no`) |
| `CASMAN_OUTPUT_EMOJI` | Enable or disable decorative emoji output |
| `CASMAN_DEBUG` | Enable debug logging |

These are the complete client environment overrides. Other settings are read
from `cli.yml` or command-line flags; there is no generic `CASMAN_*` mapping.
`TOKEN` is the documented generic fallback for `CASMAN_TOKEN`.

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Command succeeded |
| `1` | General error or unhealthy server |
| `2` | Invalid command usage or flags |
| `65` | Server rejected input with `VALIDATION_FAILED` |
| `66` | Requested resource was not found |
| `69` | Server connection failed |
| `77` | Authentication or permission failure |
| `78` | CLI configuration error |

## Server binary status

The server binary's `casman --status` checks the local server. It resolves the
port from `--port`, then `PORT`, then the server configuration, and requests
the `--baseurl` or configured base path's health endpoint over loopback without
using a proxy. A dual HTTP/HTTPS configuration uses its HTTP port for local
status checks; HTTPS-only mode uses its HTTPS port and skips certificate
verification for this loopback request. The command reports the server state,
port, mode, version, uptime, node and cluster state, Tor state, and persisted
update-check status. Component health details appear when the server is not
healthy. Healthy status exits `0`; degraded or unhealthy status, or a failed
local health request, exits `1`.

## First-run setup and recovery

`casman --maintenance setup` creates `server.yml` from defaults only when the
SQLite database has no owners, API tokens, or backups and `server.yml` is
missing. An existing configuration is never replaced. If the database already
contains data, an unprivileged invocation stops without changing files; root
can run the command for read-only recovery guidance. Restore the matching
`server.yml` and `secrets.yml` from a trusted backup before restarting a
recovered installation. This command does not run a web setup wizard.

## Tor maintenance

The server owns its Tor process. Tor maintenance commands contact the local
server over its loopback-only internal control endpoints; they do not expose a
public Tor configuration API.

```bash
casman --maintenance tor status
casman --maintenance tor validate
casman --maintenance tor restart
casman --maintenance tor regenerate [--yes]
casman --maintenance tor vanity start --prefix PREFIX [--workers N]
casman --maintenance tor vanity stop
casman --maintenance tor vanity apply [ADDRESS] [--yes]
casman --maintenance tor import-keys /absolute/key/directory [--yes]
```

`status` and `validate` can read local Tor state when the server is stopped.
Restart, regenerate, vanity search, apply, and key import require the server
to be running. Key replacement prompts for confirmation; `--yes` confirms it
for automation. Vanity prefixes use 1–6 lowercase base32 characters (`a-z`,
`2-7`), and workers may range from one to the number of logical CPUs. Search
results remain in the configured Tor data directory until applied. Key
material is never printed by the CLI.

## Data export, deletion, and compliance report

Sensitive maintenance commands require the configured `server.operator_token` or root:

```bash
casman --maintenance token list
casman --maintenance token revoke TOKEN_PREFIX [--yes]
casman --maintenance data export --owner TOKEN_PREFIX [--output FILE]
casman --maintenance data delete --owner TOKEN_PREFIX [--yes]
casman --maintenance compliance report
```

`token list` prints token prefixes, kind, owner, name, creation/last-use times,
and status. It never prints a raw token. Revoking a linked token asks for its
prefix; revoking a primary token deletes its owner and all of that owner's
tokens. Primary-token revocation asks for the owner ID. `--yes` skips the
confirmation prompt for scripts.

Server maintenance timestamps use the command's selected language and the
client machine's local timezone.
Inventory labels, token kinds, and token states follow that same language.

The owner prefix is printed by `casman --maintenance token list`. Export writes
one JSON file with mode `0600`; the default name is
`casman-export-OWNER_ID-YYYYMMDD.json` in the current directory. Use
`--output -` to write JSON to stdout. The export contains the owner's
timestamps, token metadata, and owned resources in API form. It never contains
token values or hashes, other owners' data, audit entries, or security reports.

Deletion prompts for the exact owner ID before removing the owner and all
cascading tokens in one transaction. `--yes` skips that prompt for scripts;
authorization is still required. No resource kinds are retained by this
project. The command reports deleted and anonymized item counts and records
the request and completion in the append-only audit log.

The compliance report prints enabled standards, effective audit retention,
aggregate owner/resource/token/security-report counts, compliance-event counts
for the previous 30 days, the newest backup time, and audit-chain integrity.
It does not print personal data.

## Configuration

On Unix-like systems, the CLI uses `~/.config/apimgr/casman/cli.yml`,
`~/.local/share/apimgr/casman/`, `~/.cache/apimgr/casman/`, and
`~/.local/log/apimgr/casman/` for config, data, cache, and logs. On Windows,
it uses `%APPDATA%\\apimgr\\casman\\cli.yml` and the matching data, cache,
and log directories under `%LOCALAPPDATA%`. Normal CLI startup creates these
user-scope directories with mode `0700` on Unix-like systems and verifies they
belong to the invoking user; Windows verifies the current user's directory
owner and uses profile ACLs. When the default config is absent, the CLI writes
a complete config with the documented defaults. A custom config profile does
not redirect the standard data, cache, or log directories.

The `display.mode` setting accepts `auto`, `gui`, or `tui`. Automatic mode
prefers the optional native GUI on a supported local display, then the TUI on
an interactive terminal. The standard static CLI build does not contain GUI
code and uses the TUI when a terminal is available. With `tui.enabled: true`,
a forced mode reports an error when its required display or terminal is
unavailable. Setting it to `false` forces command mode even when
`display.mode` is `gui` or `tui`. Build the optional
desktop client separately with `-tags gui`; its runtime graphics loader makes
it platform specific and it is not the static CLI artifact.
For screen-reader use, run the direct CLI commands, whose output is plain and
line-oriented. The full-screen TUI redraws the screen and is not the
screen-reader path. There is no UI-mode command-line flag, and the GUI is never
required; every GUI command is also available through the TUI and CLI. The
native GUI toolkit does not yet provide a platform screen-reader bridge.
The standard Makefile targets build the server and static client; optional GUI
artifacts use the `gui` build tag in a platform-appropriate Docker build.
Named profiles inside the default config directory are secured as files, while
their parent directories are left under the caller's control. The CLI preserves
other YAML sections when it updates a server or token value.

Server candidates are checked in this order: `--server`,
`CASMAN_SERVER_PRIMARY`, `DOMAIN` with `PORT`, `server.url` in the config
file, then the embedded `OfficialSite`. Each candidate must pass `GET
/api/autodiscover` and identify this project. A failing explicit flag or
environment source is an error; a failing configured or `OfficialSite`
candidate is skipped. Only a verified `--server` is saved, and only when
`server.url` is empty or invalid. If no server passes, an interactive
display or full terminal opens setup, and a dumb or narrow terminal uses
sequential prompts with hidden token input. Non-interactive use prints setup
instructions and lists the URLs tried. Token selection is
`--token`, `--token-file`, `CASMAN_TOKEN`, `TOKEN`, `auth.token_file`, then
`auth.token`.
An explicit `--token` remains local to the current run unless the selected
server confirms it with `GET /api/v1/server/auth/check` and the configured
token is empty or the server confirms that token is invalid with `401`.
Timeouts and other indeterminate responses never replace a stored token.
An invalid `--server` value is an error. A valid flag overrides other sources
for that invocation only after `/api/autodiscover` confirms the project.

`--config` accepts an absolute path or a profile name relative to the default
config directory. `~` and `~/...` expand under the current user's home. A
profile with no extension resolves to `.yml` unless an existing `.yml` or
`.yaml` file is found, in that order. A supplied extension selects that exact
path. A missing profile inside the default config directory is created as
`.yml` when a valid server or token flag is saved. An absolute path outside
that directory must already exist, is read-only, and is never created by the
CLI. The CLI never changes its
mode or writes server, token, or setup choices to it. On Unix, an external
config cannot be writable by group or others. A credential-bearing external
config readable by group or others produces one warning.

The CLI checks its configured server's autodiscovery data at each invocation.
Interactive runs prompt when an update is available. Non-interactive runs
install silently only when `update.auto_install: true`; set that option to consent to
automatic replacement.
`casman-cli --update check` checks without installing,
and `casman-cli --update yes` installs without prompting. A server-enforced
minimum version blocks other requests until the CLI is updated. Updates are
downloaded over HTTPS, checked against the published SHA-256, and replace the
currently running binary atomically. The server must have operator-provisioned
CLI release files in its configured distribution directory. Local development
servers at `localhost` or a loopback IP may use HTTP for update discovery, but
installing a binary update always requires HTTPS.

```yaml
update:
  auto_install: false
```

The CLI's `server` section supports `url`, `api_version` (default `v1`;
match the server's configured API version),
`timeout` (default `30s`), `retry` (default `3`), and `retry_delay` (default
`1s`). The `auth` section supports `token` and `token_file`; relative token
file paths are resolved beside the selected config file. `--token` takes
precedence over `--token-file`; explicit flags take precedence over
environment and config values. `CASMAN_TOKEN` takes precedence over `TOKEN`,
which takes precedence over `auth.token_file`, which takes precedence over
`auth.token`.

The `output` section supports `format` (default `table`), `quiet` (default
`false`), and `verbose` (default `false`). The `terminal` section supports
`color` (default `auto`), optional `emoji`, and `pager` (default `auto`).
Paging never runs when stdout is
not a terminal. In `auto` mode, only `table` and `plain` output taller than
the terminal is paged, and only when stdin and stdout are terminals and
`TERM` is not `dumb`. `always` pages all command output sent to a terminal;
`never` prints directly. The command uses non-empty `PAGER` (split on spaces,
without a shell), else `less`, else `more`. If `less` is used and `LESS` is
unset, it receives `LESS=FRX`. A missing or unstartable pager falls back to
direct output; quitting the pager early is not an error and preserves the
command's exit code. Output format uses flag > `CASMAN_OUTPUT_FORMAT` > config
precedence. `terminal.pager`, `output.quiet`, and `output.verbose` are config-only.
Color uses flag > `CASMAN_OUTPUT_COLOR` > config >
terminal auto-detection; `TERM=dumb` disables color except for `--color=yes`,
and an explicit color preference may override `NO_COLOR`. Emoji uses
`CASMAN_OUTPUT_EMOJI` > `terminal.emoji` > automatic detection; an explicit value may
override `NO_COLOR`, but emojis are always disabled for `TERM=dumb` and for
non-terminal output. JSON and plain output remain free of ANSI escapes.
`--format` is the only output-format flag. Quiet and verbose are configured
through `output.quiet` and `output.verbose`.

Search results use `defaults.limit` (default `20`). `--limit NUMBER` overrides
it for the command. The CLI passes the selected limit to the server search API.

The `tui` section supports `enabled` (default `true`), `theme` (`dark`,
`light`, or `system`), `mouse` (default `true`), and `unicode` (default
`true`). First-run setup uses line-oriented prompts. For screen-reader access,
use direct CLI commands; the full-screen TUI redraws the screen and is not the
screen-reader path.
These settings are config-only. A command always runs in CLI mode. Without a
command, `display.mode: tui` opens the TUI instead of the GUI. Setting
`tui.enabled: false` disables both GUI and TUI modes and keeps the client in
command mode.
If first-run setup is needed on an interactive terminal, the client uses
line-oriented prompts instead of the full-screen TUI wizard.

The `cache` section supports `response_expiry` (default `5m`) and `max_size`
(default `100MB`). Set `response_expiry` to `0` to turn caching off. The client implements a private HTTP
cache: it stores only `200` GET responses that are not marked `no-store`, using
the response freshness lifetime or `cache.response_expiry` when the response supplies no
lifetime. Keys include the method, full URL, `Accept`, `Accept-Language`, and
the SHA-256 digest of the active token. Expired entries are revalidated with
`If-None-Match` or `If-Modified-Since`; stale data is never returned after a
network error. A successful non-GET/HEAD request invalidates entries for that
server and token. Files live under `{cache_dir}/http/`, use mode `0600` with a
`0700` directory, and are written atomically. Unreadable entries are deleted
and fetched again; least-recently-used entries are evicted when `max_size` is
exceeded. Set `cache.response_expiry: 0` to disable reading and writing the
response cache.

The `logging` section supports `level` (default `warn`), `file` (default
`~/.local/log/apimgr/casman/cli.log` on Unix-like systems), `rotate` (default
`weekly,50MB`), and `retention` (default `none`). Rotation happens when either the
schedule or size limit is reached. The default removes the rotated log
immediately; configure a file count, age such as `4w`, or `forever` to retain
archives. Relative log paths resolve beside the selected config file. `~` and
home-relative paths expand using the platform's path separators. Logs are plain
text, directories use mode `0700`, and files use mode `0600`.

`--debug`, `CASMAN_DEBUG`, and the top-level `debug` setting enable debug
logging. `--lang` takes precedence over `defaults.lang`. An `auto` or unset
language reads `LC_ALL` first, then `LANG`;
regional locale tags such as `fr_FR.UTF-8` resolve to their base language.
Unsupported language values silently fall back to English. The resolved
language is sent to the API with `Accept-Language`, so section and platform
metadata uses the same language as CLI output.

## Interactive UI Mode

Run `casman-cli` without command arguments to launch the detected interface.
The optional GUI build opens its native window on a supported local display;
the static build opens the TUI in an interactive terminal. If no server is
configured, the selected interface first opens its setup form. Enter a server
URL and optionally an owner token; the CLI checks server reachability and
validates the token before saving initial values. A failed check leaves the
config unchanged. The TUI and narrow-terminal setup prompt whether to save to
the selected config (default yes) and whether to also set the server as the
default config (default no). The GUI saves the validated connection to its
selected config.

In a non-interactive shell, configure a server with `--server`,
`CASMAN_SERVER_PRIMARY`, `DOMAIN`, `server.url`, or a verified embedded
`OfficialSite`. If no candidate passes discovery, the CLI exits with usage
status `2`, prints setup instructions, and lists the URLs tried. A command
that requires a server also prints these instructions when no candidate is
available.

The interactive menu provides man-page lookup, search, paginated catalog
listing, whatis, apropos, statistics, sections, platforms, and health views.
Choose **List pages** and enter a page number; leave it blank for page 1.
Select a result to open its man page; `Esc` returns to the command menu and
`q` returns to the menu or quits from the menu.

The optional GUI exposes those same nine commands through native controls.
First-run setup is a separate screen from the command menu, and connection
settings can be reopened from that menu.
List, search, whatis, apropos, statistics, section, platform, and health
results use the selected interface language; man-page content remains in its
source text.
