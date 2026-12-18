# Backend Rules (PART 9, 10, 11, 31)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never expose secrets in logs, errors, metrics, or public responses.
- Never make optional upstreams, datasets, or overlay services prevent the server from starting.
- Never store operator-editable configuration in the database.

## CRITICAL - ALWAYS DO
- Return actionable errors and degrade optional dependencies while keeping available routes online.
- Use the specified database schema, migrations, encryption, audit, and logging behavior.
- Pass libSQL auth through its connector option; never append credentials or TLS settings to its URL.
- Run Tor/I2P as optional managed features according to their distinct enablement rules.
- Emit `Server-Timing` only in debug mode when `web.headers.server_timing_in_debug_only` is true; false disables it even in debug mode, and production always strips it.

## KEY DECISIONS (pre-answered)

| Question | Answer | Spec Reference |
|---|---|---|
| What governs this area? | The database stores application state; config files remain authoritative; Tor and I2P have separate defaults. | AI.md PART 9, 10, 11, 31 |

## TERMINOLOGY

| Term | Meaning |
|---|---|
| AI.md | Complete implementation specification and source of truth | PART 0 |
| IDEA.md | Project-specific product behavior and identity | PART 0 |

## QUICK REFERENCE

- Read the cited AI.md PARTs before editing this area.
- Follow all referenced sections and return to the point where the reference was encountered.
- Update paired docs and tests when behavior changes.
- A remote libSQL database is authoritative in normal operation and for conflicts. During an outage, writes already acknowledged by its local SQLite mirror remain locally authoritative until replay succeeds.

---
For complete details, see AI.md PART 9, 10, 11, 31.
