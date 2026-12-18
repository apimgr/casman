# Feature Rules (PART 17-22)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never require external cron for scheduled application tasks.
- Never mark optional datasets or third-party upstreams critical to basic service health.
- Never write backup data to a silent fallback directory when the configured destination fails.

## CRITICAL - ALWAYS DO
- Use the built-in scheduler with retries and task history.
- Treat email, GeoIP, metrics, backup, and update providers as configured optional integrations with clear failure reporting.
- The built-in FireHOL level 1 blocklist is active whenever blocklists are enabled; operators add extra sources separately.
- Keep backup permissions, retention, and restore validation aligned with the spec.
- Set `Auto-Submitted: auto-generated` on notification and system mail; direct replies to received mail use `auto-replied`, and DSNs/MDNs never use `auto-generated`.
- A staged update's `{project_name}.new.version` selects only which official digest to fetch; it is never integrity evidence and is removed with staged files at swap, on failure, and before staging a replacement. Startup validates the active channel's version format and fails closed on invalid staged input.

## KEY DECISIONS (pre-answered)

| Question | Answer | Spec Reference |
|---|---|---|
| What governs this area? | Optional integrations degrade independently; scheduler, backup, and update behavior are specified in PARTs 18, 21, and 22. | AI.md PART 17-22 |

## TERMINOLOGY

| Term | Meaning |
|---|---|
| AI.md | Complete implementation specification and source of truth | PART 0 |
| IDEA.md | Project-specific product behavior and identity | PART 0 |

## QUICK REFERENCE

- Read the cited AI.md PARTs before editing this area.
- Follow all referenced sections and return to the point where the reference was encountered.
- Update paired docs and tests when behavior changes.
- Remote integrations remain optional and independently degradable; preserve their specified retry, health, and operator-visible failure behavior.

---
For complete details, see AI.md PART 17-22.
