# AI Rules (PART 0, 1, 33)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never edit AI.md; treat it as the complete implementation source of truth.
- Never guess product behavior, invent scope, leave stubs, TODOs, or unfinished features.
- Never add AI attribution or co-author credit.

## CRITICAL - ALWAYS DO
- Read the exact relevant AI.md sections before each implementation area and follow their cross-references.
- Before editing a topic, inventory its names, synonyms, paths, limits, and rule wording across code, tests, docs, config, templates, examples, CI, Makefiles, checklists, IDEA.md, TODO.AI.md, and `.claude/rules/*.md`; read and classify every hit, update every place that states the rule, then search again and account for remaining hits.
- Recheck current spec fingerprints at every required checkpoint; after compaction, re-read only changed sections.
- Keep IDEA.md, code, tests, docs, and generated references aligned; update IDEA.md when product behavior changes.
- Treat PART 33 as reference examples only; it does not override AI.md requirements or project business logic.
- Finish each resolved unit of work, verify it, and record project work using TODO.AI.md rules.

## KEY DECISIONS (pre-answered)

| Question | Answer | Spec Reference |
|---|---|---|
| What governs this area? | AI.md is read-only; IDEA.md defines product behavior; project TODO files are work tracking, never a substitute for AI.md. | AI.md PART 0, 1 |

## TERMINOLOGY

| Term | Meaning |
|---|---|
| AI.md | Complete implementation specification and source of truth | PART 0 |
| IDEA.md | Project-specific product behavior and identity | PART 0 |

## QUICK REFERENCE

- User-facing dates use locale layouts; server requests resolve Tor UTC, user timezone, then server timezone, while CLI/TUI use local time.
- Follow all referenced sections and return to the point where the reference was encountered.
- Update paired docs and tests when behavior changes.
- The current architecture is single-server: there is no cluster mode, node election, or cluster-join flow; clients target `server.primary`.

---
For complete details, see AI.md PART 0, 1, 33.
