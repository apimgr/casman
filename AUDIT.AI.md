# Alignment Audit

This file tracks unresolved alignment findings, not the implementation backlog.
AI.md remains authoritative; project work is tracked in TODO.AI.md. Findings
below remain open until checked against their AI.md acceptance criteria, even
when related unit tests or builds pass.

## Open findings

- **Startup, configuration, and logging:** Startup and log work has advanced
  substantially. The typed reload classifier now covers the full default
  configuration and representative previously unlisted categories, with the
  wrapped full Go gate passing at 66.4% coverage. Remaining checks include the
  custom image pipeline and native platform/provider startup acceptance.
  Security-event routing and audit ownership/permissions have focused coverage
  now. See TODO.AI.md PART 8 and PART 11 entries.
- **Debug and component contract:** The component gallery and current browser
  review matrix cover documented component states, themes, directions,
  responsive viewports, and axe checks. Remaining global WCAG, keyboard,
  screen-reader, and feature-specific interaction acceptance is tracked under
  Localization and accessibility and Server pages below.
- **CLI configuration and UX:** The documented CLI config sections, complete
  flag/environment precedence and path/profile edge cases, GUI behavior,
  accessibility, and full CLI documentation still need verification.
- **Rate limiting:** Configuration and enforcement are implemented, but the
  complete endpoint-classification, persistence, and backend-failover
  acceptance matrix remains open.
- **Provider CI:** Five provider configurations and local YAML, actionlint, and
  pin-policy checks exist. Full provider parity and execution on the target
  hosted/self-hosted runners remain unverified.
- **Contact and security reports:** Most report, CAPTCHA, PGP, storage, and
  notification paths are implemented, but the complete AI.md failure and
  lifecycle matrix remains unverified. Installation-secret and encryption-key
  rotation now cover PGP private-key rewrapping, owner-token/report/contact
  ciphertext, DNS and SSL credentials, staged recovery, same-key PGP imports,
  and grace reads, with focused regression coverage and the full Docker test
  gate passing. The complete rotation failure and contact/report acceptance
  matrices remain open.
- **Audit log:** JSONL chaining, rotation, source/actor metadata, and file
  ownership/permissions have focused coverage. Remaining work includes
  connection/write/filesystem maintenance policy, IDEA-driven policy, and
  integration coverage for every specified event family. The current AI.md
  no longer has the previously noted startup-order contradiction.
- **API contract and serialization:** Dynamic preference cookies now
  validate, import additively, and round-trip through API reads and sync.
  OpenAPI request/response schemas and conditional contact fields now share the
  route contract. Error, binary-route, and page-by-page text-negotiation
  acceptance remains open.
- **Catalog provenance and coverage:** The catalog is reproducibly built from
  tracked sources, and the selected source families use latest-stable pins.
  Existing imported rows retain source/license provenance and original
  roff/mdoc where required. Coverage is still incomplete: source families
  remain unpinned or unimported, some candidate components are excluded until
  their licenses can be represented accurately, and source pins still need
  release/license verification. See TODO.AI.md's catalog inventory.
- **Preferences, tokens, and offline/export flows:** Dynamic preference values
  now round-trip. The service-worker cache and retry paths are implemented,
  and the focused browser acceptance now verifies cached public pages, offline
  private-page fallback, and online server-unavailable fallback after the
  service worker acknowledges the browser network state. The full
  preferences/consent/token contract and no-JavaScript export/print matrix
  remain open. The earlier
  `.copied` versus `.is-copied` AI.md wording is resolved in the current spec.
- **Discovery and SEO:** Discovery uses explicit OpenAPI metadata and sitemap
  URLs use trustworthy catalog timestamps. Authoritative dates for static
  pages and complete live-route acceptance for sitemap, robots, feeds, SEO
  metadata, and verification tags remain unresolved.
- **Server pages and API references:** A 28-route browser review matrix passes
  across themes, directions, viewports, and axe checks. Remaining work includes
  page-by-page form and feature interaction acceptance and full route/schema
  reconciliation across OpenAPI, GraphQL, and documentation. On 2026-12-28,
  the full E2E suite passed, including the 28-route matrix after explicitly
  resetting its shared browser target to online state before CLS measurements.
- **Overlay networking:** Tor and I2P implementations exist. The documented
  host/container/VM defaults, runtime health, Docker/Incus lifecycle, and
  authenticated CLI/operator-token acceptance remain to be verified.
- **Localization and accessibility:** Locale infrastructure and six catalogs
  exist. Required locale availability, generated CLI completion codes, and
  config defaults now derive from the shared registry. Extensive localization
  now covers server pages, CLI/TUI/GUI, API, GraphQL, email, docs, formatting,
  RTL layouts, and error responses. The remaining work is a complete audit for
  missed human-facing strings and language propagation, plus manual
  screen-reader acceptance and full accessibility conformance. See the
  PART 30 backlog in TODO.AI.md. The 2026-12-28 full E2E run passed both the
  Part 16 responsive review matrix and Part 30 all-locale public-page checks.

## Corrected in this alignment run

- [x] **Export route inventory:** IDEA.md listed explicit `HEAD` entries for
  the section and platform export routes. AI.md says `HEAD` is implied by
  `GET` and should not be inventoried for these routes; the redundant entries
  have been removed while the live GET/HEAD registrations remain intact.
- [x] **Build and test temp paths:** Makefile scratch and coverage data used
  bare `/tmp` or `/var/tmp` fallbacks and omitted the canonical `runs/`
  directory; both now use the stable project temp root and per-run children.
- [x] **Configuration documentation:** The operations and integrations guides
  described Tor and I2P settings as `server.yml` settings; they now name
  `server.d/tor.yml` and `server.d/i2p.yml` and explain the configuration split.
- [x] **Obsolete EPUB temp cleanup:** The disk-pressure loop and configuration
  guide still described cleaning disk-backed EPUB exports; the server call was
  removed and the guide now describes in-memory EPUB generation.
- [x] **OCI documentation URLs:** Docker image labels and manifest annotations
  on GitHub, GitLab, Gitea, Forgejo, and Jenkins now resolve to the canonical
  documentation URL or the provider's repository `docs/` path.
