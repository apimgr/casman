# AI.md Alignment Backlog

## High (P1)

- [ ] Resolve the configuration and database compatibility contract before
  implementing any legacy reset or upgrade behavior. AI.md PART 5 says “No
  Migrations,” while PART 10 and its checklists require additive schema/data
  migration behavior. This contradiction is logged in
  `~/Projects/github/claudemgr/TODO.TEMPLATES.md` for the template owner.

- [ ] Complete native BSD startup acceptance for PART 8. Linux container tests,
  cross-compilation, and hosted macOS/Windows checks do not verify a native
  FreeBSD service lifecycle. A native BSD runner is still needed.

- [ ] Complete PART 32 client and updater acceptance on supported native
  platforms. FreeBSD CLI config/profile behavior, interactive CLI/TUI/GUI
  behavior, Windows updater ACLs and SCM lifecycle, and native desktop
  accessibility remain unverified. Hosted CI previously failed because its Go
  test processes could not see `PROJECT_TMP_DIR`; the GitHub, Gitea, Forgejo,
  and Jenkins test environments now export it, and focused container snapshot
  tests pass. Full hosted rerun is pending this CI fix.

- [ ] Complete the PART 8 contact and security-report delivery acceptance
  matrix for every configured provider and delivery path. Provider validation,
  rejection, fallback, encryption, and persistence regressions pass, but the
  full delivery matrix remains unverified.

- [ ] Complete catalog source-family coverage from IDEA.md. Import only pages
  with verified redistribution terms and complete per-page provenance; record
  a clear exclusion reason for every unsupported or ineligible source family.
  Rebuild the database and synchronize bundled notices, `LICENSE.md`, and
  `/server/about` after the inventory is resolved.

## Medium (P2)

- [ ] Complete PART 31 clean-VM overlay acceptance. On 2026-12-31,
  `bash "$HOME/.codex/hooks/test-lint-run.sh" test -- bash tests/virt.sh all`
  exited 69 because Incus could not find `qemu-system-x86_64`. The test removed
  its temporary network and left no VM. Cold-boot and VM-default checks require
  a usable QEMU/KVM backend.

- [ ] Complete PART 30 runtime response-string and accessibility acceptance
  across server pages, CLI, API, GraphQL, email, and documentation. Locale
  parity and automated browser accessibility checks pass, but native desktop
  screen-reader interaction and the remaining runtime-string audit are still
  open.
