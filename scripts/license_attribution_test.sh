#!/usr/bin/env bash
# @@License : WTFPL
set -Eeo pipefail

SCRIPT_DIR=$(CDPATH='' cd -- "${0%/*}" && pwd)
PROJECT_DIR=$(git -C "$SCRIPT_DIR/.." rev-parse --show-toplevel)
PROJECT_ORG=$(awk -F': *' '$1 == "project_org" { print $2; exit }' "$PROJECT_DIR/IDEA.md")
INTERNAL_NAME=$(awk -F': *' '$1 == "internal_name" { print $2; exit }' "$PROJECT_DIR/IDEA.md")
if [[ -z "$PROJECT_ORG" || -z "$INTERNAL_NAME" ]]; then
  printf 'ERROR: project_org and internal_name must be set in IDEA.md\n' >&2
  exit 78
fi

TEMP_ROOT=${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME/runs
mkdir -p "$TEMP_ROOT"
WORK_DIR=$(mktemp -d "$TEMP_ROOT/license-attribution-XXXXXX")
chmod 0700 "$WORK_DIR"
__cleanup() {
  local status=$?
  rm -r -- "$WORK_DIR"
  return "$status"
}
trap __cleanup EXIT INT TERM

mkdir -p "$WORK_DIR/bin" "$WORK_DIR/tmp"
FIXTURE_DIR="$WORK_DIR/project"
mkdir -p "$FIXTURE_DIR/.github" "$FIXTURE_DIR/scripts"
cp "$PROJECT_DIR/scripts/verify-licenses.sh" "$FIXTURE_DIR/scripts/verify-licenses.sh"
cat >"$FIXTURE_DIR/go.mod" <<'EOF'
module github.com/apimgr/casman

go 1.24
EOF
cat >"$FIXTURE_DIR/IDEA.md" <<'EOF'
project_org: apimgr
internal_name: casman
internal_org: apimgr
EOF
cat >"$FIXTURE_DIR/LICENSE.md" <<'EOF'
# 1. Source Code

MIT License

# 2. Built Binaries

__LICENSE_TEXT_PLACEHOLDER__

# 3. Attributions

## Third-Party Licenses

| Library | Version | License | Copyright |
|---------|---------|---------|-----------|
| github.com/AdamSLevy/jsonrpc2/v14 | v14.1.0 | MIT | Test holder |
| [example.invalid/gpl-later](https://example.invalid/gpl-later) | v1.0.0 | GPL-2.0-or-later | Test holder |
| [example.invalid/gpl-ambiguous](https://example.invalid/gpl-ambiguous) | v1.0.0 | GPL-2.0 | Test holder |
| example.invalid/gpl-only | v1.0.0 | GPL-2.0-only | Test holder |
| [example.invalid/agpl](https://example.invalid/agpl) | v1.0.0 | AGPL-3.0-or-later | Test holder |
| example.invalid/dual | v1.0.0 | GPL-2.0-only OR MIT | Test holder |
EOF
cat >"$WORK_DIR/bin/git" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "${1-}" == -C && "${3-}" == rev-parse && "${4-}" == --show-toplevel ]]; then
  printf '%s\n' "$LICENSE_TEST_PROJECT"
  exit 0
fi
exit 2
EOF
chmod 0700 "$WORK_DIR/bin/git"
cat >"$WORK_DIR/bin/go-licenses" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
case "${1-}" in
  csv)
    cat -- "$LICENSE_TEST_CSV"
    ;;
  save)
    exit 0
    ;;
  *)
    exit 2
    ;;
esac
EOF
chmod 0700 "$WORK_DIR/bin/go-licenses"

__run_verifier() {
  local report="$1"
  PATH="$WORK_DIR/bin:$PATH" \
    LICENSE_TEST_CSV="$report" \
    LICENSE_TEST_PROJECT="$FIXTURE_DIR" \
    TMPDIR="$WORK_DIR/tmp" \
    bash "$FIXTURE_DIR/scripts/verify-licenses.sh"
}

printf '%s\n' \
  'github.com/AdamSLevy/jsonrpc2/v14,https://example.invalid/LICENSE,MIT' \
  'github.com/apimgr/casman,https://example.invalid/LICENSE,MIT' >"$WORK_DIR/valid.csv"
if ! __run_verifier "$WORK_DIR/valid.csv" >"$WORK_DIR/valid.log" 2>&1; then
  cat "$WORK_DIR/valid.log" >&2
  printf 'expected complete license attribution to pass\n' >&2
  exit 1
fi

printf '%s\n' 'example.invalid/unlisted,https://example.invalid/LICENSE,MIT' >"$WORK_DIR/missing.csv"
if __run_verifier "$WORK_DIR/missing.csv" >"$WORK_DIR/missing.log" 2>&1; then
  printf 'expected missing package attribution to fail\n' >&2
  exit 1
fi
if ! grep -Fq -- 'LICENSE.md has no attribution row for shipped package example.invalid/unlisted' "$WORK_DIR/missing.log"; then
  cat "$WORK_DIR/missing.log" >&2
  printf 'missing package attribution did not report its package path\n' >&2
  exit 1
fi

printf '%s\n' 'github.com/AdamSLevy/jsonrpc2/v14,https://example.invalid/LICENSE,Apache-2.0' >"$WORK_DIR/mismatch.csv"
if __run_verifier "$WORK_DIR/mismatch.csv" >"$WORK_DIR/mismatch.log" 2>&1; then
  printf 'expected license identifier mismatch to fail\n' >&2
  exit 1
fi
if ! grep -Fq -- 'scanner reports Apache-2.0' "$WORK_DIR/mismatch.log"; then
  cat "$WORK_DIR/mismatch.log" >&2
  printf 'license identifier mismatch did not report the scanner result\n' >&2
  exit 1
fi

printf '%s\n' 'example.invalid/gpl-later,https://example.invalid/LICENSE,GPL-2.0-or-later' >"$WORK_DIR/gpl-later.csv"
if __run_verifier "$WORK_DIR/gpl-later.csv" >"$WORK_DIR/gpl-short-text.log" 2>&1; then
  printf 'expected the short copyleft text placeholder to fail\n' >&2
  exit 1
fi
if ! grep -Fq -- 'missing the full Version 2 text' "$WORK_DIR/gpl-short-text.log"; then
  cat "$WORK_DIR/gpl-short-text.log" >&2
  printf 'short copyleft text placeholder did not fail with the expected message\n' >&2
  exit 1
fi

sed -i 's#\[example.invalid/gpl-later\](https://example.invalid/gpl-later)#example.invalid/gpl-later#' "$FIXTURE_DIR/LICENSE.md"
if __run_verifier "$WORK_DIR/gpl-later.csv" >"$WORK_DIR/gpl-no-source.log" 2>&1; then
  printf 'expected copyleft dependency without a source link to fail\n' >&2
  exit 1
fi
if ! grep -Fq -- 'must link to its source' "$WORK_DIR/gpl-no-source.log"; then
  cat "$WORK_DIR/gpl-no-source.log" >&2
  printf 'missing copyleft source link did not fail with the expected message\n' >&2
  exit 1
fi
sed -i 's#example.invalid/gpl-later |#\[example.invalid/gpl-later\](https://example.invalid/gpl-later) |#' "$FIXTURE_DIR/LICENSE.md"

awk '
  /^GNU GENERAL PUBLIC LICENSE$/ { in_license = 1 }
  in_license && /^# 3\. Attributions$/ { exit }
  in_license { print }
' "$PROJECT_DIR/LICENSE.md" >"$WORK_DIR/gpl3-text.txt"
{
  sed '/^__LICENSE_TEXT_PLACEHOLDER__$/,$d' "$FIXTURE_DIR/LICENSE.md"
  cat -- "$WORK_DIR/gpl3-text.txt"
  sed -n '/^# 3\. Attributions$/,$p' "$FIXTURE_DIR/LICENSE.md"
} >"$WORK_DIR/full-license.md"
mv -- "$WORK_DIR/full-license.md" "$FIXTURE_DIR/LICENSE.md"
if ! __run_verifier "$WORK_DIR/gpl-later.csv" >"$WORK_DIR/gpl-later.log" 2>&1; then
  cat "$WORK_DIR/gpl-later.log" >&2
  printf 'expected a complete later GPL text to satisfy GPL-2.0-or-later\n' >&2
  exit 1
fi

printf '%s\n' 'example.invalid/dual,https://example.invalid/LICENSE,GPL-2.0-only OR MIT' >"$WORK_DIR/dual.csv"
if ! __run_verifier "$WORK_DIR/dual.csv" >"$WORK_DIR/dual.log" 2>&1; then
  cat "$WORK_DIR/dual.log" >&2
  printf 'expected an allowed MIT alternative to pass a dual-license check\n' >&2
  exit 1
fi

printf '%s\n' 'example.invalid/mit-zero,https://example.invalid/LICENSE,MIT-0' >"$WORK_DIR/mit-zero.csv"
if __run_verifier "$WORK_DIR/mit-zero.csv" >"$WORK_DIR/mit-zero.log" 2>&1; then
  printf 'expected MIT-0 to fail because AI.md does not list it as an allowed dependency license\n' >&2
  exit 1
fi
if ! grep -Fq -- 'license not allowed by AI.md: MIT-0' "$WORK_DIR/mit-zero.log"; then
  cat "$WORK_DIR/mit-zero.log" >&2
  printf 'MIT-0 did not report the denied policy result\n' >&2
  exit 1
fi

printf '%s\n' 'example.invalid/gpl-ambiguous,https://example.invalid/LICENSE,GPL-2.0' >"$WORK_DIR/gpl-ambiguous.csv"
if __run_verifier "$WORK_DIR/gpl-ambiguous.csv" >"$WORK_DIR/gpl-ambiguous.log" 2>&1; then
  printf 'expected ambiguous GPL-2.0 to fail without a reviewed exception\n' >&2
  exit 1
fi
if ! grep -Fq -- 'license not allowed by AI.md: GPL-2.0' "$WORK_DIR/gpl-ambiguous.log"; then
  cat "$WORK_DIR/gpl-ambiguous.log" >&2
  printf 'ambiguous GPL-2.0 did not report the policy failure\n' >&2
  exit 1
fi
printf '%s\n' 'example.invalid/gpl-ambiguous' >"$FIXTURE_DIR/.github/license-exceptions.txt"
if ! __run_verifier "$WORK_DIR/gpl-ambiguous.csv" >"$WORK_DIR/gpl-exception.log" 2>&1; then
  if ! grep -Fq -- 'All shipped dependency licenses are compatible' "$WORK_DIR/gpl-exception.log" || ! grep -Fq -- 'missing the full Version 2 text' "$WORK_DIR/gpl-exception.log"; then
    cat "$WORK_DIR/gpl-exception.log" >&2
    printf 'reviewed GPL-2.0 exception did not reach copyleft text validation\n' >&2
    exit 1
  fi
else
  printf 'expected ambiguous GPL-2.0 without its version text to fail attribution\n' >&2
  exit 1
fi

printf '%s\n' 'example.invalid/agpl,https://example.invalid/LICENSE,AGPL-3.0-or-later' >"$WORK_DIR/agpl.csv"
printf '%s\n' 'example.invalid/agpl' >"$FIXTURE_DIR/.github/license-exceptions.txt"
if __run_verifier "$WORK_DIR/agpl.csv" >"$WORK_DIR/agpl-unlisted.log" 2>&1; then
  printf 'expected AGPL module absent from IDEA.md to fail\n' >&2
  exit 1
fi
printf '\nAGPL dependency: example.invalid/agpl\n' >>"$FIXTURE_DIR/IDEA.md"
if __run_verifier "$WORK_DIR/agpl.csv" >"$WORK_DIR/agpl-approved.log" 2>&1; then
  printf 'expected IDEA-declared AGPL module without its license text to fail attribution\n' >&2
  exit 1
fi
if ! grep -Fq -- 'All shipped dependency licenses are compatible' "$WORK_DIR/agpl-approved.log" || ! grep -Fq -- 'missing the full Version 3 text' "$WORK_DIR/agpl-approved.log"; then
  cat "$WORK_DIR/agpl-approved.log" >&2
  printf 'IDEA-declared AGPL module did not reach copyleft text validation\n' >&2
  exit 1
fi

printf '%s\n' 'example.invalid/gpl-only,https://example.invalid/LICENSE,GPL-2.0-only' >"$WORK_DIR/gpl-only.csv"
printf '%s\n' 'example.invalid/gpl-only' >"$FIXTURE_DIR/.github/license-exceptions.txt"
if __run_verifier "$WORK_DIR/gpl-only.csv" >"$WORK_DIR/gpl-only.log" 2>&1; then
  printf 'expected GPL-2.0-only to remain denied even with an exception entry\n' >&2
  exit 1
fi
if ! grep -Fq -- 'license not allowed by AI.md: GPL-2.0-only' "$WORK_DIR/gpl-only.log"; then
  cat "$WORK_DIR/gpl-only.log" >&2
  printf 'GPL-2.0-only did not report the denied policy result\n' >&2
  exit 1
fi

printf 'license attribution verifier tests passed\n'
