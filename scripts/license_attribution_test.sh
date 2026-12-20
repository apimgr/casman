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

printf '%s\n' \
  'github.com/AdamSLevy/jsonrpc2/v14,https://example.invalid/LICENSE,MIT' \
  'github.com/apimgr/casman,https://example.invalid/LICENSE,MIT' >"$WORK_DIR/valid.csv"
if ! PATH="$WORK_DIR/bin:$PATH" \
  LICENSE_TEST_CSV="$WORK_DIR/valid.csv" \
  TMPDIR="$WORK_DIR/tmp" \
  bash "$PROJECT_DIR/scripts/verify-licenses.sh" >"$WORK_DIR/valid.log" 2>&1; then
  cat "$WORK_DIR/valid.log" >&2
  printf 'expected complete license attribution to pass\n' >&2
  exit 1
fi

printf '%s\n' 'example.invalid/unlisted,https://example.invalid/LICENSE,MIT' >"$WORK_DIR/missing.csv"
if PATH="$WORK_DIR/bin:$PATH" \
  LICENSE_TEST_CSV="$WORK_DIR/missing.csv" \
  TMPDIR="$WORK_DIR/tmp" \
  bash "$PROJECT_DIR/scripts/verify-licenses.sh" >"$WORK_DIR/missing.log" 2>&1; then
  printf 'expected missing package attribution to fail\n' >&2
  exit 1
fi
if ! grep -Fq -- 'LICENSE.md has no attribution row for shipped package example.invalid/unlisted' "$WORK_DIR/missing.log"; then
  cat "$WORK_DIR/missing.log" >&2
  printf 'missing package attribution did not report its package path\n' >&2
  exit 1
fi

printf '%s\n' 'github.com/AdamSLevy/jsonrpc2/v14,https://example.invalid/LICENSE,Apache-2.0' >"$WORK_DIR/mismatch.csv"
if PATH="$WORK_DIR/bin:$PATH" \
  LICENSE_TEST_CSV="$WORK_DIR/mismatch.csv" \
  TMPDIR="$WORK_DIR/tmp" \
  bash "$PROJECT_DIR/scripts/verify-licenses.sh" >"$WORK_DIR/mismatch.log" 2>&1; then
  printf 'expected license identifier mismatch to fail\n' >&2
  exit 1
fi
if ! grep -Fq -- 'scanner reports Apache-2.0' "$WORK_DIR/mismatch.log"; then
  cat "$WORK_DIR/mismatch.log" >&2
  printf 'license identifier mismatch did not report the scanner result\n' >&2
  exit 1
fi

printf 'license attribution verifier tests passed\n'
