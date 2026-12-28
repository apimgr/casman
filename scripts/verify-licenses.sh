#!/bin/bash
# @@License : WTFPL
# scripts/verify-licenses.sh
#
# License compliance check for casman dependencies.
# See AI.md PART 2 for license policy.

set -Eeuo pipefail

SCRIPT_DIR=$(CDPATH='' cd -- "${0%/*}" && pwd)
PROJECT_DIR=$(git -C "$SCRIPT_DIR/.." rev-parse --show-toplevel)
PROJECT_ORG=$(awk -F': *' '$1 == "internal_org" { print $2; exit }' "$PROJECT_DIR/IDEA.md")
INTERNAL_NAME=$(awk -F': *' '$1 == "internal_name" { print $2; exit }' "$PROJECT_DIR/IDEA.md")
if [[ -z "$PROJECT_ORG" || -z "$INTERNAL_NAME" ]]; then
  printf 'ERROR: internal_org and internal_name must be set in IDEA.md\n' >&2
  exit 78
fi

if ! command -v go-licenses >/dev/null 2>&1; then
  printf 'ERROR: go-licenses not found; run this script inside casjaysdev/go:latest\n' >&2
  exit 69
fi

cd "$PROJECT_DIR"
echo "Scanning shipped dependencies..."
IGNORE_ARGS=()
OVERRIDE_ROWS=()
OVERRIDE_FILE=.github/license-overrides.txt
if [[ -f "$OVERRIDE_FILE" ]]; then
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ "$line" =~ ^[[:space:]]*# || "$line" =~ ^[[:space:]]*$ ]] && continue
    read -r module license reviewer_note <<<"$line"
    if [[ -z "$module" || -z "$license" || -z "$reviewer_note" || "$module" == *,* || "$license" == *,* ]]; then
      printf 'ERROR: invalid license override record in %s\n' "$OVERRIDE_FILE" >&2
      exit 65
    fi
    IGNORE_ARGS+=(--ignore "$module")
    OVERRIDE_ROWS+=("$module,$license")
  done <"$OVERRIDE_FILE"
fi

licenses=$(go-licenses csv ./src/... "${IGNORE_ARGS[@]}")
for row in "${OVERRIDE_ROWS[@]}"; do
  licenses+=$'\n'"$row"
done
EXCEPTION_FILE=.github/license-exceptions.txt
declare -A LICENSE_EXCEPTIONS=()
declare -A USED_LICENSE_EXCEPTIONS=()
declare -A ACCEPTED_LICENSES=()
if [[ -f "$EXCEPTION_FILE" ]]; then
  while IFS= read -r module || [[ -n "$module" ]]; do
    [[ "$module" =~ ^[[:space:]]*(#|$) ]] && continue
    if [[ "$module" =~ [[:space:],] ]]; then
      printf 'ERROR: invalid module path in %s\n' "$EXCEPTION_FILE" >&2
      exit 65
    fi
    LICENSE_EXCEPTIONS["$module"]=1
  done <"$EXCEPTION_FILE"
fi

__single_license_allowed() {
  local module="$1" license="$2"
  case "$license" in
    MIT | BSD-2-Clause | BSD-3-Clause | Apache-2.0 | "Apache-2.0 WITH LLVM-exception" | ISC | MPL-2.0 | Zlib | BSL-1.0 | Unicode-DFS-2016 | Unicode-3.0 | CC0-1.0 | Unlicense | GPL-2.0-or-later | GPL-3.0-* | LGPL-2.1-* | LGPL-3.0-*)
      SELECTED_LICENSE="$license"
      return 0
      ;;
    GPL-2.0)
      if [[ -n "${LICENSE_EXCEPTIONS[$module]+present}" ]]; then
        USED_LICENSE_EXCEPTIONS["$module"]=1
        SELECTED_LICENSE="$license"
        return 0
      fi
      ;;
    AGPL-3.0-*)
      if [[ -n "${LICENSE_EXCEPTIONS[$module]+present}" ]] && grep -Fq -- "$module" IDEA.md; then
        USED_LICENSE_EXCEPTIONS["$module"]=1
        SELECTED_LICENSE="$license"
        return 0
      fi
      ;;
  esac
  return 1
}

__license_allowed() {
  local module="$1" expression="$2" alternative
  if [[ "$expression" == *' OR '* ]]; then
    while IFS= read -r alternative; do
      if __single_license_allowed "$module" "$alternative"; then
        return 0
      fi
    done <<<"${expression// OR /$'\n'}"
    return 1
  fi
  __single_license_allowed "$module" "$expression"
}

while IFS=, read -r module source_url license _; do
  [[ -n "$module" ]] || continue
  if [[ -z "$license" ]]; then
    license="$source_url"
    source_url=""
  fi
  if ! __license_allowed "$module" "$license"; then
    printf 'ERROR: dependency %s has a license not allowed by AI.md: %s (%s)\n' "$module" "$license" "$source_url" >&2
    exit 1
  fi
  ACCEPTED_LICENSES["$module"]="$SELECTED_LICENSE"
done <<<"$licenses"

for module in "${!LICENSE_EXCEPTIONS[@]}"; do
  if [[ -z "${USED_LICENSE_EXCEPTIONS[$module]+present}" ]]; then
    printf 'ERROR: license exception for %s does not match an allowed exception case\n' "$module" >&2
    exit 1
  fi
done
echo "All shipped dependency licenses are compatible"

__has_complete_license_text() {
  local license_title="$1" license_version="$2" final_section="$3" license_file="$PROJECT_DIR/LICENSE.md"
  awk -v title="$license_title" -v version="$license_version" -v final_section="$final_section" '
    function finish_block(    section) {
      if (!in_block || !has_version || !has_end) return
      for (section = 0; section <= final_section; section++) {
        if (!sections[section]) return
      }
      found = 1
    }

    /^#{1,6}[[:space:]]/ {
      finish_block()
      in_block = 0
    }

    index($0, title) {
      finish_block()
      delete sections
      in_block = 1
      has_version = 0
      has_end = 0
      next
    }

    in_block {
      if (index($0, version)) has_version = 1
      if ($0 ~ /^[[:space:]]*[0-9]+\./) {
        section = $0
        sub(/^[[:space:]]*/, "", section)
        sub(/\..*/, "", section)
        sections[section] = 1
      }
      if (index($0, "END OF TERMS AND CONDITIONS")) has_end = 1
    }

    END {
      finish_block()
      exit !found
    }
  ' "$license_file"
}

__verify_license_attribution() {
  local report="$1" line package library_name library_source license source_url scanned_license table_license accepted_license license_title license_version
  local in_table=false project_module license_final_section license_text_present
  local -A license_table=()
  local -A license_source=()

  project_module=$(sed -n 's/^module[[:space:]]\+//p' "$PROJECT_DIR/go.mod" | head -n1)
  if [[ -z "$project_module" ]]; then
    printf 'ERROR: could not read the Go module path from go.mod\n' >&2
    return 78
  fi

  while IFS= read -r line; do
    if [[ "$line" == '| Library | Version | License | Copyright |' ]]; then
      in_table=true
      continue
    fi
    [[ "$in_table" == true ]] || continue
    [[ "$line" == \|* ]] || break
    [[ "$line" == '|---------|'* ]] && continue

    IFS='|' read -r _ package _ license _ _ <<<"$line"
    package=${package#"${package%%[![:space:]]*}"}
    package=${package%"${package##*[![:space:]]}"}
    library_name="$package"
    library_source=""
    if [[ "$package" == \[*\]\(https://*\) ]]; then
      library_name="${package#\[}"
      library_name="${library_name%%]*}"
      library_source="${package#*\(}"
      library_source="${library_source%\)}"
    fi
    license=${license#"${license%%[![:space:]]*}"}
    license=${license%"${license##*[![:space:]]}"}
    [[ -n "$library_name" && -n "$license" ]] || continue
    license_table["$library_name"]=$license
    license_source["$library_name"]=$library_source
  done <"$PROJECT_DIR/LICENSE.md"

  while IFS=, read -r package source_url scanned_license _; do
    package=${package//$'\r'/}
    scanned_license=${scanned_license//$'\r'/}
    [[ -n "$package" ]] || continue
    if [[ -z "$scanned_license" ]]; then
      scanned_license=$source_url
    fi
    scanned_license=${scanned_license//[[:space:]]/}
    [[ "$package" == "$project_module" || "$package" == "$project_module/"* ]] && continue

    table_license=${license_table["$package"]-}
    if [[ -z "$table_license" ]]; then
      printf 'ERROR: LICENSE.md has no attribution row for shipped package %s\n' "$package" >&2
      return 1
    fi

    table_license=${table_license//[[:space:]]/}
    case ";$table_license;" in
      *";$scanned_license;"*) ;;
      *)
        printf 'ERROR: LICENSE.md license for %s is %s; scanner reports %s\n' "$package" "${license_table[$package]}" "$scanned_license" >&2
        return 1
        ;;
    esac

    accepted_license=${ACCEPTED_LICENSES[$package]-$scanned_license}
    license_title=""
    license_version=""
    license_final_section=""
    license_text_present=0
    case "$accepted_license" in
      GPL-2.0 | GPL-2.0-or-later)
        license_title='GNU GENERAL PUBLIC LICENSE'
        license_version='Version 2'
        license_final_section=12
        ;;
      GPL-3.0-*)
        license_title='GNU GENERAL PUBLIC LICENSE'
        license_version='Version 3'
        license_final_section=17
        ;;
      LGPL-2.1-*)
        license_title='GNU LESSER GENERAL PUBLIC LICENSE'
        license_version='Version 2.1'
        license_final_section=16
        ;;
      LGPL-3.0-*)
        license_title='GNU LESSER GENERAL PUBLIC LICENSE'
        license_version='Version 3'
        license_final_section=7
        ;;
      AGPL-3.0-*)
        license_title='GNU AFFERO GENERAL PUBLIC LICENSE'
        license_version='Version 3'
        license_final_section=17
        ;;
    esac
    if [[ -n "$license_title" ]]; then
      if [[ -z "${license_source[$package]-}" ]]; then
        printf 'ERROR: copyleft dependency %s must link to its source in LICENSE.md\n' "$package" >&2
        return 1
      fi
      if __has_complete_license_text "$license_title" "$license_version" "$license_final_section"; then
        license_text_present=1
      elif [[ "$accepted_license" == GPL-2.0-or-later ]] && __has_complete_license_text "$license_title" 'Version 3' 17; then
        license_text_present=1
      elif [[ "$accepted_license" == LGPL-2.1-or-later ]] && __has_complete_license_text "$license_title" 'Version 3' 7; then
        license_text_present=1
      fi
      if [[ "$license_text_present" != 1 ]]; then
        printf 'ERROR: LICENSE.md is missing the full %s text required by %s\n' "$license_version" "$package" >&2
        return 1
      fi
    fi
  done <"$report"

  printf 'All shipped packages have matching LICENSE.md attribution rows\n'
}

TEMP_ROOT=${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME/runs
mkdir -p "$TEMP_ROOT"
LICDIR=$(mktemp -d "$TEMP_ROOT/$INTERNAL_NAME-XXXXXX")
chmod 0700 "$LICDIR"
__cleanup() {
  local status=$?
  rm -rf -- "$LICDIR"
  return "$status"
}
trap __cleanup EXIT INT TERM

echo "Generating a temporary license report..."
printf '%s\n' "$licenses" >"$LICDIR/licenses.csv"
__verify_license_attribution "$LICDIR/licenses.csv"
go-licenses save ./src/... "${IGNORE_ARGS[@]}" --save_path="$LICDIR/third_party_licenses"

echo "License report generated (the temporary report is removed on exit):"
cat "$LICDIR/licenses.csv"
echo ""
echo "Update LICENSE.md with any new dependency licenses."
