#!/usr/bin/env bash
# @@License : WTFPL
# Import native manual sources from pinned upstream project archives.
set -eo pipefail

SOURCE_ID=${1:-}
OUTPUT_DIR=${2:-}
case "$SOURCE_ID" in
  linux_manpages | gnu_coreutils | util_linux | systemd | dragonfly_bsd | freebsd_src | openbsd_man | netbsd_man | \
    macos_shell_cmds | macos_file_cmds | macos_text_cmds | macos_system_cmds | \
    macos_basic_cmds | macos_network_cmds | macos_adv_cmds | macos_xnu | macos_developer_cmds) ;;
  *)
    printf 'ERROR: unsupported catalog source family: %s\n' "$SOURCE_ID" >&2
    printf 'Usage: %s <linux_manpages|gnu_coreutils|util_linux|systemd|dragonfly_bsd|freebsd_src|openbsd_man|netbsd_man|macos_*> [output-dir]\n' "${0##*/}" >&2
    exit 2
    ;;
esac

for command_name in curl tar jq awk find sed readlink realpath gzip bzip2 xz sha256sum sha512sum cp chmod mkdir git date cmp; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    printf 'ERROR: required command is unavailable: %s\n' "$command_name" >&2
    exit 1
  fi
done
if ! command -v groff >/dev/null 2>&1 && ! command -v mandoc >/dev/null 2>&1; then
  printf 'ERROR: install groff or mandoc to render imported source pages\n' >&2
  exit 1
fi
RENDERER=groff
if ! command -v groff >/dev/null 2>&1; then
  RENDERER=mandoc
fi

SCRIPT_DIR=$(CDPATH='' cd -- "${0%/*}" && pwd)
# shellcheck source=./scripts/catalog_license.sh
source "$SCRIPT_DIR/catalog_license.sh"
PROJECT_DIR=$(git -C "$SCRIPT_DIR/.." rev-parse --show-toplevel)
OUTPUT_DIR=${OUTPUT_DIR:-$PROJECT_DIR/src/data/man}
OUTPUT_DIR=$(realpath -m -- "$OUTPUT_DIR")
EXPECTED_OUTPUT_DIR=$(realpath -m -- "$PROJECT_DIR/src/data/man")
if [ "$OUTPUT_DIR" != "$EXPECTED_OUTPUT_DIR" ]; then
  printf 'ERROR: output directory must be the project corpus path: %s\n' "$EXPECTED_OUTPUT_DIR" >&2
  exit 1
fi
INTERNAL_NAME=$(awk -F': *' '$1 == "internal_name" { print $2; exit }' "$PROJECT_DIR/IDEA.md")
PROJECT_ORG=$(awk -F': *' '$1 == "internal_org" { print $2; exit }' "$PROJECT_DIR/IDEA.md")
if [ -z "$INTERNAL_NAME" ] || [ -z "$PROJECT_ORG" ]; then
  printf 'ERROR: internal_name and internal_org must be set in IDEA.md\n' >&2
  exit 1
fi

VERSION=$(awk -F '\t' -v id="$SOURCE_ID" '$1 == id { print $3; found=1; exit } END { if (!found) exit 1 }' "$SCRIPT_DIR/catalog-sources.tsv")
URL=$(awk -F '\t' -v id="$SOURCE_ID" '$1 == id { print $4; found=1; exit } END { if (!found) exit 1 }' "$SCRIPT_DIR/catalog-sources.tsv")
PIN=$(awk -F '\t' -v id="$SOURCE_ID" '$1 == id { print $5; found=1; exit } END { if (!found) exit 1 }' "$SCRIPT_DIR/catalog-sources.tsv")
ALGORITHM=$(awk -F '\t' -v id="$SOURCE_ID" '$1 == id { print $6; found=1; exit } END { if (!found) exit 1 }' "$SCRIPT_DIR/catalog-sources.tsv")
CHECKSUM=$(awk -F '\t' -v id="$SOURCE_ID" '$1 == id { print $7; found=1; exit } END { if (!found) exit 1 }' "$SCRIPT_DIR/catalog-sources.tsv")
LICENSE_SCOPE=$(awk -F '\t' -v id="$SOURCE_ID" '$1 == id { print $9; found=1; exit } END { if (!found) exit 1 }' "$SCRIPT_DIR/catalog-sources.tsv")
LICENSE_SOURCE=$(awk -F '\t' -v id="$SOURCE_ID" '$1 == id { print $10; found=1; exit } END { if (!found) exit 1 }' "$SCRIPT_DIR/catalog-sources.tsv")

if [ -z "$URL" ] || [ -z "$PIN" ]; then
  printf 'ERROR: source %s is not pinned in catalog-sources.tsv\n' "$SOURCE_ID" >&2
  exit 1
fi
if [ "$ALGORITHM" != commit ] && { [ -z "$CHECKSUM" ] || [ -z "$ALGORITHM" ]; }; then
  printf 'ERROR: source %s has no verifiable archive checksum\n' "$SOURCE_ID" >&2
  exit 1
fi

SOURCE_LICENSE=
SOURCE_LICENSE_BASIS=
page_count=0
source_page_count=0
failed_page_count=0
unmapped_page_count=0
intentionally_skipped_generated_count=0
licensed_page_count=0
skipped_no_license_count=0
skipped_incompatible_license_count=0
skipped_unresolved_component_count=0

__verify_checksum() {
  local algorithm=$1 expected=$2 archive=$3
  case "$algorithm" in
    sha256)
      if ! printf '%s  %s\n' "$expected" "$archive" | sha256sum --check --status; then
        printf 'ERROR: SHA-256 mismatch for %s\n' "$SOURCE_ID" >&2
        return 1
      fi
      ;;
    sha512)
      if ! printf '%s  %s\n' "$expected" "$archive" | sha512sum --check --status; then
        printf 'ERROR: SHA-512 mismatch for %s\n' "$SOURCE_ID" >&2
        return 1
      fi
      ;;
    commit)
      case "$URL" in
        *"$PIN"*) return 0 ;;
        *)
          printf 'ERROR: immutable commit is absent from archive URL for %s\n' "$SOURCE_ID" >&2
          return 1
          ;;
      esac
      ;;
    *)
      printf 'ERROR: unsupported checksum algorithm: %s\n' "$algorithm" >&2
      return 1
      ;;
  esac
}

__resolve_source_license() {
  local file=$1
  SOURCE_LICENSE=
  SOURCE_LICENSE_BASIS=SPDX-License-Identifier
  case "$SOURCE_ID:$file" in
    systemd:"$EXTRACT_DIR"/man/*.xml)
      if awk '/<(example|programlisting|screen|xi:include|include)([[:space:]>])|<!ENTITY/{ found=1; exit } END { exit !found }' "$file"; then
        return 0
      fi
      ;;
  esac
  SOURCE_LICENSE=$(__extract_source_license "$file") || return 1
  if [ -n "$SOURCE_LICENSE" ]; then
    return 0
  fi
  case "$SOURCE_ID:$file" in
    gnu_coreutils:"$EXTRACT_DIR"/man/*.1)
      SOURCE_LICENSE=$(__extract_page_license "$file") || return 1
      if [ -n "$SOURCE_LICENSE" ]; then
        SOURCE_LICENSE_BASIS=page-license-statement
      fi
      ;;
    freebsd_src:* | openbsd_man:* | netbsd_man:* | macos_*:*)
      if [ -z "$SOURCE_LICENSE" ]; then
        SOURCE_LICENSE=$(__extract_page_license "$file") || return 1
        [ -n "$SOURCE_LICENSE" ] && SOURCE_LICENSE_BASIS=canonical-license-text
      fi
      if [ -n "$SOURCE_LICENSE" ]; then
        return 0
      fi
      ;;
    systemd:"$EXTRACT_DIR"/man/*.xml)
      SOURCE_LICENSE=LGPL-2.1-or-later
      SOURCE_LICENSE_BASIS=upstream-project-default
      ;;
    *) return 0 ;;
  esac
}

__license_reference_url() {
  printf 'https://spdx.org/licenses/%s.html' "$1"
}

__render_roff() {
  local file=$1 section=$2 origin=${3:-$1} rendered='' base name output_name target
  local source_dir=${file%/*} source_name=${file##*/} upstream_path source_url
  local source_license source_license_basis license_source notice_id retrieved_at
  local publisher modifications metadata_dir metadata_path previous_url previous_license previous_version legacy_dir legacy_source legacy_metadata
  [ "$source_dir" != "$file" ] || source_dir=.
  upstream_path=${origin#"$EXTRACT_DIR"/}
  case "$SOURCE_ID" in
    linux_manpages) source_url="https://git.kernel.org/pub/scm/docs/man-pages/man-pages.git/tree/$upstream_path?h=$PIN" ;;
    gnu_coreutils) source_url="https://git.savannah.gnu.org/cgit/coreutils.git/tree/$upstream_path?h=$PIN" ;;
    util_linux) source_url="https://github.com/util-linux/util-linux/blob/v$PIN/$upstream_path" ;;
    systemd) source_url="https://github.com/systemd/systemd/blob/$PIN/$upstream_path" ;;
    dragonfly_bsd) source_url="https://github.com/DragonFlyBSD/DragonFlyBSD/blob/$PIN/$upstream_path" ;;
    freebsd_src) source_url="https://github.com/freebsd/freebsd-src/blob/$PIN/$upstream_path" ;;
    openbsd_man) source_url=$URL ;;
    netbsd_man) source_url="$URL#$upstream_path" ;;
    macos_*) source_url="$LICENSE_SOURCE/blob/$PIN/$upstream_path" ;;
  esac
  case "$SOURCE_ID" in
    linux_manpages) publisher='Linux man-pages project' ;;
    gnu_coreutils) publisher='GNU Project' ;;
    util_linux) publisher='util-linux project' ;;
    systemd) publisher='systemd project' ;;
    dragonfly_bsd) publisher='DragonFly BSD project' ;;
    freebsd_src) publisher='FreeBSD project' ;;
    openbsd_man) publisher='OpenBSD project' ;;
    netbsd_man) publisher='NetBSD project' ;;
    macos_*) publisher='Apple OSS distributions' ;;
  esac
  __resolve_source_license "$origin" || return 1
  source_license=$SOURCE_LICENSE
  source_license_basis=$SOURCE_LICENSE_BASIS
  if [ -z "$source_license" ]; then
    skipped_no_license_count=$((skipped_no_license_count + 1))
    return 0
  fi
  if ! __license_is_compatible "$source_license" || [[ "$source_license" =~ [[:space:]] ]]; then
    skipped_incompatible_license_count=$((skipped_incompatible_license_count + 1))
    return 0
  fi
  if [ "$origin" = "$file" ] && ! __verify_roff_component_licenses "$origin" "$source_license" "$EXTRACT_DIR"; then
    skipped_unresolved_component_count=$((skipped_unresolved_component_count + 1))
    return 0
  fi
  licensed_page_count=$((licensed_page_count + 1))
  notice_id="$SOURCE_ID:$source_license"
  retrieved_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  modifications='Rendered from the pinned upstream manual source for catalog display; original source and upstream notices are retained.'
  if [ "$origin" != "$file" ]; then
    modifications='Generated roff from the pinned upstream XML source for catalog display; original XML, source, and upstream notices are retained.'
  fi
  case "$file" in
    *.gz)
      if [ "$RENDERER" = groff ]; then
        rendered=$(cd -- "$source_dir" && gzip -dc -- "$source_name" | groff -Tutf8 -man -P-c 2>/dev/null) || rendered=
      else
        rendered=$(cd -- "$source_dir" && gzip -dc -- "$source_name" | mandoc -Tutf8 2>/dev/null) || return 1
      fi
      ;;
    *.bz2)
      if [ "$RENDERER" = groff ]; then
        rendered=$(cd -- "$source_dir" && bzip2 -dc -- "$source_name" | groff -Tutf8 -man -P-c 2>/dev/null) || rendered=
      else
        rendered=$(cd -- "$source_dir" && bzip2 -dc -- "$source_name" | mandoc -Tutf8 2>/dev/null) || return 1
      fi
      ;;
    *.xz)
      if [ "$RENDERER" = groff ]; then
        rendered=$(cd -- "$source_dir" && xz -dc -- "$source_name" | groff -Tutf8 -man -P-c 2>/dev/null) || rendered=
      else
        rendered=$(cd -- "$source_dir" && xz -dc -- "$source_name" | mandoc -Tutf8 2>/dev/null) || return 1
      fi
      ;;
    *)
      if [ "$RENDERER" = groff ]; then
        rendered=$(cd -- "$source_dir" && groff -Tutf8 -man -P-c "$source_name" 2>/dev/null) || rendered=
      else
        rendered=$(cd -- "$source_dir" && mandoc -Tutf8 "$source_name" 2>/dev/null) || return 1
      fi
      ;;
  esac
  if [ -z "$rendered" ] && [ "$RENDERER" = groff ] && command -v mandoc >/dev/null 2>&1; then
    case "$file" in
      *.gz) rendered=$(cd -- "$source_dir" && gzip -dc -- "$source_name" | mandoc -Tutf8 2>/dev/null) || rendered= ;;
      *.bz2) rendered=$(cd -- "$source_dir" && bzip2 -dc -- "$source_name" | mandoc -Tutf8 2>/dev/null) || rendered= ;;
      *.xz) rendered=$(cd -- "$source_dir" && xz -dc -- "$source_name" | mandoc -Tutf8 2>/dev/null) || rendered= ;;
      *) rendered=$(cd -- "$source_dir" && mandoc -Tutf8 "$source_name" 2>/dev/null) || rendered= ;;
    esac
  fi
  [ -n "$rendered" ] || return 1
  base=${file##*/}
  name=$(printf '%s' "$base" | sed -E 's/\.(gz|bz2|xz)$//; s/\.[1-9][[:alpha:]]*$//')
  output_name=$(printf '%s' "$base" | sed -E 's/\.(gz|bz2|xz)$//')
  [ -n "$name" ] || return 1
  source_relative="_catalog_sources/$SOURCE_ID/$section/$output_name"
  if [ "$SOURCE_ID" = netbsd_man ]; then
    source_relative="_catalog_sources/$SOURCE_ID/$upstream_path"
  fi
  source_relative=$(__portable_catalog_path "$OUTPUT_DIR/$OS_NAME" "$source_relative") || return 1
  target="$OUTPUT_DIR/$OS_NAME/$source_relative"
  metadata_path="$OUTPUT_DIR/$OS_NAME/_metadata/$source_relative.json"
  metadata_dir=${metadata_path%/*}
  if [ -e "$target" ]; then
    previous_url=
    previous_license=
    previous_version=
    if [ -f "$metadata_path" ]; then
      previous_url=$(jq -r '.source_url // ""' "$metadata_path")
      previous_license=$(jq -r '.source_license // ""' "$metadata_path")
      previous_version=$(jq -r '.source_version // ""' "$metadata_path")
    fi
    if [ "$previous_url" != "$source_url" ]; then
      if [ "$previous_license" = NOASSERTION ] && [[ "$previous_version" =~ ^[0-9]+\.[0-9]+$ ]] && [ "$previous_version" != "$VERSION" ]; then
        legacy_dir="$NOTICE_DIR/unverified/$previous_version/man"
        legacy_source="$legacy_dir/$output_name"
        legacy_metadata="$legacy_dir/$output_name.json"
        mkdir -p "$legacy_dir"
        if [ -e "$legacy_source" ]; then
          cmp -s -- "$target" "$legacy_source" || {
            printf 'ERROR: existing unverified source archive differs at %s\n' "$legacy_source" >&2
            return 1
          }
        else
          cp -p -- "$target" "$legacy_source"
        fi
        if [ -f "$metadata_path" ]; then
          if [ -e "$legacy_metadata" ]; then
            cmp -s -- "$metadata_path" "$legacy_metadata" || {
              printf 'ERROR: existing unverified metadata archive differs at %s\n' "$legacy_metadata" >&2
              return 1
            }
          else
            cp -p -- "$metadata_path" "$legacy_metadata"
          fi
          rm -- "$metadata_path"
        fi
        rm -- "$target"
      elif [ "$SOURCE_ID" = gnu_coreutils ] && [[ "$previous_version" =~ ^[0-9]+\.[0-9]+$ ]] && [[ "$VERSION" =~ ^[0-9]+\.[0-9]+$ ]] && [ "$previous_version" != "$VERSION" ] && [ "$previous_license" = GPL-3.0-or-later ]; then
        legacy_dir="$NOTICE_DIR/superseded/$previous_version"
        legacy_source="$legacy_dir/man/$output_name"
        legacy_metadata="$legacy_dir/metadata/$output_name.json"
        mkdir -p "${legacy_source%/*}" "${legacy_metadata%/*}"
        if [ -e "$legacy_source" ]; then
          cmp -s -- "$target" "$legacy_source" || {
            printf 'ERROR: existing superseded source differs at %s\n' "$legacy_source" >&2
            return 1
          }
        else
          cp -p -- "$target" "$legacy_source"
        fi
        if [ -f "$metadata_path" ]; then
          if [ -e "$legacy_metadata" ]; then
            cmp -s -- "$metadata_path" "$legacy_metadata" || {
              printf 'ERROR: existing superseded metadata differs at %s\n' "$legacy_metadata" >&2
              return 1
            }
          else
            cp -p -- "$metadata_path" "$legacy_metadata"
          fi
          rm -- "$metadata_path"
        fi
        rm -- "$target"
      else
        printf 'Warning: preserving existing %s; source path collision at %s\n' "$SOURCE_ID" "$target" >&2
        return 0
      fi
    fi
  fi
  mkdir -p "${target%/*}" "$metadata_dir"
  case "$file" in
    *.gz) gzip -dc -- "$file" >"$target" ;;
    *.bz2) bzip2 -dc -- "$file" >"$target" ;;
    *.xz) xz -dc -- "$file" >"$target" ;;
    *) cp -- "$file" "$target" ;;
  esac
  license_source=$(__license_reference_url "$source_license")
  jq -n \
    --arg source_url "$source_url" \
    --arg source_version "$VERSION" \
    --arg source_revision "$PIN" \
    --arg source_license "$source_license" \
    --arg source_license_url "$license_source" \
    --arg source_id "$SOURCE_ID" \
    --arg source_notice_id "$notice_id" \
    --arg source_license_basis "$source_license_basis" \
    --arg source_retrieved_at "$retrieved_at" \
    --arg source_modifications "$modifications" \
    --arg source_publisher "$publisher" \
    '{
      source_id: $source_id,
      source_notice_id: $source_notice_id,
      source_publisher: $source_publisher,
      source_url: $source_url,
      source_version: $source_version,
      source_revision: $source_revision,
      source_license: $source_license,
      source_license_url: $source_license_url,
      source_license_basis: $source_license_basis,
      source_retrieved_at: $source_retrieved_at,
      source_modifications: $source_modifications
    }' \
    >"$metadata_path"
  page_count=$((page_count + 1))
}

TEMP_ROOT=${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME/runs
mkdir -p "$TEMP_ROOT"
WORK_DIR=$(mktemp -d "$TEMP_ROOT/$INTERNAL_NAME-XXXXXX")
chmod 700 "$WORK_DIR"
trap 'rm -rf -- "$WORK_DIR"' EXIT

ARCHIVE="$WORK_DIR/source-archive"
printf 'Downloading %s %s (%s)\n' "$SOURCE_ID" "$VERSION" "$PIN"
curl --fail --location --retry 3 "$URL" --output "$ARCHIVE" || {
  printf 'ERROR: failed to download pinned source archive for %s\n' "$SOURCE_ID" >&2
  exit 1
}
__verify_checksum "$ALGORITHM" "$CHECKSUM" "$ARCHIVE"

EXTRACT_DIR="$WORK_DIR/source"
mkdir -p "$EXTRACT_DIR"
tar -xf "$ARCHIVE" -C "$EXTRACT_DIR" --strip-components=1 || {
  printf 'ERROR: failed to extract source archive for %s\n' "$SOURCE_ID" >&2
  exit 1
}

# Preserve upstream notice files alongside imported content. A repository-wide
# license file does not establish the license for each individual manual page.
NOTICE_DIR="$OUTPUT_DIR/_sources/$SOURCE_ID"
mkdir -p "$NOTICE_DIR"
find "$EXTRACT_DIR" -type f \( -iname 'license*' -o -iname 'copying*' -o -iname 'copyright*' -o -iname 'notice*' -o -iname 'readme.licensing' -o -path '*/LICENSES/*' \) -print0 |
  while IFS= read -r -d '' notice; do
    relative=${notice#"$EXTRACT_DIR"/}
    notice_parent=${relative%/*}
    [[ "$notice_parent" != "$relative" ]] || notice_parent=.
    mkdir -p "$NOTICE_DIR/$notice_parent"
    cp -p -- "$notice" "$NOTICE_DIR/$relative"
  done

if [ "$SOURCE_ID" = systemd ]; then
  mkdir -p "$NOTICE_DIR/source/man"
  find "$EXTRACT_DIR/man" -type f -name '*.xml' -print0 |
    while IFS= read -r -d '' source_xml; do
      relative=${source_xml#"$EXTRACT_DIR/man"/}
      cp -p -- "$source_xml" "$NOTICE_DIR/source/man/$relative"
    done
fi

OS_NAME=linux
case "$SOURCE_ID" in
  dragonfly_bsd) OS_NAME=dragonfly ;;
  freebsd_src) OS_NAME=freebsd ;;
  openbsd_man) OS_NAME=openbsd ;;
  netbsd_man) OS_NAME=netbsd ;;
  macos_*) OS_NAME=macos ;;
esac
printf '\n'

if [ "$SOURCE_ID" = systemd ]; then
  if ! command -v meson >/dev/null 2>&1 || ! command -v ninja >/dev/null 2>&1; then
    printf 'ERROR: systemd manual generation requires meson and ninja\n' >&2
    exit 1
  fi
  BUILD_DIR="$WORK_DIR/build"
  meson setup "$BUILD_DIR" "$EXTRACT_DIR" -Dman=enabled -Dhtml=disabled -Dtests=false -Dtranslations=false
  meson compile -C "$BUILD_DIR" ./man/man
  declare -A systemd_xml_sources=()
  # The awk program is passed literally so its variables remain awk-owned.
  # shellcheck disable=SC2016
  while IFS=$'\t' read -r refname candidate; do
    [ -n "$refname" ] || continue
    previous=${systemd_xml_sources[$refname]:-}
    if [ -z "$previous" ]; then
      systemd_xml_sources[$refname]=$candidate
    elif [ "$previous" != "$candidate" ]; then
      systemd_xml_sources[$refname]='!ambiguous'
    fi
  done < <(find "$EXTRACT_DIR/man" -type f -name '*.xml' -print0 | xargs -0 awk '
    FNR == 1 { source = FILENAME }
    /<refname[^>]*>/ {
      value = $0
      sub(/^.*<refname[^>]*>/, "", value)
      sub(/<\/refname>.*/, "", value)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
      if (value != "") print value "\t" source
    }
  ')
  __systemd_xml_source_for_page() {
    local page_name=$1 direct="$EXTRACT_DIR/man/$1.xml" source
    if [ -f "$direct" ]; then
      printf '%s\n' "$direct"
      return 0
    fi
    source=${systemd_xml_sources[$page_name]:-}
    if [ -z "$source" ] || [ "$source" = '!ambiguous' ]; then
      return 1
    fi
    printf '%s\n' "$source"
  }
  while IFS= read -r -d '' file; do
    basename=${file##*/}
    if [[ "$basename" =~ \.([1-9])([[:alpha:]]*)?$ ]]; then
      section=${BASH_REMATCH[1]}
      source_page_count=$((source_page_count + 1))
      # The generator writes normalized roff pages; associate each page with
      # the matching XML source where possible to retain its license marker.
      resolved_file=$(readlink -f -- "$file")
      generated_name=${resolved_file##*/}
      generated_name=${generated_name%.*}
      if [ "$generated_name" = systemd.index ]; then
        intentionally_skipped_generated_count=$((intentionally_skipped_generated_count + 1))
        continue
      fi
      if xml_source=$(__systemd_xml_source_for_page "$generated_name"); then
        if ! __render_roff "$file" "$section" "$xml_source"; then
          failed_page_count=$((failed_page_count + 1))
          printf 'Warning: could not import %s\n' "$basename" >&2
        fi
      else
        unmapped_page_count=$((unmapped_page_count + 1))
        printf 'Warning: no pinned XML source found for generated page %s\n' "$basename" >&2
      fi
    fi
  done < <(find "$BUILD_DIR/man" \( -type f -o -type l \) -print0)
else
  while IFS= read -r -d '' file; do
    relative=${file#"$EXTRACT_DIR"/}
    basename=${file##*/}
    if ! __is_manual_source_path "$relative"; then
      continue
    fi
    # Native roff pages are imported directly; XML and Texinfo require source-
    # specific generation and are not silently treated as complete coverage.
    if [[ "$basename" =~ \.([1-9])([[:alpha:]]*)?(\.(gz|bz2|xz))?$ ]]; then
      section=${BASH_REMATCH[1]}
      source_page_count=$((source_page_count + 1))
      if ! __render_roff "$file" "$section"; then
        failed_page_count=$((failed_page_count + 1))
        printf 'Warning: could not render %s\n' "$relative" >&2
      fi
    fi
  done < <(find "$EXTRACT_DIR" \( -type f -o -type l \) -print0)
fi

if [ "$source_page_count" -eq 0 ]; then
  printf 'ERROR: no native sectioned roff pages found in %s %s; XML/Texinfo sources need a source-specific generator\n' "$SOURCE_ID" "$VERSION" >&2
  exit 1
fi
if [ "$licensed_page_count" -eq 0 ]; then
  printf 'ERROR: no pages from %s %s have recognized, redistributable license terms or a documented source default\n' "$SOURCE_ID" "$VERSION" >&2
  printf 'Skipped by license: %s without established terms, %s with unsupported or compound identifiers, %s with unresolved included components.\n' \
    "$skipped_no_license_count" "$skipped_incompatible_license_count" \
    "$skipped_unresolved_component_count" >&2
  exit 1
fi
printf 'Skipped by license: %s without established terms, %s with unsupported or compound identifiers, %s with unresolved included components.\n' \
  "$skipped_no_license_count" "$skipped_incompatible_license_count" "$skipped_unresolved_component_count"
if [ "$intentionally_skipped_generated_count" -gt 0 ]; then
  printf 'Skipped generated pages without original source: %s\n' "$intentionally_skipped_generated_count"
fi
if [ "$page_count" -eq 0 ]; then
  printf 'ERROR: found %s candidate pages for %s, but none rendered; install groff or mandoc and inspect preprocessing requirements\n' "$source_page_count" "$SOURCE_ID" >&2
  exit 1
fi
if [ "$failed_page_count" -gt 0 ] || [ "$unmapped_page_count" -gt 0 ]; then
  printf 'ERROR: %s source candidates were skipped or unmapped (%s render failures, %s unmapped); do not rebuild the catalog from this incomplete import\n' \
    "$((failed_page_count + unmapped_page_count))" "$failed_page_count" "$unmapped_page_count" >&2
  exit 1
fi

printf 'Imported %s source pages from %s %s into platform=%s. License scope: %s (%s).\n' \
  "$page_count" "$SOURCE_ID" "$VERSION" "$OS_NAME" "$LICENSE_SCOPE" "$LICENSE_SOURCE"
