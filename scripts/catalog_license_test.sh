#!/usr/bin/env bash
# @@License : WTFPL
set -Eeo pipefail

SCRIPT_DIR=$(CDPATH='' cd -- "${0%/*}" && pwd)
PROJECT_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
# shellcheck source=./scripts/catalog_license.sh
source "$SCRIPT_DIR/catalog_license.sh"

__idea_catalog_source_names() {
  local section=$1
  awk -v heading="#### $section" '
    $0 == heading { in_table = 1; next }
    in_table && /^#### / { exit }
    in_table && /^\| \*\*[^*]+\*\* \|/ {
      source = $0
      sub(/^\| \*\*/, "", source)
      sub(/\*\* \|.*/, "", source)
      print source
    }
  ' "$PROJECT_DIR/IDEA.md"
}

__idea_catalog_coverage_sources() {
  awk '
    /^#### Intended Coverage by Platform$/ { in_table = 1; next }
    in_table && /^#### / { exit }
    in_table && /^\| \*\*[^*]+\*\* \|/ {
      sources = $0
      sub(/^\| \*\*[^*]+\*\* \| /, "", sources)
      sub(/ \|.*/, "", sources)
      count = split(sources, items, /, */)
      for (i = 1; i <= count; i++) {
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", items[i])
        print items[i]
      }
    }
  ' "$PROJECT_DIR/IDEA.md"
}

__catalog_source_ids() {
  case $1 in
    man7.org) printf '%s\n' man7_mirror ;;
    manpages.ubuntu.com) printf '%s\n' ubuntu_manpages ;;
    manpages.debian.org) printf '%s\n' debian_manpages ;;
    'FreeBSD Man') printf '%s\n' freebsd_man ;;
    'OpenBSD Man') printf '%s\n' openbsd_online ;;
    'NetBSD Man') printf '%s\n' netbsd_online ;;
    'OpenBSD 8.0 manual set') printf '%s\n' openbsd_man ;;
    'NetBSD 11.1 manual set') printf '%s\n' netbsd_man ;;
    die.net) printf '%s\n' die_net ;;
    mankier.com) printf '%s\n' mankier ;;
    man-pages) printf '%s\n' linux_manpages ;;
    'GNU coreutils') printf '%s\n' gnu_coreutils ;;
    util-linux) printf '%s\n' util_linux ;;
    systemd) printf '%s\n' systemd ;;
    'FreeBSD src') printf '%s\n' freebsd_src ;;
    'OpenBSD src') printf '%s\n' openbsd_src ;;
    'NetBSD src') printf '%s\n' netbsd_src ;;
    GNU) printf '%s\n' gnu_coreutils ;;
    'Apple OSS')
      printf '%s\n' macos_shell_cmds macos_file_cmds macos_text_cmds \
        macos_system_cmds macos_basic_cmds macos_network_cmds macos_adv_cmds \
        macos_xnu macos_developer_cmds
      ;;
    'Void Linux') printf '%s\n' void_linux ;;
    'Void packages') printf '%s\n' void_linux ;;
    Alpine) printf '%s\n' alpine_linux ;;
    'Alpine packages') printf '%s\n' alpine_linux ;;
    'distro packages') printf '%s\n' ubuntu_manpages debian_manpages void_linux alpine_linux ;;
    'man.freebsd.org') printf '%s\n' freebsd_man ;;
    'man.openbsd.org') printf '%s\n' openbsd_online ;;
    'man.netbsd.org') printf '%s\n' netbsd_online ;;
    'BSD heritage') printf '%s\n' freebsd_src openbsd_src netbsd_src ;;
    'DragonFly gitweb') printf '%s\n' dragonfly_bsd ;;
    'IEEE Std 1003.1 (where available)') printf '%s\n' posix ;;
    *) return 1 ;;
  esac
}

__verify_catalog_source_entry() {
  local manifest=$1 id=$2 record family status checked_on count malformed
  record=$(awk -F '\t' -v id="$id" '
    $1 == id {
      count++
      if (NF != 12) malformed = 1
      family = $2
      status = $11
      checked_on = $12
    }
    END {
      printf "%s\034%s\034%s\034%d\034%d", family, status, checked_on, count, malformed
    }
  ' "$manifest")
  IFS=$'\034' read -r family status checked_on count malformed <<<"$record"
  if [ "$count" -ne 1 ] || [ "$malformed" -ne 0 ] || [ -z "$family" ] ||
    ! [[ "$status" =~ (import|eligible|unresolved|exclud|do[[:space:]]not|mirror|does[[:space:]]not[[:space:]]capture) ]] ||
    ! [[ "$checked_on" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
    printf 'catalog source %s has no unique, dated import or exclusion status\n' "$id" >&2
    return 1
  fi
}

__verify_catalog_source_coverage() {
  local manifest=$1 source id ids section record_id field_count row
  local -A referenced_ids=()
  local -a manifest_rows=()
  for section in 'Online Archives' 'Official Repositories'; do
    while IFS= read -r source; do
      if ! ids=$(__catalog_source_ids "$source"); then
        printf 'IDEA.md %s source %s has no catalog source mapping\n' "$section" "$source" >&2
        return 1
      fi
      while IFS= read -r id; do
        referenced_ids["$id"]=1
        __verify_catalog_source_entry "$manifest" "$id" || return 1
      done <<<"$ids"
    done < <(__idea_catalog_source_names "$section")
  done
  while IFS= read -r source; do
    if ! ids=$(__catalog_source_ids "$source"); then
      printf 'IDEA.md intended coverage source %s has no catalog source mapping\n' "$source" >&2
      return 1
    fi
    while IFS= read -r id; do
      referenced_ids["$id"]=1
      __verify_catalog_source_entry "$manifest" "$id" || return 1
    done <<<"$ids"
  done < <(__idea_catalog_coverage_sources)

  mapfile -t manifest_rows <"$manifest"
  for row in "${manifest_rows[@]}"; do
    field_count=$(awk -F '\t' '{ print NF }' <<<"$row")
    IFS=$'\t' read -r record_id _ _ _ _ _ _ _ _ _ _ _ <<<"$row"
    [ "$record_id" = id ] && continue
    [ -n "$record_id" ] || continue
    if [ "$field_count" != 12 ] || [ -z "${referenced_ids[$record_id]+present}" ]; then
      printf 'catalog source %s is malformed or absent from the IDEA.md inventory\n' "$record_id" >&2
      return 1
    fi
  done
}

for license in \
  MIT MIT-0 BSD-2-Clause BSD-3-Clause BSD-4-Clause-UC ISC 0BSD Zlib \
  Apache-2.0 CC0-1.0 EUPL-1.2 GPL-1.0-or-later GPL-2.0-only \
  GPL-2.0-or-later GPL-3.0-or-later LGPL-2.1-or-later GFDL-1.3-or-later \
  Linux-man-pages-copyleft Linux-man-pages-copyleft-var \
  Linux-man-pages-copyleft-2-para; do
  if ! __license_is_compatible "$license"; then
    printf 'expected SPDX license %s to be allowed\n' "$license" >&2
    exit 1
  fi
done

for license in '' NOASSERTION 'MIT OR GPL-3.0-only' 'BSD-3-Clause AND GPL-2.0-only' LicenseRef-unknown 'Public Domain'; do
  if __license_is_compatible "$license"; then
    printf 'expected SPDX license %s to be rejected\n' "${license:-<empty>}" >&2
    exit 1
  fi
done

INTERNAL_NAME=$(awk -F ': *' '$1 == "internal_name" { print $2; exit }' "$PROJECT_DIR/IDEA.md")
PROJECT_ORG=$(awk -F ': *' '$1 == "internal_org" { print $2; exit }' "$PROJECT_DIR/IDEA.md")
if [ -z "$INTERNAL_NAME" ] || [ -z "$PROJECT_ORG" ]; then
  printf 'ERROR: internal_name and internal_org must be set in IDEA.md\n' >&2
  exit 1
fi
TEMP_ROOT=${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME/runs
mkdir -p "$TEMP_ROOT"
WORK_DIR=$(mktemp -d "$TEMP_ROOT/$INTERNAL_NAME-XXXXXX")
chmod 700 "$WORK_DIR"
trap 'rm -rf -- "$WORK_DIR"' EXIT

printf '%s\n' '." SPDX-License-Identifier: MIT' >"$WORK_DIR/page.1"
printf '%s\n' '/* SPDX-License-Identifier: GPL-3.0-only */' >"$WORK_DIR/page.1.gz.source"
gzip -c "$WORK_DIR/page.1.gz.source" >"$WORK_DIR/page.1.gz"
bzip2 -c "$WORK_DIR/page.1.gz.source" >"$WORK_DIR/page.1.bz2"
if command -v xz >/dev/null 2>&1; then
  xz -c "$WORK_DIR/page.1.gz.source" >"$WORK_DIR/page.1.xz"
fi
printf '%s\n' 'A page without an SPDX marker.' >"$WORK_DIR/page.2"
cat >"$WORK_DIR/bsd2.1" <<'EOF'
.\" Copyright (c) 2026 Example Author
.\"
.\" Redistribution and use in source and binary forms, with or without
.\" modification, are permitted provided that the following conditions
.\" are met:
.\" 1. Redistributions of source code must retain the above copyright
.\"    notice, this list of conditions and the following disclaimer.
.\" 2. Redistributions in binary form must reproduce the above copyright
.\"    notice, this list of conditions and the following disclaimer in the
.\"    documentation and/or other materials provided with the distribution.
.\"
.\" THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDER AS IS AND ANY EXPRESS
.\" OR IMPLIED WARRANTIES. IN NO EVENT SHALL THE COPYRIGHT HOLDER BE LIABLE.
EOF
{
  cat -- "$WORK_DIR/bsd2.1"
  awk 'BEGIN { for (i = 0; i < 10000; i++) print ".SH trailing section" }'
} >"$WORK_DIR/long-bsd2.1"
cat >"$WORK_DIR/bsd3.1" <<'EOF'
.\" Copyright (c) 2026 Example Author
.\"
.\" Redistribution and use in source and binary forms, with or without
.\" modification, are permitted provided that the following conditions
.\" are met:
.\" 1. Redistributions of source code must retain the above copyright
.\"    notice, this list of conditions and the following disclaimer.
.\" 2. Redistributions in binary form must reproduce the above copyright
.\"    notice, this list of conditions and the following disclaimer in the
.\"    documentation and/or other materials provided with the distribution.
.\" 3. Neither the name of the University nor the names of its contributors
.\"    may be used to endorse or promote products derived from this software
.\"    without specific prior written permission.
.\"
.\" THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS AS IS AND ANY EXPRESS
.\" OR IMPLIED WARRANTIES. IN NO EVENT SHALL THE REGENTS BE LIABLE.
EOF
cat >"$WORK_DIR/bsd4.1" <<'EOF'
.\" Copyright (c) 2026 Example Author
.\"
.\" Redistribution and use in source and binary forms, with or without
.\" modification, are permitted provided that the following conditions
.\" are met:
.\" 1. Redistributions of source code must retain the above copyright
.\" 2. Redistributions in binary form must reproduce the above copyright
.\" 3. All advertising materials mentioning features or use of this software
.\"    must display the following acknowledgement:
.\" 4. Neither the name of the project nor contributors may be used to
.\"    endorse or promote products derived from this software.
.\"
.\" THIS SOFTWARE IS PROVIDED AS IS AND ANY EXPRESS OR IMPLIED WARRANTIES.
.\" IN NO EVENT SHALL THE COPYRIGHT HOLDER BE LIABLE.
EOF
cat >"$WORK_DIR/gnu.1" <<'EOF'
.SH COPYRIGHT
Copyright \\(co 2026 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
.br
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.
.SH "SEE ALSO"
unrelated GPL-3.0-only text cannot alter the page license.
EOF
cat >"$WORK_DIR/gnu-incomplete.1" <<'EOF'
.SH COPYRIGHT
Copyright (c) 2026 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later.
This software is provided without a redistribution grant.
.SH "SEE ALSO"
EOF
mkdir -p "$WORK_DIR/roff"
printf '%s\n' '.TH TEST 1' '.so shared.1' >"$WORK_DIR/roff/main.1"
printf '%s\n' '.\\" SPDX-License-Identifier: GPL-3.0-or-later' '.SH NAME' >"$WORK_DIR/roff/shared.1"
printf '%s\n' '.\\" SPDX-License-Identifier: MIT' '.SH NAME' >"$WORK_DIR/roff/mismatch.1"
printf '%s\n' '.so mismatch.1' >"$WORK_DIR/roff/mismatch-main.1"
printf '%s\n' '.so ../../../../etc/passwd' >"$WORK_DIR/roff/outside-main.1"

if [ "$(__extract_source_license "$WORK_DIR/page.1")" != MIT ]; then
  printf 'failed to extract SPDX license from plain roff source\n' >&2
  exit 1
fi
if [ "$(__extract_source_license "$WORK_DIR/page.1.gz")" != GPL-3.0-only ]; then
  printf 'failed to extract SPDX license from compressed roff source\n' >&2
  exit 1
fi
if [ "$(__extract_source_license "$WORK_DIR/page.1.bz2")" != GPL-3.0-only ]; then
  printf 'failed to extract SPDX license from bzip2-compressed roff source\n' >&2
  exit 1
fi
if command -v xz >/dev/null 2>&1; then
  if [ "$(__extract_source_license "$WORK_DIR/page.1.xz")" != GPL-3.0-only ]; then
    printf 'failed to extract SPDX license from xz-compressed roff source\n' >&2
    exit 1
  fi
fi
if [ -n "$(__extract_source_license "$WORK_DIR/page.2")" ]; then
  printf 'unexpected SPDX license on a source without a marker\n' >&2
  exit 1
fi
if [ "$(__extract_page_license "$WORK_DIR/bsd2.1")" != BSD-2-Clause ]; then
  printf 'failed to recognize the complete BSD-2-Clause manual notice\n' >&2
  exit 1
fi
if [ "$(__extract_page_license "$WORK_DIR/long-bsd2.1")" != BSD-2-Clause ]; then
  printf 'failed to extract a BSD license from a long roff page under pipefail\n' >&2
  exit 1
fi
if [ "$(__extract_page_license "$WORK_DIR/bsd3.1")" != BSD-3-Clause ]; then
  printf 'failed to recognize the complete BSD-3-Clause manual notice\n' >&2
  exit 1
fi
if [ -n "$(__extract_page_license "$WORK_DIR/bsd4.1")" ]; then
  printf 'unsupported BSD-4-Clause manual notice was accepted\n' >&2
  exit 1
fi
if [ "$(__extract_page_license "$WORK_DIR/gnu.1")" != GPL-3.0-or-later ]; then
  printf 'failed to recognize GNU generated-manual license statement\n' >&2
  exit 1
fi
if [ -n "$(__extract_page_license "$WORK_DIR/gnu-incomplete.1")" ]; then
  printf 'accepted an incomplete GNU generated-manual license statement\n' >&2
  exit 1
fi
if ! __is_manual_source_path bin/ls/ls.1; then
  printf 'regular native manual source path was rejected\n' >&2
  exit 1
fi
if __is_manual_source_path usr.bin/sed/tests/regress.multitest.out/7.7; then
  printf 'test output path was treated as a manual source\n' >&2
  exit 1
fi
if __is_manual_source_path Documentation/licenses/COPYING.EUPL-1.2; then
  printf 'license document was treated as a manual source\n' >&2
  exit 1
fi
mkdir -p "$WORK_DIR/embed/netbsd/man4" "$WORK_DIR/embed/linux/man3"
printf 'upper-case page\n' >"$WORK_DIR/embed/netbsd/man4/dbCool.4"
if [ "$(__portable_catalog_path "$WORK_DIR/embed/netbsd" man4/dbcool.4)" != man4/dbcool.4.casevariant ]; then
  printf 'case-only source filename collision was not mapped to a portable catalog path\n' >&2
  exit 1
fi
if [ "$(__portable_catalog_path "$WORK_DIR/embed/linux" man3/gnu::aligned.3attr)" != man3/gnu--aligned.3attr ]; then
  printf 'colon in source filename was not mapped to a portable catalog path\n' >&2
  exit 1
fi
if __portable_catalog_path "$WORK_DIR/embed" ../outside.1 >/dev/null; then
  printf 'catalog path traversal was accepted by the portable path mapper\n' >&2
  exit 1
fi
if ! __verify_roff_component_licenses "$WORK_DIR/roff/main.1" GPL-3.0-or-later "$WORK_DIR"; then
  printf 'same-license .so component was rejected\n' >&2
  exit 1
fi
if __verify_roff_component_licenses "$WORK_DIR/roff/mismatch-main.1" GPL-3.0-or-later "$WORK_DIR"; then
  printf 'different-license .so component was accepted\n' >&2
  exit 1
fi
if __verify_roff_component_licenses "$WORK_DIR/roff/outside-main.1" GPL-3.0-or-later "$WORK_DIR"; then
  printf '.so reference outside the source archive was accepted\n' >&2
  exit 1
fi

mkdir -p "$WORK_DIR/scripts"
for script in download_all_manpages.sh download_bsd_manpages.sh \
  download_freebsd_manpages.sh download_freebsd_v2.sh download_openbsd_v2.sh \
  download_netbsd_manpages.sh download_macos_manpages.sh; do
  cp -- "$SCRIPT_DIR/$script" "$WORK_DIR/scripts/$script"
done
cat >"$WORK_DIR/scripts/download_project_manpages.sh" <<'EOF'
#!/bin/sh
printf '%s\n' "$@" >>"$CALL_LOG"
EOF
chmod 700 "$WORK_DIR/scripts/download_project_manpages.sh"
export CALL_LOG="$WORK_DIR/importer-arguments"

bash "$WORK_DIR/scripts/download_all_manpages.sh" linux_manpages
if [ "$(cat -- "$CALL_LOG")" != linux_manpages ]; then
  printf 'download_all_manpages did not route the Linux family through the safe importer\n' >&2
  exit 1
fi
: >"$CALL_LOG"
bash "$WORK_DIR/scripts/download_all_manpages.sh" "$PROJECT_DIR/src/data/man" freebsd
if [ "$(cat -- "$CALL_LOG")" != "$(printf 'freebsd_src\n%s' "$PROJECT_DIR/src/data/man")" ]; then
  printf 'download_all_manpages did not route FreeBSD through the safe importer\n' >&2
  exit 1
fi
: >"$CALL_LOG"
for script in download_freebsd_manpages.sh download_freebsd_v2.sh; do
  sh "$WORK_DIR/scripts/$script"
done
if [ "$(cat -- "$CALL_LOG")" != "$(printf 'freebsd_src\nfreebsd_src')" ]; then
  printf 'FreeBSD compatibility entry points did not use the safe importer\n' >&2
  exit 1
fi
: >"$CALL_LOG"
bash "$WORK_DIR/scripts/download_bsd_manpages.sh"
if [ "$(cat -- "$CALL_LOG")" != "$(printf 'freebsd_src\nopenbsd_man\nnetbsd_man')" ]; then
  printf 'BSD compatibility entry point did not import the three license-reviewed families\n' >&2
  exit 1
fi
: >"$CALL_LOG"
for family in freebsd openbsd netbsd; do
  : >"$CALL_LOG"
  bash "$WORK_DIR/scripts/download_all_manpages.sh" "$family"
  case "$family" in
    freebsd) expected=freebsd_src ;;
    openbsd) expected=openbsd_man ;;
    netbsd) expected=netbsd_man ;;
  esac
  if [ "$(cat -- "$CALL_LOG")" != "$expected" ]; then
    printf '%s family did not route through the safe importer\n' "$family" >&2
    exit 1
  fi
done
for family in debian ubuntu alpine; do
  : >"$CALL_LOG"
  if bash "$WORK_DIR/scripts/download_all_manpages.sh" "$family" 2>"$WORK_DIR/unsupported.log"; then
    printf 'unsupported %s family was accepted for import\n' "$family" >&2
    exit 1
  else
    status=$?
    if [ "$status" -ne 69 ] || [ -s "$CALL_LOG" ] ||
      ! grep -q -- 'no pages were written' "$WORK_DIR/unsupported.log"; then
      printf 'unsupported %s family did not fail closed (status=%s)\n' "$family" "$status" >&2
      exit 1
    fi
  fi
done
expected_macos_sources=$(printf '%s\n' macos_shell_cmds macos_file_cmds macos_text_cmds \
  macos_system_cmds macos_basic_cmds macos_network_cmds macos_adv_cmds macos_xnu \
  macos_developer_cmds)
: >"$CALL_LOG"
bash "$WORK_DIR/scripts/download_all_manpages.sh" macos
if [ "$(cat -- "$CALL_LOG")" != "$expected_macos_sources" ]; then
  printf 'download_all_manpages did not route macOS through each pinned Apple source\n' >&2
  exit 1
fi
: >"$CALL_LOG"
bash "$WORK_DIR/scripts/download_macos_manpages.sh"
if [ "$(cat -- "$CALL_LOG")" != "$expected_macos_sources" ]; then
  printf 'legacy macOS downloader did not route every source through the safe importer\n' >&2
  exit 1
fi

if ! __verify_catalog_source_coverage "$SCRIPT_DIR/catalog-sources.tsv"; then
  printf 'IDEA.md catalog source inventory is not fully accounted for\n' >&2
  exit 1
fi

TEST_MANIFEST="$WORK_DIR/catalog-sources.tsv"
printf 'id\tfamily\tversion\tarchive_url\timmutable_ref\tchecksum_algorithm\tchecksum\tchecksum_source\tlicense_scope\tlicense_source\timport_status\tchecked_on\n' >"$TEST_MANIFEST"
printf 'sample\tSample source\t1.0\t\t1.0\t\t\t\tper-file\t\timported\t2026-12-20\n' >>"$TEST_MANIFEST"
if ! __verify_catalog_source_entry "$TEST_MANIFEST" sample; then
  printf 'valid catalog source accounting row was rejected\n' >&2
  exit 1
fi
if __verify_catalog_source_entry "$TEST_MANIFEST" missing 2>/dev/null; then
  printf 'catalog source without a manifest row was accepted\n' >&2
  exit 1
fi
if __catalog_source_ids 'Unmapped source' >/dev/null 2>&1; then
  printf 'unmapped IDEA.md source family was accepted\n' >&2
  exit 1
fi
INCOMPLETE_MANIFEST="$WORK_DIR/catalog-sources-incomplete.tsv"
head -n 1 "$TEST_MANIFEST" >"$INCOMPLETE_MANIFEST"
printf 'sample\tSample source\t1.0\t\t1.0\t\t\t\tper-file\t\t\t2026-12-20\n' >>"$INCOMPLETE_MANIFEST"
if __verify_catalog_source_entry "$INCOMPLETE_MANIFEST" sample 2>/dev/null; then
  printf 'catalog source without an import or exclusion status was accepted\n' >&2
  exit 1
fi
PINNED_MANIFEST="$WORK_DIR/catalog-sources-pinned.tsv"
head -n 1 "$TEST_MANIFEST" >"$PINNED_MANIFEST"
printf 'sample\tSample source\t1.0\t\t1.0\t\t\t\tper-file\t\tpinned upstream\t2026-12-20\n' >>"$PINNED_MANIFEST"
if __verify_catalog_source_entry "$PINNED_MANIFEST" sample 2>/dev/null; then
  printf 'catalog source with pinning only was accepted as an import or exclusion status\n' >&2
  exit 1
fi
printf 'sample\tSample source\t1.0\t\t1.0\t\t\t\tper-file\t\timported\t2026-12-20\n' >>"$TEST_MANIFEST"
if __verify_catalog_source_entry "$TEST_MANIFEST" sample 2>/dev/null; then
  printf 'duplicate catalog source accounting rows were accepted\n' >&2
  exit 1
fi
EXTRA_MANIFEST="$WORK_DIR/catalog-sources-extra.tsv"
cp -- "$SCRIPT_DIR/catalog-sources.tsv" "$EXTRA_MANIFEST"
printf 'unmapped_sample\tUnmapped sample source\t1.0\t\t1.0\t\t\t\tper-file\t\timported\t2026-12-20\n' >>"$EXTRA_MANIFEST"
if __verify_catalog_source_coverage "$EXTRA_MANIFEST" 2>/dev/null; then
  printf 'catalog source absent from the IDEA.md inventory was accepted\n' >&2
  exit 1
fi

printf 'Catalog license checks passed.\n'
