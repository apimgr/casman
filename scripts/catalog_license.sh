#!/usr/bin/env bash
# @@License : WTFPL

__license_is_compatible() {
  case "$1" in
    MIT | MIT-0 | BSD-2-Clause | BSD-3-Clause | BSD-4-Clause-UC | ISC | 0BSD | \
      Zlib | Apache-2.0 | CC0-1.0 | EUPL-1.2 | GPL-1.0-or-later | \
      GPL-2.0-only | GPL-2.0-or-later | GPL-3.0-or-later | LGPL-2.1-or-later | \
      GFDL-1.3-or-later | Linux-man-pages-copyleft | \
      Linux-man-pages-copyleft-var | Linux-man-pages-copyleft-2-para) return 0 ;;
    *) return 1 ;;
  esac
}

__extract_spdx_license() {
  awk '
    BEGIN { found = 0 }
    !found && /SPDX-License-Identifier:/ {
      sub(/^.*SPDX-License-Identifier:[[:space:]]*/, "")
      sub(/[[:space:]]*(\*\/|-->).*$/, "")
      sub(/^[[:space:]]*/, "")
      sub(/[[:space:]]*$/, "")
      print
      found = 1
    }
  '
}

__extract_source_license() {
  local file=$1
  case "$file" in
    *.gz) gzip -dc -- "$file" | __extract_spdx_license ;;
    *.bz2) bzip2 -dc -- "$file" | __extract_spdx_license ;;
    *.xz) xz -dc -- "$file" | __extract_spdx_license ;;
    *) __extract_spdx_license <"$file" ;;
  esac
}

__extract_page_license() {
  local file=$1 spdx text copyright_text
  spdx=$(__extract_source_license "$file") || return 1
  if [ -n "$spdx" ]; then
    printf '%s\n' "$spdx"
    return 0
  fi
  copyright_text=$(
    __source_file_text "$file" |
      awk '
        $0 == ".SH COPYRIGHT" || $0 == ".SH \"COPYRIGHT\"" { in_copyright = 1; next }
        in_copyright && /^\.SH([[:space:]]|$)/ { exit }
        in_copyright { print }
      '
  ) || return 1
  copyright_text=${copyright_text,,}
  if [[ "$copyright_text" == *"license gplv3+: gnu gpl version 3 or later"* &&
    "$copyright_text" == *"free software foundation"* &&
    "$copyright_text" == *"you are free to change and redistribute it"* &&
    "$copyright_text" == *"there is no warranty"* ]]; then
    printf 'GPL-3.0-or-later\n'
    return 0
  fi
  text=$(
    __source_file_text "$file" |
      awk '
        done { next }
        /^[[:space:]]*[.][\\]"/ {
          sub(/^[[:space:]]*[.][\\]"/, "")
          gsub(/[[:space:]]+/, " ")
          sub(/^ /, "")
          sub(/ $/, "")
          printf "%s%s", separator, $0
          separator = " "
          next
        }
        { done = 1 }
      '
  ) || return 1
  text=${text,,}
  [[ "$text" == *"redistribution and use in source and binary forms"* ]] || return 0
  [[ "$text" == *"redistributions of source code must retain"* ]] || return 0
  [[ "$text" == *"redistributions in binary form must reproduce"* ]] || return 0
  [[ "$text" == *"this software is provided by"* && "$text" == *"as is"* ]] || return 0
  [[ "$text" == *"any express or implied warranties"* && "$text" == *"in no event"* && "$text" == *"be liable"* ]] || return 0
  [[ "$text" != *"all advertising materials mentioning"* ]] || return 0
  if [[ "$text" == *"4."* ]]; then
    return 0
  fi
  if [[ "$text" == *"3."* ]]; then
    [[ "$text" == *"neither the name of the"* && "$text" == *"may be used to endorse or promote"* && "$text" == *"without specific prior written permission"* ]] || return 0
    printf 'BSD-3-Clause\n'
    return 0
  fi
  printf 'BSD-2-Clause\n'
}

__source_file_text() {
  case "$1" in
    *.gz) gzip -dc -- "$1" ;;
    *.bz2) bzip2 -dc -- "$1" ;;
    *.xz) xz -dc -- "$1" ;;
    *) cat -- "$1" ;;
  esac
}

__is_manual_source_path() {
  case "/${1#/}/" in
    */test/* | */tests/* | */regress/* | */regress.*/*) return 1 ;;
    */Documentation/licenses/*) return 1 ;;
  esac
  return 0
}

__portable_catalog_path() {
  local root=$1 relative=$2 parent component existing mapped=
  local LC_ALL=C
  case "/${relative#/}/" in
    *"/../"* | *"/./"*) return 1 ;;
  esac
  [[ "$relative" != /* ]] || return 1
  local -a components
  IFS=/ read -r -a components <<<"$relative"
  for component in "${components[@]}"; do
    [[ -n "$component" && "$component" != . && "$component" != .. ]] || return 1
    component=${component//:/-}
    parent=${mapped:-.}
    if [ -d "$root/$parent" ]; then
      while IFS= read -r -d '' existing; do
        existing=${existing##*/}
        if [[ "$existing" != "$component" && "${existing,,}" == "${component,,}" ]]; then
          component="$component.casevariant"
          break
        fi
      done < <(find "$root/$parent" -mindepth 1 -maxdepth 1 -print0)
    fi
    mapped=${mapped:+$mapped/}$component
  done
  printf '%s\n' "$mapped"
}

__verify_roff_component_licenses() {
  local source_file=$1 expected_license=$2 source_root=$3
  # shellcheck disable=SC2034 # Recursive checks update this map through a nameref.
  declare -A seen=()
  __verify_roff_component_licenses_inner "$source_file" "$expected_license" "$source_root" seen
}

__verify_roff_component_licenses_inner() {
  local source_file=$1 expected_license=$2 source_root=$3 seen_name=$4
  local source_dir=${source_file%/*} reference included_file included_license
  [ "$source_dir" != "$source_file" ] || source_dir=.
  local -n seen_ref=$seen_name
  while IFS= read -r reference; do
    [ -n "$reference" ] || continue
    included_file=$(realpath -e -- "$source_dir/$reference") || return 1
    case "$included_file" in
      "$source_root"/*) ;;
      *) return 1 ;;
    esac
    [ -f "$included_file" ] || return 1
    if [[ -n ${seen_ref[$included_file]+yes} ]]; then
      continue
    fi
    seen_ref["$included_file"]=1
    included_license=$(__extract_page_license "$included_file") || return 1
    [ "$included_license" = "$expected_license" ] || return 1
    __verify_roff_component_licenses_inner "$included_file" "$expected_license" "$source_root" "$seen_name" || return 1
  done < <(__source_file_text "$source_file" | awk '$1 == ".so" && NF >= 2 { print $2 }')
}
