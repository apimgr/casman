#!/usr/bin/env bash
# @@License : WTFPL
# Import one pinned, license-reviewed manual source family.
set -Eeo pipefail

SCRIPT_DIR=$(CDPATH='' cd -- "${0%/*}" && pwd)
SOURCE_FAMILY=linux
OUTPUT_DIR=
case $# in
  0) ;;
  1)
    case "$1" in
      linux | linux_manpages | gnu_coreutils | util_linux | systemd | \
        dragonfly_bsd | freebsd_src | openbsd_man | netbsd_man | freebsd | \
        openbsd | netbsd | debian | ubuntu | alpine | macos)
        SOURCE_FAMILY=$1
        ;;
      *) OUTPUT_DIR=$1 ;;
    esac
    ;;
  2)
    OUTPUT_DIR=$1
    SOURCE_FAMILY=$2
    ;;
  *)
    printf 'ERROR: expected at most an output directory and source family\n' >&2
    exit 2
    ;;
esac

case "$SOURCE_FAMILY" in
  linux | linux_manpages) SOURCE_ID=linux_manpages ;;
  gnu_coreutils | util_linux | systemd | dragonfly_bsd | freebsd_src | openbsd_man | netbsd_man)
    SOURCE_ID=$SOURCE_FAMILY
    ;;
  freebsd) SOURCE_ID=freebsd_src ;;
  openbsd) SOURCE_ID=openbsd_man ;;
  netbsd) SOURCE_ID=netbsd_man ;;
  macos)
    if [[ -n "$OUTPUT_DIR" ]]; then
      exec "$SCRIPT_DIR/download_macos_manpages.sh" "$OUTPUT_DIR"
    fi
    exec "$SCRIPT_DIR/download_macos_manpages.sh"
    ;;
  debian | ubuntu | alpine)
    printf 'ERROR: %s imports are not yet supported by the provenance and license-gated importer; no pages were written.\n' "$SOURCE_FAMILY" >&2
    exit 69
    ;;
  *)
    printf 'ERROR: unsupported catalog source family: %s\n' "$SOURCE_FAMILY" >&2
    printf 'Usage: %s [output-dir] [linux|gnu_coreutils|util_linux|systemd|dragonfly_bsd|freebsd|openbsd|netbsd|macos]\n' "${0##*/}" >&2
    exit 2
    ;;
esac

if [[ -n "$OUTPUT_DIR" ]]; then
  exec "$SCRIPT_DIR/download_project_manpages.sh" "$SOURCE_ID" "$OUTPUT_DIR"
fi
exec "$SCRIPT_DIR/download_project_manpages.sh" "$SOURCE_ID"
