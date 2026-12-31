#!/usr/bin/env bash
# @@License : WTFPL
# Import the pinned Apple OSS manual repositories with per-page license checks.
set -euo pipefail

if [ "$#" -gt 1 ]; then
  printf 'Usage: %s [output-dir]\n' "${0##*/}" >&2
  exit 2
fi

SCRIPT_DIR=$(CDPATH='' cd -- "${0%/*}" && pwd)
SOURCE_IDS=(
  macos_shell_cmds
  macos_file_cmds
  macos_text_cmds
  macos_system_cmds
  macos_basic_cmds
  macos_network_cmds
  macos_adv_cmds
  macos_xnu
  macos_developer_cmds
)

for source_id in "${SOURCE_IDS[@]}"; do
  if [ "$#" -eq 1 ]; then
    "$SCRIPT_DIR/download_project_manpages.sh" "$source_id" "$1"
  else
    "$SCRIPT_DIR/download_project_manpages.sh" "$source_id"
  fi
done
