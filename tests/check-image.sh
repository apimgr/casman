#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202611300134-git
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  WTFPL
# @@ReadME            :  docs/development.md
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Sunday, November 29, 2026 04:35 EST
# @@File             :  check-image.sh
# @@Description      :  Verify the shipped container image contract and Tor health.
# @@Changelog        :  Normalize the JSON health response before parsing.
# @@TODO             :  None
# @@Other            :  Internal CI and local Docker build check.
# @@Resource         :  AI.md PART 26 image contract.
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - -
VERSION="202611300134-git"

set -eo pipefail

IMAGE="${1:-}"
API_VERSION="${CASMAN_API_VERSION:-v1}"
BOOTSTRAP_TIMEOUT="${CASMAN_TOR_BOOTSTRAP_TIMEOUT:-180}"
REQUIRE_OVERLAY="${REQUIRE_OVERLAY:-0}"
PROJECT_NAME=$(awk '$1 == "project_name:" {print $2; exit}' "$(git rev-parse --show-toplevel)/IDEA.md")
CONTAINER_NAME="${PROJECT_NAME}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"

__usage() {
  printf 'Usage: %s <image-reference>\n' "${0##*/}" >&2
  printf 'Set REQUIRE_OVERLAY=1 to require Tor bootstrap success.\n' >&2
}

__fail() {
  printf 'ERROR: %s\n' "$1" >&2
  exit 1
}

__cleanup() {
  docker rm -v --force "$CONTAINER_NAME" >/dev/null 2>&1 || true
}

if [[ "${1:-}" == --version ]]; then
  printf '%s %s\n' "${0##*/}" "$VERSION"
  exit 0
fi

if [[ "${1:-}" == --help || "${1:-}" == -h ]]; then
  __usage
  exit 0
fi

if [[ -z "$IMAGE" ]]; then
  __usage
  exit 64
fi

for command_name in docker grep sed tr; do
  command -v "$command_name" >/dev/null 2>&1 || __fail "required command not found: $command_name"
done

[[ "$BOOTSTRAP_TIMEOUT" =~ ^[1-9][0-9]*$ ]] || __fail "CASMAN_TOR_BOOTSTRAP_TIMEOUT must be a positive integer"
[[ "$API_VERSION" =~ ^[A-Za-z0-9._-]+$ ]] || __fail "CASMAN_API_VERSION contains unsupported characters"
case "$REQUIRE_OVERLAY" in
  0 | 1) ;;
  *) __fail "REQUIRE_OVERLAY must be 0 or 1" ;;
esac

trap __cleanup EXIT INT TERM

if ! docker run --rm --no-healthcheck --name "${PROJECT_NAME}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')" --memory=1g --cpus=1 --cpu-shares=256 --entrypoint sh "$IMAGE" -ec '
  for command_name in bash curl tor i2pd tini; do
    command -v "$command_name" >/dev/null || {
      printf "missing required image command: %s\\n" "$command_name" >&2
      exit 1
    }
  done
'; then
  __fail "image is missing one or more required runtime commands"
fi

if ! docker run --detach --name "$CONTAINER_NAME" --memory=2g --cpus=2 --cpu-shares=256 "$IMAGE" >/dev/null; then
  __fail "image container failed to start"
fi

HEALTH_URL="http://127.0.0.1:80/api/${API_VERSION}/server/healthz"
DEADLINE=$((SECONDS + BOOTSTRAP_TIMEOUT))
TOR_STATUS=""

while ((SECONDS < DEADLINE)); do
  HEALTH_JSON="$(docker exec "$CONTAINER_NAME" curl -q -fsS --max-time 5 -H 'Accept: application/json' "$HEALTH_URL" 2>/dev/null | tr -d '\r\n' || true)"
  TOR_OBJECT="$(printf '%s' "$HEALTH_JSON" | grep -Eo -- '"tor"[[:space:]]*:[[:space:]]*\{[^}]*\}' || true)"
  TOR_STATUS="$(printf '%s' "$TOR_OBJECT" | grep -Eo -- '"status"[[:space:]]*:[[:space:]]*"[A-Za-z_-]+"' | sed -E 's/.*"([A-Za-z_-]+)"/\1/' || true)"

  case "$TOR_STATUS" in
    healthy)
      printf 'PASS: image commands and Tor health (%s)\n' "$IMAGE"
      exit 0
      ;;
    error | disabled)
      __fail "Tor reported status '$TOR_STATUS'"
      ;;
  esac
  sleep 1
done

case "$TOR_STATUS" in
  starting | unavailable)
    if [[ "$REQUIRE_OVERLAY" == 1 ]]; then
      __fail "Tor did not become healthy within ${BOOTSTRAP_TIMEOUT}s (last status: $TOR_STATUS)"
    fi
    printf 'SKIP: no outbound network (Tor status: %s after %ss)\n' "$TOR_STATUS" "$BOOTSTRAP_TIMEOUT" >&2
    ;;
  *)
    __fail "Tor health endpoint did not report a valid status within ${BOOTSTRAP_TIMEOUT}s"
    ;;
esac

# ex: ts=2 sw=2 et filetype=sh
