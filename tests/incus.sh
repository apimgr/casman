#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2016
# @@License : WTFPL
set -eo pipefail

# Check if incus is available
if ! command -v incus &>/dev/null; then
  echo "ERROR: incus not found. Install incus or use tests/docker.sh" >&2
  exit 69
fi

# Usage: tests/incus.sh [systemd|openrc|all]   (default: all)
# systemd runs in a Debian container, openrc in an Alpine container; each gets the full test run
MODE="${1:-all}"
case "$MODE" in
  systemd | openrc) MODES="$MODE" ;;
  all) MODES="systemd openrc" ;;
  *)
    echo "Usage: $0 [systemd|openrc|all]" >&2
    exit 2
    ;;
esac

# Detect repository and deployment names
PROJECT_DIR=$(git rev-parse --show-toplevel)
cd "$PROJECT_DIR"
REMOTE_URL=$(git remote get-url origin)
PROJECT_NAME=$(awk '$1 == "project_name:" {print $2; exit}' IDEA.md)
PROJECT_ORG=$(awk '$1 == "project_org:" {print $2; exit}' IDEA.md)
if [ -z "$PROJECT_NAME" ]; then
  PROJECT_NAME=${REMOTE_URL##*/}
  PROJECT_NAME=${PROJECT_NAME%.git}
fi
if [ -z "$PROJECT_ORG" ]; then
  PROJECT_ORG=${REMOTE_URL%/*}
  PROJECT_ORG=${PROJECT_ORG##*/}
fi
INTERNAL_NAME=${INTERNAL_NAME:-$(awk '$1 == "internal_name:" {print $2; exit}' IDEA.md)}
INTERNAL_ORG=${INTERNAL_ORG:-$(awk '$1 == "internal_org:" {print $2; exit}' IDEA.md)}
INTERNAL_NAME=${INTERNAL_NAME:-$PROJECT_NAME}
INTERNAL_ORG=${INTERNAL_ORG:-$PROJECT_ORG}
__random_suffix() { printf '%04x%04x' "$RANDOM" "$RANDOM"; }
PROJECT_TMP_DIR=${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME
TEMP_ROOT_BASE=$PROJECT_TMP_DIR/runs
TEMP_ROOT=""
BIN_DIR=""
GO_CACHE=${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}
GO_BUILD=${GO_BUILD:-$PROJECT_TMP_DIR/go/build}
# Linux bridge names are limited to 15 characters, so keep this unique test name short.
INCUS_NETWORK="${PROJECT_NAME:0:6}-$(__random_suffix)"
NETWORK_CREATED=0
CONTAINERS=()

# Incus images, one per init system: systemd uses the latest Debian stable, OpenRC uses the
# latest stable Alpine release. Keep the Alpine branch pin in this one variable.
ALPINE_STABLE="${ALPINE_STABLE:-3.25}"
INCUS_IMAGE_SYSTEMD="images:debian/trixie"
INCUS_IMAGE_OPENRC="images:alpine/${ALPINE_STABLE}"
ALPINE_MAJOR=${ALPINE_STABLE%%.*}
ALPINE_MINOR=${ALPINE_STABLE#*.}
ALPINE_PREVIOUS="${ALPINE_MAJOR}.$((ALPINE_MINOR - 1))"

# Resource caps for every instance (the counterparts of DOCKER_CPUS and DOCKER_MEM); override from the environment
INCUS_CPUS="${INCUS_CPUS:-2}"
INCUS_MEM="${INCUS_MEM:-4GiB}"

# CPU priority for a container (0 lowest, 10 highest, the Incus default); only matters while CPU is contended
INCUS_CPU_PRIORITY="${INCUS_CPU_PRIORITY:-2}"

# Ceilings in seconds: one quick exec step, a package install, and the whole remote test run; override from the environment
INCUS_OP_TIMEOUT="${INCUS_OP_TIMEOUT:-60}"
INCUS_INSTALL_TIMEOUT="${INCUS_INSTALL_TIMEOUT:-900}"
INCUS_RUN_TIMEOUT="${INCUS_RUN_TIMEOUT:-3600}"

__cleanup() {
  local c
  for c in "${CONTAINERS[@]}"; do incus delete "$c" --force 2>/dev/null || true; done
  if [ "$NETWORK_CREATED" -eq 1 ]; then incus network delete "$INCUS_NETWORK" 2>/dev/null || true; fi
  if [ -n "$TEMP_ROOT" ]; then rm -rf -- "$TEMP_ROOT"; fi
}
trap __cleanup EXIT INT TERM

mkdir -p "$TEMP_ROOT_BASE"
TEMP_ROOT=$(mktemp -d "$TEMP_ROOT_BASE/${PROJECT_NAME}-test-XXXXXX")
chmod 0700 "$TEMP_ROOT"
BIN_DIR="$TEMP_ROOT/bin"
mkdir -p "$BIN_DIR" "$GO_CACHE" "$GO_BUILD"

incus network create "$INCUS_NETWORK"
NETWORK_CREATED=1

# Build only the host-platform test binaries into this run's private directory.
echo "Building host-platform test binaries in Docker..."
docker run --rm --no-healthcheck \
  --name "${PROJECT_NAME}-$(__random_suffix)" \
  --memory=8g --cpus=2 --cpu-shares=256 \
  --memory=8g --cpus=2 --cpu-shares=256 \
  -v "$PROJECT_DIR:/app" \
  -v "$BIN_DIR:/binaries" \
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
  -v "$GO_BUILD:/usr/local/share/go/cache" \
  -w /app \
  -e GOMODCACHE=/usr/local/share/go/pkg/mod \
  -e GOCACHE=/usr/local/share/go/cache \
  -e CGO_ENABLED=0 \
  -e GOFLAGS=-buildvcs=false \
  casjaysdev/go:latest sh -ec '
    go build -buildvcs=false -gcflags "all=-N -l" -o "/binaries/$1" ./src
    if [ -d src/client ]; then
      go build -buildvcs=false -gcflags "all=-N -l" -o "/binaries/$1-cli" ./src/client
    fi
  ' sh "$PROJECT_NAME"

source "$PROJECT_DIR/tests/incus_guest.sh"

# Every exec step has a ceiling: __iexec SECONDS CONTAINER COMMAND...
__iexec() {
  local secs="$1" container="$2"
  shift 2
  timeout "$secs" incus exec "$container" -- "$@"
}

# Run a script inside the container with the init mode and project names
# Every script fragment is its own argument: printf puts a newline after each one, because $(cat <<EOF) strips the trailing newline of a heredoc
__remote() {
  local container="$1" init="$2"
  shift 2
  printf '%s\n' "$@" | timeout "$INCUS_RUN_TIMEOUT" incus exec "$container" -- env INIT_MODE="$init" PROJECT_NAME="$PROJECT_NAME" PROJECT_ORG="$PROJECT_ORG" \
    INTERNAL_NAME="$INTERNAL_NAME" INTERNAL_ORG="$INTERNAL_ORG" REQUIRE_OVERLAY="${REQUIRE_OVERLAY:-0}" \
    TOR_WAIT="${TOR_WAIT:-300}" I2P_WAIT="${I2P_WAIT:-600}" bash -s
}

# Wait until the container accepts commands, its init system finished booting and the network is up
__wait_boot() {
  local container="$1" init="$2" state
  for _ in $(seq 1 60); do
    __iexec "$INCUS_OP_TIMEOUT" "$container" true 2>/dev/null && break
    sleep 1
  done
  if [ "$init" = "systemd" ]; then
    # "degraded" is normal in a container; only "starting" means boot is unfinished
    for _ in $(seq 1 90); do
      state=$(__iexec "$INCUS_OP_TIMEOUT" "$container" systemctl is-system-running 2>/dev/null || true)
      [ -n "$state" ] && [ "$state" != "starting" ] && break
      sleep 1
    done
  else
    for _ in $(seq 1 60); do
      __iexec "$INCUS_OP_TIMEOUT" "$container" test -d /run/openrc 2>/dev/null && break
      sleep 1
    done
  fi
  for _ in $(seq 1 60); do
    __iexec "$INCUS_OP_TIMEOUT" "$container" sh -c 'ip route | grep -- "^default" >/dev/null' 2>/dev/null && break
    sleep 1
  done
}

__run_mode() {
  local init="$1" image container upgrade_alpine=0
  if [ "$init" = "systemd" ]; then
    image="$INCUS_IMAGE_SYSTEMD"
  elif incus image info "$INCUS_IMAGE_OPENRC" >/dev/null 2>&1; then
    image="$INCUS_IMAGE_OPENRC"
  else
    image="images:alpine/${ALPINE_PREVIOUS}"
    upgrade_alpine=1
  fi
  container="${PROJECT_NAME}-$(__random_suffix)"
  CONTAINERS+=("$container")

  echo "=== [$init] Launching Incus container ($image) ==="
  incus launch "$image" "$container" --network "$INCUS_NETWORK" -c limits.cpu="$INCUS_CPUS" -c limits.memory="$INCUS_MEM" -c limits.cpu.priority="$INCUS_CPU_PRIORITY"
  __wait_boot "$container" "$init"

  if [ "$upgrade_alpine" -eq 1 ]; then
    echo "=== [$init] Updating the previous Alpine image to stable ${ALPINE_STABLE} ==="
    __iexec "$INCUS_INSTALL_TIMEOUT" "$container" sh -ec '
      version=$1
      printf "https://dl-cdn.alpinelinux.org/alpine/v%s/main\\nhttps://dl-cdn.alpinelinux.org/alpine/v%s/community\\n" "$version" "$version" > /etc/apk/repositories
      for attempt in 1 2 3 4 5; do
        if apk update --no-progress; then
          break
        fi
        if [ "$attempt" -eq 5 ]; then
          exit 1
        fi
        sleep 3
      done
      apk upgrade --available --no-progress
      [ "$(cut -d. -f1-2 /etc/alpine-release)" = "$version" ]
    ' sh "$ALPINE_STABLE"
    incus restart "$container"
    __wait_boot "$container" "$init"
    __iexec "$INCUS_OP_TIMEOUT" "$container" sh -ec '[ "$(cut -d. -f1-2 /etc/alpine-release)" = "$1" ]' sh "$ALPINE_STABLE"
  fi

  echo "=== [$init] Installing test tools, tor and i2pd ==="
  if [ "$init" = "systemd" ]; then
    __iexec "$INCUS_INSTALL_TIMEOUT" "$container" bash -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl jq file tor i2pd' >/dev/null
    # The distro tor/i2pd services are NOT what is tested: the server runs its own dedicated, isolated instances (PART 31)
    __iexec "$INCUS_OP_TIMEOUT" "$container" systemctl disable --now tor.service tor@default.service i2pd.service 2>/dev/null || true
  else
    __iexec "$INCUS_INSTALL_TIMEOUT" "$container" sh -c 'apk add --no-cache bash curl jq file tor i2pd tzdata ca-certificates' >/dev/null
    __iexec "$INCUS_OP_TIMEOUT" "$container" sh -c 'rc-service tor stop; rc-service i2pd stop; rc-update del tor; rc-update del i2pd' 2>/dev/null || true
  fi

  echo "=== [$init] Copying binaries to container ==="
  incus file push "${BIN_DIR}/${PROJECT_NAME}" "$container/usr/local/bin/"
  __iexec "$INCUS_OP_TIMEOUT" "$container" chmod +x "/usr/local/bin/${PROJECT_NAME}"
  __iexec "$INCUS_OP_TIMEOUT" "$container" mkdir -p /usr/local/share/casman-tests
  incus file push "$PROJECT_DIR/tests/operator_routes.sh" "$container/usr/local/share/casman-tests/operator_routes.sh"
  if [ -f "${BIN_DIR}/${PROJECT_NAME}-cli" ]; then
    incus file push "${BIN_DIR}/${PROJECT_NAME}-cli" "$container/usr/local/bin/"
    __iexec "$INCUS_OP_TIMEOUT" "$container" chmod +x "/usr/local/bin/${PROJECT_NAME}-cli"
  fi

  echo "=== [$init] Running tests in Incus ==="
  __remote "$container" "$init" "$REMOTE_LIB" "$REMOTE_MAIN"

  echo "=== [$init] Restarting the container (boot persistence) ==="
  incus restart "$container"
  __wait_boot "$container" "$init"
  __remote "$container" "$init" "$REMOTE_LIB" "$REMOTE_AFTER"
}

# One container per init system, run one after the other (never in parallel)
__run_mode_list() {
  local init
  for init in $MODES; do
    __run_mode "$init"
  done
}
__run_mode_list

echo "Incus tests completed successfully ($MODES)"
