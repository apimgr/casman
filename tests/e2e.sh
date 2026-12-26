#!/usr/bin/env bash
# @@License : WTFPL
##@Version           :  202612030000-git
VERSION="202612030000-git"
set -eo pipefail

PROJECT_DIR=$(git rev-parse --show-toplevel)
REMOTE_URL=$(git -C "$PROJECT_DIR" remote get-url origin)
PROJECT_NAME=$(awk '$1 == "project_name:" {print $2; exit}' "$PROJECT_DIR/IDEA.md")
PROJECT_ORG=$(awk '$1 == "project_org:" {print $2; exit}' "$PROJECT_DIR/IDEA.md")
INTERNAL_NAME=$(awk '$1 == "internal_name:" {print $2; exit}' "$PROJECT_DIR/IDEA.md")
if [ -z "$PROJECT_NAME" ]; then
  PROJECT_NAME=${REMOTE_URL##*/}
  PROJECT_NAME=${PROJECT_NAME%.git}
  [ -n "$PROJECT_NAME" ] || PROJECT_NAME=${PROJECT_DIR##*/}
fi
if [ -z "$PROJECT_ORG" ]; then
  PROJECT_ORG=${REMOTE_URL%/*}
  PROJECT_ORG=${PROJECT_ORG##*/}
  if [ -z "$PROJECT_ORG" ]; then
    PROJECT_ORG=${PROJECT_DIR%/*}
    PROJECT_ORG=${PROJECT_ORG##*/}
  fi
fi
[ -n "$INTERNAL_NAME" ] || INTERNAL_NAME=$PROJECT_NAME
CASMAN_GO_IMAGE=${CASMAN_GO_IMAGE:-casjaysdev/go:latest}
CASMAN_CHROME_IMAGE=${CASMAN_CHROME_IMAGE:-docker.io/chromedp/headless-shell:latest}
TEST_FILTER=${CASMAN_E2E_TEST_FILTER:-.}
RANDOM_SUFFIX=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
APP_SUFFIX=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
BROWSER_SUFFIX=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
BUILD_SUFFIX=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
PROJECT_TMP_DIR=${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME
RUNS_DIR=$PROJECT_TMP_DIR/runs
GO_CACHE=${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}
GO_BUILD=${GO_BUILD:-$PROJECT_TMP_DIR/go/build}
umask 077
mkdir -p "$RUNS_DIR" "$GO_CACHE" "$GO_BUILD"
chmod 0700 "$PROJECT_TMP_DIR" "$PROJECT_TMP_DIR/go" "$RUNS_DIR" "$GO_CACHE" "$GO_BUILD"
TEMP_DIR=$(mktemp -d "$RUNS_DIR/${PROJECT_NAME}-e2e-XXXXXX")
chmod 0700 "$TEMP_DIR"
NETWORK=$PROJECT_NAME-$RANDOM_SUFFIX
NETWORK_SUBNET=${CASMAN_E2E_NETWORK_SUBNET:-10.250.0.0/24}
APP_CONTAINER=$PROJECT_NAME-$APP_SUFFIX
BROWSER_CONTAINER=$PROJECT_NAME-$BROWSER_SUFFIX
BUILD_CONTAINER=$PROJECT_NAME-$BUILD_SUFFIX
E2E_PORT=64000
E2E_HOST=$PROJECT_NAME.localhost
CONTAINER_TEMP_DIR=/tmp/$PROJECT_ORG/$INTERNAL_NAME-e2e-$RANDOM_SUFFIX
APP_BINARY=$CONTAINER_TEMP_DIR/$PROJECT_NAME
FIXTURE_DB=$TEMP_DIR/artifacts/data/db/server.db
CONTAINER_FIXTURE_DB=$CONTAINER_TEMP_DIR/artifacts/data/db/server.db
OVERLAY_FILE=$TEMP_DIR/overlay.json
CONTAINER_OVERLAY_FILE=$CONTAINER_TEMP_DIR/overlay.json

__cleanup() {
  local status=$?
  docker rm -v --force "$BUILD_CONTAINER" "$APP_CONTAINER" "$BROWSER_CONTAINER" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if [ "$status" -eq 0 ]; then
    python3 -c 'import shutil,sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "$TEMP_DIR"
  else
    printf 'E2E artifacts retained at %s\n' "$TEMP_DIR" >&2
  fi
  return "$status"
}
trap __cleanup EXIT INT TERM

if ! command -v docker >/dev/null 2>&1; then
  printf '%s\n' "ERROR: docker is required for browser E2E tests" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  printf '%s\n' "ERROR: python3 is required to clean the E2E temp directory" >&2
  exit 1
fi
mkdir -p "$TEMP_DIR/artifacts"
FIXTURE_DB_DIR=${FIXTURE_DB%/*}
[ "$FIXTURE_DB_DIR" != "$FIXTURE_DB" ] || FIXTURE_DB_DIR=.
mkdir -p "$FIXTURE_DB_DIR"
chmod 0711 "$TEMP_DIR" "$TEMP_DIR/artifacts"
python3 -c 'import json,sys; json.dump({"Replace":{sys.argv[1]:sys.argv[2]}}, open(sys.argv[3], "w"))' \
  /app/src/server/data/manpages.db "$CONTAINER_FIXTURE_DB" "$OVERLAY_FILE"

docker pull "$CASMAN_GO_IMAGE"
docker pull "$CASMAN_CHROME_IMAGE"

docker network create --subnet "$NETWORK_SUBNET" "$NETWORK" >/dev/null
docker run --detach --rm \
  --name "$BROWSER_CONTAINER" \
  --memory=2g --cpus=2 --cpu-shares=256 \
  --network "$NETWORK" \
  --shm-size 2g \
  "$CASMAN_CHROME_IMAGE" \
  --disable-gpu \
  --enable-unsafe-swiftshader \
  --headless

BROWSER_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$BROWSER_CONTAINER")

# The single-quoted script is passed literally to the container shell.
# shellcheck disable=SC2016
APP_BUILD_COMMAND=(docker run --rm
  --name "$BUILD_CONTAINER"
  --memory=8g --cpus=2 --cpu-shares=256
  --network "container:$BROWSER_CONTAINER"
  -v "$PROJECT_DIR:/app:ro"
  -v "$TEMP_DIR:$CONTAINER_TEMP_DIR"
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod"
  -v "$GO_BUILD:/usr/local/share/go/cache"
  -w /app
  -e CGO_ENABLED=0
  -e GOFLAGS=-buildvcs=false
  "$CASMAN_GO_IMAGE"
  sh -c '
    set -e
    fixture_parent=${2%/*}
    [ "$fixture_parent" != "$2" ] || fixture_parent=.
    mkdir -p "$1" "$1/tmp" "$fixture_parent"
    chmod 0711 "$1" "$1/artifacts"
    chmod 1777 "$1/tmp"
    TMPDIR="$1/tmp"
    export TMPDIR
    go run -p=2 ./tests/e2e/fixture "$2"
    go build -p=2 -overlay="$3" -trimpath -buildvcs=false -o "$4" ./src
  '
  sh "$CONTAINER_TEMP_DIR" "$CONTAINER_FIXTURE_DB" "$CONTAINER_OVERLAY_FILE" "$APP_BINARY")

"${APP_BUILD_COMMAND[@]}"

APP_TEST_COMMAND=(docker run --rm
  --name "$APP_CONTAINER"
  --memory=4g --cpus=2 --cpu-shares=256
  --memory=4g --cpus=2 --cpu-shares=256
  --network "container:$BROWSER_CONTAINER"
  -v "$PROJECT_DIR:/app:ro"
  -v "$TEMP_DIR:$CONTAINER_TEMP_DIR"
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod"
  -v "$GO_BUILD:/usr/local/share/go/cache"
  -w /app
  -e CGO_ENABLED=0
  -e GOFLAGS=-buildvcs=false
  -e CASMAN_E2E_ARTIFACT_DIR="$CONTAINER_TEMP_DIR/artifacts"
  -e CASMAN_E2E_BROWSER_WS="ws://$BROWSER_IP:9222/"
  -e CASMAN_E2E_BROWSER_HOST="$E2E_HOST"
  -e DOMAIN="$E2E_HOST"
  -e CASMAN_E2E_PORT="$E2E_PORT"
  -e CASMAN_E2E_BINARY="$APP_BINARY"
  -e CASMAN_E2E_APP_HOST=127.0.0.1
  -e CASMAN_E2E_MATRIX_ROUTE="${CASMAN_E2E_MATRIX_ROUTE:-}"
  "$CASMAN_GO_IMAGE"
  go test -p=2 -tags=e2e -count=1 -timeout=120m -v -run "$TEST_FILTER" ./tests/e2e/...)

if [ -n "${CASMAN_E2E_TEST_GATE:-}" ]; then
  "$CASMAN_E2E_TEST_GATE" test -- "${APP_TEST_COMMAND[@]}"
else
  "${APP_TEST_COMMAND[@]}"
fi
printf 'E2E browser tests passed (%s)\n' "$VERSION"
