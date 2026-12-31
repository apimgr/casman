#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
PROJECT_NAME=$(awk '$1 == "project_name:" {print $2; exit}' "$PROJECT_DIR/IDEA.md")
PROJECT_ORG=$(awk '$1 == "project_org:" {print $2; exit}' "$PROJECT_DIR/IDEA.md")
INTERNAL_NAME=$(awk '$1 == "internal_name:" {print $2; exit}' "$PROJECT_DIR/IDEA.md")
if [ -z "$PROJECT_NAME" ] || [ -z "$PROJECT_ORG" ] || [ -z "$INTERNAL_NAME" ]; then
  printf '%s\n' 'ERROR: project variables are missing from IDEA.md' >&2
  exit 78
fi

PROJECT_TMP_DIR=${PROJECT_TMP_DIR:-${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME}
RUNS_DIR=$PROJECT_TMP_DIR/runs
mkdir -p "$RUNS_DIR" "$PROJECT_TMP_DIR/go/mod" "$PROJECT_TMP_DIR/go/build"
chmod 0700 "$PROJECT_TMP_DIR" "$RUNS_DIR"
RUN_DIR=$(mktemp -d "$RUNS_DIR/${PROJECT_NAME}-database-compatibility-XXXXXX")
chmod 0700 "$RUN_DIR"
mkdir -p "$RUN_DIR/go-tmp"

printf -v RUN_SUFFIX '%04x%04x' "$RANDOM" "$RANDOM"
NETWORK_NAME=$PROJECT_NAME-dbcompat-$RUN_SUFFIX
CONTAINERS=()
NETWORK_CREATED=0

cleanup() {
  local status=$? cleanup_status=0 container
  trap - EXIT INT TERM
  for container in "${CONTAINERS[@]}"; do
    if docker inspect "$container" >/dev/null 2>&1; then
      docker rm --force --volumes "$container" >/dev/null || cleanup_status=1
    fi
  done
  if [ "$NETWORK_CREATED" -eq 1 ] && docker network inspect "$NETWORK_NAME" >/dev/null 2>&1; then
    docker network rm "$NETWORK_NAME" >/dev/null || cleanup_status=1
  fi
  if [ "$status" -eq 0 ] && [ "$cleanup_status" -ne 0 ]; then
    status=1
  fi
  if [ "$status" -eq 0 ]; then
    rm -r -- "$RUN_DIR" || status=$?
  fi
  exit "$status"
}
trap cleanup EXIT INT TERM

docker network create "$NETWORK_NAME" >/dev/null
NETWORK_CREATED=1

start_database() {
  local name=$1 alias=$2 image=$3
  shift 3
  docker run --detach --name "$name" --network "$NETWORK_NAME" --network-alias "$alias" \
    --memory=2g --cpus=2 --cpu-shares=256 "$@" "$image" >/dev/null
  CONTAINERS+=("$name")
}

start_database "$PROJECT_NAME-dbcompat-pg-$RUN_SUFFIX" pg postgres:16-alpine \
  -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=casman
start_database "$PROJECT_NAME-dbcompat-mysql-$RUN_SUFFIX" mysql mysql:8 \
  -e MYSQL_ALLOW_EMPTY_PASSWORD=yes -e MYSQL_DATABASE=casman
start_database "$PROJECT_NAME-dbcompat-mariadb-$RUN_SUFFIX" mariadb mariadb:11.4 \
  -e MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1 -e MARIADB_DATABASE=casman
start_database "$PROJECT_NAME-dbcompat-libsql-$RUN_SUFFIX" libsql \
  ghcr.io/tursodatabase/libsql-server@sha256:dedf5273da945d90f3b85fe367ed8f821349117ac2c488bf43c4a6bf9f2123e0 \
  -e SQLD_HTTP_LISTEN_ADDR=0.0.0.0:8080 -e SQLD_DB_PATH=/tmp/casman-compatibility.sqld

MSSQL_PASSWORD="Aa1!$(openssl rand -hex 20)"
MSSQL_NAME=$PROJECT_NAME-dbcompat-mssql-$RUN_SUFFIX
docker run --detach --platform linux/amd64 --name "$MSSQL_NAME" --network "$NETWORK_NAME" --network-alias mssql \
  --memory=4g --cpus=2 --cpu-shares=256 \
  -e ACCEPT_EULA=Y -e MSSQL_PID=Developer -e MSSQL_SA_PASSWORD="$MSSQL_PASSWORD" \
  mcr.microsoft.com/mssql/server:2022-latest >/dev/null
CONTAINERS+=("$MSSQL_NAME")

HOST_UID=$(id -u)
HOST_GID=$(id -g)
docker run --rm --network "$NETWORK_NAME" --user "$HOST_UID:$HOST_GID" \
  --memory=8g --cpus=2 --cpu-shares=256 \
  -v "$PROJECT_DIR:/app:ro" -v "$RUN_DIR:$RUN_DIR" \
  -v "$PROJECT_TMP_DIR/go/mod:$PROJECT_TMP_DIR/go/mod" \
  -v "$PROJECT_TMP_DIR/go/build:$PROJECT_TMP_DIR/go/build" \
  -w /app -e HOME="$RUN_DIR" -e PROJECT_TMP_DIR="$PROJECT_TMP_DIR" \
  -e GOTMPDIR="$RUN_DIR/go-tmp" -e GOMODCACHE="$PROJECT_TMP_DIR/go/mod" \
  -e GOCACHE="$PROJECT_TMP_DIR/go/build" -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
  -e CASMAN_COMPAT_POSTGRES_URL='postgres://postgres@pg:5432/casman?sslmode=disable' \
  -e CASMAN_COMPAT_MYSQL_URL='mysql://root@mysql:3306/casman?parseTime=true' \
  -e CASMAN_COMPAT_MARIADB_URL='mysql://root@mariadb:3306/casman?parseTime=true' \
  -e CASMAN_COMPAT_LIBSQL_URL='http://libsql:8080' \
  -e CASMAN_COMPAT_MSSQL_URL="sqlserver://sa:$MSSQL_PASSWORD@mssql:1433?database=master&encrypt=disable" \
  casjaysdev/go:latest go test ./src/server/store -run '^TestDatabaseCompatibility$' -count=1 -timeout=20m
