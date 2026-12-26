#!/usr/bin/env bash
set -euo pipefail

ACTION=${1:?action is required}
STATE_DIR=${2:?state directory is required}
STATE_FILE=$STATE_DIR/remote-sql.env

__cleanup() {
  local network=${SQL_TEST_NETWORK:-}
  local container created
  for container in "${SQL_TEST_SQLD_CONTAINER:-}:${SQL_TEST_SQLD_CREATED:-0}" "${SQL_TEST_MSSQL_CONTAINER:-}:${SQL_TEST_MSSQL_CREATED:-0}" "${SQL_TEST_MYSQL_CONTAINER:-}:${SQL_TEST_MYSQL_CREATED:-0}" "${SQL_TEST_POSTGRES_CONTAINER:-}:${SQL_TEST_POSTGRES_CREATED:-0}"; do
    IFS=: read -r container created <<<"$container"
    if [ -n "$container" ] && [ "$created" -eq 1 ] && docker inspect "$container" >/dev/null 2>&1; then
      docker rm -v --force "$container" >/dev/null
    fi
  done
  if [ "${SQL_TEST_NETWORK_CREATED:-0}" -eq 1 ] && [ -n "$network" ] && docker network inspect "$network" >/dev/null 2>&1; then
    docker network rm "$network" >/dev/null
  fi
}

case "$ACTION" in
  start)
    mkdir -p "$STATE_DIR"
    chmod 0700 "$STATE_DIR"
    PROJECT_DIR=$(git rev-parse --show-toplevel)
    PROJECT_NAME=$(awk '$1 == "project_name:" {print $2; exit}' "$PROJECT_DIR/IDEA.md")
    if [ -z "$PROJECT_NAME" ]; then
      REMOTE_URL=$(git -C "$PROJECT_DIR" remote get-url origin)
      PROJECT_NAME=${REMOTE_URL##*/}
      PROJECT_NAME=${PROJECT_NAME%.git}
    fi
    printf -v suffix '%04x%04x' "$RANDOM" "$RANDOM"
    SQL_TEST_NETWORK=$PROJECT_NAME-$suffix
    SQL_TEST_POSTGRES_CONTAINER=$PROJECT_NAME-$(printf '%04x%04x' "$RANDOM" "$RANDOM")
    SQL_TEST_MYSQL_CONTAINER=$PROJECT_NAME-$(printf '%04x%04x' "$RANDOM" "$RANDOM")
    SQL_TEST_MSSQL_CONTAINER=$PROJECT_NAME-$(printf '%04x%04x' "$RANDOM" "$RANDOM")
    SQL_TEST_SQLD_CONTAINER=$PROJECT_NAME-$(printf '%04x%04x' "$RANDOM" "$RANDOM")
    SQL_TEST_NETWORK_CREATED=0
    SQL_TEST_POSTGRES_CREATED=0
    SQL_TEST_MYSQL_CREATED=0
    SQL_TEST_MSSQL_CREATED=0
    SQL_TEST_SQLD_CREATED=0
    trap __cleanup EXIT INT TERM
    network_subnet_start=$((RANDOM % 256))
    for attempt in {0..63}; do
      network_octet=$(((network_subnet_start + attempt) % 256))
      if docker network create --subnet "10.253.$network_octet.0/24" "$SQL_TEST_NETWORK" >/dev/null 2>&1; then
        SQL_TEST_NETWORK_CREATED=1
        break
      fi
    done
    if [ "$SQL_TEST_NETWORK_CREATED" -ne 1 ]; then
      printf '%s\n' 'ERROR: could not allocate a private subnet for the remote SQL test network' >&2
      exit 69
    fi
    timeout -k 30 180 docker run --detach --name "$SQL_TEST_POSTGRES_CONTAINER" --memory=2g --cpus=2 --cpu-shares=256 --network "$SQL_TEST_NETWORK" \
      --network-alias casman-postgres \
      -e POSTGRES_DB=casman -e POSTGRES_USER=casman -e POSTGRES_PASSWORD=CasmanTest2026! \
      postgres:16-alpine >/dev/null
    SQL_TEST_POSTGRES_CREATED=1
    timeout -k 30 180 docker run --detach --name "$SQL_TEST_MYSQL_CONTAINER" --memory=2g --cpus=2 --cpu-shares=256 --network "$SQL_TEST_NETWORK" \
      --network-alias casman-mysql \
      -e MARIADB_DATABASE=casman -e MARIADB_USER=casman -e MARIADB_PASSWORD=CasmanTest2026! \
      -e MARIADB_ROOT_PASSWORD=CasmanRoot2026! mariadb:11.4 >/dev/null
    SQL_TEST_MYSQL_CREATED=1
    timeout -k 30 180 docker run --detach --platform linux/amd64 --name "$SQL_TEST_MSSQL_CONTAINER" --memory=4g --cpus=2 --cpu-shares=256 --network "$SQL_TEST_NETWORK" \
      --network-alias casman-mssql \
      -e ACCEPT_EULA=Y -e MSSQL_PID=Developer -e MSSQL_SA_PASSWORD=CasmanTest2026! \
      mcr.microsoft.com/mssql/server:2022-latest >/dev/null
    SQL_TEST_MSSQL_CREATED=1
    timeout -k 30 180 docker run --detach --name "$SQL_TEST_SQLD_CONTAINER" --memory=1g --cpus=1 --cpu-shares=256 --network "$SQL_TEST_NETWORK" \
      --network-alias casman-sqld \
      -e SQLD_HTTP_LISTEN_ADDR=0.0.0.0:8080 \
      -e SQLD_DB_PATH=/tmp/casman-integration.sqld \
      ghcr.io/tursodatabase/libsql-server@sha256:dedf5273da945d90f3b85fe367ed8f821349117ac2c488bf43c4a6bf9f2123e0 >/dev/null
    SQL_TEST_SQLD_CREATED=1
    # The inner script intentionally expands positional parameters in its own shell.
    # shellcheck disable=SC2016
    timeout -k 15 120 bash -c '
      container=$1
      password=$2
      until docker exec "$container" /opt/mssql-tools18/bin/sqlcmd -b -S localhost -U sa -P "$password" -C -Q "SELECT 1" >/dev/null 2>&1; do
        sleep 2
      done
    ' _ "$SQL_TEST_MSSQL_CONTAINER" 'CasmanTest2026!'
    docker exec "$SQL_TEST_MSSQL_CONTAINER" /opt/mssql-tools18/bin/sqlcmd -b -S localhost -U sa -P 'CasmanTest2026!' -C -Q "CREATE LOGIN [casman_non_dbo] WITH PASSWORD=N'CasmanWorker2026!'" >/dev/null
    docker exec "$SQL_TEST_MSSQL_CONTAINER" /opt/mssql-tools18/bin/sqlcmd -b -S localhost -U sa -P 'CasmanTest2026!' -C -Q "CREATE SCHEMA [casman] AUTHORIZATION [dbo]" >/dev/null
    docker exec "$SQL_TEST_MSSQL_CONTAINER" /opt/mssql-tools18/bin/sqlcmd -b -S localhost -U sa -P 'CasmanTest2026!' -C -Q "CREATE USER [casman_non_dbo] FOR LOGIN [casman_non_dbo] WITH DEFAULT_SCHEMA=[casman]; ALTER ROLE [db_owner] ADD MEMBER [casman_non_dbo]" >/dev/null
    docker exec "$SQL_TEST_MSSQL_CONTAINER" /opt/mssql-tools18/bin/sqlcmd -b -S localhost -U sa -P 'CasmanTest2026!' -C -Q "CREATE DATABASE [casman_security_reports]" >/dev/null
    docker exec "$SQL_TEST_MSSQL_CONTAINER" /opt/mssql-tools18/bin/sqlcmd -b -S localhost -d casman_security_reports -U sa -P 'CasmanTest2026!' -C -Q "CREATE SCHEMA [casman] AUTHORIZATION [dbo]" >/dev/null
    docker exec "$SQL_TEST_MSSQL_CONTAINER" /opt/mssql-tools18/bin/sqlcmd -b -S localhost -d casman_security_reports -U sa -P 'CasmanTest2026!' -C -Q "CREATE USER [casman_non_dbo] FOR LOGIN [casman_non_dbo] WITH DEFAULT_SCHEMA=[casman]; ALTER ROLE [db_owner] ADD MEMBER [casman_non_dbo]" >/dev/null
    SQL_TEST_POSTGRES_IP=$(docker inspect --format='{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$SQL_TEST_POSTGRES_CONTAINER")
    SQL_TEST_MYSQL_IP=$(docker inspect --format='{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$SQL_TEST_MYSQL_CONTAINER")
    SQL_TEST_MSSQL_IP=$(docker inspect --format='{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$SQL_TEST_MSSQL_CONTAINER")
    SQL_TEST_SQLD_IP=$(docker inspect --format='{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$SQL_TEST_SQLD_CONTAINER")
    {
      printf "SQL_TEST_NETWORK='%s'\n" "$SQL_TEST_NETWORK"
      printf "CASMAN_TEST_POSTGRES_URL='postgres://casman:CasmanTest2026%%21@%s:5432/casman?sslmode=disable'\n" "$SQL_TEST_POSTGRES_IP"
      printf "CASMAN_TEST_MYSQL_URL='mysql://casman:CasmanTest2026%%21@%s:3306/casman?parseTime=true'\n" "$SQL_TEST_MYSQL_IP"
      printf "CASMAN_TEST_MSSQL_URL='sqlserver://casman_non_dbo:CasmanWorker2026%%21@%s:1433?database=master&encrypt=disable'\n" "$SQL_TEST_MSSQL_IP"
      printf "CASMAN_TEST_MSSQL_SECURITY_REPORT_URL='sqlserver://casman_non_dbo:CasmanWorker2026%%21@%s:1433?database=casman_security_reports&encrypt=disable'\n" "$SQL_TEST_MSSQL_IP"
      printf "CASMAN_TEST_LIBSQL_URL='http://%s:8080'\n" "$SQL_TEST_SQLD_IP"
      printf "SQL_TEST_POSTGRES_CONTAINER='%s'\n" "$SQL_TEST_POSTGRES_CONTAINER"
      printf "SQL_TEST_MYSQL_CONTAINER='%s'\n" "$SQL_TEST_MYSQL_CONTAINER"
      printf "SQL_TEST_MSSQL_CONTAINER='%s'\n" "$SQL_TEST_MSSQL_CONTAINER"
      printf "SQL_TEST_SQLD_CONTAINER='%s'\n" "$SQL_TEST_SQLD_CONTAINER"
      printf 'SQL_TEST_NETWORK_CREATED=1\n'
      printf 'SQL_TEST_POSTGRES_CREATED=1\n'
      printf 'SQL_TEST_MYSQL_CREATED=1\n'
      printf 'SQL_TEST_MSSQL_CREATED=1\n'
      printf 'SQL_TEST_SQLD_CREATED=1\n'
    } >"$STATE_FILE"
    chmod 0600 "$STATE_FILE"
    trap - EXIT INT TERM
    ;;
  cleanup)
    if [ -f "$STATE_FILE" ]; then
      # shellcheck disable=SC1090
      source "$STATE_FILE"
      __cleanup
      rm -- "$STATE_FILE"
    fi
    ;;
  *)
    printf 'ERROR: unknown action: %s\n' "$ACTION" >&2
    exit 64
    ;;
esac
