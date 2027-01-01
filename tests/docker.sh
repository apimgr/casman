#!/usr/bin/env bash
# @@License : WTFPL
set -eo pipefail

PROJECT_DIR=$(git rev-parse --show-toplevel)
REMOTE_URL=$(git -C "$PROJECT_DIR" remote get-url origin)
PROJECT_NAME=$(awk '$1 == "project_name:" {print $2; exit}' "$PROJECT_DIR/IDEA.md")
PROJECT_ORG=$(awk '$1 == "project_org:" {print $2; exit}' "$PROJECT_DIR/IDEA.md")
if [ -z "$PROJECT_NAME" ]; then
  PROJECT_NAME=${REMOTE_URL##*/}
  PROJECT_NAME=${PROJECT_NAME%.git}
fi
if [ -z "$PROJECT_ORG" ]; then
  PROJECT_ORG=${REMOTE_URL%/*}
  PROJECT_ORG=${PROJECT_ORG##*/}
fi
INTERNAL_NAME=$(awk '$1 == "internal_name:" {print $2; exit}' "$PROJECT_DIR/IDEA.md")
TMP_ROOT=${TMPDIR:-$HOME/.local/tmp}
PROJECT_TMP_DIR=${PROJECT_TMP_DIR:-$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}
TEST_ROOT_BASE=$PROJECT_TMP_DIR/runs
mkdir -p "$TEST_ROOT_BASE"
TEST_ROOT=$(mktemp -d "$TEST_ROOT_BASE/$INTERNAL_NAME-XXXXXX")
chmod 0700 "$TEST_ROOT"
BIN_DIR=${BINDIR:-$TEST_ROOT/binaries}
case "$BIN_DIR" in
  "$TEST_ROOT"/*) ;;
  *)
    printf 'ERROR: BINDIR must be inside the project-scoped test directory: %s\n' "$TEST_ROOT" >&2
    exit 64
    ;;
esac
TEST_GO_CACHE=${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}
TEST_GO_BUILD=${GO_BUILD:-$PROJECT_TMP_DIR/go/build}
TEST_CONTAINER=""
TEST_SQLD_CONTAINER=""
TEST_REMOTE_CONTAINER=""
TEST_NETWORK=""
TEST_SUBNET=${CASMAN_DOCKER_TEST_SUBNET:-}

__cleanup() {
  local status=$?
  if [ -n "${TEST_CONTAINER:-}" ]; then
    docker rm -v --force "$TEST_CONTAINER" >/dev/null 2>&1 || true
  fi
  if [ -n "${TEST_REMOTE_CONTAINER:-}" ]; then
    docker rm -v --force "$TEST_REMOTE_CONTAINER" >/dev/null 2>&1 || true
  fi
  if [ -n "${TEST_SQLD_CONTAINER:-}" ]; then
    docker rm -v --force "$TEST_SQLD_CONTAINER" >/dev/null 2>&1 || true
  fi
  if [ -n "${TEST_NETWORK:-}" ]; then
    docker network rm "$TEST_NETWORK" >/dev/null 2>&1 || true
  fi
  rm -rf -- "$TEST_ROOT"
  return "$status"
}
trap __cleanup EXIT INT TERM

if ! command -v docker >/dev/null 2>&1; then
  printf '%s\n' "ERROR: Docker is required for the basic test tier" >&2
  exit 69
fi
if ! grep -aq -- '^SQLite format 3' "$PROJECT_DIR/src/server/data/manpages.db"; then
  printf '%s\n' "ERROR: embedded catalog is not a SQLite database; restore the database asset before testing" >&2
  exit 66
fi

echo "Building server and client binaries in Docker..."
BUILD_TMP="$TEST_ROOT/build-tmp"
mkdir -p "$BIN_DIR" "$TEST_GO_CACHE" "$TEST_GO_BUILD" "$BUILD_TMP"
chmod 0700 "$BUILD_TMP"
printf -v BUILD_SUFFIX '%04x%04x' "$RANDOM" "$RANDOM"
docker run --rm --no-healthcheck --name "$PROJECT_NAME-$BUILD_SUFFIX" \
  -v "$PROJECT_DIR:/app" \
  -v "$BIN_DIR:/binaries" \
  -v "$TEST_GO_CACHE:/usr/local/share/go/pkg/mod" \
  -v "$TEST_GO_BUILD:/usr/local/share/go/cache" \
  -v "$BUILD_TMP:/tmp" \
  -w /app \
  -e TMPDIR=/tmp \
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

printf -v RANDOM_SUFFIX '%04x%04x' "$RANDOM" "$RANDOM"
TEST_CONTAINER=$PROJECT_NAME-$RANDOM_SUFFIX
TEST_NETWORK=$PROJECT_NAME-$RANDOM_SUFFIX
if [ -n "$TEST_SUBNET" ]; then
  if ! docker network create --subnet "$TEST_SUBNET" "$TEST_NETWORK" >/dev/null; then
    printf 'ERROR: could not create the configured test network subnet %s\n' "$TEST_SUBNET" >&2
    exit 69
  fi
else
  for attempt in {1..64}; do
    candidate_subnet="10.252.$(((RANDOM + attempt) % 256)).0/24"
    if docker network create --subnet "$candidate_subnet" "$TEST_NETWORK" >/dev/null 2>&1; then
      TEST_SUBNET=$candidate_subnet
      break
    fi
  done
  if [ -z "$TEST_SUBNET" ]; then
    printf '%s\n' "ERROR: could not find a free subnet for the Docker test network" >&2
    exit 69
  fi
fi
BIN_PATH=$BIN_DIR

printf -v SQLD_SUFFIX '%04x%04x' "$RANDOM" "$RANDOM"
TEST_SQLD_CONTAINER=$PROJECT_NAME-$SQLD_SUFFIX
docker run --detach --name "$TEST_SQLD_CONTAINER" --network "$TEST_NETWORK" \
  --memory=1g --cpus=1 --cpu-shares=256 \
  --network-alias "$PROJECT_NAME-sqld" \
  -e SQLD_HTTP_LISTEN_ADDR=0.0.0.0:8080 \
  -e SQLD_DB_PATH=/tmp/casman-integration.sqld \
  ghcr.io/tursodatabase/libsql-server@sha256:dedf5273da945d90f3b85fe367ed8f821349117ac2c488bf43c4a6bf9f2123e0 >/dev/null

echo "Running binary, API, browser and CLI checks in Alpine..."
docker run --rm --interactive --name "$TEST_CONTAINER" --network "$TEST_NETWORK" \
  --memory=4g --cpus=2 --cpu-shares=256 \
  -v "$BIN_PATH:/binaries:ro" \
  -v "$TEST_ROOT:/test" \
  -v "$PROJECT_DIR/tests/operator_routes.sh:/test/operator_routes.sh:ro" \
  -e PROJECT_NAME="$PROJECT_NAME" \
  -e SERVICE_ACCOUNT="${INTERNAL_NAME,,}" \
  alpine:latest sh -c 'apk add --no-cache curl bash file jq tor i2pd iproute2 tzdata ca-certificates >/dev/null && exec bash -s' <<'CONTAINER_SCRIPT'
        set -e
        . /test/operator_routes.sh
        FAILURES=0
        __fail() {
            printf "FAIL: %s\n" "$1" >&2
            FAILURES=$((FAILURES + 1))
        }
        __check() {
            local label=$1
            shift
            if "$@" >/dev/null 2>&1; then
                printf 'PASS: %s\n' "$label"
            else
                __fail "$label"
            fi
        }
        __check_output() {
            local label=$1 expected=$2 output
            shift 2
            output=$("$@" 2>&1) || {
                __fail "$label"
                printf 'Command output for %s:\n%s\n' "$label" "$output" >&2
                return 0
            }
            case "$output" in
                *"$expected"*) printf "PASS: %s\n" "$label" ;;
                *)
                    __fail "$label"
                    printf 'Expected output to contain: %s\n' "$expected" >&2
                    printf 'Actual output:\n%s\n' "$output" >&2
                    ;;
            esac
        }
        __check_failure() {
            local label=$1 expected=$2 output
            shift 2
            output=$("$@" 2>&1) && { __fail "$label unexpectedly succeeded"; return 0; }
            case "$output" in
                *"$expected"*) printf "PASS: %s\n" "$label" ;;
                *) __fail "$label did not report the expected failure" ;;
            esac
        }
        __check_health() {
            local label=$1 output
            shift
            output=$("$@" 2>&1) || { __fail "$label"; return 0; }
            if ! printf '%s\n' "$output" | jq -e '(.status == "healthy" or .status == "degraded") and .checks.database == "ok"' >/dev/null; then
                printf 'Invalid health response for %s: %s\n' "$label" "$output" >&2
                __fail "$label"
                return 0
            fi
            printf "PASS: %s\n" "$label"
        }
        __check_sitemap() {
            local sitemap
            sitemap=$(curl -q -LSsf "$BASE/sitemap.xml") || { __fail "sitemap"; return 0; }
            case "$sitemap" in
                *"<urlset"*|*"<sitemapindex"*) printf "PASS: sitemap\n" ;;
                *) __fail "sitemap" ;;
            esac
        }
        __i2pd_service_ports_closed() {
            local port hex
            for port in 7070 4444 4447 7654; do
                hex=$(printf '%04X' "$port")
                if awk -v port="$hex" '
                    FNR > 1 && toupper(substr($2, length($2) - 3, 4)) == port {
                        if (FILENAME ~ /tcp/ && $4 == "0A") found = 1
                        if (FILENAME ~ /udp/) found = 1
                    }
                    END { exit found ? 0 : 1 }
                ' /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; then
                    return 1
                fi
            done
        }

        SERVER="/binaries/$PROJECT_NAME"
        CLIENT="/binaries/$PROJECT_NAME-cli"
        if [ ! -x "$SERVER" ]; then
            ls -lah /binaries >&2
            printf 'ERROR: server binary is missing or not executable: %s\n' "$SERVER" >&2
            exit 1
        fi
        if [ ! -x "$CLIENT" ]; then
            ls -lah /binaries >&2
            printf 'ERROR: CLI binary is missing or not executable: %s\n' "$CLIENT" >&2
            exit 1
        fi
        file "$SERVER" "$CLIENT"
        "$SERVER" --version >/dev/null || __fail "server version"
        "$SERVER" --help >/dev/null || __fail "server help"
        file "$SERVER" >/dev/null || __fail "server binary metadata"
        if [ -x "$CLIENT" ]; then
            "$CLIENT" --version >/dev/null || __fail "client version"
            "$CLIENT" --help >/dev/null || __fail "client help"
        else
            __fail "client binary missing"
        fi

        cp "$SERVER" /test/renamed-server
        chmod 0700 /test/renamed-server
        __check_output "renamed server help" renamed-server /test/renamed-server --help
        if [ -x "$CLIENT" ]; then
            cp "$CLIENT" /test/renamed-cli
            chmod 0700 /test/renamed-cli
            __check_output "renamed client help" renamed-cli /test/renamed-cli --help
        fi

        mkdir -p /test/config /test/data /test/cache /test/log
        mkdir -p /test/config/server.d
        printf 'tor:\n  publish_address: true\ni2p:\n  publish_address: true\n' > /test/config/server.d/40-overlay-test.yml
        cat > /test/config/server.d/50-test-rate-limits.yml <<'RATE_LIMITS'
limit:
  read:
    requests: 1000
    window: 60
  write:
    requests: 1000
    window: 60
  health:
    requests: 5000
    window: 60
  strict:
    requests: 1000
    window: 900
  auth_failures:
    requests: 1000
    window: 900
  global_burst: 5000
RATE_LIMITS
        chmod 0700 /test/config/server.d
        chmod 0600 /test/config/server.d/40-overlay-test.yml
        chmod 0600 /test/config/server.d/50-test-rate-limits.yml
        chmod 0711 /test
        SERVICE_ID=899
        while awk -F: -v id="$SERVICE_ID" '$3 == id { found = 1 } END { exit !found }' /etc/passwd \
            || awk -F: -v id="$SERVICE_ID" '$3 == id { found = 1 } END { exit !found }' /etc/group; do
            SERVICE_ID=$((SERVICE_ID - 1))
        done
        chown -R "$SERVICE_ID:$SERVICE_ID" /test/config /test/data /test/cache /test/log
        "$SERVER" --config /test/config --data /test/data --cache /test/cache \
            --log /test/log --address 127.0.0.1 --port 64580 --mode development --debug \
            >/test/server.log 2>&1 &
        SERVER_PID=$!
        __stop_server() {
            kill "$SERVER_PID" 2>/dev/null || true
            wait "$SERVER_PID" 2>/dev/null || true
        }
        trap __stop_server EXIT INT TERM
        BASE=http://127.0.0.1:64580
        READY=0
        for _ in $(seq 1 60); do
            if curl -q -LSsf --max-time 2 -H "Accept: application/json" "$BASE/server/healthz" >/dev/null 2>&1; then
                READY=1
                break
            fi
            sleep 1
        done
        if [ "$READY" -ne 1 ]; then
            __fail "server startup"
            grep -Ei "ERROR|FATAL|WARN|database|catalog" /test/server.log | tail -n 40 | \
                sed -E "s/(adm|own)_[A-Za-z0-9_-]+/\\1_REDACTED/g" >&2 || true
        else
            SERVICE_UID=$(id -u "$SERVICE_ACCOUNT") || {
                __fail "service account exists after root startup"
                SERVICE_UID=-1
            }
            SERVICE_GID=$(id -g "$SERVICE_ACCOUNT") || {
                __fail "service group exists after root startup"
                SERVICE_GID=-1
            }
            RUNNING_UID=$(awk '/^Uid:/ {print $2}' "/proc/$SERVER_PID/status")
            if [ "$RUNNING_UID" != "$SERVICE_UID" ]; then
                __fail "root startup drops to the service account"
            else
                printf '%s\n' 'PASS: root startup drops to the service account'
            fi
            for directory in /test/config /test/data /test/cache /test/log /test/data/db /test/data/security /test/data/tor /test/data/tor/site "/data/backups/$PROJECT_NAME"; do
                if [ ! -d "$directory" ]; then
                    __fail "service runtime directory exists: $directory"
                    continue
                fi
                owner=$(stat -c '%u:%g' "$directory")
                if [ "$owner" != "$SERVICE_UID:$SERVICE_GID" ]; then
                    __fail "service owns runtime directory $directory"
                    continue
                fi
                if su -s /bin/sh "$SERVICE_ACCOUNT" -c "probe='$directory/.startup-write-probe-$$'; : > \"\$probe\" && rm -- \"\$probe\"" >/dev/null 2>&1; then
                    printf 'PASS: service user owns and can write %s\n' "$directory"
                else
                    __fail "service user owns and can write $directory"
                fi
            done
            __run_operator_route_tests "$BASE" /test/config/secrets.yml || __fail "operator route authentication matrix"
            __check_health "health endpoint" curl -q -LSsf -H "Accept: application/json" "$BASE/server/healthz"
            __check_output "API health text response" "checks.database: ok" curl -q -LSsf "$BASE/api/v1/server/healthz"
            __check_health "API health JSON response" curl -q -LSsf -H "Accept: application/json" "$BASE/api/v1/server/healthz"
            __check_output "homepage HTML" "<html" curl -q -LSsf -H "Accept: text/html" "$BASE/"
            __check_output "homepage text response" "Search manual pages" curl -q -LSsf -H "Accept: text/plain" "$BASE/"
            __check_output "man page HTML" "<html" curl -q -LSsf -H "Accept: text/html" "$BASE/man/intro"
            __check_output "man page text format" "intro" curl -q -LSsf "$BASE/man/intro.txt"
            __check_output "man page JSON format" "\"name\"" curl -q -LSsf "$BASE/man/intro.json"
            __check_output "search page" "SEARCH RESULTS" curl -q -LSsf "$BASE/search?q=intro"
            __check_output "browse page" "BROWSE MAN PAGES" curl -q -LSs -w '\nHTTP_STATUS:%{http_code}' "$BASE/browse"
            __check_output "API search" "results" curl -q -LSsf "$BASE/api/v1/search?q=intro"
            __check_output "API sections" "id:" curl -q -LSsf "$BASE/api/v1/sections"
            __check_output "API platforms" "id:" curl -q -LSsf "$BASE/api/v1/platforms"
            __check_output "API language list" "code:" curl -q -LSsf "$BASE/api/v1/languages"
            __check_output "API text suffix" "OK:" curl -q -LSsf -H "Accept: application/json" "$BASE/api/v1/sections.txt"
            __check_output "API text Accept" "OK:" curl -q -LSsf -A "Mozilla/5.0" -H "Accept: text/plain" "$BASE/api/v1/sections"
            __check_output "API explicit JSON" "\"id\"" curl -q -LSsf -H "Accept: application/json" "$BASE/api/v1/sections"
            __check_output "OpenAPI document" "openapi" curl -q -LSsf "$BASE/api/v1/server/swagger"
            __check_output "GraphQL API" '"title"' curl -q -LSsf -H "Accept: application/json" --get --data-urlencode "query={ homepage { title } }" "$BASE/api/v1/server/graphql"
            TOR_READY=0
            for _ in $(seq 1 240); do
                TOR_HEALTH=$(curl -q -LSsf --max-time 3 -H "Accept: application/json" "$BASE/api/v1/server/healthz" 2>/dev/null || true)
                if printf '%s' "$TOR_HEALTH" | jq -e '
                    .features.tor.enabled == true and
                    .features.tor.running == true and
                    .features.tor.status == "healthy" and
                    (.features.tor.hostname | test("^[a-z2-7]{56}[.]onion$"))
                ' >/dev/null 2>&1; then
                    TOR_READY=1
                    break
                fi
                sleep 1
            done
            if [ "$TOR_READY" -eq 1 ]; then
                printf 'PASS: Tor hidden-service health\n'
				TOR_BACKEND_PORT=$(awk '$1 == "HiddenServicePort" { if (match($3, /:[0-9]+$/)) print substr($3, RSTART + 1, RLENGTH - 1) }' /test/config/tor/torrc)
                if [ -z "$TOR_BACKEND_PORT" ] || [ "$TOR_BACKEND_PORT" = "64580" ]; then
                    __fail "Tor uses a dedicated backend port"
                elif ! ss -H -lnt "sport = :$TOR_BACKEND_PORT" | grep -Fq -- "127.0.0.1:$TOR_BACKEND_PORT"; then
                    __fail "Tor backend listener is bound on loopback"
                else
                    printf 'PASS: Tor dedicated PROXY backend listener\n'
                fi
            else
                __fail "Tor hidden-service bootstrap and health"
                printf '%s\n' "$TOR_HEALTH" >&2
                grep -Ei "ERROR|WARN|Tor|I2P|proxy|hidden service|eepsite" /test/server.log | tail -n 40 | sed -E "s/(adm|own)_[A-Za-z0-9_-]+/\\1_REDACTED/g" >&2
            fi
            I2P_READY=0
            for _ in $(seq 1 600); do
                I2P_HEALTH=$(curl -q -LSsf --max-time 3 -H "Accept: application/json" "$BASE/api/v1/server/healthz" 2>/dev/null || true)
                if printf '%s' "$I2P_HEALTH" | jq -e '
                    .features.i2p.enabled == true and
                    .features.i2p.running == true and
                    .features.i2p.status == "healthy" and
                    (.features.i2p.hostname | test("^[a-z2-7]{52}[.]b32[.]i2p$")) and
                    .checks.i2p == "ok"
                ' >/dev/null 2>&1; then
                    I2P_READY=1
                    break
                fi
                sleep 1
            done
            if [ "$I2P_READY" -eq 1 ]; then
                printf 'PASS: I2P eepsite health\n'
                if [ ! -s /test/data/i2p/site/site-keys.dat ]; then
                    __fail "I2P destination key persistence"
                else
                    printf 'PASS: I2P destination key persistence\n'
                fi
                __check "I2P destination has no trailing newline" test "$(wc -l < /test/data/i2p/site/site-keys.dat)" -eq 0
                __check "I2P destination key is mode 600" test "$(stat -c %a /test/data/i2p/site/site-keys.dat)" = 600
                __check "I2P hostname is mode 644" test "$(stat -c %a /test/data/i2p/site/hostname)" = 644
            else
                __fail "I2P eepsite bootstrap and health"
                printf '%s\n' "$I2P_HEALTH" >&2
                grep -Ei "ERROR|WARN|Tor|I2P|proxy|hidden service|eepsite" /test/server.log | tail -n 40 | sed -E "s/(adm|own)_[A-Za-z0-9_-]+/\\1_REDACTED/g" >&2
            fi
            __check "i2pd unused service ports stay closed" __i2pd_service_ports_closed
            __check_output "robots and sitemap" "Sitemap:" curl -q -LSsf "$BASE/robots.txt"
            __check_sitemap
            __check_output "Atom feed" "feed" curl -q -LSsf "$BASE/feed.xml"
            __check_output "JSON Feed" "items" curl -q -LSsf "$BASE/feed.json"
            if [ -x "$CLIENT" ]; then
                export CASMAN_TOKEN="$OPERATOR_ROUTES_LINKED_API_TOKEN"
                __check_output "CLI linked-token man command" "intro(" "$CLIENT" --server "$BASE" man intro
                __check_output "CLI linked-token search command" "intro" "$CLIENT" --server "$BASE" search intro
                __check_failure "CLI linked-token unknown-page failure" "not found" "$CLIENT" --server "$BASE" man casman-no-such-man-page
                __check_output "CLI man command" "intro(" "$CLIENT" --server "$BASE" man intro
                __check_output "CLI search command" "intro" "$CLIENT" --server "$BASE" search intro
                __check_output "CLI stats command" "Database Statistics" "$CLIENT" --server "$BASE" stats
                unset CASMAN_TOKEN OPERATOR_ROUTES_LINKED_API_TOKEN
            fi
        fi
        __stop_server
        if [ "$FAILURES" -gt 0 ]; then
            printf "ERROR: %s test(s) failed\n" "$FAILURES" >&2
            exit 1
        fi
        echo "All Docker binary-validation checks passed"
CONTAINER_SCRIPT

printf -v REMOTE_SUFFIX '%04x%04x' "$RANDOM" "$RANDOM"
TEST_REMOTE_CONTAINER=$PROJECT_NAME-$REMOTE_SUFFIX
mkdir -p "$TEST_ROOT/remote/config/server.d"
cat >"$TEST_ROOT/remote/config/server.d/50-remote-cache.yml" <<'REMOTE_CONFIG'
db:
  cache:
    sync_interval: 10s
    max_age: 10m
REMOTE_CONFIG
cat >"$TEST_ROOT/remote/config/server.d/maintenance.yml" <<'REMOTE_MAINTENANCE'
scheduler:
  update_check:
    enabled: false
  database_check:
    enabled: false
  disk_check:
    enabled: false
  token_cleanup:
    enabled: false
  ip_block_cleanup:
    enabled: false
  security_cleanup:
    enabled: false
  keyserver_retry:
    enabled: false
  log_rotation:
    enabled: false
  healthcheck_self:
    enabled: false
  backup_daily:
    enabled: false
  backup_hourly:
    enabled: false
  ssl_renewal:
    enabled: false
  geoip_update:
    enabled: false
  trusted_proxy_refresh:
    enabled: false
  blocklist_update:
    enabled: false
  cve_update:
    enabled: false
REMOTE_MAINTENANCE
cat >"$TEST_ROOT/start_remote.sh" <<'REMOTE_START'
#!/bin/sh
set -eu
apk add --no-cache curl jq sqlite >/dev/null
server="/binaries/$PROJECT_NAME"
mkdir -p /test/remote/config/server.d /test/remote/data /test/remote/cache /test/remote/log
service_id=899
while awk -F: -v id="$service_id" '$3 == id { found = 1 } END { exit !found }' /etc/passwd \
    || awk -F: -v id="$service_id" '$3 == id { found = 1 } END { exit !found }' /etc/group; do
  service_id=$((service_id - 1))
done
chown -R "$service_id:$service_id" /test/remote
exec "$server" --config /test/remote/config --data /test/remote/data \
  --cache /test/remote/cache --log /test/remote/log --address 127.0.0.1 \
  --port 64581 --mode development >/test/remote/server.log 2>&1
REMOTE_START
chmod 0700 "$TEST_ROOT/start_remote.sh"
docker run --detach --name "$TEST_REMOTE_CONTAINER" --network "$TEST_NETWORK" \
  --memory=1g --cpus=1 --cpu-shares=256 \
  -v "$BIN_PATH:/binaries:ro" \
  -v "$TEST_ROOT:/test" \
  -e PROJECT_NAME="$PROJECT_NAME" \
  -e DATABASE_DRIVER=libsql \
  -e DATABASE_URL="http://$PROJECT_NAME-sqld:8080" \
  alpine:latest sh /test/start_remote.sh >/dev/null

REMOTE_READY=0
REMOTE_HTTP_STATUS=000
REMOTE_READY_DEADLINE=$((SECONDS + 300))
while [ "$SECONDS" -lt "$REMOTE_READY_DEADLINE" ]; do
  REMOTE_HTTP_STATUS=$(docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'curl -q -sS --max-time 2 -o /dev/null -w "%{http_code}" http://127.0.0.1:64581/server/healthz' 2>/dev/null || true)
  if [ "$REMOTE_HTTP_STATUS" = 200 ]; then
    REMOTE_READY=1
    break
  fi
  if ! docker inspect --format '{{.State.Running}}' "$TEST_REMOTE_CONTAINER" 2>/dev/null | grep -qx -- true; then
    break
  fi
  sleep 1
done
if [ "$REMOTE_READY" -ne 1 ]; then
  docker inspect --format 'remote container state={{.State.Status}} oom_killed={{.State.OOMKilled}} exit_code={{.State.ExitCode}}' "$TEST_REMOTE_CONTAINER" >&2 || true
  docker top "$TEST_REMOTE_CONTAINER" -eo pid,comm,pcpu,etime >&2 || true
  docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'grep -Ei "ERROR|FATAL|remote database|mirror|journal|cache|catalog" /test/remote/server.log | tail -n 80 | sed -E "s/(adm|own)_[A-Za-z0-9_-]+/\\1_REDACTED/g"
     curl -q -sS --max-time 3 -H "Accept: application/json" \
       http://127.0.0.1:64581/server/healthz
     printf "\\nMan-page response: "
     curl -q -sS --max-time 3 -w " HTTP %{http_code}\\n" \
       http://127.0.0.1:64581/man/linux/1/ls
     sqlite3 /test/remote/data/db/cache.db \
       "SELECT name,section,platform FROM manpages WHERE name=char(108,115) AND platform=char(108,105,110,117,120)"' >&2 || true
  docker logs "$TEST_SQLD_CONTAINER" 2>&1 | grep -Ei -- "error|fatal|too large" | tail -n 40 >&2 || true
  printf 'ERROR: remote libSQL integration server returned HTTP %s for its catalog route\n' "$REMOTE_HTTP_STATUS" >&2
  exit 1
fi

if docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
  'grep -Eq -- "ERROR db.hot_counters_flush|invalid baton" /test/remote/server.log ||
   grep -F -- "remote database SQLite cache synchronization failed:" /test/remote/server.log |
     grep -Fv -- "context deadline exceeded"'; then
  docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'grep -E -- "ERROR db.hot_counters_flush|invalid baton|remote database SQLite cache synchronization failed:" \
       /test/remote/server.log | tail -n 40 | sed -E "s/(adm|own)_[A-Za-z0-9_-]+/\\1_REDACTED/g"' >&2 || true
  printf '%s\n' 'ERROR: remote database integration failed while sqld was available' >&2
  exit 1
fi
# The deliberate sqld pause can expire inactive Hrana streams; an invalid baton signals unsafe reuse.
if docker logs "$TEST_SQLD_CONTAINER" 2>&1 | grep -Fq -- 'invalid baton'; then
  docker logs "$TEST_SQLD_CONTAINER" 2>&1 | grep -F -- 'invalid baton' | tail -n 20 >&2 || true
  printf '%s\n' 'ERROR: sqld rejected an application stream baton' >&2
  exit 1
fi

docker exec "$TEST_REMOTE_CONTAINER" sh -ec '
  umask 077
  if ! status=$(curl -q -sS --max-time 30 -o /test/remote/owner-token-response \
    -w "%{http_code}" -X POST \
    -H "Accept: application/json" -H "Content-Type: application/json" --data "{}" \
    http://127.0.0.1:64581/api/v1/server/preferences/tokens/primary); then
    grep -Ei "ERROR|FATAL|remote database|mirror|journal|cache|catalog" /test/remote/server.log | tail -n 40 | sed -E "s/(adm|own)_[A-Za-z0-9_-]+/\\1_REDACTED/g" >&2
    printf "%s\\n" "ERROR: could not create the remote integration owner token" >&2
    exit 1
  fi
  if ! token=$(jq -er ".data.owner_token" /test/remote/owner-token-response); then
    printf "ERROR: remote integration owner-token endpoint returned HTTP %s without a valid token response\\n" "$status" >&2
    jq -Rr "gsub(\"own_[A-Za-z0-9_-]+\"; \"own_REDACTED\")" /test/remote/owner-token-response | head -c 200 >&2 || true
    printf "\\n" >&2
    od -An -tx1 -N32 /test/remote/owner-token-response >&2 || true
    wc -c /test/remote/owner-token-response >&2 || true
    grep -Ei "ERROR|FATAL|remote database|mirror|journal|cache|catalog" /test/remote/server.log | tail -n 40 | sed -E "s/(adm|own)_[A-Za-z0-9_-]+/\\1_REDACTED/g" >&2
    exit 1
  fi
  printf "%s\\n" "$token" >/test/remote/owner-token
  rm -- /test/remote/owner-token-response
  unset token
'

CACHE_READY=0
for attempt in {1..900}; do
  if docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'test ! -e /test/remote/data/db/cache.db.dirty &&
     sqlite3 /test/remote/data/db/cache.db \
       "SELECT 1 FROM cache_meta WHERE table_name=char(109,97,110,112,97,103,101,115) AND dirty=0" |
       grep -qx -- 1'; then
    CACHE_READY=1
    break
  fi
  sleep 1
done
if [ "$CACHE_READY" -ne 1 ]; then
  docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'grep -Ei "ERROR|FATAL|remote database|mirror|journal|cache|catalog" /test/remote/server.log | tail -n 80 | sed -E "s/(adm|own)_[A-Za-z0-9_-]+/\\1_REDACTED/g"; sqlite3 /test/remote/data/db/cache.db "SELECT table_name,dirty FROM cache_meta ORDER BY table_name"; test ! -e /test/remote/data/db/cache.db.dirty || printf "%s\n" "cache dirty marker remains"' >&2 || true
  docker logs "$TEST_SQLD_CONTAINER" 2>&1 | grep -Ei -- "error|fatal|too large|stream" | tail -n 40 >&2 || true
  printf '%s\n' 'ERROR: remote man-page cache did not synchronize' >&2
  exit 1
fi

OWNER_TOKEN_CACHE_READY=0
for attempt in {1..900}; do
  if docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'test ! -e /test/remote/data/db/cache.db.dirty &&
     sqlite3 /test/remote/data/db/cache.db \
       "SELECT 1 FROM cache_meta WHERE table_name=char(97,112,105,95,116,111,107,101,110,115) AND dirty=0" |
       grep -qx -- 1 &&
     sqlite3 /test/remote/data/db/cache.db \
       "SELECT COUNT(*) FROM api_tokens WHERE kind=char(112,114,105,109,97,114,121)" |
       grep -Eq -- "^[1-9][0-9]*$"'; then
    OWNER_TOKEN_CACHE_READY=1
    break
  fi
  sleep 1
done
if [ "$OWNER_TOKEN_CACHE_READY" -ne 1 ]; then
  docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'grep -Ei "ERROR|FATAL|remote database|mirror|journal|cache|catalog" /test/remote/server.log | tail -n 80 | sed -E "s/(adm|own)_[A-Za-z0-9_-]+/\\1_REDACTED/g"; sqlite3 /test/remote/data/db/cache.db "SELECT table_name,dirty FROM cache_meta WHERE table_name=char(97,112,105,95,116,111,107,101,110,115)"' >&2 || true
  printf '%s\n' 'ERROR: owner token was not synchronized to the local mirror' >&2
  exit 1
fi

docker pause "$TEST_SQLD_CONTAINER" >/dev/null
OFFLINE_READY=0
for attempt in {1..60}; do
  HEALTH_STATUS=$(docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'curl -q -sS --max-time 2 -o /dev/null -w "%{http_code}" -H "Accept: application/json" http://127.0.0.1:64581/server/healthz' 2>/dev/null || true)
  if [ "$HEALTH_STATUS" = 200 ] && docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'curl -q -sS --max-time 2 -H "Accept: application/json" http://127.0.0.1:64581/server/healthz | jq -e \
      ".status == \"degraded\" and .checks.database == \"degraded\" and .features.database.fallback == true" >/dev/null'; then
    OFFLINE_READY=1
    break
  fi
  sleep 1
done
if [ "$OFFLINE_READY" -ne 1 ]; then
  docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'grep -Ei -- "ERROR|FATAL|remote database|mirror|journal|cache|catalog" /test/remote/server.log | tail -n 80 | sed -E "s/(adm|own)_[A-Za-z0-9_-]+/\\1_REDACTED/g"' >&2 || true
  docker inspect --format 'remote container state={{.State.Status}} oom_killed={{.State.OOMKilled}} exit_code={{.State.ExitCode}}' "$TEST_REMOTE_CONTAINER" >&2 || true
  docker top "$TEST_REMOTE_CONTAINER" -eo pid,comm,pcpu,etime >&2 || true
  docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'test ! -e /test/remote/data/db/cache.db.dirty || printf "%s\n" "cache dirty marker remains"; sqlite3 /test/remote/data/db/cache.db "SELECT table_name,dirty FROM cache_meta WHERE dirty!=0 ORDER BY table_name"; sqlite3 /test/remote/data/db/cache.db "SELECT degraded,syncing FROM mirror_state WHERE id=1"' >&2 || true
  printf 'ERROR: remote database did not enter degraded mirror mode; health returned HTTP %s\n' "$HEALTH_STATUS" >&2
  exit 1
fi
sleep 2
OFFLINE_ROUTE_READY=0
for attempt in {1..10}; do
  OFFLINE_STATUS=$(docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'curl -q -sS --max-time 3 -o /dev/null -w "%{http_code}" http://127.0.0.1:64581/man/linux/1/ls' 2>/dev/null || true)
  if [ "$OFFLINE_STATUS" = 200 ]; then
    OFFLINE_ROUTE_READY=1
    break
  fi
  sleep 1
done
if [ "$OFFLINE_ROUTE_READY" -ne 1 ]; then
  docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'grep -Ei "ERROR|FATAL|remote database|mirror|journal|cache|catalog" /test/remote/server.log | tail -n 80 | sed -E "s/(adm|own)_[A-Za-z0-9_-]+/\\1_REDACTED/g"
     sqlite3 /test/remote/data/db/cache.db \
       "SELECT COUNT(*) FROM manpages WHERE name=char(108,115) AND section=char(49) AND platform=char(108,105,110,117,120)"
     curl -q -sS -v --max-time 3 -o /dev/null -w " HTTP %{http_code}\\n" \
       http://127.0.0.1:64581/man/linux/1/ls' >&2 || true
  printf 'ERROR: cached man-page request returned HTTP %s while sqld was offline\n' "$OFFLINE_STATUS" >&2
  exit 1
fi
OFFLINE_TOKEN_STATUSES=$(docker exec "$TEST_REMOTE_CONTAINER" sh -ec '
  read -r token </test/remote/owner-token
  list_status=$(curl -q -sS --max-time 30 -o /dev/null -w "%{http_code}" \
    -H "Authorization: Bearer $token" \
    http://127.0.0.1:64581/api/v1/server/preferences/tokens || true)
  reveal_status=$(curl -q -sS --max-time 30 -X POST -o /dev/null \
    -w "%{http_code}" -H "Authorization: Bearer $token" \
    http://127.0.0.1:64581/api/v1/server/preferences/tokens/primary/reveal || true)
  create_status=$(curl -q -sS --max-time 30 -X POST \
    -H "Content-Type: application/json" -H "Authorization: Bearer $token" \
    --data "{\"name\":\"offline-test\"}" -o /test/remote/offline-token-create-response -w "%{http_code}" \
    http://127.0.0.1:64581/api/v1/server/preferences/tokens || true)
  journal_count=$(sqlite3 /test/remote/data/db/cache.db "SELECT COUNT(*) FROM mirror_journal")
  printf "%s %s %s %s\\n" "$list_status" "$reveal_status" "$create_status" "$journal_count"
')
read -r OFFLINE_TOKEN_LIST_STATUS OFFLINE_TOKEN_REVEAL_STATUS OFFLINE_TOKEN_CREATE_STATUS OFFLINE_JOURNAL_COUNT \
  <<<"$OFFLINE_TOKEN_STATUSES"
if [ "$OFFLINE_TOKEN_LIST_STATUS" != 200 ]; then
  printf 'ERROR: token-list request returned HTTP %s during remote outage, expected 200\n' "$OFFLINE_TOKEN_LIST_STATUS" >&2
  docker exec "$TEST_REMOTE_CONTAINER" sh -ec '
    read -r token </test/remote/owner-token
    curl -q -sS --max-time 10 -o /test/remote/offline-token-debug \
      -H "Authorization: Bearer $token" \
      http://127.0.0.1:64581/api/v1/server/preferences/tokens || true
    if ! jq -er "if type == \"object\" then (.type // .title // \"JSON response\") else \"non-JSON response\" end" \
      /test/remote/offline-token-debug; then
      head -c 240 /test/remote/offline-token-debug
      printf "\n"
    fi
    printf "Cached primary token rows: "
    sqlite3 /test/remote/data/db/cache.db \
      "SELECT COUNT(*) FROM api_tokens WHERE kind=char(112,114,105,109,97,114,121)"
    unset token
    grep -Ei "Database degraded|mirror|database" /test/remote/server.log | tail -n 30 | sed -E "s/(adm|own)_[A-Za-z0-9_-]+/\\1_REDACTED/g"
  ' >&2 || true
  exit 1
fi
if [ "$OFFLINE_TOKEN_REVEAL_STATUS" != 200 ]; then
  printf 'ERROR: token-reveal request returned HTTP %s during remote outage, expected 200\n' "$OFFLINE_TOKEN_REVEAL_STATUS" >&2
  exit 1
fi
if [ "$OFFLINE_TOKEN_CREATE_STATUS" != 201 ] || [ "$OFFLINE_JOURNAL_COUNT" -lt 1 ]; then
  printf 'ERROR: token-create returned HTTP %s with %s journal entries; expected 201 and a recorded local write\n' "$OFFLINE_TOKEN_CREATE_STATUS" "$OFFLINE_JOURNAL_COUNT" >&2
  docker exec "$TEST_REMOTE_CONTAINER" sh -ec '
    if test -f /test/remote/offline-token-create-response; then
      jq -c "del(.data.owner_token, .data.linked_token)" /test/remote/offline-token-create-response >&2 || head -c 200 /test/remote/offline-token-create-response >&2
      printf "\n" >&2
    fi
    printf "Mirror state (degraded, syncing): " >&2
    sqlite3 /test/remote/data/db/cache.db "SELECT degraded,syncing FROM mirror_state WHERE id=1" >&2 || true
    grep -Ei "ERROR|FATAL|mirror|journal|database" /test/remote/server.log | tail -n 40 | sed -E "s/(adm|own)_[A-Za-z0-9_-]+/\\1_REDACTED/g" >&2 || true
  ' >&2 || true
  exit 1
fi
printf '%s\n' 'PASS: sqld remote startup, cache sync, and offline mirrored reads and writes'

docker unpause "$TEST_SQLD_CONTAINER" >/dev/null
RECOVERY_READY=0
for attempt in {1..900}; do
  HEALTH_RESPONSE=$(docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'curl -q -sS --max-time 2 -w "\n%{http_code}" -H "Accept: application/json" http://127.0.0.1:64581/server/healthz' 2>/dev/null || true)
  HEALTH_STATUS=${HEALTH_RESPONSE##*$'\n'}
  HEALTH_BODY=${HEALTH_RESPONSE%$'\n'*}
  JOURNAL_REMAINING=$(docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'sqlite3 /test/remote/data/db/cache.db "SELECT COUNT(*) FROM mirror_journal"' 2>/dev/null || printf 'unknown')
  if [ "$HEALTH_STATUS" = 200 ] && [ "$JOURNAL_REMAINING" = 0 ] &&
    printf '%s' "$HEALTH_BODY" | jq -e '.checks.database == "ok" and .features.database.fallback == false' >/dev/null; then
    RECOVERY_READY=1
    break
  fi
  sleep 1
done
if [ "$RECOVERY_READY" -ne 1 ]; then
  printf 'Database health state: '
  printf '%s' "$HEALTH_BODY" | jq -c '{status, database: .checks.database, fallback: .features.database.fallback}' >&2 || true
  printf 'Journal entries remaining: %s\n' "$JOURNAL_REMAINING" >&2
  docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'sqlite3 /test/remote/data/db/cache.db "SELECT table_name || char(32) || op || char(32) || COUNT(*) FROM mirror_journal GROUP BY table_name,op ORDER BY table_name,op";
     sqlite3 /test/remote/data/db/cache.db "SELECT table_name,dirty FROM cache_meta WHERE dirty!=0 ORDER BY table_name";
     grep -Ei "remote database|mirror|journal|database recovered|database degraded" /test/remote/server.log | tail -n 40 | sed -E "s/(adm|own)_[A-Za-z0-9_-]+/\\1_REDACTED/g"' >&2 || true
  printf 'ERROR: remote database did not recover; health returned HTTP %s\n' "$HEALTH_STATUS" >&2
  exit 1
fi
RECOVERY_ROUTE_READY=0
for attempt in {1..30}; do
  RECOVERY_ROUTE_STATUS=$(docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'curl -q -sS --max-time 3 -o /dev/null -w "%{http_code}" http://127.0.0.1:64581/man/linux/1/ls' 2>/dev/null || true)
  if [ "$RECOVERY_ROUTE_STATUS" = 200 ]; then
    RECOVERY_ROUTE_READY=1
    break
  fi
  sleep 1
done
if [ "$RECOVERY_ROUTE_READY" -ne 1 ]; then
  docker exec "$TEST_REMOTE_CONTAINER" sh -ec \
    'grep -Ei -- "ERROR|FATAL|remote database|mirror|journal|cache|catalog" /test/remote/server.log | tail -n 80 | sed -E "s/(adm|own)_[A-Za-z0-9_-]+/\\1_REDACTED/g"
     curl -q -sS --max-time 3 -w " HTTP %{http_code}\\n" \
       http://127.0.0.1:64581/man/linux/1/ls' >&2 || true
  printf 'ERROR: catalog route did not recover after sqld returned; HTTP %s\n' "$RECOVERY_ROUTE_STATUS" >&2
  exit 1
fi
printf '%s\n' 'PASS: sqld recovery, journal replay, and database health'

echo "Docker tests completed successfully"
