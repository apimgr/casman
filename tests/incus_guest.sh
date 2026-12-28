#!/usr/bin/env bash
# Shared guest-side lifecycle and overlay tests for Incus and VM runners.
# shellcheck disable=SC2034

REMOTE_LIB=$(
  cat <<'REMOTE_LIB_EOF'
INTERNAL_NAME="${INTERNAL_NAME:-$PROJECT_NAME}"
INTERNAL_ORG="${INTERNAL_ORG:-$PROJECT_ORG}"
. /usr/local/share/casman-tests/operator_routes.sh
FAILURES=0
__fail() { echo "✗ FAILED: $*" >&2; FAILURES=$((FAILURES + 1)); }
__pass() { echo "✓ $*"; }
__check() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then __pass "$d"; else __fail "$d"; fi; }
__check_not() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then __fail "$d"; else __pass "$d"; fi; }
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
__check_cli_output() {
    local label="$1" expected="$2" output_file="$TASK_TEMP_DIR/cli-output.txt"
    shift 2
    if CASMAN_TOKEN="$OPERATOR_ROUTES_LINKED_API_TOKEN" "$@" >"$output_file" 2>&1 && grep -qi -- "$expected" "$output_file"; then
        __pass "$label"
    else
        __fail "$label"
    fi
}
__check_cli_failure() {
    local label="$1" expected="$2" output_file="$TASK_TEMP_DIR/cli-output.txt"
    shift 2
    if CASMAN_TOKEN="$OPERATOR_ROUTES_LINKED_API_TOKEN" "$@" >"$output_file" 2>&1; then
        __fail "$label unexpectedly succeeded"
    elif grep -qi -- "$expected" "$output_file"; then
        __pass "$label"
    else
        __fail "$label did not report the expected failure"
    fi
}
__wait_for() { local n="$1" i; shift; for i in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

# A native service listens on the port the server saved in server.yml (a random 64xxx port; 80 is only the container default), so read it there
CONFIG_FILE="/etc/${INTERNAL_ORG}/${INTERNAL_NAME}/server.yml"
# server.port is at exactly two indentation levels; the health probe uses its HTTP half or the HTTPS-only half
__port() { awk '/^server:/ {s=1; next} /^[^[:space:]#]/ {s=0} s && /^    port:/ {v=$2; gsub(/:/, ",", v); gsub(/[^0-9,:]/, "", v); n=split(v, p, ","); if (n == 2 && (p[1] == "" || p[1] == "0")) print p[2]; else print p[1]; exit}' "$CONFIG_FILE" 2>/dev/null; }
__scheme() { awk '/^server:/ {s=1; next} /^[^[:space:]#]/ {s=0} s && /^    port:/ {v=$2; gsub(/:/, ",", v); gsub(/[^0-9,:]/, "", v); n=split(v, p, ","); if ((n == 2 && (p[1] == "" || p[1] == "0")) || p[1] == "443") print "https"; else print "http"; exit}' "$CONFIG_FILE" 2>/dev/null; }
__api() { echo "$(__scheme)://localhost:$(__port)/api/v1/server/healthz"; }
# The health helper asks for JSON: without an Accept header a curl client gets plain text and every jq __check below would __fail
__healthz() { if [[ "$(__scheme)" == https ]]; then curl -q -k -LSsf --max-time 10 -H 'Accept: application/json' "$(__api)"; else curl -q -LSsf --max-time 10 -H 'Accept: application/json' "$(__api)"; fi; }
__healthz_up() { __healthz | jq -e '.status' >/dev/null; }
__overlay() { __healthz | jq -r ".features.$1.$2"; }
__check_cli_health() {
    local health_status output_file="$TASK_TEMP_DIR/cli-health.txt"
    health_status=$(curl -q -LSs --max-time 10 -H 'Accept: application/json' "$(__api)" | jq -r '.status') || {
        __fail "CLI health status could not be read"
        return 1
    }
    if "$@" >"$output_file" 2>&1; then
        if [ "$health_status" = healthy ]; then
            __pass "CLI reports healthy server"
        else
            __fail "CLI accepted $health_status server health"
            return 1
        fi
        return 0
    fi
    if { [ "$health_status" = degraded ] || [ "$health_status" = unhealthy ]; } \
        && grep -qi -- 'server health check failed' "$output_file"; then
        __pass "CLI reports $health_status server health as a failure"
        return 0
    else
        __fail "CLI health command failed unexpectedly"
        return 1
    fi
}

# One set of service helpers per init system; the test steps are identical for both
if [ "$INIT_MODE" = "systemd" ]; then
    UNIT_FILE="/etc/systemd/system/${INTERNAL_NAME}.service"
    __svc_active()  { systemctl is-active --quiet "$INTERNAL_NAME"; }
    __svc_enabled() { systemctl is-enabled --quiet "$INTERNAL_NAME"; }
    __svc_pid()     { systemctl show -p MainPID --value "$INTERNAL_NAME"; }
else
    UNIT_FILE="/etc/init.d/${INTERNAL_NAME}"
    __svc_active()  { rc-service "$INTERNAL_NAME" status 2>&1 | grep -q -- started; }
    __svc_enabled() { rc-update show default | grep -qw -- "$INTERNAL_NAME"; }
    __svc_pid()     { cat "/var/run/${INTERNAL_ORG}/${INTERNAL_NAME}/${INTERNAL_NAME}.pid"; }
fi
__svc_stopped() { ! __svc_active; }
__svc_env() { tr '\0' '\n' <"/proc/$(__svc_pid)/environ"; }
REMOTE_LIB_EOF
)

REMOTE_MAIN=$(
  cat <<'REMOTE_MAIN_EOF'
TEMP_BASE="${TMPDIR:-$HOME/.local/tmp}/${PROJECT_ORG}/${INTERNAL_NAME}/runs"
mkdir -p "$TEMP_BASE"
TASK_TEMP_DIR=$(mktemp -d "$TEMP_BASE/${INTERNAL_NAME}-XXXXXX")
chmod 0700 "$TASK_TEMP_DIR"
trap 'rm -rf -- "$TASK_TEMP_DIR"' EXIT

echo "=== [$INIT_MODE] Init system identity ==="
if [ "$INIT_MODE" = "systemd" ]; then
    __check "PID 1 is systemd" test "$(cat /proc/1/comm)" = "systemd"
else
    __check "OpenRC is running" test -d /run/openrc
    __check "no systemd in this container" test ! -d /run/systemd/system
fi

echo "=== Version Check ==="
${PROJECT_NAME} --version

echo "=== Help Check ==="
${PROJECT_NAME} --help

echo "=== Binary Info ==="
ls -lh /usr/local/bin/${PROJECT_NAME}
file /usr/local/bin/${PROJECT_NAME}

echo "=== [$INIT_MODE] Service install (--service --install also enables and starts) ==="
${PROJECT_NAME} --service --install
__check "service file installed at ${UNIT_FILE}" test -f "$UNIT_FILE"
mkdir -p "/etc/${INTERNAL_ORG}/${INTERNAL_NAME}/server.d"
cat >"/etc/${INTERNAL_ORG}/${INTERNAL_NAME}/server.d/95-test-rate-limits.yml" <<'RATE_LIMITS'
server:
  rate_limit:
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
if [ "$INIT_MODE" = "openrc" ]; then
    __check "init script starts with #!/sbin/openrc-run" sh -c "head -1 '$UNIT_FILE' | grep -- '^#!/sbin/openrc-run' >/dev/null"
    __check "init script is executable" test -x "$UNIT_FILE"
    __check_not "init script is not a SysV script" grep -q -- 'BEGIN INIT INFO' "$UNIT_FILE"
fi
if [ "$INIT_MODE" = "systemd" ]; then
    mkdir -p "/etc/systemd/system/${INTERNAL_NAME}.service.d"
    printf '[Service]\nEnvironment=DEBUG=true\n' >"/etc/systemd/system/${INTERNAL_NAME}.service.d/95-operator-route-test.conf"
    systemctl daemon-reload
fi
${PROJECT_NAME} --service restart
__check "service enabled at boot" __svc_enabled
__check "service active after install" __wait_for 30 __svc_active
__check "health endpoint answers after install" __wait_for 60 __healthz_up
__check "service account exists" getent passwd "$INTERNAL_NAME"
__check "server runs as the service account after the privilege drop" test "$(stat -c %U /proc/$(__svc_pid))" = "$INTERNAL_NAME"
SERVICE_HOME=$(__svc_env | sed -n 's/^HOME=//p')
SERVICE_DATA_DIR=$(__svc_env | sed -n 's/^DATA_DIR=//p')
__check "service HOME is the resolved data directory after the privilege drop" test "$SERVICE_HOME" = "$SERVICE_DATA_DIR"
__check "service account owns its HOME directory" test "$(stat -c %U "$SERVICE_HOME")" = "$INTERNAL_NAME"

echo "=== [$INIT_MODE] Service restart ==="
OLD_PID=$(__svc_pid)
${PROJECT_NAME} --service restart
__check "service active after restart" __wait_for 30 __svc_active
__check "health endpoint answers after restart" __wait_for 60 __healthz_up
__check "restart replaced the process" test "$(__svc_pid)" != "$OLD_PID"

echo "=== [$INIT_MODE] Service stop and start ==="
${PROJECT_NAME} --service stop
__check "service stopped" __wait_for 30 __svc_stopped
if [ "$INIT_MODE" = "systemd" ]; then
    __check "service stop completed without a systemd timeout" test "$(systemctl show "${PROJECT_NAME}.service" -p Result --value)" = "success"
fi
__check_not "health endpoint is down while stopped" curl -q -LSsf --max-time 3 "$(__api)"
${PROJECT_NAME} --service start
__check "service active after start" __wait_for 30 __svc_active
__check "health endpoint answers after start" __wait_for 60 __healthz_up

echo "=== API Endpoint Tests ==="
# JSON response (default)
curl -q -LSsf http://localhost:$(__port)/api/v1/server/healthz || __fail "/api/v1/server/healthz"
curl -q -LSsf http://localhost:$(__port)/api/healthz || __fail "/api/healthz"
# .txt extension (plain text)
curl -q -LSsf http://localhost:$(__port)/api/v1/server/healthz.txt || __fail "/api/v1/server/healthz.txt"
# Accept: application/json
curl -q -LSsf -H 'Accept: application/json' http://localhost:$(__port)/server/healthz || __fail "Accept JSON"
# Accept: text/plain
curl -q -LSsf -H 'Accept: text/plain' http://localhost:$(__port)/server/healthz || __fail "Accept text/plain"

echo "=== Project-Specific Endpoint Tests ==="
BASE_URL="http://localhost:$(__port)"
for route in \
    / /search?q=intro /browse /browse/1 /browse/os/linux \
    /man/intro /man/intro.html /man/intro.txt /man/intro.md /man/intro.json /man/intro.raw \
    /man/1/intro /man/linux/1/intro /compare/intro /compare/1/intro \
    /whatis/intro /apropos?q=directory /server/about /server/dpo /server/privacy \
    /server/contact /server/help /server/help/mcp /server/terms \
    /server/security /server/security/policy /server/preferences \
    /server/preferences/sync /server/preferences/sync/import \
    /server/docs/swagger /server/docs/graphql \
    /feed.xml /feed/linux.xml /feed/section/1.xml /feed/linux/1 \
    /feed.json /sitemap.xml /sitemap-pages.xml /sitemap-sections.xml \
    /sitemap-platforms.xml /robots.txt /manifest.json /service-worker.js; do
    curl -q -LSsf --max-time 15 "${BASE_URL}${route}" -o /dev/null || __fail "frontend ${route}"
done

for route in \
    / /stats /sections /platforms /languages /popular /server/healthz \
    /man/intro /man/1/intro /man/linux/1/intro /search?q=intro /autocomplete?q=intro \
    /suggest?q=intro /compare/intro /compare/1/intro /whatis/intro /apropos?q=directory \
    /tldr/intro /export/formats /server/swagger \
    /server/dpo /server/security/policy /server/preferences /server/preferences/sync \
    /server/preferences/sync/import; do
    curl -q -LSsf --max-time 15 "${BASE_URL}/api/v1${route}" -o /dev/null || __fail "API /api/v1${route}"
done
curl -q -LSsf --max-time 15 "${BASE_URL}/api/swagger" -o /dev/null || __fail 'API /api/swagger'
curl -q -LSsf --max-time 15 -G --data-urlencode 'query={ __typename }' \
    "${BASE_URL}/api/graphql" -o /dev/null || __fail 'API /api/graphql'
curl -q -LSsf --max-time 15 -G --data-urlencode 'query={ __typename }' \
    "${BASE_URL}/api/v1/server/graphql" -o /dev/null || __fail 'GraphQL GET'
curl -q -LSsf --max-time 15 -X POST -H 'Content-Type: application/json' \
    -d '{"query":"{ __typename }"}' "${BASE_URL}/api/v1/server/graphql" -o /dev/null || __fail 'GraphQL POST'
curl -q -LSsf --max-time 15 -X POST -H 'Content-Type: application/json' \
    -d '{"theme":"light"}' "${BASE_URL}/api/v1/server/preferences" -o /dev/null || __fail 'Preferences API POST'
curl -q -LSsf --max-time 15 -G --data-urlencode 'theme=light' \
    "${BASE_URL}/api/v1/server/preferences/sync/import" -o /dev/null || __fail 'Preferences sync import'

echo "=== Open API Smoke Test ==="
# No token needed for the public endpoints; MCP, metrics and token routes are checked separately (a missing token answers 401)
if curl -q -LSsf -H 'Accept: application/json' "$(__api)" | grep -- '"status"' >/dev/null; then __pass "Health endpoint works"; else __fail "Health endpoint"; fi

echo "=== Binary Rename Tests ==="
# Binaries show the ACTUAL name in --help/--version (not hardcoded)
cp /usr/local/bin/${PROJECT_NAME} "$TASK_TEMP_DIR/renamed-server"
chmod +x "$TASK_TEMP_DIR/renamed-server"
if "$TASK_TEMP_DIR/renamed-server" --help 2>&1 | grep -- 'renamed-server' >/dev/null; then
  __pass "Server binary rename works (--help shows actual name)"
else
  __fail "Server --help does not show renamed binary name"
fi

echo "=== Client Tests (if exists) ==="
if [ -f /usr/local/bin/${PROJECT_NAME}-cli ]; then
    ${PROJECT_NAME}-cli --version || __fail "CLI --version"
    ${PROJECT_NAME}-cli --help || __fail "CLI --help"

    cp /usr/local/bin/${PROJECT_NAME}-cli "$TASK_TEMP_DIR/renamed-cli"
    chmod +x "$TASK_TEMP_DIR/renamed-cli"
    if "$TASK_TEMP_DIR/renamed-cli" --help 2>&1 | grep -- 'renamed-cli' >/dev/null; then
        __pass "CLI binary rename works"
    else
        __fail "CLI --help does not show renamed binary name"
    fi

    echo '--- CLI Full Functionality Tests ---'
    if [ "$INIT_MODE" = "openrc" ]; then
        sed -i '/^export HOME=/a export DEBUG=true' "$UNIT_FILE"
        rc-service "$INTERNAL_NAME" restart
        __check "OpenRC debug service is active" __wait_for 30 __svc_active
        __check "OpenRC debug service responds" __wait_for 60 __healthz_up
    fi
    __run_operator_route_tests "http://localhost:$(__port)" "/etc/${INTERNAL_ORG}/${INTERNAL_NAME}/secrets.yml" || __fail "operator route authentication matrix"
    export CASMAN_TOKEN="$OPERATOR_ROUTES_LINKED_API_TOKEN"
    __check_cli_health "${PROJECT_NAME}-cli" --server "http://localhost:$(__port)" health
    __check_cli_output "CLI linked-token manual read" 'intro(' "${PROJECT_NAME}-cli" --server "http://localhost:$(__port)" man intro
    __check_cli_output "CLI linked-token search read" intro "${PROJECT_NAME}-cli" --server "http://localhost:$(__port)" search intro
    __check_cli_failure "CLI unknown manual page fails clearly" 'not found' "${PROJECT_NAME}-cli" --server "http://localhost:$(__port)" man casman-no-such-man-page
    unset CASMAN_TOKEN OPERATOR_ROUTES_LINKED_API_TOKEN
else
    echo 'client not installed - skipping'
fi

echo "=== Agent Tests (if exists) ==="

echo "=== [$INIT_MODE] Tor hidden service (tor is installed in this container) ==="
DATA_ROOT="/var/lib/${INTERNAL_ORG}/${INTERNAL_NAME}"
CONF_ROOT="/etc/${INTERNAL_ORG}/${INTERNAL_NAME}"
mkdir -p "${CONF_ROOT}/server.d"
printf 'server:\n  tor:\n    expose: true\n  i2p:\n    expose: true\n' > "${CONF_ROOT}/server.d/40-__overlay-test.yml"
chown "${INTERNAL_NAME}:${INTERNAL_NAME}" "${CONF_ROOT}/server.d" "${CONF_ROOT}/server.d/40-__overlay-test.yml"
chmod 0700 "${CONF_ROOT}/server.d"
chmod 0600 "${CONF_ROOT}/server.d/40-__overlay-test.yml"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up
__check "tor binary is installed" command -v tor
__check "features.tor.enabled is true" test "$(__overlay tor enabled)" = "true"
case "$(__overlay tor status)" in
    disabled|starting|healthy|unavailable) __pass "features.tor.status is one of the four contract words" ;;
    *) __fail "features.tor.status is not one of the four contract words" ;;
esac
# Bootstrap needs outbound network. REQUIRE_OVERLAY=1 makes a missing network a failure instead of a SKIP.
for _ in $(seq 1 "${TOR_WAIT:-300}"); do [ "$(__overlay tor status)" = "healthy" ] && break; sleep 1; done
if [ "$(__overlay tor status)" = "healthy" ]; then
    if [[ "$(__overlay tor hostname)" =~ ^[a-z2-7]{56}\.onion$ ]]; then __pass "tor hostname is a v3 onion address"; else __fail "tor hostname is not a v3 onion address"; fi
    __check "features.tor.running is true" test "$(__overlay tor running)" = "true"
    __check "checks.tor is ok" test "$(__healthz | jq -r '.checks.tor')" = "ok"
    __check "onion hostname file persisted" test -s "${DATA_ROOT}/tor/site/hostname"
    for d in "${CONF_ROOT}/tor" "${DATA_ROOT}/tor" "${DATA_ROOT}/tor/site"; do
        __check "$d is mode 700" test "$(stat -c %a "$d")" = "700"
    done
elif [ "${REQUIRE_OVERLAY:-0}" = "1" ]; then
    __fail "Tor did not become healthy within ${TOR_WAIT:-300}s"
else
    echo "SKIP: Tor did not bootstrap within ${TOR_WAIT:-300}s (no outbound network?). The contract is still checked." >&2
    case "$(__overlay tor status)" in
        starting) __check "starting maps to checks.tor ok" test "$(__healthz | jq -r '.checks.tor')" = "ok" ;;
        unavailable) __check "unavailable maps to checks.tor degraded" test "$(__healthz | jq -r '.checks.tor')" = "degraded" ;;
        *) __fail "Tor is neither starting nor unavailable while not healthy" ;;
    esac
fi
if __healthz | grep -Eq -- '/(etc|var|home|config|data)/'; then __fail "health response leaks a filesystem path"; else __pass "health response carries no filesystem path"; fi

echo "=== [$INIT_MODE] Tor missing binary (must be disabled, never an error) ==="
TOR_BIN=$(readlink -f "$(command -v tor)")
mv "$TOR_BIN" "${TOR_BIN}.hidden"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up
__check "enabled is false without the binary" test "$(__overlay tor enabled)" = "false"
__check "running is false" test "$(__overlay tor running)" = "false"
__check "status is disabled" test "$(__overlay tor status)" = "disabled"
__check "hostname is empty" test -z "$(__overlay tor hostname)"
__check "checks.tor is omitted" test "$(__healthz | jq '(.checks | has("tor"))')" = "false"
mv "${TOR_BIN}.hidden" "$TOR_BIN"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up

echo "=== [$INIT_MODE] I2P (off by default in a system container, i2pd is installed) ==="
__check "i2pd binary is installed" command -v i2pd
__check "server.yml is 0600 after start" test "$(stat -c %a "${CONF_ROOT}/server.yml")" = "600"
__check "features.i2p.enabled is false by default in a system container" test "$(__overlay i2p enabled)" = "false"
__check "status is disabled by default" test "$(__overlay i2p status)" = "disabled"
__check "checks.i2p is omitted by default" test "$(__healthz | jq '(.checks | has("i2p"))')" = "false"

echo "=== [$INIT_MODE] I2P enabled by a drop-in (opt-in, i2pd is installed) ==="
mkdir -p "${CONF_ROOT}/server.d"
printf 'server:\n  i2p:\n    enabled: true\n' > "${CONF_ROOT}/server.d/50-i2p.yml"
chown "${INTERNAL_NAME}:${INTERNAL_NAME}" "${CONF_ROOT}/server.d" "${CONF_ROOT}/server.d/50-i2p.yml"
chmod 0700 "${CONF_ROOT}/server.d"
chmod 0600 "${CONF_ROOT}/server.d/50-i2p.yml"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up
__check "features.i2p.enabled is true after opting in" test "$(__overlay i2p enabled)" = "true"
__check "features.i2p.provider is i2pd" test "$(__overlay i2p provider)" = "i2pd"
case "$(__overlay i2p status)" in
    starting|healthy|unavailable) __pass "features.i2p.status is a contract word for an enabled network" ;;
    *) __fail "features.i2p.status is not valid for an enabled network" ;;
esac
for _ in $(seq 1 "${I2P_WAIT:-600}"); do [ "$(__overlay i2p status)" = "healthy" ] && break; sleep 1; done
if [ "$(__overlay i2p status)" = "healthy" ]; then
    if [[ "$(__overlay i2p hostname)" =~ ^[a-z2-7]{52}\.b32\.i2p$ ]]; then __pass "i2p hostname is a .b32.i2p address"; else __fail "i2p hostname is not a .b32.i2p address"; fi
    __check "features.i2p.running is true" test "$(__overlay i2p running)" = "true"
    __check "destination key has no trailing newline" test "$(wc -l < "${DATA_ROOT}/i2p/site/site-keys.dat")" -eq 0
    __check "destination key is mode 600" test "$(stat -c %a "${DATA_ROOT}/i2p/site/site-keys.dat")" = "600"
    __check "public hostname is mode 644" test "$(stat -c %a "${DATA_ROOT}/i2p/site/hostname")" = "644"
    __check "checks.i2p is ok" test "$(__healthz | jq -r '.checks.i2p')" = "ok"
    __check "destination key persisted" sh -c "find '${DATA_ROOT}/i2p/site' -type f -size +0 | grep -- . >/dev/null"
elif [ "${REQUIRE_OVERLAY:-0}" = "1" ]; then
    __fail "I2P did not become healthy within ${I2P_WAIT:-600}s"
else
    echo "SKIP: I2P did not build tunnels within ${I2P_WAIT:-600}s (no outbound network?). The contract is still checked." >&2
fi
__check "i2pd unused service ports stay closed" __i2pd_service_ports_closed
if __healthz | grep -Eq -- '/(etc|var|home|config|data)/'; then __fail "health response leaks a filesystem path"; else __pass "health response carries no filesystem path"; fi

echo "=== [$INIT_MODE] I2P missing provider (enabled by the drop-in, no i2pd: disabled, never an error) ==="
I2PD_BIN=$(readlink -f "$(command -v i2pd)")
mv "$I2PD_BIN" "${I2PD_BIN}.hidden"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up
__check "enabled is false without a provider" test "$(__overlay i2p enabled)" = "false"
__check "status is disabled" test "$(__overlay i2p status)" = "disabled"
__check "provider is none" test "$(__overlay i2p provider)" = "none"
__check "checks.i2p is omitted" test "$(__healthz | jq '(.checks | has("i2p"))')" = "false"
mv "${I2PD_BIN}.hidden" "$I2PD_BIN"
rm -f "${CONF_ROOT}/server.d/50-i2p.yml"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up

[ "$FAILURES" -eq 0 ] || { echo "$FAILURES __check(s) failed" >&2; exit 1; }
echo "=== [$INIT_MODE] Main tests passed ==="
REMOTE_MAIN_EOF
)

REMOTE_AFTER=$(
  cat <<'REMOTE_AFTER_EOF'
echo "=== [$INIT_MODE] Boot persistence (container was restarted) ==="
__check "service still enabled after reboot" __svc_enabled
__check "service came back after reboot" __wait_for 120 __svc_active
__check "health endpoint answers after reboot" __wait_for 120 __healthz_up

echo "=== [$INIT_MODE] Service disable (keeps the service file) ==="
${PROJECT_NAME} --service --disable
__check_not "service not enabled after --disable" __svc_enabled
__check "service not active after --disable" __wait_for 30 __svc_stopped
if [ "$INIT_MODE" = "systemd" ]; then
    __check "service disable completed without a systemd timeout" test "$(systemctl show "${PROJECT_NAME}.service" -p Result --value)" = "success"
fi
__check "service file kept after --disable" test -f "$UNIT_FILE"

echo "=== [$INIT_MODE] Service re-install ==="
${PROJECT_NAME} --service --install
__check "service enabled again" __svc_enabled
__check "service active again" __wait_for 30 __svc_active
__check "health endpoint answers again" __wait_for 60 __healthz_up

echo "=== [$INIT_MODE] Service uninstall (confirmation prompt answered with y) ==="
printf 'n\n' | ${PROJECT_NAME} --service --uninstall
__check "declined uninstall keeps service active" __svc_active
__check "declined uninstall keeps data" test -d "/var/lib/${INTERNAL_ORG}/${INTERNAL_NAME}"
printf 'y\n' | ${PROJECT_NAME} --service --uninstall
__check_not "service file removed" test -e "$UNIT_FILE"
__check_not "service not enabled" __svc_enabled
__check "service not active" __wait_for 30 __svc_stopped
__check_not "data directory removed" test -d "/var/lib/${INTERNAL_ORG}/${INTERNAL_NAME}"
__check_not "server-created service account removed" getent passwd "$INTERNAL_NAME"
__check_not "server-created service group removed" getent group "$INTERNAL_NAME"

[ "$FAILURES" -eq 0 ] || { echo "$FAILURES __check(s) failed" >&2; exit 1; }
echo "=== [$INIT_MODE] All tests passed ==="
REMOTE_AFTER_EOF
)
