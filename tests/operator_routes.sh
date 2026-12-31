#!/usr/bin/env bash

__run_operator_route_tests() {
  local base="$1" secrets_file="$2" failures=0 route expected status owner_token linked_token response route_index=0 wrong_token
  local credential separator expected_status
  OPERATOR_ROUTES_SERVER_TOKEN=$(awk '
        $1 == "server:" { in_server = 1; next }
        /^[^[:space:]#]/ { in_server = 0 }
        in_server && /^[[:space:]]+operator_token:/ { gsub(/["\047]/, "", $2); print $2; exit }
    ' "$secrets_file")
  if [ -z "$OPERATOR_ROUTES_SERVER_TOKEN" ]; then
    printf 'FAIL: operator token unavailable from secrets file\n' >&2
    return 1
  fi

  response=$(curl -q -sS --max-time 15 \
    -H 'Accept: application/json' -H 'Content-Type: application/json' -d '{}' \
    "$base/api/v1/server/preferences/tokens/primary") || response=
  owner_token=$(printf '%s' "$response" | jq -r '.data.owner_token // empty')
  if [ -z "$owner_token" ]; then
    printf 'FAIL: owner token setup returned no credential\n' >&2
    return 1
  fi
  response=$(curl -q -sS --max-time 15 \
    -H "Authorization: Bearer $owner_token" \
    -H 'Accept: application/json' -H 'Content-Type: application/json' \
    -d '{"name":"operator-route-test","scope":"read"}' \
    "$base/api/v1/server/preferences/tokens") || response=
  linked_token=$(printf '%s' "$response" | jq -r '.data.linked_token // empty')
  if [ -z "$linked_token" ]; then
    printf 'FAIL: linked token setup returned no credential\n' >&2
    return 1
  fi
  OPERATOR_ROUTES_LINKED_API_TOKEN=$linked_token
  export OPERATOR_ROUTES_LINKED_API_TOKEN

  local routes=(
    /debug/pprof /debug/pprof/heap /debug/pprof/goroutine /debug/pprof/allocs
    /debug/pprof/block /debug/pprof/mutex /debug/pprof/threadcreate
    /debug/pprof/cmdline /debug/pprof/profile?seconds=1 /debug/pprof/symbol?0
    /debug/pprof/trace?seconds=1 /debug/vars /debug/config /debug/routes
    /debug/cache /debug/db /debug/scheduler /debug/memory /debug/goroutines
    /debug/error500 /debug/components
  )
  for route in "${routes[@]}"; do
    wrong_token=$(printf 'wrong-%06d' "$route_index")
    route_index=$((route_index + 1))
    expected=200
    [ "$route" = /debug/error500 ] && expected=500
    for credential in missing wrong owner linked operator query; do
      case "$credential" in
        missing) status=$(curl -q -sS -o /dev/null -w '%{http_code}' --max-time 15 "$base$route") ;;
        wrong) status=$(curl -q -sS -o /dev/null -w '%{http_code}' --max-time 15 -H "Authorization: Bearer $wrong_token" "$base$route") ;;
        owner) status=$(curl -q -sS -o /dev/null -w '%{http_code}' --max-time 15 -H "Authorization: Bearer $owner_token" "$base$route") ;;
        linked) status=$(curl -q -sS -o /dev/null -w '%{http_code}' --max-time 15 -H "Authorization: Bearer $linked_token" "$base$route") ;;
        operator)
          status=$(curl -q -sS -o /dev/null -w '%{http_code}' --max-time 15 \
            -H "Authorization: Bearer $OPERATOR_ROUTES_SERVER_TOKEN" "$base$route")
          ;;
        query)
          separator='?'
          case "$route" in *\?*) separator='&' ;; esac
          status=$(curl -q -sS -o /dev/null -w '%{http_code}' --max-time 15 "$base$route${separator}token=$OPERATOR_ROUTES_SERVER_TOKEN")
          ;;
      esac
      expected_status=$expected
      case "$credential" in
        missing | wrong | query) expected_status=401 ;;
        owner | linked) expected_status=403 ;;
      esac
      if [ "$status" = "$expected_status" ]; then
        printf 'PASS: %s %s -> %s\n' "$route" "$credential" "$status"
      else
        printf 'FAIL: %s %s -> %s (expected %s)\n' "$route" "$credential" "$status" "$expected_status" >&2
        failures=$((failures + 1))
      fi
    done
  done
  unset OPERATOR_ROUTES_SERVER_TOKEN owner_token linked_token response
  [ "$failures" -eq 0 ]
}
