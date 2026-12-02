#!/usr/bin/env bash
# Dedicated LOCAL lab only. No service rebuild, recreate or V3 activation.
# Usage: bash nginx/tests/test_waf_multipart_compatibility.sh
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1

upload_only=0

case "${1:-}" in
    "")
        ;;

    --upload-only)
        upload_only=1
        ;;

    *)
        printf 'Usage: %s [--upload-only]\n' "$0" >&2
        exit 2
        ;;
esac

if (( $# > 1 )); then
    printf 'Unexpected arguments\n' >&2
    exit 2
fi

cd "$(dirname "$0")/../../"
base=(docker compose --env-file .env.local -f docker-compose.dev.yml)
helper=nginx/tests/test_waf_multipart_compatibility.py
lock=./.asg-auth-e2e.lock
run="$(date +%s)-$RANDOM-$$"
client="asg-mp-$run"
client_started=0
fixture_owned=0
keys_owned=0
lock_owned=0
session=""
csrf=""
ip=""
keys=()

fail() {
    printf 'FAIL %s\n' "$1" >&2
    exit 1
}

app_helper() {
    "${base[@]}" exec -T app python - "$@" < "$helper"
}

redis_cli() {
    "${base[@]}" exec -T redis redis-cli --raw -n 0 "$@" | tr -d '\r'
}

cleanup() {
    local status=$?
    local cleanup_ok=1
    trap - EXIT INT TERM
    set +e

    if (( fixture_owned )); then
        app_helper cleanup "$run" "$session" || cleanup_ok=0
    fi

    if (( keys_owned )); then
        if [[ "$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' \
            "$client" 2>/dev/null)" == "$ip" ]]; then
            redis_cli DEL "${keys[@]}" >/dev/null || cleanup_ok=0
            [[ "$(redis_cli EXISTS "${keys[@]}")" == 0 ]] || cleanup_ok=0
        else
            echo 'CRITICAL: client IP ownership lost; Redis keys retained' >&2
            cleanup_ok=0
        fi
    fi

    if (( client_started )); then
        docker rm -f "$client" >/dev/null || cleanup_ok=0
    fi

    if (( lock_owned )); then
        if (( cleanup_ok )); then
            rm -- "$lock/multipart-run" || cleanup_ok=0
            if (( cleanup_ok )); then
                rmdir "$lock" || cleanup_ok=0
            fi
        fi
    fi

    if (( ! cleanup_ok )); then
        echo "CRITICAL: cleanup incomplete; retain lock and inspect fixture run=$run" >&2
        status=1
    fi

    if (( status == 0 )); then
        if (( upload_only == 1 )); then
            echo 'Multipart compatibility: HTTPS upload + cleanup PASS'
        else
            echo 'Multipart compatibility: differential + HTTPS upload + cleanup PASS'
        fi
    else
        echo 'Multipart compatibility: incomplete or failed' >&2
    fi

    exit "$status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# =============================================================================
# LOCAL RUNTIME GUARDS
# =============================================================================
[[ -f "$helper" && -f .env.local && -f docker-compose.dev.yml ]] || fail 'Missing LOCAL files'
[[ "$("${base[@]}" port gateway 443 | tr -d '\r')" == '127.0.0.1:443' ]] ||
    fail 'Refusing non-loopback Gateway'
for service in app gateway db redis; do
    cid="$("${base[@]}" ps -q "$service")"
    [[ -n "$cid" ]] || fail "Service missing: $service"
    [[ "$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$cid")" \
        == healthy ]] || fail "Service unhealthy: $service"
done
app_helper guard
[[ "$(redis_cli PING)" == PONG ]] || fail 'Redis DB0 unavailable'
[[ -z "$(find . -maxdepth 1 -name '.asg-a34-login-*.yml' -print)" ]] ||
    fail 'Previous authentication overlay remains'
[[ -z "$(docker ps -aq --filter name=asg-a34-auth- --filter status=running)" ]] ||
    fail 'Authentication E2E client still running'
mkdir "$lock" || fail 'Existing E2E lock: do not bypass'
lock_owned=1
printf '%s\n' "$run" > "$lock/multipart-run"

gateway_id="$("${base[@]}" ps -q gateway)"
for file in conf/nginx.conf lua/waf_multipart.lua lua/waf_sqli_xss.lua; do
    local_file="nginx/$file"
    [[ "$file" != conf/nginx.conf ]] || local_file=nginx/nginx.conf
    local_hash="$(sha256sum "$local_file" | awk '{print $1}')"
    runtime_hash="$(docker exec "$gateway_id" sha256sum \
        "/usr/local/openresty/nginx/$file" | awk '{print $1}')"
    [[ "$local_hash" == "$runtime_hash" ]] || fail "Source/runtime mismatch: $file"
done
echo 'PASS Gateway configuration and WAF parser hashes match LOCAL source'

# =============================================================================
# DIFFERENTIAL PARSER VERIFICATION
# =============================================================================
if (( upload_only == 0 )); then
    app_helper differential | docker exec -i \
        -e 'LUA_PATH=/usr/local/openresty/nginx/lua/?.lua;;' \
        "$gateway_id" /usr/local/openresty/luajit/bin/luajit -
else
    echo 'SKIP Parser differential: upload-only mode'
fi

# =============================================================================
# REAL HTTPS UPLOAD
# =============================================================================
# No login request is needed; the disposable account has an unusable password.
read -r session csrf <<< "$(app_helper tokens)"
[[ "$session" =~ ^[0-9a-f]{32}$ && "$csrf" =~ ^[0-9a-f]{32}$ ]] || fail 'Invalid fixture tokens'
app_helper preflight "$run" "$session"
fixture_owned=1
app_helper create "$run" "$session"
network="$(docker inspect "$gateway_id" --format \
    '{{range $n, $_ := .NetworkSettings.Networks}}{{println $n}}{{end}}')"
[[ "$network" == adaptive-security-local_internal ]] || fail 'Unexpected Gateway network'
docker run --pull never --rm -d --name "$client" --network "$network" \
    --entrypoint sh adaptive-security-gateway:local -c 'sleep 600' >/dev/null
client_started=1
ip="$(docker inspect "$client" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')"
[[ "$ip" =~ ^172\.20\.0\.[0-9]+$ ]] || fail 'Unexpected client IP'
keys=(
    "rrl:$ip" "rrl:$ip:seq" "rrl:$ip:/profile/update/" "rrl:$ip:/profile/update/:seq"
    "risk:v1:$ip" "risk:v1:last_seen:$ip"
)
[[ "$(redis_cli EXISTS "${keys[@]}" "blacklist:$ip" "ban:v2:ip:$ip")" == 0 ]] ||
    fail 'Synthetic client state already exists'
[[ "$(redis_cli SISMEMBER blacklist_ips "$ip")" == 0 ]] || fail 'Client IP is manually banned'
keys_owned=1
app_helper png | docker exec -i "$client" sh -c 'cat > /tmp/asg-multipart.png'

status="$(docker exec "$client" curl -k -sS --max-time 15 \
    -A 'Mozilla/5.0 ASGMultipartCompatibility' -H 'Host: localhost' \
    -H 'Origin: https://localhost' --referer https://localhost/profile/ \
    -b "sessionid=$session; csrftoken=$csrf" \
    --form-string "csrfmiddlewaretoken=$csrf" \
    --form-string 'first_name=Nguyễn' --form-string 'last_name=ASG Multipart' \
    --form-string "email=asg-mp-$run@example.invalid" \
    --form-string "username=asg_mp_${run//-/_}" \
    -F "profile_pic=@/tmp/asg-multipart.png;filename=asg-mp-$run.png;type=image/png" \
    -D /tmp/asg-multipart.headers -o /dev/null -w '%{http_code}' \
    https://gateway/profile/update/)" || fail 'HTTPS upload transport failed'

[[ "$status" == 302 ]] || fail "Expected upload HTTP 302, got $status"

headers="$(docker exec "$client" cat /tmp/asg-multipart.headers)"
request_id="$(awk 'tolower($1)=="x-request-id:" {gsub(/\r/, "", $2); print $2}' <<< "$headers")"

[[ "$request_id" =~ ^[a-fA-F0-9]{32}$ ]] || fail 'Invalid request ID'

location="$(awk 'tolower($1)=="location:" {
    gsub(/\r/, "", $2)
    print $2
}' <<< "$headers")"

printf 'DIAGNOSTIC upload request_id=%s status=%s redirect=%q\n' \
    "$request_id" "$status" "${location%%\?*}"

case "$location" in
    /profile/|https://localhost/profile/|https://localhost:443/profile/)
        echo 'PASS Expected profile redirect verified'
        ;;

    *)
        fail 'Unexpected upload redirect'
        ;;
esac

access=""
for attempt in {1..12}; do
    if access="$(docker exec "$gateway_id" grep -F "\"request_id\":\"$request_id\"" \
        /usr/local/openresty/nginx/logs/security.v2.json.log)"; then
        break
    else
        [[ $? -eq 1 ]] || fail 'Access log read error'
    fi
    sleep 1
done
[[ -n "$access" && "$access" != *$'\n'* ]] || fail 'Missing or duplicate access evidence'
printf '%s\n' "$access" | "${base[@]}" exec -T app python -c '
import json
import re
import sys

record = json.load(sys.stdin)

expected = {
    "schema_version": 3,
    "request_id": sys.argv[1],
    "route_class": "profile_update",
    "method": "POST",
    "status": 302,
}

assert all(
    record.get(key) == value
    for key, value in expected.items()
), "Access identity mismatch"

assert not {
    "client_ip",
    "path",
    "user_agent",
}.intersection(record), "Raw metadata present in access record"

assert re.fullmatch(r"[0-9]+\.[0-9]{3}", record.get("upstream_time_seconds", "")), "Missing upstream"
assert record.get("action") == "pass", "Unexpected enforcement"

print("PASS HTTPS upload correlated with upstream response")
' "$request_id" || fail 'Access evidence mismatch'

app_helper verify "$run" "$session"

[[ "$(redis_cli EXISTS "risk:v1:$ip" "risk:v1:last_seen:$ip" \
    "blacklist:$ip" "ban:v2:ip:$ip")" == 0 ]] || fail 'Unexpected reputation or ban state'

[[ "$(redis_cli SISMEMBER blacklist_ips "$ip")" == 0 ]] || fail 'Unexpected manual ban'
printf 'PASS HTTPS multipart request_id=%s; no reputation or ban state\n' "$request_id"
