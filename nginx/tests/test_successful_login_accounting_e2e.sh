#!/usr/bin/env bash
# LOCAL-only HTTPS authentication, WAF and Login Accounting V3 integration.
# Creates an isolated test user in LOCAL MySQL; removes it on EXIT.
# Temporarily enables V3 and Shadow logging; restores base Compose on EXIT.
# Requires a dedicated LOCAL lab without concurrent traffic or maintenance.
# Never run against production or a shared environment.
set -Eeuo pipefail
export MSYS_NO_PATHCONV=1

cd "$(dirname "$0")/../../"
base=(docker compose --env-file .env.local -f docker-compose.dev.yml)
# Create the overlay only AFTER local runtime guards pass, and register its
# cleanup before any file or runtime resource is created.
overlay=''
lock_dir='./.asg-auth-e2e.lock'
lock_acquired=0
test_compose=()
client="asg-a34-auth-$(date +%s)-${RANDOM}-$$"
client_started=0
ip=""
needs_rollback=0
user_create_attempted=0
owned_keys=0
user_id=""
keys=()
passed=0
email="asg-a34-$(date +%s)-$RANDOM@example.invalid"
username="asg_a34_$(date +%s)_$RANDOM"
credential_marker="asg-credential-$(date +%s)-$RANDOM"
password="${credential_marker}-alert(1)-A9!"

# =============================================================================
# EVIDENCE VERIFICATION
# =============================================================================

pass() {
    printf 'PASS  %s\n' "$1"
    passed=$((passed + 1))
}

fail() {
    printf 'FAIL  %s\n' "$1" >&2
    exit 1
}

redis_cli() {
    "${base[@]}" exec -T redis redis-cli --raw -n 0 "$@" | tr -d '\r'
}

verify_access() {
    local label="$1"
    local request_id="$2"
    local path="$3"
    local expected="$4"
    local mode="$5"
    local access="$6"

    # Decode JSON structurally; never infer missing upstream from a substring.
    # Nginx escape=json emits an empty string for a not_found variable.
    printf '%s\n' "$access" | "${base[@]}" exec -T app python -c '
import json
import re
import sys

label, request_id, path, status, mode = sys.argv[1:]

def reject(reason):
    print(f"DIAGNOSTIC {label} request_id={request_id} {reason}", file=sys.stderr)
    sys.exit(1)

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result

try:
    record = json.load(sys.stdin, object_pairs_hook=unique_object)
except (ValueError, TypeError):
    reject("invalid access JSON")

if not isinstance(record, dict):
    reject("access JSON is not an object")

route_classes = {
    "/login/": "login",
    "/doLogin/": "dologin",
}

if path not in route_classes:
    reject("unexpected authentication route")

method = "GET" if path == "/login/" else "POST"

checks = {
    "schema_version": 3,
    "request_id": request_id,
    "route_class": route_classes[path],
    "status": int(status),
    "method": method,
}

if {"client_ip", "path", "user_agent"}.intersection(record):
    reject("raw metadata present in access record")

for field, expected in checks.items():
    if record.get(field) != expected:
        reject(f"access field mismatch: {field}")

upstream = record.get("upstream_time_seconds")
if not isinstance(upstream, str):
    reject("upstream field absent or not a string")

if upstream == "":
    classification = "absent"
elif re.fullmatch(r"[0-9]+\.[0-9]{3}", upstream):
    classification = "single_response"
else:
    classification = "unexpected"

print(f"DIAGNOSTIC {label} request_id={request_id} upstream={classification}")

if mode == "forward":
    if classification != "single_response":
        reject("expected a single upstream response time")
elif mode in ("waf", "inspection"):
    if classification != "absent":
        reject("expected no upstream state in escape=json log")
    if mode == "waf":
        if record.get("action") != "block" or record.get("reason") != "waf_xss":
            reject("WAF action or reason mismatch")
else:
    reject("unknown verification mode")
' "$label" "$request_id" "$path" "$expected" "$mode" ||
        fail "$label: access evidence verification failed"
}

shadow_field_matches() {
    local record="$1"
    local field="$2"
    local expected="$3"
    local pattern="(^|[[:space:]])${field}=${expected}([[:space:],]|$)"

    [[ "$record" =~ $pattern ]]
}

verify_evidence() {
    local label="$1"
    local headers="$2"
    local path="$3"
    local route="$4"
    local expected="$5"
    local mode="$6"

    local request_id=""
    local access=""
    local shadow=""
    local gateway_output=""
    local header_output=""
    local grep_status=0
    local attempt

    printf 'CHECK %s: collecting HTTP and security evidence\n' "$label"

    docker exec "$client" test -s "$headers" ||
        fail "$label: response headers missing or empty"
    header_output="$(docker exec "$client" cat "$headers")" ||
        fail "$label: cannot read response headers"

    request_id="$(awk 'tolower($1) == "x-request-id:" {
        gsub(/\r/, "", $2)
        print $2
    }' <<< "$header_output")"

    [[ "$request_id" =~ ^[a-fA-F0-9]{32}$ ]] ||
        fail "$label: invalid or duplicate request ID"

    printf 'DIAGNOSTIC %s request_id=%s\n' "$label" "$request_id"

    if grep -qiE '^X-Login-(Status|Accounting|Alert):' <<< "$header_output"; then
        fail "$label: internal header leakage"
    else
        [[ $? -eq 1 ]] || fail "$label: header scan failed"
    fi

    # Access logs are buffered. Only grep exit 1 is a retryable missing match.
    for attempt in {1..12}; do
        if access="$(docker exec "$gateway_id" grep -F \
            "\"request_id\":\"$request_id\"" \
            /usr/local/openresty/nginx/logs/security.v2.json.log)"; then
            break
        else
            grep_status=$?
            [[ "$grep_status" -eq 1 ]] || fail "$label: access log scan failed"
        fi

        sleep 1
    done

    [[ -n "$access" && "$access" != *$'\n'* ]] ||
        fail "$label: missing or duplicate access evidence"

    verify_access "$label" "$request_id" "$path" "$expected" "$mode" "$access"

    # error.log is linked to /dev/stderr. Never open it for reading.
    gateway_output="$(docker logs "$gateway_id" 2>&1)" ||
        fail "$label: cannot retrieve Gateway container logs"

    # Match the trusted Shadow message and remove Nginx's appended client context.
    shadow="$(awk -v id="$request_id" '
        /\[SECURITY_SHADOW\](\[INSPECTION\])? route=/ &&
        index($0, " request_id=" id " ") {
            sub(/^.*\[SECURITY_SHADOW\]/, "[SECURITY_SHADOW]", $0)
            sub(/, client:.*/, "", $0)
            print
        }
    ' <<< "$gateway_output")"

    [[ -n "$shadow" && "$shadow" != *$'\n'* ]] ||
        fail "$label: missing or duplicate shadow evidence"

    if ! shadow_field_matches "$shadow" route "$route"; then
        local actual_route="unknown"

        if [[ "$shadow" =~ [[:space:]]route=(assets|login|dologin|admin|main)([[:space:],]|$) ]]; then
            actual_route="${BASH_REMATCH[1]}"
        fi

        printf 'DIAGNOSTIC %s expected_route=%s actual_route=%s\n' \
            "$label" "$route" "$actual_route"
        fail "$label: unexpected shadow route"
    fi

    shadow_field_matches "$shadow" final_http "$expected" ||
        fail "$label: shadow final HTTP status mismatch"

    case "$mode" in
        forward)
            [[ "$shadow" == '[SECURITY_SHADOW] route='* ]] &&
                shadow_field_matches "$shadow" partial false &&
                shadow_field_matches "$shadow" errors 0 &&
                shadow_field_matches "$shadow" policy_status forward ||
                fail "$label: incomplete WAF observation"
            ;;

        waf)
            [[ "$shadow" == '[SECURITY_SHADOW] route='* ]] &&
                shadow_field_matches "$shadow" policy_reason waf_xss &&
                shadow_field_matches "$shadow" policy_status 403 &&
                shadow_field_matches "$shadow" legacy_status 403 &&
                shadow_field_matches "$shadow" status_diff false &&
                shadow_field_matches "$shadow" action_diff false &&
                shadow_field_matches "$shadow" partial false &&
                shadow_field_matches "$shadow" errors 0 ||
                fail "$label: inconsistent shadow decision"
            ;;

        inspection)
            [[ "$shadow" == '[SECURITY_SHADOW][INSPECTION] route='* ]] &&
                shadow_field_matches "$shadow" expected_status "$expected" &&
                shadow_field_matches "$shadow" partial true &&
                shadow_field_matches "$shadow" policy_evaluated false &&
                shadow_field_matches "$shadow" correlator_eligible false ||
                fail "$label: incorrect inspection observation"
            ;;

        *)
            fail "$label: unknown verification mode"
            ;;
    esac

    printf 'EVIDENCE %s request_id=%s status=%s mode=%s\n' \
        "$label" "$request_id" "$expected" "$mode"
    pass "$label: HTTP and security evidence verified"
}

flag() {
    "${base[@]}" exec -T app python -c \
        'from django.conf import settings; print(settings.LOGIN_ACCOUNTING_ENABLED)' \
        | tr -d '\r\n'
}

cleanup() {
    local status=$?
    local cleanup_failed=0
    local remaining=''
    local cleanup_ip=''
    trap - EXIT INT TERM
    set +e

    # Keep the synthetic IP reserved until its owned Redis keys are removed.
    # If the client disappeared, the address may have been reassigned: do not
    # delete IP-scoped keys. Leave them to expire and require manual review.
    if (( owned_keys == 1 && ${#keys[@]} > 0 )); then
        cleanup_ip="$(docker inspect "$client" --format \
            '{{if .State.Running}}{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}{{end}}' \
            2>/dev/null)"
        if [[ $? -ne 0 || -z "$ip" || "$cleanup_ip" != "$ip" ]]; then
            echo 'CRITICAL: Synthetic IP no longer reserved; Redis cleanup skipped' >&2
            cleanup_failed=1
        else
            redis_cli DEL "${keys[@]}" >/dev/null 2>&1 || {
                echo 'CRITICAL: Failed to remove owned Redis test keys' >&2
                cleanup_failed=1
            }
            remaining="$(redis_cli EXISTS "${keys[@]}")"
            if [[ $? -ne 0 || "$remaining" != 0 ]]; then
                echo 'CRITICAL: Owned Redis test keys could not be verified absent' >&2
                cleanup_failed=1
            fi
        fi
    fi

    # The test owns this exact synthetic container name; no broad pruning.
    if (( client_started == 1 )); then
        docker rm -f "$client" >/dev/null 2>&1 || {
            echo 'CRITICAL: Failed to remove synthetic Docker client' >&2
            cleanup_failed=1
        }
    fi

    if (( needs_rollback == 1 )); then
        echo '=== Restore local LOGIN_ACCOUNTING_ENABLED=False ==='
        "${base[@]}" up -d --no-deps --force-recreate --wait app || cleanup_failed=1
        "${base[@]}" up -d --no-deps --force-recreate --wait gateway || cleanup_failed=1
        [[ "$(flag)" == False ]] || {
            echo 'CRITICAL: Local Login Accounting V3 rollback not verified' >&2
            cleanup_failed=1
        }
    fi

    # A shell/transport failure after CREATE can hide stdout user_id. Look up
    # only the unique synthetic username+email+role; never delete by prefix.
    if (( user_create_attempted == 1 )); then
        "${base[@]}" exec -T \
            -e "ASG_A34_ID=$user_id" \
            -e "ASG_A34_EMAIL=$email" \
            -e "ASG_A34_NAME=$username" \
            app python manage.py shell -c '
import os
from django.contrib.auth import get_user_model
name = os.environ["ASG_A34_NAME"]
mail = os.environ["ASG_A34_EMAIL"]
assert name.startswith("asg_a34_")
assert mail.startswith("asg-a34-") and mail.endswith("@example.invalid")
qs = get_user_model().objects.filter(
    username=name,
    email=mail,
    user_type="1",
)
assert qs.count() <= 1, "Ambiguous synthetic user: refusing cleanup"
if qs.exists():
    actual_id = qs.values_list("pk", flat=True).get()
    expected_id = os.environ.get("ASG_A34_ID", "")
    if expected_id:
        assert expected_id.isdecimal() and actual_id == int(expected_id), (
            "Fixture ID mismatch: refusing cleanup"
        )
    qs.delete()
print("LOCAL A3.4 SYNTHETIC ACCOUNT: REMOVED OR ABSENT")
' || {
            echo 'CRITICAL: Synthetic account cleanup failed; inspect exact fixture' >&2
            cleanup_failed=1
        }
    fi

    if (( cleanup_failed == 0 )) && [[ -n "$overlay" ]]; then
        rm -f -- "$overlay" || cleanup_failed=1
    fi
    if (( lock_acquired == 1 && cleanup_failed == 0 )); then
        rmdir -- "$lock_dir" || cleanup_failed=1
    fi
    if (( cleanup_failed != 0 )); then
        echo 'CRITICAL: Cleanup incomplete; retained recovery artifacts where possible' >&2
        status=1
    fi
    if (( status == 0 )); then
        printf '\nAuthentication WAF + V3 HTTPS E2E: %d passed, 0 failed\n' "$passed"
    else
        echo 'Authentication WAF + V3 HTTPS E2E failed; verify local rollback and fixture cleanup' >&2
    fi
    exit "$status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

[[ -f .env.local && -f docker-compose.dev.yml ]] || fail 'Missing local stack'

# Atomic, repository-local lock. A stale lock must be reviewed manually.
mkdir -- "$lock_dir" 2>/dev/null ||
    fail 'E2E lock exists or cannot be created; check previous run before retrying'
lock_acquired=1

if compgen -G './.asg-a34-login-*.yml' >/dev/null; then
    fail 'Previous E2E overlay exists; verify rollback and cleanup first'
fi

# No service or data mutations until the local runtime guards pass.
port="$("${base[@]}" port gateway 443 2>/dev/null | tr -d '\r')" \
    || fail 'Cannot inspect local Gateway HTTPS binding'
[[ "$port" == '127.0.0.1:443' ]] \
    || fail "Refusing non-loopback Gateway HTTPS binding: $port"
for service in app gateway db redis; do
    cid="$("${base[@]}" ps -q "$service")" || fail "Cannot inspect $service"
    [[ -n "$cid" ]] || fail "Local service not running: $service"
    health="$(docker inspect -f \
        '{{if .State.Health}}{{.State.Health.Status}}{{else}}missing-healthcheck{{end}}' \
        "$cid")" || fail "Cannot inspect health for $service"
    [[ "$health" == healthy ]] || fail "Unhealthy local service $service: $health"
done

runtime="$("${base[@]}" exec -T app python manage.py shell -c '
import os
from django.conf import settings
safe = (
    os.environ.get("APP_ENV") == "local"
    and os.environ.get("DJANGO_SETTINGS_MODULE") == "docappsystem.settings_local"
    and settings.DEBUG is False
    and settings.LOGIN_ACCOUNTING_ENABLED is False
    and settings.DATABASES["default"]["HOST"] == "db"
    and settings.USE_X_FORWARDED_HOST is False
    and settings.USE_X_FORWARDED_PORT is False
    and settings.CSRF_TRUSTED_ORIGINS == []
)
print("SAFE_LOCAL_V3" if safe else "UNSAFE")
' | tr -d '\r\n')" || fail 'Cannot inspect Django local runtime'

[[ "$runtime" == SAFE_LOCAL_V3 ]] || fail 'Refusing unsafe Django runtime'

[[ $(flag) == False ]] || fail 'Existing app must have V3 OFF initially'
[[ $(redis_cli PING) == PONG ]] || fail 'Redis DB0 not ready'
base_flag="$("${base[@]}" run --rm -T --no-deps app python -c \
    'from django.conf import settings; print(settings.LOGIN_ACCOUNTING_ENABLED)' \
    | tail -n1 | tr -d '\r\n')"
[[ "$base_flag" == False ]] || fail 'Base Compose must keep V3 OFF'
pass 'Feature flag OFF in base runtime and rollback configuration'
pass 'Loopback HTTPS, healthy services and safe local runtime verified'

overlay="$(mktemp ./.asg-a34-login-XXXXXX.yml)" || fail 'Cannot create local overlay'
test_compose=(docker compose --env-file .env.local \
    -f docker-compose.dev.yml -f "$overlay")

cat > "$overlay" <<'YAML'
services:
  app:
    environment:
      LOGIN_ACCOUNTING_ENABLED: "true"

  gateway:
    environment:
      SECURITY_SHADOW_ENABLED: "true"
      SECURITY_SHADOW_LOG_ALL: "true"
      SECURITY_CORRELATOR_SHADOW_ENABLED: "false"
      TELEGRAM_BOT_TOKEN: ""
      TELEGRAM_CHAT_ID: ""
YAML

"${test_compose[@]}" config -q || fail 'Invalid local override configuration'
needs_rollback=1
"${test_compose[@]}" up -d --no-deps --force-recreate --wait app
"${test_compose[@]}" up -d --no-deps --force-recreate --wait gateway
[[ $(flag) == True ]] || fail 'V3 was not enabled for local test'
pass 'Isolated local V3 activated'

gateway_id="$("${test_compose[@]}" ps -q gateway)"
[[ -n "$gateway_id" ]] || fail 'Gateway container ID missing'

# Verify the exact LOCAL source is deployed before sending test requests.
for file in nginx.conf lua/waf_sqli_xss.lua lua/waf_multipart.lua lua/security_shadow.lua; do
    runtime_path="/usr/local/openresty/nginx/$file"
    if [[ "$file" == nginx.conf ]]; then
        runtime_path='/usr/local/openresty/nginx/conf/nginx.conf'
    fi
    source_hash="$(sha256sum "nginx/$file" | awk '{print $1}')" ||
        fail "Cannot hash LOCAL source: $file"
    runtime_hash="$(docker exec "$gateway_id" sha256sum "$runtime_path" | awk '{print $1}')" ||
        fail "Cannot hash running Gateway source: $file"
    [[ "$source_hash" =~ ^[a-f0-9]{64}$ && "$source_hash" == "$runtime_hash" ]] ||
        fail "Gateway source/runtime mismatch: $file"
done
pass 'Gateway configuration and WAF/Shadow module hashes match LOCAL source'

network="$(docker inspect "$gateway_id" --format \
    '{{range $n, $_ := .NetworkSettings.Networks}}{{println $n}}{{end}}' | head -n1)"
[[ -n "$network" ]] || fail 'Cannot find gateway network'
docker run --rm -d --name "$client" --network "$network" \
    --entrypoint sh adaptive-security-gateway:local -c 'sleep 600' >/dev/null
client_started=1
ip="$(docker inspect "$client" --format \
    '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')"
[[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'Invalid client IP'

# Exact HMAC namespace: do not delete existing or unknown Redis keys.
raw_keys="$("${test_compose[@]}" exec -T app python -c \
    '
import sys
from docappsystem.login_accounting import LoginAccounting

print("\n".join(LoginAccounting()._keys(sys.argv[1], sys.argv[2], "unused")))
' \
    "$ip" "$email" | tr -d '\r')" || fail 'Could not derive HMAC keys'

while IFS= read -r key; do
    [[ -z "$key" || "$key" == bf:v3:req:* ]] && continue
    keys+=("$key")
done <<< "$raw_keys"

[[ ${#keys[@]} -eq 7 ]] || fail 'Unexpected V3 Redis key count'
expected_prefixes=(
    bf:v3:acct_fail:
    bf:v3:pair_fail:
    bf:v3:active:
    bf:v3:source_targets:
    bf:v3:acct_gate:
    bf:v3:pair_gate:
    bf:v3:success:
)
for index in "${!expected_prefixes[@]}"; do
    prefix="${expected_prefixes[$index]}"
    [[ "${keys[$index]}" == "$prefix"* ]] ||
        fail 'Unexpected V3 Redis key namespace or order'
    digest="${keys[$index]#"$prefix"}"
    [[ "$digest" =~ ^[0-9a-f]+$ ]] || fail 'Invalid V3 Redis key digest'
done

keys+=(
    "risk:v1:$ip"
    "risk:v1:last_seen:$ip"
    "brute_force:fail:$ip"
    "brute_force:history:$ip"
    "brute_force:success:$ip"
    "rrl:$ip"
    "rrl:$ip:seq"
    "rrl:$ip:/doLogin/"
    "rrl:$ip:/doLogin/:seq"
    "rrl:$ip:/profile/"
    "rrl:$ip:/profile/:seq"
)

[[ $(redis_cli EXISTS "${keys[@]}" "blacklist:$ip" "ban:v2:ip:$ip") == 0 ]] || \
    fail 'Synthetic test IP/email namespace already has state'

[[ $(redis_cli SISMEMBER blacklist_ips "$ip") == 0 ]] || \
    fail 'Client IP already manually banned'
owned_keys=1

pass 'Synthetic account and source Redis state absent before test'

# Create one disposable LOCAL test account. Never use a real email/password.
# Track creation *before* invoking Django, even if stdout is lost after COMMIT.
user_create_attempted=1
user_id="$("${test_compose[@]}" exec -T \
    -e "ASG_A34_EMAIL=$email" -e "ASG_A34_NAME=$username" \
    -e "ASG_A34_PASS=$password" \
    app python manage.py shell -c '
import os
from django.contrib.auth import get_user_model
User = get_user_model()
name, mail = os.environ["ASG_A34_NAME"], os.environ["ASG_A34_EMAIL"]
assert not User.objects.filter(username=name).exists()
assert not User.objects.filter(email=mail).exists()
u = User.objects.create_user(
    username=name, email=mail, password=os.environ["ASG_A34_PASS"],
    user_type="1", is_active=True,
)
print(u.pk)
' | tr -d '\r\n')" || fail 'Cannot create isolated local test user'
[[ "$user_id" =~ ^[1-9][0-9]*$ ]] || fail 'Invalid synthetic user ID'
pass 'Isolated valid user created in local Django database'

docker exec "$client" curl -kfsS --max-time 12 \
    -A 'Mozilla/5.0 A34-local-test' -H 'Host: localhost' \
    -c /tmp/a34-cookies -b /tmp/a34-cookies \
    -D /tmp/a34-login.headers \
    -o /tmp/a34-login.html https://gateway/login/ || \
    fail 'Cannot GET CSRF login form'

csrf="$(docker exec "$client" grep -o \
    'name="csrfmiddlewaretoken" value="[^"]*"' /tmp/a34-login.html \
    | sed -E 's/.*value="([^"]*)".*/\1/' | head -n1)"
[[ -n "$csrf" ]] || fail 'Django CSRF token missing'

pass 'Valid Django CSRF token acquired'

verify_evidence \
    AUTH-01 /tmp/a34-login.headers \
    /login/ login 200 forward

# A forged X-Real-IP from the client must be overwritten by the Gateway.
status="$(docker exec "$client" curl -k -sS --max-time 15 \
    -D /tmp/a34-result.headers -o /dev/null -w '%{http_code}' \
    -A 'Mozilla/5.0 A34-local-test' -H 'Host: localhost' \
    -H 'X-Real-IP: 203.0.113.77' \
    -H 'Origin: https://localhost' --referer https://localhost/login/ \
    -b /tmp/a34-cookies -c /tmp/a34-cookies \
    --data-urlencode "email=$email" \
    --data-urlencode "password=$password" \
    --data-urlencode "csrfmiddlewaretoken=$csrf" \
    https://gateway/doLogin/)" || fail 'Login POST failed at transport layer'

[[ "$status" == 302 ]] || fail "Expected successful login 302, got HTTP $status"

verify_evidence \
    AUTH-02 /tmp/a34-result.headers \
    /doLogin/ dologin 302 forward

if ! docker exec "$client" grep -q $'\tsessionid\t' /tmp/a34-cookies; then
    fail 'Valid Django session cookie not issued'
fi

profile="$(docker exec "$client" curl -k -sS --max-time 12 \
    -A 'Mozilla/5.0 A34-local-test' -H 'Host: localhost' \
    -b /tmp/a34-cookies -c /tmp/a34-cookies \
    -o /dev/null -w '%{http_code}' https://gateway/profile/)" || \
    fail 'Authenticated profile request failed'

[[ "$profile" == 200 ]] || fail "Authenticated profile expected 200, got $profile"
pass 'AUTH-03: Django session created and authenticated profile accessible'

success_key=""
for key in "${keys[@]}"; do
    [[ "$key" == bf:v3:success:* ]] && success_key="$key"
done

[[ -n "$success_key" ]] || fail 'V3 success key missing from derived list'

[[ "$(redis_cli EXISTS "$success_key")" == 1 ]] || \
    fail 'Redis V3 success finalization marker not committed'
[[ "$(redis_cli EXISTS "${keys[0]}" "${keys[1]}")" == 0 ]] || \
    fail 'Successful login incorrectly incremented failed counters'
pass 'Redis V3 success marker exists without failed-login counters'

# Re-acquire CSRF after successful authentication (Django rotates it).
docker exec "$client" curl -kfsS --max-time 12 \
    -A 'Mozilla/5.0 A34-local-test' -H 'Host: localhost' \
    -b /tmp/a34-cookies -c /tmp/a34-cookies \
    -o /tmp/a34-login.html https://gateway/login/ || \
    fail 'Could not refresh CSRF token after login'
csrf_after="$(docker exec "$client" grep -o \
    'name="csrfmiddlewaretoken" value="[^"]*"' /tmp/a34-login.html \
    | sed -E 's/.*value="([^"]*)".*/\1/' | head -n1)"
[[ -n "$csrf_after" ]] || fail 'Refreshed CSRF token missing'

# This failed request must be counted for the real Docker peer IP, not the
# forged X-Real-IP supplied by the client. A successful login alone cannot
# establish this because success does not write a per-IP pair counter.
wrong_status="$(docker exec "$client" curl -k -sS --max-time 15 \
    -o /dev/null -w '%{http_code}' \
    -A 'Mozilla/5.0 A34-local-test' -H 'Host: localhost' \
    -H 'X-Real-IP: 203.0.113.77' \
    -H 'Origin: https://localhost' --referer https://localhost/login/ \
    -b /tmp/a34-cookies -c /tmp/a34-cookies \
    -D /tmp/a34-wrong.headers \
    --data-urlencode "email=$email" \
    --data-urlencode 'password=wrong-a34-test-only' \
    --data-urlencode "csrfmiddlewaretoken=$csrf_after" \
    https://gateway/doLogin/)" || fail 'Failed-login source trust probe failed'

[[ "$wrong_status" == 302 ]] || fail 'Failed-login trust probe did not reach Django'

verify_evidence \
    AUTH-04 /tmp/a34-wrong.headers \
    /doLogin/ dologin 302 forward

spoof_pair="$("${test_compose[@]}" exec -T app python -c \
    '
import sys
from docappsystem.login_accounting import LoginAccounting

print(LoginAccounting()._keys(sys.argv[1], sys.argv[2], "unused")[1])
' \
    '203.0.113.77' "$email" | tr -d '\r\n')"

[[ "$(redis_cli GET "${keys[1]}")" == 1 ]] || \
    fail 'Real peer IP did not receive failed-login pair accounting'

[[ "$(redis_cli EXISTS "$spoof_pair")" == 0 ]] || \
    fail 'Forged client X-Real-IP affected accounting'

[[ "$(redis_cli EXISTS "blacklist:$ip" "ban:v2:ip:$ip")" == 0 ]] || \
    fail 'Account guessing unexpectedly caused IP ban'

pass 'Gateway overwrites forged X-Real-IP; failed login binds to real peer IP'


# =============================================================================
# AUTHENTICATION WAF ENFORCEMENT
# =============================================================================

[[ "$(redis_cli GET "${keys[0]}")" == 1 ]] ||
    fail 'Expected exactly one account failure'

[[ "$(redis_cli GET "${keys[1]}")" == 1 ]] ||
    fail 'Expected exactly one source/account failure'

# AUTH-07: malformed multipart must be rejected before Django.
status="$(docker exec "$client" curl -k -sS --max-time 15 \
    -D /tmp/asg-auth07.headers \
    -A 'Mozilla/5.0 ASG-local-verification' \
    -H 'Host: localhost' \
    -H 'Content-Type: multipart/form-data' \
    --data-binary "email=$email" \
    -o /dev/null -w '%{http_code}' \
    https://gateway/doLogin/)"

[[ "$status" == 400 ]] ||
    fail "AUTH-07: expected 400, got $status"

verify_evidence \
    AUTH-07 /tmp/asg-auth07.headers \
    /doLogin/ dologin 400 inspection

# AUTH-05: synthetic XSS signature in login query.
status="$(docker exec "$client" curl -k -sS --max-time 15 \
    -D /tmp/asg-auth05.headers \
    -A 'Mozilla/5.0 ASG-local-verification' \
    -H 'Host: localhost' \
    --get --data-urlencode 'note=alert(1)' \
    -o /dev/null -w '%{http_code}' \
    https://gateway/login/)"

[[ "$status" == 403 ]] ||
    fail "AUTH-05: expected 403, got $status"

verify_evidence \
    AUTH-05 /tmp/asg-auth05.headers \
    /login/ login 403 waf

# AUTH-06: synthetic XSS signature in a non-credential form field.
status="$(docker exec "$client" curl -k -sS --max-time 15 \
    -D /tmp/asg-auth06.headers \
    -A 'Mozilla/5.0 ASG-local-verification' \
    -H 'Host: localhost' \
    -H 'Origin: https://localhost' \
    --referer https://localhost/login/ \
    -b /tmp/a34-cookies \
    --data-urlencode "email=$email" \
    --data-urlencode 'password=wrong-a34-test-only' \
    --data-urlencode "csrfmiddlewaretoken=$csrf_after" \
    --data-urlencode 'note=alert(1)' \
    -o /dev/null -w '%{http_code}' \
    https://gateway/doLogin/)"

[[ "$status" == 403 ]] ||
    fail "AUTH-06: expected 403, got $status"

verify_evidence \
    AUTH-06 /tmp/asg-auth06.headers \
    /doLogin/ dologin 403 waf

# =============================================================================
# ACCOUNTING AND PRIVACY INVARIANTS
# =============================================================================

[[ "$(redis_cli GET "${keys[0]}")" == 1 ]] ||
    fail 'AUTH-08: account failure counter changed'

[[ "$(redis_cli GET "${keys[1]}")" == 1 ]] ||
    fail 'AUTH-08: pair failure counter changed'

[[ "$(redis_cli EXISTS "brute_force:fail:$ip")" == 0 ]] ||
    fail 'AUTH-08: unexpected legacy failed-login counter'

pass 'AUTH-08: Gateway rejections did not count as failed logins'

# Only an explicit grep no-match from the container is success. A Docker
# transport failure must not be mistaken for grep exit 1.
if docker exec "$gateway_id" sh -c '
    grep -Fqi -- "$1" /usr/local/openresty/nginx/logs/security.v2.json.log
    case $? in
        0) exit 10 ;;
        1) exit 0 ;;
        *) exit 20 ;;
    esac
' sh "$credential_marker"; then
    :
else
    scan_status=$?
    if [[ "$scan_status" -eq 10 ]]; then
        fail 'AUTH-09: credential marker detected in access log'
    fi
    fail 'AUTH-09: access log scan failed'
fi

# Check Gateway stdout and stderr through Docker.
gateway_output="$(docker logs "$gateway_id" 2>&1)" ||
    fail 'AUTH-09: cannot retrieve Gateway container logs'

if grep -Fqi -- "$credential_marker" <<< "$gateway_output"; then
    fail 'AUTH-09: credential marker detected in container logs'
else
    [[ $? -eq 1 ]] ||
        fail 'AUTH-09: container log scan failed'
fi

pass 'AUTH-09: credential marker absent from Gateway logs'

[[ "$(redis_cli EXISTS "blacklist:$ip" "ban:v2:ip:$ip")" == 0 ]] ||
    fail 'AUTH-10: unexpected IP ban'

[[ "$(redis_cli SISMEMBER blacklist_ips "$ip")" == 0 ]] ||
    fail 'AUTH-10: unexpected manual ban membership'

pass 'AUTH-10: no IP ban generated; checked internal headers absent'
