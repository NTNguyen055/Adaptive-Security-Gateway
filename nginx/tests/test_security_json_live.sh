#!/usr/bin/env bash
# Verify privacy-aware Gateway access logs on the LOCAL HTTPS endpoint.
# Run from repository root after deploying the v2 configuration.
set -Eeuo pipefail

compose=(docker compose --env-file .env.local -f docker-compose.dev.yml)
log_path=/usr/local/openresty/nginx/logs/security.v2.json.log
probe="asg_privacy_${$}_$(date +%s)"
path_canary="path_${probe}"
query_canary="query_${probe}"
agent_canary="agent_${probe}"
agent="Mozilla/5.0 ${agent_canary}"
headers=$(mktemp)
trap 'rm -f "$headers"' EXIT

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}

status=$(curl -ksS --noproxy '*' --resolve localhost:443:127.0.0.1 \
    --max-time 10 -A "$agent" -D "$headers" -o /dev/null \
    -w '%{http_code}' \
    "https://localhost/api/${path_canary}/?probe=${query_canary}") ||
    fail 'HTTPS request failed'
[[ "$status" == 403 ]] || fail "Expected 403, observed $status"

request_id=$(awk 'tolower($1)=="x-request-id:" {
    gsub(/\r/, "", $2); print $2
}' "$headers")
[[ "$request_id" =~ ^[a-f0-9]{32}$ ]] || fail 'Invalid or duplicate request ID'

access=""
for attempt in {1..12}; do
    if access=$(MSYS_NO_PATHCONV=1 "${compose[@]}" exec -T gateway \
        grep -F "\"request_id\":\"$request_id\"" "$log_path"); then
        break
    else
        [[ $? -eq 1 ]] || fail 'Access log read failed'
    fi
    sleep 1
done
[[ -n "$access" && "$access" != *$'\n'* ]] ||
    fail 'Missing or duplicate access evidence'

printf '%s\n' "$access" | "${compose[@]}" exec -T app python -c '
import json
import math
import re
import sys

request_id, path_canary, query_canary, agent_canary = sys.argv[1:]


def require(condition, reason):
    if not condition:
        raise SystemExit("FAIL: " + reason)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


raw = sys.stdin.read()
try:
    obj = json.loads(raw, object_pairs_hook=unique_object)
except (ValueError, TypeError):
    raise SystemExit("FAIL: invalid access JSON")

required = {
    "schema_version", "timestamp", "request_id", "method", "route_class",
    "status", "action", "reason", "risk_score", "request_time_seconds",
    "upstream_time_seconds", "ua_class", "risk_state", "decision_source",
}
require(isinstance(obj, dict) and set(obj) == required, "unexpected schema fields")
require(type(obj["schema_version"]) is int and obj["schema_version"] == 3,
        "unexpected schema version")
print("PASS: exact v3 schema without raw identity fields")

expected = {
    "request_id": request_id, "route_class": "api", "method": "GET",
    "status": 403, "action": "block", "reason": "jwt_missing",
    "ua_class": "browser", "upstream_time_seconds": "",
    "risk_state": "final", "decision_source": "security_policy",
}
for field, value in expected.items():
    require(obj.get(field) == value, "access field mismatch: " + field)
print("PASS: request ID, route, method, JWT decision and UA class")

require(all(marker not in raw for marker in (path_canary, query_canary, agent_canary)),
        "synthetic raw metadata present")
print("PASS: path, query and User-Agent canaries absent")

for field in ("risk_score", "request_time_seconds"):
    value = obj[field]
    require(type(value) in (int, float) and math.isfinite(value) and value >= 0,
            "invalid numerical field: " + field)
require(obj["risk_score"] <= 100, "risk outside expected range")
require(isinstance(obj["timestamp"], str) and re.fullmatch(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}", obj["timestamp"]),
    "invalid timestamp")
print("PASS: finite risk, latency and timestamp")
print("PASS: no upstream timing for Gateway rejection")
print("JSON security log live tests: 5 passed, 0 failed, 5 total")
' "$request_id" "$path_canary" "$query_canary" "$agent_canary" ||
    fail 'Access evidence verification failed'
