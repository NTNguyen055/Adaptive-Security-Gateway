#!/usr/bin/env bash
# Repeatable WAF regression on the candidate image, without live services.
# Usage: bash tests/run-waf-regression.sh sha256:<expected-local-image-id>
set -Eeuo pipefail

if [[ $# != 1 || ! "$1" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    printf 'Usage: %s sha256:<expected-local-image-id>\n' "$0" >&2
    exit 2
fi

cd "$(dirname "${BASH_SOURCE[0]}")/.."
image=adaptive-security-gateway:local
expected="$1"
actual="$(docker image inspect "$image" --format '{{.Id}}')"

if [[ "$actual" != "$expected" ]]; then
    printf 'FAIL candidate image identity\n' >&2
    exit 1
fi

if [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]]; then
    source_dir="$(pwd -W)/nginx"
else
    source_dir="$(pwd -P)/nginx"
fi

MSYS_NO_PATHCONV=1 docker run \
    --rm \
    --pull never \
    --network none \
    -i \
    --mount "type=bind,source=$source_dir,target=/asg,readonly" \
    --entrypoint sh \
    "$image" -s <<'CONTAINER'
set -eu

lua=/usr/local/openresty/nginx/lua
resty=/usr/local/openresty/bin/resty
luajit=/usr/local/openresty/luajit/bin/luajit
export LUA_PATH="$lua/?.lua;;"

# Check every local Lua production module against the image before testing.
for file in /asg/lua/*.lua; do
    name=${file##*/}
    cmp -s "$file" "$lua/$name" || {
        printf 'FAIL source/image mismatch: %s\n' "$name" >&2
        exit 1
    }
done
for file in "$lua"/*.lua; do
    name=${file##*/}
    test -f "/asg/lua/$name" || {
        printf 'FAIL extra image Lua module: %s\n' "$name" >&2
        exit 1
    }
done
cmp -s /asg/nginx.conf /usr/local/openresty/nginx/conf/nginx.conf || {
    printf 'FAIL nginx.conf source/image mismatch\n' >&2
    exit 1
}
printf 'PASS Gateway production Lua/config source-image match\n'

for fixture in waf_benign_corpus waf_attack_corpus waf_context_controls; do
    printf '\n=== %s ===\n' "$fixture"
    "$resty" -I "$lua" /asg/tests/test_waf_sqli_xss.lua \
        "$lua/waf_sqli_xss.lua" "/asg/tests/fixtures/$fixture.json"
done

for suite in normalization inspection_safety resource_budget multipart_auth; do
    printf '\n=== WAF %s ===\n' "$suite"
    "$resty" -I "$lua" "/asg/tests/test_waf_$suite.lua" "$lua/waf_sqli_xss.lua"
done

printf '\n=== WAF multipart parser ===\n'
"$resty" -I "$lua" /asg/tests/test_waf_multipart_parser.lua

printf '\n=== WAF reputation isolation ===\n'
"$luajit" /asg/tests/test_waf_reputation_isolation.lua "$lua/risk_engine.lua"

printf '\nWAF FINAL REGRESSION: 9 invocations PASS\n'
CONTAINER
