#!/usr/bin/env bash
# Shared offline Gateway test dispatcher for LOCAL and Jenkins.
# Source from a runner using Bash. No production services or credentials.

run_gateway_suites() {
    local image="$1" tests_dir="$2" lua_dir="$3" label="$4"
    shift 4

    local suite source pair fixture output summary cases failed errors total_cases
    local suites=0 invocations=0 total=0
    local lua=/asg/nginx/lua tests=/asg/nginx/tests
    local luajit=/usr/local/openresty/luajit/bin/luajit
    local resty=/usr/local/openresty/bin/resty
    local runtime
    local -a args extra_env fixtures

    printf '\n=== Gateway offline regression (%d suites) ===\n' "$#"

    for pair in "$@"; do
        suite="${pair%%:*}"
        source="${pair#*:}"
        fixtures=(default)

        if [[ "$suite" == test_waf_sqli_xss ]]; then
            fixtures=(waf_benign_corpus waf_attack_corpus waf_context_controls)
        fi

        for fixture in "${fixtures[@]}"; do
            runtime="$luajit"
            args=("$tests/$suite.lua" "$lua/$source.lua")
            extra_env=()

            case "$suite" in
                test_gateway_log_privacy)
                    args=("$tests/$suite.lua" "$lua")
                    ;;
                test_telegram_alert)
                    extra_env=(-e TELEGRAM_BOT_TOKEN=asg-ci-synthetic-token -e TELEGRAM_CHAT_ID=0)
                    ;;
                test_telegram_admission_runtime)
                    runtime="$resty"
                    extra_env=(-e TELEGRAM_BOT_TOKEN=asg-runtime-synthetic-token -e TELEGRAM_CHAT_ID=0)
                    args=(
                        -I "$lua"
                        --shdict 'telegram_alert_cache 1m'
                        --main-conf 'env TELEGRAM_BOT_TOKEN; env TELEGRAM_CHAT_ID;'
                        "$tests/$suite.lua" "$lua/$source.lua"
                    )
                    ;;
                test_waf_sqli_xss)
                    runtime="$resty"
                    args=(-I "$lua" "$tests/$suite.lua" "$lua/$source.lua" "$tests/fixtures/$fixture.json")
                    ;;
                test_waf_normalization|test_waf_inspection_safety|test_waf_resource_budget|test_waf_multipart_auth)
                    runtime="$resty"
                    args=(-I "$lua" "$tests/$suite.lua" "$lua/$source.lua")
                    ;;
                test_waf_multipart_parser)
                    runtime="$resty"
                    args=(-I "$lua" "$tests/$suite.lua")
                    ;;
                test_adaptive_policy)
                    runtime="$resty"
                    args=(-I "$lua" "$tests/$suite.lua")
                    ;;
                test_ml_window_and_cache)
                    args=("$tests/$suite.lua" "$lua/ml_window_tracker.lua" "$lua/ml_inference_client.lua")
                    ;;
                test_behavior_token)
                    runtime="$resty"
                    args=(-I "$lua" "$tests/$suite.lua" "$lua/$source.lua")
                    ;;
            esac

            printf '\n--- %s (%s) ---\n' "$suite" "$fixture"
            if ! output="$(
                MSYS_NO_PATHCONV=1 docker run --rm --pull never --network none \
                    --workdir /asg \
                    --mount "type=bind,source=$tests_dir,target=$tests,readonly" \
                    --mount "type=bind,source=$lua_dir,target=$lua,readonly" \
                    -e "LUA_PATH=$lua/?.lua;;" \
                    "${extra_env[@]}" \
                    --entrypoint "$runtime" "$image" "${args[@]}" 2>&1
            )"; then
                printf '%s\nFAIL: %s exited nonzero\n' "$output" "$suite" >&2
                return 1
            fi
            printf '%s\n' "$output"

            # WAF contracts have explicit counters; other suites retain the
            # existing last-line summary contract. Never accept zero cases.
            summary="${output##*$'\n'}"
            case "$suite" in
                test_waf_normalization|test_waf_inspection_safety|test_waf_resource_budget|test_waf_multipart_auth)
                    if [[ ! "$summary" =~ ^(NORMALIZATION|INSPECTION|RESOURCE_BUDGET|COVERAGE)[[:space:]]total=([0-9]+)[[:space:]]passed=([0-9]+)[[:space:]]failed=([0-9]+)[[:space:]]errors=([0-9]+)$ ]]; then
                        printf 'FAIL: %s has no recognized WAF summary\n' "$suite" >&2
                        return 1
                    fi
                    total_cases="${BASH_REMATCH[2]}"
                    cases="${BASH_REMATCH[3]}"
                    failed="${BASH_REMATCH[4]}"
                    errors="${BASH_REMATCH[5]}"
                    if (( 10#$failed != 0 || 10#$errors != 0 || 10#$cases != 10#$total_cases )); then
                        printf 'FAIL: %s reported failed or incomplete cases\n' "$suite" >&2
                        return 1
                    fi
                    ;;
                test_waf_multipart_parser)
                    if [[ ! "$summary" =~ ^MULTIPART_PARSER[[:space:]]total=([0-9]+)[[:space:]]passed=([0-9]+)[[:space:]]failed=([0-9]+)$ ]]; then
                        printf 'FAIL: %s has no recognized parser summary\n' "$suite" >&2
                        return 1
                    fi
                    total_cases="${BASH_REMATCH[1]}"
                    cases="${BASH_REMATCH[2]}"
                    failed="${BASH_REMATCH[3]}"
                    if (( 10#$failed != 0 || 10#$cases != 10#$total_cases )); then
                        printf 'FAIL: %s reported failed or incomplete cases\n' "$suite" >&2
                        return 1
                    fi
                    ;;
                *)
                    if [[ "$summary" =~ ([0-9]+)[[:space:]]passed,[[:space:]]([0-9]+)[[:space:]]failed ]]; then
                        cases="${BASH_REMATCH[1]}"
                        failed="${BASH_REMATCH[2]}"
                        if (( 10#$failed != 0 )); then
                            printf 'FAIL: %s reported failed cases\n' "$suite" >&2
                            return 1
                        fi
                    elif [[ "$summary" =~ ^([0-9]+)[[:space:]]+.*tests[[:space:]]PASS$ ]]; then
                        cases="${BASH_REMATCH[1]}"
                    else
                        printf 'FAIL: %s has no recognized test summary\n' "$suite" >&2
                        return 1
                    fi
                    ;;
            esac

            if (( 10#$cases == 0 )); then
                printf 'FAIL: %s reported zero test cases\n' "$suite" >&2
                return 1
            fi

            total=$((total + 10#$cases))
            invocations=$((invocations + 1))
        done

        suites=$((suites + 1))
    done

    printf '\nGateway %s regression: %d suites, %d cases PASS\n' "$label" "$suites" "$total"
    printf 'Gateway %s invocations: %d\n' "$label" "$invocations"
}
