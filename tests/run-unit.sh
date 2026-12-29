#!/usr/bin/env bash
# Gateway/Django repeatable offline unit regression suite (Windows Git Bash friendly).
# Usage: bash tests/run-unit.sh [gateway|django|all]
# Tests do not write to live Redis or MySQL. Django uses an isolated SQLite DB.
set -Eeuo pipefail

mode="${1:-all}"
case "$mode" in
  gateway|django|all) ;;
  *) printf 'Usage: bash tests/run-unit.sh [gateway|django|all]\n' >&2; exit 2 ;;
esac

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

compose=(docker compose --env-file .env.local -f docker-compose.dev.yml)

source "$repo_root/tests/ci/gateway-suite-runtime.sh"

gateway_suite() {
  local pairs=(
    'test_ip_blacklist:ip_blacklist'
    'test_ip_ban_authorizer:ip_ban_authorizer'
    'test_ip_ban_issuer:ip_ban_issuer'
    'test_security_correlator:security_correlator'
    'test_security_policy:security_policy'
    'test_security_shadow:security_shadow'
    'test_security_signal_adapter:security_signal_adapter'
    'test_telegram_alert:telegram_alert'
    'test_brute_force_login:brute_force_login'
    'test_jwt_auth:jwt_auth'
    'test_metrics_labels:metrics_labels'
    'test_rate_limit:rate_limit'
    'test_rate_limit_redis:rate_limit_redis'
    'test_rate_only_guard:risk_engine'
    'test_risk_engine:risk_engine'
    'test_risk_request_isolation:risk_engine'
    'test_behavior_history_decay:behavior_history_decay'
    'test_risk_decision_contract:security_policy'
    'test_gateway_fault_guard:gateway_fault_guard'
    'test_security_terminal:security_terminal'
    'test_behavior_observer:behavior_observer'
    'test_gateway_log_privacy:xff_guard'
    'test_telegram_admission_runtime:telegram_alert'
    'test_waf_inspection_safety:waf_sqli_xss'
    'test_waf_multipart_auth:waf_sqli_xss'
    'test_waf_multipart_parser:waf_multipart'
    'test_waf_normalization:waf_sqli_xss'
    'test_waf_reputation_isolation:risk_engine'
    'test_waf_resource_budget:waf_sqli_xss'
    'test_waf_sqli_xss:waf_sqli_xss'
    'test_behavior_capture:behavior_capture'
    'test_behavior_token:behavior_token'
    'test_ml_window_and_cache:ml_window_tracker'
    'test_adaptive_policy:adaptive_policy'
  )

  local source_root

  if [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]]; then
    source_root="$(pwd -W)"
  else
    source_root="$(pwd -P)"
  fi

  run_gateway_suites \
    "adaptive-security-gateway:local" \
    "$source_root/nginx/tests" \
    "$source_root/nginx/lua" \
    "LOCAL" \
    "${pairs[@]}"
}

django_suite() {
  printf '\n=== Django isolated unit regression (in-memory SQLite) ===\n'
  # --no-deps means this command neither starts nor changes Redis / MySQL services.
  # --settings overrides the app service's default DJANGO_SETTINGS_MODULE.
  MSYS_NO_PATHCONV=1 "${compose[@]}" run --rm --no-deps \
    -v "./docappsystem/docappsystem/tests:/app/docappsystem/tests:ro" \
    -v "./docappsystem/docappsystem/settings_test.py:/app/docappsystem/settings_test.py:ro" app \
    python manage.py test docappsystem.tests \
      --settings=docappsystem.settings_test --noinput --verbosity=1
  printf 'Django isolated regression: PASS\n'
}

if [[ "$mode" == gateway || "$mode" == all ]]; then gateway_suite; fi
if [[ "$mode" == django || "$mode" == all ]]; then django_suite; fi
printf '\nUNIT REGRESSION RUNNER: PASS (%s)\n' "$mode"
