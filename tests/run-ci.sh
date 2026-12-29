#!/usr/bin/env bash
# Repeatable offline regressions against the images built in Jenkins.
# No .env.local, MySQL, Redis, Docker Compose, or network needed.
set -Eeuo pipefail

: "${APP_IMAGE:?Jenkins must supply APP_IMAGE}"
: "${GW_IMAGE:?Jenkins must supply GW_IMAGE}"
: "${IMAGE_TAG:?Jenkins must supply IMAGE_TAG}"

command -v docker >/dev/null || { echo 'FAILED: Docker CLI missing' >&2; exit 1; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

source "$ROOT/tests/ci/gateway-suite-runtime.sh"

# Offline LuaJIT and OpenResty runtime regression suites.
# Mount only code and tests from the currently checked-out commit.
lua_tests=(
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

# Docker CLI talks to the host Docker Engine through the socket.
# Translate Jenkins container paths to paths visible on the Docker host.
DOCKER_WORKSPACE_ROOT="$ROOT"
if [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]]; then
  DOCKER_WORKSPACE_ROOT="$(pwd -W)"
  export MSYS_NO_PATHCONV=1
fi

if [ -n "${WORKSPACE:-}" ] && [ -n "${JENKINS_HOME:-}" ]; then
  case "$WORKSPACE" in
    "$JENKINS_HOME"/*)
      JENKINS_HOST_HOME="$(
        docker inspect \
          --format '{{range .Mounts}}{{if eq .Destination "/var/jenkins_home"}}{{.Source}}{{end}}{{end}}' \
          asg-jenkins 2>/dev/null || true
      )"

      if [ -n "$JENKINS_HOST_HOME" ]; then
        DOCKER_WORKSPACE_ROOT="${JENKINS_HOST_HOME}${WORKSPACE#"$JENKINS_HOME"}"
      fi
      ;;
  esac
fi

DOCKER_TESTS_DIR="${DOCKER_WORKSPACE_ROOT}/nginx/tests"
DOCKER_LUA_DIR="${DOCKER_WORKSPACE_ROOT}/nginx/lua"

run_gateway_suites \
  "${GW_IMAGE}:${IMAGE_TAG}" \
  "$DOCKER_TESTS_DIR" \
  "$DOCKER_LUA_DIR" \
  "CI" \
  "${lua_tests[@]}"

# settings_test extends settings_local but replaces MySQL and Redis with
# isolated, in-memory backends. Dummy values satisfy startup validation only.
printf '\n=== Django in-memory unit regression ===\n'
docker run --rm --network none \
  --mount "type=bind,src=${DOCKER_WORKSPACE_ROOT}/docappsystem/docappsystem/tests,dst=/app/docappsystem/tests,readonly" \
  --mount "type=bind,src=${DOCKER_WORKSPACE_ROOT}/docappsystem/docappsystem/settings_test.py,dst=/app/docappsystem/settings_test.py,readonly" \
  -e APP_ENV=local \
  -e USE_DOTENV=False \
  -e USE_S3=False \
  -e SECRET_KEY=ci-only-dummy-secret-never-use-in-production-2026 \
  -e JWT_SECRET_KEY=ci-only-dummy-jwt-key-never-use-in-production-2026 \
  -e ALLOWED_HOSTS=localhost \
  -e DB_HOST=localhost \
  -e DB_NAME=unused_ci_db \
  -e DB_USER=unused_ci_user \
  -e DB_PASSWORD=unused_ci_password \
  --entrypoint python \
  "${APP_IMAGE}:${IMAGE_TAG}" \
  manage.py test docappsystem.tests \
  --settings=docappsystem.settings_test --noinput --verbosity=1

# Offline ML v3 Inference Service regression (if ML_IMAGE is provided).
if [ -n "${ML_IMAGE:-}" ]; then
  printf '\n=== ML v3 Inference Service offline regression ===\n'
  docker run --rm --network none \
    "${ML_IMAGE}:${IMAGE_TAG}" \
    python -c "
import json, urllib.request, threading
from ml.inference.predictor import FrozenModelV3Predictor
from ml.inference.app import serve_stdlib
p = FrozenModelV3Predictor('/models/p3-benign-run-v3', expected_freeze_sha256='a6447c7e6ddd45c8153d689962cae760bc148c550cec7c9c0ed43cf9520ad349')
assert p.predict({'arrival': [0, 8, 5710.14, 208.86]})['anomaly'] is False
assert p.predict({'arrival': [50, 300, 190.0, 10.0]})['anomaly'] is True
assert p.predict({'arrival': [1, 2, -1.0, 0.0]})['status'] == 'abstention'
srv = serve_stdlib('127.0.0.1', 0)
port = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()
h = json.loads(urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=5).read())
assert h['status'] == 'ok' and h['model_version'] == 'p3-benign-run-v3'
srv.shutdown(); srv.server_close()
print('ML v3 offline regression PASS')
"
fi

# Offline benchmark and behavioral feature regressions.
bash "$ROOT/tests/ci/run-research-ci.sh"

printf '\nJENKINS OFFLINE REGRESSION: PASS\n'
