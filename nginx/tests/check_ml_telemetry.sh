#!/bin/sh
# Run inside a disposable Gateway container with --network none and nginx/lua
# mounted read-only at /test-lua. The only backend is a local test fixture.
set -eu
export ML_MODE=shadow ASG_ML_URL=http://127.0.0.1:8080/predict
export ASG_ML_TIMEOUT_MS=300 ASG_ML_REFRESH_MS=60000
cat >/tmp/ml-test.conf <<'EOF'
worker_processes 1;
env ML_MODE;
env ASG_ML_URL;
env ASG_ML_TIMEOUT_MS;
env ASG_ML_REFRESH_MS;
events {}
http {
    lua_package_path "/test-lua/?.lua;;";
    lua_shared_dict ml_window_cache 1m;
    lua_shared_dict ml_verdict_cache 1m;
    lua_shared_dict prometheus_metrics 1m;
    init_worker_by_lua_block {
        local prom = require("prometheus").init("prometheus_metrics")
        assert(require("ml_adaptive_hook").init(prom))
        package.loaded.test_prom = prom
    }
    server {
        listen 127.0.0.1:8080;
        location = /predict {
            content_by_lua_block {
                ngx.req.read_body()
                local call = ngx.shared.ml_window_cache:incr("calls", 1, 0)
                ngx.sleep(call == 1 and 0.01 or 0.7)
                ngx.say('{"status":"ok","anomaly":false,"latency_ms":2}')
            }
        }
        location = /evaluate {
            content_by_lua_block {
                local ctx = {security={}}
                assert(require("ml_adaptive_hook").evaluate_main(ctx) == nil)
                ngx.say(ctx.security.ml_fallback and "fallback" or "hit")
            }
        }
        location = /metrics {
            content_by_lua_block { package.loaded.test_prom:collect() }
        }
    }
}
EOF
openresty -c /tmp/ml-test.conf
sleep 1
evaluate() {
    result=$(curl -fsS --max-time 3 --interface "$1" http://127.0.0.1:8080/evaluate)
    test "$result" = "$2"
}
for addr in 127.0.0.1 127.0.0.2; do
    for n in 1 2 3; do evaluate "$addr" fallback; sleep 0.02; done
done
evaluate 127.0.0.1 fallback
sleep 1
evaluate 127.0.0.1 hit
evaluate 127.0.0.2 fallback
sleep 1
evaluate 127.0.0.2 fallback
sleep 2
curl -fsS --max-time 3 http://127.0.0.1:8080/metrics >/tmp/test.prom
while read -r sample; do
    grep -Fx "$sample" /tmp/test.prom || {
        echo "Missing $sample"
        grep -E '^(asg_ml_|nginx_)' /tmp/test.prom
        exit 1
    }
done <<'EOF'
asg_ml_mode{} 1
asg_ml_predict_total{result="http_error"} 0
asg_ml_cache_lookups_total{result="miss"} 3
asg_ml_cache_lookups_total{result="hit"} 1
asg_ml_refresh_total{result="scheduled"} 2
asg_ml_refresh_total{result="skipped"} 2
asg_ml_predict_total{result="success"} 1
asg_ml_predict_total{result="timeout"} 1
asg_ml_predict_duration_seconds_count{} 2
asg_ml_fallback_total{mode="shadow",reason="no_verdict"} 2
asg_ml_fallback_total{mode="shadow",reason="previous_timeout"} 1
asg_ml_fallback_total{mode="shadow",reason="insufficient_history"} 6
nginx_ml_decisions_total{mode="shadow",outcome="fallback",fallback="true"} 9
nginx_ml_inference_latency_seconds_count{} 1
nginx_metric_errors_total 0
EOF
