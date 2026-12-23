"""Run directly with Python and a local Gateway image. No published ports or real backend."""
from collections import Counter
import os
from pathlib import Path
import re
import subprocess
import unittest


NGINX = Path(__file__).resolve().parents[1]
IMAGE = os.environ.get("ASG_TEST_GATEWAY_IMAGE", "adaptive-security-gateway:local")
BUCKETS = ("0.005", "0.01", "0.05", "0.1", "0.5", "1", "5", "+Inf")

# /metrics returns a snapshot before its own log phase. Wait for worker-local
# counters to flush before each snapshot. The second nginx is just a stub.
SCRIPT = r"""
set -eu
# Point Redis at a closed loopback port in this ephemeral container. This
# exercises dependency failures without waiting for Docker DNS in --network none.
cp /test-lua/*.lua /usr/local/openresty/nginx/lua/
if [ "$FAIL_TELEMETRY" = 1 ]; then
    cat >/usr/local/openresty/nginx/lua/gateway_telemetry.lua <<'EOF'
local function fail() error("synthetic exporter failure") end
return {init=function() return {record_decision=fail, record_timing=fail} end}
EOF
fi
sed -i 's/red:connect("redis",/red:connect("127.0.0.1",/' /usr/local/openresty/nginx/lua/redis_helper.lua
cat >/tmp/backend.conf <<'EOF'
worker_processes 1;
pid /tmp/backend.pid;
events {}
http {
    access_log off;
    server {
        listen 127.0.0.1:8000;
        location / { content_by_lua_block { ngx.sleep(0.025); ngx.say("ok") } }
    }
}
EOF
openresty -c /tmp/backend.conf
openresty -t
openresty
sleep 1
probe() {
    status=$(curl -ksS --max-time 5 -o /dev/null -w '%{http_code}' "$2")
    echo "probe $1 $status"
}
snapshot() {
    sleep 2
    echo SNAPSHOT
    curl -fsS --max-time 5 http://127.0.0.1:9145/metrics
}
probe health http://127.0.0.1/health/?check=1
probe health https://127.0.0.1/health/
curl -ksSf --max-time 5 -A ASG-Availability/1.0 -H 'Accept: application/json' \
    -o /dev/null https://127.0.0.1/health/
probe metrics http://127.0.0.1:9145/metrics?check=1
snapshot
probe application http://127.0.0.1/
probe application http://127.0.0.1/metrics
probe application http://127.0.0.1/health
probe application http://127.0.0.1/health/extra
probe application https://127.0.0.1/static/test.css
probe application https://127.0.0.1/static/test.css
probe application https://127.0.0.1/missing
probe other http://127.0.0.1:9145/health/
probe other http://127.0.0.1/.well-known/acme-challenge/test
snapshot
"""


def samples(lines):
    values = {}
    for line in lines:
        if not line.startswith(("nginx_http_", "asg_http_", "nginx_security_decisions_total",
                                "asg_proxied_", "asg_proxy_", "asg_final_",
                                "nginx_metric_errors_total")):
            continue
        key, value = line.rsplit(None, 1)
        name, _, raw = key.partition("{")
        labels = tuple(sorted(re.findall(r'(\w+)="([^"]*)"', raw)))
        if (name, labels) in values:
            raise AssertionError(f"duplicate series: {key}")
        values[name, labels] = float(value)
    return values


class HttpTraffic(unittest.TestCase):
    def check_snapshot(self, lines, expected):
        data = samples(lines)

        def get(name, **labels):
            key = name, tuple(sorted(labels.items()))
            # The vendored exporter creates finite buckets only on first hit.
            # This zero is valid only for this fresh, controlled test instance.
            if name.endswith("_bucket") and labels["le"] != "+Inf":
                return data.get(key, 0)
            return data[key]

        self.assertEqual(get("nginx_metric_errors_total"), 0)
        # Legacy and new counters must describe the same final actions, including zeroes.
        for action in ("block", "limit", "reject", "unavailable"):
            def by_action(name):
                return sum(v for (metric, pairs), v in data.items()
                           if metric == name and dict(pairs)["action"] == action)
            self.assertEqual(by_action("nginx_security_decisions_total"), by_action("asg_final_decisions_total"))
        self.assertEqual(get("asg_final_decisions_total", source="adaptive", action="block"), 0)
        if ("application", "301") in expected:
            self.assertEqual(get("asg_final_decisions_total", source="rule", action="block"), 1)
            self.assertEqual(get("asg_proxy_timing_exclusions_total", reason="no_upstream"), 5)
            self.assertEqual(get("asg_proxy_timing_exclusions_total", reason="cache"), 1)
            for phase in ("total", "upstream"):
                self.assertEqual(get("asg_proxied_request_duration_seconds_count", phase=phase), 1)
                self.assertEqual(get("asg_proxied_request_duration_seconds_bucket", phase=phase, le="+Inf"), 1)
                self.assertGreater(get("asg_proxied_request_duration_seconds_sum", phase=phase), 0)
        else:
            self.assertFalse(any(name.startswith("asg_proxied_") for name, _ in data))
            self.assertEqual(sum(v for (name, _), v in data.items() if name in (
                "nginx_ml_decisions_total", "asg_ml_predict_total", "asg_ml_cache_lookups_total",
                "nginx_security_decisions_total", "asg_final_decisions_total")), 0)
            self.assertEqual(sum(v for (name, _), v in data.items() if name == "asg_proxy_timing_exclusions_total"), 0)
        self.assertEqual(get("asg_http_requests_total", traffic_class="application", status="429"), 0)
        self.assertEqual(get("nginx_security_decisions_total", action="block", reason="geo_block"), 0)
        self.assertEqual(get("nginx_security_decisions_total", action="limit", reason="risk_limit"), 0)
        if ("application", "301") not in expected:
            self.assertEqual(get("asg_http_requests_total", traffic_class="application", status="301"), 0)
        classes = {group for group, _ in expected}
        actual = Counter()
        for (name, labels), value in data.items():
            if name == "asg_http_requests_total":
                fields = dict(labels)
                self.assertEqual(set(fields), {"traffic_class", "status"})
                if value:
                    actual[fields["traffic_class"], fields["status"]] = value
            if name.startswith("asg_http_request_duration_seconds"):
                self.assertIn(dict(labels)["traffic_class"], classes)
        self.assertEqual(actual, expected)
        for status in {code for _, code in expected}:
            self.assertEqual(get("nginx_http_requests_total", status=status),
                             sum(expected[group, status] for group in classes))
        for group in classes:
            total = sum(n for (key, _), n in expected.items() if key == group)
            self.assertEqual(get("asg_http_request_duration_seconds_count", traffic_class=group), total)
            self.assertEqual(get("asg_http_request_duration_seconds_bucket",
                                 traffic_class=group, le="+Inf"), total)
        for suffix, extra in [("count", {}), ("sum", {})] + [
                ("bucket", {"le": bound}) for bound in BUCKETS]:
            name = "http_request_duration_seconds_" + suffix
            self.assertAlmostEqual(get("nginx_" + name, **extra),
                                   sum(get("asg_" + name, traffic_class=g, **extra)
                                       for g in classes))
        self.assertEqual(get("nginx_http_request_duration_seconds_count"), sum(expected.values()))
        self.assertGreater(get("asg_http_request_duration_seconds_sum", traffic_class="health"), 0)
        print("Reconciled:", dict(actual))

    def run_gateway(self, fail=False):
        cmd = ["docker", "run", "--rm", "-i", "--network", "none", "--pull=never",
               "-e", f"FAIL_TELEMETRY={int(fail)}",
               "--add-host", "docapp_django:127.0.0.1",
               "-v", f"{NGINX / 'nginx.conf'}:/usr/local/openresty/nginx/conf/nginx.conf:ro",
               "-v", f"{NGINX / 'lua'}:/test-lua:ro",
               "--entrypoint", "sh", IMAGE, "-s"]
        result = subprocess.run(cmd, input=SCRIPT.encode(), capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        for marker in (b"decision_source_metric_failed", b"proxy_timing_metric_failed"):
            self.assertEqual(marker in result.stderr, fail)
        return result.stdout.decode().split("SNAPSHOT\n")

    def test_isolated_gateway(self):
        before, probes, mixed = self.run_gateway()
        initial = Counter({("health", "200"): 3, ("metrics", "200"): 1})
        self.assertEqual(before.count("probe "), 3)
        self.check_snapshot(probes.splitlines(), initial)
        # The first snapshot was itself a metrics request.
        initial["metrics", "200"] += 1
        requests = re.findall(r"^probe (\w+) (\d{3})$", probes, re.M)
        self.assertEqual(len(requests), 9)
        self.assertEqual(requests[:4], [("application", "301")] * 4)
        self.assertEqual(requests[-2:], [("other", "404")] * 2)
        initial.update(requests)
        self.check_snapshot(mixed.splitlines(), initial)
        _, failed_probes, failed_mixed = self.run_gateway(fail=True)
        self.assertEqual(re.findall(r"^probe (.*)$", failed_probes, re.M),
                         re.findall(r"^probe (.*)$", probes, re.M))

        def legacy_counts(snapshot):
            return {key: value for key, value in samples(snapshot.splitlines()).items()
                    if key[0].startswith(("nginx_", "asg_http_")) and key[0].endswith(("_total", "_count"))}

        self.assertEqual(legacy_counts(failed_mixed), legacy_counts(mixed))


if __name__ == "__main__":
    unittest.main()
