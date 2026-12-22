#!/usr/bin/env python3
"""Paired low-load Gateway observation cost study; disposable lab only.

Measures request latency and container CPU/memory snapshots, not peak memory,
maximum throughput, online export overhead or production capacity.
"""

import argparse
from collections import Counter
import json
import math
from pathlib import Path
import secrets
import statistics
import tempfile
import time
import tracemalloc
import unittest


COUNT = 24
PAIRS = 3
CANDIDATE = "sha256:97b8f9d21c3e97722087ed4186608dbe3d65e58fc5dc34d5e89a83aceb1fc13f"
MODES = ("disabled", "enabled")
CLIENT = r'''
set -eu
n=0
while [ "$n" -lt 24 ]; do
    curl -ksS --http1.1 --noproxy '*' --max-time 5 -o /dev/null \
        -H 'Host: localhost' -H 'Connection: close' -H 'Accept: text/html' \
        -H 'Accept-Language: en-US,en;q=0.9' -H 'Accept-Encoding: gzip, deflate, br' \
        -A "$1" -w '%{http_code} %{time_total}\n' https://gateway/profile/
    n=$((n + 1))
    sleep 0.25
done
'''
ENV = {
    "JWT_SECRET_KEY": "asg-behavior-lab-synthetic-secret",
    "TELEGRAM_BOT_TOKEN": "", "TELEGRAM_CHAT_ID": "",
    "RATE_LIMIT_RPS": "30", "RATE_LIMIT_BURST": "60",
    "REDIS_RATE_LIMIT": "150", "REDIS_RL_WINDOW": "60",
    "RISK_LIMIT_THRESHOLD": "50", "RISK_BLOCK_THRESHOLD": "80",
    "RISK_DECAY_ENABLED": "false", "SECURITY_SHADOW_ENABLED": "true",
    "SECURITY_SHADOW_LOG_ALL": "true", "SECURITY_CORRELATOR_SHADOW_ENABLED": "false",
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def parse_client(raw):
    lines = raw.splitlines()
    require(len(lines) == COUNT, "client_count")
    latency = []
    for line in lines:
        fields = line.split()
        require(len(fields) == 2 and fields[0] == "200", "client_status")
        value = float(fields[1]) * 1000
        require(math.isfinite(value) and 0 < value <= 5000, "client_latency")
        latency.append(value)
    return latency


def parse_cgroup(raw):
    lines = raw.splitlines()
    require(len(lines) >= 2, "cgroup_schema")
    usage = [line.split() for line in lines[:-1] if line.startswith("usage_usec ")]
    require(len(usage) == 1 and len(usage[0]) == 2, "cgroup_cpu")
    require(usage[0][1].isdigit() and lines[-1].isdigit(), "cgroup_value")
    return int(usage[0][1]), int(lines[-1])


def trial_metrics(latency, before, after):
    require(len(latency) == COUNT and all(math.isfinite(v) and v > 0 for v in latency),
            "latency_samples")
    require(after[0] >= before[0], "cpu_counter_reset")
    return {
        "p50_ms": statistics.median(latency),
        "p95_ms": sorted(latency)[math.ceil(0.95 * len(latency)) - 1],
        "gateway_cpu_ms_per_request": (after[0] - before[0]) / (1000 * COUNT),
        "memory_before_mib": before[1] / 1048576,
        "memory_after_mib": after[1] / 1048576,
        "memory_growth_mib": (after[1] - before[1]) / 1048576,
    }


def summarize(pairs):
    require(len(pairs) == PAIRS, "pair_count")
    fields = ("p50_ms", "p95_ms", "gateway_cpu_ms_per_request", "memory_after_mib",
              "memory_growth_mib")
    result = {}
    for field in fields:
        off = [pair["disabled"][field] for pair in pairs]
        on = [pair["enabled"][field] for pair in pairs]
        differences = [b - a for a, b in zip(off, on)]
        result[field] = {
            "disabled_median": statistics.median(off),
            "enabled_median": statistics.median(on),
            "paired_delta_median": statistics.median(differences),
            "paired_delta_min": min(differences),
            "paired_delta_max": max(differences),
        }
    return result


def run_trial(mode, gateway, app, redis, base):
    from run_lab import CONF, UA, Lab, docker, out
    from run_behavior_gateway_isolation import EXPORT, READY, config, validate_export
    from run_behavioral_telemetry_lab import CLASSES, OUTCOMES, ROUTES, STAGES, delta
    from ml.behavioral.capture_boundary import CaptureBoundary, epoch_ms, scoped_token
    from ml.behavioral.collector_reference import Collector

    env_args = [part for k, v in ENV.items() for part in ("-e", f"{k}={v}")]
    with tempfile.TemporaryDirectory(prefix="asg-p2-resource-") as directory:
        lab = Lab(Path(directory))
        try:
            lab.setup(gateway, app, redis)
            peer = out("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                       lab.client).encode("ascii")
            require(bool(peer) and len(peer) <= 64, "client_peer")
            key, generation, start = secrets.token_bytes(32), secrets.token_hex(16), epoch_ms()
            group = scoped_token(key, generation, "group", peer)
            conf_path = Path(directory) / "nginx.conf"
            conf_path.write_text(config(base, mode, key, generation, group, start),
                                 encoding="utf-8", newline="\n")
            lab.create(lab.gateway, "--network-alias", "gateway", *env_args,
                       "--entrypoint", "openresty", gateway, "-c", CONF, "-g", "daemon off;")
            lab.copy(conf_path, lab.gateway + ":" + CONF)
            docker("start", lab.gateway)
            lab.wait(lambda: lab.curl("/health/", ready=True), "health")
            lab.wait(lambda: docker("exec", lab.gateway, "test", "-f", READY,
                                    check=False).returncode == 0, "observer ready")
            lab.scrape_metrics()
            time.sleep(2)
            metrics_before = lab.scrape_metrics()

            def sample():
                return parse_cgroup(out("exec", lab.gateway, "sh", "-c",
                                        "cat /sys/fs/cgroup/cpu.stat /sys/fs/cgroup/memory.current"))

            before = sample()
            latency = parse_client(out("exec", lab.client, "sh", "-c", CLIENT, "sh", UA, timeout=180))
            after = sample()
            result = trial_metrics(latency, before, after)
            # Scrape after resource measurement; do not retry requests.
            for attempt in range(15):
                metrics_after = lab.scrape_metrics()
                try:
                    require(delta(metrics_before, metrics_after, "arrivals", {"route": ROUTES})
                            == Counter({("main",): COUNT}), "arrival_metrics")
                    require(delta(metrics_before, metrics_after, "completions",
                                  {"route": ROUTES, "status_class": CLASSES})
                            == Counter({("main", "2xx"): COUNT}), "completion_metrics")
                    require(delta(metrics_before, metrics_after, "size_samples", {"route": ROUTES})
                            == Counter({("main",): COUNT}), "size_metrics")
                    require(not delta(metrics_before, metrics_after, "login_outcomes",
                                      {"outcome": OUTCOMES}), "unexpected_login")
                    require(not delta(metrics_before, metrics_after, "observation_errors",
                                      {"stage": STAGES}), "observer_errors")
                    break
                except (ValueError, RuntimeError):
                    if attempt == 14:
                        raise
                    time.sleep(1)
            docker("kill", "--signal=QUIT", lab.gateway)
            require(out("wait", lab.gateway, timeout=30) == "0", "gateway_exit")
            export_file = Path(directory) / "export.json"
            docker("cp", lab.gateway + ":" + EXPORT, export_file.name, cwd=export_file.parent)
            require(export_file.stat().st_size <= 65536, "export_bound")
            events = validate_export(export_file.read_bytes(), mode, group,
                                     [(200, "not_applicable")] * COUNT)
            if mode == "enabled":
                tracemalloc.start()
                try:
                    started = time.perf_counter_ns()
                    collector = Collector(generation, [group], start)
                    worker = secrets.token_hex(16)
                    boundary = CaptureBoundary(collector, [worker])
                    require(boundary.ingest(generation, worker, events), "collector_ingest")
                    result["consumer_ingest_ms_traced"] = (time.perf_counter_ns() - started) / 1e6
                    result["consumer_python_peak_kib"] = tracemalloc.get_traced_memory()[1] / 1024
                finally:
                    tracemalloc.stop()
                require(collector.event_count == 2 * COUNT and not boundary.eligible,
                        "collector_reconciliation")
            result.update(requests=COUNT, events=len(events), reconciled=True)
            return result
        finally:
            require(not lab.cleanup(), "cleanup_failed")


def run(expected_image):
    from run_behavior_capture_smoke import verify_sources
    from run_behavior_gateway_isolation import CONF_BLOB, git_blob
    from run_lab import CONF, ROOT, image_id, normalize, read_image
    from run_terminal_telemetry_lab import REDIS_IMAGE

    require(expected_image == CANDIDATE, "candidate_identity")
    verify_sources()
    gateway = image_id(expected_image)
    require(gateway == expected_image, "image_identity")
    base = (ROOT / "nginx/nginx.conf").read_bytes()
    require(git_blob(base) == CONF_BLOB, "local_config_identity")
    require(normalize(read_image(gateway, CONF)) == normalize(base), "image_config_identity")
    app, redis = image_id("adaptive-security-app:local"), image_id(REDIS_IMAGE)
    pairs = []
    for index in range(PAIRS):
        order = MODES if index % 2 == 0 else MODES[::-1]
        pair = {}
        for mode in order:
            print(f"RESOURCE: pair {index + 1}/{PAIRS} {mode}", flush=True)
            pair[mode] = run_trial(mode, gateway, app, redis, base.decode())
        pairs.append(pair)
    return {"gateway_image": gateway, "app_image": app, "redis_image": redis,
            "pairs": pairs, "summary": summarize(pairs), "requests": PAIRS * 2 * COUNT,
            "expected_capture_events": PAIRS * 2 * COUNT, "reconciled": True,
            "cleanup_verified": True, "scope": "low_load_capture_only",
            "performance_budget_qualified": False, "dataset_eligible": False}


class ValidationTests(unittest.TestCase):
    def test_client(self):
        self.assertEqual(parse_client("200 0.001\n" * COUNT), [1.0] * COUNT)

    def test_client_count(self):
        with self.assertRaises(ValueError):
            parse_client("200 0.001\n")

    def test_client_status(self):
        with self.assertRaises(ValueError):
            parse_client("503 0.001\n" * COUNT)

    def test_client_nonfinite(self):
        with self.assertRaises(ValueError):
            parse_client("200 nan\n" * COUNT)

    def test_cgroup(self):
        self.assertEqual(parse_cgroup("usage_usec 1000\nuser_usec 500\n1048576"), (1000, 1048576))

    def test_cgroup_missing(self):
        with self.assertRaises(ValueError):
            parse_cgroup("user_usec 500\n1048576")

    def test_metrics(self):
        result = trial_metrics(list(range(1, COUNT + 1)), (0, 1048576), (24000, 2097152))
        self.assertEqual(result["p50_ms"], 12.5)
        self.assertEqual(result["p95_ms"], 23)
        self.assertEqual(result["gateway_cpu_ms_per_request"], 1)
        self.assertEqual(result["memory_growth_mib"], 1)

    def test_cpu_reset(self):
        with self.assertRaises(ValueError):
            trial_metrics([1] * COUNT, (2, 1), (1, 1))

    def test_pair_delta(self):
        off = trial_metrics([1] * COUNT, (0, 0), (24000, 0))
        on = trial_metrics([2] * COUNT, (0, 0), (48000, 1048576))
        result = summarize([{"disabled": off, "enabled": on}] * PAIRS)
        self.assertEqual(result["p95_ms"]["paired_delta_median"], 1)
        self.assertEqual(result["memory_after_mib"]["paired_delta_median"], 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--expected-image-id")
    args = parser.parse_args()
    if args.self_test:
        tests = unittest.defaultTestLoader.loadTestsFromTestCase(ValidationTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(tests).wasSuccessful() else 1
    if not args.expected_image_id:
        parser.error("--expected-image-id required")
    try:
        print(json.dumps(run(args.expected_image_id), indent=2))
        return 0
    except (Exception, KeyboardInterrupt) as exc:
        reason = str(exc) if isinstance(exc, ValueError) and str(exc).isidentifier() else type(exc).__name__
        print("FAIL RESOURCE: " + reason)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
