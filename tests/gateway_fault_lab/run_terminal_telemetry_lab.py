#!/usr/bin/env python3
"""Terminal telemetry acceptance on a disposable Gateway, Redis and mock upstream.

No Compose environment, live volumes, credentials, published ports or Telegram.
Uses the same Lab helpers as the existing fault matrix.
"""

import argparse
import hashlib
import json
import math
import re
import sys
import tempfile
import time
from pathlib import Path

from run_lab import (
    CONF, LUA, ROOT, UA, Lab, docker, image_id, normalize, out, parse_http, read_image, require,
    parse_metric_samples, metric_delta, total_metric_delta,
)
from run_security_event_lab import AUDIT, TELEMETRY, TELEMETRY_FIELDS, read_records

REDIS_IMAGE = "redis@sha256:7b1753b4c5ad8458906c272a8132b8c15f5557b000379eb115fb239706a384b7"
BODY_FILE = "/tmp/asg-terminal-body.bin"


def cases():
    query = "&".join(f"p{n}=1" for n in range(101))
    headers = [arg for n in range(101) for arg in ("-H", f"X-Lab-{n}: 1")]
    # ID, path, request arguments, expected status, action, reason, risk state.
    return (
        ("clean", "/profile/", [], 200, "pass", "none", "final"),
        ("jwt_missing", "/api/asg-terminal/", [], 403, "block", "jwt_missing", "final"),
        ("invalid_json", "/profile/", ["-H", "Content-Type: application/json", "--data-binary", "{"],
         400, "reject", "inspection_invalid", "not_evaluated"),
        ("invalid_multipart", "/profile/", ["-H", "Content-Type: multipart/form-data", "--data-binary", "x"],
         400, "reject", "inspection_invalid", "not_evaluated"),
        ("unsupported_credentials", "/doLogin/", ["-H", "Content-Type: application/json", "--data-binary", "{}"],
         415, "reject", "inspection_unsupported", "not_evaluated"),
        ("query_limit", "/profile/?" + query, [], 413, "reject", "inspection_limit", "not_evaluated"),
        ("header_limit", "/profile/", headers, 431, "reject", "inspection_limit", "not_evaluated"),
        ("body_limit", "/profile/", ["-H", "Content-Type: text/plain", "--data-binary", "@" + BODY_FILE],
         413, "reject", "inspection_limit", "not_evaluated"),
    )


def request(lab, path, extra):
    response = out(
        "exec", lab.client, "curl", "-ksS", "--noproxy", "*", "--max-time", "15",
        "-D", "-", "-o", "/dev/null", "-H", "Host: localhost", "-H", "Expect:",
        "-H", "Accept: text/html", "-H", "Accept-Language: en-US,en;q=0.9",
        "-H", "Accept-Encoding: gzip, deflate, br", "-A", UA, *extra, "https://gateway" + path,
    )
    status, reached = parse_http(response)
    ids = re.findall(r"(?im)^X-Request-ID:\s*([a-f0-9]{32})\s*$", response)
    require(len(ids) == 1, "Expected one request ID")
    return status, reached, ids[0]


def verify_row(row, expected):
    name, path, extra, status, action, reason, risk_state = expected
    require(set(row) == TELEMETRY_FIELDS and type(row["schema_version"]) is int
            and row["schema_version"] == 3, name + ": schema mismatch")
    route = "api" if path.startswith("/api/") else "dologin" if path == "/doLogin/" else "profile"
    method = "POST" if "--data-binary" in extra else "GET"
    source = "waf_inspection" if action == "reject" else "security_policy"
    require((row["method"], row["route_class"]) == (method, route), name + ": route/method mismatch")
    require((row["status"], row["action"], row["reason"], row["risk_state"], row["decision_source"])
            == (status, action, reason, risk_state, source), name + ": terminal semantics mismatch")
    score = row["risk_score"]
    if risk_state == "not_evaluated":
        require(score is None, name + ": fabricated score")
    else:
        require(type(score) in (int, float) and math.isfinite(score) and 0 <= score <= 100,
                name + ": invalid risk score")
    require(isinstance(row["upstream_time_seconds"], str)
            and bool(row["upstream_time_seconds"]) == (status == 200), name + ": upstream mismatch")


def verify_metrics(before, after):
    # Two final risk evaluations (clean, missing JWT), six early rejections.
    # HTTP redirect, readiness and metrics scrapes must not add fake risk samples.
    metric = "nginx_security_risk_score_count"
    a, b = parse_metric_samples(before, metric), parse_metric_samples(after, metric)
    require(total_metric_delta(a, b) == 2, "Final histogram count mismatch")
    for action in ("pass", "block", "limit", "reject", "unavailable", "not_evaluated"):
        require(metric_delta(a, b, action=action) == int(action in {"pass", "block"}),
                "Histogram action mismatch: " + action)
    metric = "nginx_security_decisions_total"
    a, b = parse_metric_samples(before, metric), parse_metric_samples(after, metric)
    require(total_metric_delta(a, b) == 7, "Terminal decision count mismatch")
    for action, reason, count in (
        ("block", "jwt_missing", 1), ("reject", "inspection_invalid", 2),
        ("reject", "inspection_unsupported", 1), ("reject", "inspection_limit", 3),
    ):
        require(metric_delta(a, b, action=action, reason=reason) == count,
                "Decision series mismatch: " + reason)


def run(lab, gateway):
    env = {
        "JWT_SECRET_KEY": "asg-terminal-lab-synthetic-secret",
        "RATE_LIMIT_RPS": "1000", "RATE_LIMIT_BURST": "1000",
        "REDIS_RATE_LIMIT": "1000", "REDIS_RL_WINDOW": "3600",
        "RISK_LIMIT_THRESHOLD": "50", "RISK_BLOCK_THRESHOLD": "80",
        "RISK_DECAY_ENABLED": "true", "RISK_DECAY_FACTOR": "0.1",
        "SECURITY_SHADOW_ENABLED": "true", "SECURITY_SHADOW_LOG_ALL": "true",
        "SECURITY_CORRELATOR_SHADOW_ENABLED": "false", "TELEGRAM_BOT_TOKEN": "", "TELEGRAM_CHAT_ID": "",
    }
    env_args = [part for key, value in env.items() for part in ("-e", f"{key}={value}")]
    lab.create(lab.gateway, "--network-alias", "gateway", *env_args,
               "--entrypoint", "openresty", gateway, "-c", CONF, "-g", "daemon off;")
    docker("start", lab.gateway)
    lab.wait(lambda: lab.curl("/health/", ready=True), "terminal lab HTTPS health")
    with tempfile.TemporaryDirectory(prefix="asg-terminal-") as folder:
        file = Path(folder) / "body.bin"
        file.write_bytes(b"a" * (1024 * 1024 + 1))
        lab.copy(file, lab.client + ":" + BODY_FILE)

    lab.scrape_metrics()
    time.sleep(2)
    metrics_before = lab.scrape_metrics()
    observations = {}
    for expected in cases():
        name, path, extra, status, *_ = expected
        actual, reached, rid = request(lab, path, extra)
        require(actual == status and reached == (status == 200), name + ": HTTP/upstream mismatch")
        require(rid not in observations, name + ": duplicate request ID")
        observations[rid] = expected
        print(f"PASS {name}: HTTP={status} request_id={rid}", flush=True)

    # HTTP redirect does not enter an HTTPS security access pipeline.
    redirect = out("exec", lab.client, "curl", "-sS", "--noproxy", "*", "--max-time", "8",
                   "-D", "-", "-o", "/dev/null", "-H", "Host: localhost", "http://gateway/login/")
    require(parse_http(redirect) == (301, False), "HTTP redirect mismatch")

    lab.wait(lambda: set(observations).issubset({r.get("request_id") for r in read_records(lab, TELEMETRY)})
             and any(r.get("status") == 301 for r in read_records(lab, TELEMETRY)), "terminal records flush")
    rows = read_records(lab, TELEMETRY)
    audit = read_records(lab, AUDIT)
    require(not audit, "Ordinary rejection/inspection was incorrectly attributed as an attack")
    logs = lab.logs(lab.gateway)
    for rid, expected in observations.items():
        selected = [r for r in rows if r.get("request_id") == rid]
        require(len(selected) == 1, expected[0] + ": missing or duplicate telemetry")
        verify_row(selected[0], expected)
        if expected[4] == "reject":
            lines = [line for line in logs.splitlines()
                     if "[SECURITY_SHADOW][INSPECTION]" in line and f"request_id={rid} " in line]
            require(len(lines) == 1 and all(field in lines[0] for field in (
                "partial=true", "policy_evaluated=false", "correlator_eligible=false",
                "terminal_action=reject", "terminal_risk_state=not_evaluated")),
                expected[0] + ": shadow inspection semantics mismatch")
    redirects = [r for r in rows if r.get("status") == 301 and r.get("route_class") == "login"]
    require(len(redirects) == 1, "Redirect record missing or ambiguous")
    row = redirects[0]
    require(set(row) == TELEMETRY_FIELDS and row["schema_version"] == 3
            and row["action"] == "not_evaluated" and row["decision_source"] == "none"
            and row["risk_state"] == "not_evaluated" and row["risk_score"] is None,
            "Native redirect fabricated Gateway risk or decision")
    require("[GATEWAY][DECISION] recording_failed" not in logs, "Terminal publisher failed")
    require("[GATEWAY][DECISION] metric_record_failed" not in logs, "Terminal metric failed")
    print("PASS terminal schema, missing risk, explicit provenance and no false attack audit", flush=True)
    for attempt in range(15):
        metrics_after = lab.scrape_metrics()
        try:
            verify_metrics(metrics_before, metrics_after)
            break
        except RuntimeError:
            if attempt == 14:
                raise
            time.sleep(1)
    print("PASS metric deltas: 7 terminal decisions, 2 valid final scores", flush=True)
    for name, text in (("metrics-before.prom", metrics_before), ("metrics-after.prom", metrics_after)):
        (lab.output / name).write_text(text + "\n", encoding="utf-8")
    (lab.output / "telemetry.json").write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected-image-id", required=True)
    parser.add_argument(
        "--gateway-image",
        default="adaptive-security-gateway:local",
        help="Gateway image reference to qualify",
    )

    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    lab = Lab(output)
    failed = False
    try:
        gateway = image_id(args.gateway_image)
        require(gateway == args.expected_image_id, "Gateway image ID mismatch")
        sources = {CONF: ROOT / "nginx/nginx.conf"}
        sources.update({LUA + p.name: p for p in (ROOT / "nginx/lua").glob("*.lua")})
        hashes = {}
        for remote, source in sorted(sources.items()):
            data = read_image(gateway, remote)
            require(normalize(data) == normalize(source.read_bytes()), "Image/source mismatch: " + source.name)
            hashes[source.name] = hashlib.sha256(data).hexdigest()
        (output / "manifest.json").write_text(json.dumps({"gateway": gateway, "sha256": hashes}, indent=2),
                                               encoding="utf-8")
        lab.setup(gateway, image_id("adaptive-security-app:local"), image_id(REDIS_IMAGE))
        run(lab, gateway)
    except (Exception, KeyboardInterrupt) as exc:
        failed = True
        print("FAIL terminal lab: " + str(exc), file=sys.stderr, flush=True)
    finally:
        errors = lab.cleanup()
        for error in errors:
            print("CLEANUP FAIL: " + error, file=sys.stderr)
    if failed or errors:
        return 1
    print("Terminal telemetry lab: PASS; 9 probes; cleanup PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
