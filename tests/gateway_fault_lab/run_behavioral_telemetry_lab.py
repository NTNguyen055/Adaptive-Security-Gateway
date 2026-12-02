#!/usr/bin/env python3
"""Behavioral coverage on a disposable Gateway, Redis and synthetic upstream.
No live volumes, production credentials, real authentication or notification delivery.
"""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
import time

from run_lab import CONF, LUA, ROOT, UA, Lab, docker, image_id, normalize, out, parse_http, read_image, require
from run_lab import parse_metric_samples
from run_security_event_lab import AUDIT, TELEMETRY, read_records
from run_terminal_telemetry_lab import REDIS_IMAGE


CANARY = "asgbehaviorcanary"
PREFIX = "nginx_behavior_"
ROUTES = {"main", "admin", "login", "dologin", "static", "media"}
CLASSES = {"1xx", "2xx", "3xx", "4xx", "5xx", "unknown"}
OUTCOMES = {"sync_v3_failure", "sync_v3_success", "unknown", "not_admitted"}
STAGES = {"init", "arrival", "completion", "status", "size_bytes", "size_samples", "size_invalid",
          "login", "login_header"}


def cases():
    # ID, path, extra curl args, pipeline, expected HTTP, login outcome, access log.
    return (
        ("clean", "/profile/?probe=" + CANARY, [], "main", 200, None, True),
        ("static", "/static/asg-behavior.css", [], "static", 200, None, False),
        ("static_repeat", "/static/asg-behavior.css", [], "static", 200, None, False),
        ("media", "/media/asg-behavior.png", [], "media", 200, None, False),
        ("admin", "/admin/", [], "admin", 200, None, True),
        ("login", "/login/", [], "login", 200, None, True),
        ("login_failed", "/doLogin/", ["--data", "asg_behavior=failed"],
         "dologin", 302, "sync_v3_failure", True),
        ("login_success", "/doLogin/", ["--data", "asg_behavior=success"],
         "dologin", 302, "sync_v3_success", True),
        ("login_csrf", "/doLogin/", ["--data", "asg_behavior=csrf", "-H", "X-Login-Status: failed",
                                      "-H", "X-Login-Accounting: sync-v3"], "dologin", 403, "unknown", True),
        ("login_inspection", "/doLogin/", ["-H", "Content-Type: application/json", "--data-binary", "{}"],
         "dologin", 415, "not_admitted", True),
        ("jwt_missing", "/api/asg-behavior/", [], "main", 403, None, True),
        ("invalid_json", "/profile/", ["-H", "Content-Type: application/json", "--data-binary", "{"],
         "main", 400, None, True),
        ("upstream_unavailable", "/profile/asg-behavior-unavailable/", [], "main", 503, None, True),
    )


def delta(before, after, suffix, labels):
    first = parse_metric_samples(before, PREFIX + suffix + "_total")
    last = parse_metric_samples(after, PREFIX + suffix + "_total")
    values = {}
    for key in first.keys() | last.keys():
        fields = dict(key)
        require(set(fields) == set(labels), "Behavior metric label schema mismatch: " + suffix)
        require(all(value in labels[name] for name, value in fields.items()),
                "Behavior metric label out of vocabulary: " + suffix)
        change = last.get(key, 0) - first.get(key, 0)
        require(change >= 0 and change == int(change), "Behavior metric reset or invalid delta: " + suffix)
        if change:
            values[tuple(fields[name] for name in labels)] = int(change)
    return values


def verify_metrics(before, after):
    require(CANARY not in after.casefold(), "Behavior metric canary leakage")
    arrivals = Counter((route,) for _, _, _, route, _, _, _ in cases())
    completed = Counter((route, f"{status // 100}xx") for _, _, _, route, status, _, _ in cases())
    login = Counter((outcome,) for _, _, _, _, _, outcome, _ in cases() if outcome is not None)
    require(delta(before, after, "arrivals", {"route": ROUTES}) == arrivals, "Arrival coverage mismatch")
    require(delta(before, after, "completions", {"route": ROUTES, "status_class": CLASSES}) == completed,
            "Completion coverage mismatch")
    require(delta(before, after, "size_samples", {"route": ROUTES}) == arrivals, "Size sample mismatch")
    sizes = delta(before, after, "request_bytes", {"route": ROUTES})
    require(set(sizes) == set(arrivals) and all(sizes[key] >= arrivals[key] for key in sizes),
            "Observed byte sum missing or invalid")
    require(delta(before, after, "login_outcomes", {"outcome": OUTCOMES}) == login, "Login outcome mismatch")
    require(not delta(before, after, "observation_errors", {"stage": STAGES}), "Observation failure recorded")


def probe(lab, path, extra, scheme="https"):
    result = out(
        "exec", lab.client, "curl", "-ksS", "--http1.1", "--noproxy", "*", "--max-time", "15",
        "-D", "-", "-o", "/dev/null", "-H", "Host: localhost", "-H", "Expect:",
        "-H", "Accept: text/html", "-H", "Accept-Language: en-US,en;q=0.9",
        "-H", "Accept-Encoding: gzip, deflate, br", "-A", UA, *extra, scheme + "://gateway" + path,
    )
    status, _ = parse_http(result)
    require(not re.search(r"(?im)^X-Login-(Status|Accounting|Alert):", result), "Internal login header exported")
    ids = re.findall(r"(?im)^X-Request-ID:\s*([a-f0-9]{32})\s*$", result)
    return status, ids


def run(lab, gateway):
    env = {
        "JWT_SECRET_KEY": "asg-behavior-lab-synthetic-secret",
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
    lab.wait(lambda: lab.curl("/health/", ready=True), "behavior lab HTTPS health")
    lab.scrape_metrics()
    time.sleep(2)
    before = lab.scrape_metrics()
    seen = {}
    for name, path, extra, route, expected, outcome, logged in cases():
        status, ids = probe(lab, path, extra)
        require(status == expected and len(ids) == 1 and ids[0] not in seen, name + ": HTTP/request ID mismatch")
        seen[ids[0]] = (name, logged)
        print(f"PASS {name}: HTTP={status} request_id={ids[0]}", flush=True)

    require(probe(lab, "/login/", [], "http")[0] == 301, "HTTP redirect mismatch")
    require(probe(lab, "/health/", [])[0] == 200, "HTTPS health mismatch")
    expected_ids = {rid for rid, (_, logged) in seen.items() if logged}
    lab.wait(lambda: expected_ids.issubset({r.get("request_id") for r in read_records(lab, TELEMETRY)}),
             "behavior lab security telemetry flush")
    rows = read_records(lab, TELEMETRY)
    for rid, (name, logged) in seen.items():
        count = sum(row.get("request_id") == rid for row in rows)
        require(count == int(logged), name + ": access log sampling changed")
    require(CANARY not in json.dumps(rows).casefold(), "Raw canary exported in security telemetry")
    require(not read_records(lab, AUDIT), "Ordinary outcomes falsely attributed to attacks")
    require("[BEHAVIOR] observation_failed" not in lab.logs(lab.gateway), "Behavior observation hook failed")
    for attempt in range(15):
        after = lab.scrape_metrics()
        try:
            verify_metrics(before, after)
            break
        except RuntimeError:
            if attempt == 14:
                raise
            time.sleep(1)
    print("PASS 13 arrivals and completions; three unlogged asset requests observed", flush=True)
    print("PASS four distinct login outcomes; 13 valid request size samples", flush=True)
    print("PASS native redirect, health and metrics excluded", flush=True)
    for name, text in (("metrics-before.prom", before), ("metrics-after.prom", after)):
        (lab.output / name).write_text(text + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected-image-id", required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    lab = Lab(output)
    failed = False
    try:
        gateway = image_id("adaptive-security-gateway:local")
        require(gateway == args.expected_image_id, "Gateway image ID mismatch")
        sources = {CONF: ROOT / "nginx/nginx.conf"}
        sources.update({LUA + path.name: path for path in (ROOT / "nginx/lua").glob("*.lua")})
        hashes = {}
        for remote, source in sorted(sources.items()):
            data = read_image(gateway, remote)
            require(normalize(data) == normalize(source.read_bytes()), "Image/source mismatch: " + source.name)
            hashes[source.name] = hashlib.sha256(data).hexdigest()
        (output / "manifest.json").write_text(json.dumps({"gateway": gateway, "sha256": hashes}, indent=2) + "\n",
                                               encoding="utf-8")
        print("PASS image/source match", flush=True)
        lab.setup(gateway, image_id("adaptive-security-app:local"), image_id(REDIS_IMAGE))
        run(lab, gateway)
    except (Exception, KeyboardInterrupt) as exc:
        failed = True
        print("FAIL behavior lab: " + str(exc), file=sys.stderr, flush=True)
    finally:
        errors = lab.cleanup()
        for error in errors:
            print("CLEANUP FAIL: " + error, file=sys.stderr)
    if failed or errors:
        return 1
    print("Behavioral telemetry lab: PASS; 15 probes; cleanup PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
