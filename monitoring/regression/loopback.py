"""Container-side checks. All endpoints are hard-coded loopback fixtures."""
from collections import Counter
import datetime
from http.client import HTTPSConnection
import json
import math
from pathlib import Path
import re
import socket
import ssl
import sys
import time
from urllib.parse import urlencode
from urllib.request import urlopen

from events import Reader, push


def get(port, path):
    with urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as response:
        return response.read().decode()


def metric(text, key):
    match = re.search(rf"^{key}(?:\{{\}})? (\S+)", text, re.M)
    if not match:
        raise ValueError(f"Missing series {key}")
    return float(match[1])


def latency(candidate=True):
    # Never send real credentials. HTTPS terminates in the disposable Gateway.
    conn = HTTPSConnection("127.0.0.1", timeout=4, context=ssl._create_unverified_context())
    redis = socket.create_connection(("127.0.0.1", 6379), timeout=3)
    stream = redis.makefile("rb")
    timings = {"hit": [], "proxy": [], "ping": []}
    codes = Counter()
    batch = time.monotonic_ns()
    previous = get(9145, "/metrics")
    tick = time.monotonic()
    for i in range(640):
        path = "/static/sample.css" if i % 2 == 0 else f"/static/file-{batch}-{i}.css"
        start = time.perf_counter_ns()
        conn.request("GET", path)
        response = conn.getresponse()
        body = response.read()
        elapsed = (time.perf_counter_ns() - start) / 1e6
        if response.status != 200 or body.strip() != b"ok":
            raise ValueError(f"Unexpected fixture response {response.status}")
        start = time.perf_counter_ns()
        redis.sendall(b"*1\r\n$4\r\nPING\r\n")
        assert stream.readline() == b"+PONG\r\n"
        ping = (time.perf_counter_ns() - start) / 1e6
        if i >= 40:
            codes[response.status] += 1
            timings["proxy" if i % 2 else "hit"].append(elapsed)
            timings["ping"].append(ping)
        tick += .025
        time.sleep(max(0, tick - time.monotonic()))
    conn.close()
    stream.close()
    redis.close()
    time.sleep(2)
    text = get(9145, "/metrics")
    assert metric(text, "nginx_metric_errors_total") == 0
    classes = sum(float(n) for n in re.findall(r'^asg_http_requests_total\{[^}]*traffic_class="application"[^}]*\} (\S+)', text, re.M))
    def prior(key):
        return metric(previous, key) if re.search(rf"^{key}", previous, re.M) else 0
    old = metric(text, "nginx_http_request_duration_seconds_count") - prior("nginx_http_request_duration_seconds_count")
    before = sum(float(n) for n in re.findall(r'^asg_http_requests_total\{[^}]*traffic_class="application"[^}]*\} (\S+)', previous, re.M))
    assert classes - before == 640 and old in (641, 642), (classes, before, old)
    if candidate:
        paired = []
        for phase in ("total", "upstream"):
            key = 'asg_proxied_request_duration_seconds_count\\{phase="' + phase + '"\\}'
            paired.append(metric(text, key) - prior(key))
        assert paired[0] == paired[1] and paired[0] in (320, 321), paired

    def summary(values):
        return [round(sorted(values)[math.ceil(q * len(values)) - 1], 4) for q in (.5, .95, .99)]
    return {"http": dict(codes), "gateway_series": sum(1 for l in text.splitlines() if l and l[0] != "#"),
            "gateway_bytes": len(text), "ms_p50_p95_p99": {k: summary(v) for k, v in timings.items()}}


def snapshot():
    text = get(3100, "/metrics")
    status = json.loads(get(9090, "/api/v1/status/tsdb"))["data"]["headStats"]
    result = {"loki_cpu": metric(text, "process_cpu_seconds_total"),
              "loki_rss": metric(text, "process_resident_memory_bytes"), "head": status["numSeries"]}
    for key, expr in {"up": "up", "samples": "scrape_samples_scraped",
                      "failures": "node_textfile_scrape_error",
                      "rules_ready": "count(asg:redis:commands_per_second)",
                      "misses": "count_over_time(up[10m]) - sum_over_time(up[10m])",
                      "scrapes": "count_over_time(up[10m])",
                      "scrape_max": "max_over_time(scrape_duration_seconds[10m])"}.items():
        rows = json.loads(get(9090, "/api/v1/query?" + urlencode({"query": expr})))["data"]["result"]
        result[key] = float(rows[0]["value"][1]) if rows else None
    rules = json.loads(get(9090, "/api/v1/rules"))["data"]["groups"]
    assert rules and all(g["rules"] for g in rules)
    result["bad_rules"] = sum(r["health"] != "ok" for g in rules for r in g["rules"])
    return result


def ml():
    start = time.perf_counter()
    body = json.loads(get(8090, "/health"))
    assert body["status"] == "ok" and body["model_version"] == "p3-benign-run-v3"
    return round((time.perf_counter() - start) * 1000, 3)


def wait_ml():
    # Cold starts can outlast other container launches. Never retry measured samples.
    deadline = time.monotonic() + 35
    while True:
        try:
            return ml()
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(1)


def reader():
    watcher = Reader(Path("/data"), Path("/tmp/offset"), lambda rows: push(rows, "127.0.0.1"))
    while True:
        if not watcher.poll():
            time.sleep(2)


def events():
    # One bounded batch of synthetic log rows only. No requests to the application.
    with Path("/data/security.v2.json.log").open("ab") as file:
        now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
        for i in range(500):
            row = dict(schema_version=3, timestamp=now, action="block" if i < 118 else "pass",
                       reason="geo_block" if i < 118 else "none", route_class="main",
                       status=403 if i < 118 else 200)
            file.write((json.dumps(row) + "\n").encode())
    return 118


def verify():
    expr = 'sum(count_over_time({service_name="asg-gateway"}[15m]))'
    rows = json.loads(get(3100, "/loki/api/v1/query?" + urlencode({"query": expr})))["data"]["result"]
    return int(rows[0]["value"][1])


if __name__ == "__main__":
    print(json.dumps(dict(latency=latency, baseline=lambda: latency(False),
                          snapshot=snapshot, reader=reader, ml=ml, wait_ml=wait_ml,
                          events=events, verify=verify)[sys.argv[1]]()))
