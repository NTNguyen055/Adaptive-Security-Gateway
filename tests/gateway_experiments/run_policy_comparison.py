"""Reproducible P5 comparative experiment runner (A/B/C0/C1/D across E1-E5)."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import datetime
import json
import os
from pathlib import Path
import random
import ssl
import statistics
import subprocess
import time
import urllib.error
import urllib.request

REPO = Path(__file__).resolve().parents[2]
COMPOSE_FILE = Path(__file__).resolve().with_name("compose.lab.yml")
OUT_DIR = Path(r"D:\ASG-Benchmark\P5")

DIRECT_URL = "http://127.0.0.1:18000/"
GATEWAY_URL = "https://127.0.0.1:18443/"

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE

CONFIGS = {
    "A": {"label": "Backend Direct (Django+MySQL)", "target": "direct", "env": {}},
    "B": {
        "label": "OpenResty Rule-Based (ML off)",
        "target": "gateway",
        "env": {"ML_MODE": "off", "ASG_ML_REFRESH_MS": "250"},
    },
    "C0": {
        "label": "Rule-Based + ML Static (hysteresis=1)",
        "target": "gateway",
        "env": {
            "ML_MODE": "enforce",
            "ASG_ML_REFRESH_MS": "250",
            "ASG_ML_HYSTERESIS_THROTTLE": "1",
            "ASG_ML_HYSTERESIS_BLOCK": "2",
        },
    },
    "C1": {
        "label": "Rule-Based + ML Adaptive (hysteresis=2/4)",
        "target": "gateway",
        "env": {
            "ML_MODE": "enforce",
            "ASG_ML_REFRESH_MS": "250",
            "ASG_ML_HYSTERESIS_THROTTLE": "2",
            "ASG_ML_HYSTERESIS_BLOCK": "4",
        },
    },
    "D": {
        "label": "ML Outage Fallback & Recovery",
        "target": "gateway",
        "env": {
            "ML_MODE": "enforce",
            "ASG_ML_REFRESH_MS": "250",
            "ASG_ML_HYSTERESIS_THROTTLE": "2",
            "ASG_ML_HYSTERESIS_BLOCK": "4",
        },
    },
}


def run_compose(args, env_overrides=None):
    env = os.environ.copy()
    if env_overrides:
        env.update(env_overrides)
    return subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), *args],
        cwd=str(REPO),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )


def wait_ready(url, timeout_s=90):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            req = urllib.request.Request(
                url + "health/",
                headers={"Host": "localhost", "X-Forwarded-Proto": "https"},
            )
            with urllib.request.urlopen(req, context=SSL_CTX, timeout=3) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(1.0)
    raise RuntimeError(f"Service at {url} did not become ready within {timeout_s}s")


def send_one(url, path="/", method="GET", headers=None, body=None, timeout=5):
    hdrs = {"Host": "localhost"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url + path.lstrip("/"), data=body, headers=hdrs, method=method)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, context=SSL_CTX, timeout=timeout) as resp:
            status = resp.status
    except urllib.error.HTTPError as exc:
        status = exc.code
    except Exception:
        status = 0
    return status, (time.perf_counter() - t0) * 1000.0


def summarize(records, duration_s):
    statuses = Counter(r[0] for r in records)
    lats = sorted(r[1] for r in records if r[1] > 0)
    n = len(lats)
    p50 = lats[n // 2] if n else 0.0
    p95 = lats[min(n - 1, int(0.95 * (n - 1)))] if n else 0.0
    p99 = lats[min(n - 1, int(0.99 * (n - 1)))] if n else 0.0
    return {
        "total_requests": len(records),
        "duration_s": round(duration_s, 3),
        "rps": round(len(records) / max(duration_s, 1e-6), 2),
        "statuses": {str(k): v for k, v in sorted(statuses.items())},
        "latency_ms": {
            "mean": round(statistics.mean(lats), 2) if n else 0.0,
            "p50": round(p50, 2),
            "p95": round(p95, 2),
            "p99": round(p99, 2),
        },
    }


def capture_docker_stats():
    res = subprocess.run(
        ["docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    stats = {}
    for line in res.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and "asg-p5" in parts[0]:
            stats[parts[0]] = {"cpu": parts[1], "mem": parts[2]}
    return stats


def run_e1_normal(url, seed=20261219):
    rng = random.Random(seed)
    records = []
    t0 = time.perf_counter()
    # Realistic normal browsing (~1 req/s, well within benign 10s/60s bounds)
    for _ in range(15):
        records.append(send_one(url, "/"))
        time.sleep(rng.uniform(0.8, 1.2))
    return summarize(records, time.perf_counter() - t0)


def run_e2_legitimate_burst(url):
    records = []
    t0 = time.perf_counter()
    # Two short legitimate bursts (6 req each) separated by 1.5s quiet period
    for burst in range(2):
        with ThreadPoolExecutor(max_workers=3) as pool:
            futs = [pool.submit(send_one, url, "/") for _ in range(6)]
            for fut in as_completed(futs):
                records.append(fut.result())
        if burst == 0:
            time.sleep(1.5)
    return summarize(records, time.perf_counter() - t0)


def run_e3_http_flood(url):
    records = []
    t0 = time.perf_counter()
    # Sustained high-rate HTTP flood across 3 waves
    for _ in range(3):
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(send_one, url, "/") for _ in range(30)]
            for fut in as_completed(futs):
                records.append(fut.result())
        time.sleep(0.35)
    return summarize(records, time.perf_counter() - t0)


def run_e4_bot_and_login_abuse(url):
    records = []
    t0 = time.perf_counter()
    # Scripted scanner / bad UA + repeated invalid login attempts
    for i in range(10):
        ua = "sqlmap/1.7" if i % 2 == 0 else "python-requests/2.31"
        records.append(send_one(url, "/doLogin/", method="POST", headers={"User-Agent": ua}, body=b"user=test&pass=bad"))
        time.sleep(0.05)
    return summarize(records, time.perf_counter() - t0)


def run_e5_outage_and_recovery(url):
    t0 = time.perf_counter()
    run_compose(["stop", "ml-inference"])
    outage_records = []
    for _ in range(15):
        outage_records.append(send_one(url, "/"))
        time.sleep(0.15)
    run_compose(["start", "ml-inference"])
    # Wait until ml-inference health endpoint is back
    deadline = time.time() + 20
    while time.time() < deadline:
        chk = subprocess.run(
            ["docker", "compose", "-f", str(COMPOSE_FILE), "ps", "--format", "json", "ml-inference"],
            cwd=str(REPO), capture_output=True, text=True, check=False,
        )
        if '"healthy"' in chk.stdout:
            break
        time.sleep(0.5)
    recovery_records = []
    for _ in range(15):
        recovery_records.append(send_one(url, "/"))
        time.sleep(0.15)
    return {
        "outage": summarize(outage_records, 15 * 0.15),
        "recovery": summarize(recovery_records, time.perf_counter() - t0),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="Boot full stack, verify health, and tear down")
    parser.add_argument("--configs", nargs="+", default=["A", "B", "C0", "C1", "D"], choices=list(CONFIGS.keys()))
    args = parser.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    report = {
        "schema_version": "asg-p5-comparative-experiments-v1",
        "executed_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "configs": {},
    }

    try:
        if args.dry_run:
            run_compose(["up", "-d", "--force-recreate"], CONFIGS["B"]["env"])
            wait_ready(DIRECT_URL, timeout_s=90)
            wait_ready(GATEWAY_URL, timeout_s=45)
            st_a, _ = send_one(DIRECT_URL, "/")
            st_b, _ = send_one(GATEWAY_URL, "/")
            print(f"DRY-RUN OK: direct={st_a}, gateway={st_b}")
            print("Container stats:", json.dumps(capture_docker_stats(), indent=2))
            return

        # Boot shared dependencies once (db, redis, ml-inference, app)
        run_compose(["up", "-d", "--force-recreate", "db", "redis", "ml-inference", "app"])
        wait_ready(DIRECT_URL, timeout_s=90)

        for cfg_name in args.configs:
            cfg = CONFIGS[cfg_name]
            print(f"\n=== Running Config {cfg_name}: {cfg['label']} ===", flush=True)
            if cfg["target"] == "direct":
                url = DIRECT_URL
                res = {
                    "E1_normal": run_e1_normal(url),
                    "E2_burst": run_e2_legitimate_burst(url),
                    "E3_flood": run_e3_http_flood(url),
                    "E4_bot_login": run_e4_bot_and_login_abuse(url),
                }
            else:
                run_compose(["exec", "-T", "redis", "redis-cli", "FLUSHALL"])
                run_compose(["up", "-d", "--no-deps", "--force-recreate", "gateway"], cfg["env"])
                wait_ready(GATEWAY_URL, timeout_s=45)
                url = GATEWAY_URL
                if cfg_name == "D":
                    res = {"E5_outage_recovery": run_e5_outage_and_recovery(url)}
                else:
                    res = {
                        "E1_normal": run_e1_normal(url),
                        "E2_burst": run_e2_legitimate_burst(url),
                        "E3_flood": run_e3_http_flood(url),
                        "E4_bot_login": run_e4_bot_and_login_abuse(url),
                    }
            res["docker_stats"] = capture_docker_stats()
            report["configs"][cfg_name] = {"label": cfg["label"], **res}
            print(f"Completed {cfg_name}:", json.dumps(res, indent=2), flush=True)

        out_path = OUT_DIR / "p5-comparative-results-v2.json"
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print("\nSaved P5 results to:", out_path)
    finally:
        run_compose(["down", "--remove-orphans"])


if __name__ == "__main__":
    main()
