"""Dedicated P5 test demonstrating ML v3 capability in the sub-rate-limit grey zone."""
import datetime
import json
from pathlib import Path
import random
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_policy_comparison as comparison

OUT_PATH = Path(r"D:\ASG-Benchmark\P5\p5-ml-capability-test-v1.json")


def run_human_browsing(url, seed=20261219):
    """Realistic human browsing (~0.3 req/s, irregular intervals 2.0s-4.5s)."""
    rng = random.Random(seed)
    records = []
    t0 = time.perf_counter()
    for _ in range(10):
        records.append(comparison.send_one(url, "/"))
        time.sleep(rng.uniform(2.0, 4.5))
    return comparison.summarize(records, time.perf_counter() - t0)


def run_sub_rate_limit_bot(url):
    """Automated tool staying BELOW hard Rate-Limit (2 req/s < 25 RPS, 30 req < 120/60s) with normal UA."""
    records = []
    t0 = time.perf_counter()
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    for _ in range(30):
        records.append(comparison.send_one(url, "/", headers=headers))
        time.sleep(0.50)
    return comparison.summarize(records, time.perf_counter() - t0)


def main():
    report = {
        "schema_version": "asg-p5-ml-capability-sub-rate-limit-v1",
        "executed_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "rule_based_limits": {"RATE_LIMIT_RPS": 25, "REDIS_RATE_LIMIT_60S": 120},
        "results": {},
    }
    try:
        comparison.run_compose(["up", "-d", "--force-recreate", "db", "redis", "ml-inference", "app"])
        comparison.wait_ready(comparison.DIRECT_URL, timeout_s=90)

        for cfg_name in ("B", "C1"):
            cfg = comparison.CONFIGS[cfg_name]
            comparison.run_compose(["exec", "-T", "redis", "redis-cli", "FLUSHALL"])
            comparison.run_compose(["up", "-d", "--no-deps", "--force-recreate", "gateway"], cfg["env"])
            comparison.wait_ready(comparison.GATEWAY_URL, timeout_s=45)

            print(f"\n=== Running ML Capability Test on {cfg_name}: {cfg['label']} ===", flush=True)
            human_res = run_human_browsing(comparison.GATEWAY_URL)
            # Clear window state via gateway restart? No, wait or flush redis; ngx.shared.DICT is per-worker.
            # Restart gateway cleanly between human and bot scenarios so each starts fresh.
            comparison.run_compose(["up", "-d", "--no-deps", "--force-recreate", "gateway"], cfg["env"])
            comparison.wait_ready(comparison.GATEWAY_URL, timeout_s=45)
            bot_res = run_sub_rate_limit_bot(comparison.GATEWAY_URL)

            report["results"][cfg_name] = {
                "label": cfg["label"],
                "human_browsing": human_res,
                "sub_rate_limit_bot": bot_res,
            }
            print(f"{cfg_name} human_browsing:", json.dumps(human_res))
            print(f"{cfg_name} sub_rate_limit_bot:", json.dumps(bot_res))

        OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
        OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print("\nSaved ML capability report:", OUT_PATH)
    finally:
        comparison.run_compose(["down", "--remove-orphans"])


if __name__ == "__main__":
    main()
