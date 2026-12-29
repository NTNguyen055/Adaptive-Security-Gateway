"""Bounded 72-hour observation. Run from a private snapshot next to sample.py."""
import datetime
import json
import subprocess
import time
from pathlib import Path

import sample

STEP = 600
INTERVALS = 432
JOB = 'job="adaptive_security_gateway"'


def observe():
    row = sample.sample()
    epoch = int(datetime.datetime.fromisoformat(row["utc"]).timestamp())
    try:
        row["gateway_started"] = subprocess.check_output(
            ["docker", "inspect", "-f", "{{.State.StartedAt}}", "openresty_gateway"],
            text=True, timeout=5, stderr=subprocess.DEVNULL).strip()
    except Exception as exc:
        row["errors"].append("gateway_started:" + type(exc).__name__)
    queries = {
        "mode": "asg_ml_mode{" + JOB + "}",
        "scrapes_total_10m": "count_over_time(up{" + JOB + "}[10m])",
        "scrape_age_s": "time()-timestamp(up{" + JOB + "})",
        "adaptive_total": 'asg_final_decisions_total{' + JOB + ',source="adaptive"}',
        "refresh_errors": "asg_ml_refresh_errors_total{" + JOB + "}",
        "predict_success": 'asg_ml_predict_total{' + JOB + ',result="success"}',
        "predict_timeouts": 'asg_ml_predict_total{' + JOB + ',result="timeout"}',
    }
    for metric, label, values in (
        ("decisions", "action", ("allow", "fallback", "throttle", "block")),
        ("state", "result", ("processed", "duplicate_or_older", "busy", "stale", "fallback")),
    ):
        for value in values:
            queries[metric + "_" + value] = (
                "asg_ml_shadow_" + metric + "_total{" + JOB + "," + label + '="' + value + '"}'
            )
    for key, expr in queries.items():
        try:
            if key not in ("mode", "scrapes_total_10m", "scrape_age_s"):
                expr = "sum(" + expr + ")"
            row[key] = sample.prom(expr, epoch)
        except Exception as exc:
            row[key] = None
            row["errors"].append(key + ":" + type(exc).__name__)
    return row


def run(path, clock=time.monotonic, sleep=time.sleep, collect=observe):
    start = clock()
    with path.open("x", encoding="utf-8") as stream:
        for index in range(INTERVALS + 1):
            delay = start + STEP * index - clock()
            if delay <= -STEP:
                continue  # never backfill missing observations
            if delay > 0:
                sleep(delay)
            try:
                row = collect()
                line = json.dumps(dict(row, slot=index), allow_nan=False)
            except Exception as exc:
                line = json.dumps(dict(slot=index, utc=datetime.datetime.now(
                    datetime.timezone.utc).isoformat(), errors=[type(exc).__name__]))
            print(line, file=stream, flush=True)


if __name__ == "__main__":
    run(Path(__file__).with_name("samples.jsonl"))
