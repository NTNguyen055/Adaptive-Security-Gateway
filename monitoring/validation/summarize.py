"""Read saved samples from stdin. Keep gaps and resets visible."""
from datetime import datetime
import json
import sys


def summarize(rows):
    if not rows:
        raise ValueError("No samples")
    times = [datetime.fromisoformat(row["utc"]) for row in rows]
    intervals = [(b-a).total_seconds() for a, b in zip(times, times[1:])]
    if any(gap <= 0 for gap in intervals):
        raise ValueError("Duplicate or unordered timestamps")
    report = dict(first=rows[0]["utc"], last=rows[-1]["utc"], samples=len(rows),
                  gaps_over_11m=sum(gap > 660 for gap in intervals),
                  errors=[(r["utc"], r["errors"]) for r in rows if r["errors"]])
    for key in ("disk_used", "disk_free", "memory_available", "swap_used",
                "prometheus_data", "grafana_data", "event_data", "gateway_audit",
                "nginx_logs", "cpu_busy_pct_1s", "scrapes_ok_10m", "up"):
        values = [r[key] for r in rows if r.get(key) is not None]
        report[key] = dict(n=len(values), first=rows[0].get(key), last=rows[-1].get(key),
                           minimum=min(values, default=None), maximum=max(values, default=None))
    for key in ("application_total", "http5xx_total", "blocks_total", "predict_total"):
        values = [r[key] for r in rows if r.get(key) is not None]
        report[key] = dict(n=len(values), observed_decreases=sum(
            b < a for a, b in zip(values, values[1:])))
    return report


if __name__ == "__main__":
    print(json.dumps(summarize([json.loads(line) for line in sys.stdin]), indent=2))
