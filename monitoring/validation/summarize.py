"""Read saved samples from stdin. Keep gaps and resets visible."""
from datetime import datetime
import json
import sys


def continuity(rows, times):
    """Longest sampled Shadow segment. Do not bridge restarts or missing data."""
    longest = 0
    start = None
    breaks = []
    for i, row in enumerate(rows):
        invalid = (row.get("errors") != [] or row.get("mode") != 1
                   or row.get("up") != 1 or row.get("scrapes_ok_10m") != 40
                   or row.get("scrapes_total_10m") != 40
                   or not row.get("gateway_started") or row.get("adaptive_total") != 0
                   or row.get("decisions_allow") is None)
        if invalid:
            breaks.append([i, "missing_or_unhealthy"])
            start = None
            continue
        if start is not None:
            previous = rows[i-1]
            if (not 540 <= (times[i]-times[i-1]).total_seconds() <= 660
                    or row["slot"] != previous["slot"] + 1
                    or row["gateway_started"] != previous["gateway_started"]
                    or row["uptime_s"] <= previous["uptime_s"]
                    or any(row[key] < previous[key] for key in
                           ("predict_total", "application_total", "decisions_allow", "state_processed"))):
                breaks.append([i, "gap_or_reset"])
                start = None
        if start is None:
            start = i
        longest = max(longest, (times[i]-times[start]).total_seconds())
    return dict(longest_shadow_seconds=longest, breaks=breaks,
                complete_72h=not breaks and len(rows) == 433 and rows[0]["slot"] == 0
                and longest >= 72*3600)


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
    if any("slot" in r for r in rows):
        report["continuity"] = continuity(rows, times)
        for key in ("predict_success", "predict_timeouts", "adaptive_total", "refresh_errors",
                    "decisions_allow", "decisions_fallback", "decisions_throttle",
                    "decisions_block", "state_processed", "state_duplicate_or_older",
                    "state_busy", "state_stale", "state_fallback"):
            values = [r[key] for r in rows if r.get(key) is not None]
            report[key] = dict(n=len(values), first=rows[0].get(key), last=rows[-1].get(key),
                               observed_decreases=sum(b < a for a, b in zip(values, values[1:])))
    return report


if __name__ == "__main__":
    print(json.dumps(summarize([json.loads(line) for line in sys.stdin]), indent=2))
