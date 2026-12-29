"""Check request conservation before reporting attribution by layer."""
import csv
import json
import math
from pathlib import Path
from statistics import median


def summarize(run):
    rows = run["rows"]
    codes = [row[1] for row in rows]
    n = len(rows)
    assert n == {"E1":15, "E2":12, "fast":50}[run["scenario"]]
    assert all(code in (200,429,403) for code in codes)
    l1 = len(run["l1_burst"]) + run["l1_hard"]
    l2 = run["l2_exceeded"]
    assert n == l1 + len(run["l2"])
    assert len(run["l2"]) == l2 + run["hooks"]
    assert run["rule"] == l1 + l2
    assert run["adaptive"] + run["rule"] == n - codes.count(200)
    readings = [list(map(int, x)) for x in run["l2"]]
    assert all((b,d)==(1000,700) for a,b,c,d in readings)
    assert sum(a>b or c>d for a,b,c,d in readings) == l2
    assert codes.count(429) >= run["rule"]
    times = [x[0] for x in rows]
    latency = sorted(x[2] for x in rows)
    return dict(scenario=run["scenario"],seed=run["seed"],version=run["version"],
                requests=n,allowed=codes.count(200),limited=codes.count(429),blocked=codes.count(403),
                l1_burst=len(run["l1_burst"]),l1_hard=run["l1_hard"],
                max_debt_ms=max(run["l1_burst"],default=0),l2_exceeded=l2,
                l2_max_ip=max((x[0] for x in readings),default=0),
                l2_max_uri=max((x[2] for x in readings),default=0),
                hooks=run["hooks"],adaptive=int(run["adaptive"]),
                calls=int(run["calls"]),timeout=int(run["timeout"]),
                prior=codes.index(429) if 429 in codes else "",
                first429_ms=times[codes.index(429)] if 429 in codes else "",
                first403_ms=times[codes.index(403)] if 403 in codes else "",
                p50=median(latency),p95=latency[math.ceil(.95*n)-1])


if __name__=="__main__":
    runs = [summarize(json.loads(line)) for line in Path("p64b.jsonl").read_text().splitlines()]
    assert len(runs)==18 and {(r["scenario"], r["seed"], r["version"]) for r in runs} == {
        (s,i,v) for s in ("E1","E2","fast") for i in range(81400,81403) for v in ("p63","confirm")}
    with open("https.csv","w",newline="",encoding="utf-8") as out:
        writer=csv.DictWriter(out, fieldnames=runs[0])
        writer.writeheader()
        writer.writerows(runs)
    for name in ("E1","E2","fast"):
        for version in ("p63","confirm"):
            group = [r for r in runs if r["scenario"]==name and r["version"]==version]
            print(name,version,{k:sum(r[k] for r in group) for k in
                  ("requests","allowed","l1_burst","l1_hard","l2_exceeded","adaptive","calls","timeout")})
            if name=="fast":
                print({k:[r[k] for r in group] for k in ("prior","first429_ms","first403_ms","p95")})
