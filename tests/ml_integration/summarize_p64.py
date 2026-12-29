"""Aggregate paired E2E and deterministic hook replay. Fail on incomplete grids."""
from collections import defaultdict
import csv
import hashlib
import json
import math
from pathlib import Path
from statistics import median


def load(name):
    path = Path(name)
    print(path, hashlib.sha256(path.read_bytes()).hexdigest())
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            yield json.loads(line)


def save(name, rows):
    with open(name, "w", newline="", encoding="utf-8") as out:
        writer = csv.DictWriter(out, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)


def first(codes, code):
    return codes.index(code) if code in codes else None


def pairs():
    rows = []
    for run in load("p64-pairs.jsonl"):
        t, codes, latency = zip(*run["rows"])
        assert len(t) == 65
        at, block = first(codes, 429), first(codes, 403)
        counters = run["counters"]
        def total(prefix):
            return sum(v for k,v in counters.items() if k.startswith(prefix))
        assert at is not None and block is not None
        assert len(run["traces"]) == len(t)+1
        assert codes == tuple(sorted(codes, key=(200,429,403).index))
        assert all("level="+str({200:0,429:1,403:2}[code])+" " in trace
                   for code,trace in zip(codes,run["traces"][1:],strict=True))
        assert total("asg_ml_predict_total") == total("asg_ml_refresh_total{result=\"scheduled\"")
        stats = {x["Name"].rsplit("-",1)[0].endswith("gateway"):x for x in run["post_run"]}
        rows.append(dict(trial=run["trial"], version=run["label"], before429=at,
                         first429_ms=t[at], first403_ms=t[block], allowed=codes.count(200),
                         limited=codes.count(429), blocked=codes.count(403),
                         calls=int(total("asg_ml_predict_total")), fallbacks=int(total("asg_ml_fallback_total")),
                         timeouts=int(total('asg_ml_predict_total{result="timeout"')),
                         p50_ms=median(latency), p95_ms=sorted(latency)[math.ceil(.95*len(t))-1],
                         max_start_lag_ms=round(max(x-150*(i+1) for i,x in enumerate(t)),2),
                         gw_cpu_post=stats[True]["CPUPerc"], ml_cpu_post=stats[False]["CPUPerc"],
                         gw_ram_post=stats[True]["MemUsage"], ml_ram_post=stats[False]["MemUsage"]))
    assert len(rows)==15 and {(r["version"],r["trial"]) for r in rows} == {
        (version,i) for version in ("main","p63","p63-fast") for i in range(5)}
    save("pairs.csv", rows)
    for version in ("main","p63","p63-fast"):
        group = [r for r in rows if r["version"]==version]
        print(version, [r["before429"] for r in group],
              {k:median(r[k] for r in group) for k in
               ("first429_ms","first403_ms","calls","p50_ms","p95_ms","fallbacks")})


def replay():
    grouped = defaultdict(list)
    schedules = {}
    for run in load("p64-replay.jsonl"):
        variant = run.get("experiment",run["label"]+"-"+str(run["refresh"]))
        key = run["scenario"],run["delay"],variant
        group = grouped[key]
        rows = run["rows"]
        times = [t["ms"] for t in rows]
        assert times == schedules.setdefault((key[0],run["seed"]),run["times"])
        codes = [t["code"] for t in rows]
        if run["outage"]:
            assert all(t["code"]==200 for t in rows if t["ms"]<=4000)
            assert any(t["code"]==429 for t in rows if t["ms"]>4000)
        if key[0]=="below":
            assert all(t["pred"]["rate_score"]<=1 for t in rows if "pred" in t)
        at = first(codes,429)
        block = first(codes,403)
        group.append(dict(seed=run["seed"], hits=len(rows)-codes.count(200), n=len(rows),
                          collateral=sum(codes[i]!=200 for i in run.get("slow",[])),
                          prior=at, first_ms=times[at] if at is not None else None,
                          block_ms=times[block] if block is not None else None,
                          calls=sum("vector" in t for t in rows),
                          fallback=sum(t["fallback"] for t in rows)))
    assert len(grouped)==112
    table=[]
    for (scenario,delay,variant),rows in sorted(grouped.items()):
        assert len(rows)==30 and {r["seed"] for r in rows}==set(range(6400,6430))
        observed=[r for r in rows if r["prior"] is not None]
        def med(key):
            values = [r[key] for r in rows if r[key] is not None]
            return median(values) if values else ""
        table.append(dict(scenario=scenario,delay=delay,variant=variant, runs=len(rows),
                          requests=sum(r["n"] for r in rows), interventions=sum(r["hits"] for r in rows),
                          with429=len(observed), median_before429=med("prior"), median_429_ms=med("first_ms"),
                          median_403_ms=med("block_ms"), calls=sum(r["calls"] for r in rows),
                          fallbacks=sum(r["fallback"] for r in rows),
                          mixed_slow_hits=sum(r["collateral"] for r in rows) if scenario=="mixed" else ""))
    save("replay.csv",table)


def benign():
    rows = []
    for run in load("p64-benign.jsonl"):
        n = len(run["rows"])
        assert n == {"E1": 15, "E2": 12}[run["scenario"]]
        denied = sum(code != 200 for _,code,_ in run["rows"])
        def count(source):
            return sum(v for k,v in run["decisions"].items() if f'source="{source}"' in k)
        adaptive, rule = count("adaptive"), count("rule")
        assert denied == adaptive + rule, run["decisions"]
        assert len(run["traces"]) + rule == n, (run["label"], run["scenario"], run["trial"])
        rows.append(dict(trial=run["trial"], version=run["label"], scenario=run["scenario"],
                         requests=n, rule=rule, adaptive=adaptive, allowed=n-denied,
                         hook_calls=len(run["traces"]),
                         fallback=sum("fallback=true" in t for t in run["traces"]),
                         p50_ms=median(t[2] for t in run["rows"]),
                         p95_ms=sorted(t[2] for t in run["rows"])[math.ceil(.95*n)-1]))
    assert len(rows)==12 and {(r["version"],r["trial"],r["scenario"]) for r in rows} == {
        (v,i,s) for v in ("main","p63") for i in range(3) for s in ("E1","E2")}
    save("benign.csv",rows)


if __name__=="__main__":
    pairs()
    replay()
    benign()
