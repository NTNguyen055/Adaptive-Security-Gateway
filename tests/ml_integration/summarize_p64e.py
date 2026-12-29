"""Run with live.jsonl, gap.jsonl and replay.csv in the output directory."""
import csv
from collections import Counter
import json
from pathlib import Path
from statistics import median


def save(path, rows):
    with open(path,"w",newline="") as f:
        w = csv.DictWriter(f,fieldnames=rows[0],lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def main():
    records = [json.loads(line) for name in ("live","gap")
               for line in Path(name+".jsonl").read_text().splitlines()]
    versions = ("early","defer","gap")
    assert Counter((r["version"],r["scenario"],r["seed"]) for r in records)==Counter(
        (v,c,i) for v in versions for c in ("E2","mixed") for i in range(98400,98403))
    trials, traces = [], []
    for r in records:
        v,c,seed = r["version"],r["scenario"],r["seed"]
        rows = r["rows"]
        assert len(rows)==(12 if c=="E2" else 50)
        assert len(rows)==r["hooks"]==len(r["trace"])
        assert r["burst"]==r["hard"]==r["l2"]==r["rule"]==0
        assert r["adaptive"]==sum(t[2]!=200 for t in rows)
        assert r["adaptive"]==sum(t["level"]>0 for t in r["trace"])
        trials.append(dict(version=v,scenario=c,seed=seed,n=len(rows),
                           adaptive=int(r["adaptive"]),calls=int(r["calls"]),timeout=int(r["timeout"]),
                           slow_hits=sum(t[1]=="slow" and t[2]!=200 for t in rows),
                           dense_hits=sum(t[1]=="dense" and t[2]!=200 for t in rows)))
        if c!="E2":
            continue
        trace = sorted(r["trace"],key=lambda t:t["ms"])
        start = trace[0]["ms"]
        scheduled = {t["ms"]:t["features"] for t in trace if t["refresh"]=="scheduled"}
        for i,t in enumerate(trace,1):
            seq = t.get("snapshot")
            f = scheduled[seq] if seq else {}
            traces.append(dict(version=v,seed=seed,hook=i,time_ms=t["ms"]-start,
                refresh=t["refresh"],lookup=t["lookup"],snapshot_ms=seq-start if seq else "",
                age_ms=t["ms"]-seq if seq else "",n10=f.get("requests_per_10s"),
                n60=f.get("requests_per_60s"),mean_ms=f.get("avg_interarrival_ms"),
                std_ms=f.get("interarrival_std_ms"),if_score=t.get("score"),rate_score=t.get("rate"),
                level=t["level"],action=t["decision"]["action"]))
    save("https.csv",trials)
    save("trace.csv",traces)
    with open("replay.csv") as f:
        replay = list(csv.DictReader(f))
    totals = []
    for v in (*versions,"border"):
        for case in ("E1","E2","third","dense","rapid"):
            for delay in ("22","70"):
                group = [r for r in replay if (r["version"],r["scenario"],r["delay"])==(v,case,delay)]
                assert sorted(int(r["seed"]) for r in group)==list(range(98500,98530))
                prior = [int(r["prior"]) for r in group if r["prior"]]
                totals.append(dict(version=v,scenario=case,delay=delay,
                    n=sum(int(r["n"]) for r in group),hits=sum(int(r["hits"]) for r in group),
                    calls=sum(int(r["calls"]) for r in group),prior=median(prior) if prior else ""))
    assert len(replay)==1200
    save("summary.csv",totals)


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    main()
