"""Verify the P6.4E1 evidence and write tables into a new directory."""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
from statistics import median

from run_p64e1 import SEEDS, MODEL

VERSIONS = ("gap","confirm_rate")


def save(file,rows):
    with file.open("x",newline="") as f:
        writer = csv.DictWriter(f,fieldnames=rows[0],lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def main(live,offline,cross,dest):
    src = Path(__file__).resolve().parent
    raw = live/"live.jsonl"
    records = list(map(json.loads,raw.read_text().splitlines()))
    assert Counter((r["version"],r["scenario"],r["seed"]) for r in records)==Counter(
        (v,c,i) for v in VERSIONS for c in ("E1","E2","mixed") for i in SEEDS)
    trials,trace = [],[]
    for r in records:
        c = r["scenario"]
        events = r["rows"]
        assert len(events)=={"E1":15,"E2":12,"mixed":50}[c]
        assert r["rule"]==r["hard"]==r["burst"]==r["l2"]==0
        assert r["hooks"]==len(events)==len(r["trace"])
        assert sum(t[2]!=200 for t in events)==r["adaptive"]==sum(t["level"]>0 for t in r["trace"])
        meta = {k:r[k] for k in ("version","scenario","seed")}
        trials.append(dict(meta,n=len(events),hits=int(r["adaptive"]),calls=int(r["calls"]),
                           timeouts=int(r["timeout"]),waits=len(r["waited"]),
                           slow_hits=sum(e[1]=="slow" and e[2]!=200 for e in events),
                           dense_hits=sum(e[1]=="dense" and e[2]!=200 for e in events)))
        if c!="E1":
            continue
        seq = sorted(r["trace"],key=lambda t:t["ms"])
        vectors = {t["ms"]:t["features"] for t in seq if t["refresh"]=="scheduled"}
        for i,t in enumerate(seq,1):
            snap = t.get("snapshot")
            f = vectors[snap] if snap else {}
            trace.append(dict(meta,i=i,ms=t["ms"]-seq[0]["ms"],
                              age_ms=t["ms"]-snap if snap else None,
                              n10=f.get("requests_per_10s"),n60=f.get("requests_per_60s"),
                              if_score=t.get("score"),rate=t.get("rate"),level=t["level"],
                              action=t["decision"]["action"]))
    summary = []
    for folder,scenarios in [(offline,["E1","E2","third","dense","rapid","fresh","long"]),
                             (cross,["from_gap","from_confirm_rate"])]:
        with (folder/"replay.csv").open() as f:
            rows = list(csv.DictReader(f))
        for c in scenarios:
            seeds = SEEDS if c.startswith("from_") else (
                range(98600,98630) if c in ("fresh","long") else range(98500,98530))
            for v in VERSIONS:
                for delay in ("22","70"):
                    group = [r for r in rows if (r["version"],r["scenario"],r["delay"])==(v,c,delay)]
                    assert sorted(int(r["seed"]) for r in group)==list(seeds)
                    prior = [int(r["prior"]) for r in group if r["prior"]]
                    summary.append(dict(version=v,scenario=c,delay=delay,
                        n=sum(int(r["n"]) for r in group),hits=sum(int(r["hits"]) for r in group),
                        calls=sum(int(r["calls"]) for r in group),prior=median(prior) if prior else ""))
    assert sum(int(r["count"]) for r in csv.DictReader(
        (offline/"signals.csv").read_text().splitlines()))==14400
    dest.mkdir(parents=True,exist_ok=False)
    save(dest/"https.csv",trials)
    save(dest/"e1_trace.csv",trace)
    save(dest/"summary.csv",summary)
    for name in ("replay.csv","signals.csv"):
        (dest/name).write_bytes((offline/name).read_bytes())
    (dest/"paired.csv").write_bytes((cross/"replay.csv").read_bytes())
    paths = [raw,*dest.glob("*.csv"),*src.glob("*p64e1.py"),
             src/"replay_p64e.py",src/"run_p64e.py",src/"run_p64c_lab.py",
             MODEL/"frozen-model-thresholds.json",MODEL/"fit/rate-baseline.json"]
    hashes = {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    (dest/"manifest.json").write_bytes((json.dumps(hashes,sort_keys=True,indent=2)+"\n").encode())


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Run without -O")
    parser = argparse.ArgumentParser()
    for name in ("live","offline","cross","dest"):
        parser.add_argument(name,type=Path)
    main(**vars(parser.parse_args()))
