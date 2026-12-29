"""Summarize local P6.4G data. Use a new destination for each run."""
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
from statistics import median
import sys


def save(file, rows):
    with file.open("x", newline="") as f:
        writer = csv.DictWriter(f,fieldnames=rows[0],lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def summarize(raw,folder,dest):
    here = Path(__file__).resolve().parent
    baseline = here.parents[1]/"docs/evidence/p64f/nat.csv"
    records = list(map(json.loads,raw.read_text().splitlines()))
    assert Counter((r["version"],r["seed"]) for r in records)==Counter(
        (v,i) for v in ("gap","guarded") for i in range(99500,99503))
    live, callbacks = [], []
    for r in records:
        meta = dict(version=r["version"],seed=r["seed"])
        samples = r["samples"]
        trace = sorted(r["trace"],key=lambda t:t["ms"])
        assert len(trace)==len(r["rows"]) and all(e[2]==200 for e in r["rows"][:48])
        assert all(e[2]=={"ALLOW":200,"THROTTLE":429,"BLOCK_REQUEST":403}[t["decision"]["action"]]
                   for e,t in zip(r["rows"],trace))
        start = trace[48]["ms"]
        cb = r["callbacks"]
        assert Counter(x for x,y,k in cb)==Counter(t["ms"] for t in trace if t["refresh"]=="scheduled")
        for x,y,k in cb:
            callbacks.append(dict(meta,offset_ms=x-start,duration_ms=y-x,result=k))
        errors = int(r["cold"]['asg_ml_predict_total{result="transport_error"}'])
        live.append(dict(meta,cold_errors=errors,callbacks=len(cb),
            superseded=sum(k=="superseded" for x,y,k in cb),
            skips=int(r["cold"].get('asg_ml_refresh_total{result="backoff"}',0)),
            first_result_ms=min(y-start for x,y,k in cb if k=="ok"),
            first_anomaly=next(t["anomaly"] for t in trace[48:] if "anomaly" in t),
            first429_ms=next(e[0] for e in r["rows"] if e[2]==429),
            first403_ms=r["rows"][-1][0],
            cold_cpu_ms=(samples["cold"][1]-samples["start"][1])/1000,
            max_sample_mib=round(max(s[0] for s in samples.values())/1048576,3)))
    data = list(csv.DictReader((folder/"behavior.csv").read_text().splitlines()))
    assert len(data)==900
    totals = []
    for v in ("gap","retry","cool","guarded","idle_clean"):
        for c in ("cold","extended","warm","slowdown","quiet","idle"):
            g = [r for r in data if r["version"]==v and r["scenario"]==c]
            assert sorted(int(r["seed"]) for r in g)==list(range(99000,99030))
            row = dict(version=v,scenario=c)
            for k in ("calls","errors","during","post_hits","post_block"):
                row[k]=sum(int(r[k]) for r in g) if g[0][k] else ""
            for k in ("snapshot_after_restore_ms","stable_allow_ms","first_hit_ms"):
                values=[int(r[k]) for r in g if r[k]]
                assert len(values) in (0,30)
                row[k]=median(values) if values else ""
            totals.append(row)
    old,new = [list(csv.DictReader(p.read_text().splitlines())) for p in (baseline,folder/"regression.csv")]
    assert len(old)==len(new)==2070
    changes=[]
    for x,y in zip(old,new,strict=True):
        if x==y:
            continue
        assert x["scenario"]=="long" and int(y["hits"])<=int(x["hits"])
        assert dict(x,hits=y["hits"],other_hits=y["other_hits"])==y
        changes.append(dict(version=x["version"],seed=x["seed"],delay=x["delay"],
                            old=x["hits"],new=y["hits"]))
    dest.mkdir(parents=True,exist_ok=False)
    save(dest/"live.csv",live)
    save(dest/"callbacks.csv",callbacks)
    save(dest/"summary.csv",totals)
    if changes:
        save(dest/"changes.csv",changes)
    (dest/"behavior.csv").write_bytes((folder/"behavior.csv").read_bytes())
    paths=[raw,baseline,folder/"regression.csv",*dest.glob("*.csv"),*here.glob("*p64g.py"),
           here/"run_p64c_lab.py",here/"replay_p64f.py",here/"run_p64e.py"]
    hashes={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    (dest/"manifest.json").write_bytes((json.dumps(hashes,sort_keys=True,indent=2)+"\n").encode())


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions")
    summarize(*map(Path,sys.argv[1:]))
