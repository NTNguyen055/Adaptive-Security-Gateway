"""P6.4H post-processing only. Never modifies the lock or raw measurements."""
from collections import Counter
import csv
from hashlib import sha256
import json
import math
import sys
from pathlib import Path
from statistics import median

from run_p64h import verify, DOC, VERSIONS, NAT, LIVE

OUTPUT=Path(sys.argv[1]) if __name__=="__main__" and len(sys.argv)>1 else DOC

def save(name,rows):
    with (OUTPUT/name).open("x",newline="") as out:
        w=csv.DictWriter(out,fieldnames=rows[0],lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def single(c):
    rows = c["rows"]
    times = c["times"]
    assert [r["ms"] for r in rows]==times
    name=c["scenario"]
    indices=list(range(len(rows)))
    if name in NAT:
        indices=[i for i,r in enumerate(rows) if r["slow"]]
    elif name=="intermittent":
        indices=indices[-36:]
    elif name=="return":
        indices=indices[34:]
    elif c["stop"]:
        indices=[i for i,t in enumerate(times) if c["start"]<=t<c["stop"]]
    hits=[i for i in indices if rows[i]["code"]!=200]
    remaining=[i for i in range(len(rows)) if i not in indices] if name in NAT else []
    stable=lag=""
    if name=="return":
        idx=max(hits,default=33)+1
        if idx+2<len(rows):
            stable=times[idx]-times[33]
    if c["stop"]:
        ok=[t["ms"]+c["delay"]-c["stop"] for t in rows if t["ms"]>=c["stop"] and "pred" in t]
        if ok:
            lag=ok[0]
    return dict(version=c["version"],scenario=name,seed=c["seed"],delay=c["delay"],
                n=len(indices),hits=len(hits),other=len(remaining),
                other_hits=sum(rows[i]["code"]!=200 for i in remaining),
                prior=indices.index(hits[0]) if hits else "",
                latency_ms=times[hits[0]]-times[indices[0]] if hits else "",
                stable_ms=stable,restored_ms=lag,calls=sum("vector" in t for t in rows),
                errors=sum(bool(t.get("outage")) for t in rows))


def main():
    tests=verify()
    OUTPUT.mkdir(parents=True,exist_ok=True)
    expected={(c["scenario"],c["seed"]):c for c in tests}
    trials=[]
    with open("replay.jsonl") as src:
        for c in map(json.loads,src):
            original=expected[c["scenario"],c["seed"]]
            assert all(c[k]==val for k,val in original.items())
            trials.append(single(c))
    assert Counter((r["version"],r["scenario"],r["seed"]) for r in trials)==Counter(
        (v,c,i) for v in VERSIONS for c,i in expected)
    business=list(csv.DictReader(Path("business.csv").read_text().splitlines()))
    assert Counter((r["version"],int(r["seed"])) for r in business)==Counter(
        (r["version"],r["seed"]) for r in trials if r["scenario"]=="E1D")
    totals=[]
    for name in sorted({r["scenario"] for r in trials}):
        for v in VERSIONS:
            group=[r for r in trials if r["version"]==v and r["scenario"]==name]
            result=dict(scenario=name,version=v,affected=sum(r["hits"]>0 for r in group),
                        **{k:sum(r[k] for r in group) for k in ("n","hits","other","other_hits","calls","errors")})
            for field in ("prior","latency_ms","stable_ms","restored_ms"):
                values=[r[field] for r in group if r[field]!=""]
                result[field]=median(values) if values else ""
                result[field+"_count"]=len(values)
            result["completed"]=sum(int(r["completed"]) for r in business if r["version"]==v) if name=="E1D" else ""
            totals.append(result)
    live=[]
    for r in map(json.loads,Path("live.jsonl").read_text().splitlines()):
        rows=r["rows"]
        assert len(rows)==r["hooks"]+r["burst"]==len(r["trace"])+r["burst"]
        assert sum(e[2]!=200 for e in rows)==r["adaptive"]+r["burst"]
        times=sorted(e[3] for e in rows)
        sample=r.get("samples")
        live.append(dict(scenario=r["scenario"],version=r["version"],seed=r["seed"],n=len(rows),
             denied=sum(e[2]!=200 for e in rows),slow_hits=sum(e[1]=="slow" and e[2]!=200 for e in rows),
             burst=r["burst"],p95_ms=times[math.ceil(.95*len(rows))-1],
             errors=r.get("cold",{}).get('asg_ml_predict_total{result="transport_error"}',""),
             cold_hits=sum(e[1]=="cold" and e[2]!=200 for e in rows),
             first403_ms=rows[-1][0] if sample else "",
             cpu_ms=(sample["cold"][1]-sample["start"][1])/1000 if sample else "",
             max_sample_mib=round(max(x[0] for x in sample.values())/1048576,3) if sample else ""))
    assert Counter((r["scenario"],r["version"]) for r in live)==Counter(
        (c,v) for c in LIVE for v in VERSIONS[:2])
    save("trials.csv",trials)
    save("summary.csv",totals)
    save("business.csv",business)
    save("https.csv",live)
    paths=[Path("replay.jsonl"),Path("live.jsonl"),Path(__file__),DOC/"lock.json",*OUTPUT.glob("*.csv")]
    hashes={p.name:sha256(p.read_bytes()).hexdigest() for p in paths}
    (OUTPUT/"results.json").write_bytes((json.dumps(hashes,indent=2,sort_keys=True)+"\n").encode())


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Assertions required")
    main()
