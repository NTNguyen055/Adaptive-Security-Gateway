"""Validate paired trials, session isolation, and the full P6.4E1 replay regression."""
import csv
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
from statistics import median

HERE = Path(__file__).resolve().parent
VERSIONS = ("gap","session_groups","combined")


def save(path,rows):
    with path.open("x",newline="") as out:
        w = csv.DictWriter(out,fieldnames=rows[0],lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def main(live,replay,dest):
    records = list(map(json.loads,live.read_text().splitlines()))
    assert Counter((r["version"],r["scenario"],r["seed"]) for r in records)==Counter(
        (v,c,i) for v in VERSIONS[:2] for c in ("session","guest","same") for i in (99400,99401))
    trials = []
    for r in records:
        assert len(r["rows"])==r["hooks"]==len(r["trace"])==50
        assert r["burst"]==r["hard"]==r["rule"]==r["l2"]==0
        assert sum(t["level"]>0 for t in r["trace"])==r["adaptive"]
        hits = [actor for _,actor,status,_ in r["rows"] if status!=200]
        assert len(hits)==r["adaptive"]
        trials.append(dict(version=r["version"],scenario=r["scenario"],seed=r["seed"],
            slow_hits=hits.count("slow"),dense_hits=hits.count("dense"),
            calls=int(r["calls"]),timeout=int(r["timeout"])))
    rows = list(csv.DictReader(replay.read_text().splitlines()))
    assert len(rows)==2070
    by_key = {(r["version"],r["scenario"],r["seed"],r["delay"]):r for r in rows}
    assert len(by_key)==len(rows)
    prior = HERE.parents[1]/"docs/evidence/p64e1/replay.csv"
    for r in csv.DictReader(prior.read_text().splitlines()):
        for v in (VERSIONS[:2] if r["version"]=="gap" else ("combined",)):
            current = by_key[v,r["scenario"],r["seed"],r["delay"]]
            assert all(current[k]==r[k] for k in ("n","hits","calls","prior"))
    for (v,c,i,d),r in by_key.items():
        if v=="session_groups" and c not in ("session","guest","e1_nat"):
            assert dict(r,version="gap")==by_key["gap",c,i,d]
    totals = []
    for c in sorted(set(r["scenario"] for r in rows)):
        for v in VERSIONS:
            g = [r for r in rows if (r["version"],r["scenario"])==(v,c)]
            assert len(g) in (30,60)
            assert {(r["seed"],r["delay"]) for r in g}=={
                (r["seed"],r["delay"]) for r in rows if r["scenario"]==c}
            first = [int(r["prior"]) for r in g if r["prior"]]
            totals.append(dict(scenario=c,version=v,trials=len(g),
                **{k:sum(int(r[k]) for r in g) for k in ("n","hits","slow","slow_hits","other_hits","calls")},
                trials_with_hit=sum(int(r["hits"])>0 for r in g),
                prior=median(first) if first else ""))
    for c in ("session","guest","e1_nat"):
        group = [r for r in totals if r["scenario"]==c]
        assert group[1]["hits"] < group[0]["hits"],"Check session lookup in replay"
    dest.mkdir(parents=True,exist_ok=False)
    save(dest/"https.csv",trials)
    save(dest/"summary.csv",totals)
    (dest/"nat.csv").write_bytes(replay.read_bytes())
    paths = [live,prior,*dest.glob("*.csv"),*HERE.glob("*p64f*"),
             HERE/"run_p64c_lab.py",HERE/"run_p64e.py",HERE/"run_p64e1.py",
             HERE/"run_p64c_replay.py",HERE/"p64_replay.lua"]
    hashes = {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in paths if p.is_file()}
    (dest/"manifest.json").write_bytes((json.dumps(hashes,sort_keys=True,indent=2)+"\n").encode())


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Assertions required")
    main(*map(Path,sys.argv[1:]))
