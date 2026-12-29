"""Validate complete paired groups. Inputs are paths to one or more JSONL files."""
import csv
import hashlib
import json
import math
import statistics
import sys
from collections import Counter
from pathlib import Path


def save(name, rows):
    with open(name, "w", newline="", encoding="utf-8") as out:
        writer = csv.DictWriter(out, fieldnames=rows[0], lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def grouped(records, matrix, seeds):
    expected = Counter((scenario,v,seed) for scenario,versions in matrix.items()
                       for v in versions for seed in seeds)
    found = Counter((r["scenario"],r["version"],r["seed"]) for r in records)
    if expected != found:
        raise ValueError((expected-found,found-expected))
    for scenario,versions in matrix.items():
        for version in versions:
            yield scenario,version,[r for r in records if (r["scenario"],r["version"])==(scenario,version)]


def live(data):
    rows, totals, recovery = [], [], []
    matrix = {"E2":["base","mid","fast"],"mixed":["base","fast","early"],
              "recovery":["fast","cap2"]}
    for case,v,group in grouped(data,matrix,range(97400,97403)):
        times = []
        for r in group:
            events = r["rows"]
            meta = dict(scenario=case,version=v,seed=r["seed"],l2_peak=r["l2_peak"])
            if case == "recovery":
                cold = [e for e in events if e[1]=="cold"]
                assert [e[2] for e in cold] == [200]*48
                assert events[-1][1:3] == ["recovery",403]
                recovery.append(dict(meta,allowed=len(cold),
                    errors=r["cold"]['asg_ml_predict_total{result="transport_error"}'],
                    backoffs=r["cold"].get('asg_ml_refresh_total{result="backoff"}',0),
                    success=r["after"]['asg_ml_predict_total{result="success"}'],
                    first_403_ms=events[-1][0]))
                continue
            assert len(events) == (12 if case=="E2" else 50)
            assert r["hard"] == r["l2"] == 0
            assert r["rule"] == r["burst"]
            assert r["hooks"] == r["l2_peak"] == len(events)-r["burst"]
            assert max(r["waited"],default=0) <= {"base":40,"mid":100,"fast":180,"early":100}[v]
            denied = [e for e in events if e[2]!=200]
            assert len(denied)==r["rule"]+r["adaptive"]
            times.extend(e[3] for e in events)
            rows.append(dict(meta,n=len(events),denied=len(denied),burst=r["burst"],
                adaptive=int(r["adaptive"]),calls=int(r["calls"]),timeouts=int(r["timeout"]),
                waits=len(r["waited"]),slow_hits=sum(e[1]=="slow" for e in denied),
                dense_hits=sum(e[1]=="dense" for e in denied)))
        if times:
            fields = list(rows[-1])[4:]
            totals.append(dict(scenario=case,version=v,
                **{k:sum(r[k] for r in rows[-3:]) for k in fields},
                p95_ms=sorted(times)[math.ceil(len(times)*.95)-1]))
    save("trials.csv", rows)
    save("https.csv", totals)
    save("recovery.csv", recovery)


def replay(data):
    totals = []
    matrix = {c:["base","fast","cap2","early"] for c in
              ("verified","anonymous","same_account","cold","extended","warm")}
    for case,v,group in grouped(data,matrix,range(99000,99030)):
        fields = ("attempts","failed","during_hits","slow","slow_hits","dense_hits")
        lag = [r["recovery_snapshot_ms"] for r in group if r["recovery_snapshot_ms"]!=""]
        assert len(lag)==(30 if case in ("cold","extended","warm") else 0)
        totals.append(dict(scenario=case,version=v,
            **{k:sum(r[k] for r in group) for k in fields},
            median_prior=statistics.median(r["prior"] for r in group),
            median_snapshot_ms=statistics.median(lag) if lag else ""))
    save("replay.csv",totals)


def main(files):
    if not __debug__:
        raise RuntimeError("Run without -O")
    records = [json.loads(line) for path in files for line in path.read_text().splitlines()]
    replay([r for r in records if "rows" not in r])
    live([r for r in records if "rows" in r])
    here = Path(__file__).resolve().parent
    inputs = files + sorted(here.glob("*p64d.py")) + sorted(here.glob("*p64c*.py"))
    inputs += [here/name for name in ("p64c_policy.lua","confirm_lab.lua","compose.lab.yml",
                                      "run_p64b_lab.py","run_p64_replay.py","p64_replay.lua",
                                      "run_adaptive_e2e.py")]
    inputs += [Path(f+".csv") for f in ("trials","https","recovery","replay")]
    hashes = {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}
    if len(hashes)!=len(inputs):
        raise ValueError("duplicate input filename")
    Path("manifest.json").write_bytes((json.dumps(hashes,indent=2)+"\n").encode())


if __name__ == "__main__":
    main(list(map(Path,sys.argv[1:])))
