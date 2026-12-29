"""Post-L1 schedules for P6.4E. Simulate callback completion, not HTTP timing."""
import csv
import json
from pathlib import Path
import random
import tempfile

from run_p64e import build, lab
from run_p64c_replay import harness, docker, ML, SCORE


def fixtures():
    for seed in range(98500,98530):
        rng = random.Random(seed)
        for scenario,n,lo,hi in [("E1",15,800,1200),("E2",18,30,37),
                                  ("dense",65,130,165),("rapid",65,35,45)]:
            times = [0]
            for i in range(1,n):
                gap = rng.randint(1350,1650) if scenario=="E2" and i%6==0 else rng.randint(lo,hi)
                times.append(times[-1]+gap)
            for delay in (22,70):
                yield dict(seed=seed,scenario=scenario,times=times[:12] if scenario=="E2" else times,
                           refresh=1000,delay=delay,start=0,stop=0)
                if scenario=="E2":
                    yield dict(seed=seed,scenario="third",times=times,
                               refresh=1000,delay=delay,start=0,stop=0)


def run(root, *, schedules=fixtures, builder=build, versions=("early","defer","gap","border"),
        observe=None):
    cases = list(schedules())
    dispatch = harness(root)
    paths = {v:builder(root,v) for v in versions}
    exhaustive = [dict(c,refresh=1,delay=0) for c in cases if c["delay"]==22 and c["scenario"]!="E2"]
    keys = set()
    for path in paths.values():
        keys.update(json.loads(dispatch(path,exhaustive)))
    scores = json.loads(docker(["-v",f"{lab.REPO}/ml:/app/ml:ro"],
                               [ML,"python","-B","-c",SCORE],sorted(keys)))
    with open("replay.csv","x",newline="") as out, open("e1.csv","x",newline="") as detail:
        e1 = csv.writer(detail,lineterminator="\n")
        e1.writerow(["version","seed","delay","ms","code","snapshot","if_score","rate_score"])
        writer = csv.writer(out,lineterminator="\n")
        writer.writerow(["version","scenario","seed","delay","n","hits","prior","calls"])
        for v,path in paths.items():
            lines = dispatch(path,cases,scores).splitlines()
            for c,line in zip(cases,lines,strict=True):
                rows = json.loads(line)
                assert [r["ms"] for r in rows]==c["times"]
                hits = [i for i,r in enumerate(rows) if r["code"]!=200]
                assert all("pred" in r for r in rows if "vector" in r)
                if observe:
                    observe(v,c,rows)
                if c["scenario"]=="E1":
                    for i in hits:
                        latest = next(r for r in reversed(rows[:i]) if "pred" in r
                                      and r["ms"]+c["delay"] <= rows[i]["ms"])
                        e1.writerow([v,c["seed"],c["delay"],rows[i]["ms"],rows[i]["code"],
                                     latest["ms"],latest["pred"]["if_score"],latest["pred"]["rate_score"]])
                writer.writerow([v,c["scenario"],c["seed"],c["delay"],len(rows),len(hits),
                                 hits[0] if hits else "",sum("pred" in r for r in rows)])
            print(v,len(lines))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp:
        run(Path(tmp))
