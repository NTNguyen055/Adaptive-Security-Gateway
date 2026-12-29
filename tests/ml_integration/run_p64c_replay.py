"""Repeat identical hook admissions with different identity and outage contexts."""
import csv
import json
from pathlib import Path
import random
from statistics import median
import tempfile

from run_p64b_lab import HERE, inject, prepare
from run_p64c_lab import candidate
from run_p64_replay import ROOT, ML, SCORE, docker


def fixtures():
    for seed in range(99000, 99030):
        rng = random.Random(seed)
        times = [0]
        for _ in range(119):
            times.append(times[-1] + rng.randint(135, 180))
        for name, start, end in (("verified",0,0), ("anonymous",0,0), ("same_account",0,0),
                                 ("cold",0,4000), ("extended",0,11000), ("warm",5000,11000)):
            yield dict(seed=seed, scenario=name, times=times if end else times[:65],
                       refresh=1000, delay=55, start=start, stop=end)


def harness(root):
    file = root / "fixture.lua"
    file.write_bytes((HERE / "p64_replay.lua").read_bytes())
    inject(file, 'md5=function() return "client" end', 'md5=function(s) return s end')
    inject(file, 'if case.outage and pending.row.ms < 4000 then',
           'if pending.row.ms >= case.start and pending.row.ms < case.stop then')
    inject(file, "for _,t in ipairs(case.times) do", "for i,t in ipairs(case.times) do")
    inject(file, "current={ms=t}", """local slow = case.stop==0 and i%5==3
        current={ms=t,slow=slow}
        if case.scenario=="verified" or case.scenario=="same_account" then
            ctx.security.jwt_valid=true
            ctx.identity={user_id=(case.scenario=="verified" and slow) and 2 or 1}
        end""")

    def run(path, cases, scores=None):
        data = dict(cases=cases)
        if scores:
            data["scores"] = scores
        return docker(["-v",f"{path}:/lua:ro","-v",f"{file}:/fixture.lua:ro"],
                      ["--entrypoint","/usr/local/openresty/luajit/bin/luajit",
                       "adaptive-security-gateway:local","/fixture.lua"],data)
    return run


def evaluate(case, rows):
    assert case["times"] == [r["ms"] for r in rows]
    start, stop = case["start"],case["stop"]
    during = [r for r in rows if start <= r["ms"] < stop]
    if stop and not start:
        assert all(r["code"] == 200 for r in during)
    slow = [r for r in rows if r["slow"]]
    hits = [r for r in rows if r["code"] != 200]
    recovery = [r["ms"]-stop for r in rows if r["ms"] >= stop and "pred" in r]
    assert recovery
    return dict(attempts=sum("vector" in r for r in rows),
                failed=sum("outage" in r for r in during),
                during_hits=sum(r["code"] != 200 for r in during),
                recovery_snapshot_ms=recovery[0] if stop else "",
                prior=rows.index(hits[0]) if hits else len(rows),
                slow=len(slow), slow_hits=sum(r["code"] != 200 for r in slow),
                dense_hits=sum(not r["slow"] for r in hits))


def main():
    cases = list(fixtures())
    with tempfile.TemporaryDirectory(dir=ROOT) as folder:
        root = Path(folder)
        run = harness(root)
        versions = {"confirm":prepare(root, True), "p64c":candidate(root / "new")}
        exhaustive = [dict(c, refresh=1, delay=0, start=0, stop=0)
                      for c in cases if c["scenario"] in ("verified","extended")]
        keys = set()
        for path in versions.values():
            keys.update(json.loads(run(path, exhaustive)))
        scores = json.loads(docker(["-v",f"{ROOT}/ml:/app/ml:ro"],
                                   [ML,"python","-B","-c",SCORE],sorted(keys)))
        results = []
        with open("p64c-replay.jsonl","x",encoding="utf-8") as out:
            for label,path in versions.items():
                lines = run(path, cases, scores).splitlines()
                for case,line in zip(cases,lines,strict=True):
                    rows = json.loads(line)
                    results.append(dict(version=label,scenario=case["scenario"],seed=case["seed"],
                                        **evaluate(case, rows)))
                    print(json.dumps(dict(case,version=label,rows=rows)),file=out)
    with open("replay.csv","x",encoding="utf-8",newline="") as out:
        writer = csv.DictWriter(out, fieldnames=results[0])
        writer.writeheader()
        writer.writerows(results)
    for name in sorted({c["scenario"] for c in cases}):
        for version in versions:
            rows=[r for r in results if r["version"]==version and r["scenario"]==name]
            assert len(rows)==30
            fields=("attempts","failed","during_hits","slow","slow_hits","dense_hits")
            print(name,version,*[sum(r[f] for r in rows) for f in fields],
                  median(r["recovery_snapshot_ms"] or 0 for r in rows),median(r["prior"] for r in rows))


if __name__ == "__main__":
    main()
