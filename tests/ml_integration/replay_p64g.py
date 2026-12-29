"""Matched schedules for service recovery, behavior recovery and P6.4F regression."""
import csv
import json
from pathlib import Path
import tempfile

import replay_p64f
from run_p64c_replay import fixtures, harness, docker, ML, SCORE
from run_p64g import build, tune, lab, inject


def cases():
    for c in fixtures():
        if c["scenario"] in ("cold","extended","warm"):
            yield c
        if c["scenario"]=="verified":
            prefix = c["times"][:36]
            for name,interval in (("slowdown",2000),("quiet",5000)):
                yield dict(c,scenario=name,times=prefix+[prefix[-1]+interval*i for i in range(1,41)])
            yield dict(c,scenario="idle",times=prefix+[prefix[-1]+61000+i*2000 for i in range(8)])


def metrics(case,rows):
    times = case["times"]
    assert times==[r["ms"] for r in rows]
    start,end = case["start"],case["stop"]
    denied = [i for i,r in enumerate(rows) if r["code"]!=200]
    failed = [r for r in rows if r.get("outage")]
    if end and not start:
        assert all(times[i]>=end for i in denied)
    if case["scenario"]=="idle":
        # The first three arrivals lack history. Subsequent NEW predictions
        # may still inherit a decayed adaptive level from before idle.
        assert not any(36<=i<39 for i in denied)
    successful = [r["ms"] for r in rows if "pred" in r and r["ms"]>=end]
    assert successful
    post = [i for i in denied if i>=36]
    first = max(post,default=35)+1
    # Require at least three remaining ALLOWs. Missing = right censored.
    stable = times[first]-times[35] if first+2<len(rows) else ""
    return dict(calls=sum("vector" in r for r in rows),errors=len(failed),
                during=sum(start<=times[i]<end for i in denied),
                snapshot_after_restore_ms=successful[0]-end if end else "",
                first_hit=denied[0] if denied else "",
                first_hit_ms=times[denied[0]] if denied else "",
                post_hits=len(post) if not end else "",
                stable_allow_ms=stable if not end else "",
                post_block=sum(r["code"]==403 for r in rows[36:]) if not end else "")


def run(root):
    dispatch = harness(root)
    inject(root/"fixture.lua","        current.fallback=ctx.security.ml_fallback",
           """        current.level=previous_level
        current.fallback=ctx.security.ml_fallback""")
    tests = list(cases())
    paths = {v:build(root,v) for v in ("gap","retry","cool","guarded","idle_clean")}
    tune(paths["idle_clean"],"guarded")
    inject(paths["idle_clean"]/"adaptive_policy.lua","        if st.level == 2 and st.clean_streak == 1 then",
           """        if now_ms - st.updated_at_ms >= cooldown_ms and verdict.cached_at_ms > st.updated_at_ms then
            st.level = 0
        elseif st.level == 2 and st.clean_streak == 1 then""")
    full = [dict(c,refresh=1,delay=0,start=0,stop=0) for c in tests
            if c["scenario"] not in ("warm","cold")]
    keys = json.loads(dispatch(paths["gap"],full))
    scores = json.loads(docker(["-v",f"{lab.REPO}/ml:/app/ml:ro"],
                               [ML,"python","-B","-c",SCORE],sorted(keys)))
    with open("behavior.csv","x",newline="") as f:
        writer = None
        for version,path in paths.items():
            lines = dispatch(path,tests,scores).splitlines()
            for case,line in zip(tests,lines,strict=True):
                rows = json.loads(line)
                assert all(("pred" in r or r.get("outage")) for r in rows if "vector" in r)
                record = dict(version=version,scenario=case["scenario"],seed=case["seed"],
                              **metrics(case,rows))
                if writer is None:
                    writer = csv.DictWriter(f,fieldnames=record,lineterminator="\n")
                    writer.writeheader()
                writer.writerow(record)
            print(version,len(lines),flush=True)


if __name__=="__main__":
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp:
        run(Path(tmp))
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp:
        replay_p64f.run(Path(tmp),lambda p:tune(p,"guarded"),"regression.csv")
