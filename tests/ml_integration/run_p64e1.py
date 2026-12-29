"""P6.4E E1 follow-up. No live deployment or modification of frozen model files."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import random
import tempfile

from run_p64e import build, inject, lab, live, measure
from replay_p64e import fixtures, run

MODEL = lab.REPO/"ml/inference/models/p3-benign-run-v3"
SEEDS = (98500,98501,98504)


def candidate(root, version, trace=False):
    path = build(root/version, "gap", trace)
    if version == "gap":
        return path
    if version != "confirm_rate":
        raise ValueError(version)
    thresholds = json.loads((MODEL/"frozen-model-thresholds.json").read_bytes())["thresholds"]
    scales = json.loads((MODEL/"fit/rate-baseline.json").read_bytes())["scales"]
    if scales != [9,63] or thresholds["rate"] != 1:
        raise ValueError("Requires frozen v3")
    inject(path/"ml_inference_client.lua","        verdict.compact =", f"""        verdict.marginal = verdict.status == "ok" and verdict.anomaly == true
            and type(verdict.rate_score) == "number" and verdict.rate_score > 1
            and type(verdict.if_score) == "number" and verdict.if_score <= {thresholds['isolation_forest']}
            and features.requests_per_10s == 10 and features.requests_per_60s <= 63
        verdict.compact =""")
    policy = path/"adaptive_policy.lua"
    inject(policy, "        compact = st.compact,", "        marginal = st.marginal,\n        compact = st.compact,")
    inject(policy, "    st.compact = verdict.compact", """    if st.streak == 0 or st.level > 0 then st.marginal = nil end
    if st.level == 0 and verdict.marginal and (st.streak == 0 or st.marginal) then
        st.marginal = true
    else
        st.marginal = nil
    end
    st.compact = verdict.compact""")
    inject(policy,"        if st.streak >= h_block then", """        if st.marginal and st.streak < h_throttle + 2 then
            -- Keep the original evidence for any stronger prediction.
        elseif st.marginal then
            st.level = 1
        elseif st.streak >= h_block then""")
    return path


def schedules():
    yield from fixtures()
    for seed in range(98600,98630):
        rng = random.Random(seed)
        times = [0]
        for _ in range(89):
            times.append(times[-1]+rng.randint(800,1200))
        for delay in (22,70):
            for name,n in (("fresh",15),("long",90)):
                yield dict(seed=seed,scenario=name,times=times[:n],delay=delay,
                           refresh=1000,start=0,stop=0)


def trial(version, scenario, seed, key):
    schedule = None
    if scenario=="E1":
        schedule = next(c["times"] for c in fixtures() if c["scenario"]=="E1" and c["seed"]==seed)
    return measure(version,scenario,seed,key,schedule=schedule)


def replay(root):
    totals = Counter()
    threshold = json.loads((MODEL/"frozen-model-thresholds.json").read_bytes())["thresholds"]

    def observe(v,c,rows):
        if c["scenario"] not in ("long","E1","fresh","recovery"):
            return
        latest = None
        for i,row in enumerate(rows):
            if i and "pred" in rows[i-1]:
                assert rows[i-1]["ms"]+c["delay"] <= row["ms"]
                latest = rows[i-1]["pred"]
            if latest is None:
                cause = "cold"
            else:
                pair = (latest["if_score"]>threshold["isolation_forest"],latest["rate_score"]>1)
                cause = {(True,True):"both",(False,True):"rate",
                         (True,False):"forest",(False,False):"clean"}[pair]
            totals[v,c["scenario"],i//15,cause,row["code"]] += 1

    run(root,schedules=schedules,builder=candidate,versions=("gap","confirm_rate"),observe=observe)
    with open("signals.csv","x",newline="") as out:
        w = csv.writer(out,lineterminator="\n")
        w.writerow(["version","scenario","batch15","signal","status","count"])
        for key,count in sorted(totals.items()):
            w.writerow([*key,count])


if __name__=="__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--replay",action="store_true")
    args = parser.parse_args()
    versions = ("gap","confirm_rate")
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp:
        if args.replay:
            replay(Path(tmp))
        else:
            with open("live.jsonl","x") as out:
                live(Path(tmp),out,versions,builder=candidate,runner=trial,
                     scenarios=("E1","E2","mixed"),seeds=SEEDS)
