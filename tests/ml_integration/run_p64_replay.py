"""Paired deterministic local replay. No HTTP traffic, holdout data or training."""
import io
import json
from pathlib import Path
import random
import subprocess
import tempfile
import zipfile

from run_p64_pairs import BASE

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ML = "asg-ml-inference:precommit-path-check"
SCORE = """
import sys,json
import numpy as np
from ml.inference.predictor import FrozenModelV3Predictor
p=FrozenModelV3Predictor("/app/ml/inference/models/p3-benign-run-v3",
    "a6447c7e6ddd45c8153d689962cae760bc148c550cec7c9c0ed43cf9520ad349")
keys=json.load(sys.stdin)
a=np.array([json.loads(k) for k in keys])
forest=-p.forest.score_samples((np.log1p(a)-p.medians)/p.iqr_scales)
rate=np.max(a[:,:2]/p.rate_scales, axis=1)
scores={}
for k,i,r in zip(keys,forest,rate):
    scores[k]=dict(status="ok",anomaly=bool(i>p.if_threshold or r>p.rate_threshold),
                   if_score=float(i),rate_score=float(r),model_version="p3-benign-run-v3")
for k in keys[::max(1,len(keys)//40)]:
    v=p.predict({"arrival":json.loads(k)})
    assert v["anomaly"]==scores[k]["anomaly"] and abs(v["if_score"]-scores[k]["if_score"])<1e-10
print(json.dumps(scores))
"""


def scenarios(seed):
    rng = random.Random(seed)
    def spaced(n, low, high):
        times = [0]
        for _ in range(n-1):
            times.append(times[-1]+rng.randint(low, high))
        return times
    yield "E1", spaced(15, 800, 1200)
    yield "E2", [t + rng.randrange(10) for t in (0, 40, 1580, 1620) for _ in range(3)]
    yield "below", spaced(30, 1150, 1400)
    yield "shared", sorted(spaced(15, 800, 1200) + [x+125 for x in spaced(15, 800, 1200)])
    fast = spaced(65, 130, 165)
    yield "fast", fast
    yield "outage", fast
    slow = [x+50 for x in spaced(10, 880, 1000)]
    yield "mixed", sorted(fast + slow)
    # Sensitivity to the unmeasured interval between readiness and the first GET.
    yield "startup", [0] + [50 + (seed-6400)*10 + 150*i for i in range(64)]


def docker(mounts, cmd, payload):
    return subprocess.check_output(["docker", "run", "--rm", "-i", "--network", "none",
                                    "--pull", "never", *mounts, *cmd], input=json.dumps(payload).encode())


def lua(path, cases, scores=None):
    payload = {"cases": cases}
    if scores:
        payload["scores"] = scores
    return docker(["-v", f"{path}:/lua:ro", "-v", f"{HERE}:/lab:ro"],
                  ["--entrypoint", "/usr/local/openresty/luajit/bin/luajit",
                   "adaptive-security-gateway:local", "/lab/p64_replay.lua"], payload)


def main():
    cases = [dict(seed=seed, scenario=name, times=sorted(ts), refresh=refresh,
                  outage=name=="outage", delay=delay)
             for seed in range(6400,6430) for name,ts in scenarios(seed)
             for refresh in (1000,500) for delay in (22,70)]
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        archive = subprocess.check_output(["git","archive","--format=zip",BASE,"nginx/lua"],cwd=ROOT)
        zipfile.ZipFile(io.BytesIO(archive)).extractall(tmp)
        for c in cases:
            if c["scenario"]=="mixed":
                # Tie order matches sorted(fast + slow), stable at equal timestamps.
                fast = dict(scenarios(c["seed"]))["fast"]
                it = iter(fast)
                head = next(it)
                c["slow"] = []
                for i,t in enumerate(c["times"]):
                    if head == t:
                        head = next(it, None)
                    else:
                        c["slow"].append(i)
                assert len(c["slow"]) == 10
        configs = {"main":Path(tmp)/"nginx/lua","p63":ROOT/"nginx/lua"}
        variants = {name:list(cases) for name in configs}
        variants["p63"].extend(dict(c,experiment=exp) for c in cases
                               for exp in ("selective","pilot","confirm") if c["refresh"]==1000)
        vectors = set()
        # The confirm variant changes schedule after the first intervention.
        # Collect every eligible snapshot before scoring so a different feedback
        # path cannot silently fall back to a placeholder prediction.
        exhaustive = [dict(c, refresh=1, delay=0, outage=False) for c in cases
                      if c["refresh"]==1000 and c["delay"]==22]
        for path in configs.values():
            vectors.update(json.loads(lua(path,exhaustive)))
        scores = json.loads(docker(["-v",f"{ROOT}/ml:/app/ml:ro"],[ML,"python","-B","-c",SCORE],sorted(vectors)))
        print(len(scores),"distinct vectors")
        with open("p64-replay.jsonl","x",encoding="utf-8") as out:
            for name,path in configs.items():
                result=lua(path,variants[name],scores).splitlines()
                for case,line in zip(variants[name],result,strict=True):
                    rows=json.loads(line)
                    assert len(rows)==len(case["times"])
                    print(json.dumps(dict(case,label=name,rows=rows)),file=out)
                print(name,len(result),"PASS")


if __name__=="__main__":
    main()
