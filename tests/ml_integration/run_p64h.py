"""Freeze first. Run only on the held-out inputs, in a new local directory."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import random
import secrets
import tempfile

from run_p64g import build, lab, live, trial, tune
from run_p64e import measure
from replay_p64f import prepare_replay, ML, SCORE, docker

HERE = Path(__file__).resolve().parent
DOC = lab.REPO/"docs/evidence/p64h"
LIVE = ("E1A","E2","mixed","outage")
NAT = ("verified","session","anonymous","guest","same","same_account")
VERSIONS = ("gap","guarded","combined_guarded")


def generate(seed):
    rng = random.Random(seed)
    def steps(n,a,b):
        ts = [0]
        for _ in range(n-1):
            ts.append(ts[-1]+rng.randint(a,b))
        return ts
    def clusters(count,size,lo,hi):
        ts = []
        for _ in range(count):
            t = ts[-1]+rng.randint(lo,hi) if ts else 0
            ts.extend(t+x for x in steps(size,32,49))
        return ts
    dense = steps(70,129,187)
    groups = dict(E1A=steps(15,800,1200),E1B=steps(90,800,1200),
                  E1C=clusters(6,3,3100,12500),E1D=clusters(5,4,1500,6500),
                  E1E=steps(121,2600,6900),e1_nat=steps(30,405,595),
                  E2=clusters(2,6,1250,1900),dense=dense,rapid=steps(70,36,51))
    for name in NAT:
        groups[name]=dense
    prefix=dense[:34]
    groups["return"]=prefix+[prefix[-1]+1900+x for x in steps(44,1700,2700)]
    groups["intermittent"]=prefix+[prefix[-1]+2000+x for x in steps(10,1800,2600)]
    groups["intermittent"] += [groups["intermittent"][-1]+2100+x for x in steps(36,138,184)]
    groups["cold"]=groups["warm"]=steps(126,142,181)
    delay = rng.choice([28,48,68])
    for name,times in groups.items():
        start,end = {"cold":(0,6100),"warm":(4700,11700)}.get(name,(0,0))
        yield dict(scenario=name,seed=seed,times=times,delay=delay,start=start,stop=end,refresh=1000)


def inputs():
    paths = [HERE/"compose.lab.yml",HERE/"run_adaptive_e2e.py",DOC/"protocol.md",
             lab.REPO/"docappsystem/docappsystem/userviews.py",lab.REPO/"docappsystem/dasapp/models.py"]
    paths += list(HERE.glob("*p64*.py"))+list(HERE.glob("*.lua"))
    paths += list((lab.REPO/"nginx/lua").glob("*.lua"))
    paths += [p for p in (lab.REPO/"ml/inference/models/p3-benign-run-v3").rglob("*") if p.is_file()]
    return {p.relative_to(lab.REPO).as_posix():sha256(p.read_bytes()).hexdigest() for p in sorted(paths)}


def freeze():
    seeds = sorted(secrets.SystemRandom().sample(range(10000000,99000000),24))
    tests = [c for seed in seeds for c in generate(seed)]
    manifest = dict(files=inputs(),versions=VERSIONS,seeds=seeds,live=LIVE,
                    cases_sha256=sha256(json.dumps(tests,sort_keys=True).encode()).hexdigest())
    with (DOC/"lock.json").open("x") as out:
        json.dump(manifest,out,sort_keys=True,indent=2)


def verify():
    lock=json.loads((DOC/"lock.json").read_bytes())
    tests=[c for seed in lock["seeds"] for c in generate(seed)]
    if inputs()!=lock["files"] or sha256(json.dumps(tests,sort_keys=True).encode()).hexdigest()!=lock["cases_sha256"]:
        raise RuntimeError("Locked inputs changed")
    return tests


def run(root,tests):
    dispatch,paths = prepare_replay(root)
    paths["guarded"] = build(root,"guarded")
    paths["combined_guarded"] = tune(paths.pop("combined"),"guarded")
    del paths["session_groups"]
    exhaustive = [dict(c,refresh=1,delay=0,start=0,stop=0) for c in tests]
    keys=set()
    for path in paths.values():
        keys.update(json.loads(dispatch(path,exhaustive)))
    scores=json.loads(docker(["-v",f"{lab.REPO}/ml:/app/ml:ro"],
                             [ML,"python","-B","-c",SCORE],sorted(keys)))
    with open("replay.jsonl","x") as out:
        for v,path in paths.items():
            lines=dispatch(path,tests,scores).splitlines()
            for c,line in zip(tests,lines,strict=True):
                rows=json.loads(line)
                assert c["times"]==[t["ms"] for t in rows]
                assert all("pred" in t or t.get("outage") for t in rows if "vector" in t)
                print(json.dumps(dict(c,version=v,rows=rows)),file=out)
            print(v,len(lines),flush=True)


def runner(v,name,seed,key):
    if name=="outage":
        return trial(v,name,seed,key)
    schedule=next(generate(seed))["times"] if name=="E1A" else None
    return measure(v,name,seed,key,schedule=schedule)


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Assertions required")
    parser=argparse.ArgumentParser()
    parser.add_argument("phase",choices=["lock","live","replay","verify"])
    phase=parser.parse_args().phase
    if phase=="lock":
        freeze()
    cases=verify()
    print("Verified",len(cases),sha256((DOC/"lock.json").read_bytes()).hexdigest(),flush=True)
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp:
        if phase=="live":
            with open("live.jsonl","x") as out:
                live(Path(tmp),out,VERSIONS[:2],builder=build,runner=runner,
                     scenarios=LIVE,seeds=(cases[0]["seed"],))
        if phase=="replay":
            run(Path(tmp),cases)
