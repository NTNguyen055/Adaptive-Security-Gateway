"""Paired P6.4D experiments in disposable lab copies. Run from an empty directory."""
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import uuid

from run_p64c_lab import candidate, inject, lab, measure, recovery
from run_p64c_replay import fixtures, harness, evaluate, docker, ML, SCORE


def variant(root, name, observe=False):
    path = candidate(root / name, observe)
    policy = path / "p64c_policy.lua"
    wait = {"base":40, "mid":100, "fast":180, "cap2":180, "early":100}[name]
    inject(policy, "0.040", f"{wait/1000:.3f}")
    if name == "cap2":
        inject(policy, "+1, 3)", "+1, 2)")
    if name in ("fast", "cap2", "early"):
        hook = path / "ml_adaptive_hook.lua"
        inject(hook, "    if not cadence then", """    if cadence and features and ctx.security.jwt_valid == true
        and identity ~= ngx.md5(remote) and features.avg_interarrival_ms <= 250
        and features.requests_per_10s >= 5 then
        cadence = math.min(cadence, 300)
    end
    if not cadence then""")
        if name == "early":
            inject(hook, "and features.requests_per_10s >= 5 then",
                   "and features.requests_per_10s >= 5 and features.requests_per_60s <= 12 then")
    return path


def replay(root, out):
    run = harness(root)
    cases = list(fixtures())
    paths = {v:variant(root, v) for v in ("base","fast","cap2","early")}
    exhaustive = [dict(c, refresh=1, delay=0, start=0, stop=0)
                  for c in cases if c["scenario"] in ("verified","extended")]
    keys = set()
    for path in paths.values():
        keys.update(json.loads(run(path, exhaustive)))
    scores = json.loads(docker(["-v",f"{lab.REPO}/ml:/app/ml:ro"],
                               [ML,"python","-B","-c",SCORE],sorted(keys)))
    for name,path in paths.items():
        lines = run(path, cases, scores).splitlines()
        for case,line in zip(cases,lines,strict=True):
            rows = json.loads(line)
            print(json.dumps(dict(version=name,scenario=case["scenario"],seed=case["seed"],
                                  **evaluate(case,rows))),file=out,flush=True)
        print("replay",name,flush=True)


def live(root, out, stage):
    os.environ["COMPOSE_PROJECT_NAME"] = "asg-p64d-" + uuid.uuid4().hex[:12]
    os.environ["ASG_LAB_ML_IMAGE"] = "asg-ml-inference:precommit-path-check"
    os.environ["P64D_KEY"] = secrets.token_hex(32)
    lab.REFRESH_MS = 1000
    spec = lab.COMPOSE_FILE.read_text(encoding="utf-8")
    lab.COMPOSE_FILE = root / "compose.yml"
    lab.COMPOSE_FILE.write_text(spec,encoding="utf-8")
    for before,after in [
        ("p4-integration-test-jwt-secret-key","${P64D_KEY:?missing}"),
        ('RATE_LIMIT_RPS: "200"', 'RATE_LIMIT_RPS: "30"'),
        ('RATE_LIMIT_BURST: "400"', 'RATE_LIMIT_BURST: "60"'),
        ('REDIS_RATE_LIMIT: "1000"', 'REDIS_RATE_LIMIT: "150"'),
        ("  redis:\n    image:", "  redis:\n    tmpfs: [/data]\n    image:"),
        ("../../nginx/lua:", "LAB_PATH:"),
        ("context: ../..","context: "+lab.REPO.as_posix()),
    ]:
        inject(lab.COMPOSE_FILE,before,after)
    spec = lab.COMPOSE_FILE.read_text().replace("../../nginx/",lab.REPO.as_posix()+"/nginx/")
    paths = {v:variant(root,v,True) for v in ("base","mid","fast","cap2","early")}
    # A 68-request recovery trial can exceed the shared helper's 300-line tail.
    def full_logs():
        return lab.run_compose(["logs","gateway"]).stdout

    original_logs = lab.gateway_logs
    lab.gateway_logs = full_logs

    def select(name):
        lab.COMPOSE_FILE.write_text(spec.replace("LAB_PATH", paths[name].as_posix()),encoding="utf-8")

    select("base")
    try:
        lab.run_compose(["up","-d","--no-build","--wait","docapp_django","ml-inference"])
        for scenario,names in [("E2",["base","mid","fast"]),("mixed",["base","fast","early"]),
                               ("recovery",["fast","cap2"])]:
            if stage == "early" and scenario == "mixed":
                names = ["early"]
            elif stage and stage != scenario:
                continue
            for trial in range(3):
                i = trial % len(names)
                for name in names[i:]+names[:i]:
                    select(name)
                    lab.run_compose(["up","-d","--no-build","--force-recreate","--wait","redis"])
                    seed = 97400+trial
                    if scenario == "recovery":
                        r = dict(recovery(name),seed=seed,scenario=scenario)
                    else:
                        r = measure(name,scenario,seed,os.environ["P64D_KEY"])
                    logs = lab.gateway_logs()
                    counts = re.findall(r"\[P64B\] L2 (\d+)/150 (\d+)/105",logs)
                    if not counts or min(int(x) for x,_ in counts)!=1:
                        raise RuntimeError("L2 thresholds or initial state not verified")
                    r["l2_peak"] = max(int(x) for x,_ in counts)
                    print(json.dumps(r),file=out,flush=True)
                    print(scenario,name,seed,r.get("burst"),r.get("adaptive"),r["l2_peak"],flush=True)
    finally:
        lab.gateway_logs = original_logs
        lab.run_compose(["down","--volumes"])


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--replay", action="store_true")
    mode.add_argument("--stage", choices=["E2","mixed","recovery","early"])
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp, open(
            "replay.jsonl" if args.replay else (args.stage or "live")+".jsonl",
            "x",encoding="utf-8") as output:
        if args.replay:
            replay(Path(tmp),output)
        else:
            live(Path(tmp),output,args.stage)
