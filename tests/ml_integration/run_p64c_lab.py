"""Isolated lab copies only. Compare Confirm vs bounded delay, verified groups and backoff."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import random
import re
import secrets
import shutil
import tempfile
import time
import urllib.error
import urllib.request
import uuid

import run_adaptive_e2e as lab
from run_p64b_lab import HERE, inject, prepare


def candidate(root, observe=False):
    path = prepare(root, True, observe)
    shutil.copyfile(HERE / "p64c_policy.lua", path / "p64c_policy.lua")
    hook = path / "ml_adaptive_hook.lua"
    inject(hook, "local identity = ngx.md5(remote)",
           'local identity = require("p64c_policy").group(ctx, remote)')
    inject(hook, "if features and tracker.should_refresh",
           '''if features and not require("p64c_policy").ready(verdict_dict, group_key, now_ms) then
        refresh = "backoff"
    elseif features and tracker.should_refresh''')
    client = path / "ml_inference_client.lua"
    inject(client, 'local saved = dict:safe_set("mlerr:"',
           '''require("p64c_policy").failed(dict, group_key, now_ms)
        local saved = dict:safe_set("mlerr:"''')
    inject(client, 'dict:delete("mlerr:" .. group_key)',
           '''require("p64c_policy").recovered(dict, group_key)
    dict:delete("mlerr:" .. group_key)''')
    inject(path / "rate_limit.lua", "if delay > 0 then",
           '''if delay > 0 then
        if require("p64c_policy").wait(delay) then
            ngx.log(ngx.WARN, "[P64C] waited_ms=", math.ceil(delay*1000))
            return
        end''')
    return path


def request(start, actor, token=None, session=None):
    headers = {"Host":"localhost"}
    if session:
        headers["Cookie"] = "sessionid=" + session
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(lab.GATEWAY_URL + ("api/lab/" if token else ""), headers=headers)
    t = time.perf_counter()
    try:
        with urllib.request.urlopen(req, context=lab.SSL_CTX, timeout=4) as response:
            status = response.status
    except urllib.error.HTTPError as exc:
        status = exc.code
    if status not in (200,403,429):
        raise ValueError(status)
    return [round((t-start)*1000,2),actor,status,round(1000*(time.perf_counter()-t),2)]


def measure(label, scenario, seed, secret, schedule=None, sessions=None):
    import jwt
    lab.run_compose(["up","-d","--no-deps","--force-recreate","gateway"], {"ML_MODE":"enforce"})
    url = lab.GATEWAY_URL
    try:
        lab.GATEWAY_URL = url + "health/"
        lab.wait_gateway_ready()
    finally:
        lab.GATEWAY_URL = url
    rng = random.Random(seed)
    rows = []
    start = time.perf_counter()
    if sessions is not None:
        for i in range(50):
            actor = "slow" if i%5==2 else "dense"
            time.sleep(max(0,start+i*.16-time.perf_counter()))
            rows.append(request(start,actor,session=sessions[actor]))
    elif schedule is not None:
        for ms in schedule:
            time.sleep(max(0,start+ms/1000-time.perf_counter()))
            rows.append(request(start,"guest"))
    elif scenario == "E2":
        for burst in range(2):
            if burst:
                time.sleep(rng.uniform(1.35,1.65))
            with ThreadPoolExecutor(3) as pool:
                jobs = [pool.submit(request, start, "guest") for _ in range(6)]
                rows.extend(job.result() for job in jobs)
    else:
        tokens = {actor:jwt.encode({"user_id":uid,"exp":int(time.time())+120,"role":"user"},
                                   secret,algorithm="HS256") for uid,actor in enumerate(("dense","slow"),1)}
        for i in range(50):
            actor = "slow" if i%5==2 else "dense"
            time.sleep(max(0,start+i*.16-time.perf_counter()))
            rows.append(request(start,actor,tokens[actor]))
    time.sleep(1.5)
    logs = lab.gateway_logs()
    metrics = lab.run_compose(["exec","-T","gateway","curl","-fsS",
                               "http://127.0.0.1:9145/metrics"]).stdout

    def total(metric, selector=""):
        return sum(float(value) for tags,value in re.findall(
            "^"+metric+r"\{([^}]*)\} ([0-9.eE+-]+)",metrics,re.M) if selector in tags)

    return dict(version=label,scenario=scenario,seed=seed,rows=sorted(rows),
                waited=[int(x) for x in re.findall(r"\[P64C\] waited_ms=(\d+)",logs)],
                burst=logs.count("[RATE_LIMIT] BURST Block"),hard=logs.count("[RATE_LIMIT] HARD Block"),
                l2=logs.count("[REDIS_RL] EXCEEDED"),hooks=logs.count("[ML_ADAPTIVE] mode=enforce"),
                calls=total("asg_ml_predict_total"),timeout=total("asg_ml_predict_total",'result="timeout"'),
                adaptive=total("asg_final_decisions_total",'source="adaptive"'),
                rule=total("asg_final_decisions_total",'source="rule"'))


def recovery(label, sample=None):
    # The project is unique. Never use host container names to stop an ML service.
    lab.run_compose(["up","-d","--wait","--no-build","ml-inference"])
    lab.run_compose(["up","-d","--no-deps","--force-recreate","gateway"], {"ML_MODE":"enforce"})
    saved = lab.GATEWAY_URL
    try:
        lab.GATEWAY_URL = saved + "health/"
        lab.wait_gateway_ready()
    finally:
        lab.GATEWAY_URL = saved
    before = lab.run_compose(["ps","-q","gateway"]).stdout.strip()
    lab.run_compose(["stop","ml-inference"])
    if sample:
        sample("start")
    rows = []
    start = time.perf_counter()
    for i in range(48):
        time.sleep(max(0,start+i*.17-time.perf_counter()))
        rows.append(request(start,"cold"))
    if not all(t[2]==200 for t in rows):
        raise RuntimeError("cold outage denied a request")
    time.sleep(1.5)
    def metrics():
        data = lab.run_compose(["exec","-T","gateway","curl","-fsS",
                                "http://127.0.0.1:9145/metrics"]).stdout
        return {k:float(v) for k,v in re.findall(
            r'^(asg_ml_(?:refresh|predict)_total\{[^}]*\}) ([0-9.eE+-]+)',data,re.M) if float(v)}
    cold = metrics()
    if sample:
        sample("cold")
    if not cold.get('asg_ml_predict_total{result="transport_error"}'):
        raise RuntimeError(cold)
    lab.run_compose(["up","-d","--no-build","--wait","ml-inference"])
    healthy = time.perf_counter()
    for i in range(90):
        time.sleep(max(0,healthy+i*.17-time.perf_counter()))
        rows.append(request(healthy,"recovery"))
        if rows[-1][2]==403:
            break
    time.sleep(1.5)
    after = metrics()
    if sample:
        sample("end")
    if (not before or lab.run_compose(["ps","-q","gateway"]).stdout.strip()!=before
            or rows[-1][2]!=403 or not after.get('asg_ml_predict_total{result="success"}')):
        raise RuntimeError("recovery check failed")
    return dict(version=label, rows=rows, cold=cold, after=after)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--recovery", action="store_true")
    mode = parser.parse_args().recovery
    os.environ["COMPOSE_PROJECT_NAME"] = "asg-p64c-" + uuid.uuid4().hex[:10]
    os.environ["ASG_LAB_ML_IMAGE"] = "asg-ml-inference:precommit-path-check"
    os.environ["P64C_LAB_KEY"] = secrets.token_hex(32)
    lab.REFRESH_MS = 1000
    source = lab.COMPOSE_FILE.read_text(encoding="utf-8")
    source = source.replace("p4-integration-test-jwt-secret-key","${P64C_LAB_KEY:?missing lab key}")
    source = source.replace('RATE_LIMIT_RPS: "200"', 'RATE_LIMIT_RPS: "30"')
    source = source.replace('RATE_LIMIT_BURST: "400"', 'RATE_LIMIT_BURST: "60"')
    filename = "p64c-recovery.jsonl" if mode else "p64c.jsonl"
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp, open(filename,"x",encoding="utf-8") as out:
        root = Path(tmp)
        variants = {"confirm":prepare(root,True,True),"p64c":candidate(root/"new",True)}
        lab.COMPOSE_FILE = root / "compose.yml"

        def select(path):
            spec = source.replace("../../nginx/lua:",path.as_posix()+":")
            spec = spec.replace("../../nginx/",lab.REPO.as_posix()+"/nginx/")
            spec = spec.replace("context: ../..","context: "+lab.REPO.as_posix())
            lab.COMPOSE_FILE.write_text(spec,encoding="utf-8")

        select(variants["confirm"])
        try:
            lab.run_compose(["up","-d","--no-build","--wait","redis","docapp_django","ml-inference"])
            if mode:
                for label,path in variants.items():
                    select(path)
                    result = recovery(label)
                    print(json.dumps(result),file=out,flush=True)
                    print(label,result["cold"],result["rows"][-1],flush=True)
                return
            for trial in range(3):
                for j,scenario in enumerate(("E2","mixed")):
                    for label in list(variants)[::(-1 if (trial+j)%2 else 1)]:
                        select(variants[label])
                        result = measure(label,scenario,96400+trial,os.environ["P64C_LAB_KEY"])
                        print(json.dumps(result),file=out,flush=True)
                        print(trial,scenario,label,result["burst"],result["adaptive"],
                              result["hooks"],result["calls"],flush=True)
        finally:
            lab.run_compose(["down","--volumes"])


if __name__=="__main__":
    main()
