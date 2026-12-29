"""HTTPS loopback experiment. Changes reside only in disposable lab mounts."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import random
import re
import shutil
import tempfile
import time
import uuid

import run_adaptive_e2e as lab

HERE = Path(__file__).resolve().parent


def inject(path, before, after):
    code = path.read_text(encoding="utf-8")
    if code.count(before) != 1:
        raise ValueError(f"Unexpected insertion point in {path.name}")
    path.write_text(code.replace(before, after), encoding="utf-8", newline="\n")


def prepare(root, enabled, observe=False):
    dst = root / ("confirm" if enabled else "p63")
    shutil.copytree(lab.REPO / "nginx/lua", dst)
    if enabled:
        shutil.copyfile(HERE / "confirm_lab.lua", dst / "confirm_lab.lua")
        hook = dst / "ml_adaptive_hook.lua"
        inject(hook, "    local verdict, lookup", """    local cadence = require("confirm_lab").select(features, verdict_dict, group_key, now_ms,
        tonumber(os.getenv("ASG_ML_REFRESH_MS")) or 1000)
    if not cadence then features, window_error = nil, "insufficient_history" end
    local verdict, lookup""")
        inject(hook, 'local refresh_ms = tonumber(os.getenv("ASG_ML_REFRESH_MS")) or 1000',
               "local refresh_ms = cadence")
    if observe:
        point = "    local limit_uri    = math_floor(limit_global * 0.7)"
        inject(dst / "rate_limit_redis.lua", point, point + """
    ngx.log(ngx.WARN, "[P64B] L2 ", count_ip, "/", limit_global, " ", count_ip_uri, "/", limit_uri)""")
    return dst


def traffic(scenario, seed):
    old = lab.GATEWAY_URL
    try:
        lab.GATEWAY_URL = old + "health/"
        lab.wait_gateway_ready()
    finally:
        lab.GATEWAY_URL = old
    rng = random.Random(seed)
    start = time.perf_counter()

    def get():
        at = round((time.perf_counter() - start) * 1000, 2)
        status, elapsed = lab.send_request()
        if status not in (200, 429, 403):
            raise ValueError(status)
        return at, status, round(elapsed, 2)

    rows = []
    if scenario == "E2":
        for burst in range(2):
            if burst:
                time.sleep(rng.uniform(1.35, 1.65))
            with ThreadPoolExecutor(3) as pool:
                futures = [pool.submit(get) for _ in range(6)]
                rows.extend(f.result() for f in futures)
    else:
        due = start
        for _ in range(15 if scenario == "E1" else 50):
            time.sleep(max(0, due - time.perf_counter()))
            rows.append(get())
            due += rng.uniform(.82, 1.23) if scenario == "E1" else rng.uniform(.132, .172)
    return sorted(rows)


def measure(label, scenario, seed):
    lab.run_compose(["up", "-d", "--force-recreate", "--no-deps", "gateway"], {"ML_MODE":"enforce"})
    rows = traffic(scenario, seed)
    time.sleep(1.5)
    logs = lab.gateway_logs()
    counts = re.findall(r"\[P64B\] L2 (\d+)/(\d+) (\d+)/(\d+)", logs)
    metrics = lab.run_compose(["exec","-T","gateway","curl","-fsS",
                                "http://127.0.0.1:9145/metrics"]).stdout
    def total(metric, selector=""):
        return sum(float(value) for labels,value in re.findall(
            "^"+metric+r"\{([^}]*)\} ([0-9.eE+-]+)",metrics,re.M) if selector in labels)
    result = dict(version=label, scenario=scenario, seed=seed, rows=rows,
                  l1_burst=[int(x) for x in re.findall(r"BURST Block delay_ms=(\d+)", logs)],
                  l1_hard=logs.count("[RATE_LIMIT] HARD Block"),
                  l2_exceeded=logs.count("[REDIS_RL] EXCEEDED"), l2=counts,
                  hooks=logs.count("[ML_ADAPTIVE] mode=enforce"),
                  calls=total("asg_ml_predict_total"),
                  timeout=total("asg_ml_predict_total",'result="timeout"'),
                  adaptive=total("asg_final_decisions_total",'source="adaptive"'),
                  rule=total("asg_final_decisions_total",'source="rule"'))
    return result


def main():
    os.environ["COMPOSE_PROJECT_NAME"] = "asg-p64b-" + uuid.uuid4().hex[:10]
    os.environ["ASG_LAB_ML_IMAGE"] = "asg-ml-inference:precommit-path-check"
    lab.REFRESH_MS = 1000
    source = lab.COMPOSE_FILE.read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp, open("p64b.jsonl","x",encoding="utf-8") as out:
        root = Path(tmp)
        variants = [prepare(root, on, True) for on in (False,True)]
        lab.COMPOSE_FILE = root / "compose.yml"
        def select(path):
            spec = source.replace("../../nginx/lua:", path.as_posix()+":")
            spec = spec.replace("../../nginx/",lab.REPO.as_posix()+"/nginx/")
            spec = spec.replace("context: ../..","context: "+lab.REPO.as_posix())
            lab.COMPOSE_FILE.write_text(spec,encoding="utf-8")
        select(variants[0])
        try:
            lab.run_compose(["up","-d","--no-build","--wait","redis","docapp_django","ml-inference"])
            for trial in range(3):
                for j,scenario in enumerate(("E2","fast","E1")):
                    for path in variants[::(-1 if (trial+j)%2 else 1)]:
                        select(path)
                        r = measure(path.name,scenario,81400+trial)
                        print(json.dumps(r),file=out,flush=True)
                        print(trial,scenario,path.name,len(r["l1_burst"]),len(r["l2"]),
                              r["rule"],r["adaptive"],r["calls"],flush=True)
        finally:
            lab.run_compose(["down","--volumes"])


if __name__ == "__main__":
    main()
