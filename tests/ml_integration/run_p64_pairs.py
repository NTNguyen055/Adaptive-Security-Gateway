"""Paired loopback measurements. One disposable project, one model, fresh gateway per run."""
import io
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import random
import re
import subprocess
import tempfile
import time
import uuid
import zipfile

import run_adaptive_e2e as lab

BASE = "0e56c2b2a4557395a25ba96e23903a96b87e559c"


def measure(label, refresh, trial):
    lab.REFRESH_MS = refresh
    lab.run_compose(["up", "-d", "--no-deps", "--force-recreate", "gateway"], {"ML_MODE": "enforce"})
    lab.wait_gateway_ready()  # same initial GET as P6.3 E2E
    rows = []
    start = time.perf_counter()
    for i in range(65):
        time.sleep(max(0, start + 0.15 * (i + 1) - time.perf_counter()))
        t = round(1000 * (time.perf_counter() - start), 2)
        code, latency = lab.send_request()
        if code not in (200, 403, 429):
            raise ValueError(code)
        rows.append([t, code, round(latency, 2)])
    time.sleep(1.3)
    metrics = lab.run_compose(["exec", "-T", "gateway", "curl", "-fsS",
                               "http://127.0.0.1:9145/metrics"]).stdout
    counts = {k: float(v) for k, v in re.findall(
        r'^(asg_ml_(?:predict_total|refresh_total|fallback_total|predict_duration_seconds_(?:sum|count))\{[^}]*\}) ([\d.eE+-]+)', metrics, re.M)}
    traces = [line.split("[ML_ADAPTIVE] mode=")[1].split(", client:")[0].split(" latency_ms=")[0]
              for line in lab.gateway_logs().splitlines() if "[ML_ADAPTIVE] mode=" in line]
    if not counts or len(traces) != 66:
        raise RuntimeError((len(traces), counts))
    ids = lab.run_compose(["ps", "-q", "gateway", "ml-inference"]).stdout.split()
    if len(ids) != 2:
        raise RuntimeError("missing lab containers")
    stats = subprocess.check_output(["docker","stats","--no-stream","--format","{{json .}}",*ids],text=True)
    resources = [{k: row.get(k) for k in ("Name", "CPUPerc", "MemUsage")}
                 for row in map(json.loads, stats.splitlines())]
    return dict(trial=trial, label=label, refresh=refresh, rows=rows, counters=counts,
                traces=traces, post_run=resources)


def benign(label, refresh, trial, scenario):
    lab.REFRESH_MS = refresh
    lab.run_compose(["up", "-d", "--no-deps", "--force-recreate", "gateway"], {"ML_MODE":"enforce"})
    url = lab.GATEWAY_URL
    try:
        lab.GATEWAY_URL = url + "health/"
        lab.wait_gateway_ready()
    finally:
        lab.GATEWAY_URL = url
    start = time.perf_counter()
    def get():
        ms = round(1000*(time.perf_counter()-start), 2)
        code, duration = lab.send_request()
        if code not in (200,429,403):
            raise ValueError(code)
        return [ms,code,round(duration,2)]
    rows = []
    if scenario == "E1":
        rng = random.Random(20261219 + trial)
        for i in range(15):
            if i:
                time.sleep(rng.uniform(0.8,1.2))
            rows.append(get())
    else:
        for i in range(2):
            if i:
                time.sleep(1.5)
            with ThreadPoolExecutor(3) as pool:
                requests = [pool.submit(get) for _ in range(6)]
                rows.extend(f.result() for f in requests)
    time.sleep(1.5)
    traces = [line.split("[ML_ADAPTIVE] mode=")[1].split(" latency_ms=")[0]
              for line in lab.gateway_logs().splitlines() if "[ML_ADAPTIVE] mode=" in line]
    metrics = lab.run_compose(["exec","-T","gateway","curl","-fsS",
                               "http://127.0.0.1:9145/metrics"]).stdout
    decisions = {k:int(float(v)) for k,v in re.findall(
        r'^(asg_final_decisions_total\{[^}]*\}) ([\d.eE+-]+)',metrics,re.M) if float(v)}
    return dict(trial=trial,label=label,scenario=scenario,rows=sorted(rows),
                traces=traces,decisions=decisions)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--benign",action="store_true")
    normal=parser.parse_args().benign
    os.environ["COMPOSE_PROJECT_NAME"] = "asg-p64-" + uuid.uuid4().hex[:10]
    os.environ["ASG_LAB_ML_IMAGE"] = "asg-ml-inference:precommit-path-check"
    source = lab.COMPOSE_FILE.read_text(encoding="utf-8")
    archive = subprocess.check_output(["git", "archive", "--format=zip", BASE, "nginx/lua", "nginx/nginx.conf"], cwd=lab.REPO)
    filename = "p64-benign.jsonl" if normal else "p64-pairs.jsonl"
    with tempfile.TemporaryDirectory(dir=lab.REPO) as directory, open(filename, "x", encoding="utf-8") as output:
        root = Path(directory)
        zipfile.ZipFile(io.BytesIO(archive)).extractall(root)
        lab.COMPOSE_FILE = root / "compose.yml"

        def select(label):
            path = root if label == "main" else lab.REPO
            lab.COMPOSE_FILE.write_text(source.replace("../../nginx/", path.as_posix() + "/nginx/")
                                        .replace("context: ../..", "context: " + lab.REPO.as_posix()), encoding="utf-8")

        select("main")
        try:
            lab.run_compose(["up", "-d", "--no-build", "--wait", "redis", "docapp_django", "ml-inference"])
            for trial in range(3 if normal else 5):
                order = [("main", 1000), ("p63", 1000), ("p63-fast", 500)]
                if normal:
                    order = order[:2][::(-1 if trial%2 else 1)]
                else:
                    random.Random(6400 + trial).shuffle(order)
                for label, refresh in order:
                    select(label)
                    if normal:
                        for scenario in ("E2","E1"):
                            r=benign(label,refresh,trial,scenario)
                            print(json.dumps(r),file=output,flush=True)
                            print(trial,label,scenario,sum(t[1]!=200 for t in r["rows"]),flush=True)
                        continue
                    r = measure(label, refresh, trial)
                    print(json.dumps(r), file=output, flush=True)
                    codes = [row[1] for row in r["rows"]]
                    print(trial, label, [codes.count(k) for k in (200, 429, 403)], flush=True)
        finally:
            lab.run_compose(["down", "--volumes"])


if __name__ == "__main__":
    main()
