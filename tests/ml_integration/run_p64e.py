"""Local P6.4E. Only change the refresh claim in a temporary gateway copy."""
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import uuid

from run_p64d import variant, inject, lab, measure


def build(root, version, trace=False):
    path = variant(root/version, "early", trace)
    hook = path/"ml_adaptive_hook.lua"
    if version in ("gap", "border"):
        inject(path/"ml_inference_client.lua", "    for attempt=1,3 do", """    if verdict then
        verdict.compact = verdict.anomaly == true and type(verdict.rate_score) == "number"
            and verdict.rate_score <= 1
            and (features.requests_per_60s-1)*features.avg_interarrival_ms < 250
    end
    for attempt=1,3 do""")
        policy = path/"adaptive_policy.lua"
        inject(policy, "        last_prediction_seq = st.last_prediction_seq,",
               "        compact = st.compact,\n        last_prediction_seq = st.last_prediction_seq,")
        inject(policy, "    st.last_prediction_seq = verdict.prediction_seq", """    if st.level == 0 and st.streak == 1 and st.compact
        and verdict.prediction_seq - st.last_prediction_seq >= 1000 then
        st.streak = 0
    end
    st.compact = verdict.compact
    st.last_prediction_seq = verdict.prediction_seq""")
        if version == "border":
            inject(policy, "        elseif st.streak >= h_throttle then", """        elseif st.streak >= h_throttle then
            local borderline = verdict.rate_score and verdict.rate_score > 1
                and verdict.rate_score <= 11/9 + 1e-10 and verdict.if_score
                and verdict.if_score <= 0.7302623067933338
            if not borderline or st.streak > h_throttle then""")
            inject(policy,"            st.level = math.max(st.level, 1)",
                   "                st.level = math.max(st.level, 1)\n            end")
    if version == "defer":
        inject(hook, "    if features and not require", """    local compact = features and not verdict
        and features.requests_per_10s <= 9 and features.requests_per_60s <= 63
        and (features.requests_per_60s - 1) * features.avg_interarrival_ms < 250
    if compact then
        refresh = "skipped"
    elseif features and not require""")
    if trace:
        inject(hook, "    log_adaptive(meta)", """    ngx.log(ngx.WARN, "P64E=", require("cjson").encode({
        ms=now_ms, features=features, lookup=lookup, refresh=refresh,
        snapshot=verdict and verdict.cached_at_ms, score=verdict and verdict.if_score,
        rate=verdict and verdict.rate_score, level=meta.adaptive_level,
        anomaly=verdict and verdict.anomaly, decision=decision
    }), "|")
    log_adaptive(meta)""")
    return path


def live(root, output, versions=("early","defer"), *, builder=build, runner=measure,
         scenarios=("E2","mixed"), seeds=range(98400,98403)):
    os.environ["COMPOSE_PROJECT_NAME"] = "asg-p64e-"+uuid.uuid4().hex[:12]
    os.environ["ASG_LAB_ML_IMAGE"] = "asg-ml-inference:precommit-path-check"
    os.environ["P64E_KEY"] = secrets.token_hex(32)
    lab.REFRESH_MS = 1000
    original = lab.COMPOSE_FILE
    lab.COMPOSE_FILE = root/"compose.yml"
    lab.COMPOSE_FILE.write_bytes(original.read_bytes())
    for before,after in [
        ("p4-integration-test-jwt-secret-key","${P64E_KEY:?missing}"),
        ('RATE_LIMIT_RPS: "200"', 'RATE_LIMIT_RPS: "30"'),
        ('RATE_LIMIT_BURST: "400"', 'RATE_LIMIT_BURST: "60"'),
        ('REDIS_RATE_LIMIT: "1000"', 'REDIS_RATE_LIMIT: "150"'),
        ("  redis:\n    image:", "  redis:\n    tmpfs: [/data]\n    image:"),
        ("../../nginx/lua:", "LAB_PATH:"),
        ("context: ../..","context: "+lab.REPO.as_posix()),
    ]:
        inject(lab.COMPOSE_FILE,before,after)
    spec = lab.COMPOSE_FILE.read_text().replace("../../nginx/",lab.REPO.as_posix()+"/nginx/")
    paths = {v:builder(root,v,True) for v in versions}

    def select(v):
        lab.COMPOSE_FILE.write_text(spec.replace("LAB_PATH",paths[v].as_posix()),encoding="utf-8")

    select(versions[0])
    old = lab.gateway_logs
    lab.gateway_logs = lambda: lab.run_compose(["logs","gateway"]).stdout
    try:
        lab.run_compose(["up","-d","--no-build","--wait","docapp_django","ml-inference"])
        for scenario in scenarios:
            for seed in seeds:
                for v in list(paths)[::1 if seed%2==0 else -1]:
                    select(v)
                    lab.run_compose(["up","-d","--no-build","--force-recreate","--wait","redis"])
                    r = runner(v,scenario,seed,os.environ["P64E_KEY"])
                    logs = lab.gateway_logs()
                    counts = re.findall(r"\[P64B\] L2 (\d+)/150 (\d+)/105",logs)
                    r["trace"] = [json.loads(t) for t in re.findall(r"P64E=([^|]+)\|",logs)]
                    print(json.dumps(r),file=output,flush=True)
                    print(v,scenario,seed,r["burst"],r["adaptive"],len(r["trace"]),flush=True)
                    assert min(int(x) for x,_ in counts)==1
                    assert len(r["trace"])==r["hooks"]==len(counts)
    finally:
        lab.gateway_logs = old
        lab.run_compose(["down","--volumes"])
        lab.COMPOSE_FILE = original


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--extra", choices=["gap","border"])
    extra = parser.parse_args().extra
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp, open((extra or "live")+".jsonl","x") as out:
        live(Path(tmp),out,(extra,) if extra else ("early","defer"))
