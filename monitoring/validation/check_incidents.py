"""INC-01..14. Check ALERTS on every 30-second tick using real hold times."""
import json
import subprocess
from check_thresholds import rules, WEB, UP, SERVICES, JOB, app

START = 600
tests = []


def signal(normal, fault, duration):
    return " ".join(str(fault if START <= t < START+duration else normal)
                    for t in range(0, 1801, 15))


def incident(name, inputs, hold, duration):
    checks = []
    for t in range(START-30, START+duration+91, 30):
        elapsed = t-START
        state = "normal"
        if 0 <= elapsed < duration:
            state = "pending" if elapsed < hold else "firing"
        for phase in ("pending", "firing"):
            expr = 'sum(ALERTS{alertname="'+name+'",alertstate="'+phase+'"})'
            checks.append(dict(expr=expr, eval_time=f"{t}s",
                               exp_samples=[dict(labels="{}", value=1)] if phase == state else []))
    label = f"INC-{len(tests)+1:02} {name}"
    tests.append(dict(name=label, interval="15s", input_series=[
        dict(series=k, values=v) for k, v in inputs.items()], promql_expr_test=checks))


incident("WebsiteDown", {WEB: signal(1, 0, 270)}, 180, 270)
services = {s: SERVICES[:-1]+f',service="{s}"}}' for s in ("gateway","django","mysql","redis","ml")}
healthy = {key: "1x120" for key in services.values()}
for service, metric in services.items():
    incident(service.title()+"Down", {**healthy, metric: signal(1, 0, 270)}, 180, 270)
for name, metric, hold in [("CpuHigh","cpu",600), ("MemoryHigh","memory",600), ("DiskUsedHigh","disk_used",900)]:
    key = 'asg:host:'+metric+'_percent{job="asg_health"}'
    incident(name, {key: signal(30, 92, hold+90)}, hold, hold+90)
prefix = "asg_http_requests_total{" + JOB + app
incident("ServerErrors", {UP: "1x120", prefix+',status="503"}': "0x39 6x80",
         prefix+',status="200"}': "0x39 24x80"}, 120, 600)
incident("GatewayScrapeLost", {UP: signal(1, 0, 210)}, 120, 210)
incident("ProbeMissing", {WEB: "1x39 stale _x16 1x62"}, 180, 270)
incident("HealthIncomplete", {**healthy, services["ml"]: signal(1, -1, 390)}, 300, 390)
incident("WebsiteDown", {WEB: signal(1, 0, 60)}, 180, 60)

if __name__ == "__main__":
    assert len(tests) == 14 and {t["name"].split()[1] for t in tests} == set(rules)
    spec = dict(groups=[dict(name="operations", interval="30s", rules=list(rules.values()))])
    data = json.dumps(spec)+"\n"+json.dumps(dict(rule_files=["/tmp/rules.yml"], evaluation_interval="30s", tests=tests))
    subprocess.run(["docker","run","--rm","-i","--network","none","--pull","never",
                    "--entrypoint","/bin/sh","prom/prometheus:v3.4.2","-ec",
                    'read -r spec; printf "%s" "$spec" >/tmp/rules.yml; cat >/tmp/test.yml; promtool test rules /tmp/test.yml'],
                   input=data.encode(), check=True, timeout=90)
    print(len(tests), "cases,", sum(len(t["promql_expr_test"]) for t in tests), "state checks")
