"""Run from repository root. Evaluate the deployed PromQL and hold times offline."""
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "alerts"))
from design import WEB, SERVICES, UP, JOB, app
from grafana_rules import profile

rules = {}
for r in profile("123")["groups"][0]["rules"]:
    a, b = r["data"]
    assert b["model"]["conditions"][0]["evaluator"] == {"type": "gt", "params": [0]}
    rules[r["title"]] = {"alert": r["title"], "expr": "(" + a["model"]["expr"] + ") > 0", "for": r["for"]}

tests = []
counts = Counter()


def case(name, tag, inputs, sec, fire=False):
    instant = str(sec) + "s"
    checks = [dict(eval_time=instant, alertname=name, exp_alerts=[{}] if fire else [])]
    tests.append(dict(name=name+" "+tag, interval="15s", input_series=[
        dict(series=k, values=v) for k, v in inputs.items()], alert_rule_test=checks))
    counts[name, fire] += 1


def boundary(name, inputs):
    sec = int(rules[name]["for"][:-1])*60
    case(name, "one tick early", inputs, sec-30)
    case(name, "hold met", inputs, sec, True)


for service in ("gateway", "django", "mysql", "redis", "ml", "website"):
    name = service.title()+"Down"
    metric = WEB if service == "website" else SERVICES[:-1]+f',service="{service}"}}'
    boundary(name, {metric: "0x20"})
    case(name, "brief outage", {metric: "0x1 1x20"}, 180)
    case(name, "missing", {}, 240)
    if metric != WEB:
        case(name, "unknown", {metric: "-1x20"}, 240)

boundary("ProbeMissing", {})
case("ProbeMissing", "known failed probe", {WEB: "0x20"}, 240)
case("ProbeMissing", "late first sample", {WEB: "_ _ 1x20"}, 180)
boundary("GatewayScrapeLost", {UP: "0x20"})
case("GatewayScrapeLost", "brief failure", {UP: "0x1 1x20"}, 120)
case("GatewayScrapeLost", "stale timestamp", {UP: "1"}, 180, True)
services = {SERVICES[:-1]+f',service="{s}"}}': "1x24" for s in ("gateway","django","mysql","redis","ml")}
boundary("HealthIncomplete", {})
key = next(iter(services))
case("HealthIncomplete", "unknown", {**services, key: "-1x24"}, 300, True)
case("HealthIncomplete", "known failure", {**services, key: "0x24"}, 300)
case("HealthIncomplete", "brief unknown", {**services, key: "-1x1 1x22"}, 300)
case("HealthIncomplete", "four services", dict(list(services.items())[1:]), 300, True)

for name, metric, limit in (("CpuHigh","cpu",85), ("MemoryHigh","memory",85), ("DiskUsedHigh","disk_used",80)):
    key = 'asg:host:'+metric+'_percent{job="asg_health"}'
    boundary(name, {key: f"{limit}x70"})
    case(name, "below limit", {key: f"{limit-.01}x70"}, 930)
    case(name, "brief peak", {key: "99x4 30x65"}, 930)

def http(tag, bad, good, fire=False, up="1x60"):
    prefix = "asg_http_requests_total{" + JOB + app
    case("ServerErrors", tag, {UP: up, prefix+',status="503"}': f"0x20 {bad}x40",
         prefix+',status="200"}': f"0x20 {good}x40"}, 720, fire)


http("one request", 1, 0)
http("below volume", 5, 14)
http("below error count", 4, 20)
http("below fraction", 5, 96)
http("five percent", 5, 95, True)
http("minimum volume", 5, 15, True)
http("35 successful scrapes", 5, 15, up="1x10 0x4 1x45")
http("36 successful scrapes", 5, 15, True, up="1x10 0x3 1x46")
http("latest scrape failed", 5, 15, up="1x47 0x12")

if __name__ == "__main__":
    assert len(rules) == 13 and len(counts) == 26
    spec = dict(groups=[dict(name="operations", interval="30s", rules=list(rules.values()))])
    data = json.dumps(spec)+"\n"+json.dumps(dict(rule_files=["/tmp/rules.yml"], evaluation_interval="30s", tests=tests))
    subprocess.run(["docker","run","--rm","-i","--network","none","--pull","never",
                    "--entrypoint","/bin/sh","prom/prometheus:v3.4.2","-ec",
                    'read -r spec; printf "%s" "$spec" >/tmp/rules.yml; cat >/tmp/test.yml; promtool test rules /tmp/test.yml'],
                   input=data.encode(), check=True, timeout=90)
    for name in rules:
        print(name, counts[name,False], counts[name,True])
    print("Total",len(tests))
