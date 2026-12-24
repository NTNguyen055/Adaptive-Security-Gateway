"""Exercise alert conditions and pending windows with offline promtool."""
import json
import subprocess
from design import RULES, WEB, UP, JOB, app

rules = [{k: v for k, v in rule.items() if k != "datasource"} for rule in RULES.values()]
spec = dict(groups=[dict(name="design", interval="15s", rules=rules)])
tests = []


def case(name, inputs, at, fires):
    r = RULES[name]
    labels = r["labels"].copy()
    if r["datasource"] != "asg-prometheus":
        labels["job"] = "asg_health"
    expected = [dict(exp_labels=labels, exp_annotations=r["annotations"])] if fires else []
    tests.append(dict(name=name + at, interval="15s",
                      input_series=[dict(series=k, values=v) for k, v in inputs.items()],
                      alert_rule_test=[dict(eval_time=at, alertname=name, exp_alerts=expected)]))


case("WebsiteDown", {WEB: "0x16"}, "2m", False)
case("WebsiteDown", {WEB: "0x16"}, "3m", True)
case("WebsiteDown", {WEB: "0x5 1x15"}, "4m", False)
cpu = 'asg:host:cpu_percent{job="asg_health"}'
case("CpuHigh", {cpu: "95x10 20x40"}, "11m", False)
case("CpuHigh", {cpu: "85x50"}, "11m", True)
case("WebsiteDown", {}, "5m", False)
case("ProbeMissing", {}, "4m", True)
case("GatewayScrapeLost", {UP: "0x16"}, "3m", True)
case("HealthIncomplete", {}, "6m", True)
http = "asg_http_requests_total{" + JOB + app
bad = http + ',status="503"}'
good = http + ',status="200"}'
case("ServerErrors", {UP: "1x60", bad: "0x30 1x30"}, "14m", False)
case("ServerErrors", {UP: "1x60", bad: "0+1x60", good: "0+2x60"}, "14m", True)
case("ServerErrors", {UP: "1x60", bad: "0+1x60", good: "0+30x60"}, "14m", False)
case("BlockBurst", {UP: "1x60", "nginx_security_decisions_total{" + JOB + ',action="block"}': "0x30 1x30"}, "14m", False)
case("PredictionFailures", {UP: "1x60", "asg_ml_predict_total{" + JOB + ',result="timeout"}': "0+1x60"}, "14m", True)
data = json.dumps(spec) + "\n" + json.dumps(dict(rule_files=["/tmp/design.yml"], evaluation_interval="15s", tests=tests))
subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "--pull", "never",
                "--entrypoint", "/bin/sh", "prom/prometheus:v3.4.2", "-ec",
                "read -r rules; echo \"$rules\" >/tmp/design.yml; cat >/tmp/test.yml; promtool test rules /tmp/test.yml"],
               input=data.encode(), check=True, timeout=90)
