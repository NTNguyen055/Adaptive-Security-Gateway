"""Offline Grafana file provisioning smoke test with disposable credentials."""
import json
from pathlib import Path
import subprocess
import tempfile
import time
from grafana_rules import profile, CONTACT, route_for, OPERATIONS

IMAGE = "grafana/grafana@sha256:b5b59bfc7561634c2d7b136c4543d702ebcc94a3da477f21ff26f89ffd4214fa"


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.STDOUT)


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root/"alerting").mkdir()
    (root/"datasources").mkdir()
    (root/"alerting/asg.yaml").write_text(json.dumps(profile("-100123456789")))
    (root/"datasources/test.yaml").write_text(json.dumps(dict(apiVersion=1, datasources=[
        dict(uid="asg-"+k, name=k, type="prometheus", url="http://127.0.0.1:9090", access="proxy")
        for k in ["health", "website", "prometheus"]])))
    cid = docker("run", "-d", "--network", "none", "--pull", "never", "-v",
                 tmp+":/etc/grafana/provisioning:ro", "-e", "ASG_TELEGRAM_CHAT=-100123456789",
                 "-e", "ASG_TELEGRAM_TOKEN=123456:dummy", "-e", "GF_SECURITY_ADMIN_PASSWORD=test", IMAGE).strip()

    def api(path):
        return json.loads(docker("exec", cid, "wget", "-qO-", "http://admin:test@127.0.0.1:3000/api/v1/provisioning/"+path))

    try:
        for _ in range(30):
            try:
                rules = api("alert-rules")
                if len(rules) == len(OPERATIONS):
                    break
                time.sleep(1)
            except subprocess.CalledProcessError:
                if docker("inspect", "-f", "{{.State.Running}}", cid).strip() != "true":
                    raise
                time.sleep(1)
        else:
            raise RuntimeError("Grafana startup timed out")
        assert {r["title"] for r in rules} == set(OPERATIONS), len(rules)
        for rule in rules:
            route = rule["notification_settings"]
            assert all(route[k] == v for k, v in route_for(rule["labels"]["severity"]).items()), route
        contact, = [c for c in api("contact-points") if c["name"] == CONTACT]
        assert contact["type"] == "telegram" and not contact["disableResolveMessage"]
        assert str(contact["settings"]["chatid"]) == "-100123456789"
        print("Grafana accepted 13 rules, scoped grouping and Telegram recovery")
    except Exception:
        print([line for line in docker("logs", cid).splitlines() if "level=error" in line][-3:])
        raise
    finally:
        docker("rm", "-f", cid)
