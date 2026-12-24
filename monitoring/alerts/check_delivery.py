"""Offline delivery and persistence test. No host ports or external endpoints."""
import json
import subprocess
import time
from pathlib import Path
from grafana_rules import profile

IMAGE = next(line.split("image: ")[1].strip() for line in
             (Path(__file__).resolve().parents[2]/"docker-compose.yml").read_text(encoding="utf8").splitlines()
             if "image: grafana/grafana@" in line)
SERVER = """
import json,http.server
class Sink(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        data=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        for alert in data['alerts']:
            print(data['status'],alert['labels']['alertname'],alert['fingerprint'],flush=True)
        self.send_response(200)
        self.end_headers()
    def log_message(self,*args): pass
http.server.HTTPServer(('127.0.0.1',8080),Sink).serve_forever()
"""
CLIENT = """
import json,sys,http.client
method,path,body=json.load(sys.stdin)
c=http.client.HTTPConnection('127.0.0.1',3000,timeout=8)
c.request(method,'/api/'+path,json.dumps(body) if body else None,
          {'Authorization':'Basic YWRtaW46dGVzdA==','Content-Type':'application/json'})
r=c.getresponse()
s=r.read()
assert r.status<300,(path,r.status,s[:300])
print(s.decode() or '{}')
"""


def docker(*args, data=None):
    return subprocess.check_output(["docker", *args], input=data, text=True).strip()


def api(path, body=None, method="GET"):
    return json.loads(docker("exec", "-i", sink, "python", "-c", CLIENT,
                             data=json.dumps([method, path, body])))


def start():
    global grafana
    grafana = docker("run", "-d", "--pull", "never", "--network", "container:"+sink,
                     "-v", volume+":/var/lib/grafana", "-e", "GF_SECURITY_ADMIN_PASSWORD=test", IMAGE)
    for _ in range(30):
        time.sleep(1)
        if "HTTP Server Listen" in docker("logs", grafana):
            time.sleep(3)
            return
    raise TimeoutError("Grafana")


volume = docker("volume", "create")
sink = grafana = ""
prov = "v1/provisioning/"
try:
    sink = docker("run", "-d", "--pull", "never", "--network", "none", "python:3.12-slim", "python", "-c", SERVER)
    start()
    api("folders", dict(uid="lab", title="Lab"), "POST")
    api(prov+"contact-points", dict(uid="lab-hook", name="Lab", type="webhook",
        settings=dict(url="http://127.0.0.1:8080"), disableResolveMessage=False), "POST")
    rules = profile("123")["groups"][0]["rules"]
    for rule in rules:
        rule.update(folderUID="lab", ruleGroup="lab", orgID=1)
        rule["for"] = "0s"
        rule["notification_settings"].update(receiver="Lab", group_wait="15s", group_interval="10s", repeat_interval="2m")
        rule["data"][0] = dict(refId="A", datasourceUid="__expr__", relativeTimeRange={"from": 0, "to": 0},
                               model=dict(refId="A", type="math", expression="0",
                                          datasource=dict(type="__expr__", uid="__expr__")))
    def update(value):
        for rule in rules[:2]:
            rule["labels"] = dict(service="monitoring", project="asg", severity="test")
            rule["data"][0]["model"]["expression"] = value
        api(prov+"folder/lab/rule-groups/lab", dict(title="lab", interval=10, rules=rules), "PUT")
    update("0")
    docker("stop", grafana)
    docker("rm", grafana)
    start()
    restored = api(prov+"alert-rules")
    assert len(restored)==13 and all(r["notification_settings"]["receiver"]=="Lab" for r in restored)
    assert any(c["uid"]=="lab-hook" and not c["disableResolveMessage"] for c in api(prov+"contact-points"))
    print("13 rules and receiver survived recreation", flush=True)
    time.sleep(12)
    update("1")
    time.sleep(46)
    def deliveries():
        rows = [line.split() for line in docker("logs", sink).splitlines()]
        print(rows, flush=True)
        return rows

    firing = deliveries()
    assert len(firing) == 2
    assert {row[1] for row in firing} == {r["title"] for r in rules[:2]}
    assert all(row[0] == "firing" for row in firing)
    update("0")
    time.sleep(40)
    assert sorted(deliveries()) == sorted(firing + [["resolved", name, fp] for _, name, fp in firing])
finally:
    for cid in (grafana, sink):
        if cid:
            docker("rm", "-f", cid)
    docker("volume", "rm", volume)
