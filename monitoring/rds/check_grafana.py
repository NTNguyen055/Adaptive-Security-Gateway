"""Isolated smoke test: Grafana 12 plus a loopback CloudWatch fixture. No AWS access."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Thread
import time
from urllib.parse import parse_qs
from urllib.request import Request, urlopen
from urllib.error import HTTPError

import rds

IMAGE = "grafana/grafana@sha256:b5b59bfc7561634c2d7b136c4543d702ebcc94a3da477f21ff26f89ffd4214fa"
BASE = "http://127.0.0.1:3000"
calls = []


class CloudWatch(BaseHTTPRequestHandler):
    def do_POST(self):
        fields = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        calls.append(fields)
        if fields.get("Action") != ["GetMetricData"]:
            self.send_error(400)
            return
        results = ""
        for key, value in {"connections": 4, "readms": 1, "writems": 2}.items():
            results += (f"<member><Id>{key}</Id><Label>{key}</Label><StatusCode>Complete</StatusCode>"
                        f"<Values><member>{value}</member></Values>"
                        "<Timestamps><member>2026-01-01T00:01:00Z</member></Timestamps></member>")
        body = ('<GetMetricDataResponse xmlns="http://monitoring.amazonaws.com/doc/2010-08-01/">'
                f"<GetMetricDataResult><MetricDataResults>{results}</MetricDataResults>"
                "</GetMetricDataResult></GetMetricDataResponse>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def fixture():
    server = HTTPServer(("127.0.0.1", 8081), CloudWatch)
    Thread(target=server.serve_forever, daemon=True).start()
    for _ in range(60):
        try:
            with urlopen(BASE + "/api/health", timeout=2) as response:
                version = json.load(response)["version"]
            break
        except OSError:
            time.sleep(0.5)
    else:
        raise RuntimeError("Grafana did not start")
    sources = json.load(urlopen(BASE + "/api/datasources", timeout=5))
    print("Datasources", [(s["uid"], s["isDefault"]) for s in sources])
    assert [s["uid"] for s in sources if s["isDefault"]] == ["asg-prometheus"]
    assert any(s["uid"] == "asg-cloudwatch" and s["type"] == "cloudwatch" for s in sources)
    request = Request(BASE + "/api/ds/query", headers={"Content-Type": "application/json"},
                      data=json.dumps({"from": "1767225600000", "to": "1767226200000",
                                       "queries": rds.targets()}).encode())
    try:
        result = json.load(urlopen(request, timeout=10))["results"]
    except HTTPError as exc:
        print(exc.read().decode()[:800])
        raise
    for key, item in result.items():
        assert not item.get("error"), (key, item.get("error"))
    assert len(calls) == 1, len(calls)
    query = calls[0]
    print({k: v for k, v in query.items() if k.endswith((".Id", ".ReturnData"))})
    assert sum(k.endswith(".Id") for k in query) == 7
    for metric in rds.metric_queries():
        prefix = next(k[:-2] for k, v in query.items() if k.endswith(".Id") and v == [metric["Id"]])
        visible = metric["Id"] in ("connections", "readms", "writems")
        assert query.get(prefix + "ReturnData", ["true"]) == [str(visible).lower()]
        if "MetricStat" in metric:
            stat = metric["MetricStat"]
            assert query[prefix + "MetricStat.Metric.Namespace"] == ["AWS/RDS"]
            assert query[prefix + "MetricStat.Metric.MetricName"] == [stat["Metric"]["MetricName"]]
            assert query[prefix + "MetricStat.Metric.Dimensions.member.1.Name"] == ["DBInstanceIdentifier"]
            assert query[prefix + "MetricStat.Metric.Dimensions.member.1.Value"] == [rds.DB]
            assert query[prefix + "MetricStat.Period"] == ["60"]
            assert query[prefix + "MetricStat.Stat"] == ["Average"]
        else:
            assert query[prefix + "Expression"] == [metric["Expression"]]
    for ref, value in (("A", 4), ("F", 1), ("G", 2)):
        assert value in result[ref]["frames"][0]["data"]["values"][1], ref
    print("Grafana", version, "default Prometheus preserved, 1 GetMetricData, 5 metrics, 2 expressions")


def smoke():
    source = Path(__file__).resolve().parents[2] / "grafana/provisioning/datasources"
    with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
        # Only the temporary configuration uses a fixture endpoint and synthetic SDK inputs.
        directory = Path(tmp)
        for name in ("prometheus.yml", "cloudwatch.yml"):
            body = (source / name).read_text(encoding="utf-8")
            if name == "cloudwatch.yml":
                body += "\n      endpoint: http://127.0.0.1:8081\n"
            (directory / name).write_text(body, encoding="utf-8")
        cid = subprocess.check_output([
            "docker", "run", "-d", "--rm", "--network", "none", "--pull", "never",
            "-v", f"{directory}:/etc/grafana/provisioning/datasources:ro",
            "-e", "GF_AUTH_ANONYMOUS_ENABLED=true", "-e", "GF_AUTH_ANONYMOUS_ORG_ROLE=Viewer",
            "-e", "GF_ANALYTICS_REPORTING_ENABLED=false", "-e", "GF_PLUGINS_PREINSTALL_DISABLED=true",
            "-e", "AWS_ACCESS_KEY_ID=fixture", "-e", "AWS_SECRET_ACCESS_KEY=fixture",
            "-e", "AWS_EC2_METADATA_DISABLED=true", IMAGE], text=True, timeout=20).strip()
        try:
            subprocess.run(["docker", "run", "--rm", "--pull", "never", "--network", "container:" + cid,
                            "-v", f"{Path(__file__).resolve().parent}:/check:ro",
                            "python:3.12-slim", "python", "-B", "/check/check_grafana.py", "--fixture"],
                           check=True, timeout=55)
        except subprocess.CalledProcessError:
            logs = subprocess.run(["docker", "logs", cid], capture_output=True, text=True)
            print("\n".join(line for line in logs.stdout.splitlines()
                            if "provisioning.datasources" in line)[:700])
            raise
        finally:
            subprocess.run(["docker", "stop", "-t", "3", cid], check=True, timeout=15,
                           stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    fixture() if sys.argv[1:] == ["--fixture"] else smoke()
