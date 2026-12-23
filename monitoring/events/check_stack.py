"""Optional Docker smoke test. Only synthetic records on a disposable internal network."""
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import time
from urllib.request import urlopen
from urllib.parse import urlencode
import tempfile

from events import Reader, push
from panels import event_target, readiness

HERE = Path(__file__).resolve().parent
GRAFANA = "grafana/grafana@sha256:b5b59bfc7561634c2d7b136c4543d702ebcc94a3da477f21ff26f89ffd4214fa"
LOKI = "grafana/loki@sha256:00981fd9455db8589c3aa6d06744af3138c4b2c32fdec62101e92c7a704b2642"
PYTHON = "python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"


def fixture():
    sys.path.insert(0, str(HERE.parent / "release"))
    import verify
    import events
    base = "http://127.0.0.1:3000"
    for _ in range(60):
        try:
            urlopen("http://127.0.0.1:3100/ready", timeout=2).close()
            urlopen(base + "/api/health", timeout=2).close()
            break
        except OSError:
            time.sleep(1)
    else:
        raise RuntimeError("Stack did not start")
    sources = json.load(urlopen(base + "/api/datasources", timeout=5))
    assert {s["uid"] for s in sources} == {"asg-prometheus", "asg-cloudwatch", "asg-events",
                                           "asg-health", "asg-website"}
    assert [s["uid"] for s in sources if s["isDefault"]] == ["asg-prometheus"]
    dashboards = json.load(urlopen(base + "/api/search?type=dash-db", timeout=5))
    assert len(dashboards) == 5
    print("Verified five provisioned dashboards and five datasource UIDs")
    events.HEARTBEAT = Path("/tmp/heartbeat")
    events.HEARTBEAT.touch()
    marker = events.canary("127.0.0.1")
    verify.check_events(verify.get, marker)
    verify.get("/-/ready", port=9090)
    verify.query(verify.get, "asg-prometheus", verify.gateway(0))
    verify.check_dashboards(verify.get, ["events", "health", "website"])
    print("Release checks: dashboard signatures, Prometheus scrape and isolated Loki canary passed")
    rules = json.load(urlopen(base + "/api/prometheus/grafana/api/v1/rules", timeout=5))
    assert readiness(rules)["status"] == "Not configured", rules
    reader = Reader(Path("/tmp"), Path("/tmp/cursor.json"), lambda batch: push(batch, "127.0.0.1"))
    reader.path.touch()
    reader.poll()
    cursor = reader.checkpoint.read_bytes()
    sample = dict(schema_version=3, timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  action="block", status=403, reason="bad_bot_scanner", route_class="main",
                  request_id="private-marker", uri="private-marker")
    with reader.path.open("w") as f:
        for _ in range(55):
            print(json.dumps(sample), file=f)
    assert reader.poll()
    reader.close()
    # Simulate a lost acknowledgement before the local cursor was saved.
    reader.checkpoint.write_bytes(cursor)
    assert reader.poll()
    reader.close()
    expr = event_target("block", "bad_bot")["expr"]
    query = urlencode(dict(query=expr, limit=50, direction="backward",
                           start=int(time.time()-120)*10**9, end=int(time.time()+5)*10**9))
    reply = urlopen(base + "/api/datasources/proxy/uid/asg-events/loki/api/v1/query_range?" + query,
                    timeout=10).read()
    assert b"private-marker" not in reply
    rows = [row for stream in json.loads(reply)["data"]["result"] for row in stream["values"]]
    assert len(rows) == 50 and rows == sorted(rows, reverse=True), len(rows)
    assert len({row[0] for row in rows}) == 50
    assert set(json.loads(rows[0][1])) == {"timestamp", "reason", "action", "status", "route_class"}
    print("Grafana + Loki: 55 same-second events, newest 50, five fields, alert rules Not configured")


def docker(*args, timeout=25):
    return subprocess.check_output(["docker", *args], timeout=timeout, text=True).strip()


def smoke():
    sys.path.insert(0, str(HERE.parent / "release"))
    from render_profile import publish, render

    temporary = tempfile.TemporaryDirectory(dir=HERE)
    started = []
    try:
        options = ["run", "--pull", "never", "--rm", "--network", "none"]
        started.append(docker(*options, "-d", "--memory=384m",
                              "-v", "/loki", "-v",
                              f"{HERE}/loki.yaml:/etc/asg/loki.yaml:ro", LOKI, "-config.file=/etc/asg/loki.yaml"))
        grafana = HERE.parents[1] / "grafana/provisioning"
        options[-1] = "container:" + started[0]
        profile = Path(temporary.name) / "profile"
        files = render(dict(health="https://host.invalid", website="https://probe.invalid", events=True))
        files["datasources/prometheus.yml"] = files["datasources/prometheus.yml"].replace(
            b"prometheus:9090", b"127.0.0.1:9090")
        # An isolated Prometheus scrapes itself under the production job/instance labels.
        prom = Path(temporary.name) / "prom.yml"
        prom.write_text("""global:
  scrape_interval: 2s
scrape_configs:
  - job_name: adaptive_security_gateway
    static_configs:
      - targets: ['127.0.0.1:9090']
        labels: {instance: 'openresty_gateway:9145'}
""")
        image = next(line.split()[1] for line in (HERE.parents[1] / "docker-compose.yml").read_text(
            encoding="utf-8").splitlines() if "image: prom/prometheus@" in line)
        started.append(docker(*options, "-d", "-v", f"{prom}:/etc/prometheus/prometheus.yml:ro", image))
        files["datasources/events.yml"] = files["datasources/events.yml"].replace(
            b"asg-loki:3100", b"127.0.0.1:3100")
        publish(profile, files)
        mounts = ["-v", f"{profile}/datasources:/etc/asg-provisioning/datasources:ro",
                  "-v", f"{grafana}/dashboards:/etc/asg-provisioning/dashboards:ro",
                  "-v", f"{profile}/dashboards:/var/lib/grafana/dashboards:ro"]
        started.append(docker(*options, "-d", *mounts,
                              "-e", "GF_PATHS_PROVISIONING=/etc/asg-provisioning",
                              "-e", "GF_AUTH_ANONYMOUS_ENABLED=true", "-e", "GF_AUTH_ANONYMOUS_ORG_ROLE=Viewer",
                              "-e", "GF_ANALYTICS_REPORTING_ENABLED=false", "-e", "GF_PLUGINS_PREINSTALL_DISABLED=true",
                              "-e", "AWS_EC2_METADATA_DISABLED=true", GRAFANA))
        print(docker(*options, "-v", f"{HERE.parent}:/repo/monitoring:ro",
                     "-v", f"{grafana.parent}:/repo/grafana:ro", PYTHON, "python", "-B",
                     "/repo/monitoring/events/check_stack.py", "--fixture", timeout=100))
    finally:
        for cid in reversed(started):
            subprocess.run(["docker", "stop", "-t", "2", cid], stdout=subprocess.DEVNULL)
        temporary.cleanup()


if __name__ == "__main__":
    fixture() if sys.argv[1:] == ["--fixture"] else smoke()
