"""Optional Docker smoke test. Requires local images. No ports, sockets or host metrics mounted."""
import json
from pathlib import Path
import shlex
import subprocess
import time
from unittest.mock import patch

import collect as c

NODE_IMAGE = "prom/node-exporter@sha256:d00a542e409ee618a4edc67da14dd48c5da66726bbd5537ab2af9c1dfc442c8a"
RUN = ["docker", "run", "--rm", "--network", "none", "--pull", "never"]


def docker_example(with_health):
    flags = ["--health-cmd=echo ready", "--health-interval=1s"] if with_health else []
    cid = subprocess.check_output(
        RUN + ["-d", *flags, "python:3.12-slim", "sleep", "30"], text=True, timeout=15
    ).strip()
    try:
        for _ in range(8):
            raw = subprocess.check_output(
                ["docker", "inspect", "--type=container", "--format", c.FORMAT, cid], timeout=5
            )
            row = json.loads(raw)
            if not with_health or row["health"]["Status"] == "healthy":
                break
            time.sleep(1)
        assert row["id"] == cid and row["status"] == "running"
        assert (row["health"] is not None) == with_health
        if with_health:
            assert row["health"]["Log"][-1]["Output"].strip() == "ready"
        return row
    finally:
        subprocess.run(["docker", "stop", "-t", "1", cid], timeout=10, check=True,
                       stdout=subprocess.DEVNULL)


def check_exporter():
    checked, plain = docker_example(True), docker_example(False)
    rows = {name: checked if service in c.CONTAINERS else plain
            for service, name in c.MONITORED.items()}
    with patch.object(c, "inspect_services", return_value=rows), \
         patch.object(c, "ml_ready", return_value=c.UNKNOWN), \
         patch.object(c, "cgroup_sample", return_value={"cpu_usage_seconds_total": 2.5,
                                                       "memory_working_set_bytes": 8192}):
        body = "\n".join(c.exposition(c.services())) + "\n"
    unit = Path(__file__).with_name("asg-node-exporter.service").read_text(encoding="utf-8")
    command = unit.split("ExecStart=")[1].split("\nRestart=")[0].replace("\\\n", " ")
    flags = shlex.split(command)[1:]
    flags[flags.index("--collector.textfile.directory=/var/lib/asg-health")] = (
        "--collector.textfile.directory=/tmp/asg"
    )
    shell = """
        mkdir /tmp/asg
        cat >/tmp/asg/check.prom
        /bin/node_exporter "$@" &
        sleep 1
        wget -qO- http://127.0.0.1:9100/metrics
    """
    data = subprocess.check_output(
        RUN + ["-i", "--entrypoint", "/bin/sh", NODE_IMAGE, "-ec", shell, "sh", *flags],
        input=body.encode("ascii"), timeout=20
    ).decode().splitlines()
    assert "node_textfile_scrape_error 0" in data
    assert sum(line.startswith("asg_container_cpu_usage_seconds_total{") for line in data) == 6
    assert sum(line.startswith("asg_service_health{") for line in data) == 5
    for name in ("cpu", "meminfo", "filesystem", "netdev", "textfile"):
        assert f'node_scrape_collector_success{{collector="{name}"}} 1' in data
    print("Docker inspect, Node Exporter, six containers and five health slots OK")


if __name__ == "__main__":
    check_exporter()
