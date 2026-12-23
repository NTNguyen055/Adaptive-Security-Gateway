"""Offline Docker smoke test. Data writes are confined to a disposable Redis fixture."""
from pathlib import Path
import subprocess
import tempfile
import time
from unittest.mock import patch

import collect as c

IMAGE = "redis@sha256:7b1753b4c5ad8458906c272a8132b8c15f5557b000379eb115fb239706a384b7"


def verify(cid):
    def cli(*args):
        return subprocess.check_output(["docker", "exec", "--user", "redis", cid, "redis-cli",
                                        "--raw", *args], timeout=5, text=True).strip()

    def stats():
        return {k: v for k, v in (line.split(":", 1) for line in cli("INFO", "commandstats").splitlines()
                                   if line.startswith("cmdstat_"))}

    for _ in range(10):
        try:
            if cli("PING") == "PONG":
                break
        except subprocess.CalledProcessError:
            pass
        time.sleep(0.2)
    else:
        raise RuntimeError("Temporary Redis failed to start")
    assert cli("SET", "fixture", "ok") == "OK"
    assert cli("GET", "fixture") == "ok"
    stats()  # The first INFO appears in commandstats only on the next request.
    before = stats()
    # Adapt only the Docker host and container name to the local test runtime.
    run = subprocess.run

    def local_exec(args, **kwargs):
        assert args[:6] == ["docker", "--host=unix:///var/run/docker.sock", "exec", "--user",
                            "redis", "docapp_redis"]
        assert tuple(args[6:]) == c.REDIS_INFO
        return run(["docker", *args[2:5], cid, *args[6:]], **kwargs)

    with patch.object(c.subprocess, "run", side_effect=local_exec):
        start = time.monotonic()
        lines = c.redis()
        elapsed = time.monotonic() - start
    after = stats()
    assert before.keys() == after.keys()
    assert all(before[key] == after[key] for key in before if key != "cmdstat_info")
    assert int(after["cmdstat_info"].split(",")[0][6:]) - int(before["cmdstat_info"].split(",")[0][6:]) == 2
    data = dict(line.split() for line in lines)
    assert data["asg_redis_info_success"] == "1"
    assert data["asg_redis_maxmemory_bytes"] == "134217728"
    assert data["asg_redis_noeviction"] == "1"
    assert data["asg_redis_connected_clients"] == "1"
    for name in ("get", "set"):
        fields = dict(item.split("=") for item in before["cmdstat_" + name].split(","))
        assert data[f'asg_redis_command_calls_total{{command="{name}"}}'] == fields["calls"]
        actual = float(data[f'asg_redis_command_duration_seconds_total{{command="{name}"}}'])
        assert actual == int(fields["usec"]) / 1e6
    assert cli("GET", "fixture") == "ok"
    with tempfile.TemporaryDirectory() as tmp:
        c.publish(Path(tmp), "redis", lines)
        body = (Path(tmp) / "asg_redis.prom").read_bytes()
        subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "--pull", "never",
                        "--entrypoint", "promtool", "prom/prometheus:v3.4.2", "check", "metrics"],
                       input=body, check=True, timeout=15)
    print(f"Redis INFO reconciled, {len(lines)} series, one local observation {elapsed:.3f}s")


if __name__ == "__main__":
    container = subprocess.check_output([
        "docker", "run", "-d", "--rm", "--network", "none", "--pull", "never",
        "--memory", "192m", "--cpus", "0.5", "--tmpfs", "/data", IMAGE, "redis-server",
        "--maxmemory", "128mb", "--maxmemory-policy", "noeviction", "--appendonly", "no",
        "--save", ""], text=True, timeout=20).strip()
    try:
        verify(container)
    finally:
        subprocess.run(["docker", "stop", "-t", "2", container], check=True, timeout=10,
                       stdout=subprocess.DEVNULL)
