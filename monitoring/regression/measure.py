"""Local regression lab. No published ports, production volumes, external traffic or Docker socket mounts."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import io
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
HEALTH = HERE.parent / "health"
EVENTS = HERE.parent / "events"
sys.path[:0] = [str(HEALTH), str(ROOT / "nginx/tests")]
import collect
import check_http_traffic
from check_resources import NODE_IMAGE
from check_redis import IMAGE as REDIS

PY = "python:3.12-slim"
LOKI = "grafana/loki@sha256:00981fd9455db8589c3aa6d06744af3138c4b2c32fdec62101e92c7a704b2642"
BASE = "c7fd80b76c9ddef5ec228b3438cef12b4d7f1837"
GATEWAY = "adaptive-security-gateway:local"
PROM = "prom/prometheus:v3.4.2"
ML = "ntnguyen055/adaptive-security-ml:local"


def docker(*args, timeout=30):
    return subprocess.check_output(["docker", *args], timeout=timeout, text=True).strip()


def run(ids, name, *args):
    network = "container:" + ids["gateway"] if ids else "none"
    ids[name] = docker("run", "--rm", "--pull", "never", "-d", "--network", network, *args)


@contextmanager
def stack(folder):
    ids = {}
    script = check_http_traffic.SCRIPT.split("openresty -t")[0]
    script = script.replace("ngx.sleep(0.025)", "ngx.sleep(0.005)")
    script += "exec openresty -g 'daemon off;'\n"
    try:
        run(ids, "gateway", "--add-host", "docapp_django:127.0.0.1", "-e", "FAIL_TELEMETRY=0",
            "-v", f"{folder}/nginx.conf:/usr/local/openresty/nginx/conf/nginx.conf:ro",
            "-v", f"{folder}/lua:/test-lua:ro", "--entrypoint", "sh", GATEWAY, "-ec", script)
        run(ids, "redis", "--memory", "192m", "--cpus", "0.5", "--tmpfs", "/data",
            REDIS, "redis-server", "--maxmemory", "128mb", "--maxmemory-policy", "noeviction",
            "--save", "", "--appendonly", "no")
        run(ids, "driver", "-v", f"{HERE}/loopback.py:/app/loopback.py:ro",
            "-v", f"{EVENTS}/events.py:/app/events.py:ro", "-v", "/data", PY, "sleep", "1800")
        yield ids
    finally:
        for cid in reversed(list(ids.values())):
            subprocess.run(["docker", "stop", "-t", "2", cid], stdout=subprocess.DEVNULL, timeout=15)


def step(ids, mode):
    return json.loads(docker("exec", ids["driver"], "python", "-B", "/app/loopback.py", mode, timeout=50))


def sample(ids):
    # Sample only this lab's containers. Docker stats reports working set and % of one core.
    names = {cid[:12]: name for name, cid in ids.items() if name != "driver"}
    lines = docker("stats", "--no-stream", "--format", "{{json .}}", *names)
    result = {}
    for row in map(json.loads, lines.splitlines()):
        value = row["MemUsage"].split(" / ")[0]
        mib = next(float(value[:-len(suffix)]) * factor for suffix, factor in
                   [("MiB", 1), ("GiB", 1024), ("KiB", 1/1024), ("B", 1/1048576)]
                   if value.endswith(suffix))
        result[names[row["ID"]]] = [float(row["CPUPerc"].rstrip("%")), round(mib, 2)]
    assert result.keys() == set(names.values())
    return result


def cpu(ids):
    # No host /proc or Docker socket mounts. Includes a small docker exec measurement cost.
    result = {}
    for name in ("gateway", "redis", "node", "prom", "reader", "ml"):
        if name in ids:
            fields = docker("exec", ids[name], "cat", "/sys/fs/cgroup/cpu.stat")
            result[name] = int(dict(line.split() for line in fields.splitlines())["usage_usec"])
    return result


def usage(ids, before, start):
    after = cpu(ids)
    return {k: round((after[k]-before[k]) / (time.monotonic()-start) / 10000, 3) for k in after}


def disk(ids):
    return {name: int(docker("run", "--rm", "--network", "none", "--pull", "never",
                             "--volumes-from", ids[name] + ":ro", PY, "du", "-sk", folder).split()[0])
            for name, folder in (("loki", "/loki"), ("prom", "/prometheus"))}


def collect_once(ids, directory, redis):
    start = time.monotonic()
    # Real six-container inspect. Normalize names and fixture health for lab containers.
    rows = docker("inspect", "--type=container", "--format", collect.FORMAT,
                  *(ids[n] for n in ("gateway", "driver", "redis", "ml", "prom", "reader")))
    info = dict(zip(collect.MONITORED.values(), map(json.loads, rows.splitlines()), strict=True))
    # Host cgroups are not shared with Docker Desktop. Seed bounded series for scrape sizing only.
    with patch.object(collect, "inspect_services", return_value=info), patch.object(
            collect, "cgroup_sample", return_value={"cpu_usage_seconds_total": 1,
            "memory_working_set_bytes": 1024, "cpu_limit_cores": 1, "memory_limit_bytes": 134217728}):
        collect.publish(directory, "services", collect.services())
    elapsed = {"inspect_ms": round((time.monotonic()-start)*1000, 1), "ml_ms": step(ids, "ml")}
    if redis:
        start = time.monotonic()
        raw = docker("exec", "--user", "redis", ids["redis"], *collect.REDIS_INFO)
        lines = collect.redis_snapshot(raw)
        collect.publish(directory, "redis", [f"asg_redis_checked_timestamp_seconds {int(time.time())}",
                                            "asg_redis_info_success 1", *lines])
        elapsed["redis_ms"] = round((time.monotonic()-start)*1000, 1)
    return elapsed


def monitor(ids, tmp, periods):
    directory = tmp / "textfile"
    directory.mkdir()
    run(ids, "ml", "--memory=512m", "--cpus=0.5", ML)
    run(ids, "loki", "--memory=384m", "--cpus=0.5", "-v", "/loki",
        "-v", f"{EVENTS}/loki.yaml:/etc/asg/loki.yaml:ro", LOKI, "-config.file=/etc/asg/loki.yaml")
    docker("exec", ids["driver"], "sh", "-ec",
           "touch /data/security.v2.json.log; chown 0:101 /data; chmod 0750 /data; "
           "chown 101:101 /data/security.v2.json.log; chmod 0640 /data/security.v2.json.log")
    run(ids, "reader", "--volumes-from", ids["driver"] + ":ro", "--memory=64m", "--cpus=0.25",
        "--user=65532:101", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        PY, "python", "-B", "/app/loopback.py", "reader")
    unit = (HEALTH / "asg-node-exporter.service").read_text(encoding="ascii")
    flags = shlex.split(unit.split("ExecStart=")[1].split("\nRestart=")[0].replace("\\\n", " "))[1:]
    run(ids, "node", "-v", f"{directory}:/var/lib/asg-health:ro", NODE_IMAGE, *flags)
    step(ids, "wait_ml")
    run(ids, "prom", "-v", f"{HEALTH}:/etc/asg:ro", "-v", "/prometheus", PROM,
        "--config.file=/etc/asg/prometheus.yml", "--storage.tsdb.path=/prometheus")
    collect_once(ids, directory, True)
    time.sleep(22)
    print(json.dumps({"mode": "startup", "disk_KiB": disk(ids), "stats": sample(ids)}), flush=True)
    start_state = step(ids, "snapshot")
    base_cpu = cpu(ids)
    start = time.monotonic()
    trials, stats, costs = [], [], []
    with ThreadPoolExecutor(max_workers=1) as pool:
        for i in range(periods):
            if i in (0, periods//2, periods-2):
                trials.append(pool.submit(step, ids, "latency"))
            costs.append(collect_once(ids, directory, i % 2 == 0))
            step(ids, "events")
            stat = sample(ids)
            stats.append(stat)
            if i % 4 == 0:
                print(json.dumps({"tick": i, "stats": stat, "monitor": step(ids, "snapshot")}), flush=True)
            time.sleep(max(0, start + 15*(i+1) - time.monotonic()))
    averages = usage(ids, base_cpu, start)
    state = step(ids, "snapshot")
    elapsed = time.monotonic() - start
    averages["loki"] = round(100*(state["loki_cpu"]-start_state["loki_cpu"])/elapsed, 3)
    received = step(ids, "verify")
    peak = {k: max(row[k][1] for row in stats) for k in stats[0]}
    print(json.dumps(dict(mode="C", elapsed=round(elapsed, 1), requests=[t.result() for t in trials],
                          cpu_percent=averages, peak_sample_mib=peak, disk_KiB=disk(ids),
                          events=received, monitor=state, costs=costs)), flush=True)
    assert received == periods * 118 and state["up"] == 1
    assert state["failures"] == state["bad_rules"] == state["misses"] == 0
    assert state["scrapes"] >= periods and state["scrape_max"] < 5
    if periods >= 22:
        assert state["rules_ready"] == 1


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--quick", action="store_true", help="Short integration run without the 5m rate check")
    mode.add_argument("--monitor-only", action="store_true")
    mode.add_argument("--gateways-only", action="store_true", help="Compare both versions in reverse order")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Validation requires assertions. Run without -O.")
    modes = ["A", "B", "C", "B", "A"]
    if args.gateways_only:
        modes = ["B", "A"]
    elif args.quick or args.monitor_only:
        modes = ["C"]
    archive = subprocess.check_output(["git", "archive", "--format=zip", BASE, "nginx/nginx.conf",
                                       "nginx/lua"], cwd=ROOT)
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        with zipfile.ZipFile(io.BytesIO(archive)) as files:
            files.extractall(tmp)
        for mode in modes:
            with stack((Path(tmp) if mode == "A" else ROOT) / "nginx") as ids:
                if mode == "C":
                    monitor(ids, Path(tmp), 2 if args.quick else 22)
                else:
                    before = cpu(ids)
                    start = time.monotonic()
                    action = "baseline" if mode == "A" else "latency"
                    print(json.dumps({"mode": mode, "requests": step(ids, action),
                                      "cpu_percent": usage(ids, before, start), "stats": sample(ids)}), flush=True)


if __name__ == "__main__":
    main()
