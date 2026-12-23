"""One-shot textfile collectors. Run website and services on different hosts."""
import argparse
from datetime import datetime
from html.parser import HTMLParser
from http.client import HTTPConnection, HTTPSConnection, HTTPException
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import tempfile
import time

DOMAIN = "asg-datn.duckdns.org"
TITLE = "Doctor Appointment System"
MODEL = "p3-benign-run-v3"
CONTAINERS = {"gateway": "openresty_gateway", "django": "docapp_django",
              "redis": "docapp_redis", "ml": "asg_ml_inference"}
MONITORED = {**CONTAINERS, "prometheus": "prometheus", "grafana": "grafana"}
CGROUP_ROOT = Path("/sys/fs/cgroup")
UNKNOWN, FAILED, HEALTHY = -1, 0, 1
# Allow two missed intervals plus the healthcheck timeout and scheduler jitter.
MAX_AGE = {"gateway": 60, "django": 90, "redis": 35, "ml": 50}
HELP = {
    "asg_website_success": "Whether HTTPS, status and page title checks passed.",
    "asg_website_http_status_code": "HTTP response status, or zero before response headers.",
    "asg_website_duration_seconds": "Elapsed time of the most recent website check.",
    "asg_website_checked_timestamp_seconds": "Unix time of the last completed website check.",
    "asg_website_result": "One for the observed result and zero for other results.",
    "asg_services_collected_timestamp_seconds": "Unix time of the Docker inventory observation.",
    "asg_services_inventory_complete": "Whether all expected containers were found.",
    "asg_service_health": "Service readiness: healthy 1, failed 0, unknown -1.",
    "asg_service_checked_timestamp_seconds": "Unix time of underlying service evidence or zero if missing.",
    "asg_dependency_health": "Application dependency check: healthy 1, failed 0, unknown -1.",
    "asg_dependency_checked_timestamp_seconds": "Unix time of dependency evidence or zero if missing.",
    "asg_container_present": "Whether Docker returned this expected container.",
    "asg_container_running": "Whether the current Docker state is running.",
    "asg_container_created_timestamp_seconds": "Creation time of the current Docker container.",
    "asg_container_started_timestamp_seconds": "Most recent start time of the current Docker container.",
    "asg_container_restart_count": "Docker RestartCount for the current container, resettable.",
    "asg_container_oom_killed": "Current Docker OOMKilled flag.",
    "asg_container_resources_available": "Whether a complete cgroup v2 sample was read.",
    "asg_container_cpu_usage_seconds_total": "CPU consumed by the current cgroup in seconds.",
    "asg_container_cpu_limit_cores": "Configured cgroup CPU quota in cores, absent if unlimited.",
    "asg_container_memory_working_set_bytes": "Cgroup memory.current less inactive_file in bytes.",
    "asg_container_memory_limit_bytes": "Configured cgroup memory.max in bytes, absent if unlimited.",
}
FORMAT = ('{"name":{{json .Name}},"status":{{json .State.Status}},'
          '"id":{{json .Id}},"created":{{json .Created}},"restarts":{{.RestartCount}},'
          '"oom":{{.State.OOMKilled}},'
          '"started":{{json .State.StartedAt}},"health":{{json (index .State "Health")}},'
          '"ip":"{{if eq .Name "/asg_ml_inference"}}'
          '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}{{end}}"}')


class PageTitle(HTMLParser):
    def __init__(self):
        super().__init__()
        self.active = self.done = False
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag == "title" and not self.done:
            self.active = True

    def handle_data(self, data):
        if self.active:
            self.parts.append(data)

    def handle_endtag(self, tag):
        if tag == "title" and self.active:
            self.active, self.done = False, True


def website():
    started = time.monotonic()
    code, reason = 0, "connection"
    conn = HTTPSConnection(DOMAIN, timeout=6, context=ssl.create_default_context())
    try:
        conn.request("GET", "/", headers={"User-Agent": "ASG-Availability/1.0",
                                           "Accept": "text/html", "Accept-Encoding": "identity"})
        response = conn.getresponse()
        code = response.status
        if code != 200:
            reason = "http"
        elif response.headers.get_content_type() != "text/html":
            reason = "content"
        else:
            parser = PageTitle()
            body = response.read(524289)
            parser.feed(body.decode("utf-8", "replace"))
            parser.close()
            valid = parser.done and " ".join("".join(parser.parts).split()) == TITLE
            reason = "ok" if valid and len(body) <= 524288 else "content"
    except socket.gaierror:
        reason = "dns"
    except ssl.SSLError:
        reason = "tls"
    except TimeoutError:
        reason = "timeout"
    except (OSError, HTTPException):
        reason = "connection"
    finally:
        conn.close()
    lines = [f"asg_website_success {int(reason == 'ok')}",
             f"asg_website_http_status_code {code}",
             f"asg_website_duration_seconds {time.monotonic() - started:.6f}",
             f"asg_website_checked_timestamp_seconds {int(time.time())}"]
    for label in ("ok", "dns", "tls", "timeout", "connection", "http", "content"):
        lines.append(f'asg_website_result{{result="{label}"}} {int(label == reason)}')
    return lines


def inspect_services():
    # Keep valid records even when Docker returns a nonzero exit for a missing container.
    result = subprocess.run(["docker", "--host=unix:///var/run/docker.sock", "inspect",
                             "--type=container", "--format", FORMAT,
                             *MONITORED.values()], timeout=5, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, check=False)
    rows = {}
    for line in result.stdout.splitlines():
        try:
            row = json.loads(line)
            rows[row["name"].lstrip("/")] = row
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
    return rows


def epoch(stamp):
    # Docker uses RFC3339Nano. Python 3.10 expects 3 or 6 fractional digits.
    stamp = re.sub(r"\.(\d{1,9})(?=Z|[+-])",
                   lambda match: "." + match[1][:6].ljust(6, "0"), stamp)
    parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Missing timezone")
    return parsed.timestamp()


def health(row, service, now):
    if not row:
        return UNKNOWN, 0, None
    if row.get("status") in ("exited", "dead", "paused", "restarting"):
        return FAILED, now, None
    info = row.get("health") or {}
    if (row.get("status") != "running" or not isinstance(info, dict)
            or info.get("Status") not in ("healthy", "unhealthy")):
        return UNKNOWN, 0, None
    try:
        last = info["Log"][-1]
        end = epoch(last["End"])
        if end < epoch(row["started"]) or not 0 <= now - end <= MAX_AGE[service]:
            return UNKNOWN, 0, None
        ok = last["ExitCode"] == 0 and info["Status"] == "healthy"
        return int(ok), end, last.get("Output", "")
    except (KeyError, IndexError, ValueError, TypeError, AttributeError):
        return UNKNOWN, 0, None


def ml_ready(address):
    # Only the current ML container on the production bridge. Never invoke /predict.
    try:
        if ipaddress.ip_address(address) not in ipaddress.ip_network("172.20.0.0/24"):
            return UNKNOWN
    except ValueError:
        return UNKNOWN
    conn = HTTPConnection(address, 8090, timeout=3)
    try:
        conn.request("GET", "/health")
        response = conn.getresponse()
        if response.status != 200:
            return FAILED
        data = json.loads(response.read(8193))
        return int(isinstance(data, dict) and data.get("status") == "ok"
                   and data.get("model_version") == MODEL)
    except (OSError, HTTPException, ValueError):
        return FAILED
    finally:
        conn.close()


def cgroup_sample(container_id):
    """Read only the two standard Docker cgroup v2 layouts. No host fallback."""
    if not isinstance(container_id, str) or not re.fullmatch("[a-f0-9]{64}", container_id):
        raise ValueError("Invalid Docker ID")
    path = CGROUP_ROOT / "system.slice" / f"docker-{container_id}.scope"
    if not path.is_dir():
        path = CGROUP_ROOT / "docker" / container_id

    def read(name):
        return (path / name).read_text(encoding="ascii").strip()

    def field(name, key):
        return int(dict(line.split() for line in read(name).splitlines())[key])

    inode = path.stat().st_ino
    cpu = field("cpu.stat", "usage_usec")
    memory = int(read("memory.current"))
    inactive = field("memory.stat", "inactive_file")
    quota, period = read("cpu.max").split()
    limit = read("memory.max")
    if min(cpu, memory, inactive) < 0 or path.stat().st_ino != inode:
        raise ValueError("Inconsistent cgroup")
    sample = {"cpu_usage_seconds_total": cpu / 1_000_000,
              "memory_working_set_bytes": max(0, memory - inactive)}
    if quota != "max":
        sample["cpu_limit_cores"] = int(quota) / int(period)
    if limit != "max":
        sample["memory_limit_bytes"] = int(limit)
    return sample


def container_metrics(rows):
    for service, name in MONITORED.items():
        row = rows.get(name)
        values = {"present": int(bool(row)), "resources_available": 0}
        if row:
            running = row.get("status") == "running"
            values["running"] = int(running)
            for key, metric in (("created", "created_timestamp_seconds"),
                                ("started", "started_timestamp_seconds")):
                try:
                    stamp = epoch(row[key])
                    if stamp > 0:
                        values[metric] = stamp
                except (KeyError, ValueError, TypeError, OverflowError, OSError):
                    pass
            if type(row.get("restarts")) is int and row["restarts"] >= 0:
                values["restart_count"] = row["restarts"]
            if isinstance(row.get("oom"), bool):
                values["oom_killed"] = int(row["oom"])
            if running:
                try:
                    values.update(cgroup_sample(row.get("id")))
                    values["resources_available"] = 1
                except (OSError, ValueError, KeyError, ZeroDivisionError, OverflowError):
                    pass  # Preserve other services and Docker state during restart or collection errors.
        for key, value in values.items():
            yield f'asg_container_{key}{{service="{service}"}} {value}'


def services():
    try:
        rows = inspect_services()
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError):
        rows = {}
    now = time.time()
    states = {}
    for service, name in CONTAINERS.items():
        row = rows.get(name)
        state, stamp, output = health(row, service, now)
        states[service] = state, stamp
        if service == "gateway":
            # curl -f can suppress a 503 body. Never invent a DB outage.
            try:
                payload = json.loads(output or "{}")
                checks = payload["checks"]
                if not isinstance(checks, dict):
                    raise ValueError
            except (KeyError, TypeError, ValueError):
                checks = {}
            for key, dependency in (("db", "mysql"), ("cache", "cache")):
                value = checks.get(key)
                valid = isinstance(value, str) and (value in ("ok", "miss") or value.startswith("error:"))
                states[dependency] = (int(value == "ok"), stamp) if valid else (UNKNOWN, 0)
            if state == HEALTHY and (not checks or payload.get("status") != "healthy"
                                     or any(states[k][0] != HEALTHY for k in ("mysql", "cache"))):
                states[service] = UNKNOWN, stamp
        elif service == "ml" and state == HEALTHY:
            states[service] = ml_ready(row.get("ip", "")), stamp

    lines = [f"asg_services_collected_timestamp_seconds {int(now)}",
             f"asg_services_inventory_complete {int(all(n in rows for n in CONTAINERS.values()))}"]
    for name, (state, stamp) in states.items():
        prefix = "asg_dependency" if name == "cache" else "asg_service"
        lines.append(f'{prefix}_health{{service="{name}"}} {state}')
        lines.append(f'{prefix}_checked_timestamp_seconds{{service="{name}"}} {int(stamp)}')
    lines.extend(container_metrics(rows))
    return lines


def exposition(lines):
    groups = {}
    for line in lines:
        key = line.split()[0].split("{")[0]
        groups.setdefault(key, []).append(line)
    for key, group in groups.items():
        yield f"# HELP {key} {HELP[key]}"
        kind = "counter" if key.endswith("_total") else "gauge"
        yield f"# TYPE {key} {kind}"
        yield from group


def publish(directory, mode, lines):
    with tempfile.NamedTemporaryFile("w", dir=directory, encoding="ascii", newline="\n",
                                     delete=False) as output:
        temp = Path(output.name)
        try:
            output.write("\n".join(exposition(lines)) + "\n")
            output.close()
            temp.chmod(0o644)
            os.replace(temp, directory / f"asg_{mode}.prom")
        finally:
            temp.unlink(missing_ok=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("mode", choices=("website", "services"))
    cli.add_argument("directory", type=Path)
    args = cli.parse_args()
    publish(args.directory, args.mode, website() if args.mode == "website" else services())
