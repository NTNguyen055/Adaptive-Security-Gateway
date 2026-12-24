"""Read-only release checks on EC2. Never log credentials, responses or private URLs."""
import argparse
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
from urllib.parse import urlencode

import render_profile


class CheckFailed(ValueError):
    """Only these fixed diagnostics are safe for Jenkins logs."""


def require(ok, message):
    if not ok:
        raise CheckFailed(message)


def viewer(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and not info.st_mode & 0o077 and info.st_size <= 1024
            and path.resolve() == path.absolute(), "Invalid Grafana Viewer token file")
    token = path.read_text(encoding="ascii").strip()
    require(re.fullmatch(r"[A-Za-z0-9_.=-]+", token), "Invalid Grafana Viewer token")
    return token


def get(path, token=None, port=3000):
    # No redirects, proxy environment, subprocess arguments or remote credential delivery.
    client = HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        client.request("GET", path, headers={"Authorization": "Bearer "+token} if token else {})
        response = client.getresponse()
        require(response.status == 200, "Monitoring API HTTP %d" % response.status)
        return response.read(2**20)
    finally:
        client.close()


def query(fetch, uid, expr):
    path = "/api/v1/query?" + urlencode({"query": expr})
    data = json.loads(fetch("/api/datasources/proxy/uid/"+uid+path) if uid else get(path, port=9090))
    require(data.get("status") == "success" and not data.get("warnings")
            and data.get("data", {}).get("resultType") == "vector"
            and "result" in data["data"], "Invalid Prometheus result: "+(uid or "Prometheus"))
    values = data["data"]["result"]
    require(len(values) == 1 and float(values[0]["value"][1]) == 1,
            "Missing, stale or unhealthy metrics for "+(uid or "Prometheus")+": "+expr)


def gateway(since):
    up = 'up{job="adaptive_security_gateway",instance="openresty_gateway:9145"}'
    return f'{up} == 1 and (timestamp({up}) >= {since}) and (time()-timestamp({up}) < 45)'


def check_events(fetch, marker):
    require(re.fullmatch("[0-9]{19}", marker), "Missing event canary")
    params = urlencode(dict(query='{service_name="asg-release-check"} |= "'+marker+'"',
                            start=marker, end=int(marker)+1000000000, limit=1))
    data = json.loads(fetch("/api/datasources/proxy/uid/asg-events/loki/api/v1/query_range?"+params))
    require(data.get("status") == "success" and any(
        [marker, marker] in row["values"] for row in data["data"]["result"]),
        "Loki canary not visible")


def check_dashboards(fetch, enabled):
    def signature(d):
        return (d["uid"], d["title"], [(p["id"], p["title"], p["type"],
                p.get("datasource", {}).get("uid")) for p in d["panels"]])

    for _, expected in render_profile.generate.dashboards(enabled):
        uid = expected["uid"]
        try:
            actual = json.loads(fetch("/api/dashboards/uid/"+uid))["dashboard"]
            require(signature(actual) == signature(expected), "Dashboard mismatch")
        except CheckFailed as exc:
            raise CheckFailed(uid+": "+str(exc)) from None
        except KeyError as exc:
            raise CheckFailed(uid+": missing field "+str(exc)) from None


def verify(fetch, config, marker, since):
    sources = {row.get("uid"): row for row in json.loads(fetch("/api/datasources"))}
    required = {"asg-prometheus": "prometheus", "asg-cloudwatch": "cloudwatch"}
    for key in ("health", "website", "events"):
        if config.get(key):
            required["asg-"+key] = "loki" if key == "events" else "prometheus"
    for uid, kind in required.items():
        require(uid in sources, "Missing Grafana datasource UID: "+uid)
        require(sources[uid].get("type") == kind, "Expected "+kind+" datasource: "+uid)
    check_dashboards(fetch, [key for key in config if config[key]])
    query(fetch, "asg-prometheus", gateway(since))
    for name in ("health", "website"):
        if name not in config:
            continue
        uid = "asg-"+name
        require(sources[uid].get("url", "").rstrip("/") == config[name], "Unexpected datasource origin: "+uid)
        up = 'up{job="asg_health"}'
        query(fetch, uid, f'{up} == 1 and (timestamp({up}) >= {since}) and (time()-timestamp({up}) < 45)')
        if name == "website":
            query(fetch, uid, 'asg:website:health{job="asg_health"} == 1 and on(job,instance) '
                  '(asg_website_checked_timestamp_seconds{job="asg_health"} >= %d)' % since)
        else:
            for expr in ('asg:redis:info_success{job="asg_health"} == 1 and on(job,instance) '
                         '(asg_redis_checked_timestamp_seconds{job="asg_health"} >= %d)' % since,
                         'asg:services:healthy{job="asg_health"} == bool 5 and on(job,instance) '
                         '(asg_services_collected_timestamp_seconds{job="asg_health"} >= %d)' % since,
                         'count(asg:container:fresh{job="asg_health"} == 1) == bool 6',
                         'count(asg:host:memory_percent{job="asg_health"}) == bool 1'):
                query(fetch, uid, expr)
    if config.get("events"):
        check_events(fetch, marker)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("base", type=Path)
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--bootstrap", action="store_true")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--marker", default="")
    parser.add_argument("--since", type=int, default=0)
    args = parser.parse_args()
    config = {}
    if args.manifest:
        config = json.loads(args.manifest.read_bytes(), object_pairs_hook=render_profile.unique)
        render_profile.render(config)
    require(not args.bootstrap or not args.manifest, "Bootstrap requires base profile")
    token = None if args.bootstrap else viewer(args.base / "grafana-viewer.token")

    def fetch(path):
        return get(path, token)

    if args.preflight:
        require(isinstance(json.loads(fetch("/api/datasources")), list), "Viewer access required")
        return
    # Website probe + HTTPS transfer + scrape + rule evaluation run independently.
    deadline = time.monotonic() + (160 if "website" in config else 120)
    while True:
        try:
            get("/-/ready", port=9090)
            require(json.loads(get("/api/health"))["database"] == "ok", "Grafana database unavailable")
            if args.bootstrap:
                query(None, None, gateway(args.since))
                print("Bootstrap only: provision Viewer and verify dashboards before enabling profiles")
            else:
                verify(fetch, config, args.marker, args.since)
            print("Monitoring checks passed")
            return
        except (OSError, HTTPException, ValueError, KeyError, IndexError, TypeError) as exc:
            if time.monotonic() >= deadline:
                raise
            print("Waiting for monitoring:", str(exc) if isinstance(exc, CheckFailed) else type(exc).__name__,
                  flush=True)
            time.sleep(5)


if __name__ == "__main__":
    try:
        main()
    except (OSError, HTTPException, ValueError, KeyError, IndexError, TypeError) as exc:
        sys.exit("Monitoring validation failed: " + (str(exc) if isinstance(exc, CheckFailed) else type(exc).__name__))
