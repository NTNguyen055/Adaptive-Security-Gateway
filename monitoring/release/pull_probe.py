"""Copy only the four public probe gauges. Never replace the original check timestamp."""
import http.client
import os
from pathlib import Path
import re
import ssl
import tempfile
import time

DEST = Path("/var/lib/asg-health/asg_website.prom")


def validate(data, now):
    rows = data.splitlines()
    keys = ("success", "http_status_code", "duration_seconds", "checked_timestamp_seconds")
    if len(rows) != len(keys):
        raise ValueError("Unexpected probe sample size")
    for key, line in zip(keys, rows):
        if not re.fullmatch("asg_website_"+key+r" [0-9]{1,12}(?:[.][0-9]{1,9})?", line):
            raise ValueError("Invalid probe field")
    success, code, elapsed, stamp = [float(line.split()[1]) for line in rows]
    if success not in (0, 1) or code > 599 or elapsed > 15 or not 0 <= now-stamp <= 150:
        raise ValueError("Invalid or stale probe")
    if success and code != 200:
        raise ValueError("Unexpected probe status")


if __name__ == "__main__":
    ctx = ssl.create_default_context(cafile="/opt/asg-health/probe.crt")
    client = http.client.HTTPSConnection("10.0.2.182", 9443, timeout=5, context=ctx)
    client.request("GET", "/metrics")
    result = client.getresponse()
    data = result.read(1025).decode("ascii")
    if result.status != 200 or len(data) > 1024:
        raise ValueError("Probe endpoint unavailable")
    validate(data, time.time())
    with tempfile.NamedTemporaryFile(dir=DEST.parent, delete=False, mode="w") as out:
        out.write(data)
    os.chmod(out.name, 0o644)
    os.replace(out.name, DEST)
