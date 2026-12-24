"""One read-only Linux sample. Print aggregate JSON only, with no log contents."""
import datetime
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
from urllib.parse import urlencode
from http.client import HTTPConnection


def cpu():
    ticks = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    return sum(ticks), ticks[3] + ticks[4]


def prom(expr, epoch):
    conn = HTTPConnection("127.0.0.1", 9090, timeout=2)
    try:
        conn.request("GET", "/api/v1/query?" + urlencode(dict(query=expr, time=epoch)))
        rows = json.loads(conn.getresponse().read())["data"]["result"]
        if len(rows) != 1:
            raise ValueError("missing or ambiguous series")
        return float(rows[0]["value"][1])
    finally:
        conn.close()


def sample():
    epoch = int(time.time())
    utc = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)
    out = {"utc": utc.isoformat(), "errors": []}

    def record(key, fn):
        try:
            out[key] = fn()
        except Exception as exc:
            out[key] = None
            out["errors"].append(key + ":" + type(exc).__name__)

    total, used, free = shutil.disk_usage("/")
    mem = {r.split(":")[0]: int(r.split()[1]) * 1024 for r in Path("/proc/meminfo").read_text().splitlines()}
    out.update(disk_total=total, disk_used=used, disk_free=free, memory_total=mem["MemTotal"],
               memory_available=mem["MemAvailable"], swap_used=mem["SwapTotal"]-mem["SwapFree"],
               load1=os.getloadavg()[0], uptime_s=float(Path("/proc/uptime").read_text().split()[0]))
    start, idle = cpu()
    time.sleep(1)
    end, idle_end = cpu()
    out["cpu_busy_pct_1s"] = round(100 * (1 - (idle_end-idle)/(end-start)), 2)
    for key in ("prometheus_data", "grafana_data", "event_data", "gateway_audit", "nginx_logs"):
        path = "/var/lib/docker/volumes/adaptive-security-gateway_" + key + "/_data"
        if key == "nginx_logs":
            path = "/home/ubuntu/appointment-web/Adaptive-Security-Gateway/logs/nginx"
        record(key, lambda: int(subprocess.check_output(
            ["du", "-sx", "-B1", path], timeout=5, stderr=subprocess.DEVNULL).split()[0]))
    job = 'job="adaptive_security_gateway"'
    for key, expr in {
        "up": 'up{' + job + '}',
        "scrapes_ok_10m": 'sum_over_time(up{' + job + '}[10m])',
        "application_total": 'sum(asg_http_requests_total{' + job + ',traffic_class="application"})',
        "http5xx_total": 'sum(asg_http_requests_total{' + job + ',traffic_class="application",status=~"5.."})',
        "blocks_total": 'sum(nginx_security_decisions_total{' + job + ',action="block"})',
        "predict_total": 'sum(asg_ml_predict_total{' + job + '})',
    }.items():
        record(key, lambda: prom(expr, epoch))
    return out


if __name__ == "__main__":
    print(json.dumps(sample(), allow_nan=False))
