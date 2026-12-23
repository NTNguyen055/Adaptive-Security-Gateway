"""Project Gateway v3 terminal decisions to a closed, five-field Loki stream."""
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

FILE = "security.v2.json.log"
ROUTES = frozenset("""main login dologin logout password doctor_signup profile_update profile
admin django_admin api static media health metrics acme""".split())
POLICY = frozenset("""ip_blacklist_manual ip_blacklist_auto ip_blacklist_cached ip_blacklist
waf_sqli waf_xss brute_force_attack jwt_alg_attack jwt_replay jwt_missing jwt_invalid
jwt_malformed jwt_blocked_cache jwt_payload_invalid jwt_no_exp jwt_expired jwt_nbf jwt_iat_future
rate_limit_hard rate_limit_burst redis_rate_exceeded bad_bot_scanner bad_bot_headless
xff_spoof xff_chain_abuse xff_malformed xff_private_chain geo_block""".split())
REASONS = {
    ("block", 403): POLICY | {"risk_block"},
    ("limit", 429): POLICY | {"risk_limit"},
    ("reject", 400): {"inspection_invalid"},
    ("reject", 413): {"inspection_limit"},
    ("reject", 415): {"inspection_unsupported"},
    ("reject", 431): {"inspection_limit"},
    ("unavailable", 503): {"inspection_unavailable", "gateway_unavailable", "login_accounting_unavailable"},
}
STREAM = {"service_name": "asg-gateway", "schema": "security_v3"}
MAX_LINE = 16384


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate field")
    return obj


def project(line):
    row = json.loads(line.decode("utf-8"), object_pairs_hook=unique)
    if not isinstance(row, dict) or type(row.get("schema_version")) is not int or row["schema_version"] != 3:
        raise ValueError("Unexpected schema")
    action = row["action"]
    if action in ("pass", "not_evaluated"):
        return None
    reason, route, status = row["reason"], row["route_class"], row["status"]
    if (type(status) is not int or reason not in REASONS.get((action, status), ())
            or route not in ROUTES):
        raise ValueError("Invalid decision")
    stamp = row["timestamp"]
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:Z|[+-][0-9]{2}:[0-9]{2})", stamp):
        raise ValueError("Invalid timestamp")
    instant = datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(timezone.utc)
    return int(instant.timestamp()), dict(timestamp=instant.isoformat(), reason=reason,
                                         action=action, status=status, route_class=route)


def push(values, host="asg-loki", *, stream=STREAM):
    client = HTTPConnection(host, 3100, timeout=4)
    try:
        body = json.dumps({"streams": [{"stream": stream, "values": values}]})
        client.request("POST", "/loki/api/v1/push", body, {"Content-Type": "application/json"})
        status = client.getresponse().status
        if status != 204:
            raise OSError(f"Loki HTTP {status}")
    finally:
        client.close()


def identity(info):
    return [info.st_dev, info.st_ino]


class Reader:
    """One writer. Advance only after acknowledgement, never persist raw lines."""
    def __init__(self, directory, checkpoint, send=push):
        self.path = directory / FILE
        self.checkpoint = checkpoint
        self.send = send
        self.file = None
        self.rotating = None

    def close(self):
        if self.file:
            self.file.close()
        self.file = None

    def save(self):
        temp = self.checkpoint.with_suffix(".tmp")
        temp.write_text(json.dumps({"source": self.source, "offset": self.file.tell()}), encoding="ascii")
        os.replace(temp, self.checkpoint)

    def open(self, rotated=False):
        fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            os.close(fd)
            raise OSError("Expected regular file")
        self.file = os.fdopen(fd, "rb")
        self.source = identity(info)
        self.rotating = None
        if not rotated:
            try:
                cursor = json.loads(self.checkpoint.read_text(encoding="ascii"))
            except FileNotFoundError:
                self.file.seek(0, os.SEEK_END)  # First deployment starts at the live edge.
            else:
                if cursor["source"] == self.source and 0 <= cursor["offset"] <= info.st_size:
                    self.file.seek(cursor["offset"])
                else:
                    print("event_source_changed possible_gap=1", flush=True)
        self.save()

    def poll(self):
        if not self.file:
            self.open()
        start = self.file.tell()
        if os.fstat(self.file.fileno()).st_size < start:
            print("event_truncated possible_gap=1", flush=True)
            self.file.seek(0)
            start = 0
        batch, invalid = [], 0
        now = int(time.time())
        for _ in range(500):
            offset = self.file.tell()
            line = self.file.readline(MAX_LINE + 1)
            if not line:
                break
            if len(line) > MAX_LINE:
                while line and not line.endswith(b"\n"):
                    line = self.file.readline(MAX_LINE)
                invalid += 1
                continue
            if not line.endswith(b"\n"):
                self.file.seek(offset)
                break
            try:
                event = project(line)
                if event is None:
                    continue
                second, fields = event
                if not now - 72 * 3600 <= second <= now + 60:
                    raise ValueError("Outside retention")
                # Deterministic subsecond ordering for same-second events and batch retries.
                ns = second * 10**9 + offset % 10**9
                batch.append([str(ns), json.dumps(fields, separators=(",", ":"))])
            except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
                invalid += 1
        if self.file.tell() != start:
            try:
                if batch:
                    self.send(batch)
                self.save()
            except (OSError, HTTPException):
                self.file.seek(start)
                raise
            if invalid or batch:
                print(f"sent={len(batch)} invalid={invalid}", flush=True)
            self.rotating = None
            return True
        if identity(self.path.lstat()) != self.source:
            # Keep the old descriptor through USR1 and the 5s Nginx buffer flush.
            if self.rotating is None:
                self.rotating = time.monotonic()
            elif time.monotonic() - self.rotating >= 10:
                if line:
                    print("event_incomplete_at_rotation possible_gap=1", flush=True)
                self.close()
                self.open(rotated=True)
        return False


HEARTBEAT = Path("/run/reader/ready")


def check_reader(host="asg-loki"):
    if not 0 <= time.time() - HEARTBEAT.stat().st_mtime < 15:
        raise OSError("Reader stalled")
    client = HTTPConnection(host, 3100, timeout=3)
    try:
        client.request("GET", "/ready")
        if client.getresponse().status != 200:
            raise OSError("Loki unavailable")
    finally:
        client.close()


def canary(host="asg-loki"):
    check_reader(host)
    marker = str(time.time_ns())
    push([[marker, marker]], host, stream={"service_name": "asg-release-check"})
    return marker


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        check_reader()
        sys.exit(0)
    if sys.argv[1:] == ["--canary"]:
        print(canary())
        sys.exit(0)
    reader = Reader(Path("/input"), Path("/state/offset.json"))
    delay = 1
    while True:
        try:
            progressed = reader.poll()
            HEARTBEAT.touch()
            if not progressed:
                time.sleep(2)
            delay = 1
        except (OSError, HTTPException) as exc:
            HEARTBEAT.unlink(missing_ok=True)
            print("event_delivery_failed", type(exc).__name__, flush=True)
            time.sleep(delay)
            delay = min(delay * 2, 30)
