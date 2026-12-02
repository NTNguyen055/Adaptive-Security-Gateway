#!/usr/bin/env python3
"""LOCAL Gateway -> Django privacy acceptance. Synthetic requests, read-only log inspection.

No real credentials, deliberate attack probes, raw log exports or configuration changes.
Exit 0: managed checks pass; 1: failure/inconclusive; 2: native context review required.
"""

import argparse
import datetime as dt
import http.client
import json
import math
import os
import re
import shutil
import ssl
import subprocess
import sys
import time
import unittest
from unittest.mock import patch
import urllib.parse
import uuid


ENDPOINT = "npipe:////./pipe/dockerDesktopLinuxEngine"
PROJECT = "adaptive-security-local"
TELEMETRY = "/usr/local/openresty/nginx/logs/security.v2.json.log"
AUDIT = "/var/log/asg-audit/security.events.json.log"
LOCK = "/var/log/asg-audit/.rotation.lock"
MAX_FILE = 32 * 1024 * 1024
SNAPSHOT_SCRIPT = """\
if [ -e "$1" ] || [ -L "$1" ]; then
    exit 21
fi
shift
for path in "$@"; do
    if [ ! -f "$path" ] || [ -L "$path" ]; then
        exit 22
    fi
done
stat -c '%d:%i' "$@" || exit 23
"""
TELEMETRY_FIELDS = {
    "schema_version", "timestamp", "request_id", "method", "route_class", "status",
    "action", "reason", "risk_score", "request_time_seconds", "upstream_time_seconds", "ua_class",
    "risk_state", "decision_source",
}
APP_FIELDS = {"timestamp", "level", "component", "event", "status", "has_exception"}
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "Chrome/130.0.0.0 Safari/537.36")
RID = re.compile(r"[a-f0-9]{32}")
NATIVE_CONTEXT = re.compile(r", client: [^,]+, server: [^,]*, request: \"")


class CheckError(RuntimeError):
    """Fixed diagnostics only: no exception data, response headers or raw logs."""


def require(condition, message):
    if not condition:
        raise CheckError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def records(raw):
    rows = []
    for line in raw.splitlines():
        if line.strip():
            row = json.loads(line, object_pairs_hook=unique_object)
            require(isinstance(row, dict), "invalid log object")
            rows.append(row)
    return rows


def absent(raw, marker, channel):
    require(marker.casefold() not in raw.casefold(), channel + ": synthetic canary present")


def gateway_context(raw, marker):
    """Never accept a marker in the explicit message as native context."""
    count = 0
    for line in raw.splitlines():
        if marker.casefold() not in line.casefold():
            continue
        match = NATIVE_CONTEXT.search(line)
        require(match is not None, "Gateway stderr: canary outside recognized native context")
        absent(line[:match.start()], marker, "Gateway explicit message")
        count += 1
    return count


def check_telemetry(rows, expected):
    for name, rid, method, route, status, upstream in expected:
        matches = [row for row in rows if row.get("request_id") == rid]
        require(len(matches) == 1, name + ": missing or duplicate telemetry")
        row = matches[0]
        require(set(row) == TELEMETRY_FIELDS and type(row["schema_version"]) is int
                and row["schema_version"] == 3, name + ": schema mismatch")
        require((row["method"], row["route_class"], row["status"]) == (method, route, status),
                name + ": HTTP correlation mismatch")
        require(row["ua_class"] == "browser", name + ": unexpected UA class")
        require(isinstance(row["upstream_time_seconds"], str)
                and bool(row["upstream_time_seconds"]) == upstream, name + ": upstream mismatch")
        if name == "jwt_missing":
            require((row["action"], row["reason"]) == ("block", "jwt_missing"),
                    name + ": decision mismatch")
        else:
            require((row["action"], row["reason"]) == ("pass", "none"),
                    name + ": upstream response misattributed")
        require(row["risk_state"] == "final" and row["decision_source"] == "security_policy",
                name + ": unexpected risk state or decision provenance")
        for key in ("risk_score", "request_time_seconds"):
            value = row[key]
            require(type(value) in (int, float) and math.isfinite(value) and value >= 0,
                    name + ": invalid numeric field")
        require(row["risk_score"] <= 100, name + ": risk out of range")
        require(isinstance(row["timestamp"], str)
                and dt.datetime.fromisoformat(row["timestamp"]).utcoffset() is not None,
                name + ": invalid timestamp")
        require(row["action"] in ("pass", "block", "limit", "unavailable"), name + ": invalid action category")
        require(isinstance(row["reason"], str) and re.fullmatch(r"[a-z0-9_-]{1,64}", row["reason"]),
                name + ": invalid reason category")


def check_app(raw, marker):
    absent(raw, marker, "Django/Gunicorn stdout/stderr")
    csrf = 0
    for line in raw.splitlines():
        # Entrypoint startup messages are not framework JSON records.
        if not line.lstrip().startswith("{"):
            continue
        row = json.loads(line, object_pairs_hook=unique_object)
        require(isinstance(row, dict) and set(row) == APP_FIELDS, "Django log schema mismatch")
        if row["component"] == "django_security" and row["event"] == "csrf_rejected":
            require(type(row["status"]) is int and row["status"] == 403,
                    "CSRF diagnostic status mismatch")
            csrf += 1
    require(csrf >= 1, "missing Django CSRF diagnostic in test window")
    return csrf


class Docker:
    def __init__(self):
        self.executable = shutil.which("docker")
        require(self.executable is not None, "Docker executable unavailable")

    def call(self, *args, stage=None, script=None):
        env = os.environ.copy()
        for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
            env.pop(key, None)
        operation = stage or args[0]
        try:
            result = subprocess.run(
                [self.executable, "--host", ENDPOINT, *args],
                input=script.encode("utf-8") if script is not None else None,
                capture_output=True, timeout=30, env=env,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise CheckError(operation + ": Docker invocation unavailable") from exc
        if result.returncode:
            # Only fixed stage names and the process status; never emit Docker stderr.
            raise CheckError(f"{operation}: Docker exit {result.returncode}")
        return result.stdout, result.stderr

    def text(self, *args, stage=None, script=None):
        return self.call(*args, stage=stage, script=script)[0].decode("utf-8", errors="strict").strip()

    def identity(self, name, service):
        template = ('{{.Id}} {{.State.Running}} {{index .Config.Labels "com.docker.compose.project"}} '
                    '{{index .Config.Labels "com.docker.compose.service"}} {{.State.StartedAt}}')
        fields = self.text("inspect", "--format", template, name).split()
        require(len(fields) == 5 and fields[1:4] == ["true", PROJECT, service],
                "unexpected LOCAL container identity")
        return fields[0], fields[4]

    def snapshot(self, cid, stage="active inode snapshot"):
        # Use the same byte-stream shell invocation as the rotation controller.
        # Avoid nested shell quoting in Windows native-process arguments.
        value = self.text(
            "exec", "-i", "--user", "0:0", cid, "sh", "-s", "--", LOCK, TELEMETRY, AUDIT,
            stage=stage, script=SNAPSHOT_SCRIPT,
        )
        fields = value.splitlines()
        require(len(fields) == 2 and len(set(fields)) == 2
                and all(re.fullmatch(r"[0-9]+:[0-9]+", item) for item in fields),
                stage + ": invalid inode metadata")
        return value

    def file(self, cid, path):
        # Fixed paths, no raw files copied to the host. Reject oversized or unstable observations.
        stage = "read telemetry" if path == TELEMETRY else "read restricted audit"
        raw, _ = self.call(
            "exec", "--user", "0:0", cid, "head", "-c", str(MAX_FILE + 1), path, stage=stage,
        )
        require(len(raw) <= MAX_FILE, "active log exceeds verifier bound")
        return raw.decode("utf-8", errors="strict")

    def logs(self, cid, since, stage):
        stdout, stderr = self.call("logs", "--since", since, "--tail", "1000", cid, stage=stage)
        raw = (stdout + b"\n" + stderr).decode("utf-8", errors="strict")
        require(len(raw.splitlines()) < 1000, "diagnostic log window exceeds verifier bound")
        return raw


def probe(path, method, marker):
    headers = {
        "User-Agent": UA + " " + marker + "agent", "Accept": "text/html",
        "Accept-Language": "en-US,en;q=0.9", "Accept-Encoding": "gzip, deflate, br",
        "Cookie": "asg_privacy=" + marker + "cookie",
    }
    body = None
    if method == "POST":
        headers["Origin"] = "https://" + marker + ".invalid"
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body = urllib.parse.urlencode({"email": marker + "@example.invalid", "password": marker + "password"})
    # Loopback lab uses a self-signed certificate; this is not a TLS trust test.
    conn = http.client.HTTPSConnection("127.0.0.1", 443, timeout=10, context=ssl._create_unverified_context())
    try:
        headers["Host"] = "localhost"
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        ids = [value for key, value in response.getheaders() if key.lower() == "x-request-id"]
        require(len(ids) == 1 and RID.fullmatch(ids[0]) is not None, "missing or duplicate response ID")
        require(not any(key.lower() in {"x-login-status", "x-login-accounting", "x-login-alert"}
                        for key, _ in response.getheaders()), "internal login header exposed")
        return response.status, ids[0]
    finally:
        conn.close()


def run():
    docker = Docker()
    gateway = docker.identity("openresty_gateway", "gateway")
    app = docker.identity("docapp_django", "app")
    require(docker.text("port", gateway[0], "443/tcp") == "127.0.0.1:443", "unexpected HTTPS port mapping")
    print("PASS LOCAL identity and HTTPS port mapping", flush=True)
    before = docker.snapshot(gateway[0], "initial active inode snapshot")
    print("PASS initial active inode snapshot", flush=True)
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=3)).isoformat()
    marker = "asgprivacy" + uuid.uuid4().hex
    expected = []
    for name, path, method, route, status, upstream in (
        ("clean", "/login/?probe=" + marker + "query", "GET", "login", 200, True),
        ("csrf_rejected", "/doLogin/", "POST", "dologin", 403, True),
        ("jwt_missing", "/api/" + marker + "path/?probe=" + marker + "query", "GET", "api", 403, False),
    ):
        actual, rid = probe(path, method, marker)
        require(actual == status, name + ": unexpected HTTP status " + str(actual))
        expected.append((name, rid, method, route, status, upstream))
        print(f"PASS {name}: HTTP={actual} request_id={rid}", flush=True)
    ids = {item[1] for item in expected}
    require(len(ids) == len(expected), "duplicate request IDs")
    for _ in range(12):
        telemetry = docker.file(gateway[0], TELEMETRY)
        rows = records(telemetry)
        if ids.issubset({row.get("request_id") for row in rows}):
            break
        time.sleep(1)
    else:
        raise CheckError("telemetry flush/correlation timeout")
    audit = docker.file(gateway[0], AUDIT)
    absent(telemetry, marker, "Security JSON v2")
    check_telemetry(rows, expected)
    absent(audit, marker, "Restricted Audit")
    require(not any(row.get("request_id") in ids for row in records(audit)), "unexpected attack audit event")
    csrf = check_app(docker.logs(app[0], since, "read Django diagnostics"), marker)
    native_count = gateway_context(docker.logs(gateway[0], since, "read Gateway diagnostics"), marker)
    require(docker.identity("openresty_gateway", "gateway") == gateway
            and docker.identity("docapp_django", "app") == app
            and docker.snapshot(gateway[0], "final active inode snapshot") == before,
            "container or log inode changed during observation")
    print("PASS telemetry schema, correlation and canary exclusion: 3/3")
    print("PASS restricted audit: no canary or false attack attribution")
    print(f"PASS Django/Gunicorn log privacy: CSRF records in window={csrf}")
    print("PASS Gateway explicit messages: no observed canary outside native context")
    print("PASS stable container and active inode snapshots")
    if native_count:
        print(f"REVIEW native Nginx request context: {native_count} matching lines; no raw data exported")
        return 2
    print("PASS no synthetic canary observed in native Gateway context for these probes")
    return 0


class VerifierTests(unittest.TestCase):
    def test_snapshot_uses_stdin_bytes(self):
        with patch("shutil.which", return_value="docker-test"), patch("subprocess.run") as execute:
            execute.return_value = subprocess.CompletedProcess([], 0, b"122:100\n122:101\n", b"")
            self.assertEqual(Docker().snapshot("test-container"), "122:100\n122:101")
            args, kwargs = execute.call_args
            self.assertEqual(args[0], ["docker-test", "--host", ENDPOINT, "exec", "-i", "--user", "0:0",
                                       "test-container", "sh", "-s", "--", LOCK, TELEMETRY, AUDIT])
            self.assertEqual(kwargs["input"], SNAPSHOT_SCRIPT.encode("utf-8"))
            self.assertNotIn(b"\r", kwargs["input"])

    def test_snapshot_failure_diagnostics(self):
        with patch("shutil.which", return_value="docker-test"), patch("subprocess.run") as execute:
            for code in (1, 21, 22, 23):
                with self.subTest(code=code):
                    execute.return_value = subprocess.CompletedProcess([], code, b"", b"private-canary")
                    with self.assertRaises(CheckError) as failure:
                        Docker().snapshot("test-container", "initial active inode snapshot")
                    self.assertEqual(str(failure.exception), f"initial active inode snapshot: Docker exit {code}")

    def test_snapshot_rejects_invalid_metadata(self):
        with patch("shutil.which", return_value="docker-test"), patch("subprocess.run") as execute:
            for raw in (b"bad\n", b"122:100\n122:100\n", b"122:100\n122:101\nextra\n"):
                with self.subTest(raw=raw):
                    execute.return_value = subprocess.CompletedProcess([], 0, raw, b"")
                    with self.assertRaises(CheckError):
                        Docker().snapshot("test-container")

    def test_duplicate_json(self):
        with self.assertRaises(CheckError):
            records('{"a":1,"a":2}')

    def test_casefold_canary(self):
        with self.assertRaises(CheckError):
            absent("ASGPRIVACY", "asgprivacy", "test")

    def test_native_context(self):
        raw = '[warn] fixed message, client: 127.0.0.1, server: localhost, request: "GET /asgprivacy HTTP/1.1"'
        self.assertEqual(gateway_context(raw, "asgprivacy"), 1)

    def test_explicit_leak(self):
        with self.assertRaises(CheckError):
            gateway_context('[warn] asgprivacy, client: 127.0.0.1, server: , request: "GET / HTTP/1.1"',
                            "asgprivacy")

    def test_unknown_context(self):
        with self.assertRaises(CheckError):
            gateway_context("unknown asgprivacy", "asgprivacy")

    def test_csrf_schema(self):
        row = {"timestamp": "2026-12-01T00:00:00+00:00", "level": "WARNING", "component": "django_security",
               "event": "csrf_rejected", "status": 403, "has_exception": False}
        self.assertEqual(check_app(json.dumps(row), "asgprivacy"), 1)
        row["message"] = "unexpected"
        with self.assertRaises(CheckError):
            check_app(json.dumps(row), "asgprivacy")

    def test_missing_csrf(self):
        with self.assertRaises(CheckError):
            check_app("", "asgprivacy")

    def test_telemetry_valid(self):
        row = {"schema_version": 3, "timestamp": "2026-12-01T00:00:00+07:00", "request_id": "a" * 32,
               "method": "GET", "route_class": "api", "status": 403, "action": "block",
               "reason": "jwt_missing", "risk_score": 50, "request_time_seconds": 0.001,
               "upstream_time_seconds": "", "ua_class": "browser",
               "risk_state": "final", "decision_source": "security_policy"}
        expected = [("jwt_missing", "a" * 32, "GET", "api", 403, False)]
        check_telemetry([row], expected)
        row["upstream_time_seconds"] = "0.002"
        with self.assertRaises(CheckError):
            check_telemetry([row], expected)

    def test_telemetry_duplicate(self):
        row = {"request_id": "a" * 32}
        with self.assertRaises(CheckError):
            check_telemetry([row, row], [("clean", "a" * 32, "GET", "login", 200, True)])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--local", action="store_true", help="explicitly run three synthetic LOCAL probes")
    args = parser.parse_args()
    if args.self_test == args.local:
        parser.error("select exactly one of --self-test and --local")
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(VerifierTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    try:
        return run()
    except CheckError as exc:
        print("FAIL: " + str(exc), file=sys.stderr)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, subprocess.SubprocessError,
            http.client.HTTPException):
        print("FAIL: observation unavailable or invalid; no raw diagnostics exported", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
