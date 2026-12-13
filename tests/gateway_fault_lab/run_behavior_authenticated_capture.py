#!/usr/bin/env python3
"""One ordinary synthetic Doctor session or read-only outcome capture in the Research lab.

Reuses the qualified application capture helpers. No external targets, password
search, retries, policy changes, or training admission. Keep failed-run evidence.
"""

import argparse
from dataclasses import asdict
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
import time
import unittest
from unittest import mock
import warnings

import run_behavior_application_capture as parent
import check_behavior_application_quality as quality

ROOT, HERE, EVIDENCE = parent.ROOT, parent.HERE, parent.EVIDENCE
OUTPUT = EVIDENCE.parent / "authentication"
PROJECT, NETWORK, GATEWAY = parent.PROJECT, parent.NETWORK, parent.GATEWAY
CONF, LUA, POLICY = parent.CONF, parent.LUA, parent.POLICY
require, digest, docker, inspect = parent.require, parent.digest, parent.docker, parent.inspect
environment, check_gateway = parent.environment, parent.check_gateway
COMPOSE_SHA = "3056a9917a5b4446f065c157950a71153d753ff812ef234cfadcf20c88aecfdf"
FIXTURE_SHA = "b794ca564a43861c157dcd62dac2efd4f25473c3902e87d688c63bf6f1cdbb0a"
PARENT_SHA = "cefcd54801befde446afd614c248a1f18e9cc516fafd7bc03d0766263bd20529"
CHECKER_SHA = "b20013bfde53e8e48ba3a4ebdd082664a000369b4cd296a6652a31aaa976755e"
LINEAGE = "asg-django-authenticated-synthetic-v2"
UA = "ASG-Research-Session/1.0"
CASES = (
    ("login", "/login/", "GET"),
    ("authenticate", "/doLogin/", "POST"),
    ("profile", "/profile/", "GET"),
    ("logout", "/logout/", "POST"),
    ("post_logout", "/profile/", "GET"),
)
COUNT = len(CASES)
OUTCOME_CASES = (
    ("home", "/", "GET"),
    ("missing_media", "/media/media/profile_pic/asg-synthetic.png", "GET"),
    ("login_page", "/login/", "GET"),
)
OUTCOME_STATUSES = (200, 404, 200)
# Fixed, predeclared reading/interaction time for a single synthetic user.
# Independent of response status, rate thresholds and policy configuration.
THINK_SECONDS = 5
MARGIN = 250
integer, opaque = quality.integer, quality.token


def write_json(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, indent=2, allow_nan=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())


def snapshot(fixture, extra_id=None):
    network = inspect("network", "inspect", NETWORK)
    require(network["Internal"] is True and network["Driver"] == "bridge"
            and network["Labels"].get("com.docker.compose.project") == PROJECT, "network_identity")
    ids = docker("ps", "-aq", "--no-trunc", "--filter",
                 "label=com.docker.compose.project=" + PROJECT).decode().split()
    require(len(ids) == 4, "research_service_count")
    rows = json.loads(docker("inspect", *ids))
    services = {r["Config"]["Labels"]["com.docker.compose.service"]: r for r in rows}
    require(set(services) == {"app", "db", "redis", "gateway"}, "research_services")
    expected_members = set(ids) | ({extra_id} if extra_id else set())
    require(set(network["Containers"]) == expected_members, "unexpected_network_members")
    for name in ("app", "db", "redis"):
        fixture.validate_container(name, services[name], network["Id"])
        if name in fixture.MOUNTS:
            volume_name = PROJECT + "_" + fixture.MOUNTS[name][0]
            volume = inspect("volume", "inspect", volume_name)
            require(volume["Driver"] == "local" and not volume.get("Options")
                    and volume["Labels"].get("com.docker.compose.project") == PROJECT,
                    "volume_identity")
            attached = docker("ps", "-aq", "--no-trunc", "--filter",
                              "volume=" + volume_name).decode().split()
            require(attached == [services[name]["Id"]], "volume_attachment")
    for service, alias in (("app", "docapp_django"), ("db", "db"), ("redis", "redis")):
        aliases = services[service]["NetworkSettings"]["Networks"][NETWORK].get("Aliases") or []
        require(alias in aliases, "research_service_alias")
    gateway = services["gateway"]
    check_gateway(gateway, network["Id"])
    require(gateway["Name"] == "/" + PROJECT + "-gateway-1"
            and gateway["State"]["Health"]["Status"] == "healthy", "qualified_gateway_identity")
    app_env, gw_env = environment(services["app"]), environment(gateway)
    expected = {"DB_NAME": "asg_research", "DB_USER": "asg_research", "DB_HOST": "db",
                "DB_PORT": "3306", "REDIS_URL": "redis://redis:6379/1", "APP_ENV": "local",
                "DJANGO_SETTINGS_MODULE": "docappsystem.settings_local", "USE_S3": "False",
                "USE_DOTENV": "False", "DEBUG": "False", "LOGIN_ACCOUNTING_ENABLED": "true",
                "LOGIN_ACCOUNTING_REDIS_URL": "redis://redis:6379/0",
                "TELEGRAM_BOT_TOKEN": "", "TELEGRAM_CHAT_ID": ""}
    require(all(app_env.get(k) == v for k, v in expected.items()), "application_environment")
    require(all(gw_env.get(k) == v for k, v in POLICY.items()), "gateway_policy")
    require(bool(gw_env.get("JWT_SECRET_KEY")) and gw_env["JWT_SECRET_KEY"] == app_env.get("JWT_SECRET_KEY"),
            "jwt_scope")
    db_env = environment(services["db"])
    require(db_env.get("MYSQL_DATABASE") == "asg_research" and db_env.get("MYSQL_USER") == "asg_research"
            and bool(app_env.get("DB_PASSWORD")) and db_env.get("MYSQL_PASSWORD") == app_env["DB_PASSWORD"],
            "database_scope")
    identity = {name: (row["Id"], row["State"]["StartedAt"],
                       row["NetworkSettings"]["Networks"][NETWORK]["IPAddress"])
                for name, row in services.items()}
    return network["Id"], identity, services


def check_sources():
    import prepare_research_fixture as fixture
    import run_behavior_benign_research as benign
    import run_behavior_pilot_capture as pilot

    for name, expected in {**parent.PINS, "run_behavior_application_capture.py": PARENT_SHA,
                           "check_behavior_application_quality.py": CHECKER_SHA}.items():
        require(digest((HERE / name).read_bytes()) == expected, "helper_identity")
    require(digest((ROOT / "docker-compose.research.yml").read_bytes()) == COMPOSE_SHA,
            "auth_compose_identity")
    require(digest((OUTPUT / "research-compose-v1.yml").read_bytes()) == fixture.COMPOSE_SHA,
            "historical_compose_identity")
    inventory = benign.source_inventory(EVIDENCE, pilot)
    inventory.update(auth_runner_sha256=digest(Path(__file__).read_bytes()),
                     application_runner_sha256=PARENT_SHA, quality_checker_sha256=CHECKER_SHA,
                     auth_compose_sha256=COMPOSE_SHA)
    return inventory


def check_receipt(fixture, services, network_id):
    before = quality.decode(quality.read(OUTPUT / "auth-transition-before.json"))
    raw = quality.read(OUTPUT / "auth-fixture-v2.json")
    row = quality.decode(raw)
    require(before["network_id"] == network_id and before["compose_sha256"] == fixture.COMPOSE_SHA,
            "network_provenance")
    require(row["source_head"] == fixture.HEAD and row["compose_sha256"] == COMPOSE_SHA
            and row["original_fixture_verified"] is True and row["original_fixture_sha256"] == fixture.FIXTURE_SHA
            and row["auth_fixture_sha256"] == FIXTURE_SHA and row["auth_account_verified"] is True
            and row["last_login_present"] is True and row["dataset_eligible"] is False,
            "auth_receipt")
    require(row["counts"] == dict(fixture.COUNTS, CustomUser=13, DoctorReg=13), "auth_counts")
    require(row["container_ids"] == {name: value["Id"] for name, value in services.items()},
            "auth_runtime_identity")
    for name in ("db", "redis", "gateway"):
        value = services[name]
        require([value["Id"], value["State"]["StartedAt"],
                 value["NetworkSettings"]["Networks"][NETWORK]["IPAddress"]]
                == before["container_identity"][name], "preserved_service_identity")
    return digest(raw)


def check_fixture_state(fixture, services):
    modules = {}
    for name, expected in fixture.BLOBS.items():
        raw = fixture.call("git", "show", f"{fixture.HEAD}:tests/benchmark/harness/{name}.py")
        blob = hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()
        require(blob == expected, "fixture_source_identity")
        modules[name] = raw.decode("utf-8")
    modules["fixture_seeder"] = fixture.adapt_seeder(modules["fixture_seeder"])
    payload = f"""
import django
import json
import sys
import types
from copy import deepcopy

django.setup()
from django.apps import apps
from django.conf import settings
from django.db import connection, transaction

for name, source in {modules!r}.items():
    module = types.ModuleType(name)
    sys.modules[name] = module
    exec(compile(source, name + '.py', 'exec'), module.__dict__)
contract = sys.modules['fixture_contract']
seeder = sys.modules['fixture_seeder']
require = sys.modules['safety_guards'].require
require(settings.LOGIN_ACCOUNTING_ENABLED, 'accounting_disabled')
seeder.database_identity(connection, {services['db']['Config']['Hostname']!r})
seeder.COUNTS = dict(contract.COUNTS, CustomUser=13, DoctorReg=13)
models = {{name: apps.get_model('dasapp', name) for name in seeder.COUNTS}}
with transaction.atomic():
    current = seeder.project_fixture(models)
original = deepcopy(current)
for name in ('CustomUser', 'DoctorReg'):
    original[name] = [row for row in current[name] if row['username'] != 'asg_auth_doctor_01']
require(contract.validate_fixture(original)['sha256'] == {fixture.FIXTURE_SHA!r}, 'original_fixture')
current['fixture_id'] = 'asg-synthetic-auth-v2'
require(contract.fixture_digest(current) == {FIXTURE_SHA!r}, 'auth_fixture_digest')
print(json.dumps({{'verified': True}}))
"""
    result = json.loads(docker("exec", "-i", services["app"]["Id"], "python", "-B", "-",
                               stdin=payload.encode(), timeout=120))
    require(result == {"verified": True}, "fixture_readback")


CLIENT = r"""
import http.cookiejar
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

class CSRFParser(HTMLParser):
    token = None
    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == 'input' and values.get('name') == 'csrfmiddlewaretoken':
            self.token = values.get('value')

cookies = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
    urllib.request.HTTPCookieProcessor(cookies), NoRedirect())
rows = []
error = None


def request(path, data=None):
    headers = {'Host': 'localhost', 'User-Agent': UA}
    if data is not None:
        headers.update(Origin='https://localhost', Referer='https://localhost' + path)
        data = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request('https://' + CAPTURE + path, data=data, headers=headers)
    first = time.time_ns() // 1000000
    try:
        response = opener.open(req, timeout=5)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        raw = response.read(1048577)
        last = time.time_ns() // 1000000
        index = len(rows)
        status = response.status
        location = urllib.parse.urlsplit(response.headers.get('Location', '')).path
        body = raw.decode('utf-8', errors='replace') if len(raw) <= 1048576 else ''
        parser = CSRFParser()
        parser.feed(body)
        valid = [status == 200 and bool(parser.token),
                 status == 302 and location == '/doctor/home/'
                 and response.headers.get('X-Login-Status') is None
                 and response.headers.get('X-Login-Accounting') is None,
                 status == 200 and 'asg_auth_doctor_01' in body and bool(parser.token),
                 status == 302 and location == '/login/',
                 status == 302 and location == '/login/'][index]
        rows.append(dict(fixture_id=CASES[index][0], first_ms=first, last_ms=last,
                         response_status=status, valid=bool(valid)))
        return parser.token, bool(valid)

try:
    token, ok = request('/login/')
    if ok:
        time.sleep(THINK_SECONDS)
        _, ok = request('/doLogin/', {'email': 'asg-auth-doctor-01@example.invalid',
                                      'password': PASSWORD, 'csrfmiddlewaretoken': token})
    PASSWORD = None
    if ok:
        time.sleep(THINK_SECONDS)
        token, ok = request('/profile/')
    if ok:
        time.sleep(THINK_SECONDS)
        _, ok = request('/logout/', {'csrfmiddlewaretoken': token})
    if ok:
        time.sleep(THINK_SECONDS)
        request('/profile/')
except Exception as exc:
    # Report only the exception category, never an exception message or credentials.
    error = type(exc).__name__
finally:
    PASSWORD = None
    print(json.dumps({'rows': rows, 'error': error}, allow_nan=False))
"""


def client(app, name, password):
    require(re.fullmatch(r"asg-capture-[0-9a-f]{24}", name) is not None, "capture_name")
    prefix = (f"CAPTURE={name!r}\nUA={UA!r}\nCASES={CASES!r}\n"
              f"THINK_SECONDS={THINK_SECONDS!r}\nPASSWORD={password!r}\n")
    raw = docker("exec", "-i", app, "python", "-B", "-",
                 stdin=(prefix + CLIENT).encode(), timeout=60)
    return quality.decode(raw)


OUTCOME_CLIENT = r"""
import json
import ssl
import time
import urllib.error
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
    NoRedirect(),
)
rows = []
error = None
try:
    for index, (fixture_id, path, method) in enumerate(CASES):
        assert method == 'GET'
        request = urllib.request.Request('https://' + CAPTURE + path,
            headers={'Host': 'localhost', 'User-Agent': UA}, method='GET')
        first = time.time_ns() // 1000000
        try:
            response = opener.open(request, timeout=5)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            raw = response.read(1048577)
            last = time.time_ns() // 1000000
            valid = len(raw) <= 1048576 and response.status == STATUSES[index]
            rows.append(dict(fixture_id=fixture_id, first_ms=first, last_ms=last,
                             response_status=response.status, valid=bool(valid)))
        if not valid:
            break
        if index + 1 < len(CASES):
            time.sleep(THINK_SECONDS)
except Exception as exc:
    error = type(exc).__name__
finally:
    print(json.dumps({'rows': rows, 'error': error}, allow_nan=False))
"""


def outcome_client(app, name):
    require(re.fullmatch(r"asg-capture-[0-9a-f]{24}", name) is not None, "capture_name")
    prefix = (f"CAPTURE={name!r}\nUA={UA!r}\nCASES={OUTCOME_CASES!r}\n"
              f"THINK_SECONDS={THINK_SECONDS!r}\nSTATUSES={OUTCOME_STATUSES!r}\n")
    raw = docker("exec", "-i", app, "python", "-B", "-",
                 stdin=(prefix + OUTCOME_CLIENT).encode(), timeout=60)
    return quality.decode(raw)


def outcome_failure(rows, error):
    for row in rows:
        if not row["valid"]:
            return f"{row['fixture_id']}_http_{row['response_status']}_unqualified"
    if error is not None:
        return "client_exception"
    if len(rows) != len(OUTCOME_CASES):
        return "outcome_incomplete"
    if tuple(row["response_status"] for row in rows) != OUTCOME_STATUSES:
        return "outcome_status_mismatch"
    return None


def session_failure(rows, error):
    """Preserve real responses; never retry or treat a refused logout as success."""
    for row in rows[:4]:
        if not row["valid"]:
            return f"{row['fixture_id']}_http_{row['response_status']}_unqualified"
    if error is not None:
        return "client_exception"
    if len(rows) != COUNT:
        return "session_incomplete"
    if not rows[-1]["valid"] and rows[-1]["response_status"] != 429:
        return "post_logout_unqualified"
    return None


def check_schedule(planned, stable_start, end, cutoff, stable_end, cases=CASES):
    require(len(planned) == len(cases) and stable_start <= end - 60000 < end < cutoff < stable_end,
            "scenario_interval")
    previous = end - 60000
    for row, case in zip(planned, cases):
        require(row["fixture_id"] == case[0] and previous <= row["first_ms"] <= row["last_ms"] < end,
                "scenario_schedule")
        require(integer(row["response_status"], 200, 599), "status_value")
        previous = row["last_ms"]


def validate_events(events, group, planned, start, end, cases=CASES, auth=True):
    """One sequential client, one worker; correlate every observed pair to a client interval."""
    require(type(events) is list and len(events) == 2 * len(cases), "event_count")
    require(len(planned) == len(cases), "client_count")
    common = {"kind", "sequence", "at_ms", "group"}
    for index, expected in enumerate(planned):
        a, c = events[2 * index:2 * index + 2]
        require(type(a) is dict and type(c) is dict, "event_type")
        require(set(a) == common | {"uri_token", "ua_token"}, "arrival_schema")
        require(set(c) == common | {"arrival_sequence", "status", "request_bytes", "login_outcome"},
                "completion_schema")
        require(a["kind"] == "arrival" and c["kind"] == "completion", "event_kind")
        require(integer(a["sequence"], 2 * index + 1, 2 * index + 1), "arrival_sequence")
        require(integer(c["sequence"], 2 * index + 2, 2 * index + 2), "completion_sequence")
        require(integer(c["arrival_sequence"], a["sequence"], a["sequence"]), "correlation")
        require(a["group"] == c["group"] == group and opaque(group), "group_mapping")
        require(opaque(a["uri_token"]) and opaque(a["ua_token"]), "token_schema")
        require(a["uri_token"] == expected["uri_token"] and a["ua_token"] == expected["ua_token"],
                "token_mapping")
        require(integer(a["at_ms"], start, end - 1) and integer(c["at_ms"], a["at_ms"], end - 1),
                "event_time")
        require(expected["first_ms"] - MARGIN <= a["at_ms"] <= c["at_ms"]
                <= expected["last_ms"] + MARGIN, "client_event_time")
        require(integer(c["status"], expected["response_status"], expected["response_status"])
                and integer(c["request_bytes"], 1)
                and c["login_outcome"] == ("sync_v3_success" if auth and index == 1 else "not_applicable"),
                "completion_value")
        if index:
            require(events[2 * index - 1]["at_ms"] <= a["at_ms"], "event_order")
    return events


def collect(args, inventory, password):
    auth = args.approve_authenticated_capture
    cases = CASES if auth else OUTCOME_CASES
    count = len(cases)
    scenario = "ben-auth-doctor-session-v2" if auth else "ben-public-missing-media-v1"
    scope = "authenticated_session_recorded_outcomes" if auth else "public_missing_media_outcomes"
    # Same synthetic Django fixture family; not an independent split group.
    lineage = LINEAGE
    import prepare_research_fixture as fixture
    import run_behavior_benign_research as benign
    import run_behavior_gateway_isolation as rt
    import run_behavior_pilot_capture as pilot
    from run_behavior_capture_smoke import verify_sources
    from run_behavior_window_lab import wait_until
    from ml.behavioral.capture_boundary import CaptureBoundary, WorkerCheckpoint, epoch_ms, scoped_token
    from ml.behavioral.collector_reference import Collector, Limits
    from ml.behavioral.feature_reference import Coverage, features_at
    from ml.behavioral.label_reference import LabelEvidence, window_label

    verify_sources()
    require(not any(k.startswith(("COMPOSE_", "P2_RESEARCH_")) or k in {"DOCKER_HOST", "DOCKER_CONTEXT"}
                    for k in os.environ), "environment_override")
    require(fixture.call("docker", "context", "show").decode().strip() == "desktop-linux", "docker_context")
    context = json.loads(fixture.call("docker", "context", "inspect", "desktop-linux"))[0]
    require(context["Endpoints"]["docker"]["Host"] == "npipe:////./pipe/dockerDesktopLinuxEngine",
            "docker_endpoint")
    require(not (EVIDENCE / ".research-fixture.lock").exists(), "fixture_lock")
    require(not (EVIDENCE / ".application-capture.lock").exists(), "capture_lock")
    free = fixture.call("powershell.exe", "-NoProfile", "-Command",
                        "[math]::Floor((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024)")
    require(free.decode().strip().isdigit() and int(free) >= 1536, "host_memory_reserve")
    network_id, identity, services = snapshot(fixture)
    receipt_sha = check_receipt(fixture, services, network_id)
    check_fixture_state(fixture, services)
    base = (ROOT / "nginx/nginx.conf").read_bytes().replace(b"\r\n", b"\n")
    require(rt.git_blob(base) == rt.CONF_BLOB, "base_config")
    qualified = docker("exec", services["gateway"]["Id"], "cat", CONF)
    require(qualified == base.replace(b"worker_processes auto;", b"worker_processes 1;", 1),
            "qualified_config")
    require(docker("image", "inspect", GATEWAY, "--format", "{{.Id}}").decode().strip() == GATEWAY,
            "capture_image")
    key, generation, start = secrets.token_bytes(32), secrets.token_hex(16), epoch_ms()
    group = scoped_token(key, generation, "group", identity["app"][2].encode("ascii"))
    run_id = ("authenticated-" if auth else "outcome-") + secrets.token_hex(12)
    name = "asg-capture-" + run_id.split("-", 1)[1]
    marker = EVIDENCE / ".application-capture.lock"
    with marker.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(run_id + "\n")
    capture_id = None
    journal = OUTPUT / (run_id + "-attempt.json")
    write_json(journal, {"run_id": run_id, "started_at_utc": args.approved_at.isoformat(),
                         "scenario_id": scenario,
                         "planned_think_seconds": THINK_SECONDS,
                         "runner_sha256": inventory["auth_runner_sha256"],
                         "dataset_eligible": False, "retention_delete_by_utc": args.delete_by_utc})
    # Temporary secrets exist only within the temporary directory and disposable container.
    # On any failure keep the marker; do not retry or publish an accepted run.
    with tempfile.TemporaryDirectory(prefix="asg-app-capture-") as temporary:
        folder = Path(temporary)
        try:
            require(snapshot(fixture)[:2] == (network_id, identity), "runtime_changed_before_capture")
            conf = benign.lab_config(base.decode(), key, generation, group, start, rt).encode()
            config_sha = digest(conf)
            config = folder / "nginx.conf"
            config.write_bytes(conf)
            env = folder / "capture.env"
            values = {**POLICY, "JWT_SECRET_KEY": environment(services["gateway"])["JWT_SECRET_KEY"]}
            require(all("\n" not in v and "\r" not in v for v in values.values()), "environment_value")
            env.write_text("".join(f"{k}={v}\n" for k, v in values.items()), encoding="utf-8", newline="\n")
            capture_id = docker("create", "--pull", "never", "--name", name, "--network", NETWORK,
                                "--label", "asg.capture.run=" + run_id, "--no-healthcheck",
                                "--env-file", env.name, "--entrypoint", "openresty", GATEWAY,
                                "-c", CONF, "-g", "daemon off;", cwd=folder).decode().strip()
            require(re.fullmatch(r"[0-9a-f]{64}", capture_id), "capture_container_id")
            env.unlink()
            docker("cp", config.name, capture_id + ":" + CONF, cwd=folder)
            config.unlink()
            for module in ("behavior_observer.lua", "behavior_capture.lua", "behavior_token.lua"):
                source = ROOT / "nginx/lua" / module
                docker("cp", source.name, capture_id + ":" + LUA + module, cwd=source.parent)
            docker("start", capture_id)
            # Readiness endpoint is excluded from the behavioral observation contract.
            deadline = time.monotonic() + 20
            while True:
                try:
                    raw = docker("exec", capture_id, "cat", rt.READY, timeout=5).decode().strip()
                    if raw.isdigit() and int(raw) > 0:
                        pid = int(raw)
                        break
                except ValueError:
                    pass
                require(time.monotonic() < deadline, "capture_worker_readiness")
                time.sleep(0.2)
            check_gateway(inspect("inspect", capture_id), network_id)
            require(snapshot(fixture, capture_id)[:2] == (network_id, identity), "runtime_changed_after_start")
            health = json.loads(docker("exec", capture_id, "curl", "-kfsS", "--max-time", "5",
                                       "-H", "Host: localhost", "https://127.0.0.1/health/"))
            require(health.get("status") == "healthy" and health.get("checks") == {"db": "ok", "cache": "ok"},
                    "capture_upstream_health")
            worker = digest(f"{generation}:{pid}".encode())[:32]
            stable_start, stable_mono = epoch_ms(), time.monotonic()
            end = ((stable_start + 65000 + 59999) // 60000) * 60000
            require(end + 2000 < start + 300000, "capture_duration")
            # A single ordinary session; no status-driven delay, retry or policy tuning.
            wait_until(end - 50000)
            result = (client(identity["app"][0], name, password) if auth
                      else outcome_client(identity["app"][0], name))
            password = None
            require(type(result) is dict and set(result) == {"rows", "error"}, "client_result")
            rows, error = result["rows"], result["error"]
            require(type(rows) is list and len(rows) <= count, "client_rows")
            require(error is None or (type(error) is str and
                    re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,79}", error)), "client_error_schema")
            planned = []
            for row, case in zip(rows, cases):
                require(set(row) == {"fixture_id", "first_ms", "last_ms", "response_status", "valid"}
                        and row["fixture_id"] == case[0] and integer(row["response_status"], 200, 599)
                        and integer(row["first_ms"]) and integer(row["last_ms"])
                        and type(row["valid"]) is bool, "client_result_schema")
                planned.append({**row, "uri_token": scoped_token(key, generation, "path", case[1].encode()),
                                "ua_token": scoped_token(key, generation, "ua", UA.encode())})
            write_json(OUTPUT / (run_id + "-responses.json"), rows)
            failure = session_failure(rows, error) if auth else outcome_failure(rows, error)
            if failure is not None:
                write_json(OUTPUT / (run_id + "-failure.json"), {
                    "run_id": run_id, "reason": failure, "client_error": error,
                    "completed_requests": len(rows),
                    "logout_http_verified": (any(row["fixture_id"] == "logout" and row["valid"]
                                                 for row in rows) if auth else None),
                    "dataset_eligible": False,
                })
                raise ValueError(failure)
            require(docker("exec", capture_id, "cat", rt.READY).decode().strip() == str(pid), "worker_changed")
            docker("exec", capture_id, "kill", "-0", str(pid))
            wait_until(end)
            trigger = epoch_ms()
            docker("exec", capture_id, "touch", benign.TRIGGER, timeout=5)
            raw = docker("exec", capture_id, "sh", "-c",
                         'set -eu; n=0; while [ ! -f /tmp/asg-benign-live.json ]; do '
                         'n=$((n+1)); [ "$n" -lt 30 ]; sleep 0.05; done; '
                         '[ "$(wc -c </tmp/asg-benign-live.json)" -le 65536 ]; '
                         'cat /tmp/asg-benign-live.json', timeout=5)
            received = epoch_ms()
            live = benign.decode(raw)
            benign.verify_live(live, generation, pid, end, received)
            events = validate_events(live["events"], group, planned, end - 60000, end, cases, auth)
            ticks = []
            limits = Limits(max_groups=1, max_events=64, max_events_per_group=64, max_capture_ms=300000)
            boundary = CaptureBoundary(Collector(generation, [group], start, limits), [worker],
                                       clock=lambda: pilot.clock_record(epoch_ms, ticks))
            records = []
            for event in events:
                require(boundary.ingest(generation, worker, [event]), "boundary_ingest")
                records.append(pilot.event_row(generation, worker, event, ticks[-1]))
            require(boundary.snapshot(group).coverage == Coverage(), "premature_coverage")
            cert = WorkerCheckpoint(worker, generation, len(events), end, end, True)
            require(boundary.certify([cert]), "certificate_rejected")
            cert_at = ticks[-1]
            wait_until(epoch_ms() + 5)
            snap = boundary.snapshot(group)
            require(end <= trigger <= received <= cert_at < snap.cutoff_ms <= end + 2000, "cutoff_deadline")
            require(snap.coverage == Coverage(True, True, True), "coverage")
            require(set(snap.event_ids) == {r["event_id"] for r in records}, "snapshot_inventory")
            require(docker("exec", capture_id, "cat", rt.READY).decode().strip() == str(pid), "worker_changed")
            docker("exec", capture_id, "kill", "-0", str(pid))
            wait_until(max(epoch_ms(), snap.cutoff_ms + 1))
            stable_end = epoch_ms()
            require(abs(stable_end - stable_start - (time.monotonic() - stable_mono) * 1000) <= 250,
                    "stable_clock_drift")
            check_schedule(planned, stable_start, end, snap.cutoff_ms, stable_end, cases)
            docker("kill", "--signal=QUIT", capture_id)
            require(docker("wait", capture_id, timeout=30).decode().strip() == "0", "gateway_exit")
            target = folder / "export.json"
            docker("cp", capture_id + ":" + rt.EXPORT, target.name, cwd=folder)
            require(target.stat().st_size <= 65536, "final_bound")
            final = benign.decode(target.read_bytes())
            benign.verify_final(final, live, snap.cutoff_ms, epoch_ms())
            drained = WorkerCheckpoint(worker, generation, len(events), end, end, True, True)
            require(boundary.certify([drained]), "drain_certificate")
            drained_at = ticks[-1]
            require(boundary.close() and boundary.eligible, "final_close")
            execution = {"scenario_id": scenario, "scenario_family": "normal",
                         "source_lineage_id": lineage, "stable_start_ms": stable_start,
                         "stable_end_ms": stable_end, "planned_window_end_ms": end,
                         "planned_fixture_ids": [case[0] for case in cases], "confirmed_requests": count,
                         "client_intervals": planned, "group": group, "group_mapping_verified": True,
                         "fixture_class": 0, "training_window_label": None,
                         "qualification_scope": scope,
                         "planned_think_seconds": THINK_SECONDS,
                         "response_journal_sha256": digest(
                             (OUTPUT / (run_id + "-responses.json")).read_bytes()),
                         "post_logout_http_verified": rows[-1]["valid"] if auth else None}
            if not auth:
                execution["expected_statuses"] = list(OUTCOME_STATUSES)
            evidence = LabelEvidence(run_id, group, lineage, "normal", stable_start, stable_end,
                                     digest(pilot.json_bytes(execution)), True, True)
            origins = [event["at_ms"] for event in events if event["kind"] == "arrival"]
            label = window_label(run_id, group, snap.cutoff_ms, [evidence], origins, len(snap.completions))
            require(label.confirmed_label == 0, "label_reference")
            features = features_at(snap.cutoff_ms, snap.arrivals, snap.completions, snap.coverage)
            require(features["requests_per_60s"] == count and features["login_failure_count"] == 0,
                    "feature_counts")
            if not auth:
                require(features["http_4xx_ratio"] == 1 / count and features["http_5xx_ratio"] == 0,
                        "outcome_feature_ratio")
            quality.verify_vector(features, quality.calculate(events[::2], events[1::2], snap.cutoff_ms))
            capture = {"generation": generation, "worker": worker, "start_ms": start, "window_end_ms": end,
                       "checkpoint_trigger_ms": trigger, "export_received_ms": received,
                       "exported_at_ms": live["exported_at_ms"], "cutoff_ms": snap.cutoff_ms,
                       "certificate_available_at_ms": cert_at, "certificate": asdict(cert),
                       "coverage": asdict(snap.coverage), "snapshot_event_ids": list(snap.event_ids),
                       "final_certificate": asdict(drained), "final_certificate_available_at_ms": drained_at,
                       "closed_at_ms": ticks[-1], "final_worker_closed_at_ms": final["closed_at_ms"],
                       "event_stream_sha256": digest(pilot.json_bytes(events)),
                       "final_stream_sha256": digest(pilot.json_bytes(final["events"])),
                       "final_reconciled": True, "feature_vector": features,
                       "label_reference_candidate": asdict(label), "dataset_eligible": False}
        finally:
            if capture_id and re.fullmatch(r"[0-9a-f]{64}", capture_id):
                row = inspect("inspect", capture_id)
                require(row["Config"]["Labels"].get("asg.capture.run") == run_id
                        and row["Name"] == "/" + name, "cleanup_identity")
                docker("rm", "-f", capture_id)
    require(snapshot(fixture)[:2] == (network_id, identity), "runtime_changed_after_capture")
    check_fixture_state(fixture, services)
    require(snapshot(fixture)[:2] == (network_id, identity), "runtime_changed_after_readback")
    require(not docker("ps", "-aq", "--filter", "label=asg.capture.run=" + run_id).strip(), "cleanup_unverified")
    require(check_receipt(fixture, services, network_id) == receipt_sha
            and check_sources() == inventory, "source_drift")
    pilot.deletion_date(args.delete_by_utc, pilot.utc_now())
    manifest = {"schema_version": ("authenticated-research-development-v1" if auth
                                   else "legitimate-outcome-research-development-v1"),
                "run_id": run_id, "scenario_id": execution["scenario_id"], "source_lineage_id": lineage,
                "purpose": "development_only", "backend": "django_synthetic_fixture",
                "feature_contract": "behavioral-v1", "baseline_head": fixture.HEAD,
                "fixture_sha256": FIXTURE_SHA, "fixture_receipt_sha256": receipt_sha,
                "gateway_image_id": GATEWAY, "app_image_id": fixture.IMAGES["app"],
                "redis_image_id": fixture.IMAGES["redis"], "mysql_image_id": fixture.IMAGES["db"],
                "config_sha256": config_sha, "provenance": inventory, "cleanup_verified": True,
                "runtime_identity_unchanged": True, "fixture_revalidated": True,
                "fresh_redis_epoch": False, "confirmed_training_label": None, "dataset_eligible": False,
                "authorization": {"approved": True, "approved_at_utc": args.approved_at.isoformat()},
                "retention": {"owner": "Project Owner", "access": "owner_and_authorized_reviewers",
                              "delete_by_utc": args.delete_by_utc, "enforcement": "owner_managed"}}
    target = pilot.publish(OUTPUT, manifest, records, execution, capture)
    marker.unlink()
    print(json.dumps({"run_id": run_id, "artifact_directory": str(target), "requests": count,
                      "events": len(records), "coverage": capture["coverage"], "feature_vector": features,
                      "response_statuses": [row["response_status"] for row in rows],
                      "trusted_login_outcome": "sync_v3_success" if auth else "not_applicable",
                      "cutoff_offset_ms": snap.cutoff_ms - end, "final_reconciled": True,
                      "cleanup_verified": True, "fixture_revalidated": True, "runtime_identity_unchanged": True,
                      "label_reference_candidate": 0,
                      "post_logout_http_verified": rows[-1]["valid"] if auth else None,
                      "confirmed_training_label": None,
                      "dataset_eligible": False}, indent=2))


class ValidationTests(unittest.TestCase):
    def example(self):
        group = "a" * 32
        rows, events = [], []
        for i, case in enumerate(CASES):
            at = 70000 + i * 100
            status = (200, 302, 200, 302, 429)[i]
            uri = digest(case[1].encode())[:32]
            rows.append(dict(fixture_id=case[0], first_ms=at, last_ms=at + 20,
                             response_status=status, uri_token=uri, ua_token="b" * 32))
            events.extend([dict(kind="arrival", sequence=2*i+1, at_ms=at, group=group,
                                uri_token=uri, ua_token="b" * 32),
                           dict(kind="completion", sequence=2*i+2, at_ms=at+10, group=group,
                                arrival_sequence=2*i+1, status=status, request_bytes=128,
                                login_outcome="sync_v3_success" if i == 1 else "not_applicable")])
        return group, rows, events

    def test_auth_outcome(self):
        group, rows, events = self.example()
        self.assertEqual(validate_events(events, group, rows, 60000, 120000), events)
        for bad in ("unknown", "not_applicable", "sync_v3_failure"):
            events[3]["login_outcome"] = bad
            with self.assertRaises(ValueError):
                validate_events(events, group, rows, 60000, 120000)

    def test_status_preservation(self):
        group, rows, events = self.example()
        validate_events(events, group, rows, 60000, 120000)
        features = quality.calculate(events[::2], events[1::2], 120500)
        self.assertEqual(features["http_4xx_ratio"], 0.2)
        self.assertEqual(features["login_failure_count"], 0)
        events[-1]["status"] = 302
        with self.assertRaises(ValueError):
            validate_events(events, group, rows, 60000, 120000)

    def test_scope_and_schedule(self):
        self.assertEqual(sum(case[2] == "POST" for case in CASES), 2)
        _, rows, _ = self.example()
        check_schedule(rows, 50000, 120000, 120500, 120501)
        rows[0]["first_ms"] = 10
        with self.assertRaises(ValueError):
            check_schedule(rows, 50000, 120000, 120500, 120501)
        compile(CLIENT, "<client>", "exec")

    def test_client_stop_and_preserve(self):
        import contextlib
        import io
        import urllib.request

        class Response:
            def __init__(self, status, location="", body=b""):
                self.status = status
                self.headers = {"Location": location}
                self.body = body

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, size):
                return self.body[:size]

        form = b'<input name="csrfmiddlewaretoken" value="dummy-test-token">'
        opener = mock.Mock()
        opener.open.side_effect = [
            Response(200, body=form), Response(302, "/doctor/home/"),
            Response(200, body=form + b"asg_auth_doctor_01"), Response(429),
        ]
        output = io.StringIO()
        namespace = {"CAPTURE": "example.invalid", "UA": UA, "CASES": CASES,
                     "PASSWORD": "synthetic-test-only", "THINK_SECONDS": THINK_SECONDS}
        with mock.patch.object(urllib.request, "build_opener", return_value=opener), \
                mock.patch.object(time, "sleep") as sleep, contextlib.redirect_stdout(output):
            exec(compile(CLIENT, "<client>", "exec"), namespace)
        result = json.loads(output.getvalue())
        self.assertEqual(opener.open.call_count, 4)
        self.assertEqual(sleep.call_args_list, [mock.call(THINK_SECONDS)] * 3)
        self.assertIsNone(result["error"])
        self.assertEqual(session_failure(result["rows"], result["error"]),
                         "logout_http_429_unqualified")
        self.assertNotIn("synthetic-test-only", output.getvalue())
        self.assertNotIn("dummy-test-token", output.getvalue())

    def test_client_exception_and_success_rules(self):
        _, rows, _ = self.example()
        for row in rows:
            row["valid"] = row["response_status"] != 429
        self.assertIsNone(session_failure(rows, None))
        self.assertEqual(session_failure(rows[:3], "TimeoutError"), "client_exception")
        self.assertEqual(session_failure(rows[:3], None), "session_incomplete")
        rows[-1]["response_status"] = 500
        self.assertEqual(session_failure(rows, None), "post_logout_unqualified")


    def test_legitimate_outcome_reference(self):
        group, rows, events = self.example()
        rows, events = rows[:3], events[:6]
        for i, (row, case, status) in enumerate(zip(rows, OUTCOME_CASES, OUTCOME_STATUSES)):
            uri = digest(case[1].encode())[:32]
            row.update(fixture_id=case[0], uri_token=uri, response_status=status, valid=True)
            events[2 * i]["uri_token"] = uri
            events[2 * i + 1].update(status=status, login_outcome="not_applicable")
        self.assertIsNone(outcome_failure(rows, None))
        check_schedule(rows, 50000, 120000, 120500, 120501, OUTCOME_CASES)
        validate_events(events, group, rows, 60000, 120000, OUTCOME_CASES, False)
        features = quality.calculate(events[::2], events[1::2], 120500)
        self.assertEqual(features["http_4xx_ratio"], 1 / 3)
        self.assertEqual(features["login_failure_count"], 0)
        events[3]["login_outcome"] = "sync_v3_success"
        with self.assertRaises(ValueError):
            validate_events(events, group, rows, 60000, 120000, OUTCOME_CASES, False)

    def test_legitimate_outcome_client(self):
        import contextlib
        import io
        import urllib.request

        class Response:
            def __init__(self, status):
                self.status = status

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, size):
                return b"synthetic"

        for statuses, expected in (([200, 404, 200], None),
                                   ([200, 429], "missing_media_http_429_unqualified")):
            opener = mock.Mock()
            opener.open.side_effect = [Response(status) for status in statuses]
            output = io.StringIO()
            namespace = {"CAPTURE": "example.invalid", "UA": UA, "CASES": OUTCOME_CASES,
                         "STATUSES": OUTCOME_STATUSES, "THINK_SECONDS": THINK_SECONDS}
            with mock.patch.object(urllib.request, "build_opener", return_value=opener), \
                    mock.patch.object(time, "sleep"), contextlib.redirect_stdout(output):
                exec(compile(OUTCOME_CLIENT, "<outcome_client>", "exec"), namespace)
            result = json.loads(output.getvalue())
            self.assertEqual(opener.open.call_count, len(statuses))
            self.assertEqual(outcome_failure(result["rows"], result["error"]), expected)
            self.assertTrue(all(call.args[0].get_method() == "GET" for call in opener.open.call_args_list))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    approval = parser.add_mutually_exclusive_group()
    approval.add_argument("--approve-authenticated-capture", action="store_true")
    approval.add_argument("--approve-legitimate-outcome-capture", action="store_true")
    parser.add_argument("--delete-by-utc")
    args = parser.parse_args()
    if args.self_test:
        return 0 if unittest.TextTestRunner(verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(ValidationTests)).wasSuccessful() else 1
    try:
        require((args.approve_authenticated_capture or args.approve_legitimate_outcome_capture)
                and args.delete_by_utc == "2027-01-31T16:59:59Z",
                "approval_or_retention")
        require(OUTPUT.is_dir() and not OUTPUT.is_symlink() and not OUTPUT.resolve().is_relative_to(ROOT),
                "evidence_directory")
        sys.path.insert(0, str(ROOT))
        inventory = check_sources()
        import run_behavior_pilot_capture as pilot
        args.approved_at = pilot.utc_now()
        pilot.deletion_date(args.delete_by_utc, args.approved_at)
        password = None
        if args.approve_authenticated_capture:
            require(sys.stdin.isatty(), "interactive_password_required")
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                password = getpass.getpass("Synthetic Doctor password: ")
            require(bool(password), "password_required")
        collect(args, inventory, password)
        return 0
    except Exception as exc:
        reason = (str(exc) if isinstance(exc, ValueError) and re.fullmatch(r"[a-z0-9_]+", str(exc))
                  else type(exc).__name__)
        print(f"FAIL research capture: {reason}; preserve marker and evidence; no retry", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
