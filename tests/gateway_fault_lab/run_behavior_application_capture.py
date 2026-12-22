#!/usr/bin/env python3
"""One bounded public-GET development capture on the qualified synthetic Research lab.

No external target, POST, login attempt, load generation, or change to existing
services or policy. A disposable Gateway is attached only to the Research network.
"""

import argparse
from dataclasses import asdict
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
EVIDENCE = Path("D:/ASG-Benchmark/P2.3/application")
PROJECT = "asg-ml-research"
NETWORK = PROJECT + "_lab"
GATEWAY = "sha256:97b8f9d21c3e97722087ed4186608dbe3d65e58fc5dc34d5e89a83aceb1fc13f"
CONF = "/usr/local/openresty/nginx/conf/nginx.conf"
LUA = "/usr/local/openresty/nginx/lua/"
FIXTURE_RECEIPT = "fixture-34ac0032245644c19ae38f9d.json"
LINEAGE = "asg-django-public-readonly-v1"
UA = "ASG-Research-Qualification/1.0"
# A small, fixed human-paced fixture, not a configurable traffic generator.
CASES = (
    ("home", "/", "text/html"),
    ("login", "/login/", "text/html"),
    ("signup", "/doctor/signup/", "text/html"),
    ("css", "/static/css/style.css", "text/css"),
    ("appointment", "/userappointment/", "text/html"),
    ("home", "/", "text/html"),
    ("login", "/login/", "text/html"),
    ("css", "/static/css/style.css", "text/css"),
)
OFFSETS = (48000, 46000, 44000, 42000, 9000, 7000, 5000, 3000)
PINS = {
    "prepare_research_fixture.py": "74d0f6340467c349711bb6682aa62c9a2b85affbc2b866654b9a6f25ff499db0",
    "run_behavior_benign_research.py": "57ef03640a247db7aedde04103c305bbd7e176c61f442236eae04c20af1c7501",
    "run_behavior_pilot_capture.py": "eb282bc55cbbde48416057a2743293b3e0c238913a9100e11e52ab1b26906f64",
}
POLICY = {
    "TELEGRAM_BOT_TOKEN": "", "TELEGRAM_CHAT_ID": "", "RATE_LIMIT_RPS": "30",
    "RATE_LIMIT_BURST": "60", "REDIS_RATE_LIMIT": "150", "REDIS_RL_WINDOW": "60",
    "AUTO_BL_THRESHOLD": "5", "AUTO_BL_WINDOW": "60", "AUTO_BL_DURATION": "3600",
    "BRUTE_FORCE_MAX_ATTEMPTS": "5", "BRUTE_FORCE_WINDOW": "300",
    "BRUTE_FORCE_RISK_PENALTY": "80", "BRUTE_FORCE_COOLDOWN": "3600",
    "RISK_LIMIT_THRESHOLD": "50", "RISK_BLOCK_THRESHOLD": "80",
    "SECURITY_SHADOW_ENABLED": "true", "SECURITY_SHADOW_LOG_ALL": "false",
    "SECURITY_CORRELATOR_SHADOW_ENABLED": "false", "GEO_ALLOWED_COUNTRIES": "VN,US,SG,JP",
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def docker(*args, stdin=None, cwd=ROOT, timeout=15):
    result = subprocess.run(["docker", "--context", "desktop-linux", *args], input=stdin,
                            cwd=cwd, capture_output=True, timeout=timeout)
    require(result.returncode == 0, "docker_command_failed")
    return result.stdout


def inspect(*args):
    return json.loads(docker(*args))[0]


def environment(row):
    return dict(item.split("=", 1) for item in row["Config"]["Env"])


def check_gateway(row, network_id):
    host, state = row["HostConfig"], row["State"]
    require(row["Image"] == GATEWAY and state["Running"] and not state["OOMKilled"]
            and row["RestartCount"] == 0, "gateway_identity")
    require(not row["Mounts"] and not host.get("Binds") and not host.get("PortBindings")
            and not host.get("Privileged"), "gateway_host_access")
    nets = row["NetworkSettings"]["Networks"]
    require(set(nets) == {NETWORK} and nets[NETWORK]["NetworkID"] == network_id,
            "gateway_network")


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
                "USE_DOTENV": "False", "DEBUG": "False", "LOGIN_ACCOUNTING_ENABLED": "false",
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
    for name, expected in PINS.items():
        require(digest((HERE / name).read_bytes()) == expected, "helper_identity")
    # The pilot verifies the complete historical 43-file inventory before use.
    import run_behavior_pilot_capture as pilot
    pilot.verify_inventory((EVIDENCE.parent / "pilot/P2_SOURCE_SHA256.txt").read_bytes(), ROOT)
    import run_behavior_benign_research as benign
    import prepare_research_fixture as fixture
    fixture.sources()
    inventory = benign.source_inventory(EVIDENCE, pilot)
    inventory["application_adapter_sha256"] = PINS["prepare_research_fixture.py"]
    inventory["application_capture_sha256"] = digest(Path(__file__).read_bytes())
    return inventory


def check_receipt(fixture, services):
    raw = (EVIDENCE / FIXTURE_RECEIPT).read_bytes()
    receipt = json.loads(raw)
    fixture.validate_result(receipt["fixture"])
    require(receipt["kind"] == "research_fixture_maintenance"
            and receipt["run_id"] + ".json" == FIXTURE_RECEIPT
            and receipt["source_head"] == fixture.HEAD and receipt["compose_sha256"] == fixture.COMPOSE_SHA
            and receipt["adapter_sha256"] == PINS["prepare_research_fixture.py"]
            and receipt["runtime_identity_unchanged"] is True and receipt["dataset_eligible"] is False,
            "fixture_receipt")
    require(receipt["container_ids"] == {name: services[name]["Id"] for name in ("app", "db", "redis")},
            "fixture_runtime_identity")
    return digest(raw)


def check_fixture_state(fixture, services):
    """Read-only validation through the already qualified seeder; never seed."""
    modules = fixture.sources()
    db = services["db"]
    ip = db["NetworkSettings"]["Networks"][NETWORK]["IPAddress"]
    hostname = db["Config"]["Hostname"]
    payload = ("import sys, types, json\n"
               f"for name, source in {modules!r}.items():\n"
               "    module = types.ModuleType(name)\n"
               "    sys.modules[name] = module\n"
               "    exec(compile(source, name + '.py', 'exec'), module.__dict__)\n"
               f"result = sys.modules['fixture_seeder'].execute({ip!r}, {hostname!r}, allow_seed=False)\n"
               "print(json.dumps(result))\n")
    result = json.loads(docker("exec", "-i", services["app"]["Id"], "python", "-B", "-",
                               stdin=payload.encode(), timeout=120))
    fixture.validate_result(result)
    require(result["operation"] == "validated", "fixture_validation_only")


def client(app, capture_name, case):
    # The only caller is the fixed CASES tuple. No body, credentials or URL are exported.
    _, path, media = case
    payload = f'''import http.client, json, ssl
conn = http.client.HTTPSConnection({capture_name!r}, 443, timeout=5,
                                  context=ssl._create_unverified_context())
try:
    conn.request("GET", {path!r}, headers={{"Host": "localhost", "User-Agent": {UA!r}}})
    response = conn.getresponse()
    body = response.read(1048577)
    valid = {media!r} in response.getheader("Content-Type", "") and 0 < len(body) <= 1048576
    if {case[0]!r} == "home":
        valid = valid and b"SyntheticDoctor 01" in body and b"Synthetic Specialty" in body
    print(json.dumps({{"status": response.status, "valid": valid}}))
finally:
    conn.close()
'''
    result = json.loads(docker("exec", "-i", app, "python", "-B", "-", stdin=payload.encode()))
    require(set(result) == {"status", "valid"} and type(result["status"]) is int
            and type(result["valid"]) is bool, "client_result_schema")
    return result


def check_schedule(planned, stable_start, end, cutoff, stable_end):
    require(len(planned) == len(CASES) and stable_start <= end - 60000 < end < cutoff < stable_end,
            "scenario_interval")
    previous = stable_start
    for row, case, offset in zip(planned, CASES, OFFSETS):
        target = end - offset
        require(row["fixture_id"] == case[0] and previous <= row["first_ms"]
                and target <= row["first_ms"] <= row["last_ms"] <= target + 1500
                and row["response_status"] == 200, "scenario_schedule")
        previous = row["last_ms"]


def collect(args, inventory):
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
    receipt_sha = check_receipt(fixture, services)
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
    run_id = "application-" + secrets.token_hex(12)
    name = "asg-capture-" + run_id.split("-", 1)[1]
    marker = EVIDENCE / ".application-capture.lock"
    with marker.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(run_id + "\n")
    capture_id = None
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
            planned = []
            for case, offset in zip(CASES, OFFSETS):
                wait_until(end - offset)
                first, mono = epoch_ms(), time.monotonic()
                response = client(identity["app"][0], name, case)
                last = epoch_ms()
                print(json.dumps({"fixture": case[0], "status": response["status"],
                                  "valid": response["valid"]}), flush=True)
                require(response["status"] == 200 and response["valid"], "functional_response")
                require(abs(last - first - (time.monotonic() - mono) * 1000) <= 250, "clock_drift")
                planned.append({"fixture_id": case[0], "first_ms": first, "last_ms": last,
                                "uri_token": scoped_token(key, generation, "path", case[1].encode()),
                                "ua_token": scoped_token(key, generation, "ua", UA.encode()),
                                "response_status": response["status"]})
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
            events = benign.validate_events(live["events"], group, planned, end - 60000, end)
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
            check_schedule(planned, stable_start, end, snap.cutoff_ms, stable_end)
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
            execution = {"scenario_id": "ben-01-django-public-readonly-v1", "scenario_family": "normal",
                         "source_lineage_id": LINEAGE, "stable_start_ms": stable_start,
                         "stable_end_ms": stable_end, "planned_window_end_ms": end,
                         "planned_fixture_ids": [case[0] for case in CASES], "confirmed_requests": len(CASES),
                         "client_intervals": planned, "group": group, "group_mapping_verified": True,
                         "fixture_class": 0, "training_window_label": None,
                         "qualification_scope": "successful_public_gets"}
            evidence = LabelEvidence(run_id, group, LINEAGE, "normal", stable_start, stable_end,
                                     digest(pilot.json_bytes(execution)), True, True)
            origins = [event["at_ms"] for event in events if event["kind"] == "arrival"]
            label = window_label(run_id, group, snap.cutoff_ms, [evidence], origins, len(snap.completions))
            require(label.confirmed_label == 0, "label_reference")
            features = features_at(snap.cutoff_ms, snap.arrivals, snap.completions, snap.coverage)
            require(features["requests_per_10s"] == 4 and features["requests_per_60s"] == 8, "feature_counts")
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
    require(check_receipt(fixture, services) == receipt_sha and check_sources() == inventory, "source_drift")
    pilot.deletion_date(args.delete_by_utc, pilot.utc_now())
    manifest = {"schema_version": "application-research-development-v1", "run_id": run_id,
                "scenario_id": execution["scenario_id"], "source_lineage_id": LINEAGE,
                "purpose": "development_only", "backend": "django_synthetic_fixture",
                "feature_contract": "behavioral-v1", "baseline_head": fixture.HEAD,
                "fixture_sha256": fixture.FIXTURE_SHA, "fixture_receipt_sha256": receipt_sha,
                "gateway_image_id": GATEWAY, "app_image_id": fixture.IMAGES["app"],
                "redis_image_id": fixture.IMAGES["redis"], "mysql_image_id": fixture.IMAGES["db"],
                "config_sha256": config_sha, "provenance": inventory, "cleanup_verified": True,
                "runtime_identity_unchanged": True, "fixture_revalidated": True,
                "fresh_redis_epoch": False, "confirmed_training_label": None, "dataset_eligible": False,
                "authorization": {"approved": True, "approved_at_utc": args.approved_at.isoformat()},
                "retention": {"owner": "Project Owner", "access": "owner_and_authorized_reviewers",
                              "delete_by_utc": args.delete_by_utc, "enforcement": "owner_managed"}}
    target = pilot.publish(EVIDENCE, manifest, records, execution, capture)
    marker.unlink()
    print(json.dumps({"run_id": run_id, "artifact_directory": str(target), "requests": len(CASES),
                      "events": len(records), "coverage": capture["coverage"], "feature_vector": features,
                      "cutoff_offset_ms": snap.cutoff_ms - end, "final_reconciled": True,
                      "cleanup_verified": True, "fixture_revalidated": True, "runtime_identity_unchanged": True,
                      "label_reference_candidate": 0, "confirmed_training_label": None,
                      "dataset_eligible": False}, indent=2))


class ValidationTests(unittest.TestCase):
    def schedule(self):
        return [{"fixture_id": case[0], "first_ms": 60000 - offset, "last_ms": 60010 - offset,
                 "response_status": 200} for case, offset in zip(CASES, OFFSETS)]

    def test_schedule(self):
        check_schedule(self.schedule(), 0, 60000, 60500, 60501)
        for field, value in (("first_ms", 1), ("last_ms", 59000), ("response_status", 429),
                             ("fixture_id", "unexpected")):
            rows = self.schedule()
            rows[0][field] = value
            with self.assertRaises(ValueError):
                check_schedule(rows, 0, 60000, 60500, 60501)

    def test_fixture_scope(self):
        self.assertEqual(len(CASES), 8)
        self.assertEqual(len(set(case[1] for case in CASES)), 5)
        self.assertTrue(all(path.startswith("/") and "?" not in path for _, path, _ in CASES))
        self.assertEqual(sum(offset < 10000 for offset in OFFSETS), 4)

    def test_gateway_host_access(self):
        row = {"Image": GATEWAY, "State": {"Running": True, "OOMKilled": False}, "RestartCount": 0,
               "Mounts": [], "HostConfig": {}, "NetworkSettings": {"Networks": {NETWORK: {"NetworkID": "n"}}}}
        check_gateway(row, "n")
        for host in ({"Binds": ["unexpected"]}, {"Privileged": True}, {"PortBindings": {"443/tcp": [{}]}}):
            with self.assertRaises(ValueError):
                check_gateway(dict(row, HostConfig=host), "n")
        with self.assertRaises(ValueError):
            check_gateway(row, "wrong")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--approve-application-capture", action="store_true")
    parser.add_argument("--delete-by-utc")
    args = parser.parse_args()
    if args.self_test:
        unittest.main(argv=[__file__], verbosity=2)
        return
    try:
        require(args.approve_application_capture and args.delete_by_utc, "owner_approval_required")
        require(EVIDENCE.is_dir() and not EVIDENCE.resolve().is_relative_to(ROOT), "evidence_directory")
        sys.path.insert(0, str(ROOT))
        inventory = check_sources()
        import run_behavior_pilot_capture as pilot
        args.approved_at = pilot.utc_now()
        pilot.deletion_date(args.delete_by_utc, args.approved_at)
        collect(args, inventory)
    except Exception as exc:
        reason = str(exc) if isinstance(exc, ValueError) and re.fullmatch(r"[a-z_]+", str(exc)) else type(exc).__name__
        parser.exit(1, f"FAIL application capture: {reason}; preserve marker if present; no automatic retry\n")


if __name__ == "__main__":
    main()
