"""Scoped Docker inspection and explicit one-time canonical fixture bootstrap.

No Docker create/start/stop/remove, volume removal, Redis writes or HTTP workload.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import uuid

from fixture_contract import expected_fixture, validate_fixture
from safety_guards import (
    APP_LOCAL, DOCKER_ENDPOINT, HEX64, IMAGE_IDS, IMAGE_REFS, NETWORK, PROJECT, SafetyError,
    ServiceEvidence, app_identity, require, validate_docker_context, validate_environment,
)
from safety_state import RunMarker
from state_preparation import RedisState, REFERENCE_VOLUME, validate_reference_volume


HERE = Path(__file__).resolve().parent
BENCHMARK_ROOT = HERE.parent
ROOT = BENCHMARK_ROOT.parents[1]
APPROVED_ROOT = Path("D:/ASG-Benchmark")
COMPOSE_SHA = "9b788c47c1424ff81b3154445a8f2809f937549a0d1b6a003655382db0241818"
PROTOCOL_SHA = "ba4ef78286c8740214d90c03ef312787e96e79894a3e9eae640ecb232cebd74e"
HEALTH_KEY = "docapp:1:_health_ping"


class Docker:
    def __init__(self):
        validate_environment(os.environ)
        context = self._call(["context", "show"]).strip()
        data = json.loads(self._call(["context", "inspect", "desktop-linux"]))
        require(len(data) == 1, "docker_context_inventory_invalid")
        validate_docker_context(context, data[0]["Endpoints"]["docker"]["Host"])

    @staticmethod
    def _call(args, *, stdin=None, timeout=30):
        try:
            result = subprocess.run(["docker", *args], input=stdin, text=True,
                                    encoding="utf-8", errors="strict", capture_output=True,
                                    timeout=timeout, check=False, shell=False)
        except (OSError, subprocess.TimeoutExpired, UnicodeError):
            raise SafetyError("docker_command_unavailable") from None
        require(result.returncode == 0, "docker_command_failed")
        return result.stdout

    def call(self, *args, stdin=None, timeout=30):
        return self._call(["--context", "desktop-linux", *args], stdin=stdin, timeout=timeout)

    def inspect(self, *args):
        return json.loads(self.call(*args))

    def containers(self):
        ids = self.call("ps", "-aq", "--no-trunc").splitlines()
        require(len(ids) == len(set(ids)) and all(HEX64.fullmatch(item) for item in ids),
                "container_inventory_invalid")
        rows = self.inspect("container", "inspect", *ids) if ids else []
        require(len(rows) == len(ids) and {row["Id"] for row in rows} == set(ids),
                "container_inventory_incomplete")
        require(set(self.call("ps", "-aq", "--no-trunc").splitlines()) == set(ids),
                "container_inventory_changed")
        return rows


def labels(row):
    return row["Config"]["Labels"] or {}


def normalize(row) -> ServiceEvidence:
    state = row["State"]
    net = row["NetworkSettings"]
    bindings = tuple(sorted((item["HostIp"], int(item["HostPort"]), port)
                            for port, items in (net["Ports"] or {}).items() for item in items or []))
    # Compare mount descriptors independent of Docker's enumeration order.
    # Keep duplicates and every field; validate bind sources separately.
    mounts = tuple(sorted((m["Type"], m.get("Name", ""), m["Destination"], m["RW"])
                          for m in row["Mounts"]))
    return ServiceEvidence(row["Id"], labels(row).get("com.docker.compose.project", ""),
                           labels(row).get("com.docker.compose.service", ""), row["Image"],
                           row["Config"]["Image"], state["Status"],
                           (state.get("Health") or {}).get("Status", "not_configured"),
                           tuple(sorted(net["Networks"])), mounts, bindings,
                           row["RestartCount"], state["OOMKilled"])


def environment(row):
    pairs = [item.split("=", 1) for item in row["Config"]["Env"]]
    require(all(len(pair) == 2 for pair in pairs), "container_environment_invalid")
    result = dict(pairs)
    require(len(result) == len(pairs), "container_environment_duplicate")
    return result


def verify_files():
    for path, digest in ((ROOT / "docker-compose.benchmark.yml", COMPOSE_SHA),
                         (BENCHMARK_ROOT / "docs/BENCHMARK_PROTOCOL.md", PROTOCOL_SHA)):
        # Normalize Windows checkout line endings only; no other content changes allowed.
        actual = hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        require(actual == digest, "reviewed_configuration_changed")


def approved_images(docker, *, app_variant=APP_LOCAL):
    app_ref, app_id = app_identity(app_variant)
    result = {}
    for service in ("db", "redis", "app"):
        ref = app_ref if service == "app" else IMAGE_REFS[service]
        rows = docker.inspect("image", "inspect", ref)
        require(len(rows) == 1, "image_inventory_invalid")
        row = rows[0]
        identity = row["Id"]
        require(re.fullmatch(r"sha256:[a-f0-9]{64}", identity) is not None,
                "image_id_invalid")
        if service == "app":
            require(identity == app_id, "candidate_image_changed")
        else:
            require(IMAGE_REFS[service] in (row.get("RepoDigests") or []), "image_digest_unverified")
        result[service] = identity
    return result


def validate_maintenance(rows, network, volumes, images):
    """One-time bootstrap of original canonical DB; not a fresh experimental run."""
    running = [row for row in rows if row["State"]["Running"] is True]
    services = [normalize(row) for row in running]
    require(len(services) == 3 and {s.service for s in services} == {"app", "db", "redis"},
            "maintenance_service_set_mismatch")
    members = network["Containers"] or {}
    require(network["Name"] == NETWORK and network["Driver"] == "bridge"
            and network["Labels"].get("com.docker.compose.project") == PROJECT
            and network["Labels"].get("com.docker.compose.network") == "lab"
            and set(members) == {s.container_id for s in services}, "maintenance_network_mismatch")
    expected_mounts = {"app": (), "db": (("volume", REFERENCE_VOLUME, "/var/lib/mysql", True),),
                       "redis": (("volume", f"{PROJECT}_redis_data", "/data", True),)}
    for s in services:
        require(s.project == PROJECT and s.networks == (NETWORK,) and s.status == "running"
                and s.health == "healthy" and s.restart_count == 0 and s.oom_killed is False,
                "maintenance_runtime_unhealthy")
        require(s.image_id == images[s.service] and s.image_ref == IMAGE_REFS[s.service],
                "maintenance_image_mismatch")
        require(s.mounts == expected_mounts[s.service] and s.bindings == (),
                "maintenance_mount_or_port_mismatch")
    protected = {REFERENCE_VOLUME, f"{PROJECT}_redis_data"}
    require(set(volumes) == protected, "maintenance_volume_inventory_mismatch")
    validate_reference_volume(volumes[REFERENCE_VOLUME])
    redis = volumes[f"{PROJECT}_redis_data"]
    require(redis["Name"] == f"{PROJECT}_redis_data" and redis["Driver"] == "local"
            and redis["Scope"] == "local" and redis["Options"] in ({}, None)
            and redis["Labels"].get("com.docker.compose.project") == PROJECT
            and redis["Labels"].get("com.docker.compose.volume") == "redis_data"
            and not any(k.startswith("asg.benchmark.") for k in redis["Labels"]),
            "maintenance_redis_volume_mismatch")
    owners = {s.service: s.container_id for s in services}
    for row in rows:
        for mount in row["Mounts"]:
            name = mount.get("Name")
            if name in protected:
                owner = owners["db"] if name == REFERENCE_VOLUME else owners["redis"]
                require(row["Id"] == owner, "foreign_reference_volume_attachment")
            # Reject any other mount on the protected physical volume path, including binds.
            for volume in volumes.values():
                source = mount.get("Source", "")
                target = volume["Mountpoint"]
                if source and (source == target or source.startswith(target + "/")
                               or target.startswith(source.rstrip("/") + "/")):
                    require(mount.get("Name") == volume["Name"], "overlapping_volume_mount")
    by_service = {labels(row)["com.docker.compose.service"]: row for row in running}
    for row in running:
        require(row["HostConfig"]["Privileged"] is False
                and row["HostConfig"]["NetworkMode"] == NETWORK
                and not row["HostConfig"].get("PortBindings"), "unsafe_maintenance_host_config")
    app, db = environment(by_service["app"]), environment(by_service["db"])
    expected = {"APP_ENV": "local", "DJANGO_SETTINGS_MODULE": "docappsystem.settings_local",
                "USE_DOTENV": "False", "USE_S3": "False", "DEBUG": "False",
                "DB_NAME": "asg_benchmark", "DB_USER": "asg_bench", "DB_HOST": "db",
                "DB_PORT": "3306", "REDIS_URL": "redis://redis:6379/1",
                "LOGIN_ACCOUNTING_ENABLED": "false", "TELEGRAM_BOT_TOKEN": "", "TELEGRAM_CHAT_ID": ""}
    require(all(app.get(k) == v for k, v in expected.items())
            and db.get("MYSQL_DATABASE") == "asg_benchmark" and db.get("MYSQL_USER") == "asg_bench"
            and bool(app.get("DB_PASSWORD")) and app["DB_PASSWORD"] == db.get("MYSQL_PASSWORD"),
            "maintenance_environment_mismatch")
    for service in ("db", "redis"):
        require(all(service not in (row["NetworkSettings"]["Networks"][NETWORK].get("Aliases") or [])
                    for name, row in by_service.items() if name != service), "dependency_alias_conflict")
        record = by_service[service]["NetworkSettings"]["Networks"][NETWORK]
        require(service in record.get("Aliases", []), "dependency_alias_missing")
        require(ipaddress.ip_address(record["IPAddress"]).version == 4, "dependency_ip_invalid")
    return by_service


def maintenance_snapshot(docker):
    rows = docker.containers()
    networks = docker.inspect("network", "inspect", NETWORK)
    require(len(networks) == 1, "network_inventory_invalid")
    volumes = docker.inspect("volume", "inspect", REFERENCE_VOLUME, f"{PROJECT}_redis_data")
    require(len(volumes) == 2, "volume_inventory_invalid")
    return validate_maintenance(rows, networks[0], {v["Name"]: v for v in volumes},
                                approved_images(docker))


def info_fields(raw):
    result = {}
    for line in raw.splitlines():
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition(":")
        require(bool(sep) and key not in result, "redis_info_invalid")
        result[key] = value
    return result


def key_counts(raw, databases):
    require(type(databases) is int and 2 <= databases <= 1024, "redis_database_range_invalid")
    require(any(line.strip() == "# Keyspace" for line in raw.splitlines()), "redis_keyspace_missing")
    counts = dict.fromkeys(range(databases), 0)
    for key, value in info_fields(raw).items():
        match = re.fullmatch(r"db(0|[1-9][0-9]*)", key)
        fields = re.fullmatch(r"keys=(\d+),expires=(\d+),avg_ttl=(\d+)(?:,subexpiry=\d+)?", value)
        require(match is not None and fields is not None, "redis_keyspace_invalid")
        index = int(match[1])
        require(index in counts and int(fields[2]) <= int(fields[1]), "redis_keyspace_invalid")
        counts[index] = int(fields[1])
    return counts


def inspect_redis(docker, container_id) -> RedisState:
    require(HEX64.fullmatch(container_id) is not None, "invalid_redis_container_id")

    def cli(*args):
        return docker.call("exec", container_id, "redis-cli", "--raw", *args, timeout=10).strip()

    config_raw = cli("CONFIG", "GET", "databases", "maxmemory", "maxmemory-policy", "appendfsync")
    lines = config_raw.splitlines()
    config = dict(zip(lines[::2], lines[1::2]))
    require(len(lines) == 8 and set(config) == {"databases", "maxmemory", "maxmemory-policy", "appendfsync"},
            "redis_config_invalid")
    first = info_fields(cli("INFO", "server"))["run_id"]
    count_db = int(config["databases"])
    # Health cache can expire during inspection. Retry only bounded snapshot drift, not failures.
    for _ in range(3):
        counts = key_counts(cli("INFO", "keyspace"), count_db)
        db0 = int(cli("-n", "0", "DBSIZE"))
        script = ("local n=redis.call('DBSIZE'); local k=KEYS[1]; "
                  "local t=redis.call('TYPE',k).ok; local ttl=redis.call('PTTL',k); "
                  "return {n,(n==1 and t=='string' and ttl>0) and 1 or 0}")
        values = cli("-n", "1", "EVAL_RO", script, "1", HEALTH_KEY).splitlines()
        require(len(values) == 2 and values[1] in ("0", "1"), "redis_health_probe_invalid")
        second_counts = key_counts(cli("INFO", "keyspace"), count_db)
        if counts == second_counts and counts[0] == db0 and counts[1] == int(values[0]):
            break
    else:
        raise SafetyError("redis_snapshot_incoherent")
    persistence = info_fields(cli("INFO", "persistence"))
    ping = cli("PING")
    require(first == info_fields(cli("INFO", "server"))["run_id"], "redis_epoch_changed")
    require(persistence.get("aof_last_bgrewrite_status") == "ok", "redis_rewrite_status_invalid")
    return RedisState(first, ping, int(persistence["loading"]), int(persistence["aof_enabled"]),
                      persistence["aof_last_write_status"], int(config["maxmemory"]),
                      config["maxmemory-policy"], config["appendfsync"], counts, values[1] == "1")


def fixture_payload(db_ip, db_hostname, allow_seed):
    # Transfer reviewed local modules via stdin, without copying files or exposing credentials.
    sources = {name: (HERE / (name + ".py")).read_text(encoding="utf-8") for name in
               ("safety_guards", "fixture_contract", "fixture_seeder")}
    return ("import sys, types, json\n"
            "try:\n"
            f"    for name, source in {sources!r}.items():\n"
            "        module = types.ModuleType(name)\n"
            "        sys.modules[name] = module\n"
            "        exec(compile(source, name + '.py', 'exec'), module.__dict__)\n"
            f"    result = sys.modules['fixture_seeder'].execute({db_ip!r}, {db_hostname!r}, "
            f"allow_seed={allow_seed!r})\n"
            "    print(json.dumps(result, sort_keys=True))\n"
            "except Exception:\n"
            "    print('fixture_operation_denied', file=sys.stderr)\n"
            "    sys.exit(1)\n")


def bootstrap(docker, *, allow_seed):
    verify_files()
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:16]
    marker = RunMarker(APPROVED_ROOT, ROOT, APPROVED_ROOT, run_id)
    marker.acquire()
    directory = marker.create_run_directory()
    before = maintenance_snapshot(docker)
    marker.verify()
    db, app = before["db"], before["app"]
    db_ip = db["NetworkSettings"]["Networks"][NETWORK]["IPAddress"]
    redis = inspect_redis(docker, before["redis"]["Id"])
    require(redis.ping == "PONG" and redis.loading == 0 and redis.aof_enabled == 1
            and redis.aof_last_write_status == "ok" and redis.maxmemory == 128 * 1024**2
            and redis.maxmemory_policy == "noeviction" and redis.appendfsync == "everysec",
            "maintenance_redis_unhealthy")
    marker.verify()
    current = maintenance_snapshot(docker)
    require(all(current[s]["Id"] == before[s]["Id"] and
                current[s]["State"]["StartedAt"] == before[s]["State"]["StartedAt"] for s in before),
            "maintenance_runtime_changed")
    require(current["db"]["NetworkSettings"]["Networks"][NETWORK]["IPAddress"] == db_ip,
            "database_endpoint_changed")
    raw = docker.call("exec", "-i", app["Id"], "python", "-B", "-",
                      stdin=fixture_payload(db_ip, db["Config"]["Hostname"], allow_seed), timeout=120)
    result = json.loads(raw)
    expected = validate_fixture(expected_fixture())
    require(all(result.get(k) == v for k, v in expected.items())
            and result.get("database") == "asg_benchmark"
            and result.get("committed_projection_verified") is True
            and result.get("operation") in (("seeded", "validated") if allow_seed else ("validated",)),
            "fixture_result_mismatch")
    after = maintenance_snapshot(docker)
    require(all(after[s]["Id"] == before[s]["Id"] and
                after[s]["State"]["StartedAt"] == before[s]["State"]["StartedAt"] for s in before),
            "maintenance_runtime_changed")
    marker.verify()
    evidence = {"kind": "fixture_maintenance", "run_id": run_id, "fixture": result,
                "container_ids": {s: row["Id"] for s, row in before.items()},
                "redis_run_id": redis.run_id, "redis_key_counts": redis.key_counts,
                "fresh_run_verified": False}
    with (directory / "fixture-maintenance.json").open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(evidence, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    # No runtime or scheduler changes were performed by this maintenance command.
    marker.release(closed=True, restored=True)
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inventory", "validate-fixture", "seed-fixture"))
    parser.add_argument("--approve-benchmark-maintenance", action="store_true")
    args = parser.parse_args()
    try:
        if args.action != "inventory":
            require(args.approve_benchmark_maintenance, "maintenance_not_approved")
        verify_files()
        docker = Docker()
        if args.action == "inventory":
            rows = docker.containers()
            result = {"docker_context": "desktop-linux", "endpoint": DOCKER_ENDPOINT,
                      "benchmark_services": [{"service": normalize(r).service,
                                              "status": normalize(r).status,
                                              "container_id": r["Id"]} for r in rows
                                             if labels(r).get("com.docker.compose.project") == PROJECT],
                      "container_inventory_count": len(rows), "fixture_reference": validate_fixture(expected_fixture()),
                      "workload_authorized": False}
        else:
            result = bootstrap(docker, allow_seed=args.action == "seed-fixture")
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except SafetyError as exc:
        print(f"DENIED: {exc}")
    except Exception:
        print("DENIED: runtime_inspection_or_fixture_operation_failed")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
