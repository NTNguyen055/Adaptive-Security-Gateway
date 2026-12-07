"""Owner-approved, no-workload A/B state acceptance; preserve every named volume.

Requires all containers stopped. On failure retain marker and partial receipts;
no automatic retry, cleanup, or Development operations.
"""

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import time
import traceback
import uuid

from fixture_contract import expected_fixture, validate_fixture
from runtime_inspector import (
    APPROVED_ROOT, ROOT, Docker, approved_images, environment, fixture_payload,
    inspect_redis, labels, normalize, verify_files,
)
from safety_guards import (
    APP_LOCAL, APP_V3, APP_V3_COMMAND, GIB, GATEWAY_V1, GATEWAY_V2, IMAGE_REFS, NETWORK, PROJECT,
    TLS_MOUNT, TLS_TARGET, E1Plan, SafetyError,
    app_identity, gateway_identity, require, validate_runtime, validate_volume, volume_name,
)
from safety_state import RunMarker, validate_evidence_root
from state_preparation import (
    REFERENCE_VOLUME, VOLUME_KEYS, compose_override, disposable_purposes,
    validate_created_volumes, validate_new_volume_names, validate_redis_state,
    validate_reference_volume,
)

LOOPBACK_PROBE_TIMEOUT_SECONDS = 6

DIRECT_SHA = "dec1781d5bd70e6c4496ef2b649cda1e63ee0f29724b6047c012e7fb696ff19b"
REFERENCE_RUN = "20261203T065019Z-a8b167a07d98430a"
REFERENCE_DB = "a6bd5b3c259c80e95b57a6ff60fabf4c314d39d1d3848d6047f91d8757f9fb4e"
REFERENCE_EPOCH = "dc0c47c3389ba9ee15a2b3e4e83962bff9e64488"
ORIGINAL_VOLUMES = {f"{PROJECT}_{key}" for key in (
    "mysql_data", "redis_data", "gateway_logs", "gateway_audit", "prometheus_data",
)}


def new_id():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:16]


def write_json(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())


def reference_receipt(root):
    folder = root / REFERENCE_RUN
    path = folder / "fixture-maintenance.json"
    for item in (folder, path):
        info = item.lstat()
        require(not item.is_symlink() and not getattr(info, "st_file_attributes", 0) & 0x400,
                "reference_receipt_link")
    require(stat.S_ISREG(path.stat().st_mode), "reference_receipt_invalid")
    data = json.loads(path.read_text(encoding="utf-8"))
    require(data["run_id"] == REFERENCE_RUN and data["container_ids"]["db"] == REFERENCE_DB
            and data["redis_run_id"] == REFERENCE_EPOCH and data["kind"] == "fixture_maintenance",
            "reference_receipt_identity")
    validate_fixture_result(data["fixture"])
    return data


def validate_fixture_result(result):
    expected = validate_fixture(expected_fixture())
    require(all(result.get(k) == v for k, v in expected.items())
            and result.get("operation") == "validated" and result.get("database") == "asg_benchmark"
            and result.get("committed_projection_verified") is True, "fixture_readback_mismatch")


def verify_inputs():
    verify_files()
    direct = ROOT / "docker-compose.benchmark.direct.yml"
    require(hashlib.sha256(direct.read_bytes().replace(b"\r\n", b"\n")).hexdigest() == DIRECT_SHA,
            "direct_configuration_changed")
    env = ROOT / ".env.benchmark.local"
    info = env.lstat()
    require(stat.S_ISREG(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
            "benchmark_env_invalid")


def port_open(port):
    # TCP only; no HTTP request or TLS verification exception.
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=LOOPBACK_PROBE_TIMEOUT_SECONDS):
            return True
    except OSError as exc:
        if exc.errno in (errno.ECONNREFUSED, 10061) or getattr(exc, "winerror", None) == 10061:
            return False
        # Keep unknown outcomes fail-closed; expose only bounded diagnostic fields.
        diagnostic = "timeout" if isinstance(exc, TimeoutError) else "socket_error"
        error_number = exc.errno if type(exc.errno) is int else None
        winerror = getattr(exc, "winerror", None)
        winerror = winerror if type(winerror) is int else None
        raise SafetyError(
            f"loopback_port_probe_inconclusive: port={port}; outcome={diagnostic}; "
            f"timeout_seconds={LOOPBACK_PROBE_TIMEOUT_SECONDS}; errno={error_number}; winerror={winerror}"
        ) from None


def volume_inventory(docker):
    names = docker.call("volume", "ls", "-q").splitlines()
    require(len(names) == len(set(names)), "volume_inventory_duplicate")
    return set(names)


def benchmark_rows(rows):
    result = {}
    for row in rows:
        if labels(row).get("com.docker.compose.project") != PROJECT:
            require(row["State"]["Running"] is False, "foreign_container_running")
            continue
        service = labels(row).get("com.docker.compose.service")
        require(service in {"db", "redis", "app", "gateway", "prometheus"}
                and service not in result, "unexpected_benchmark_container")
        result[service] = row
    return result


def inspect_volume(docker, name):
    rows = docker.inspect("volume", "inspect", name)
    require(len(rows) == 1 and rows[0]["Name"] == name, "volume_inspect_mismatch")
    return rows[0]


def check_attachments(rows, volumes, owners):
    for row in rows:
        for mount in row["Mounts"]:
            for name, volume in volumes.items():
                src = mount.get("Source", "")
                dst = volume["Mountpoint"]
                overlaps = src and (src == dst or src.startswith(dst + "/")
                                    or dst.startswith(src.rstrip("/") + "/"))
                if mount.get("Name") == name or overlaps:
                    require(mount.get("Name") == name and row["Id"] == owners.get(name),
                            "unexpected_volume_attachment")


def expected_mounts(service, run_id, tls_directory=None):
    if service == "db":
        return (("volume", REFERENCE_VOLUME, "/var/lib/mysql", True),)
    if service == "redis":
        return (("volume", volume_name(run_id, "redis"), "/data", True),)
    if service == "gateway":
        mounts = (("volume", volume_name(run_id, "gateway_logs"),
                 "/usr/local/openresty/nginx/logs", True),
                ("volume", volume_name(run_id, "gateway_audit"), "/var/log/asg-audit", True))
        return mounts + ((TLS_MOUNT,) if tls_directory is not None else ())
    return ()


def expected_bindings(arm, service):
    if arm == "A" and service == "app":
        return (("127.0.0.1", 18000, "8000/tcp"),)
    if arm == "B" and service == "gateway":
        return (("127.0.0.1", 18443, "443/tcp"),)
    return ()


def validate_tls_mount(row, directory):
    # Docker Desktop may report the Windows source or its VM-translated spelling.
    source = Path(directory).as_posix()
    require(source.startswith("D:/"), "lab_tls_source_not_allowed")
    allowed = {source.casefold(), ("/run/desktop/mnt/host/d/" + source[3:]).casefold()}
    mounts = [m for m in row["Mounts"] if m["Destination"] == TLS_TARGET]
    require(len(mounts) == 1 and mounts[0]["Type"] == "bind" and mounts[0]["RW"] is False
            and mounts[0]["Source"].replace("\\", "/").casefold() in allowed,
            "lab_tls_mount_source")


def validate_service(row, service, arm, run_id, images, config, *, running, tls_directory=None,
                     gateway_variant=GATEWAY_V1, app_variant=APP_LOCAL):
    require(arm == "A" or app_variant != APP_V3 or gateway_variant == GATEWAY_V2,
            "app_gateway_pair_not_approved")
    observed = normalize(row)
    ref = IMAGE_REFS[service]
    if service == "gateway":
        ref, identity = gateway_identity(gateway_variant)
        require(images[service] == identity, "fresh_gateway_image_policy")
    elif service == "app":
        ref, identity = app_identity(app_variant)
        require(images[service] == identity, "fresh_app_image_policy")
    require(observed.project == PROJECT and observed.service == service
            and observed.image_ref == ref and observed.image_id == images[service]
            and (observed.networks == (NETWORK,) or (not running and observed.networks == ())),
            "fresh_service_identity")
    require(sorted(observed.mounts) == sorted(expected_mounts(service, run_id, tls_directory)),
            "fresh_service_mount")
    if service == "gateway" and tls_directory is not None:
        validate_tls_mount(row, tls_directory)
    host = row["HostConfig"]
    # Named-volume mounts may appear in HostConfig.Binds; normalized Mounts is authoritative here.
    require(host["NetworkMode"] == NETWORK and host["Privileged"] is False
            and not host.get("PublishAllPorts") and not host.get("Devices")
            and host.get("PidMode", "") != "host" and host.get("IpcMode", "") != "host",
            "fresh_host_config")
    bindings = tuple(sorted((b["HostIp"], int(b["HostPort"]), port)
                            for port, entries in (host.get("PortBindings") or {}).items()
                            for b in entries or []))
    require(bindings == expected_bindings(arm, service), "configured_port_mismatch")
    # Redis has no Compose environment block; other reviewed services do.
    declared_env = config.get("environment", {}) if service == "redis" else config.get("environment")
    require(isinstance(declared_env, dict)
            and (service == "redis" or bool(declared_env))
            and all(type(k) is str and type(v) is str for k, v in declared_env.items()),
            "fresh_environment_contract")
    actual_env = environment(row)
    require(all(actual_env.get(k) == v for k, v in declared_env.items()),
            "fresh_effective_environment")
    if service == "redis":
        require(isinstance(config.get("command"), list) and bool(config["command"])
                and all(type(arg) is str for arg in config["command"]), "fresh_redis_command_contract")
    if service == "app" and app_variant == APP_V3:
        require(config.get("command") == list(APP_V3_COMMAND), "fresh_app_command_contract")
    if config.get("command") is not None:
        require(row["Config"]["Cmd"] == config["command"], "fresh_effective_command")
    require(row["State"]["Running"] is running and observed.restart_count == 0
            and observed.oom_killed is False, "fresh_process_state")
    if running:
        require(observed.status == "running" and observed.health == "healthy"
                and observed.bindings == bindings, "fresh_service_unhealthy")
    else:
        require(observed.status in ("created", "exited"), "fresh_service_not_stopped")
    return observed


def validate_network(network, running_rows):
    require(network["Name"] == NETWORK and network["Driver"] == "bridge"
            and network["Labels"].get("com.docker.compose.project") == PROJECT
            and network["Labels"].get("com.docker.compose.network") == "lab"
            and set(network["Containers"] or {}) == {row["Id"] for row in running_rows.values()},
            "fresh_network_membership")
    for alias, owner in (("db", "db"), ("redis", "redis"), ("docapp_django", "app")):
        if owner in running_rows:
            matches = {name for name, row in running_rows.items()
                       if alias in (row["NetworkSettings"]["Networks"][NETWORK].get("Aliases") or [])}
            require(matches == {owner}, "fresh_dependency_alias")


def verify_volume_set(docker, rows, plan, run_id, services):
    reference = inspect_volume(docker, REFERENCE_VOLUME)
    validate_reference_volume(reference)
    volumes = {REFERENCE_VOLUME: reference}
    owners = {REFERENCE_VOLUME: services["db"]["Id"]}
    created = {}
    existing = volume_inventory(docker)
    for purpose in disposable_purposes(plan.arm):
        name = volume_name(run_id, purpose)
        if name in existing:
            metadata = inspect_volume(docker, name)
            validate_volume(metadata, run_id, purpose, compose_key=VOLUME_KEYS[purpose])
            volumes[name] = metadata
            created[VOLUME_KEYS[purpose]] = metadata
            service = "redis" if purpose == "redis" else "gateway"
            if service in services:
                owners[name] = services[service]["Id"]
    check_attachments(rows, volumes, owners)
    return created


def fixture_readback(docker, services):
    db = services["db"]
    app = services["app"]
    ip = db["NetworkSettings"]["Networks"][NETWORK]["IPAddress"]
    raw = docker.call("exec", "-i", app["Id"], "python", "-B", "-",
                      stdin=fixture_payload(ip, db["Config"]["Hostname"], False), timeout=120)
    result = json.loads(raw)
    validate_fixture_result(result)
    return result


def compose_args(arm, override):
    args = ["compose", "--project-directory", str(ROOT), "-p", PROJECT,
            "--env-file", str(ROOT / ".env.benchmark.local"),
            "-f", str(ROOT / "docker-compose.benchmark.yml")]
    if arm == "A":
        args += ["-f", str(ROOT / "docker-compose.benchmark.direct.yml")]
    return args + ["-f", str(override), "--profile", "gateway"]


def wait_healthy(docker, row_id, timeout=240):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        rows = docker.inspect("container", "inspect", row_id)
        require(len(rows) == 1 and rows[0]["Id"] == row_id, "health_container_identity")
        state = rows[0]["State"]
        require(state["Running"] is True and not state["OOMKilled"]
                and rows[0]["RestartCount"] == 0, "startup_failed")
        health = state.get("Health", {}).get("Status")
        if health == "healthy":
            return
        require(health == "starting", "startup_unhealthy")
        time.sleep(2)
    raise SafetyError("startup_timeout")


def generator_idle():
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
         "@(Get-Process -Name k6 -ErrorAction SilentlyContinue).Count"],
        capture_output=True, text=True, timeout=15, check=False, shell=False,
    )
    require(result.returncode == 0 and result.stdout.strip() == "0", "generator_state_unverified")


def validate_previous_container(row, service, images, previous_run, *, tls_directory=None,
                                gateway_variant=GATEWAY_V1, app_variant=APP_LOCAL):
    """Recreation may replace only known stopped benchmark service containers."""
    require(tls_directory is None or (service == "gateway" and previous_run is not None),
            "replacement_tls_contract")
    s = normalize(row)
    ref = IMAGE_REFS[service]
    if service == "gateway":
        ref, identity = gateway_identity(gateway_variant)
        require(images[service] == identity, "replacement_gateway_image_policy")
    elif service == "app":
        ref, identity = app_identity(app_variant)
        require(images[service] == identity, "replacement_app_image_policy")
    require(s.project == PROJECT and s.service == service and s.status == "exited"
            and row["State"]["Running"] is False and s.image_id == images[service]
            and s.image_ref == ref and s.networks in ((), (NETWORK,)),
            "replacement_identity_mismatch")
    if service == "app":
        mounts = ()
    elif service in ("redis", "gateway") and previous_run is not None:
        mounts = expected_mounts(service, previous_run, tls_directory)
    elif service == "redis":
        mounts = (("volume", f"{PROJECT}_redis_data", "/data", True),)
    else:
        mounts = (("volume", f"{PROJECT}_gateway_logs", "/usr/local/openresty/nginx/logs", True),
                  ("volume", f"{PROJECT}_gateway_audit", "/var/log/asg-audit", True))
    require(sorted(s.mounts) == sorted(mounts), "replacement_mount_mismatch")
    if tls_directory is not None:
        validate_tls_mount(row, tls_directory)
    require(row["HostConfig"]["Privileged"] is False
            and row["HostConfig"]["NetworkMode"] == NETWORK, "replacement_host_config")


class Acceptance:
    # Legacy no-workload acceptance remains reproducible with its original image.
    gateway_variant = GATEWAY_V1
    app_variant = APP_LOCAL

    def __init__(self, docker, marker, directory):
        self.docker = docker
        self.marker = marker
        self.directory = directory
        self.images = approved_images(docker, app_variant=self.app_variant)
        ref, identity = gateway_identity(self.gateway_variant)
        gw = docker.inspect("image", "inspect", ref)
        require(len(gw) == 1 and gw[0]["Id"] == identity, "gateway_image_changed")
        self.images["gateway"] = gw[0]["Id"]
        self.previous_epochs = [REFERENCE_EPOCH]
        self.previous_run = None
        self.original_names = volume_inventory(docker)
        require(ORIGINAL_VOLUMES <= self.original_names, "original_volume_missing")
        self.original_metadata = {n: inspect_volume(docker, n) for n in ORIGINAL_VOLUMES}
        for name, vol in self.original_metadata.items():
            require(vol["Driver"] == "local" and vol["Scope"] == "local" and vol["Options"] in ({}, None)
                    and vol["Labels"].get("com.docker.compose.project") == PROJECT
                    and vol["Labels"].get("com.docker.compose.volume") == name.removeprefix(PROJECT + "_")
                    and not any(k.startswith("asg.benchmark.") for k in vol["Labels"]),
                    "original_volume_identity")

    def run_override(self, plan, run_id):
        return compose_override(plan, run_id)

    def tls_directory_for(self, arm):
        return None

    def previous_owner(self, service):
        return self.previous_run if service == "redis" else None

    def validate_replacement(self, row, service, previous_owner):
        validate_previous_container(row, service, self.images, previous_owner,
                                    gateway_variant=self.gateway_variant, app_variant=self.app_variant)

    def before_stop(self, plan, run_id, folder, config, running, result):
        """Extension point; baseline acceptance remains no-workload."""

    def after_stop(self, plan, run_id, folder, stopped):
        """Extension point for closed-stream archival."""

    def guard(self):
        self.marker.verify()
        verify_inputs()
        # Revalidate endpoint/overrides immediately before state-changing operations.
        Docker()
        require(all(shutil.disk_usage(p).free >= 5 * GIB for p in (Path("C:/"), self.marker.root)),
                "disk_headroom_low")
        return self.docker.containers()

    def snapshot(self, plan, run_id, config, expected_running):
        rows = self.guard()
        services = benchmark_rows(rows)
        running = {name: row for name, row in services.items() if row["State"]["Running"]}
        require(set(running) == set(expected_running), "unexpected_running_services")
        require(services["db"]["Id"] == REFERENCE_DB, "canonical_db_container_changed")
        for name, row in running.items():
            validate_service(row, name, plan.arm, run_id, self.images, config[name], running=True,
                             tls_directory=self.tls_directory_for(plan.arm),
                             gateway_variant=self.gateway_variant, app_variant=self.app_variant)
        net = self.docker.inspect("network", "inspect", NETWORK)
        require(len(net) == 1, "fresh_network_inventory")
        validate_network(net[0], running)
        # Only the selected run's attachments are authorized; old volumes remain untouched.
        active = {name: row for name, row in services.items()
                  if name == "db" or name in expected_running}
        created = verify_volume_set(self.docker, rows, plan, run_id, active)
        return services, running, created

    def create_start(self, plan, run_id, config, compose, service, prior_running):
        before, _, _ = self.snapshot(plan, run_id, config, prior_running)
        previous = before.get(service, {}).get("Id")
        if previous is not None:
            previous_owner = self.previous_owner(service)
            self.validate_replacement(before[service], service, previous_owner)
            if previous_owner is not None and service in ("redis", "gateway"):
                purposes = ("redis",) if service == "redis" else ("gateway_logs", "gateway_audit")
                for purpose in purposes:
                    name = volume_name(previous_owner, purpose)
                    meta = inspect_volume(self.docker, name)
                    validate_volume(meta, previous_owner, purpose, compose_key=VOLUME_KEYS[purpose])
                    check_attachments(self.guard(), {name: meta}, {name: previous})
        self.docker.call(*compose, "up", "--no-start", "--no-deps", "--force-recreate",
                         "--no-build", "--pull", "never", service, timeout=90)
        rows = self.guard()
        services = benchmark_rows(rows)
        row = services[service]
        require(row["Id"] != previous, "fresh_container_not_recreated")
        require({name for name, r in services.items() if r["State"]["Running"]} == set(prior_running),
                "unexpected_start_during_create")
        validate_service(row, service, plan.arm, run_id, self.images, config[service], running=False,
                         tls_directory=self.tls_directory_for(plan.arm),
                         gateway_variant=self.gateway_variant, app_variant=self.app_variant)
        selected = {name: services[name] for name in {*prior_running, service}}
        verify_volume_set(self.docker, rows, plan, run_id, selected)
        for _, port, _ in expected_bindings(plan.arm, service):
            require(not port_open(port), "target_port_occupied_before_start")
        self.marker.verify()
        self.record_owned_start(service, row)
        self.docker.call("container", "start", row["Id"], timeout=60)
        wait_healthy(self.docker, row["Id"])
        return row["Id"]

    def make_plan(self, arm):
        return E1Plan(arm, "L2")

    def run_folder(self, arm):
        return self.directory / arm

    def record_owned_start(self, service, row):
        """Hook for exact-ID recovery, after validation and before start."""

    def arm(self, arm):
        generator_idle()
        print(f"Preparing Group {arm}", flush=True)
        plan = self.make_plan(arm)
        run_id = new_id()
        folder = self.run_folder(arm)
        folder.mkdir(exist_ok=False)
        rows = self.guard()
        services = benchmark_rows(rows)
        require(not any(row["State"]["Running"] for row in rows), "containers_must_be_stopped")
        owner_by_key = {"mysql_data": "db", "redis_data": "redis", "gateway_logs": "gateway",
                        "gateway_audit": "gateway", "prometheus_data": "prometheus"}
        original_owners = {name: services[owner_by_key[name.removeprefix(PROJECT + "_")]]["Id"]
                           for name in self.original_metadata
                           if owner_by_key[name.removeprefix(PROJECT + "_")] in services}
        check_attachments(rows, self.original_metadata, original_owners)
        require(not port_open(18000) and not port_open(18443), "benchmark_port_already_open")
        validate_new_volume_names(plan, run_id, existing_names=tuple(volume_inventory(self.docker)),
                                  attached_names=tuple(m.get("Name", "") for r in rows for m in r["Mounts"]),
                                  inventory_complete=True)
        override = folder / "compose.run.json"
        write_json(override, self.run_override(plan, run_id))
        compose = compose_args(arm, override)
        resolved = json.loads(self.docker.call(*compose, "config", "--format", "json"))
        config = resolved["services"]
        require(resolved["name"] == PROJECT, "resolved_project_mismatch")
        require(config["app"]["image"] == app_identity(self.app_variant)[0],
                "resolved_app_image_mismatch")
        if self.app_variant == APP_V3:
            require(config["app"]["command"] == list(APP_V3_COMMAND),
                    "resolved_app_command_mismatch")
        if arm == "B":
            require(config["gateway"]["image"] == gateway_identity(self.gateway_variant)[0],
                    "resolved_gateway_image_mismatch")
        for key, spec in compose_override(plan, run_id)["volumes"].items():
            require(resolved["volumes"][key]["name"] == spec["name"], "resolved_volume_mismatch")
        require(resolved["volumes"]["mysql_data"]["name"] == REFERENCE_VOLUME, "resolved_db_volume_mismatch")
        db = services["db"]
        require(db["Id"] == REFERENCE_DB, "canonical_db_container_changed")
        validate_service(db, "db", arm, run_id, self.images, config["db"], running=False)
        verify_volume_set(self.docker, rows, plan, run_id, {"db": db})
        self.marker.verify()
        self.record_owned_start("db", db)
        self.docker.call("container", "start", db["Id"], timeout=60)
        wait_healthy(self.docker, db["Id"])
        redis_id = self.create_start(plan, run_id, config, compose, "redis", {"db"})
        self.snapshot(plan, run_id, config, {"db", "redis"})
        print(f"Group {arm}: Redis started; checking empty keyspace", flush=True)
        fresh = inspect_redis(self.docker, redis_id)
        require(set(fresh.key_counts) == set(range(16)), "fresh_database_count")
        validate_redis_state(fresh, previous_run_ids=tuple(self.previous_epochs))
        write_json(folder / "redis-before-app.json", asdict(fresh))
        self.create_start(plan, run_id, config, compose, "app", {"db", "redis"})
        names = {"db", "redis", "app"}
        if arm == "B":
            self.create_start(plan, run_id, config, compose, "gateway", names)
            names = names | {"gateway"}
        _, running, created = self.snapshot(plan, run_id, config, names)
        validate_created_volumes(plan, run_id, created)
        own_port, other_port = (18000, 18443) if arm == "A" else (18443, 18000)
        require(port_open(own_port) and not port_open(other_port), "loopback_boundary_mismatch")
        validate_runtime(arm, run_id, tuple(normalize(r) for r in running.values()),
                         expected_images={n: self.images[n] for n in names},
                         network_member_ids=tuple(r["Id"] for r in running.values()),
                         inventory_complete=True, other_running_containers=0,
                         opposing_port_closed=True, host_binding_verified=True,
                         lab_tls=self.tls_directory_for(arm) is not None,
                         gateway_variant=self.gateway_variant, app_variant=self.app_variant)
        print(f"Group {arm}: verifying runtime and canonical fixture", flush=True)
        fixture = fixture_readback(self.docker, running)
        _, after, _ = self.snapshot(plan, run_id, config, names)
        require(all(after[n]["Id"] == running[n]["Id"] and
                    after[n]["State"]["StartedAt"] == running[n]["State"]["StartedAt"] for n in names),
                "runtime_changed_during_readback")
        state = inspect_redis(self.docker, redis_id)
        require(set(state.key_counts) == set(range(16)), "fresh_database_count")
        validate_redis_state(state, previous_run_ids=tuple(self.previous_epochs), expected_run_id=fresh.run_id)
        self.previous_epochs.append(state.run_id)
        result = {"arm": arm, "run_id": run_id, "fixture": fixture, "redis_before_app": asdict(fresh),
                  "redis_after_app": asdict(state), "services": {n: asdict(normalize(r)) for n, r in after.items()},
                  "started_at": {n: r["State"]["StartedAt"] for n, r in after.items()},
                  "volumes": created, "own_port_open": True, "opposing_port_closed": True,
                  "workload_authorized": False}
        write_json(folder / "runtime-acceptance.json", result)
        self.before_stop(plan, run_id, folder, config, after, result)
        for service in ("gateway", "app", "redis", "db"):
            if service not in names:
                continue
            current = benchmark_rows(self.guard())[service]
            require(current["Id"] == after[service]["Id"], "stop_identity_changed")
            validate_service(current, service, arm, run_id, self.images, config[service], running=True,
                             tls_directory=self.tls_directory_for(arm),
                             gateway_variant=self.gateway_variant, app_variant=self.app_variant)
            self.docker.call("container", "stop", "--timeout", "60", current["Id"], timeout=75)
        final_rows = self.guard()
        require(not any(r["State"]["Running"] for r in final_rows), "containers_not_stopped")
        stopped = benchmark_rows(final_rows)
        exits = {n: stopped[n]["State"]["ExitCode"] for n in names}
        write_json(folder / "stopped.json", {"all_containers_stopped": True, "exit_codes": exits})
        require(all(code == 0 for code in exits.values()), "nonzero_shutdown_exit")
        require(not port_open(18000) and not port_open(18443), "benchmark_ports_not_closed")
        expected_new = {volume_name(run_id, p) for p in disposable_purposes(arm)}
        require(volume_inventory(self.docker) == self.original_names | expected_new,
                "volume_inventory_changed_unexpectedly")
        require(all(inspect_volume(self.docker, n) == v for n, v in self.original_metadata.items()),
                "original_volume_metadata_changed")
        self.after_stop(plan, run_id, folder, stopped)
        self.previous_run = run_id
        self.original_names = volume_inventory(self.docker)
        return result


def failure_diagnostic(exc):
    """Bounded failure metadata; never serialize exception args, paths or source lines."""
    known_files = {"fresh_state_acceptance.py", "runtime_inspector.py", "safety_guards.py",
                   "safety_state.py", "state_preparation.py", "fixture_contract.py",
                   "pilot_runner.py", "resource_collector.py", "lab_tls.py", "pilot_recovery.py",
                   "gateway_candidate.py", "app_candidate.py", "predecessor_receipt.py",
                   "waf_live_enforcement.py", "waf_live_contract.py",
                   "main_runner.py", "main_predecessor.py", "main_native.py", "main_plan.py"}
    frames = [{"file": Path(frame.f_code.co_filename).name, "line": lineno}
              for frame, lineno in traceback.walk_tb(exc.__traceback__)
              if Path(frame.f_code.co_filename).name in known_files]
    known_types = {"SafetyError", "KeyError", "TypeError", "ValueError", "OSError",
                   "FileNotFoundError", "FileExistsError", "PermissionError", "TimeoutError",
                   "TimeoutExpired", "JSONDecodeError", "UnicodeDecodeError", "KeyboardInterrupt"}
    kind = type(exc).__name__
    return {"exception_type": kind if kind in known_types else "OtherException", "frames": frames[-8:]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approve-fresh-state", action="store_true")
    args = parser.parse_args()
    directory = None
    try:
        require(args.approve_fresh_state, "fresh_state_not_approved")
        verify_inputs()
        root = validate_evidence_root(APPROVED_ROOT, ROOT, APPROVED_ROOT)
        reference_receipt(root)
        docker = Docker()
        require(not any(r["State"]["Running"] for r in docker.containers()), "containers_must_be_stopped")
        marker = RunMarker(root, ROOT, root, new_id())
        marker.acquire()
        directory = marker.create_run_directory()
        print(f"Evidence: {directory}", flush=True)
        batch = Acceptance(docker, marker, directory)
        a, b = batch.arm("A"), batch.arm("B")
        require(a["redis_after_app"]["run_id"] != b["redis_after_app"]["run_id"]
                and a["fixture"]["sha256"] == b["fixture"]["sha256"]
                and a["started_at"]["db"] != b["started_at"]["db"]
                and a["services"]["db"]["container_id"] == b["services"]["db"]["container_id"]
                and all(a["services"][n]["container_id"] != b["services"][n]["container_id"]
                        for n in ("redis", "app")), "ab_state_comparison_failed")
        summary = {"batch_id": marker.run_id, "live_09": "PASS", "live_10": "PASS",
                   "kind": "state_acceptance_no_workload",
                   "A": a["run_id"], "B": b["run_id"], "fixture_sha256": a["fixture"]["sha256"],
                   "workload_authorized": False, "development_restoration": "operator_pending"}
        write_json(directory / "summary.json", summary)
        files = sorted(p for p in directory.rglob("*") if p.is_file())
        lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(directory).as_posix()}"
                 for p in files]
        with (directory / "SHA256SUMS").open("x", encoding="ascii", newline="\n") as handle:
            handle.write("\n".join(lines) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        require((directory / "SHA256SUMS").read_text(encoding="ascii").splitlines() == lines
                and all(hashlib.sha256(p.read_bytes()).hexdigest() == line.split()[0]
                        for p, line in zip(files, lines)), "evidence_checksum_mismatch")
        marker.release(closed=True, restored=True)  # Restores this command's all-stopped entry state only.
        print(json.dumps(summary, indent=2))
        return 0
    except (Exception, KeyboardInterrupt) as exc:
        reason = str(exc) if isinstance(exc, SafetyError) else "fresh_state_operation_failed"
        diagnostic = failure_diagnostic(exc)
        if directory is not None:
            try:
                write_json(directory / "failure.json", {"reason": reason, "workload_authorized": False,
                                                        **diagnostic})
            except OSError:
                pass
        print(f"DENIED: {reason}; preserve state and evidence, do not retry")
        print(json.dumps(diagnostic, sort_keys=True), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
