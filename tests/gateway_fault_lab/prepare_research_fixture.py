"""Owner-approved synthetic fixture bootstrap for the isolated P2 Research lab."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
import uuid


ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = Path("D:/ASG-Benchmark/P2.3/application")
PROJECT = "asg-ml-research"
NETWORK = PROJECT + "_lab"
HEAD = "3bf8ef9f9dbf52a7306a24dda4f9a80b8db003fa"
COMPOSE_SHA = "cbce3392fd992d0c1367356785ae66417f7258cfbfa385a4a12bfbf41e79cc72"
FIXTURE_SHA = "6f85ed0e3c21e4b76e4c6b5a565a4e91e2f6afde11031e460a381191fea4b2f7"
BLOBS = {
    "safety_guards": "6d39c1c1a457ff657a529a71710daa20cb7d9eb0",
    "fixture_contract": "c949eb16e07912d93d978cf9a0c90a3e51c3eb23",
    "fixture_seeder": "d1f40f5ac3b8acb143a3d6fb38df2a864fdc1640",
}
IMAGES = {
    "db": "sha256:a81d043930e51745522bd5c430961cf8286f0a23f0a9a2a6e0108f7ea71b0902",
    "redis": "sha256:7b1753b4c5ad8458906c272a8132b8c15f5557b000379eb115fb239706a384b7",
    "app": "sha256:779a86cee7a090a3f42dabb4292ae1322b407efa0343262a91614706972d66ea",
}
MOUNTS = {"db": ("mysql_data", "/var/lib/mysql"), "redis": ("redis_data", "/data")}
COUNTS = {"Specialization": 4, "CustomUser": 12, "DoctorReg": 12, "Page": 1, "Appointment": 0}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def call(*args, stdin=None):
    result = subprocess.run(args, cwd=ROOT, input=stdin, capture_output=True, timeout=120)
    require(result.returncode == 0, "command_failed")
    return result.stdout


def docker(*args, stdin=None):
    return call("docker", "--context", "desktop-linux", *args, stdin=stdin)


def inspect(kind, *names):
    return json.loads(docker(kind, "inspect", *names))


def adapt_seeder(source):
    # The source is pinned before this transformation. Only namespace literals change.
    for old, new in (("asg_benchmark_fixture_v1", "asg_research_fixture_v1"),
                     ('"asg_benchmark"', '"asg_research"'),
                     ('"asg_bench"', '"asg_research"')):
        require(old in source, "seeder_namespace_changed")
        source = source.replace(old, new)
    require("asg_bench" not in source, "unexpected_benchmark_namespace")
    compile(source, "fixture_seeder.py", "exec")
    return source


def sources():
    require(call("git", "rev-parse", "HEAD").decode().strip() == HEAD, "source_head_changed")
    require(hashlib.sha256((ROOT / "docker-compose.research.yml").read_bytes()).hexdigest()
            == COMPOSE_SHA, "research_compose_changed")
    result = {}
    for name, expected in BLOBS.items():
        path = "tests/benchmark/harness/" + name + ".py"
        raw = call("git", "show", HEAD + ":" + path)
        blob = hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()
        require(blob == expected, "benchmark_source_identity_changed")
        result[name] = raw.decode("utf-8")
    result["fixture_seeder"] = adapt_seeder(result["fixture_seeder"])
    return result


def validate_container(service, row, network_id):
    labels = row["Config"]["Labels"]
    state = row["State"]
    host = row["HostConfig"]
    require(row["Name"] == "/" + PROJECT + "-" + service + "-1"
            and labels.get("com.docker.compose.project") == PROJECT
            and labels.get("com.docker.compose.service") == service
            and row["Image"] == IMAGES[service], "container_identity_mismatch")
    require(state["Running"] is True and state["Health"]["Status"] == "healthy"
            and not state["OOMKilled"] and row["RestartCount"] == 0, "container_unhealthy")
    require(not host.get("PortBindings") and not host.get("Privileged"),
            "unexpected_host_access")
    # Docker may represent Compose named volumes in HostConfig.Binds.
    # Accept only the exact service-owned volume and destination, with no extra options.
    binds = host.get("Binds")
    if binds is not None:
        require(type(binds) is list, "unexpected_bind_spec")
        if service in MOUNTS:
            key, destination = MOUNTS[service]
            expected = PROJECT + "_" + key + ":" + destination
            require(binds in ([], [expected], [expected + ":rw"]), "unexpected_bind_spec")
        else:
            require(not binds, "unexpected_bind_spec")
    nets = row["NetworkSettings"]["Networks"]
    require(set(nets) == {NETWORK} and nets[NETWORK]["NetworkID"] == network_id
            and bool(nets[NETWORK]["IPAddress"]), "container_network_mismatch")
    mounts = row["Mounts"]
    if service in MOUNTS:
        key, dest = MOUNTS[service]
        require(len(mounts) == 1 and mounts[0]["Type"] == "volume"
                and mounts[0]["Name"] == PROJECT + "_" + key
                and mounts[0]["Destination"] == dest and mounts[0]["RW"] is True,
                "container_mount_mismatch")
    else:
        require(not mounts, "unexpected_app_mount")


def snapshot():
    require(not any(k.startswith(("COMPOSE_", "P2_RESEARCH_")) or k in
                    {"DOCKER_HOST", "DOCKER_CONTEXT"} for k in os.environ), "environment_override")
    require(call("docker", "context", "show").decode().strip() == "desktop-linux", "wrong_context")
    context = json.loads(call("docker", "context", "inspect", "desktop-linux"))[0]
    require(context["Endpoints"]["docker"]["Host"] == "npipe:////./pipe/dockerDesktopLinuxEngine",
            "unexpected_docker_endpoint")
    network = inspect("network", NETWORK)[0]
    require(network["Internal"] is True and network["Driver"] == "bridge"
            and network["Labels"]["com.docker.compose.project"] == PROJECT,
            "network_identity_mismatch")
    ids = docker("ps", "-aq", "--filter", "label=com.docker.compose.project=" + PROJECT)
    ids = ids.decode().split()
    require(len(ids) == 3, "unexpected_research_container_count")
    rows = json.loads(docker("inspect", *ids))
    by_service = {r["Config"]["Labels"]["com.docker.compose.service"]: r for r in rows}
    require(set(by_service) == set(IMAGES), "unexpected_research_services")
    require(set(network["Containers"]) == {r["Id"] for r in rows}, "unexpected_network_members")
    for service, row in by_service.items():
        validate_container(service, row, network["Id"])
        if service in MOUNTS:
            name = PROJECT + "_" + MOUNTS[service][0]
            volume = inspect("volume", name)[0]
            require(volume["Driver"] == "local" and not volume.get("Options")
                    and volume["Labels"]["com.docker.compose.project"] == PROJECT,
                    "volume_identity_mismatch")
            attached = docker("ps", "-aq", "--no-trunc", "--filter", "volume=" + name)
            require(attached.decode().split() == [row["Id"]], "unexpected_volume_attachment")
    app_env = dict(x.split("=", 1) for x in by_service["app"]["Config"]["Env"])
    db_env = dict(x.split("=", 1) for x in by_service["db"]["Config"]["Env"])
    expected = {"DB_NAME": "asg_research", "DB_USER": "asg_research", "DB_HOST": "db",
                "DB_PORT": "3306", "REDIS_URL": "redis://redis:6379/1", "APP_ENV": "local",
                "DJANGO_SETTINGS_MODULE": "docappsystem.settings_local", "USE_S3": "False",
                "USE_DOTENV": "False", "DEBUG": "False", "TELEGRAM_BOT_TOKEN": "",
                "TELEGRAM_CHAT_ID": "", "LOGIN_ACCOUNTING_ENABLED": "false"}
    require(all(app_env.get(k) == v for k, v in expected.items()), "app_environment_mismatch")
    require(db_env.get("MYSQL_DATABASE") == "asg_research" and
            db_env.get("MYSQL_USER") == "asg_research" and bool(app_env.get("DB_PASSWORD"))
            and app_env["DB_PASSWORD"] == db_env.get("MYSQL_PASSWORD"), "database_env_mismatch")
    db = by_service["db"]
    return {"network_id": network["Id"],
            "db_ip": db["NetworkSettings"]["Networks"][NETWORK]["IPAddress"],
            "db_hostname": db["Config"]["Hostname"],
            "containers": {s: {"id": r["Id"], "started_at": r["State"]["StartedAt"]}
                           for s, r in by_service.items()}}


def validate_result(result):
    require(result.get("fixture_id") == "asg-synthetic-v1" and result.get("seed") == 20261203
            and result.get("counts") == COUNTS and result.get("sha256") == FIXTURE_SHA
            and result.get("database") == "asg_research"
            and result.get("committed_projection_verified") is True
            and result.get("operation") in {"seeded", "validated"}, "fixture_result_mismatch")


def execute():
    modules = sources()
    require(EVIDENCE.is_dir(), "evidence_directory_missing")
    before = snapshot()
    marker = EVIDENCE / ".research-fixture.lock"
    run_id = "fixture-" + uuid.uuid4().hex[:24]
    with marker.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(run_id + "\n")
    # Keep the marker on any failure: DB commit may already have happened.
    require(snapshot() == before, "runtime_changed_before_fixture")
    payload = ("import sys, types, json\n"
               f"for name, source in {modules!r}.items():\n"
               "    module = types.ModuleType(name)\n"
               "    sys.modules[name] = module\n"
               "    exec(compile(source, name + '.py', 'exec'), module.__dict__)\n"
               "try:\n"
               f"    result = sys.modules['fixture_seeder'].execute({before['db_ip']!r}, "
               f"{before['db_hostname']!r}, allow_seed=True)\n"
               "    print(json.dumps(result, sort_keys=True))\n"
               "except Exception:\n"
               "    print('fixture_operation_denied', file=sys.stderr)\n"
               "    sys.exit(1)\n")
    raw = docker("exec", "-i", before["containers"]["app"]["id"], "python", "-B", "-",
                 stdin=payload.encode("utf-8"))
    result = json.loads(raw)
    validate_result(result)
    require(snapshot() == before, "runtime_changed_after_fixture")
    receipt = {"kind": "research_fixture_maintenance", "run_id": run_id,
               "created_at_utc": datetime.now(timezone.utc).isoformat(), "source_head": HEAD,
               "compose_sha256": COMPOSE_SHA, "benchmark_blobs": BLOBS,
               "adapter_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               "container_ids": {s: r["id"] for s, r in before["containers"].items()},
               "fixture": result, "runtime_identity_unchanged": True,
               "dataset_eligible": False}
    path = EVIDENCE / (run_id + ".json")
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(receipt, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    marker.unlink()
    return {**receipt, "receipt_path": str(path)}


class ValidationTests(unittest.TestCase):
    def test_namespace(self):
        source = 'a = "asg_benchmark"\nb = "asg_bench"\nc = "asg_benchmark_fixture_v1"\n'
        self.assertEqual(adapt_seeder(source),
                         'a = "asg_research"\nb = "asg_research"\nc = "asg_research_fixture_v1"\n')

    def test_namespace_rejects_unknown(self):
        with self.assertRaises(ValueError):
            adapt_seeder('a = "asg_benchmark"\n')

    def test_result(self):
        result = {"fixture_id": "asg-synthetic-v1", "seed": 20261203, "counts": COUNTS,
                  "sha256": FIXTURE_SHA, "database": "asg_research", "operation": "seeded",
                  "committed_projection_verified": True}
        validate_result(result)
        for key, value in (("database", "asg_benchmark"), ("sha256", "bad"),
                           ("committed_projection_verified", False), ("counts", {})):
            with self.assertRaises(ValueError):
                validate_result({**result, key: value})

    def test_container(self):
        row = {"Name": "/" + PROJECT + "-app-1", "Image": IMAGES["app"],
               "Config": {"Labels": {"com.docker.compose.project": PROJECT,
                                     "com.docker.compose.service": "app"}},
               "State": {"Running": True, "Health": {"Status": "healthy"}, "OOMKilled": False},
               "RestartCount": 0, "HostConfig": {}, "Mounts": [],
               "NetworkSettings": {"Networks": {NETWORK: {"NetworkID": "n", "IPAddress": "ip"}}}}
        validate_container("app", row, "n")
        for key, value in (("Image", "wrong"), ("RestartCount", 1), ("Mounts", [{}]),
                           ("HostConfig", {"PortBindings": {"8000/tcp": [{}]}})):
            with self.assertRaises(ValueError):
                validate_container("app", {**row, key: value}, "n")
        with self.assertRaises(ValueError):
            validate_container("app", row, "wrong")


    def test_named_volume_bind_specs(self):
        for service, (key, destination) in MOUNTS.items():
            name = PROJECT + "_" + key
            spec = name + ":" + destination
            row = {"Name": "/" + PROJECT + "-" + service + "-1", "Image": IMAGES[service],
                   "Config": {"Labels": {"com.docker.compose.project": PROJECT,
                                         "com.docker.compose.service": service}},
                   "State": {"Running": True, "Health": {"Status": "healthy"}, "OOMKilled": False},
                   "RestartCount": 0,
                   "Mounts": [{"Type": "volume", "Name": name, "Destination": destination, "RW": True}],
                   "NetworkSettings": {"Networks": {NETWORK: {"NetworkID": "n", "IPAddress": "ip"}}}}
            for binds in (None, [], [spec], [spec + ":rw"]):
                validate_container(service, {**row, "HostConfig": {"Binds": binds}}, "n")
            for binds in (["/host/data:" + destination], ["other_volume:" + destination],
                          [spec + ":ro"], [spec + ":rw", "other:/extra"], spec):
                with self.assertRaisesRegex(ValueError, "unexpected_bind_spec"):
                    validate_container(service, {**row, "HostConfig": {"Binds": binds}}, "n")
            for host in ({"Binds": [spec], "Privileged": True},
                         {"Binds": [spec], "PortBindings": {"80/tcp": [{}]}}):
                with self.assertRaisesRegex(ValueError, "unexpected_host_access"):
                    validate_container(service, {**row, "HostConfig": host}, "n")
            for mounts in ([], [{**row["Mounts"][0], "Type": "bind"}],
                           [{**row["Mounts"][0], "RW": False}]):
                with self.assertRaisesRegex(ValueError, "container_mount_mismatch"):
                    validate_container(service, {**row, "HostConfig": {"Binds": [spec]},
                                                 "Mounts": mounts}, "n")

    def test_app_rejects_bind_specs(self):
        row = {"Name": "/" + PROJECT + "-app-1", "Image": IMAGES["app"],
               "Config": {"Labels": {"com.docker.compose.project": PROJECT,
                                     "com.docker.compose.service": "app"}},
               "State": {"Running": True, "Health": {"Status": "healthy"}, "OOMKilled": False},
               "RestartCount": 0, "Mounts": [],
               "NetworkSettings": {"Networks": {NETWORK: {"NetworkID": "n", "IPAddress": "ip"}}}}
        validate_container("app", {**row, "HostConfig": {"Binds": []}}, "n")
        with self.assertRaisesRegex(ValueError, "unexpected_bind_spec"):
            validate_container("app", {**row, "HostConfig": {"Binds": ["volume:/data:rw"]}}, "n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--approve-research-fixture", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(ValidationTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    try:
        print(json.dumps(execute(), indent=2, sort_keys=True))
        return 0
    except Exception as exc:
        # Never print Docker output, resolved environment, SQL, or secret-bearing exceptions.
        reason = str(exc) if type(exc) is ValueError and str(exc).replace("_", "").isalnum() else type(exc).__name__
        print("DENIED: " + reason, file=sys.stderr)
        print("Preserve the fixture marker and inspect before retrying.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
