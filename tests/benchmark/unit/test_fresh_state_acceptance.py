"""Offline checks for the one-time fresh-state acceptance adapter."""

from copy import deepcopy
import errno
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from fixture_contract import expected_fixture, validate_fixture
from fresh_state_acceptance import (
    Acceptance, REFERENCE_DB, REFERENCE_EPOCH, REFERENCE_RUN, benchmark_rows,
    check_attachments, expected_bindings, expected_mounts, failure_diagnostic, port_open, reference_receipt,
    validate_fixture_result, validate_network, validate_previous_container,
    validate_service, write_json,
)
from safety_guards import E1Plan, IMAGE_IDS, IMAGE_REFS, NETWORK, PROJECT, SafetyError
from state_preparation import REFERENCE_VOLUME
from test_runtime_inspector import inventory, volume


RUN = "20261203T070000Z-1234567890abcdef"


def service_row(service, arm="A", running=True):
    rows, _, _, images = inventory()
    images.update(IMAGE_IDS)
    by_name = {r["Config"]["Labels"]["com.docker.compose.service"]: r for r in rows}
    row = deepcopy(by_name.get(service, by_name["app"]))
    row["Image"] = images[service]
    row["Config"]["Image"] = IMAGE_REFS[service]
    row["Config"]["Labels"]["com.docker.compose.service"] = service
    row["Id"] = {"db": REFERENCE_DB, "redis": "b" * 64, "app": "c" * 64, "gateway": "d" * 64}[service]
    row["Mounts"] = [{"Type": typ, "Name": name, "Destination": dst, "RW": rw,
                      "Source": f"/var/lib/docker/volumes/{name}/_data"}
                     for typ, name, dst, rw in expected_mounts(service, RUN)]
    ports = {container: [{"HostIp": host, "HostPort": str(port)}]
             for host, port, container in expected_bindings(arm, service)}
    row["HostConfig"]["PortBindings"] = ports
    row["NetworkSettings"]["Ports"] = ports if running else {}
    row["NetworkSettings"]["Networks"][NETWORK]["Aliases"] = [service]
    if service == "app":
        row["NetworkSettings"]["Networks"][NETWORK]["Aliases"].append("docapp_django")
    row["State"].update(Running=running, Status="running" if running else "created")
    config = {"environment": dict(item.split("=", 1) for item in row["Config"]["Env"])}
    if service == "redis":
        # Model the reviewed Redis Compose service: no environment block.
        config = {"command": ["redis-server", "--maxmemory", "128mb", "--maxmemory-policy",
                              "noeviction", "--save", "", "--appendonly", "yes", "--appendfsync", "everysec"]}
        row["Config"]["Cmd"] = list(config["command"])
    return row, images, config


class LoopbackProbeChecks(unittest.TestCase):
    def test_connected(self):
        with patch("fresh_state_acceptance.socket.create_connection") as connect:
            self.assertTrue(port_open(18000))
            connect.assert_called_once_with(("127.0.0.1", 18000), timeout=6)
            connect.return_value.__exit__.assert_called_once()

    def test_posix_refused(self):
        with patch("fresh_state_acceptance.socket.create_connection",
                   side_effect=ConnectionRefusedError(errno.ECONNREFUSED, "refused")):
            self.assertFalse(port_open(18000))

    def test_windows_refused_errno(self):
        with patch("fresh_state_acceptance.socket.create_connection",
                   side_effect=ConnectionRefusedError(10061, "refused")):
            self.assertFalse(port_open(18443))

    def test_windows_refused_winerror(self):
        error = OSError("refused")
        error.winerror = 10061
        with patch("fresh_state_acceptance.socket.create_connection", side_effect=error):
            self.assertFalse(port_open(18443))

    def test_timeout_remains_inconclusive(self):
        for error in (TimeoutError("timed out"), OSError(10060, "timed out")):
            with self.subTest(error=error), patch(
                "fresh_state_acceptance.socket.create_connection", side_effect=error
            ):
                with self.assertRaisesRegex(SafetyError, "loopback_port_probe_inconclusive.*port=18000"):
                    port_open(18000)

    def test_unknown_error_diagnostics_redacted(self):
        error = OSError(errno.EACCES, "private diagnostic sentinel")
        with patch("fresh_state_acceptance.socket.create_connection", side_effect=error):
            with self.assertRaises(SafetyError) as caught:
                port_open(18443)
        message = str(caught.exception)
        self.assertIn("loopback_port_probe_inconclusive", message)
        self.assertIn("port=18443", message)
        self.assertIn("outcome=socket_error", message)
        self.assertIn(f"errno={errno.EACCES}", message)
        self.assertNotIn("private diagnostic sentinel", message)


class RuntimeChecks(unittest.TestCase):
    def test_redis_omitted_environment(self):
        for running in (False, True):
            row, images, config = service_row("redis", running=running)
            self.assertNotIn("environment", config)
            validate_service(row, "redis", "A", RUN, images, config, running=running)

    def test_required_environment_missing_or_empty(self):
        for service in ("db", "app", "gateway"):
            for value in (None, {}):
                with self.subTest(service=service, value=value):
                    row, images, config = service_row(service)
                    if value is None:
                        config.pop("environment")
                    else:
                        config["environment"] = value
                    with self.assertRaisesRegex(SafetyError, "fresh_environment_contract"):
                        validate_service(row, service, "A", RUN, images, config, running=True)

    def test_invalid_environment_shape(self):
        for value in (None, [], {"TEST": None}):
            row, images, config = service_row("redis", running=False)
            config["environment"] = value
            with self.assertRaisesRegex(SafetyError, "fresh_environment_contract"):
                validate_service(row, "redis", "A", RUN, images, config, running=False)

    def test_declared_redis_environment_still_checked(self):
        row, images, config = service_row("redis", running=False)
        config["environment"] = {"BENCH_TEST_ENV": "expected"}
        with self.assertRaisesRegex(SafetyError, "fresh_effective_environment"):
            validate_service(row, "redis", "A", RUN, images, config, running=False)

    def test_redis_command_required_and_exact(self):
        row, images, config = service_row("redis", running=False)
        with self.assertRaisesRegex(SafetyError, "fresh_redis_command_contract"):
            validate_service(row, "redis", "A", RUN, images, {}, running=False)
        row["Config"]["Cmd"] = ["redis-server"]
        with self.assertRaisesRegex(SafetyError, "fresh_effective_command"):
            validate_service(row, "redis", "A", RUN, images, config, running=False)

    def test_failure_diagnostic_redacted(self):
        try:
            raise KeyError("secret-sentinel")
        except KeyError as exc:
            diagnostic = failure_diagnostic(exc)
        self.assertEqual(diagnostic["exception_type"], "KeyError")
        self.assertNotIn("secret-sentinel", json.dumps(diagnostic))
        row, images, config = service_row("app")
        config.pop("environment")
        try:
            validate_service(row, "app", "A", RUN, images, config, running=True)
        except SafetyError as exc:
            diagnostic = failure_diagnostic(exc)
        self.assertEqual(diagnostic["exception_type"], "SafetyError")
        self.assertIn("fresh_state_acceptance.py", {frame["file"] for frame in diagnostic["frames"]})

    def test_treatment_mounts_and_ports(self):
        for arm in ("A", "B"):
            for service in ("db", "redis", "app", "gateway"):
                for running in (True, False):
                    row, images, config = service_row(service, arm, running)
                    with self.subTest(arm=arm, service=service, running=running):
                        validate_service(row, service, arm, RUN, images, config, running=running)

    def test_wrong_port_and_mount_denied(self):
        for mutate in (
            lambda r: r["HostConfig"]["PortBindings"].clear(),
            lambda r: r["NetworkSettings"]["Ports"].update({"8000/tcp": [
                {"HostIp": "0.0.0.0", "HostPort": "18000"}]}),
            lambda r: r["Mounts"].append({"Type": "bind", "Destination": "/app", "RW": True}),
        ):
            row, images, config = service_row("app")
            mutate(row)
            with self.assertRaises(SafetyError):
                validate_service(row, "app", "A", RUN, images, config, running=True)

    def test_image_environment_and_privilege_denied(self):
        for mutate in (
            lambda r: r.update(Image="sha256:" + "f" * 64),
            lambda r: r["Config"]["Env"].remove("DB_NAME=asg_benchmark"),
            lambda r: r["HostConfig"].update(Privileged=True),
            lambda r: r.update(RestartCount=1),
            lambda r: r["State"].update(OOMKilled=True),
        ):
            row, images, config = service_row("app")
            mutate(row)
            with self.assertRaises(SafetyError):
                validate_service(row, "app", "A", RUN, images, config, running=True)

    def test_network_members_and_aliases(self):
        rows = {n: service_row(n)[0] for n in ("db", "redis", "app")}
        network = {"Name": NETWORK, "Driver": "bridge", "Labels": {
            "com.docker.compose.project": PROJECT, "com.docker.compose.network": "lab"},
            "Containers": {r["Id"]: {} for r in rows.values()}}
        validate_network(network, rows)
        rows["app"]["NetworkSettings"]["Networks"][NETWORK]["Aliases"].append("db")
        with self.assertRaisesRegex(SafetyError, "fresh_dependency_alias"):
            validate_network(network, rows)
        rows["app"]["NetworkSettings"]["Networks"][NETWORK]["Aliases"].remove("db")
        network["Containers"]["f" * 64] = {}
        with self.assertRaisesRegex(SafetyError, "fresh_network_membership"):
            validate_network(network, rows)

    def test_foreign_running_and_duplicate_denied(self):
        row = service_row("app")[0]
        other = deepcopy(row)
        other["Config"]["Labels"]["com.docker.compose.project"] = "development"
        with self.assertRaisesRegex(SafetyError, "foreign_container_running"):
            benchmark_rows([row, other])
        with self.assertRaisesRegex(SafetyError, "unexpected_benchmark_container"):
            benchmark_rows([row, deepcopy(row)])

    def test_volume_attachments_include_stopped_containers(self):
        db = service_row("db")[0]
        meta = volume(REFERENCE_VOLUME, "mysql_data")
        check_attachments([db], {REFERENCE_VOLUME: meta}, {REFERENCE_VOLUME: db["Id"]})
        other = deepcopy(db)
        other["Id"] = "f" * 64
        other["State"]["Running"] = False
        with self.assertRaisesRegex(SafetyError, "unexpected_volume_attachment"):
            check_attachments([db, other], {REFERENCE_VOLUME: meta}, {REFERENCE_VOLUME: db["Id"]})
        other["Mounts"][0].update(Type="bind", Name="", Source=meta["Mountpoint"] + "/subdir")
        with self.assertRaisesRegex(SafetyError, "unexpected_volume_attachment"):
            check_attachments([db, other], {REFERENCE_VOLUME: meta}, {REFERENCE_VOLUME: db["Id"]})

    def test_replacement_only_known_stopped_container(self):
        row, images, _ = service_row("redis", running=False)
        row["State"]["Status"] = "exited"
        validate_previous_container(row, "redis", images, RUN)
        with self.assertRaisesRegex(SafetyError, "replacement_mount_mismatch"):
            validate_previous_container(row, "redis", images, None)
        row["State"]["Running"] = True
        with self.assertRaisesRegex(SafetyError, "replacement_identity_mismatch"):
            validate_previous_container(row, "redis", images, RUN)


class LifecycleChecks(unittest.TestCase):
    def setup_adapter(self):
        adapter = Acceptance.__new__(Acceptance)
        db, images, _ = service_row("db")
        redis, _, config = service_row("redis", running=False)
        adapter.docker = Mock()
        adapter.marker = Mock()
        adapter.images = images
        adapter.previous_run = None
        adapter.snapshot = Mock(return_value=({"db": db}, {"db": db}, {}))
        adapter.guard = Mock(return_value=[db, redis])
        return adapter, redis, config

    def test_create_checks_before_start(self):
        adapter, redis, config = self.setup_adapter()
        with patch("fresh_state_acceptance.verify_volume_set", side_effect=SafetyError("ownership")):
            with self.assertRaisesRegex(SafetyError, "ownership"):
                adapter.create_start(E1Plan("A", "L2"), RUN, {"redis": config}, ["compose"], "redis", {"db"})
        self.assertEqual(adapter.docker.call.call_count, 1)
        self.assertIn("--no-start", adapter.docker.call.call_args.args)
        self.assertNotIn("start", adapter.docker.call.call_args.args)

    def test_create_then_start_exact_container(self):
        adapter, redis, config = self.setup_adapter()
        with patch("fresh_state_acceptance.verify_volume_set"), patch("fresh_state_acceptance.wait_healthy"):
            result = adapter.create_start(E1Plan("A", "L2"), RUN, {"redis": config},
                                          ["compose"], "redis", {"db"})
        self.assertEqual(result, redis["Id"])
        self.assertEqual(adapter.docker.call.call_args.args, ("container", "start", redis["Id"]))

    def test_reference_receipt_and_fixture_digest(self):
        fixture = {**validate_fixture(expected_fixture()), "operation": "validated", "database": "asg_benchmark",
                   "committed_projection_verified": True}
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / REFERENCE_RUN
            path.mkdir()
            receipt = {"run_id": REFERENCE_RUN, "redis_run_id": REFERENCE_EPOCH,
                       "container_ids": {"db": REFERENCE_DB}, "kind": "fixture_maintenance", "fixture": fixture}
            write_json(path / "fixture-maintenance.json", receipt)
            self.assertEqual(reference_receipt(root), receipt)
            with self.assertRaises(FileExistsError):
                write_json(path / "fixture-maintenance.json", receipt)
        fixture["sha256"] = "0" * 64
        with self.assertRaisesRegex(SafetyError, "fixture_readback_mismatch"):
            validate_fixture_result(fixture)


if __name__ == "__main__":
    unittest.main()
