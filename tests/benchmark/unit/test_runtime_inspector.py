"""Offline runtime adapter and fixture bootstrap contract tests."""

from copy import deepcopy
from itertools import permutations
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from fixture_contract import COUNTS, expected_fixture, fixture_digest
from fixture_seeder import database_identity, insert_fixture, project_fixture, seed_or_validate
from runtime_inspector import (
    Docker, HEALTH_KEY, fixture_payload, info_fields, inspect_redis, key_counts,
    normalize, validate_maintenance,
)
from safety_guards import IMAGE_REFS, NETWORK, PROJECT, SafetyError
from state_preparation import REFERENCE_VOLUME, validate_redis_state


def volume(name, key):
    return {"Name": name, "Driver": "local", "Scope": "local", "Options": None,
            "Mountpoint": f"/var/lib/docker/volumes/{name}/_data",
            "Labels": {"com.docker.compose.project": PROJECT, "com.docker.compose.volume": key}}


def inventory():
    volumes = {REFERENCE_VOLUME: volume(REFERENCE_VOLUME, "mysql_data"),
               f"{PROJECT}_redis_data": volume(f"{PROJECT}_redis_data", "redis_data")}
    images = {name: "sha256:" + char * 64 for name, char in (("db", "a"), ("redis", "b"), ("app", "c"))}
    rows = []
    for index, service in enumerate(images, 1):
        mounts = []
        if service != "app":
            key = REFERENCE_VOLUME if service == "db" else f"{PROJECT}_redis_data"
            mounts.append({"Type": "volume", "Name": key, "Source": volumes[key]["Mountpoint"],
                           "Destination": "/var/lib/mysql" if service == "db" else "/data", "RW": True})
        env = []
        if service == "db":
            env = ["MYSQL_DATABASE=asg_benchmark", "MYSQL_USER=asg_bench", "MYSQL_PASSWORD=fake"]
        if service == "app":
            env = ["APP_ENV=local", "DJANGO_SETTINGS_MODULE=docappsystem.settings_local",
                   "USE_DOTENV=False", "USE_S3=False", "DEBUG=False", "DB_NAME=asg_benchmark",
                   "DB_USER=asg_bench", "DB_HOST=db", "DB_PORT=3306", "REDIS_URL=redis://redis:6379/1",
                   "LOGIN_ACCOUNTING_ENABLED=false", "TELEGRAM_BOT_TOKEN=", "TELEGRAM_CHAT_ID=",
                   "DB_PASSWORD=fake"]
        rows.append({"Id": str(index) * 64, "Image": images[service], "RestartCount": 0,
                     "Config": {"Image": IMAGE_REFS[service], "Env": env, "Hostname": f"host-{index}",
                                "Labels": {"com.docker.compose.project": PROJECT,
                                           "com.docker.compose.service": service}},
                     "State": {"Running": True, "Status": "running", "OOMKilled": False,
                               "Health": {"Status": "healthy"}}, "Mounts": mounts,
                     "HostConfig": {"Privileged": False, "NetworkMode": NETWORK, "PortBindings": {}},
                     "NetworkSettings": {"Ports": {}, "Networks": {NETWORK: {
                         "Aliases": [service], "IPAddress": f"172.22.0.{index + 1}"}}}})
    network = {"Name": NETWORK, "Driver": "bridge", "Labels": {
        "com.docker.compose.project": PROJECT, "com.docker.compose.network": "lab"},
        "Containers": {r["Id"]: {} for r in rows}}
    return rows, network, volumes, images


class MaintenanceTests(unittest.TestCase):
    def test_valid_maintenance(self):
        self.assertEqual(set(validate_maintenance(*inventory())), {"db", "redis", "app"})

    def test_normalize_ports(self):
        rows, *_ = inventory()
        rows[2]["NetworkSettings"]["Ports"] = {"8000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18000"}]}
        self.assertEqual(normalize(rows[2]).bindings, (("127.0.0.1", 18000, "8000/tcp"),))

    def test_normalize_mount_order(self):
        rows, *_ = inventory()
        row = rows[0]
        row["Mounts"] = [
            {"Type": "volume", "Name": "logs", "Destination": "/logs", "RW": True},
            {"Type": "volume", "Name": "audit", "Destination": "/audit", "RW": True},
            {"Type": "bind", "Destination": "/tls", "RW": False},
        ]
        expected = normalize(row)
        for order in permutations(row["Mounts"]):
            with self.subTest(order=order):
                current = deepcopy(row)
                current["Mounts"] = list(order)
                self.assertEqual(normalize(current), expected)

    def test_normalize_mount_changes_remain_visible(self):
        rows, *_ = inventory()
        row = rows[0]
        row["Mounts"].append({"Type": "bind", "Destination": "/tls", "RW": False})
        expected = normalize(row)
        for key, value in (("Type", "volume"), ("Name", "other"),
                           ("Destination", "/other"), ("RW", True)):
            current = deepcopy(row)
            current["Mounts"][1][key] = value
            with self.subTest(key=key):
                self.assertNotEqual(normalize(current), expected)
        current = deepcopy(row)
        current["Mounts"].append(deepcopy(current["Mounts"][0]))
        self.assertNotEqual(normalize(current), expected)
        current["Mounts"].pop(0)
        current["Mounts"].pop(0)
        self.assertNotEqual(normalize(current), expected)

    def test_runtime_denials(self):
        for mutation in (
            lambda r, n, v, i: r[2]["Config"]["Labels"].update({"com.docker.compose.project": "dev"}),
            lambda r, n, v, i: r[2].update(Image="sha256:" + "d" * 64),
            lambda r, n, v, i: r[2].update(RestartCount=1),
            lambda r, n, v, i: r[2]["State"].update(OOMKilled=True),
            lambda r, n, v, i: r[2]["HostConfig"].update(Privileged=True),
            lambda r, n, v, i: r[2]["HostConfig"].update(PortBindings={"8000/tcp": [{}]}),
            lambda r, n, v, i: r[2]["Config"]["Env"].append("DB_NAME=dev"),
            lambda r, n, v, i: r[2]["Config"]["Env"].remove("USE_DOTENV=False"),
            lambda r, n, v, i: n["Containers"].update({"f" * 64: {}}),
            lambda r, n, v, i: r[2]["NetworkSettings"]["Networks"][NETWORK]["Aliases"].append("db"),
            lambda r, n, v, i: v[REFERENCE_VOLUME]["Labels"].update({"com.docker.compose.project": "dev"}),
        ):
            data = inventory()
            mutation(*data)
            with self.subTest(mutation=mutation), self.assertRaises(SafetyError):
                validate_maintenance(*data)

    def test_stopped_foreign_attachment_denied(self):
        rows, network, volumes, images = inventory()
        foreign = deepcopy(rows[0])
        foreign["Id"] = "f" * 64
        foreign["State"]["Running"] = False
        foreign["State"]["Status"] = "exited"
        rows.append(foreign)
        with self.assertRaisesRegex(SafetyError, "foreign_reference_volume_attachment"):
            validate_maintenance(rows, network, volumes, images)

    def test_other_running_container_denied(self):
        rows, network, volumes, images = inventory()
        foreign = deepcopy(rows[2])
        foreign["Id"] = "f" * 64
        rows.append(foreign)
        with self.assertRaisesRegex(SafetyError, "maintenance_service_set_mismatch"):
            validate_maintenance(rows, network, volumes, images)

    def test_inspect_command_no_shell_and_error_redacted(self):
        with patch("runtime_inspector.subprocess.run") as run:
            run.return_value = SimpleNamespace(returncode=1, stdout="secret", stderr="secret")
            with self.assertRaisesRegex(SafetyError, "^docker_command_failed$"):
                Docker._call(["context", "show"])
            self.assertEqual(run.call_args.args[0], ["docker", "context", "show"])
            self.assertIs(run.call_args.kwargs["shell"], False)

    def test_inventory_change_denied(self):
        docker = Docker.__new__(Docker)
        docker.call = Mock(side_effect=["a" * 64, "b" * 64])
        docker.inspect = Mock(return_value=[{"Id": "a" * 64}])
        with self.assertRaisesRegex(SafetyError, "container_inventory_changed"):
            docker.containers()


class FixtureTests(unittest.TestCase):
    @staticmethod
    def empty():
        doc = expected_fixture()
        for model in COUNTS:
            doc[model] = []
        return doc

    def test_empty_seed_and_verify(self):
        read = Mock(side_effect=[self.empty(), expected_fixture()])
        insert = Mock()
        result = seed_or_validate(read, insert, allow_seed=True)
        insert.assert_called_once_with(expected_fixture())
        self.assertEqual(result["operation"], "seeded")
        self.assertEqual(result["sha256"], fixture_digest(expected_fixture()))

    def test_exact_fixture_is_idempotent(self):
        insert = Mock()
        result = seed_or_validate(expected_fixture, insert, allow_seed=True)
        self.assertEqual(result["operation"], "validated")
        insert.assert_not_called()

    def test_empty_validation_and_partial_seed_denied(self):
        partial = self.empty()
        partial["Specialization"] = expected_fixture()["Specialization"]
        for doc, flag in ((self.empty(), False), (partial, True)):
            insert = Mock()
            with self.subTest(flag=flag), self.assertRaises(SafetyError):
                seed_or_validate(lambda: doc, insert, allow_seed=flag)
            insert.assert_not_called()

    def test_postinsert_wrong_fixture_denied(self):
        bad = expected_fixture()
        bad["CustomUser"][0]["is_superuser"] = True
        with self.assertRaises(SafetyError):
            seed_or_validate(Mock(side_effect=[self.empty(), bad]), Mock(), allow_seed=True)

    def test_real_projection_semantics_mock(self):
        doc = expected_fixture()
        models = {name: Mock() for name in COUNTS}
        for name, count in COUNTS.items():
            models[name].objects.count.return_value = count
        for name in ("Specialization", "Page"):
            models[name].objects.values.return_value = doc[name]
        users = {}
        for row in doc["CustomUser"]:
            user = SimpleNamespace(**{k: v for k, v in row.items() if k not in (
                "profile_pic", "password_usable", "last_login_present", "groups", "user_permissions")})
            user.profile_pic = SimpleNamespace(name=row["profile_pic"])
            user.last_login = None
            user.has_usable_password = Mock(return_value=False)
            user.groups = Mock()
            user.user_permissions = Mock()
            user.groups.values_list.return_value = []
            user.user_permissions.values_list.return_value = []
            users[user.username] = user
        models["CustomUser"].objects.all.return_value = list(users.values())
        doctors = [SimpleNamespace(admin=users[r["username"]],
                                   specialization_id=SimpleNamespace(sname=r["specialization"]),
                                   mobilenumber=r["mobilenumber"]) for r in doc["DoctorReg"]]
        models["DoctorReg"].objects.select_related.return_value = doctors
        self.assertEqual(fixture_digest(project_fixture(models)), fixture_digest(doc))
        doctors[0].admin = None
        with self.assertRaisesRegex(SafetyError, "fixture_relation_missing"):
            project_fixture(models)

    def test_insert_uses_unusable_password_and_relationships(self):
        models = {name: Mock() for name in COUNTS}
        user = models["CustomUser"].return_value
        insert_fixture(models, expected_fixture())
        self.assertEqual(models["CustomUser"].call_count, 12)
        self.assertEqual(user.set_unusable_password.call_count, 12)
        self.assertEqual(user.save.call_count, 12)
        self.assertEqual(models["DoctorReg"].objects.create.call_count, 12)
        models["Appointment"].objects.create.assert_not_called()

    def test_database_identity(self):
        connection = MagicMock()
        cursor = connection.cursor.return_value.__enter__.return_value
        cursor.fetchone.return_value = ("asg_benchmark", "asg_bench@%", "expected")
        database_identity(connection, "expected")
        cursor.fetchone.return_value = ("development", "asg_bench@%", "expected")
        with self.assertRaises(SafetyError):
            database_identity(connection, "expected")

    def test_payload_compiles(self):
        source = fixture_payload("172.22.0.2", "expected", False)
        compile(source, "<stdin>", "exec")
        self.assertIn("allow_seed=False", source)


class RedisTests(unittest.TestCase):
    def test_info_and_keyspace(self):
        self.assertEqual(info_fields("# Server\r\nrun_id:abc\r\n"), {"run_id": "abc"})
        self.assertEqual(key_counts("# Keyspace\ndb1:keys=1,expires=1,avg_ttl=1234,subexpiry=0", 2),
                         {0: 0, 1: 1})

    def test_invalid_keyspace(self):
        for raw in ("", "ERR", "# Keyspace\ndb9:keys=1,expires=1,avg_ttl=0",
                    "# Keyspace\ndb0:keys=1,expires=2,avg_ttl=0",
                    "# Keyspace\ndb0:keys=1,expires=0,avg_ttl=0\ndb0:keys=2,expires=0,avg_ttl=0"):
            with self.subTest(raw=raw), self.assertRaises(SafetyError):
                key_counts(raw, 2)

    def test_redis_inspection_and_fresh_predicate(self):
        docker = Mock()
        epoch = "a" * 40
        server = "# Server\nrun_id:" + epoch
        keyspace = "# Keyspace\ndb1:keys=1,expires=1,avg_ttl=1000"
        docker.call.side_effect = ["databases\n16\nmaxmemory\n134217728\nmaxmemory-policy\nnoeviction\n"
                                   "appendfsync\neverysec", server, keyspace, "0", "1\n1", keyspace,
                                   "# Persistence\nloading:0\naof_enabled:1\naof_last_write_status:ok\n"
                                   "aof_last_bgrewrite_status:ok", "PONG", server]
        state = inspect_redis(docker, "b" * 64)
        validate_redis_state(state, previous_run_ids=(), expected_run_id=epoch)
        self.assertEqual(len(state.key_counts), 16)
        self.assertTrue(state.db1_health_key_only)
        self.assertIn(HEALTH_KEY, docker.call.call_args_list[4].args)

    def test_redis_snapshot_drift_denied(self):
        docker = Mock()
        server = "# Server\nrun_id:" + "a" * 40
        docker.call.side_effect = ["databases\n16\nmaxmemory\n134217728\nmaxmemory-policy\nnoeviction\n"
                                   "appendfsync\neverysec", server] + ["# Keyspace", "1", "0\n0",
                                                                        "# Keyspace"] * 3
        with self.assertRaisesRegex(SafetyError, "redis_snapshot_incoherent"):
            inspect_redis(docker, "b" * 64)


if __name__ == "__main__":
    unittest.main()
