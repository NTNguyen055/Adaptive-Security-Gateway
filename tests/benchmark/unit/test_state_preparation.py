"""Offline fixture and preparation checks; no Docker, Django or HTTP operations."""

from collections import Counter
from copy import deepcopy
from dataclasses import replace
import unittest

from fixture_contract import COUNTS, expected_fixture, fixture_digest, validate_fixture
from safety_guards import E1Plan, MIB, PROJECT, SafetyError, volume_name
from state_preparation import (
    REFERENCE_VOLUME, RedisState, compose_override, validate_created_volumes,
    validate_new_volume_names, validate_redis_state, validate_reference_volume,
)


RUN = "20261203T050000Z-1234567890abcdef"
PREVIOUS = "b" * 40
CURRENT = "a" * 40


class FixtureTests(unittest.TestCase):
    def test_counts_and_relationships(self):
        fixture = expected_fixture()
        self.assertEqual(validate_fixture(fixture)["counts"], COUNTS)
        self.assertEqual(sum(COUNTS.values()), 29)
        users = {row["username"] for row in fixture["CustomUser"]}
        self.assertEqual(len(users), 12)
        self.assertEqual({row["username"] for row in fixture["DoctorReg"]}, users)
        counts = Counter(row["specialization"] for row in fixture["DoctorReg"])
        self.assertEqual(dict(counts), {row["sname"]: 3 for row in fixture["Specialization"]})

    def test_safe_synthetic_accounts(self):
        for row in expected_fixture()["CustomUser"]:
            self.assertTrue(row["email"].endswith("@example.invalid"))
            self.assertTrue(row["profile_pic"])
            self.assertEqual(row["user_type"], "2")
            self.assertFalse(row["password_usable"])
            self.assertFalse(row["is_staff"])
            self.assertFalse(row["is_superuser"])
            self.assertEqual(row["groups"], [])
            self.assertEqual(row["user_permissions"], [])

    def test_digest_is_deterministic_and_order_independent(self):
        a, b = expected_fixture(), expected_fixture()
        for key in COUNTS:
            b[key].reverse()
        self.assertEqual(fixture_digest(a), fixture_digest(b))
        self.assertEqual(validate_fixture(a), validate_fixture(b))

    def test_unexpected_rows(self):
        for key in COUNTS:
            fixture = expected_fixture()
            fixture[key].append({})
            with self.subTest(model=key), self.assertRaises(SafetyError):
                validate_fixture(fixture)

    def test_same_counts_mutation(self):
        for key, field, value in (
            ("CustomUser", "email", "different@example.invalid"),
            ("CustomUser", "profile_pic", ""),
            ("CustomUser", "password_usable", True),
            ("CustomUser", "is_staff", True),
            ("CustomUser", "is_active", 1),
            ("DoctorReg", "username", "unlinked"),
            ("DoctorReg", "specialization", "other"),
            ("DoctorReg", "mobilenumber", "DUMMY99999"),
            ("Page", "aboutus", "changed"),
        ):
            fixture = expected_fixture()
            fixture[key][0][field] = value
            with self.subTest(model=key, field=field), self.assertRaises(SafetyError):
                validate_fixture(fixture)

    def test_schema_and_seed(self):
        for mutation in ({"seed": 0}, {"fixture_id": "other"}, {"extra": []}, {"Page": None}):
            with self.subTest(mutation=mutation), self.assertRaises(SafetyError):
                validate_fixture(dict(expected_fixture(), **mutation))

    def test_no_shared_mutable_fixture(self):
        fixture = expected_fixture()
        fixture["CustomUser"][0]["groups"].append("unexpected")
        self.assertEqual(expected_fixture()["CustomUser"][0]["groups"], [])


class VolumePlanTests(unittest.TestCase):
    def test_arm_specific_override(self):
        for arm, keys in (("A", {"redis_data"}),
                          ("B", {"redis_data", "gateway_logs", "gateway_audit"})):
            with self.subTest(arm=arm):
                override = compose_override(E1Plan(arm, "L2"), RUN)
                self.assertEqual(set(override), {"volumes"})
                self.assertEqual(set(override["volumes"]), keys)
                for entry in override["volumes"].values():
                    self.assertEqual(entry["driver"], "local")
                    self.assertEqual(entry["labels"]["asg.benchmark.run_id"], RUN)
                    self.assertNotIn("external", entry)
                    self.assertNotIn(REFERENCE_VOLUME, entry.values())

    def test_disabled_plan_and_invalid_run(self):
        for plan, run in ((E1Plan("A", "L3"), RUN), (E1Plan("B", "L2"), "../bad"),
                          (E1Plan("A", "L2", purpose="main", scenario="E2"), RUN)):
            with self.subTest(plan=plan), self.assertRaises(SafetyError):
                compose_override(plan, run)

    def test_new_names_and_conflicts(self):
        plan = E1Plan("B", "L2")
        flags = dict(existing_names=(REFERENCE_VOLUME,), attached_names=(), inventory_complete=True)
        validate_new_volume_names(plan, RUN, **flags)
        for change in ({"existing_names": (volume_name(RUN, "redis"),)},
                       {"attached_names": (volume_name(RUN, "gateway_audit"),)},
                       {"inventory_complete": False}):
            with self.subTest(change=change), self.assertRaises(SafetyError):
                validate_new_volume_names(plan, RUN, **dict(flags, **change))

    def test_reference_volume(self):
        volume = {"Name": REFERENCE_VOLUME, "Driver": "local", "Scope": "local", "Options": None,
                  "Labels": {"com.docker.compose.project": PROJECT,
                             "com.docker.compose.volume": "mysql_data"}}
        validate_reference_volume(volume)
        for change in ({"Name": "adaptive-security-local_mysql_data"}, {"Driver": "other"},
                       {"Options": {"device": "/unknown"}}, {"Labels": {}},
                       {"Labels": dict(volume["Labels"], **{"asg.benchmark.run_id": RUN})}):
            with self.subTest(change=change), self.assertRaises(SafetyError):
                validate_reference_volume(dict(volume, **change))

    def test_created_volume_inventory(self):
        plan = E1Plan("B", "L2")
        planned = compose_override(plan, RUN)["volumes"]
        actual = {}
        for key, value in planned.items():
            actual[key] = {"Name": value["name"], "Driver": "local", "Scope": "local", "Options": {},
                           "Labels": dict(value["labels"], **{"com.docker.compose.project": PROJECT,
                                                              "com.docker.compose.volume": key})}
        validate_created_volumes(plan, RUN, actual)
        missing = deepcopy(actual)
        del missing["redis_data"]
        wrong = deepcopy(actual)
        wrong["redis_data"]["Labels"]["asg.benchmark.run_id"] = "other"
        extra = dict(actual, mysql_data=actual["redis_data"])
        for volumes in (missing, wrong, extra):
            with self.assertRaises(SafetyError):
                validate_created_volumes(plan, RUN, volumes)


class RedisStateTests(unittest.TestCase):
    def setUp(self):
        self.state = RedisState(CURRENT, "PONG", 0, 1, "ok", 128 * MIB, "noeviction",
                                "everysec", {0: 0, 1: 0}, False)
        self.flags = {"previous_run_ids": (PREVIOUS,)}

    def test_fresh_state(self):
        validate_redis_state(self.state, **self.flags)

    def test_reused_or_changed_epoch(self):
        for state, flags in ((replace(self.state, run_id=PREVIOUS), self.flags),
                             (self.state, dict(self.flags, expected_run_id="c" * 40)),
                             (replace(self.state, run_id="unknown"), self.flags)):
            with self.assertRaises(SafetyError):
                validate_redis_state(state, **flags)

    def test_persistence_and_policy(self):
        for change in ({"ping": "NO"}, {"loading": 1}, {"aof_enabled": 0},
                       {"aof_last_write_status": "err"}, {"maxmemory": 64 * MIB},
                       {"maxmemory_policy": "allkeys-lru"}, {"appendfsync": "no"}):
            with self.subTest(change=change), self.assertRaises(SafetyError):
                validate_redis_state(replace(self.state, **change), **self.flags)

    def test_nonempty_or_incomplete_keyspace(self):
        for counts in ({0: 1, 1: 0}, {0: 0, 1: 1}, {0: 0, 1: 0, 2: 1}, {0: 0},
                       {0: 0, 1: -1}, {0: 0, 1: False}):
            with self.subTest(counts=counts), self.assertRaises(SafetyError):
                validate_redis_state(replace(self.state, key_counts=counts), **self.flags)

    def test_expected_health_cache(self):
        flags = dict(self.flags, expected_run_id=CURRENT)
        validate_redis_state(self.state, **flags)
        validate_redis_state(replace(self.state, key_counts={0: 0, 1: 1},
                                     db1_health_key_only=True), **flags)
        for change in ({"key_counts": {0: 0, 1: 1}}, {"key_counts": {0: 0, 1: 2}},
                       {"key_counts": {0: 1, 1: 1}, "db1_health_key_only": True}):
            with self.subTest(change=change), self.assertRaises(SafetyError):
                validate_redis_state(replace(self.state, **change), **flags)


if __name__ == "__main__":
    unittest.main()
