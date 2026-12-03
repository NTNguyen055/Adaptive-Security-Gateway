"""Offline safety tests. No Docker, network requests or real lab evidence paths."""

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from safety_guards import (
    DOCKER_ENDPOINT, GIB, IMAGE_IDS, IMAGE_REFS, MIB, NETWORK, PROJECT, E1Plan,
    SafetyError, ServiceEvidence, target_url, validate_attempts, validate_docker_context,
    validate_environment, validate_plan, validate_retirement, validate_run_id,
    validate_runtime, validate_target, validate_volume, volume_name,
)
from safety_state import (
    ResourcePolicy, ResourceSample, RunMarker, validate_evidence_root,
)


RUN = "20261203T050000Z-1234567890abcdef"
OTHER = "20261203T050001Z-abcdef1234567890"


class TargetTests(unittest.TestCase):
    def test_exact_routes(self):
        for arm in ("A", "B"):
            for route in ("R01", "R02", "R03"):
                with self.subTest(arm=arm, route=route):
                    validate_target(arm, route, "GET", target_url(arm, route))

    def test_wrong_targets(self):
        for url in (
            "http://localhost:18000/", "https://127.0.0.1:18000/",
            "http://127.0.0.1:18443/", "http://127.1:18000/",
            "http://127.0.0.1:18000/?q=x", "http://127.0.0.1:18000/#x",
            "http://127.0.0.1:18000/../", "http://127.0.0.1:18000//",
            "http://127.0.0.1:18000/%2e/", "http://u@127.0.0.1:18000/",
            "http://127.0.0.1:19090/", "https://example.invalid/",
            "http://127.0.0.1:18000/health/",
        ):
            with self.subTest(url=url), self.assertRaises(SafetyError):
                validate_target("A", "R01", "GET", url)

    def test_wrong_method_and_route(self):
        for arm, route, method in (("C0", "R01", "GET"), ("A", "R04", "GET"),
                                   ("B", "R01", "POST"), ("B", "R01", "HEAD")):
            with self.subTest(arm=arm, route=route, method=method), self.assertRaises(SafetyError):
                validate_target(arm, route, method, "https://127.0.0.1:18443/")

    def test_environment_overrides(self):
        for key in ("http_proxy", "HTTPS_PROXY", "ALL_PROXY", "no_proxy", "K6_OUT",
                    "K6_VUS", "K6_INSECURE_SKIP_TLS_VERIFY", "DOCKER_HOST", "DOCKER_CONTEXT",
                    "COMPOSE_PROFILES", "COMPOSE_FILE", "BENCH_SECRET_KEY", "DOCKER_CONFIG"):
            with self.subTest(key=key), self.assertRaisesRegex(SafetyError, "environment_override"):
                validate_environment({key: ""})
        validate_environment({"PATH": "synthetic"})

    def test_docker_context(self):
        validate_docker_context("desktop-linux", DOCKER_ENDPOINT)
        for context, endpoint in (("default", DOCKER_ENDPOINT), ("desktop-linux", "tcp://host:2375"),
                                  ("desktop-linux", "ssh://host"), ("desktop-linux", "")):
            with self.subTest(context=context, endpoint=endpoint), self.assertRaises(SafetyError):
                validate_docker_context(context, endpoint)


class BudgetTests(unittest.TestCase):
    def test_pilot_budget(self):
        self.assertEqual(validate_plan(E1Plan("A", "L2")), 180)
        self.assertEqual(validate_plan(E1Plan("B", "L2")), 180)

    def test_disabled_scenarios(self):
        for change in ({"purpose": "main"}, {"level": "L1"}, {"level": "L3"},
                       {"scenario": "E2"}, {"scenario": "E3"}, {"scenario": "E4"},
                       {"scenario": "E5"}, {"arm": "D"}):
            with self.subTest(change=change), self.assertRaises(SafetyError):
                validate_plan(replace(E1Plan("A", "L2"), **change))

    def test_bounds(self):
        for change in ({"warmup_s": 61}, {"measurement_s": 121}, {"warmup_vus": 0},
                       {"warmup_vus": 29}, {"measurement_vus": True}, {"watchdog_s": 241},
                       {"watchdog_s": 179}, {"request_timeout_s": 11}, {"drain_s": 16},
                       {"readiness_probes": 11}, {"generator_count": 2}, {"redirects": 1},
                       {"retries": 1}, {"proxy": True}, {"external_output": True},
                       {"embedded_resources": True}, {"insecure_tls": True}, {"monitoring": True}):
            with self.subTest(change=change), self.assertRaises(SafetyError):
                validate_plan(replace(E1Plan("B", "L2"), **change))

    def test_attempt_watchdog_boundary(self):
        plan = E1Plan("A", "L2")
        validate_attempts(plan, 180, 239.9)
        for attempts, elapsed in ((181, 1), (0, 240), (-1, 0), (True, 1), (1, float("nan")),
                                  (1, -1), (1, float("inf"))):
            with self.subTest(attempts=attempts, elapsed=elapsed), self.assertRaises(SafetyError):
                validate_attempts(plan, attempts, elapsed)


class VolumeTests(unittest.TestCase):
    def setUp(self):
        self.volume = {
            "Name": volume_name(RUN, "redis"), "Driver": "local", "Scope": "local", "Options": None,
            "Labels": {"com.docker.compose.project": PROJECT, "com.docker.compose.volume": "redis_data",
                       "asg.benchmark.run_id": RUN, "asg.benchmark.purpose": "redis"},
        }
        self.flags = dict(compose_key="redis_data", attached_ids=(), inventory_complete=True,
                          stopped=True, archived=True, hashes_verified=True, backup_verified=True,
                          owner_approved=True)

    def test_owned_volume(self):
        validate_volume(self.volume, RUN, "redis", compose_key="redis_data")
        validate_retirement(self.volume, RUN, "redis", **self.flags)

    def test_protected_and_foreign_volumes(self):
        for name in ("adaptive-security-local_redis_local_data", "asg-redis-recovery-20261202-152352",
                     "asg-benchmark_redis_data", "asg-benchmark_mysql_data", volume_name(OTHER, "redis")):
            with self.subTest(name=name), self.assertRaises(SafetyError):
                validate_volume(dict(self.volume, Name=name), RUN, "redis", compose_key="redis_data")

    def test_volume_metadata(self):
        for key in self.volume["Labels"]:
            labels = dict(self.volume["Labels"])
            del labels[key]
            with self.subTest(key=key), self.assertRaises(SafetyError):
                validate_volume(dict(self.volume, Labels=labels), RUN, "redis", compose_key="redis_data")
        for changed in ({"Options": {"device": "foreign"}}, {"Driver": "other"}, {"Scope": "global"}):
            with self.subTest(changed=changed), self.assertRaises(SafetyError):
                validate_volume(dict(self.volume, **changed), RUN, "redis", compose_key="redis_data")
        with self.assertRaises(SafetyError):
            validate_volume(self.volume, RUN, "redis", compose_key="mysql_data")

    def test_retirement_denials(self):
        for flag in self.flags:
            if flag == "compose_key":
                continue
            value = ("stopped-container",) if flag == "attached_ids" else False
            with self.subTest(flag=flag), self.assertRaises(SafetyError):
                validate_retirement(self.volume, RUN, "redis", **dict(self.flags, **{flag: value}))


class RuntimeTests(unittest.TestCase):
    def evidence(self, arm):
        images = dict(IMAGE_IDS, db="sha256:" + "a" * 64, redis="sha256:" + "b" * 64)
        if arm == "A":
            del images["gateway"]
        mounts = {
            "db": (("volume", PROJECT + "_mysql_data", "/var/lib/mysql", True),),
            "redis": (("volume", volume_name(RUN, "redis"), "/data", True),),
            "app": (),
            "gateway": (("volume", volume_name(RUN, "gateway_logs"),
                         "/usr/local/openresty/nginx/logs", True),
                        ("volume", volume_name(RUN, "gateway_audit"), "/var/log/asg-audit", True)),
        }
        result = []
        for i, (name, image) in enumerate(images.items(), 1):
            binding = ()
            if arm == "A" and name == "app":
                binding = (("127.0.0.1", 18000, "8000/tcp"),)
            elif arm == "B" and name == "gateway":
                binding = (("127.0.0.1", 18443, "443/tcp"),)
            result.append(ServiceEvidence(str(i) * 64, PROJECT, name, image, IMAGE_REFS[name],
                                          "running", "healthy", (NETWORK,), mounts[name], binding, 0, False))
        flags = dict(expected_images=images, network_member_ids=tuple(s.container_id for s in result),
                     inventory_complete=True, other_running_containers=0, opposing_port_closed=True,
                     host_binding_verified=True)
        return tuple(result), flags

    def test_a_b_valid_metadata(self):
        for arm in ("A", "B"):
            services, flags = self.evidence(arm)
            validate_runtime(arm, RUN, services, **flags)

    def test_runtime_mismatches(self):
        services, flags = self.evidence("B")
        for changed in ({"project": "adaptive-security-local"}, {"networks": ("foreign",)},
                        {"health": "unhealthy"}, {"restart_count": 1}, {"oom_killed": True},
                        {"image_id": "sha256:" + "a" * 64}, {"image_ref": "other"},
                        {"mounts": (("bind", "foreign", "/app", True),)},
                        {"bindings": (("0.0.0.0", 18000, "8000/tcp"),)}):
            modified = (replace(services[0], **changed), *services[1:])
            with self.subTest(changed=changed), self.assertRaises(SafetyError):
                validate_runtime("B", RUN, modified, **flags)

    def test_inventory_incomplete(self):
        services, flags = self.evidence("A")
        for changed in ({"inventory_complete": False}, {"other_running_containers": 1},
                        {"opposing_port_closed": False}, {"host_binding_verified": False},
                        {"network_member_ids": ()}, {"expected_images": {}}):
            with self.subTest(changed=changed), self.assertRaises(SafetyError):
                validate_runtime("A", RUN, services, **dict(flags, **changed))
        with self.assertRaises(SafetyError):
            validate_runtime("A", RUN, services[:-1], **flags)


class PathAndMarkerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        # Canonicalize the OS temp directory before testing our no-link policy.
        base = Path(self.tmp.name).resolve()
        self.root = base / "evidence"
        self.repo = base / "repo"
        self.root.mkdir()
        self.repo.mkdir()

    def marker(self, run_id=RUN):
        return RunMarker(self.root, self.repo, self.root, run_id)

    def test_bad_run_ids(self):
        for bad in ("../x", "x/y", "x\\y", "CON", "20261203T050000Z-1234567890abcdef/", ""):
            with self.subTest(bad=bad), self.assertRaises(SafetyError):
                validate_run_id(bad)

    def test_exclusive_directory(self):
        marker = self.marker()
        with self.assertRaises(SafetyError):
            marker.create_run_directory()
        marker.acquire()
        path = marker.create_run_directory()
        self.assertTrue(path.is_dir())
        with self.assertRaises(SafetyError):
            marker.create_run_directory()
        marker.release(closed=True, restored=True)

    def test_repository_and_unapproved_root(self):
        for root, approved in ((self.repo, self.repo), (self.root, self.repo),
                               (self.root.parent, self.root.parent)):
            with self.subTest(root=root, approved=approved), self.assertRaises(SafetyError):
                validate_evidence_root(root, self.repo, approved)

    def test_link_denied(self):
        link = self.root.parent / "link"
        try:
            link.symlink_to(self.root, target_is_directory=True)
        except OSError:
            self.skipTest("OS does not permit test symlink creation")
        with self.assertRaises(SafetyError):
            validate_evidence_root(link, self.repo, link)

    def test_marker_contention_and_release(self):
        marker = self.marker()
        marker.acquire()
        marker.verify()
        with self.assertRaises(SafetyError):
            self.marker(OTHER).acquire()
        with self.assertRaises(SafetyError):
            marker.release(closed=True, restored=False)
        marker.verify()
        marker.release(closed=True, restored=True)
        other = self.marker(OTHER)
        other.acquire()
        other.release(closed=True, restored=True)

    def test_unresolved_marker_retained(self):
        path = self.root / ".asg-benchmark.lock"
        path.write_bytes(b"unresolved")
        with self.assertRaises(SafetyError):
            self.marker().acquire()
        self.assertEqual(path.read_bytes(), b"unresolved")

    def test_marker_tampering(self):
        marker = self.marker()
        marker.acquire()
        marker.path.write_bytes(b"changed")
        with self.assertRaises(SafetyError):
            marker.release(closed=True, restored=True)
        self.assertEqual(marker.path.read_bytes(), b"changed")


class ResourceTests(unittest.TestCase):
    def sample(self, timestamp=0, **changes):
        base = ResourceSample(timestamp, 2 * GIB, GIB, 6 * GIB, 6 * GIB, MIB, 128 * MIB,
                              0, 0, 0, True, True, True, True, True, False)
        return replace(base, **changes)

    def policy(self):
        policy = ResourcePolicy()
        policy.preflight(self.sample(), 0)
        return policy

    def test_preflight_denials(self):
        for changes in ({"windows_available": 1536 * MIB - 1}, {"vm_available": 768 * MIB - 1},
                        {"batch_bytes": 4 * GIB}, {"redis_max": 0}, {"windows_available": True}):
            with self.subTest(changes=changes), self.assertRaises(SafetyError):
                ResourcePolicy().preflight(self.sample(**changes), 0)

    def test_immediate_abort(self):
        for changes in ({"windows_available": 512 * MIB - 1}, {"vm_available": 256 * MIB - 1},
                        {"docker_disk_free": 5 * GIB - 1}, {"evidence_disk_free": 5 * GIB - 1},
                        {"redis_used": 116 * MIB}, {"evidence_bytes": 128 * MIB},
                        {"log_growth_bytes": 64 * MIB}, {"healthy": False}, {"persistence_ok": False},
                        {"identity_ok": False}, {"lock_ok": False}, {"evidence_ok": False},
                        {"operator_stop": True}):
            with self.subTest(changes=changes):
                policy = self.policy()
                with self.assertRaises(SafetyError):
                    policy.observe(self.sample(5, **changes), 5)
                with self.assertRaisesRegex(SafetyError, "safety_abort_latched"):
                    policy.observe(self.sample(10), 10)

    def test_three_low_samples(self):
        for key, value in (("windows_available", 768 * MIB), ("vm_available", 384 * MIB)):
            policy = self.policy()
            policy.observe(self.sample(5, **{key: value}), 5)
            policy.observe(self.sample(10, **{key: value}), 10)
            with self.assertRaisesRegex(SafetyError, "sustained_memory_floor"):
                policy.observe(self.sample(15, **{key: value}), 15)

    def test_warning_and_recovery(self):
        policy = self.policy()
        for t in (5, 10):
            policy.observe(self.sample(t, windows_available=768 * MIB), t)
        self.assertEqual(policy.observe(self.sample(15, redis_used=103 * MIB, evidence_bytes=96 * MIB), 15),
                         ("redis_memory_warning", "evidence_warning"))
        policy.observe(self.sample(20, windows_available=768 * MIB), 20)

    def test_stale_missing_and_ordering(self):
        policy = self.policy()
        policy.missing_sample(5)
        with self.assertRaisesRegex(SafetyError, "consecutive_missing_samples"):
            policy.missing_sample(10)
        with self.assertRaisesRegex(SafetyError, "stale_sample"):
            self.policy().check_freshness(15.01)
        with self.assertRaisesRegex(SafetyError, "sample_gap"):
            self.policy().observe(self.sample(15), 15)
        with self.assertRaisesRegex(SafetyError, "non_monotonic_sample"):
            self.policy().observe(self.sample(), 0)
        with self.assertRaisesRegex(SafetyError, "stale_sample"):
            self.policy().observe(self.sample(5), 4)

    def test_missing_resets_low_streak(self):
        policy = self.policy()
        policy.observe(self.sample(5, vm_available=384 * MIB), 5)
        policy.observe(self.sample(10, vm_available=384 * MIB), 10)
        policy.missing_sample(15)
        policy.observe(self.sample(20, vm_available=384 * MIB), 20)


if __name__ == "__main__":
    unittest.main()
