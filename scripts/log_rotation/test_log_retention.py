"""Offline policy and lifecycle tests; no Docker or real log data required."""

import contextlib
import io
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import log_retention as policy
import rotate_gateway_logs as rotation


NOW = datetime(2026, 11, 30, 16, tzinfo=timezone.utc)
TAG = "20261130T160000Z-123456abcdef"


def archive(stream, hours, number=1):
    stamp = (NOW - timedelta(hours=hours)).strftime("%Y%m%dT%H%M%SZ")
    return policy.LogFile(stream, f"10:{100 + number}", 50, f"{stamp}-{number:012x}")


def active(telemetry=1, audit=1):
    return {"t": policy.LogFile("t", "10:1", telemetry), "a": policy.LogFile("a", "10:2", audit)}


class PolicyTests(unittest.TestCase):
    def test_below_threshold_and_recent_archive_is_noop(self):
        self.assertEqual(policy.evaluate(active(), [archive("t", 1), archive("a", 1, 2)], NOW), ([], []))

    def test_size_threshold_is_inclusive_for_both_streams(self):
        items = [archive("t", 1), archive("a", 1, 2)]
        reasons, _ = policy.evaluate(active(20 * 1024**2, 10 * 1024**2), items, NOW)
        self.assertEqual(reasons, ["t:size", "a:size"])

    def test_age_threshold_is_inclusive(self):
        reasons, _ = policy.evaluate(active(), [archive("t", 24), archive("a", 23, 2)], NOW)
        self.assertEqual(reasons, ["t:age"])

    def test_empty_streams_do_not_rotate(self):
        self.assertEqual(policy.evaluate(active(0, 0), [], NOW), ([], []))

    def test_nonempty_stream_without_archive_bootstraps(self):
        self.assertEqual(policy.evaluate(active(1, 0), [], NOW), (["t:bootstrap"], []))

    def test_count_limits_independent_of_age(self):
        items = [archive("t", i, i + 1) for i in range(8)]
        items += [archive("a", i, i + 20) for i in range(31)]
        _, expired = policy.evaluate(active(0, 0), items, NOW)
        self.assertEqual(expired, [items[7], items[-1]])

    def test_age_limits_even_below_archive_count(self):
        items = [archive("t", 168), archive("a", 720, 2), archive("a", 719, 3)]
        _, expired = policy.evaluate(active(0, 0), items, NOW)
        self.assertEqual(expired, items[:2])

    def test_future_archive_fails_closed(self):
        with self.assertRaises(policy.PolicyError):
            policy.evaluate(active(), [archive("t", -1)], NOW)

    def test_inventory_parses_fixed_metadata(self):
        item = archive("t", 1)
        output = f"active t 10:1 1\nactive a 10:2 1\narchive t {item.tag} {item.inode} 50"
        self.assertEqual(policy.parse_inventory(output), (active(), [item]))

    def test_inventory_rejects_invalid_or_duplicate_metadata(self):
        base = "active t 10:1 1\nactive a 10:2 1"
        for output in (
            "active t 10:1 1", base + "\nactive a 10:3 1", base + "\narchive t ../bad 10:3 1",
            base + f"\narchive a {TAG} 10:1 1", base + "\narchive t 20261330T160000Z-123456abcdef 10:3 1",
            base + "\nactive x 10:3 1", base.replace("10:2 1", "10:2 -1"),
        ):
            with self.subTest(output=output), self.assertRaises(policy.PolicyError):
                policy.parse_inventory(output)


class FakeLifecycleDocker:
    def __init__(self, snapshots, fail_stage=None):
        self.snapshots = iter(snapshots)
        self.fail_stage = fail_stage
        self.calls = []

    def shell(self, uid, script, stage, *args):
        self.calls.append((uid, script, stage, args))
        if stage == self.fail_stage:
            raise rotation.RotationError("synthetic failure")
        if script == rotation.LIFECYCLE_INVENTORY:
            return next(self.snapshots)
        if script in (rotation.LOCK, rotation.UNLOCK):
            return ""
        if script == rotation.PROBE:
            return "PID 1: telemetry=1 audit=1" if uid == "0:0" else "PID 8: telemetry=1 audit=1"
        if script == rotation.PRUNE:
            return "\n".join(f"PRUNED {args[i]} {args[i + 1]}" for i in range(3, len(args), 3))
        raise AssertionError("unexpected shell script")


def snapshot(telemetry=1, audit=1, archives=()):
    lines = [f"active t 10:1 {telemetry}", f"active a 10:2 {audit}"]
    lines += [f"archive {x.stream} {x.tag} {x.inode} {x.size}" for x in archives]
    return "\n".join(lines)


class LifecycleTests(unittest.TestCase):
    def run_lifecycle(self, docker, dry=False, no_prune=False):
        with patch.object(rotation, "datetime") as clock, contextlib.redirect_stdout(io.StringIO()):
            clock.now.return_value = NOW
            rotation.lifecycle(docker, TAG, dry_run=dry, no_prune=no_prune)

    def test_dry_run_never_acquires_lock_or_mutates(self):
        docker = FakeLifecycleDocker([snapshot(archives=[archive("t", 200)])])
        self.run_lifecycle(docker, dry=True)
        self.assertEqual([c[1] for c in docker.calls], [rotation.LIFECYCLE_INVENTORY])
        self.assertEqual(docker.calls[0][3], ("dry-run",))

    def test_auto_noop_releases_lock(self):
        docker = FakeLifecycleDocker([snapshot(0, 0)])
        self.run_lifecycle(docker)
        self.assertEqual([c[1] for c in docker.calls], [rotation.LOCK, rotation.LIFECYCLE_INVENTORY,
                                                       rotation.UNLOCK])

    def test_prune_requires_both_roles_under_lock(self):
        old = archive("t", 200)
        docker = FakeLifecycleDocker([snapshot(0, 0, [old])])
        self.run_lifecycle(docker)
        self.assertEqual([c[1] for c in docker.calls], [rotation.LOCK, rotation.LIFECYCLE_INVENTORY,
                         rotation.PROBE, rotation.PROBE, rotation.PRUNE, rotation.UNLOCK])
        self.assertEqual(docker.calls[3][3], ("worker", "10:1", "10:2", old.inode))
        self.assertEqual(docker.calls[4][3], (TAG, "10:1", "10:2", "t", old.tag, old.inode))

    def test_no_prune_preserves_eligible_archives(self):
        docker = FakeLifecycleDocker([snapshot(0, 0, [archive("t", 200)])])
        self.run_lifecycle(docker, no_prune=True)
        self.assertNotIn(rotation.PRUNE, [c[1] for c in docker.calls])
        self.assertEqual(docker.calls[-1][1], rotation.UNLOCK)

    def test_failed_descriptor_verification_prevents_prune_and_unlock(self):
        docker = FakeLifecycleDocker([snapshot(0, 0, [archive("t", 200)])], "worker descriptor verification")
        with self.assertRaises(rotation.RotationError):
            self.run_lifecycle(docker)
        self.assertNotIn(rotation.PRUNE, [c[1] for c in docker.calls])
        self.assertNotIn(rotation.UNLOCK, [c[1] for c in docker.calls])

    def test_failed_prune_preserves_lock(self):
        docker = FakeLifecycleDocker([snapshot(0, 0, [archive("t", 200)])], "safe archive pruning")
        with self.assertRaises(rotation.RotationError):
            self.run_lifecycle(docker)
        self.assertNotIn(rotation.UNLOCK, [c[1] for c in docker.calls])

    def test_busy_lock_prevents_inventory_and_mutation(self):
        docker = FakeLifecycleDocker([], "acquire lifecycle lock")
        with self.assertRaises(rotation.RotationError):
            self.run_lifecycle(docker)
        self.assertEqual([c[1] for c in docker.calls], [rotation.LOCK])

    @patch.object(rotation, "rotate_locked")
    def test_auto_recomputes_candidates_after_rotation(self, rotate):
        old = [archive("t", i, i + 1) for i in range(1, 8)]
        docker = FakeLifecycleDocker([snapshot(20 * 1024**2, 0, old),
                                     snapshot(0, 0, [archive("t", 0, 99), *old])])
        self.run_lifecycle(docker)
        rotate.assert_called_once_with(docker, TAG)
        self.assertEqual(docker.calls[-2][3][-3:], ("t", old[-1].tag, old[-1].inode))

    @patch.object(rotation, "rotate_locked", side_effect=rotation.RotationError("synthetic failure"))
    def test_rotation_failure_prevents_retention(self, rotate):
        docker = FakeLifecycleDocker([snapshot(20 * 1024**2, 0, [archive("t", 200)])])
        with self.assertRaises(rotation.RotationError):
            self.run_lifecycle(docker)
        self.assertNotIn(rotation.PRUNE, [c[1] for c in docker.calls])
        self.assertNotIn(rotation.UNLOCK, [c[1] for c in docker.calls])


if __name__ == "__main__":
    unittest.main()
