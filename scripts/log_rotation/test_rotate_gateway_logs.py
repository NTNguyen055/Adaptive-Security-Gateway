"""Offline rotation orchestration contracts; no Docker daemon required."""

import contextlib
import io
import subprocess
import unittest
from unittest.mock import Mock, patch

import rotate_gateway_logs as rotation


TAG = "20261130T120000Z-123456abcdef"
OLD = ("10:100", "10:200")
NEW = ("10:101", "10:201")


class FakeDocker:
    def __init__(self, new=NEW, fail_stage=None, delayed=0):
        self.new = new
        self.fail_stage = fail_stage
        self.delayed = delayed
        self.calls = []

    def shell(self, uid, script, stage, *args):
        self.calls.append((uid, script, stage, args))
        if self.fail_stage == stage:
            raise rotation.RotationError("synthetic failure")
        if script in (rotation.LOCK, rotation.UNLOCK):
            return ""
        if script == rotation.INVENTORY:
            return " ".join(OLD)
        if script == rotation.PREPARE:
            return " ".join(self.new)
        if script == rotation.PROBE:
            if args[1:3] == NEW and self.delayed:
                self.delayed -= 1
                raise rotation.RotationError("not reopened")
            return "PID 1: telemetry=1 audit=1" if uid == "0:0" else "PID 8: telemetry=1 audit=1"
        if script == rotation.FINALIZE:
            return "PASS archives restricted: " + TAG
        raise AssertionError("unknown script")


class RotationTests(unittest.TestCase):
    def run_rotation(self, docker, tag=TAG):
        with contextlib.redirect_stdout(io.StringIO()):
            rotation.rotate(docker, tag, attempts=3, pause=lambda _: None)

    def test_success_requires_both_roles_before_finalization(self):
        docker = FakeDocker()
        self.run_rotation(docker)
        self.assertEqual([call[1] for call in docker.calls], [
            rotation.LOCK, rotation.INVENTORY, rotation.PROBE, rotation.PROBE,
            rotation.PREPARE, rotation.PROBE, rotation.PROBE, rotation.FINALIZE, rotation.UNLOCK,
        ])
        self.assertEqual(docker.calls[-4][0], "0:0")
        self.assertEqual(docker.calls[-3][0], "101:101")
        self.assertEqual(docker.calls[-3][3], ("worker", *NEW, *OLD))
        self.assertEqual(docker.calls[-2][3], (TAG, *OLD, *NEW))

    def test_delayed_reopen_retries_then_finalizes(self):
        docker = FakeDocker(delayed=2)
        self.run_rotation(docker)
        self.assertEqual(docker.calls[-2][1], rotation.FINALIZE)

    def test_unverified_reopen_never_finalizes(self):
        docker = FakeDocker(delayed=10)
        with self.assertRaisesRegex(rotation.RotationError, "reopen not verified"):
            self.run_rotation(docker)
        self.assertNotIn(rotation.FINALIZE, [call[1] for call in docker.calls])

    def test_prepare_failure_never_finalizes(self):
        docker = FakeDocker(fail_stage="rename/create/reopen")
        with self.assertRaises(rotation.RotationError):
            self.run_rotation(docker)
        self.assertNotIn(rotation.FINALIZE, [call[1] for call in docker.calls])

    def test_preflight_failure_never_renames(self):
        docker = FakeDocker(fail_stage="worker descriptor verification")
        with self.assertRaises(rotation.RotationError):
            self.run_rotation(docker)
        self.assertNotIn(rotation.PREPARE, [call[1] for call in docker.calls])

    def test_reused_inode_never_finalizes(self):
        docker = FakeDocker(new=(OLD[0], NEW[1]))
        with self.assertRaisesRegex(rotation.RotationError, "inode was not replaced"):
            self.run_rotation(docker)
        self.assertNotIn(rotation.FINALIZE, [call[1] for call in docker.calls])

    def test_invalid_tag_never_invokes_docker(self):
        docker = FakeDocker()
        with self.assertRaises(rotation.RotationError):
            self.run_rotation(docker, "../invalid")
        self.assertFalse(docker.calls)

    def test_invalid_inode_output_rejected(self):
        for value in ("", "10:1 10:1", "10:1 /tmp/raw", "10:1 10:2 extra"):
            with self.subTest(value=value), self.assertRaises(rotation.RotationError):
                rotation.pair(value)

    @patch("rotate_gateway_logs.subprocess.run")
    def test_shell_input_is_bytes_without_windows_newline_conversion(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, b"ok\n", b"")
        self.assertEqual(rotation.Docker.call(["exec"], "test", "a\nb\n"), "ok")
        self.assertEqual(run.call_args.kwargs["input"], b"a\nb\n")
        self.assertNotIn("text", run.call_args.kwargs)

    @patch.object(rotation.Docker, "call")
    def test_rejects_nonlocal_compose_gateway(self, call):
        call.return_value = "a" * 64 + " 2026-11-30T12:00:00Z true production gateway"
        with self.assertRaisesRegex(rotation.RotationError, "LOCAL"):
            rotation.Docker()

    def test_rejects_malformed_descriptor_evidence(self):
        docker = Mock()
        docker.shell.return_value = "PID 1: telemetry=0 audit=1"
        with self.assertRaises(rotation.RotationError):
            rotation.probe(docker, NEW, OLD)


if __name__ == "__main__":
    unittest.main()
