"""Offline scheduler contracts; no Docker calls or real log volumes."""

import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import rotate_gateway_logs as controller
import run_scheduled_rotation as scheduler


class SchedulerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.state = Path(self.directory.name)
        self.docker = Path(sys.executable)
        self.docker_host = controller.LOCAL_DOCKER_HOSTS[0]

    def run_code(self, code):
        def runner(command, **kwargs):
            self.assertEqual(command[-6:], [
                "--auto", "--no-prune", "--docker-executable", str(self.docker), "--docker-host", self.docker_host,
            ])
            self.assertFalse(any(key.upper() in {"DOCKER_HOST", "DOCKER_CONTEXT"} for key in kwargs["env"]))
            self.assertTrue(Path(command[0]).is_absolute())
            self.assertTrue(Path(command[3]).is_absolute())
            self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
            self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
            self.assertFalse(kwargs["check"])
            self.assertEqual(scheduler.read_history(self.state)[-1]["event"], "started")
            return subprocess.CompletedProcess(command, code)

        with redirect_stdout(io.StringIO()), patch.dict(
            "os.environ", {"DOCKER_HOST": "tcp://remote.invalid:2375", "DOCKER_CONTEXT": "remote"}
        ):
            return scheduler.run_cycle(self.state, self.docker, self.docker_host, runner)

    def test_success_and_fixed_no_prune_command(self):
        self.assertEqual(self.run_code(0), 0)
        record = scheduler.read_history(self.state)[-1]
        self.assertEqual(record["event"], "success")
        self.assertEqual(record["exit_code"], 0)

    def test_nonzero_exit_preserved(self):
        self.assertEqual(self.run_code(7), 7)
        record = scheduler.read_history(self.state)[-1]
        self.assertEqual(record["event"], "controller_failed")
        self.assertEqual(record["exit_code"], 7)

    def test_launch_exception_not_exported(self):
        output = io.StringIO()
        def fail_launch(*args, **kwargs):
            raise OSError("SECRET-CANARY")

        with redirect_stdout(output):
            result = scheduler.run_cycle(self.state, self.docker, self.docker_host, fail_launch)
        self.assertEqual(result, 1)
        self.assertNotIn("SECRET-CANARY", output.getvalue())
        self.assertNotIn("SECRET-CANARY", (self.state / "history.json").read_text())

    def test_bounded_history(self):
        with patch.object(scheduler, "MAX_RECORDS", 3):
            for _ in range(5):
                self.assertEqual(self.run_code(0), 0)
            self.assertEqual(len(scheduler.read_history(self.state)), 3)
            self.assertFalse((self.state / "history.tmp").exists())

    def test_exclusive_host_lock(self):
        with scheduler.exclusive_run(self.state):
            with self.assertRaises(scheduler.SchedulerError):
                with scheduler.exclusive_run(self.state):
                    self.fail("unexpected lock acquisition")
        self.assertEqual(self.run_code(0), 0)

    def test_corrupt_history_blocks_controller(self):
        (self.state / "history.json").write_text('{"secret":"CANARY"}', encoding="utf-8")
        with self.assertRaises(scheduler.SchedulerError):
            scheduler.run_cycle(
                self.state, self.docker, self.docker_host, lambda *a, **k: self.fail("controller called"),
            )

    def test_status_detects_missing_stale_and_failed(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(scheduler.status(self.state), 1)
            self.run_code(0)
            now = datetime.now(timezone.utc)
            self.assertEqual(scheduler.status(self.state, now), 0)
            self.assertEqual(scheduler.status(self.state, now + timedelta(minutes=16)), 1)
            self.run_code(9)
            self.assertEqual(scheduler.status(self.state, now), 1)

    def test_incomplete_cycle_visible(self):
        self.run_code(0)
        records = scheduler.read_history(self.state)
        record = records[-1]
        record.update(event="started", finished_at=None, exit_code=None)
        scheduler.save_history(self.state, records)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(scheduler.status(self.state), 1)

    def test_completion_write_failure_preserves_nonzero(self):
        original = scheduler.save_history
        calls = 0

        def save(directory, records):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("write failed")
            original(directory, records)

        with patch.object(scheduler, "save_history", side_effect=save), redirect_stderr(io.StringIO()):
            result = scheduler.run_cycle(
                self.state, self.docker, self.docker_host, lambda *a, **k: subprocess.CompletedProcess(a, 7),
            )
        self.assertEqual(result, 7)
        self.assertEqual(scheduler.read_history(self.state)[-1]["event"], "started")

    def test_relative_docker_path_rejected(self):
        with self.assertRaises(scheduler.SchedulerError):
            scheduler.controller_command(Path("docker"), self.docker_host)

    def test_real_subprocess_exit_and_output_suppression(self):
        fixture = self.state / "scripts" / "log_rotation" / "fake_controller.py"
        fixture.parent.mkdir(parents=True)
        fixture.write_text(
            'import sys\n'
            'assert sys.argv[1:4] == ["--auto", "--no-prune", "--docker-executable"]\n'
            'print("SECRET-CANARY")\n'
            'print("SECRET-CANARY", file=sys.stderr)\n'
            'sys.exit(7)\n',
            encoding="utf-8",
        )
        # Fixture is a child process, not the real controller or Docker CLI.
        output = io.StringIO()
        with patch.object(scheduler, "CONTROLLER", fixture), redirect_stdout(output):
            self.assertEqual(scheduler.run_cycle(self.state, self.docker, self.docker_host), 7)
        self.assertNotIn("SECRET-CANARY", output.getvalue())
        self.assertNotIn("SECRET-CANARY", (self.state / "history.json").read_text())
        self.assertEqual(scheduler.read_history(self.state)[-1]["exit_code"], 7)

    def test_controller_calls_absolute_docker_executable(self):
        with patch.object(controller.Docker, "executable", str(self.docker)), patch.object(
            controller.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"ok", b"")
        ) as call:
            self.assertEqual(controller.Docker.call(["inspect", "fixture"], "test"), "ok")
        self.assertEqual(call.call_args.args[0], [str(self.docker), "inspect", "fixture"])

    def test_remote_endpoint_rejected(self):
        with self.assertRaises(scheduler.SchedulerError):
            scheduler.controller_command(self.docker, "tcp://remote.invalid:2375")

    def test_controller_calls_pinned_endpoint(self):
        with patch.object(controller.Docker, "host", self.docker_host), patch.object(
            controller.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"ok", b"")
        ) as call:
            self.assertEqual(controller.Docker.call(["inspect", "fixture"], "test"), "ok")
        self.assertEqual(call.call_args.args[0], ["docker", "--host", self.docker_host, "inspect", "fixture"])

    def test_explicit_pruning_opt_in(self):
        def runner(command, **kwargs):
            self.assertEqual(command[-5:], [
                "--auto", "--docker-executable", str(self.docker), "--docker-host", self.docker_host,
            ])
            self.assertNotIn("--no-prune", command)
            return subprocess.CompletedProcess(command, 0)

        with redirect_stdout(io.StringIO()):
            self.assertEqual(scheduler.run_cycle(
                self.state, self.docker, self.docker_host, runner, enable_pruning=True,
            ), 0)
        self.assertEqual(scheduler.read_history(self.state)[-1]["event"], "success")

    def test_pruning_opt_in_cli_forwarded(self):
        argv = [
            "runner", "--run", "--state-dir", str(self.state), "--docker-executable",
            str(self.docker), "--docker-host", self.docker_host, "--enable-pruning",
        ]
        with patch.object(sys, "argv", argv), patch.object(scheduler, "run_cycle", return_value=7) as run:
            self.assertEqual(scheduler.main(), 7)
        run.assert_called_once_with(self.state, self.docker, self.docker_host, enable_pruning=True)

    def test_pruning_opt_in_rejected_in_status_mode(self):
        argv = ["runner", "--status", "--state-dir", str(self.state), "--enable-pruning"]
        with patch.object(sys, "argv", argv), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                scheduler.main()
        self.assertEqual(error.exception.code, 2)
        self.assertFalse((self.state / "history.json").exists())

    def test_console_free_flags_windows_and_posix(self):
        with patch.object(controller.sys, "platform", "win32"), patch.object(
            controller.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True
        ):
            self.assertEqual(controller.console_free_flags(), 0x08000000)
        with patch.object(controller.sys, "platform", "linux"):
            self.assertEqual(controller.console_free_flags(), 0)

    def test_scheduler_child_uses_console_free_flags(self):
        def runner(command, **kwargs):
            self.assertEqual(kwargs["creationflags"], 0x08000000)
            return subprocess.CompletedProcess(command, 0)

        with patch.object(scheduler, "console_free_flags", return_value=0x08000000), redirect_stdout(io.StringIO()):
            self.assertEqual(scheduler.run_cycle(self.state, self.docker, self.docker_host, runner), 0)

    def test_docker_child_uses_console_free_flags(self):
        with patch.object(controller, "console_free_flags", return_value=0x08000000), patch.object(
            controller.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"ok", b"")
        ) as call:
            self.assertEqual(controller.Docker.call(["inspect", "fixture"], "test"), "ok")
        self.assertEqual(call.call_args.kwargs["creationflags"], 0x08000000)

    def test_pythonw_entry_uses_sibling_console_interpreter(self):
        windowless = self.state / "pythonw.exe"
        console = self.state / "python.exe"
        windowless.touch()
        console.touch()
        with patch.object(scheduler.sys, "executable", str(windowless)):
            command = scheduler.controller_command(self.docker, self.docker_host)
        self.assertEqual(command[0], str(console))

    def test_pythonw_entry_rejects_missing_console_interpreter(self):
        windowless = self.state / "pythonw.exe"
        windowless.touch()
        with patch.object(scheduler.sys, "executable", str(windowless)):
            with self.assertRaises(scheduler.SchedulerError):
                scheduler.controller_command(self.docker, self.docker_host)

    def test_oversized_history_refused(self):
        (self.state / "history.json").write_bytes(b"x" * (scheduler.MAX_HISTORY_BYTES + 1))
        with self.assertRaises(scheduler.SchedulerError):
            scheduler.read_history(self.state)


if __name__ == "__main__":
    unittest.main()
