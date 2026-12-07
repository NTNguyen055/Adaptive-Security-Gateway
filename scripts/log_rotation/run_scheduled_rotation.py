#!/usr/bin/env python3
"""Run the LOCAL lifecycle with explicit retention opt-in and bounded host-side status."""

import argparse
import json
import os
import re
import subprocess
import sys
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from rotate_gateway_logs import LOCAL_DOCKER_HOSTS, console_free_flags


MAX_RECORDS = 100
MAX_HISTORY_BYTES = 65536
STALE_SECONDS = 15 * 60
CONTROLLER = Path(__file__).resolve().with_name("rotate_gateway_logs.py")


class SchedulerError(RuntimeError):
    """Fixed diagnostic: never include raw exceptions or controller output."""


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_time(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00", value
    ):
        raise SchedulerError("invalid history timestamp")
    return datetime.fromisoformat(value)


@contextmanager
def exclusive_run(state_dir):
    # OS advisory lock is released on process exit; never remove this file.
    with (state_dir / "scheduler.lock").open("a+b") as handle:
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise SchedulerError("scheduler lock unavailable") from exc
        yield


def validate_record(record):
    fields = {"run_id", "started_at", "finished_at", "event", "exit_code"}
    if not isinstance(record, dict) or set(record) != fields:
        raise SchedulerError("invalid history record")
    if not isinstance(record["run_id"], str) or not re.fullmatch(r"[0-9a-f]{32}", record["run_id"]):
        raise SchedulerError("invalid history identifier")
    started = parse_time(record["started_at"])
    event = record["event"]
    code = record["exit_code"]
    if event == "started":
        if record["finished_at"] is not None or code is not None:
            raise SchedulerError("invalid incomplete history record")
    elif event in ("success", "controller_failed", "launch_failed", "interrupted"):
        finished = parse_time(record["finished_at"])
        if finished < started or type(code) is not int or not 0 <= code <= 0xFFFFFFFF:
            raise SchedulerError("invalid completion record")
        if (event == "success") != (code == 0):
            raise SchedulerError("invalid completion result")
    else:
        raise SchedulerError("invalid history event")


def read_history(state_dir):
    path = state_dir / "history.json"
    if not path.exists():
        return []
    with path.open("rb") as handle:
        raw = handle.read(MAX_HISTORY_BYTES + 1)
    if len(raw) > MAX_HISTORY_BYTES:
        raise SchedulerError("history size limit exceeded")
    records = json.loads(raw)
    if not isinstance(records, list) or len(records) > MAX_RECORDS:
        raise SchedulerError("invalid history length")
    for record in records:
        validate_record(record)
    if len({record["run_id"] for record in records}) != len(records):
        raise SchedulerError("duplicate history identifier")
    return records


def save_history(state_dir, records):
    records = records[-MAX_RECORDS:]
    for record in records:
        validate_record(record)
    raw = json.dumps(records, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
    if len(raw) > MAX_HISTORY_BYTES:
        raise SchedulerError("history size limit exceeded")
    # One fixed temporary pathname, protected by the OS lock; bounded even after a crash.
    temporary = state_dir / "history.tmp"
    with temporary.open("wb") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, state_dir / "history.json")


def controller_command(docker, docker_host, *, enable_pruning=False):
    if docker_host not in LOCAL_DOCKER_HOSTS:
        raise SchedulerError("Docker host must be an allowlisted LOCAL Windows pipe")
    if not docker.is_absolute() or not docker.is_file():
        raise SchedulerError("Docker executable must be an existing absolute file")
    python = Path(sys.executable)
    if python.name.lower() == "pythonw.exe":
        python = python.with_name("python.exe")
    if not python.is_absolute() or not python.is_file() or not CONTROLLER.is_file():
        raise SchedulerError("controller executable unavailable")
    pruning_args = [] if enable_pruning is True else ["--no-prune"]
    return [
        str(python), "-E", "-s", str(CONTROLLER), "--auto", *pruning_args,
        "--docker-executable", str(docker), "--docker-host", docker_host,
    ]


def run_cycle(state_dir, docker, docker_host, runner=subprocess.run, *, enable_pruning=False):
    with exclusive_run(state_dir):
        records = read_history(state_dir)
        record = {
            "run_id": uuid.uuid4().hex,
            "started_at": timestamp(),
            "finished_at": None,
            "event": "started",
            "exit_code": None,
        }
        records.append(record)
        save_history(state_dir, records)
        try:
            env = os.environ.copy()
            for key in tuple(env):
                if key.upper() in {
                    "DOCKER_CONTEXT", "DOCKER_HOST", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH",
                }:
                    env.pop(key)
            result = runner(
                controller_command(docker, docker_host, enable_pruning=enable_pruning),
                cwd=CONTROLLER.parent.parent.parent, env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                check=False, creationflags=console_free_flags(),
            )
            # Windows return codes are unsigned; normalize POSIX signal exits.
            code = result.returncode if result.returncode >= 0 else 128 - result.returncode
            event = "success" if code == 0 else "controller_failed"
        except (OSError, SchedulerError):
            code, event = 1, "launch_failed"
        except KeyboardInterrupt:
            code, event = 130, "interrupted"
        record.update(finished_at=timestamp(), event=event, exit_code=code)
        try:
            save_history(state_dir, records)
        except (OSError, ValueError, SchedulerError):
            print("FAIL scheduler completion history unavailable", file=sys.stderr)
            return code or 1
        print(json.dumps(record, separators=(",", ":")))
        return code


def status(state_dir, now=None):
    records = read_history(state_dir)
    if not records:
        print("FAIL no scheduler history")
        return 1
    for record in records[-5:]:
        print(json.dumps(record, separators=(",", ":")))
    now = now or datetime.now(timezone.utc)
    latest = records[-1]
    if latest["event"] != "success":
        print("FAIL latest cycle not successful; check task state and persistent rotation lock")
        return 1
    age = (now - parse_time(latest["finished_at"])).total_seconds()
    if not 0 <= age <= STALE_SECONDS:
        print("FAIL scheduler heartbeat stale or clock inconsistent")
        return 1
    print("PASS recent successful scheduler cycle")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--docker-executable", type=Path)
    parser.add_argument("--docker-host", choices=LOCAL_DOCKER_HOSTS)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--run", action="store_true")
    mode.add_argument("--status", action="store_true")
    parser.add_argument(
        "--enable-pruning", action="store_true",
        help="opt in to deleting eligible operational archives; requires --run",
    )
    args = parser.parse_args()
    if args.enable_pruning and not args.run:
        parser.error("--enable-pruning requires --run")
    if not args.state_dir.is_absolute():
        parser.error("state directory must be absolute")
    if args.run and (args.docker_executable is None or args.docker_host is None):
        parser.error("--run requires --docker-executable and --docker-host")
    try:
        if args.status:
            return status(args.state_dir)
        args.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        return run_cycle(
            args.state_dir, args.docker_executable, args.docker_host,
            enable_pruning=args.enable_pruning,
        )
    except (OSError, ValueError, SchedulerError):
        print("FAIL scheduler state or invocation unavailable; check task and persistent lock", file=sys.stderr)
        return 1


if __name__ == "__main__":
    # pythonw may have no standard streams when launched by Task Scheduler.
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    sys.exit(main())
