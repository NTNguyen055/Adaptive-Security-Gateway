#!/usr/bin/env python3
"""Policy-controlled OpenResty rotation and retention from a trusted Docker host.

Requires the P0 storage permission contract. Run only against the local
openresty_gateway container, without concurrent manual reload/reopen/recreate.
A failed mutation leaves its persistent lock and remaining archives for review.
"""

import argparse
import re
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from log_retention import PolicyError, evaluate, parse_inventory


CONTAINER = "openresty_gateway"
LOCAL_DOCKER_HOSTS = (
    "npipe:////./pipe/dockerDesktopLinuxEngine",
    "npipe:////./pipe/docker_engine",
)
INODE = re.compile(r"[0-9]+:[0-9]+\Z")
TAG = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}\Z")

COMMON = r'''
set -eu
umask 077
T=/usr/local/openresty/nginx/logs/security.v2.json.log
A=/var/log/asg-audit/security.events.json.log
L=/var/log/asg-audit/.rotation.lock
fail() { echo "FAIL rotation filesystem/process contract" >&2; exit 1; }
inode() { stat -L -c '%d:%i' "$1"; }
regular() { [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%h' "$1")" = 1 ]; }
active() { regular "$1" && [ "$(stat -c '%u:%g:%a' "$1")" = 101:101:640 ]; }
secure_dir() {
    [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%u:%g:%a' "$1")" = 0:101:750 ];
}
owned_lock() {
    [ -d "$L" ] && [ ! -L "$L" ] && [ "$(stat -c '%u:%g:%a' "$L")" = 0:0:700 ] || fail
    regular "$L/owner" && [ "$(cat "$L/owner")" = "$1" ] || fail
}
valid_tag() {
    case "$1" in *[!0-9a-fTZ-]*) return 1 ;; esac
    printf '%s\n' "$1" | grep -Eq '^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$'
}
master() {
    case "$(cat /proc/1/comm)" in nginx|openresty) ;; *) fail ;; esac
    [ "$(awk '/^Uid:/ {print $2}' /proc/1/status)" = 0 ] || fail
}
'''

PROBE = COMMON + r'''
role=$1
new_t=$2
new_a=$3
shift 3
master
worker_pids() {
    ps -o pid,ppid,user,comm | awk '
        $2 == 1 && $3 == "gateway" && ($4 == "openresty" || $4 == "nginx") { print $1 }
    ' | sort -n
}
case "$role" in
    master) [ "$(id -u)" = 0 ] || fail; pids=1 ;;
    worker) [ "$(id -u)" = 101 ] || fail; pids=$(worker_pids) ;;
    *) fail ;;
esac
[ -n "$pids" ] || fail
[ "$(inode "$T")" = "$new_t" ] && [ "$(inode "$A")" = "$new_a" ] || fail
for pid in $pids; do
    fd_dir=/proc/$pid/fd
    [ -r "$fd_dir" ] && [ -x "$fd_dir" ] || fail
    t=0
    a=0
    for fd in "$fd_dir"/*; do
        [ -L "$fd" ] || continue
        if ! current=$(inode "$fd" 2>/dev/null); then
            [ ! -L "$fd" ] && continue
            fail
        fi
        for forbidden in "$@"; do
            [ "$current" != "$forbidden" ] || fail
        done
        [ "$current" != "$new_t" ] || t=$((t + 1))
        [ "$current" != "$new_a" ] || a=$((a + 1))
    done
    [ "$t" -gt 0 ] && [ "$a" -gt 0 ] || fail
    printf 'PID %s: telemetry=%s audit=%s\n' "$pid" "$t" "$a"
done
if [ "$role" = worker ]; then [ "$(worker_pids)" = "$pids" ] || fail; fi
[ "$(inode "$T")" = "$new_t" ] && [ "$(inode "$A")" = "$new_a" ] || fail
'''

INVENTORY = COMMON + r'''
[ "$(id -u)" = 0 ] || fail
master
secure_dir "${T%/*}" && secure_dir "${A%/*}" || fail
active "$T" && active "$A" || fail
owned_lock "$1"
[ ! -e "$L/transaction" ] && [ ! -L "$L/transaction" ] || fail
printf '%s %s\n' "$(inode "$T")" "$(inode "$A")"
'''

PREPARE = COMMON + r'''
tag=$1
old_t=$2
old_a=$3
[ "$(id -u)" = 0 ] || fail
master
secure_dir "${T%/*}" && secure_dir "${A%/*}" || fail
active "$T" && active "$A" || fail
owned_lock "$tag"
[ ! -e "$L/transaction" ] && [ ! -L "$L/transaction" ] || fail
# Persistent fail-stop lock: deliberately retained on any incomplete operation.
printf '%s\n%s\n%s\n' "$tag" "$old_t" "$old_a" > "$L/transaction"
[ "$(inode "$T")" = "$old_t" ] && [ "$(inode "$A")" = "$old_a" ] || fail
at="$T.rotated.$tag"
aa="$A.rotated.$tag"
[ ! -e "$at" ] && [ ! -L "$at" ] && [ ! -e "$aa" ] && [ ! -L "$aa" ] || fail
# Each stream is renamed, never truncated. An existing destination is refused.
for path in "$T" "$A"; do
    mv "$path" "$path.rotated.$tag"
    (set -C; : > "$path")
    chown 101:101 "$path"
    chmod 0640 "$path"
done
active "$T" && active "$A" || fail
new_t=$(inode "$T")
new_a=$(inode "$A")
[ "$new_t" != "$old_t" ] && [ "$new_a" != "$old_a" ] || fail
printf '%s\n%s\n' "$new_t" "$new_a" >> "$L/transaction"
kill -USR1 1
printf '%s %s\n' "$new_t" "$new_a"
'''

FINALIZE = COMMON + r'''
tag=$1
old_t=$2
old_a=$3
new_t=$4
new_a=$5
[ "$(id -u)" = 0 ] || fail
master
secure_dir "${T%/*}" && secure_dir "${A%/*}" || fail
owned_lock "$tag"
regular "$L/transaction" || fail
expected=$(printf '%s\n%s\n%s\n%s\n%s\n' "$tag" "$old_t" "$old_a" "$new_t" "$new_a")
[ "$(cat "$L/transaction")" = "$expected" ] || fail
active "$T" && active "$A" || fail
[ "$(inode "$T")" = "$new_t" ] && [ "$(inode "$A")" = "$new_a" ] || fail
at="$T.rotated.$tag"
aa="$A.rotated.$tag"
regular "$at" && regular "$aa" || fail
[ "$(inode "$at")" = "$old_t" ] && [ "$(inode "$aa")" = "$old_a" ] || fail
chown 0:0 "$at" "$aa"
chmod 0600 "$at" "$aa"
[ "$(stat -c '%u:%g:%a' "$at")" = 0:0:600 ] || fail
[ "$(stat -c '%u:%g:%a' "$aa")" = 0:0:600 ] || fail
# Only transaction metadata is removed; no log content is deleted.
rm "$L/transaction"
printf 'PASS archives restricted: %s\n' "$tag"
'''


LOCK = COMMON + r'''
[ "$(id -u)" = 0 ] || fail
master
secure_dir "${T%/*}" && secure_dir "${A%/*}" || fail
mkdir "$L" || fail
printf '%s\n' "$1" > "$L/owner"
'''

UNLOCK = COMMON + r'''
[ "$(id -u)" = 0 ] || fail
owned_lock "$1"
[ ! -e "$L/transaction" ] && [ ! -L "$L/transaction" ] || fail
rm "$L/owner"
rmdir "$L"
'''

LIFECYCLE_INVENTORY = COMMON + r'''
[ "$(id -u)" = 0 ] || fail
master
secure_dir "${T%/*}" && secure_dir "${A%/*}" || fail
active "$T" && active "$A" || fail
if [ "$1" = dry-run ]; then
    [ ! -e "$L" ] && [ ! -L "$L" ] || fail
else
    owned_lock "$1"
    [ ! -e "$L/transaction" ] && [ ! -L "$L/transaction" ] || fail
fi
for stream in t a; do
    case "$stream" in t) path=$T ;; a) path=$A ;; esac
    printf 'active %s %s %s\n' "$stream" "$(inode "$path")" "$(stat -c '%s' "$path")"
    for file in "$path".rotated.*; do
        [ -e "$file" ] || [ -L "$file" ] || continue
        regular "$file" && [ "$(stat -c '%u:%g:%a' "$file")" = 0:0:600 ] || fail
        tag=${file#"$path".rotated.}
        valid_tag "$tag" || fail
        printf 'archive %s %s %s %s\n' "$stream" "$tag" \
            "$(inode "$file")" "$(stat -c '%s' "$file")"
    done
done
'''

PRUNE = COMMON + r'''
[ "$(id -u)" = 0 ] || fail
master
secure_dir "${T%/*}" && secure_dir "${A%/*}" || fail
owned_lock "$1"
[ ! -e "$L/transaction" ] && [ ! -L "$L/transaction" ] || fail
active "$T" && active "$A" || fail
[ "$(inode "$T")" = "$2" ] && [ "$(inode "$A")" = "$3" ] || fail
shift 3
archive_path() {
    case "$1" in t) prefix=$T ;; a) prefix=$A ;; *) fail ;; esac
    valid_tag "$2" || fail
    printf '%s.rotated.%s\n' "$prefix" "$2"
}
# Validate the entire deletion set before any removal. The root-owned
# directories and shared lock exclude cooperating writers/rotators.
validate() {
    while [ "$#" -gt 0 ]; do
        [ "$#" -ge 3 ] || fail
        file=$(archive_path "$1" "$2") || fail
        regular "$file" && [ "$(stat -c '%u:%g:%a' "$file")" = 0:0:600 ] || fail
        [ "$(inode "$file")" = "$3" ] || fail
        [ "$3" != "$(inode "$T")" ] && [ "$3" != "$(inode "$A")" ] || fail
        shift 3
    done
}
validate "$@"
while [ "$#" -gt 0 ]; do
    file=$(archive_path "$1" "$2") || fail
    validate "$1" "$2" "$3"
    rm "$file"
    printf 'PRUNED %s %s\n' "$1" "$2"
    shift 3
done
'''


class RotationError(RuntimeError):
    """Bounded diagnostic without raw Docker output."""


def console_free_flags():
    """Avoid opening or inheriting a Windows console for child processes."""
    return subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0


class Docker:
    executable = "docker"
    host = None

    def __init__(self):
        self.identity = self.inspect(CONTAINER)
        self.cid = self.identity.split()[0]

    @staticmethod
    def call(args, stage, script=None):
        try:
            endpoint = ["--host", Docker.host] if Docker.host else []
            result = subprocess.run(
                [Docker.executable, *endpoint, *args], input=script.encode("utf-8") if script is not None else None,
                capture_output=True, timeout=30, check=False,
                creationflags=console_free_flags(),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RotationError(f"{stage}: Docker invocation failed") from exc
        if result.returncode:
            raise RotationError(f"{stage}: exit {result.returncode}")
        try:
            return result.stdout.decode("utf-8").strip()
        except UnicodeError as exc:
            raise RotationError(f"{stage}: invalid Docker output") from exc

    def inspect(self, target):
        value = self.call(
            [
                "inspect", "--format",
                '{{.Id}} {{.State.StartedAt}} {{.State.Running}} '
                '{{index .Config.Labels "com.docker.compose.project"}} '
                '{{index .Config.Labels "com.docker.compose.service"}}',
                target,
            ],
            "container identity",
        )
        fields = value.split()
        if (
            len(fields) != 5
            or not re.fullmatch(r"[0-9a-f]{64}", fields[0])
            or fields[2:] != ["true", "adaptive-security-local", "gateway"]
        ):
            raise RotationError("expected a running LOCAL Compose Gateway")
        return value

    def stable(self):
        if self.inspect(self.cid) != self.identity:
            raise RotationError("Gateway restarted during transaction")

    def shell(self, uid, script, stage, *args):
        self.stable()
        return self.call(
            ["exec", "-i", "--user", uid, self.cid, "sh", "-s", "--", *args],
            stage, script,
        )


def pair(output):
    fields = output.split()
    if len(fields) != 2 or not all(INODE.fullmatch(item) for item in fields) or fields[0] == fields[1]:
        raise RotationError("invalid inode inventory")
    return tuple(fields)


def probe(docker, current, forbidden):
    results = []
    for uid, role in (("0:0", "master"), ("101:101", "worker")):
        result = docker.shell(uid, PROBE, role + " descriptor verification", role, *current, *forbidden)
        lines = result.splitlines()
        if not lines or not all(re.fullmatch(r"PID [0-9]+: telemetry=[1-9][0-9]* audit=[1-9][0-9]*", l)
                                for l in lines):
            raise RotationError("invalid descriptor evidence")
        if role == "master" and (len(lines) != 1 or not lines[0].startswith("PID 1:")):
            raise RotationError("invalid master descriptor evidence")
        results.extend(lines)
    return results


def rotate_locked(docker, tag, attempts=15, pause=time.sleep):
    if not TAG.fullmatch(tag):
        raise RotationError("invalid transaction tag")
    old = pair(docker.shell("0:0", INVENTORY, "pre-rotation inventory", tag))
    probe(docker, old, ("none", "none"))
    print("PASS pre-rotation descriptors")
    print("Transaction: " + tag, flush=True)
    new = pair(docker.shell("0:0", PREPARE, "rename/create/reopen", tag, *old))
    if set(new) & set(old):
        raise RotationError("active inode was not replaced")
    print("PASS rename/create and USR1 dispatch")
    print(f"Telemetry inode: {old[0]} -> {new[0]}")
    print(f"Audit inode: {old[1]} -> {new[1]}")
    for attempt in range(attempts):
        try:
            evidence = probe(docker, new, old)
            break
        except RotationError:
            if attempt == attempts - 1:
                raise RotationError("reopen not verified; preserve lock and archives") from None
            pause(1)
    for line in evidence:
        print(line)
    print("PASS new descriptors observed; old inodes not referenced by inspected processes")
    result = docker.shell("0:0", FINALIZE, "archive permission finalization", tag, *old, *new)
    if result != "PASS archives restricted: " + tag:
        raise RotationError("unexpected finalization response")
    print(result)
    print("Rotation complete; no log archives pruned by rotation stage")


def acquire(docker, tag):
    if not TAG.fullmatch(tag):
        raise RotationError("invalid transaction tag")
    docker.shell("0:0", LOCK, "acquire lifecycle lock", tag)


def release(docker, tag):
    docker.shell("0:0", UNLOCK, "release lifecycle lock", tag)


def rotate(docker, tag, attempts=15, pause=time.sleep):
    acquire(docker, tag)
    rotate_locked(docker, tag, attempts, pause)
    release(docker, tag)


def inventory(docker, tag):
    return parse_inventory(docker.shell("0:0", LIFECYCLE_INVENTORY, "lifecycle inventory", tag))


def lifecycle(docker, tag, dry_run=False, no_prune=False):
    if not dry_run:
        acquire(docker, tag)
    if not TAG.fullmatch(tag):
        raise RotationError("invalid transaction tag")
    active, archives = inventory(docker, "dry-run" if dry_run else tag)
    reasons, candidates = evaluate(active, archives, datetime.now(timezone.utc))
    print("Rotation triggers: " + (", ".join(reasons) or "none"))
    print(f"Existing archives eligible for pruning: {len(candidates)}")
    if dry_run:
        print("Dry run: no mutation; post-rotation pruning is recalculated in auto mode")
        return
    if reasons:
        rotate_locked(docker, tag)
        active, archives = inventory(docker, tag)
        _, candidates = evaluate(active, archives, datetime.now(timezone.utc))
    current = (active["t"].inode, active["a"].inode)
    if candidates and no_prune:
        print(f"Pruning disabled; eligible archives preserved: {len(candidates)}")
    elif candidates:
        probe(docker, current, tuple(item.inode for item in candidates))
        args = tuple(value for item in candidates for value in (item.stream, item.tag, item.inode))
        result = docker.shell("0:0", PRUNE, "safe archive pruning", tag, *current, *args)
        expected = [f"PRUNED {item.stream} {item.tag}" for item in candidates]
        if result.splitlines() != expected:
            raise RotationError("unexpected retention response")
        print(f"Pruned verified archives: {len(candidates)}")
    else:
        print("Pruned verified archives: 0")
    release(docker, tag)
    print("Lifecycle complete")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--force", action="store_true", help="rotate both streams; do not prune")
    modes.add_argument("--dry-run", action="store_true", help="read-only policy preview")
    modes.add_argument("--auto", action="store_true", help="apply rotation and retention policy")
    parser.add_argument("--no-prune", action="store_true", help="auto rotation without archive deletion")
    parser.add_argument("--docker-executable", type=Path, help="absolute Docker CLI path")
    parser.add_argument("--docker-host", choices=LOCAL_DOCKER_HOSTS, help="pin a LOCAL Windows Docker pipe")
    args = parser.parse_args()
    if args.docker_executable is not None:
        if not args.docker_executable.is_absolute() or not args.docker_executable.is_file():
            parser.error("Docker executable must be an existing absolute file")
        Docker.executable = str(args.docker_executable)
    if args.docker_host is not None:
        Docker.host = args.docker_host
    if args.no_prune and not args.auto:
        parser.error("--no-prune requires --auto")
    tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:12]
    try:
        docker = Docker()
        if args.force:
            rotate(docker, tag)
        else:
            lifecycle(docker, tag, dry_run=args.dry_run, no_prune=args.no_prune)
    except (RotationError, PolicyError, KeyboardInterrupt) as exc:
        print(f"FAIL lifecycle: {exc or 'interrupted'}", file=sys.stderr)
        print("Inspect persistent lock and archives; do not retry or unlock blindly.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
