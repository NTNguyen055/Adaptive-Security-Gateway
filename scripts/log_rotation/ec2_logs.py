"""ASG EC2 only. Separate from the LOCAL controller. Never prune or force a rotation."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
import uuid

import rotate_gateway_logs as rot

BASE = Path("/home/ubuntu/appointment-web")
APP = BASE / "Adaptive-Security-Gateway"
PROJECT = "adaptive-security-gateway"
TELEMETRY = "/usr/local/openresty/nginx/logs"
AUDIT = "/var/log/asg-audit"

# The host bind hides the permissions set by nginx/Dockerfile. Only accept
# the observed legacy layout, fresh mkdir defaults, or our own final state.
PREPARE = rot.COMMON + r'''
[ "$(id -u)" = 0 ] && [ "$(id -u gateway):$(id -g gateway)" = 101:101 ] || fail
master
D=$(dirname "$T")
legacy="$D/security.json.log"
secure_dir "$(dirname "$A")" && active "$A" || fail
[ ! -e "$L" ] && [ ! -L "$L" ] || fail
[ -d "$D" ] && [ ! -L "$D" ] || fail
case "$(stat -c '%u:%g:%a' "$D")" in
    1000:1000:775|1000:1000:755|1000:1000:750|0:101:750|0:101:775|0:101:755) ;;
    *) fail ;;
esac
validate_files() {
    regular "$T" || fail
    case "$(stat -c '%u:%g:%a' "$T")" in
        0:0:644|0:0:640|101:101:640) ;;
        *) fail ;;
    esac
    for f in "$legacy" "$D/error.log"; do
        if [ -e "$f" ] || [ -L "$f" ]; then
            regular "$f" || fail
            case "$(stat -c '%u:%g:%a' "$f")" in
                0:0:644|0:0:640|0:0:600) ;;
                101:0:600) [ "$f" = "$D/error.log" ] || fail ;; # USR1 reopens error.log as gateway
                *) fail ;;
            esac
        fi
    done
}
validate_files
before=$(inode "$T")
if ! secure_dir "$D"; then
    chown 0:101 "$D"
    chmod 0750 "$D"
fi
secure_dir "$D" || fail
validate_files
[ "$(inode "$T")" = "$before" ] || fail
if ! active "$T"; then
    chmod 0640 "$T"
    chown 101:101 "$T"
fi
for f in "$legacy" "$D/error.log"; do
    if [ -f "$f" ]; then chmod 0600 "$f"; fi
done
active "$T" && [ "$(inode "$T")" = "$before" ] || fail
echo 'PASS telemetry permissions'
'''


def identity(info):
    try:
        cid, started = info["id"], info["started"]
        mounts = {m["Destination"]: m for m in info["mounts"]}
        telemetry, audit = mounts[TELEMETRY], mounts[AUDIT]
        valid = (re.fullmatch("[0-9a-f]{64}", cid) and started and info["running"] is True
                 and info["project"] == PROJECT and info["service"] == "gateway"
                 and info["workdir"] == str(APP) and info["name"] == "/"+rot.CONTAINER
                 and telemetry["Type"] == "bind" and telemetry["RW"] is True
                 and telemetry["Source"] == str(APP / "logs/nginx")
                 and audit["Type"] == "volume" and audit["RW"] is True
                 and audit["Name"] == PROJECT+"_gateway_audit")
        if valid:
            return cid+" "+started
    except (KeyError, TypeError, ValueError):
        pass
    raise rot.RotationError("unexpected EC2 Gateway identity or mounts")


class EC2Gateway(rot.Docker):
    @staticmethod
    def call(args, stage, script=None):
        return rot.Docker.call(["--host=unix:///var/run/docker.sock", *args], stage, script)

    def inspect(self, target):
        fmt = ('{"id":{{json .Id}},"started":{{json .State.StartedAt}},"running":{{json .State.Running}},'
               '"name":{{json .Name}},"mounts":{{json .Mounts}},'
               '"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
               '"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
               '"workdir":{{json (index .Config.Labels "com.docker.compose.project.working_dir")}}}')
        return identity(json.loads(self.call(["inspect", "--type=container", "--format", fmt, target],
                                             "EC2 Gateway identity")))


def run(docker, mode):
    if mode == "prepare":
        print(docker.shell("0:0", PREPARE, "telemetry permission migration"))
    docker.shell("65532:101", rot.COMMON + r'''
test -r "$T" && test ! -w "$T" && test ! -w "$(dirname "$T")" || fail
test ! -r "$(dirname "$T")/security.json.log" && test ! -r "$(dirname "$T")/error.log" || fail
''', "reader access")
    active, _ = rot.inventory(docker, "dry-run")
    rot.probe(docker, (active["t"].inode, active["a"].inode), ("none", "none"))
    tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:12]
    rot.lifecycle(docker, tag, dry_run=mode != "rotate-if-due", no_prune=True)
    docker.stable()


def main():
    import fcntl
    import os

    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("mode", choices=("check", "check-deploy", "prepare", "rotate-if-due"),
                     default="check", nargs="?")
    args = cli.parse_args()
    try:
        # Jenkins holds the same directory lock across checkout, activation and rollback.
        if args.mode in ("prepare", "check-deploy"):
            fd = 9
            if not os.path.samestat(os.fstat(fd), BASE.stat()):
                raise rot.RotationError("expected deploy lock on fd 9")
        else:
            fd = os.open(BASE, os.O_DIRECTORY | os.O_NOFOLLOW)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if (APP / "logs/nginx").resolve(strict=True) != APP / "logs/nginx":
            raise rot.RotationError("unexpected telemetry bind path")
        run(EC2Gateway(), args.mode)
    except (OSError, ValueError, rot.RotationError, rot.PolicyError) as exc:
        print(f"EC2 log preflight failed: {exc}. Inspect permissions and locks before retry.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
