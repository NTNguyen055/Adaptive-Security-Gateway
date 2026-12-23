"""Real OpenResty reopen test, only on a disposable, unnetworked local Gateway."""
import subprocess
import sys
import time
from pathlib import Path

import ec2_logs as ec2
import rotate_gateway_logs as rot

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "nginx/tests"))
import check_http_traffic as http


class Fixture(rot.Docker):
    def __init__(self, cid):
        self.cid = cid
        self.identity = self.inspect(cid)

    def inspect(self, target):
        value = self.call(["inspect", "--format",
            "{{.Id}} {{.HostConfig.NetworkMode}} {{.State.Running}} {{.State.StartedAt}}", target],
            "isolated fixture identity")
        if value.split()[:3] != [self.cid, "none", "true"]:
            raise rot.RotationError("invalid disposable container")
        return value


def main():
    setup = http.SCRIPT.split("openresty -t")[0]
    setup += rot.COMMON + r'''
D=$(dirname "$T")
chown 1000:1000 "$D"
chmod 0775 "$D"
touch "$T" "$D/error.log"
chown 0:0 "$T"
chmod 0644 "$T"
echo synthetic > "$T"
echo legacy > "$D/security.json.log"
chmod 0644 "$D/security.json.log"
chmod 0644 "$D/error.log"
umask 022
exec openresty -g 'daemon off;'
'''
    cid = subprocess.check_output(["docker", "run", "--rm", "--network", "none", "--pull", "never",
        "-d", "--tmpfs", ec2.TELEMETRY, "--add-host", "docapp_django:127.0.0.1", "-e", "FAIL_TELEMETRY=0",
        "-v", f"{ROOT}/nginx/nginx.conf:/usr/local/openresty/nginx/conf/nginx.conf:ro",
        "-v", f"{ROOT}/nginx/lua:/test-lua:ro", "--entrypoint", "sh",
        http.IMAGE, "-ec", setup], text=True, timeout=20).strip()
    try:
        time.sleep(2)
        docker = Fixture(cid)
        print(docker.shell("0:0", rot.COMMON + r'''
stat -c '%n %F %u:%g %a %h' "$(dirname "$T")" "$(dirname "$T")"/* "$(dirname "$A")" "$A"
''', "fixture permissions"))
        for _ in range(2):
            ec2.run(docker, "prepare")
        docker.shell("101:101", rot.COMMON + r'''
test -r "$T" && test ! -r "$(dirname "$T")/security.json.log" && test ! -w "$(dirname "$T")"
''', "worker access")
        ec2.run(docker, "rotate-if-due")
        active, archives = rot.inventory(docker, "dry-run")
        assert len(archives) == 2 and {a.stream for a in archives} == {"t", "a"}
        docker.shell("0:0", rot.COMMON + r'''
test "$(cat "$T".rotated.*)" = synthetic
test "$(cat "$(dirname "$T")/security.json.log")" = legacy
''', "synthetic contents")
        docker.shell("101:101", rot.COMMON + r'''
test -r "$T" && test ! -r "$T".rotated.*
curl -ksSf --max-time 4 https://127.0.0.1/health/ >/dev/null
''', "worker access after reopen")
        print(docker.shell("0:0", rot.COMMON + r'''
stat -c '%n %F %u:%g %a %h' "$(dirname "$T")"/* "$(dirname "$A")" "$A"
''', "post-rotation permissions"))
        ec2.run(docker, "prepare")
        print("PASS permission migration, idempotence, paired rotation, archive privacy and health")
    finally:
        subprocess.run(["docker", "stop", "-t", "2", cid], timeout=15, check=True)


if __name__ == "__main__":
    main()
