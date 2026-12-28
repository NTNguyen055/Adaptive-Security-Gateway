"""Offline shared-dict checks and paired CPU measurements against P6.1."""
from pathlib import Path
import json
import statistics
import subprocess

ROOT = Path(__file__).resolve().parents[2]
BASE = "b7867de390dc412f75239f6805cb4eef5ffd35c5"
IMAGE = "adaptive-security-gateway:local"


def main():
    baseline = subprocess.check_output(["git", "show", BASE + ":nginx/lua/adaptive_policy.lua"], cwd=ROOT)
    window = subprocess.check_output(["git", "show", BASE + ":nginx/lua/ml_window_tracker.lua"], cwd=ROOT)
    config = b"""worker_processes 4;
pid /tmp/check.pid;
error_log stderr warn;
events { worker_connections 128; }
http {
    lua_package_path "/src/?.lua;;";
    lua_shared_dict results 5m;
    lua_shared_dict pressure 128k;
    init_worker_by_lua_file /lab/adaptive_workers.lua;
}
"""
    script = b"""set -eu
mkdir -p /tmp/logs
cat >/tmp/before.lua <<'BEFORE'
""" + baseline + b"""
BEFORE
cat >/tmp/window.lua <<'WINDOW'
""" + window + b"""
WINDOW
cat >/tmp/check.conf <<'CONFIG'
""" + config + b"""
CONFIG
openresty -p /tmp -c /tmp/check.conf
trap 'kill -QUIT "$(cat /tmp/check.pid)"' EXIT
for i in $(seq 1 90); do
    if test -s /tmp/result.json; then
        kill -HUP "$(cat /tmp/check.pid)"
        for j in $(seq 1 10); do
            if test -f /tmp/reloaded; then cat /tmp/result.json; exit 0; fi
            sleep 1
        done
        exit 2
    fi
    sleep 1
done
exit 1
"""
    result = subprocess.check_output([
        "docker", "run", "--rm", "-i", "--network", "none", "--pull", "never",
        "-v", f"{ROOT / 'nginx/lua'}:/src:ro",
        "-v", f"{Path(__file__).parent.resolve()}:/lab:ro",
        "--entrypoint", "sh", IMAGE, "-s",
    ], input=script, timeout=110)
    data = json.loads(result)
    data["reload"] = True
    print(json.dumps(data))
    for scenario in ("fresh", "repeat", "window"):
        rows = data[scenario]
        before, after = [statistics.median(row[i] for row in rows) for i in (0, 1)]
        print(f"{scenario}: {before:.3f} -> {after:.3f} CPU us/op ({after-before:+.3f})")


if __name__ == "__main__":
    main()
