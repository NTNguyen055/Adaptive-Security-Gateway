"""Test limit decisions and shared refresh ownership on isolated OpenResty workers."""
import json
from statistics import median

from run_p64_replay import docker, ROOT, HERE

SCRIPT = """
set -eu
/usr/local/openresty/luajit/bin/luajit /lab/p64b_limits.lua >&2
mkdir -p /tmp/logs
cat > /tmp/lab.conf <<'EOF'
worker_processes 4;
pid /tmp/pid;
error_log stderr warn;
events { worker_connections 128; }
http {
    lua_package_path "/src/?.lua;/lab/?.lua;;";
    lua_shared_dict results 5m;
    init_worker_by_lua_file /lab/p64b_workers.lua;
}
EOF
openresty -p /tmp -c /tmp/lab.conf
trap 'kill -QUIT "$(cat /tmp/pid)"' EXIT
for i in $(seq 1 20); do
    if test -s /tmp/result.json; then
        kill -HUP "$(cat /tmp/pid)"
        for j in $(seq 1 10); do
            if test -f /tmp/reloaded; then cat /tmp/result.json; exit 0; fi
            sleep 1
        done
        exit 1
    fi
    sleep 1
done
exit 1
"""

if __name__ == "__main__":
    output = docker(["-v", f"{ROOT}/nginx/lua:/src:ro", "-v", f"{HERE}:/lab:ro"],
                    ["--entrypoint", "sh", "adaptive-security-gateway:local", "-c", SCRIPT], {})
    result = json.loads(output)
    print("PASS: four workers, TTL, cooldown and reload,", result["claims"], "claims")
    print("Median CPU us/refresh check, baseline and Confirm:",
          [round(median(column), 3) for column in zip(*result["cpu"])])
    print(json.dumps(result))
