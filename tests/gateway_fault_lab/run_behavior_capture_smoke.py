#!/usr/bin/env python3
"""Isolated, benign two-worker observation smoke; no dataset certification."""

import argparse
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.behavioral.capture_boundary import CaptureBoundary, epoch_ms, scoped_token
from ml.behavioral.collector_reference import Collector
from ml.behavioral.feature_reference import Coverage, integer


COUNT = 24
PATH = b"/fixture"
UA = b"asg-benign-smoke/1"
PEER = b"127.0.0.1"
MAX_EXPORT = 128 * 1024
IMAGE = "adaptive-security-gateway:local"
SAFE_REASONS = frozenset({
    "image_id_mismatch", "source_mismatch", "cleanup_unverified", "export_size",
    "client_evidence", "duplicate_json_field",
    "worker_schema", "worker_roster", "worker_instance", "generation_mismatch", "worker_drain_or_loss",
    "clock_order", "worker_event_count", "group_mismatch", "event_clock_order", "equality_token_mismatch",
    "completion_mismatch", "event_kind", "worker_correlation_count", "fixture_reconciliation",
    "boundary_rejected", "collector_count", "unexpected_certification",
    "runtime_failed:setup", "runtime_failed:config", "runtime_failed:start",
    "runtime_failed:benign_fixture", "runtime_failed:drain", "runtime_failed:export",
    "runtime_failed:docker_or_runtime",
})

# No production configuration, Redis, upstream, real users or exposed port.
CONF = r'''
worker_processes 2;
error_log logs/error.log notice;
pid logs/nginx.pid;
events { worker_connections 64; }
http {
    access_log off;
    client_body_temp_path client_body;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    uwsgi_temp_path uwsgi;
    scgi_temp_path scgi;
    lua_package_path "/workspace/nginx/lua/?.lua;/workspace/nginx/vendor/?.lua;;";
    lua_shared_dict prometheus_metrics 1m;
    init_worker_by_lua_block {
        smoke_slot = ngx.worker.id()
        assert(smoke_slot == 0 or smoke_slot == 1)
        local key = (("@KEY@"):gsub("%x%x", function(pair)
            return string.char(tonumber(pair, 16))
        end))
        local tokenize = require("behavior_token").new(key, "@GEN@")
        assert(tokenize("group", "127.0.0.1") == "@GROUP@")
        smoke_capture = require("behavior_capture").new({
            generation = "@GEN@", tokenize = tokenize, groups = { "@GROUP@" },
            start_ms = @START@, duration_ms = 300000,
            max_events = 64, max_per_group = 64,
        })
        smoke_observer = require("behavior_observer")
        assert(smoke_observer.init(require("prometheus").init("prometheus_metrics")))
        assert(smoke_observer.attach_capture(smoke_capture))
        local ready = assert(io.open(ngx.config.prefix() .. "ready-" .. smoke_slot, "w"))
        assert(ready:write("ready\n"))
        assert(ready:close())
    }
    exit_worker_by_lua_block {
        if smoke_capture then
            local closed = smoke_capture:close()
            ngx.update_time()
            local envelope = {
                generation = smoke_capture.generation, slot = smoke_slot,
                pid = ngx.worker.pid(), closed = closed,
                loss = smoke_capture.failure ~= nil,
                closed_at_ms = math.floor(ngx.now() * 1000),
                events = smoke_capture.events,
            }
            local output = assert(io.open(ngx.config.prefix() .. "worker-" .. smoke_slot .. ".json", "w"))
            assert(output:write(assert(require("cjson.safe").encode(envelope)), "\n"))
            assert(output:close())
        end
    }
    server {
        listen 127.0.0.1:18080 reuseport;
        location = /fixture {
            access_by_lua_block { smoke_observer.start("main") }
            content_by_lua_block { ngx.say("ok") }
            log_by_lua_block { smoke_observer.finish() }
        }
        location / { return 404; }
    }
}
'''

SHELL = r'''
set -eu
umask 077
stage=setup
work=$(mktemp -d)
master=''
cleanup() {
    rc=$?
    trap - EXIT
    if [ -n "$master" ]; then
        kill -TERM "$master" 2>/dev/null || true
        wait "$master" 2>/dev/null || true
    fi
    rm -rf "$work"
    if [ "$rc" -ne 0 ]; then printf 'SMOKE_FAILED_STAGE=%s\n' "$stage" >&2; fi
    exit "$rc"
}
trap cleanup EXIT
mkdir -p "$work/logs"
cat > "$work/nginx.conf" <<'ASG_SMOKE_CONF'
@CONF@
ASG_SMOKE_CONF
stage=config
openresty -p "$work/" -c "$work/nginx.conf" -t > "$work/config.out" 2>&1
stage=start
openresty -p "$work/" -c "$work/nginx.conf" -g 'daemon off;' > "$work/master.out" 2>&1 &
master=$!
step=0
while [ ! -f "$work/ready-0" ] || [ ! -f "$work/ready-1" ]; do
    kill -0 "$master"
    step=$((step + 1))
    [ "$step" -lt 100 ]
    sleep 0.1
done
stage=benign_fixture
n=0
while [ "$n" -lt @COUNT@ ]; do
    code=$(curl --noproxy '*' --silent --fail --max-time 3 --http1.1 \
        -H 'Connection: close' -A 'asg-benign-smoke/1' \
        -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/fixture)
    [ "$code" = 200 ]
    n=$((n + 1))
done
stage=drain
kill -QUIT "$master"
wait "$master"
master=''
stage=export
if grep -q '\[BEHAVIOR\] observation_failed' "$work/logs/error.log"; then exit 1; fi
printf 'CLIENT_OK %s\n' "$n"
for slot in 0 1; do
    file="$work/worker-$slot.json"
    [ -f "$file" ]
    [ "$(wc -c < "$file")" -le 65536 ]
    cat "$file"
done
'''


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate_json_field")
        result[key] = value
    return result


def validate(raw, generation, key, start_ms, clock=epoch_ms):
    """Validate the closed fixture, not arbitrary traffic or a completeness proof."""
    require(type(raw) is bytes and len(raw) <= MAX_EXPORT, "export_size")
    lines = raw.splitlines()
    require(len(lines) == 3 and lines[0] == f"CLIENT_OK {COUNT}".encode(), "client_evidence")
    envelopes = [json.loads(line, object_pairs_hook=unique_object) for line in lines[1:]]
    fields = {"generation", "slot", "pid", "closed", "loss", "closed_at_ms", "events"}
    group = scoped_token(key, generation, "group", PEER)
    path = scoped_token(key, generation, "path", PATH)
    ua = scoped_token(key, generation, "ua", UA)
    workers = []
    pids = set()
    seen = set()
    now = clock()
    counts = []
    for envelope in envelopes:
        require(type(envelope) is dict and envelope.keys() == fields, "worker_schema")
        slot, pid = envelope["slot"], envelope["pid"]
        require(integer(slot, 0, 1) and slot not in seen, "worker_roster")
        require(integer(pid, 1) and pid not in pids, "worker_instance")
        seen.add(slot)
        pids.add(pid)
        require(envelope["generation"] == generation, "generation_mismatch")
        require(envelope["closed"] is True and envelope["loss"] is False, "worker_drain_or_loss")
        closed = envelope["closed_at_ms"]
        require(integer(closed, start_ms, now), "clock_order")
        events = envelope["events"]
        require(type(events) is list and 0 < len(events) <= 2 * COUNT, "worker_event_count")
        arrivals = completions = 0
        for event in events:
            require(type(event) is dict and event.get("group") == group, "group_mismatch")
            require(integer(event.get("at_ms"), start_ms, closed), "event_clock_order")
            if event.get("kind") == "arrival":
                require(event.get("uri_token") == path and event.get("ua_token") == ua,
                        "equality_token_mismatch")
                arrivals += 1
            elif event.get("kind") == "completion":
                require(event.get("status") == 200 and integer(event.get("request_bytes"), 1)
                        and event.get("login_outcome") == "not_applicable", "completion_mismatch")
                completions += 1
            else:
                raise ValueError("event_kind")
        require(arrivals == completions and arrivals > 0, "worker_correlation_count")
        worker = hashlib.sha256(f"{generation}:{slot}:{pid}".encode()).hexdigest()[:32]
        workers.append(worker)
        counts.append(arrivals)
    require(seen == {0, 1} and sum(counts) == COUNT, "fixture_reconciliation")
    collector = Collector(generation, [group], start_ms)
    boundary = CaptureBoundary(collector, workers, clock=clock)
    for worker, envelope in zip(workers, envelopes):
        require(boundary.ingest(generation, worker, envelope["events"]), "boundary_rejected")
    require(collector.event_count == 2 * COUNT, "collector_count")
    snapshot = boundary.snapshot(group)
    require(snapshot.coverage == Coverage() and not boundary.eligible, "unexpected_certification")
    return {"requests": COUNT, "events": collector.event_count, "workers": len(workers),
            "requests_by_worker": counts, "producer_drained": True, "coverage_certified": False,
            "dataset_eligible": False}


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], capture_output=True, check=False, **kwargs)


def verify_sources():
    sha256 = {
        "nginx/lua/behavior_capture.lua":
            "5a55c66b1d685b61319781f7e05faae5eb9334d923cb392ed798b2b9fecd9a7a",
        "nginx/lua/behavior_token.lua":
            "85dacd21129be4bf7f1d295effaf1f9a5849010f46ee13f17875070329279f0b",
        "ml/behavioral/collector_reference.py":
            "985ea7b64fa3afbb7fd1c86c95612720807191c788d05f5774ac99b1d64680c2",
        "ml/behavioral/capture_boundary.py":
            "8be4f75102d20875fae5d7d1dcc5e06bbc0926cb8ffaa9e562512fb86c4795ef",
    }
    blobs = {
        "nginx/lua/behavior_observer.lua": "61a30c9f05b6bf93491ff65bf0b23809379dd1c7",
        "ml/behavioral/feature_reference.py": "41dcc94998d1193a071d0fb93d4591d0dfdb7da8",
    }
    for path, expected in sha256.items():
        require(hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == expected, "source_mismatch")
    for path, expected in blobs.items():
        data = (ROOT / path).read_bytes()
        blob = f"blob {len(data)}\0".encode() + data
        require(hashlib.sha1(blob, usedforsecurity=False).hexdigest() == expected, "source_mismatch")


def run(expected_image):
    verify_sources()
    inspected = docker("image", "inspect", IMAGE, "--format", "{{.Id}}", timeout=15)
    require(inspected.returncode == 0 and inspected.stdout.decode().strip() == expected_image,
            "image_id_mismatch")
    key, generation = secrets.token_bytes(32), secrets.token_hex(16)
    group = scoped_token(key, generation, "group", PEER)
    start = epoch_ms()
    conf = (CONF.replace("@KEY@", key.hex()).replace("@GEN@", generation)
            .replace("@GROUP@", group).replace("@START@", str(start)))
    script = SHELL.replace("@CONF@", conf).replace("@COUNT@", str(COUNT)).encode()
    name = "asg-p2-smoke-" + secrets.token_hex(8)
    try:
        result = docker("run", "--rm", "-i", "--pull", "never", "--name", name,
                        "--network", "none", "--user", "101:101", "--cap-drop", "ALL",
                        "--security-opt", "no-new-privileges", "--pids-limit", "64",
                        "--mount", f"type=bind,source={ROOT},target=/workspace,readonly",
                        "--entrypoint", "/bin/sh", expected_image, "-s", input=script, timeout=150)
        if result.returncode != 0:
            stages = {b"setup", b"config", b"start", b"benign_fixture", b"drain", b"export"}
            stage = next((line.split(b"=", 1)[1] for line in result.stderr.splitlines()
                          if line.startswith(b"SMOKE_FAILED_STAGE=")
                          and line.split(b"=", 1)[1] in stages), b"docker_or_runtime")
            raise ValueError("runtime_failed:" + stage.decode())
        summary = validate(result.stdout, generation, key, start)
    finally:
        # Remove only the uniquely named disposable lab container, including on timeout.
        docker("rm", "-f", name, timeout=20)
        remaining = docker("container", "ls", "-a", "--filter", f"name=^/{name}$",
                           "--format", "{{.Names}}", timeout=20)
        require(remaining.returncode == 0 and not remaining.stdout.strip(), "cleanup_unverified")
    summary.update({"gateway_image": expected_image, "source_identity_verified": True,
                    "cleanup_verified": True})
    return summary


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.gen, self.key, self.start = "a" * 32, b"k" * 32, 60000
        group = scoped_token(self.key, self.gen, "group", PEER)
        path = scoped_token(self.key, self.gen, "path", PATH)
        ua = scoped_token(self.key, self.gen, "ua", UA)
        self.envelopes = []
        for slot in (0, 1):
            events = []
            for i in range(COUNT // 2):
                seq = 2 * i + 1
                events.extend([dict(kind="arrival", sequence=seq, at_ms=61000 + seq,
                                    group=group, uri_token=path, ua_token=ua),
                               dict(kind="completion", sequence=seq + 1, at_ms=61001 + seq,
                                    group=group, arrival_sequence=seq, status=200,
                                    request_bytes=100, login_outcome="not_applicable")])
            self.envelopes.append(dict(generation=self.gen, slot=slot, pid=10 + slot, closed=True,
                                       loss=False, closed_at_ms=62000, events=events))

    def check(self):
        raw = (f"CLIENT_OK {COUNT}\n" + "\n".join(map(json.dumps, self.envelopes))).encode()
        return validate(raw, self.gen, self.key, self.start, clock=lambda: 63000)

    def test_fixture(self):
        self.assertEqual(self.check()["events"], 48)
        self.assertFalse(self.check()["dataset_eligible"])

    def test_missing_worker(self):
        self.envelopes.pop()
        with self.assertRaises(ValueError):
            self.check()

    def test_reported_loss(self):
        self.envelopes[0]["loss"] = True
        with self.assertRaises(ValueError):
            self.check()

    def test_bad_correlation(self):
        self.envelopes[0]["events"][1]["arrival_sequence"] = 9
        with self.assertRaises(ValueError):
            self.check()

    def test_extra_field(self):
        self.envelopes[0]["events"][0]["raw"] = "synthetic-canary"
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_group(self):
        self.envelopes[0]["events"][0]["group"] = "f" * 32
        with self.assertRaises(ValueError):
            self.check()

    def test_missing_pair(self):
        del self.envelopes[0]["events"][-2:]
        with self.assertRaises(ValueError):
            self.check()

    def test_clock_ahead(self):
        self.envelopes[0]["closed_at_ms"] = 64000
        with self.assertRaises(ValueError):
            self.check()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--expected-image-id")
    args = parser.parse_args()
    if args.self_test:
        return int(not unittest.TextTestRunner(verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(ValidationTests)).wasSuccessful())
    if not args.expected_image_id:
        parser.error("--expected-image-id is required for the isolated runtime smoke")
    try:
        print(json.dumps(run(args.expected_image_id), indent=2))
        print("PASS: isolated observation transport; coverage and dataset qualification remain OPEN")
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        reason = str(exc) if isinstance(exc, ValueError) else "runtime_or_io"
        if reason not in SAFE_REASONS:
            reason = "validation_or_runtime"
        print(f"FAIL: {reason}; no dataset eligible", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
