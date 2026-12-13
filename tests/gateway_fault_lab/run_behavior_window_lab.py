#!/usr/bin/env python3
"""Benign, loopback-only live window qualification; not a training capture.

Uses the existing smoke lab's pinned dependencies. No production configuration,
external targets, raw exports, Redis, Django or persistent container volumes.
"""

import argparse
from collections import Counter
import hashlib
import json
import secrets
import subprocess
import time
import unittest

from run_behavior_capture_smoke import (
    CONF, IMAGE, PATH, PEER, ROOT, UA, docker, require, unique_object, verify_sources,
)
from ml.behavioral.capture_boundary import CaptureBoundary, WorkerCheckpoint, epoch_ms, scoped_token
from ml.behavioral.collector_reference import Collector
from ml.behavioral.feature_reference import Coverage, features_at, integer, previous_window


PREFIX = "/tmp/asg-window/"
PER_PHASE = 12
CLOCK_MARGIN = 250
MAX_EXPORT = 128 * 1024
SLOTS = (0, 1)
READY = r'''
        local prefix = ngx.config.prefix()
        local ready = assert(io.open(prefix .. "ready-" .. smoke_slot .. ".tmp", "w"))
        assert(ready:write(tostring(ngx.worker.pid()), "\n"))
        assert(ready:close())
        assert(os.rename(prefix .. "ready-" .. smoke_slot .. ".tmp",
            prefix .. "ready-" .. smoke_slot))
        local published = false
        assert(ngx.timer.every(0.2, function(premature)
            if premature or published then return end
            local marker = io.open(prefix .. "checkpoint", "r")
            if not marker then return end
            marker:close()
            ngx.update_time()
            local envelope = {
                generation = smoke_capture.generation, slot = smoke_slot,
                pid = ngx.worker.pid(), loss = smoke_capture.failure ~= nil,
                pending = smoke_capture.pending_count,
                exported_at_ms = math.floor(ngx.now() * 1000), events = smoke_capture.events,
            }
            local name = prefix .. "live-" .. smoke_slot
            local output = assert(io.open(name .. ".tmp", "w"))
            assert(output:write(assert(require("cjson.safe").encode(envelope)), "\n"))
            assert(output:close())
            assert(os.rename(name .. ".tmp", name .. ".json"))
            published = true
        end))
'''
OLD_READY = '''        local ready = assert(io.open(ngx.config.prefix() .. "ready-" .. smoke_slot, "w"))
        assert(ready:write("ready\\n"))
        assert(ready:close())'''


def config(key, generation, start):
    group = scoped_token(key, generation, "group", PEER)
    require(CONF.count(OLD_READY) == 1, "smoke_config_changed")
    conf = CONF.replace(OLD_READY, READY.rstrip())
    require(conf.count('ngx.say("ok")') == 1, "smoke_config_changed")
    conf = conf.replace('ngx.say("ok")', 'ngx.print(ngx.worker.id())')
    old_export = ('local output = assert(io.open(ngx.config.prefix() .. "worker-" '
                  '.. smoke_slot .. ".json", "w"))')
    require(conf.count(old_export) == 1, "smoke_config_changed")
    conf = conf.replace(old_export, 'local name = ngx.config.prefix() .. "worker-" .. smoke_slot\n'
                        '            local output = assert(io.open(name .. ".tmp", "w"))')
    old_close = '            assert(output:close())\n        end\n    }'
    require(conf.count(old_close) == 1, "smoke_config_changed")
    conf = conf.replace(old_close, '            assert(output:close())\n'
                        '            assert(os.rename(name .. ".tmp", name .. ".json"))\n'
                        '        end\n    }')
    return (conf.replace("@KEY@", key.hex()).replace("@GEN@", generation)
            .replace("@GROUP@", group).replace("@START@", str(start)))


SETUP = r'''
set -eu
umask 077
mkdir -p /tmp/asg-window/logs
cat > /tmp/asg-window/nginx.conf
openresty -p /tmp/asg-window/ -c nginx.conf -t >/dev/null 2>&1
openresty -p /tmp/asg-window/ -c nginx.conf >/dev/null 2>&1
'''
PROBE = r'''
set -eu
n=0
while [ "$n" -lt 12 ]; do
    reply=$(curl --noproxy '*' --silent --fail --max-time 2 --http1.1 \
        -H 'Connection: close' -A 'asg-benign-smoke/1' -w ':%{http_code}' \
        http://127.0.0.1:18080/fixture)
    case "$reply" in 0:200|1:200) printf '%s\n' "${reply%:*}" ;; *) exit 1 ;; esac
    n=$((n + 1))
done
'''
ROSTER = r'''
set -eu
cd /tmp/asg-window
for slot in 0 1; do
    pid=$(cat "ready-$slot")
    case "$pid" in ''|*[!0-9]*) exit 1 ;; esac
    kill -0 "$pid"
    printf '%s\n' "$pid"
done
kill -0 "$(cat logs/nginx.pid)"
'''


class Lab:
    def __init__(self, image, key, generation, start):
        self.image = image
        self.name = "asg-p2-window-" + secrets.token_hex(8)
        self.key, self.generation, self.start = key, generation, start

    def call(self, shell, stage, timeout=15, data=None):
        result = docker("exec", "-i", self.name, "/bin/sh", "-c", shell,
                        input=data, timeout=timeout)
        require(result.returncode == 0, stage)
        return result.stdout

    def __enter__(self):
        try:
            result = docker("run", "-d", "--pull", "never", "--name", self.name,
                            "--network", "none", "--user", "101:101", "--cap-drop", "ALL",
                            "--security-opt", "no-new-privileges", "--pids-limit", "64",
                            "--mount", f"type=bind,source={ROOT},target=/workspace,readonly",
                            "--entrypoint", "/bin/sh", self.image, "-c", "sleep 240", timeout=25)
            require(result.returncode == 0, "container_start")
            self.call(SETUP, "nginx_setup", data=config(self.key, self.generation, self.start).encode())
            return self
        except BaseException:
            self.cleanup()
            raise

    def __exit__(self, *_):
        self.cleanup()

    def cleanup(self):
        docker("rm", "-f", self.name, timeout=20)
        remaining = docker("container", "ls", "-a", "--filter", f"name=^/{self.name}$",
                           "--format", "{{.Names}}", timeout=20)
        require(remaining.returncode == 0 and not remaining.stdout.strip(), "cleanup_unverified")

    def roster(self, previous=None):
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            result = docker("exec", self.name, "/bin/sh", "-c", ROSTER, timeout=5)
            if result.returncode == 0:
                lines = result.stdout.splitlines()
                if len(lines) == 2 and all(line.isdigit() for line in lines):
                    pids = tuple(map(int, lines))
                    if len(set(pids)) == 2 and all(pid > 0 for pid in pids):
                        if previous is None or all(a != b for a, b in zip(previous, pids)):
                            return pids
            time.sleep(0.2)
        raise ValueError("worker_roster_unavailable")

    def export(self, live):
        pattern = "live" if live else "worker"
        shell = f'''set -eu
cd {PREFIX}
n=0
while [ ! -f {pattern}-0.json ] || [ ! -f {pattern}-1.json ]; do
    n=$((n + 1)); [ "$n" -lt 50 ]; sleep 0.1
done
if grep -q '\\[BEHAVIOR\\] observation_failed' logs/error.log; then exit 1; fi
for slot in 0 1; do
    file="{pattern}-$slot.json"
    [ "$(wc -c < "$file")" -le 65536 ]
    cat "$file"
done
'''
        return decode(self.call(shell, "worker_export", timeout=12))


def decode(raw):
    require(type(raw) is bytes and len(raw) <= MAX_EXPORT, "export_size")
    lines = raw.splitlines()
    require(len(lines) == 2, "export_count")
    return [json.loads(line, object_pairs_hook=unique_object) for line in lines]


def wait_until(target):
    remaining = (target - epoch_ms()) / 1000
    require(-0.25 <= remaining <= 130, "schedule_missed")
    deadline = time.monotonic() + max(0, remaining) + 2
    while epoch_ms() < target:
        require(time.monotonic() < deadline, "consumer_clock_drift")
        time.sleep(min(0.1, max(0.001, (target - epoch_ms()) / 1000)))


def probe(lab, earliest, latest):
    wait_until(earliest)
    first, mono = epoch_ms(), time.monotonic()
    result = lab.call(PROBE, "benign_fixture", timeout=15)
    last = epoch_ms()
    require(abs((last - first) - (time.monotonic() - mono) * 1000) <= CLOCK_MARGIN,
            "consumer_clock_drift")
    require(earliest <= first <= last <= latest, "phase_timing")
    slots = result.splitlines()
    require(len(slots) == PER_PHASE and all(s in (b"0", b"1") for s in slots), "client_evidence")
    return first, last, Counter(map(int, slots))


def worker_id(generation, slot, pid):
    return hashlib.sha256(f"{generation}:{slot}:{pid}".encode()).hexdigest()[:32]


def validate_live(envelopes, roster, generation, key, start, end, phases, trigger, received):
    """Independent per-slot client counts + quiet period, not inferred sequence coverage."""
    require(type(envelopes) is list and len(envelopes) == len(SLOTS), "worker_roster")
    require(start <= end - 60000 and end <= trigger <= received < end + 10000, "window_timing")
    require(len(phases) == 2, "phase_count")
    for (first, last, counts), lower, upper in zip(
            phases, (end - 60000, end - 10000), (end - 10000, end)):
        require(lower + CLOCK_MARGIN <= first <= last <= upper - CLOCK_MARGIN, "phase_timing")
        require(set(counts) <= set(SLOTS) and sum(counts.values()) == PER_PHASE
                and all(integer(n, 0, PER_PHASE) for n in counts.values()), "client_evidence")
    require(phases[0][1] < phases[1][0], "phase_timing")
    group = scoped_token(key, generation, "group", PEER)
    path = scoped_token(key, generation, "path", PATH)
    ua = scoped_token(key, generation, "ua", UA)
    fields = {"generation", "slot", "pid", "loss", "pending", "exported_at_ms", "events"}
    ordered = {}
    for envelope in envelopes:
        require(type(envelope) is dict and envelope.keys() == fields, "worker_schema")
        slot = envelope["slot"]
        require(integer(slot, 0, 1) and slot not in ordered, "worker_roster")
        require(integer(envelope["pid"], 1) and envelope["pid"] == roster[slot]
                and envelope["generation"] == generation, "worker_instance")
        require(envelope["loss"] is False and integer(envelope["pending"], 0, 0), "worker_loss")
        exported = envelope["exported_at_ms"]
        require(integer(exported, trigger - CLOCK_MARGIN, received)
                and exported >= end, "export_clock")
        events = envelope["events"]
        require(type(events) is list and len(events) <= 2 * PER_PHASE * 2, "event_count")
        observed = Counter()
        for event in events:
            require(type(event) is dict and event.get("group") == group, "group_mismatch")
            stamp = event.get("at_ms")
            require(integer(stamp, start, end - 1), "event_clock")
            phase = next((i for i, (a, b, _) in enumerate(phases)
                          if a - CLOCK_MARGIN <= stamp <= b + CLOCK_MARGIN), None)
            require(phase is not None, "event_outside_client_phase")
            kind = event.get("kind")
            if kind == "arrival":
                require(event.get("uri_token") == path and event.get("ua_token") == ua, "token_mismatch")
            elif kind == "completion":
                require(event.get("status") == 200 and integer(event.get("request_bytes"), 1)
                        and event.get("login_outcome") == "not_applicable", "completion_mismatch")
            else:
                raise ValueError("event_kind")
            observed[phase, kind] += 1
        for i, (_, _, counts) in enumerate(phases):
            for kind in ("arrival", "completion"):
                require(observed[i, kind] == counts[slot], "independent_count_mismatch")
        ordered[slot] = envelope
    require(set(ordered) == set(SLOTS), "worker_roster")
    return group, ordered


def require_same_roster(boundary, expected, actual):
    if actual != expected:
        boundary.report_loss()
        return False
    return True


def certify_live(boundary, group, ordered, workers, end):
    for slot in SLOTS:
        events = ordered[slot]["events"]
        if events:
            require(boundary.ingest(boundary.collector.generation, workers[slot], events), "ingest")
    require(boundary.snapshot(group).coverage == Coverage(), "premature_coverage")
    certificates = [WorkerCheckpoint(workers[s], boundary.collector.generation,
                    len(ordered[s]["events"]), end, end, True) for s in SLOTS]
    require(boundary.certify(certificates), "certificate_rejected")
    return certificates


def verify_final(final, ordered, generation, roster, now):
    fields = {"generation", "slot", "pid", "closed", "loss", "closed_at_ms", "events"}
    seen = set()
    for row in final:
        require(type(row) is dict and row.keys() == fields, "final_schema")
        slot = row["slot"]
        require(integer(slot, 0, 1) and slot not in seen, "final_roster")
        seen.add(slot)
        require(row["generation"] == generation and row["pid"] == roster[slot]
                and row["closed"] is True and row["loss"] is False, "final_lifecycle")
        require(integer(row["closed_at_ms"], ordered[slot]["exported_at_ms"], now)
                and row["events"] == ordered[slot]["events"], "final_stream_changed")
    require(seen == set(SLOTS), "final_roster")


def live_case(image):
    generation, key, start = secrets.token_hex(16), secrets.token_bytes(32), epoch_ms()
    with Lab(image, key, generation, start) as lab:
        roster = lab.roster()
        end = ((epoch_ms() + 65000 + 59999) // 60000) * 60000
        print("LIVE: workers ready; waiting for aligned fixture window", flush=True)
        first_phase = probe(lab, end - 55000, end - 11000)
        print("LIVE: first benign phase complete", flush=True)
        second_phase = probe(lab, end - 8000, end - 1000)
        print("LIVE: second benign phase complete; waiting for frontier", flush=True)
        phases = [first_phase, second_phase]
        require(lab.roster() == roster, "worker_instance_changed")
        wait_until(end)
        trigger = epoch_ms()
        lab.call(f"touch {PREFIX}checkpoint", "checkpoint_request")
        envelopes = lab.export(True)
        received = epoch_ms()
        group, ordered = validate_live(envelopes, roster, generation, key, start, end,
                                       phases, trigger, received)
        workers = [worker_id(generation, s, roster[s]) for s in SLOTS]
        boundary = CaptureBoundary(Collector(generation, [group], start), workers)
        require(require_same_roster(boundary, roster, lab.roster()), "worker_instance_changed")
        certificates = certify_live(boundary, group, ordered, workers, end)
        # Certificate and all events must be available strictly before the real cutoff.
        wait_until(epoch_ms() + 5)
        snap = boundary.snapshot(group)
        require(previous_window(snap.cutoff_ms, 10000)[1] == end
                and previous_window(snap.cutoff_ms, 60000)[1] == end, "cutoff_window_changed")
        require(snap.coverage == Coverage(True, True, True), "coverage_missing")
        values = features_at(snap.cutoff_ms, snap.arrivals, snap.completions, snap.coverage)
        expected = {"requests_per_10s": PER_PHASE, "requests_per_60s": 2 * PER_PHASE,
                    "unique_uri_count": 1, "http_4xx_ratio": 0, "http_5xx_ratio": 0,
                    "user_agent_change_count": 0, "login_failure_count": 0}
        require(all(values[k] == v for k, v in expected.items())
                and all(v is not None for v in values.values()), "feature_parity")
        require(require_same_roster(boundary, roster, lab.roster()), "worker_instance_changed")
        lab.call(f'kill -QUIT "$(cat {PREFIX}logs/nginx.pid)"', "graceful_drain")
        final = lab.export(False)
        try:
            verify_final(final, ordered, generation, roster, epoch_ms())
        except ValueError:
            boundary.report_loss()
            raise
        drained = [WorkerCheckpoint(c.worker, c.generation, c.through_sequence, end, end, True, True)
                   for c in certificates]
        require(boundary.certify(drained) and boundary.close() and boundary.eligible, "final_close")
        return {"window_end_ms": end, "cutoff_ms": snap.cutoff_ms, "coverage": vars(snap.coverage),
                "requests": 2 * PER_PHASE, "requests_by_slot": [sum(p[2][s] for p in phases) for s in SLOTS],
                "events": boundary.collector.event_count, "workers": 2, "features": values,
                "final_reconciled": True, "fixture_only": True, "dataset_eligible": False}


def reload_case(image):
    generation, key, start = secrets.token_hex(16), secrets.token_bytes(32), epoch_ms()
    group = scoped_token(key, generation, "group", PEER)
    with Lab(image, key, generation, start) as lab:
        before = lab.roster()
        workers = [worker_id(generation, s, before[s]) for s in SLOTS]
        boundary = CaptureBoundary(Collector(generation, [group], start), workers)
        # Deliberately reload only the uniquely named disposable fixture's own master.
        lab.call(f'kill -HUP "$(cat {PREFIX}logs/nginx.pid)"', "fixture_reload")
        after = lab.roster(previous=before)
        require(not require_same_roster(boundary, before, after), "replacement_not_detected")
        require(boundary.snapshot(group).coverage == Coverage() and not boundary.eligible,
                "replacement_not_quarantined")
        return {"worker_replacement_detected": True, "generation_quarantined": True,
                "coverage_certified": False, "dataset_eligible": False}


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.gen, self.key = "a" * 32, b"k" * 32
        self.start, self.end = 1000, 120000
        self.roster = (10, 11)
        self.phases = [(65000, 66000, Counter({0: 6, 1: 6})),
                       (112000, 113000, Counter({0: 6, 1: 6}))]
        self.group = scoped_token(self.key, self.gen, "group", PEER)
        path = scoped_token(self.key, self.gen, "path", PATH)
        ua = scoped_token(self.key, self.gen, "ua", UA)
        self.rows = []
        for slot in SLOTS:
            events = []
            for first, _, _ in self.phases:
                for j in range(6):
                    seq = len(events) + 1
                    events += [dict(kind="arrival", sequence=seq, at_ms=first + 2 * j,
                                    group=self.group, uri_token=path, ua_token=ua),
                               dict(kind="completion", sequence=seq + 1, at_ms=first + 2 * j + 1,
                                    group=self.group, arrival_sequence=seq, status=200,
                                    request_bytes=100, login_outcome="not_applicable")]
            self.rows.append(dict(generation=self.gen, slot=slot, pid=self.roster[slot], loss=False,
                                  pending=0, exported_at_ms=self.end + 100, events=events))

    def check(self):
        return validate_live(self.rows, self.roster, self.gen, self.key, self.start,
                             self.end, self.phases, self.end, self.end + 200)

    def test_fixture_and_real_cutoff_contract(self):
        group, ordered = self.check()
        workers = [worker_id(self.gen, s, self.roster[s]) for s in SLOTS]
        now = [self.end + 200]
        boundary = CaptureBoundary(Collector(self.gen, [group], self.start), workers, clock=lambda: now[0])
        certify_live(boundary, group, ordered, workers, self.end)
        self.assertEqual(boundary.snapshot(group).coverage, Coverage())
        now[0] += 1
        snap = boundary.snapshot(group)
        self.assertEqual(snap.coverage, Coverage(True, True, True))
        features = features_at(snap.cutoff_ms, snap.arrivals, snap.completions, snap.coverage)
        self.assertEqual((features["requests_per_10s"], features["requests_per_60s"]), (12, 24))
        self.assertFalse(boundary.eligible)
        self.assertFalse(require_same_roster(boundary, self.roster, (10, 12)))
        self.assertFalse(boundary.eligible)
        self.assertEqual(boundary.snapshot(group).coverage, Coverage())

    def test_missing_worker(self):
        self.rows.pop()
        with self.assertRaises(ValueError):
            self.check()

    def test_replaced_worker(self):
        self.rows[0]["pid"] = 12
        with self.assertRaises(ValueError):
            self.check()

    def test_loss(self):
        self.rows[0]["loss"] = True
        with self.assertRaises(ValueError):
            self.check()

    def test_pending(self):
        self.rows[0]["pending"] = 1
        with self.assertRaises(ValueError):
            self.check()

    def test_count_without_sequence_gap(self):
        del self.rows[0]["events"][-2:]
        with self.assertRaises(ValueError):
            self.check()

    def test_event_in_quiet_period(self):
        self.rows[0]["events"][0]["at_ms"] = 80000
        with self.assertRaises(ValueError):
            self.check()

    def test_export_before_frontier(self):
        self.rows[0]["exported_at_ms"] = self.end - 1
        with self.assertRaises(ValueError):
            self.check()

    def test_changed_final_stream(self):
        _, ordered = self.check()
        final = [dict(generation=self.gen, slot=s, pid=self.roster[s], closed=True, loss=False,
                      closed_at_ms=self.end + 300, events=list(ordered[s]["events"])) for s in SLOTS]
        verify_final(final, ordered, self.gen, self.roster, self.end + 400)
        final[0]["events"].pop()
        with self.assertRaises(ValueError):
            verify_final(final, ordered, self.gen, self.roster, self.end + 400)

    def test_generated_config_is_lab_only(self):
        conf = config(self.key, self.gen, self.start)
        self.assertIn('listen 127.0.0.1:18080 reuseport;', conf)
        self.assertIn('ngx.timer.every', conf)
        self.assertIn('assert(os.rename(name .. ".tmp", name .. ".json"))', conf)
        self.assertNotIn('@KEY@', conf)
        self.assertNotIn('proxy_pass', conf)

    def test_duplicate_json_field(self):
        with self.assertRaises(ValueError):
            decode(b'{"slot":0,"slot":1}\n{}\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--expected-image-id")
    args = parser.parse_args()
    if args.self_test:
        return int(not unittest.TextTestRunner(verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(ValidationTests)).wasSuccessful())
    if not args.expected_image_id:
        parser.error("--expected-image-id is required")
    stage = "source_identity"
    try:
        verify_sources()
        smoke = ROOT / "tests/gateway_fault_lab/run_behavior_capture_smoke.py"
        require(hashlib.sha256(smoke.read_bytes()).hexdigest()
                == "5ae8073743d458ef2561bd0b0d76350241bebc17ab976e3b799e6ee48f450d90",
                "smoke_source_mismatch")
        stage = "image_identity"
        result = docker("image", "inspect", IMAGE, "--format", "{{.Id}}", timeout=15)
        require(result.returncode == 0 and result.stdout.decode().strip() == args.expected_image_id,
                "image_id_mismatch")
        stage = "live_window"
        live = live_case(args.expected_image_id)
        stage = "worker_reload"
        print("RELOAD: checking worker replacement in a separate disposable fixture", flush=True)
        reload = reload_case(args.expected_image_id)
        print(json.dumps({"live_window": live, "reload_fixture": reload,
                          "source_identity_verified": True, "cleanup_verified": True,
                          "full_gateway_qualified": False}, indent=2))
        return 0
    except (OSError, ValueError, TypeError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        # Fixed error codes only; never echo container logs, configs, keys or raw JSON.
        allowed = {
            "source_mismatch", "smoke_source_mismatch", "image_id_mismatch", "container_start",
            "nginx_setup", "worker_roster_unavailable", "cleanup_unverified", "schedule_missed",
            "consumer_clock_drift", "benign_fixture", "phase_timing", "client_evidence",
            "worker_instance_changed", "checkpoint_request", "worker_export", "export_size",
            "export_count", "duplicate_json_field", "worker_roster", "window_timing", "phase_count",
            "worker_schema", "worker_instance", "worker_loss", "export_clock", "event_count",
            "group_mismatch", "event_clock", "event_outside_client_phase", "token_mismatch",
            "completion_mismatch", "event_kind", "independent_count_mismatch", "ingest",
            "premature_coverage", "certificate_rejected", "cutoff_window_changed", "coverage_missing",
            "feature_parity", "graceful_drain", "final_schema", "final_roster", "final_lifecycle",
            "final_stream_changed", "final_close", "fixture_reload", "replacement_not_detected",
            "replacement_not_quarantined", "smoke_config_changed",
        }
        reason = str(exc) if isinstance(exc, ValueError) and str(exc) in allowed else "runtime_or_validation"
        print(f"FAIL: {stage}/{reason}; no fixture accepted; no dataset eligible")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
