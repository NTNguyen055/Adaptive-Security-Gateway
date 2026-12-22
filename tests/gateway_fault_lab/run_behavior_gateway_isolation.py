#!/usr/bin/env python3
"""Scoped full-Gateway observation isolation lab, with synthetic application fixtures only.

No production endpoints, credentials, published ports or persistent volumes.
The three disposable environments use the same Gateway image and mandatory modules.
"""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import secrets
import tempfile
import time
import unittest


MODES = ("disabled", "enabled", "provider_failure")
NAMES = ("clean", "static", "static_repeat", "media", "admin", "login",
         "login_failed", "login_success", "jwt_missing", "upstream_unavailable")
MARKER = "            behavior_observer.init(prometheus)"
LOG_MARKER = "    log_by_lua_block {"
EXPORT = "/tmp/asg-rt10-export.json"
READY = "/tmp/asg-rt10-ready"
CONF_BLOB = "9ad9ad613736241f39cdaccc46d3050610edb922"
MAX_EXPORT = 65536

ATTACH = r'''
            local key = (("@KEY@"):gsub("%x%x", function(pair)
                return string.char(tonumber(pair, 16))
            end))
            local tokenize = require("behavior_token").new(key, "@GEN@")
            if "@MODE@" == "provider_failure" then
                tokenize = function() error("synthetic_provider_failure") end
            end
            asg_rt10_capture = require("behavior_capture").new({
                generation = "@GEN@", tokenize = tokenize, groups = { "@GROUP@" },
                start_ms = @START@, duration_ms = 300000,
                max_events = 64, max_per_group = 64,
            })
            assert(behavior_observer.attach_capture(asg_rt10_capture))
'''
READY_HOOK = r'''
            local ready = assert(io.open("/tmp/asg-rt10-ready", "w"))
            assert(ready:write("ready\n"))
            assert(ready:close())
'''
EXIT_HOOK = r'''
    exit_worker_by_lua_block {
        local result = { attached = asg_rt10_capture ~= nil }
        if asg_rt10_capture then
            result.closed = asg_rt10_capture:close()
            result.failure = asg_rt10_capture.failure
            result.pending = asg_rt10_capture.pending_count
            result.events = asg_rt10_capture.events
        end
        local output = assert(io.open("/tmp/asg-rt10-export.json", "w"))
        assert(output:write(assert(require("cjson.safe").encode(result)), "\n"))
        assert(output:close())
    }

'''


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def config(base, mode, key, generation, group, start):
    require(mode in MODES, "mode")
    require(base.count(MARKER) == 1 and base.count(LOG_MARKER) == 1, "config_hooks")
    require(base.count("worker_processes auto;") == 1, "worker_config")
    require("exit_worker_by_lua_block" not in base, "unexpected_exit_hook")
    base = base.replace("worker_processes auto;", "worker_processes 1;")
    extra = "" if mode == "disabled" else ATTACH
    extra = (extra.replace("@KEY@", key.hex()).replace("@GEN@", generation)
             .replace("@GROUP@", group).replace("@START@", str(start)).replace("@MODE@", mode))
    return base.replace(MARKER, MARKER + extra + READY_HOOK).replace(LOG_MARKER, EXIT_HOOK + LOG_MARKER)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate_field")
        result[key] = value
    return result


def validate_export(raw, mode, group, expected):
    require(type(raw) is bytes and len(raw) <= MAX_EXPORT, "export_bound")
    value = json.loads(raw, object_pairs_hook=unique_object)
    require(type(value) is dict, "export_schema")
    if mode == "disabled":
        require(value == {"attached": False}, "unexpected_capture")
        return []
    fields = {"attached", "closed", "pending", "events"}
    if mode == "provider_failure":
        require(value.keys() == fields | {"failure"}, "failure_schema")
        require(value["attached"] is True and value["closed"] is False, "failure_not_latched")
        require(value["failure"] == "token_provider" and value["pending"] == 0, "failure_reason")
        require(value["events"] in ([], {}), "failed_capture_has_events")
        return []
    require(mode == "enabled" and value.keys() == fields, "export_schema")
    require(value["attached"] is True and value["closed"] is True, "capture_not_drained")
    require(value["pending"] == 0, "pending_arrivals")
    events = value["events"]
    require(type(events) is list and len(events) == 2 * len(expected), "event_count")
    common = {"kind", "sequence", "at_ms", "group"}
    pending = set()
    outcomes = Counter()
    for sequence, event in enumerate(events, 1):
        require(type(event) is dict and event.get("sequence") == sequence, "event_sequence")
        require(event.get("group") == group, "event_group")
        kind = event.get("kind")
        if kind == "arrival":
            require(event.keys() == common | {"uri_token", "ua_token"}, "arrival_schema")
            pending.add(sequence)
        else:
            require(kind == "completion", "event_kind")
            fields = common | {"arrival_sequence", "status", "request_bytes", "login_outcome"}
            require(event.keys() == fields, "completion_schema")
            arrival = event["arrival_sequence"]
            require(arrival in pending, "event_correlation")
            pending.remove(arrival)
            outcomes[(event["status"], event["login_outcome"])] += 1
    require(not pending and outcomes == Counter(expected), "event_reconciliation")
    return events


def compare(modes):
    require(set(modes) == set(MODES), "missing_mode")
    baseline = modes["disabled"]
    for mode in MODES[1:]:
        require(modes[mode] == baseline, "security_or_telemetry_difference")


def git_blob(data):
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest()


def run(expected_image):
    # Imports are deferred so the pure validation self-tests need no lab infrastructure.
    from run_behavior_capture_smoke import verify_sources
    from ml.behavioral.capture_boundary import CaptureBoundary, epoch_ms, scoped_token
    from ml.behavioral.collector_reference import Collector
    from run_lab import CONF, LUA, ROOT, Lab, docker, image_id, normalize, out, read_image
    from run_behavioral_telemetry_lab import CLASSES, OUTCOMES, ROUTES, STAGES, cases, delta, probe
    from run_security_event_lab import TELEMETRY, read_records
    from run_terminal_telemetry_lab import REDIS_IMAGE

    verify_sources()
    gateway = image_id(expected_image)
    require(gateway == expected_image, "image_id_mismatch")
    base = (ROOT / "nginx/nginx.conf").read_bytes()
    require(git_blob(base) == CONF_BLOB, "local_config_identity")
    require(normalize(read_image(gateway, CONF)) == normalize(base), "image_config_mismatch")
    app = image_id("adaptive-security-app:local")
    redis = image_id(REDIS_IMAGE)
    matrix = tuple(case for case in cases() if case[0] in NAMES)
    require(tuple(row[0] for row in matrix) == NAMES, "fixture_changed")
    expected = [(status, outcome or "not_applicable") for _, _, _, _, status, outcome, _ in matrix]
    arrivals = Counter((route,) for _, _, _, route, _, _, _ in matrix)
    completions = Counter((route, f"{status // 100}xx") for _, _, _, route, status, _, _ in matrix)
    outcomes = Counter((outcome,) for _, _, _, _, _, outcome, _ in matrix if outcome is not None)
    # Same fixed, synthetic settings in each isolated mode; no real notification delivery.
    env = {"JWT_SECRET_KEY": "asg-behavior-lab-synthetic-secret", "TELEGRAM_BOT_TOKEN": "",
           "TELEGRAM_CHAT_ID": "", "RATE_LIMIT_RPS": "30", "RATE_LIMIT_BURST": "60",
           "REDIS_RATE_LIMIT": "150", "REDIS_RL_WINDOW": "60",
           "RISK_LIMIT_THRESHOLD": "50", "RISK_BLOCK_THRESHOLD": "80",
           "RISK_DECAY_ENABLED": "false", "SECURITY_SHADOW_ENABLED": "true",
           "SECURITY_SHADOW_LOG_ALL": "true", "SECURITY_CORRELATOR_SHADOW_ENABLED": "false"}
    env_args = [part for key, value in env.items() for part in ("-e", f"{key}={value}")]
    observations, signatures = {}, {}
    for mode in MODES:
        print(f"RT10: {mode}", flush=True)
        with tempfile.TemporaryDirectory(prefix="asg-rt10-") as directory:
            lab = Lab(Path(directory))
            try:
                lab.setup(gateway, app, redis)
                peer = out("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                           lab.client).encode("ascii")
                require(bool(peer) and len(peer) <= 64, "client_peer")
                key, generation, start = secrets.token_bytes(32), secrets.token_hex(16), epoch_ms()
                group = scoped_token(key, generation, "group", peer)
                conf = config(base.decode(), mode, key, generation, group, start)
                conf_path = Path(directory) / "nginx.conf"
                conf_path.write_text(conf, encoding="utf-8", newline="\n")
                lab.create(lab.gateway, "--network-alias", "gateway", *env_args,
                           "--entrypoint", "openresty", gateway, "-c", CONF, "-g", "daemon off;")
                lab.copy(conf_path, lab.gateway + ":" + CONF)
                for name in ("behavior_observer.lua", "behavior_capture.lua", "behavior_token.lua"):
                    lab.copy(ROOT / "nginx/lua" / name, lab.gateway + ":" + LUA + name)
                docker("start", lab.gateway)
                lab.wait(lambda: lab.curl("/health/", ready=True), "health")
                lab.wait(lambda: docker("exec", lab.gateway, "test", "-f", READY,
                                        check=False).returncode == 0, "observer ready")
                before = lab.scrape_metrics()
                seen = {}
                for name, path, extra, route, status, outcome, logged in matrix:
                    actual, ids = probe(lab, path, extra)
                    require(actual == status and len(ids) == 1 and ids[0] not in seen, "http_fixture")
                    seen[ids[0]] = (name, actual, logged)
                logged_ids = {rid for rid, (_, _, logged) in seen.items() if logged}
                lab.wait(lambda: logged_ids.issubset({row.get("request_id")
                         for row in read_records(lab, TELEMETRY)}), "telemetry")
                rows = read_records(lab, TELEMETRY)
                signature = {}
                for rid, (name, status, logged) in seen.items():
                    matched = [row for row in rows if row.get("request_id") == rid]
                    require(len(matched) == int(logged), "telemetry_sampling")
                    if matched:
                        row = matched[0]
                        require(row.get("status") == status, "telemetry_status")
                        require(all(isinstance(row.get(field), str) for field in
                                    ("action", "reason", "decision_source")), "telemetry_fields")
                        signature[name] = (status, row.get("action"), row.get("reason"),
                                           row.get("decision_source"))
                    else:
                        signature[name] = (status, None, None, None)
                # Counters may synchronize asynchronously. Never retry HTTP requests.
                for attempt in range(15):
                    after = lab.scrape_metrics()
                    try:
                        require(delta(before, after, "arrivals", {"route": ROUTES}) == arrivals,
                                "arrivals")
                        require(delta(before, after, "completions",
                                      {"route": ROUTES, "status_class": CLASSES}) == completions,
                                "completions")
                        require(delta(before, after, "login_outcomes", {"outcome": OUTCOMES}) == outcomes,
                                "login_outcomes")
                        require(not delta(before, after, "observation_errors", {"stage": STAGES}),
                                "observer_errors")
                        require(delta(before, after, "size_samples", {"route": ROUTES}) == arrivals,
                                "size_samples")
                        break
                    except (RuntimeError, ValueError):
                        if attempt == 14:
                            raise
                        time.sleep(1)
                docker("kill", "--signal=QUIT", lab.gateway)
                require(out("wait", lab.gateway, timeout=30) == "0", "gateway_exit")
                export_file = Path(directory) / "export.json"
                docker("cp", lab.gateway + ":" + EXPORT, export_file.name, cwd=export_file.parent)
                require(export_file.stat().st_size <= MAX_EXPORT, "export_bound")
                events = validate_export(export_file.read_bytes(), mode, group, expected)
                if mode == "enabled":
                    collector = Collector(generation, [group], start)
                    worker = secrets.token_hex(16)
                    boundary = CaptureBoundary(collector, [worker])
                    require(boundary.ingest(generation, worker, events), "collector_ingest")
                    require(collector.event_count == len(events) and not boundary.eligible,
                            "collector_reconciliation")
                signatures[mode] = signature
                observations[mode] = {"requests": len(matrix), "events": len(events),
                                      "provider_failure_latched": mode == "provider_failure"}
            finally:
                require(not lab.cleanup(), "cleanup_failed")
    compare(signatures)
    return {"modes": observations, "http_and_telemetry_parity": True,
            "source_identity_verified": True, "cleanup_verified": True,
            "coverage_certified": False, "dataset_eligible": False,
            "full_gateway_scoped_isolation": True, "all_mandatory_controls_qualified": False}


class ValidationTests(unittest.TestCase):
    GROUP = "a" * 32
    EXPECTED = [(200, "not_applicable")]

    def export(self):
        common = {"group": self.GROUP, "at_ms": 1000}
        return {"attached": True, "closed": True, "pending": 0, "events": [
            dict(common, kind="arrival", sequence=1, uri_token="b" * 32, ua_token="c" * 32),
            dict(common, kind="completion", sequence=2, arrival_sequence=1, status=200,
                 request_bytes=100, login_outcome="not_applicable")]}

    def check(self, value, mode="enabled"):
        return validate_export(json.dumps(value).encode(), mode, self.GROUP, self.EXPECTED)

    def test_enabled(self):
        self.assertEqual(len(self.check(self.export())), 2)

    def test_disabled(self):
        self.assertEqual(self.check({"attached": False}, "disabled"), [])

    def test_provider_failure(self):
        value = {"attached": True, "closed": False, "pending": 0,
                 "failure": "token_provider", "events": {}}
        self.assertEqual(self.check(value, "provider_failure"), [])
        value["closed"] = True
        with self.assertRaises(ValueError):
            self.check(value, "provider_failure")

    def test_bad_correlation(self):
        value = self.export()
        value["events"][1]["arrival_sequence"] = 2
        with self.assertRaises(ValueError):
            self.check(value)

    def test_extra_field(self):
        value = self.export()
        value["events"][0]["raw_path"] = "synthetic"
        with self.assertRaises(ValueError):
            self.check(value)

    def test_status_mismatch(self):
        value = self.export()
        value["events"][1]["status"] = 503
        with self.assertRaises(ValueError):
            self.check(value)

    def test_parity(self):
        compare({mode: {"clean": (200, "pass")} for mode in MODES})
        with self.assertRaises(ValueError):
            compare({"disabled": 200, "enabled": 200, "provider_failure": 503})

    def test_config_scoping(self):
        base = "worker_processes auto;\n" + MARKER + "\n" + LOG_MARKER + "\n"
        off = config(base, "disabled", b"k" * 32, "a" * 32, self.GROUP, 0)
        on = config(base, "enabled", b"k" * 32, "a" * 32, self.GROUP, 0)
        self.assertNotIn("attach_capture", off)
        self.assertIn("attach_capture", on)
        self.assertIn("worker_processes 1;", on)
        self.assertIn(LOG_MARKER, on)
        with self.assertRaises(ValueError):
            config(base + MARKER, "enabled", b"k" * 32, "a" * 32, self.GROUP, 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--expected-image-id")
    args = parser.parse_args()
    if args.self_test:
        result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(
            ValidationTests))
        return 0 if result.wasSuccessful() else 1
    if not args.expected_image_id:
        parser.error("--expected-image-id required")
    try:
        print(json.dumps(run(args.expected_image_id), indent=2))
        return 0
    except (Exception, KeyboardInterrupt) as error:
        # Do not reflect config content, key, tokens or raw exports in diagnostics.
        reason = str(error) if isinstance(error, ValueError) and str(error).isidentifier() else type(error).__name__
        print("FAIL RT10: " + reason)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
