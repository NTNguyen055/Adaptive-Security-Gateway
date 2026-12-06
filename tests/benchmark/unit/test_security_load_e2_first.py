"""Offline E2 first-run contract tests. No Docker, k6 process or HTTP calls."""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import tempfile
import unittest
from unittest.mock import patch

from evidence_manifest import inventory, manifest_bytes, seal
from safety_guards import SafetyError
import security_load_e2_first as e2
from security_load_e2_first import DESIGN_SHA, PHASES, SCRIPT, check_options, client_events
from security_load_plan import candidate, validate_candidate
from security_load_replay import replay


RUN = "20261206T000000Z-0123456789abcdef"
ORIGIN = 1800000000000


def options_fixture():
    row = {"tags": {"arm": "B", "run_id": RUN, "design_sha256": DESIGN_SHA},
           "scenarios": {}, "maxRedirects": 0, "insecureSkipTLSVerify": False,
           "discardResponseBodies": True, "throw": False, "noConnectionReuse": False,
           "noVUConnectionReuse": False, "noCookiesReset": False,
           "systemTags": ["check", "error_code", "expected_response", "method", "name",
                          "proto", "scenario", "status", "tls_version"]}
    for key in ("hosts", "httpDebug", "tlsAuth", "executionSegment", "executionSegmentSequence",
                "ext", "vus", "duration", "iterations", "stages", "rps", "noSetup", "noTeardown"):
        row[key] = None
    for name, (start, duration, rate, unit, vus, _) in PHASES.items():
        row["scenarios"][name] = {
            "executor": "constant-arrival-rate", "startTime": f"{start / 1000:.3f}s",
            "duration": f"{duration / 1000:.3f}s", "rate": rate, "timeUnit": f"{unit / 1000:.3f}s",
            "preAllocatedVUs": vus, "maxVUs": vus, "gracefulStop": "15s", "exec": "sendBenign",
            "env": None, "tags": None,
        }
    return row


def fixture():
    plan = candidate("E2-L", 1)
    rows, terminals, points = [], [], []
    for slot, timing in zip(plan["slots"], plan["timing"]):
        phase = slot["phase"]
        index = slot["slot_id"]
        start = ORIGIN + timing["offset_ms"]
        end = start + 25
        rid = f"{index + 1:032x}"
        rows += [{"event": "attempt_start", "run_id": RUN, "slot_id": index,
                  "phase": phase, "route_id": slot["route_id"], "start_ms": start,
                  "scenario_start_ms": ORIGIN + plan["phase_bounds_ms"][phase]["start_ms"]},
                 {"event": "attempt_end", "run_id": RUN, "slot_id": index,
                  "end_ms": end, "outcome": "http", "status": 200, "request_id": rid,
                  "html": True, "marker_present": True, "duration_ms": 25.0}]
        terminals.append({"schema_version": 3, "timestamp": datetime.fromtimestamp(
            end / 1000, tz=timezone.utc).isoformat(timespec="seconds"),
            "request_id": rid, "method": "GET", "route_class": "main", "status": 200,
            "action": "pass", "reason": "none", "risk_score": 15, "risk_state": "final",
            "decision_source": "security_policy", "request_time_seconds": .025,
            "upstream_time_seconds": ".025", "ua_class": "browser"})
        for metric in ("iterations", "http_reqs"):
            points.append({"type": "Point", "metric": metric, "data": {"value": 1,
                           "tags": {"arm": "B", "run_id": RUN, "design_sha256": DESIGN_SHA,
                                    "scenario": phase}}})
    return plan, rows, terminals, points


class FirstE2Tests(unittest.TestCase):
    def test_fixed_routes_match_reviewed_candidate(self):
        text = SCRIPT.read_text(encoding="utf-8")
        plan = candidate("E2-L", 1)
        self.assertEqual(validate_candidate(plan), DESIGN_SHA)
        for phase in PHASES:
            content = re.search(rf"{phase}: Object.freeze\(\[(.*?)\]\)", text, re.S)[1]
            self.assertEqual(re.findall(r"'R0[123]'", content), [repr(s["route_id"])
                             for s in plan["slots"] if s["phase"] == phase])
        self.assertEqual(text.count("http.get("), 1)
        self.assertIn("https://127.0.0.1:18443", text)

    def test_native_options(self):
        check_options(options_fixture(), RUN)

    def test_explicit_native_boolean_options(self):
        text = SCRIPT.read_text(encoding="utf-8")
        for key in ("noConnectionReuse", "noVUConnectionReuse", "noCookiesReset"):
            self.assertEqual(len(re.findall(rf"^    {key}: false,$", text, re.M)), 1)
            for value in (None, True, 0, "false"):
                row = options_fixture()
                row[key] = value
                with self.subTest(key=key, value=value), self.assertRaisesRegex(
                    SafetyError, "e2_native_option:" + key
                ):
                    check_options(row, RUN)
            row = options_fixture()
            del row[key]
            with self.assertRaisesRegex(SafetyError, "e2_native_option:" + key):
                check_options(row, RUN)

    def test_native_options_tamper(self):
        for key, value in (("rate", 4), ("maxVUs", 3), ("startTime", "61s")):
            row = options_fixture()
            row["scenarios"]["event"][key] = value
            with self.subTest(key=key), self.assertRaises(SafetyError):
                check_options(row, RUN)
        row = options_fixture()
        row["hosts"] = {"127.0.0.1": "192.0.2.1"}
        with self.assertRaises(SafetyError):
            check_options(row, RUN)

    def test_client_mapping(self):
        plan, rows, _, _ = fixture()
        events, bounds = client_events(rows, plan, RUN, ORIGIN - 100, ORIGIN + 200000)
        self.assertEqual(len(events), 300)
        self.assertEqual(bounds["event"]["start_ms"], ORIGIN + 60000)
        self.assertNotIn("scenario_start_ms", events[0])

    def test_wrong_phase_route(self):
        plan, rows, _, _ = fixture()
        rows[0]["route_id"] = "R03" if rows[0]["route_id"] != "R03" else "R01"
        with self.assertRaisesRegex(SafetyError, "e2_client_route_identity"):
            client_events(rows, plan, RUN, ORIGIN - 100, ORIGIN + 200000)

    def test_wrong_phase_clock(self):
        plan, rows, _, _ = fixture()
        for row in rows:
            if row.get("phase") == "event":
                row["scenario_start_ms"] += 1
        with self.assertRaisesRegex(SafetyError, "e2_phase_clock_mapping"):
            client_events(rows, plan, RUN, ORIGIN - 100, ORIGIN + 200000)

    def test_missing_phase_clock(self):
        plan, rows, _, _ = fixture()
        rows = [r for r in rows if r.get("phase") != "before"]
        with self.assertRaisesRegex(SafetyError, "e2_phase_origins_incomplete"):
            client_events(rows, plan, RUN, ORIGIN - 100, ORIGIN + 200000)

    def test_complete_replay_and_benign_limit(self):
        plan, rows, terminals, points = fixture()
        # A synthetic benign 429 is a collateral observation, not mitigation.
        response = rows[2 * 30 + 1]
        response.update(status=429, html=False, marker_present=False)
        terminals[30].update(status=429, action="limit", reason="redis_rate_exceeded",
                             upstream_time_seconds="-")
        events, bounds = client_events(rows, plan, RUN, ORIGIN - 100, ORIGIN + 200000)
        report = replay(plan, RUN, events, terminals, points, phase_bounds_ms=bounds,
                        capture_start_ms=ORIGIN - 1000, capture_end_ms=ORIGIN + 205000,
                        generator_exit_code=0)
        self.assertTrue(report["full_load_candidate"])
        self.assertTrue(report["decision_coverage_complete"])
        self.assertEqual(report["accounting"]["groups"][1]["limit"], 1)
        self.assertIsNone(report["accounting"]["groups"][1]["abnormal_mitigation_ratio"])
        self.assertFalse(report["workload_authorized"])


class RecoveryAdoptionTests(unittest.TestCase):
    """Synthetic local/USB evidence; real manifest checks, no live Docker calls."""

    def fixture(self, mutate=None):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root, usb = (Path(temp.name) / name for name in ("local", "usb"))
        root.mkdir()
        usb.mkdir()
        folder = root / e2.FAILED_BATCH
        (folder / "B").mkdir(parents=True)
        receipt = root / ("recovery-" + e2.FAILED_BATCH)
        receipt.mkdir()
        names = ("app", "db", "gateway", "redis")
        images = {name: "sha256:" + str(i) * 64 for i, name in enumerate(names)}
        ids = {name: str(i) * 64 for i, name in enumerate(names)}
        ids["db"] = e2.REFERENCE_DB
        owner = {"run_id": e2.RECOVERY_RUN, "images": images, "container_ids": ids,
                 "started_at": dict.fromkeys(names, "2026-12-06T08:15:00Z"),
                 "owners": dict.fromkeys(("redis", "gateway"), e2.RECOVERY_RUN)}
        historical = {**owner, "run_id": e2.PREDECESSOR_RUN,
                      "owners": dict.fromkeys(("redis", "gateway"), e2.PREDECESSOR_RUN)}
        restored = {"restored": True, "scheduler": {"state": "Ready"},
                    "container_ids": {"app": "synthetic-dev"}}
        pf = {k: {"synthetic": k} for k in ("historical_sources", "gateway_candidate",
                                          "app_candidate", "tls", "trust")}
        failed_pf = {**pf, "predecessor_batch": e2.PREDECESSOR,
                     "predecessor_seal": e2.PREDECESSOR_SEAL,
                     "predecessor": {**historical, "gateway_lab_tls": True,
                                     "gateway_variant": e2.GATEWAY_V2, "app_variant": e2.APP_V3},
                     "runner_sha256": e2.FAILED_RUNNER_SHA, "script_sha256": e2.FAILED_SCRIPT_SHA,
                     "design_sha256": e2.DESIGN_SHA, "adapter_sha256": e2.ADAPTER_SHA,
                     "workload_authorized": False, "development_ids": restored["container_ids"],
                     "previous_epochs": ["previous"]}
        runtime = {"arm": "B", "run_id": e2.RECOVERY_RUN, "workload_authorized": False,
                   "services": {n: {"container_id": cid} for n, cid in ids.items()},
                   "started_at": owner["started_at"], "redis_after_app": {"run_id": e2.RECOVERY_EPOCH}}
        recovered = {"kind": "e2_prelaunch_recovery", "batch_id": e2.FAILED_BATCH,
                     "reason": "e2_native_option", "measurement_started": False,
                     "redis_epoch": e2.RECOVERY_EPOCH, "backup_restore": "PASS",
                     "development_restoration": "PASS", "scheduler": "Ready",
                     "workload_authorized": False, "final_ownership": owner}
        if mutate:
            mutate(failed_pf, recovered, runtime)

        def write(path, data):
            path.write_text(json.dumps(data) + "\n", encoding="utf-8")

        write(folder / "preflight.json", failed_pf)
        write(folder / "failure.json", {"reason": "e2_native_option", "workload_authorized": False})
        write(folder / "development-before.json", {"container_ids": restored["container_ids"]})
        write(folder / "B/design.json", candidate("E2-L", 1))
        write(folder / "B/runtime-acceptance.json", runtime)
        for name, cid in ids.items():
            write(folder / "B" / f"owned-start-{name}.json",
                  {"service": name, "container_id": cid, "image_id": images[name]})
        digest = hashlib.sha256(manifest_bytes(inventory(folder))).hexdigest()
        recovered["failed_inventory_sha256"] = digest
        write(receipt / "recovery.json", recovered)
        write(receipt / "development-restored.json", restored)
        seal(receipt)
        receipt_sha = hashlib.sha256((receipt / "SHA256SUMS").read_bytes()).hexdigest()
        shutil.copytree(folder, usb / folder.name)
        shutil.copytree(receipt, usb / receipt.name)
        patcher = patch.multiple(e2, USB=usb, RECOVERY_SEAL=receipt_sha, FAILED_INVENTORY_SHA=digest)
        patcher.start()
        self.addCleanup(patcher.stop)
        return (root, pf, historical, restored, images), usb

    def test_recovery_adopts_exact_owner(self):
        args, _ = self.fixture()
        owner, _, restored, epochs = e2.recovery_receipts(*args)
        self.assertEqual(owner["run_id"], e2.RECOVERY_RUN)
        self.assertTrue(restored["restored"])
        self.assertEqual(epochs, ["previous", e2.RECOVERY_EPOCH])

    def test_recovery_rejects_changed_failed_usb(self):
        args, usb = self.fixture()
        (usb / e2.FAILED_BATCH / "failure.json").write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(SafetyError, "e2_failed_inventory_changed"):
            e2.recovery_receipts(*args)

    def test_recovery_rejects_changed_receipt(self):
        args, _ = self.fixture()
        path = args[0] / ("recovery-" + e2.FAILED_BATCH) / "recovery.json"
        path.write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(SafetyError, "handoff_seal_contents"):
            e2.recovery_receipts(*args)

    def test_recovery_rejects_measurement_started(self):
        args, _ = self.fixture(lambda p, r, t: r.update(measurement_started=True))
        with self.assertRaisesRegex(SafetyError, "e2_recovery_identity"):
            e2.recovery_receipts(*args)

    def test_recovery_rejects_wrong_predecessor(self):
        args, _ = self.fixture(lambda p, r, t: p.update(predecessor_batch="wrong"))
        with self.assertRaisesRegex(SafetyError, "e2_failed_preflight_link"):
            e2.recovery_receipts(*args)

    def test_recovery_rejects_epoch_reuse(self):
        args, _ = self.fixture(lambda p, r, t: p["previous_epochs"].append(e2.RECOVERY_EPOCH))
        with self.assertRaisesRegex(SafetyError, "e2_recovered_epoch_reuse"):
            e2.recovery_receipts(*args)


class MemoryRecoveryAdoptionTests(unittest.TestCase):
    def fixture(self, mutate=None):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root, usb = (Path(temp.name) / name for name in ("local", "usb"))
        root.mkdir()
        usb.mkdir()
        folder = root / e2.MEMORY_BATCH
        (folder / "B").mkdir(parents=True)
        receipt = root / ("recovery-" + e2.MEMORY_BATCH)
        receipt.mkdir()
        names = ("app", "db", "gateway", "redis")
        images = {name: "sha256:" + str(i) * 64 for i, name in enumerate(names)}
        ids = {name: str(i) * 64 for i, name in enumerate(names)}
        ids["db"] = e2.REFERENCE_DB
        owner = {"run_id": e2.MEMORY_RUN, "images": images, "container_ids": ids,
                 "started_at": dict.fromkeys(names, "2026-12-06T08:43:00Z"),
                 "owners": dict.fromkeys(("redis", "gateway"), e2.MEMORY_RUN)}
        prior = {**owner, "run_id": e2.RECOVERY_RUN,
                 "owners": dict.fromkeys(("redis", "gateway"), e2.RECOVERY_RUN)}
        restored = {"restored": True, "scheduler": {"state": "Ready"},
                    "container_ids": {"app": "synthetic-dev"}}
        epochs = ["earlier", e2.RECOVERY_EPOCH]
        pf = {key: {"synthetic": key} for key in ("historical_sources", "gateway_candidate",
                                                "app_candidate", "tls", "trust")}
        failed_pf = {**pf, "predecessor_batch": e2.FAILED_BATCH,
                     "predecessor_seal": e2.RECOVERY_SEAL,
                     "predecessor": {**prior, "gateway_lab_tls": True,
                                     "gateway_variant": e2.GATEWAY_V2, "app_variant": e2.APP_V3},
                     "runner_sha256": e2.MEMORY_RUNNER_SHA, "script_sha256": e2.SCRIPT_SHA,
                     "design_sha256": e2.DESIGN_SHA, "adapter_sha256": e2.ADAPTER_SHA,
                     "workload_authorized": False, "development_ids": restored["container_ids"],
                     "previous_epochs": list(epochs)}
        runtime = {"arm": "B", "run_id": e2.MEMORY_RUN, "workload_authorized": False,
                   "services": {n: {"container_id": cid} for n, cid in ids.items()},
                   "started_at": owner["started_at"], "redis_after_app": {"run_id": e2.MEMORY_EPOCH}}
        sample = {"phase": "idle", "policy_rejected": True, "vm_total_bytes": 4107378688,
                  "vm_cpus": 2, "policy_sample": {"windows_available": 819 * e2.MIB,
                                                  "vm_available": 2710093824},
                  "windows": {"available_mib": 819, "scheduler_state": "Disabled",
                              "generator_rss_bytes": None, "generator_cpu_seconds": None}}
        recovered = {"kind": "e2_memory_prelaunch_recovery", "batch_id": e2.MEMORY_BATCH,
                     "reason": "preflight_memory_floor", "measurement_started": False,
                     "result": "PASS", "redis_epoch": e2.MEMORY_EPOCH, "backup_restore": "PASS",
                     "development_restoration": "PASS", "scheduler": "Ready",
                     "workload_authorized": False, "final_ownership": owner,
                     "vm_total_bytes": 4107378688, "vm_cpus": 2,
                     "rejected_memory": {"windows_available_mib": 819.0,
                                         "vm_available_mib": 2584.546875,
                                         "windows_below_floor": True, "vm_below_floor": False}}
        if mutate:
            mutate(failed_pf, recovered, sample, runtime)

        def write(path, data):
            path.write_text(json.dumps(data) + "\n", encoding="utf-8")

        write(folder / "preflight.json", failed_pf)
        write(folder / "failure.json", {"reason": "preflight_memory_floor", "workload_authorized": False})
        write(folder / "development-before.json", {"container_ids": restored["container_ids"]})
        write(folder / "B/design.json", candidate("E2-L", 1))
        write(folder / "B/runtime-acceptance.json", runtime)
        options = options_fixture()
        options["tags"]["run_id"] = e2.MEMORY_RUN
        write(folder / "B/native-inspect.json", options)
        write(folder / "B/resources.jsonl", sample)
        for relative in ("B/compose.run.json", "B/redis-before-app.json", "development-stopped.json",
                         "scheduler-disabled.json"):
            write(folder / relative, {})
        for name, cid in ids.items():
            write(folder / "B" / f"owned-start-{name}.json",
                  {"service": name, "container_id": cid, "image_id": images[name]})
        digest = hashlib.sha256(manifest_bytes(inventory(folder))).hexdigest()
        recovered["failed_inventory_sha256"] = digest
        write(receipt / "recovery.json", recovered)
        write(receipt / "development-restored.json", restored)
        seal(receipt)
        receipt_sha = hashlib.sha256((receipt / "SHA256SUMS").read_bytes()).hexdigest()
        shutil.copytree(folder, usb / folder.name)
        shutil.copytree(receipt, usb / receipt.name)
        patcher = patch.multiple(e2, USB=usb, MEMORY_SEAL=receipt_sha, MEMORY_INVENTORY_SHA=digest)
        patcher.start()
        self.addCleanup(patcher.stop)
        return (root, pf, prior, restored, images, epochs), usb

    def test_memory_recovery_adopts_new_owner(self):
        args, _ = self.fixture()
        owner, _, _, epochs = e2.memory_recovery_receipts(*args)
        self.assertEqual(owner["run_id"], e2.MEMORY_RUN)
        self.assertEqual(epochs, ["earlier", e2.RECOVERY_EPOCH, e2.MEMORY_EPOCH])

    def test_memory_recovery_rejects_modified_usb(self):
        args, usb = self.fixture()
        (usb / e2.MEMORY_BATCH / "B/resources.jsonl").write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(SafetyError, "e2_memory_inventory_changed"):
            e2.memory_recovery_receipts(*args)

    def test_memory_recovery_rejects_wrong_link(self):
        args, _ = self.fixture(lambda p, r, s, t: p.update(predecessor_batch="wrong"))
        with self.assertRaisesRegex(SafetyError, "e2_memory_preflight_link"):
            e2.memory_recovery_receipts(*args)

    def test_memory_recovery_rejects_measurement_started(self):
        args, _ = self.fixture(lambda p, r, s, t: r.update(measurement_started=True))
        with self.assertRaisesRegex(SafetyError, "e2_memory_receipt_identity"):
            e2.memory_recovery_receipts(*args)

    def test_memory_recovery_rejects_inconsistent_memory(self):
        args, _ = self.fixture(lambda p, r, s, t: s["policy_sample"].update(windows_available=0))
        with self.assertRaisesRegex(SafetyError, "e2_memory_sample_identity"):
            e2.memory_recovery_receipts(*args)

    def test_memory_recovery_rejects_wrong_epoch(self):
        args, _ = self.fixture(lambda p, r, s, t: t["redis_after_app"].update(run_id=e2.RECOVERY_EPOCH))
        with self.assertRaisesRegex(SafetyError, "e2_memory_owner"):
            e2.memory_recovery_receipts(*args)


if __name__ == "__main__":
    unittest.main()
