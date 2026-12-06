"""Offline tests for native-main contracts; no external process or HTTP."""

from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from e1_evidence import reconcile_main
from evidence_manifest import (
    client_manifest, main_client_index, process_client_evidence, seal, seal_main_batch,
    verify_main_batch_seal, verify_seal,
)
from main_native import PROBES, verify_options, verify_probe, verify_records, verify_sources
from main_plan import VERSION, build_design, selected_pair
from safety_guards import E1Plan, SafetyError, validate_plan
from test_main_plan import RUN, synthetic


def probe_data(pair_id, arm="A"):
    trace = selected_pair(pair_id)["schedule"]
    events = [{"event": "schedule", "pair_id": pair_id, "arm": arm, "run_id": RUN,
               "trace": trace}]
    points = []
    for phase, origin in (("warmup", 100000), ("measurement", 160000)):
        interval = 1000 * trace["time_unit_s"] // trace["rate"]
        for index, route in enumerate(trace[phase]):
            events.append({"event": "slot", "phase": phase, "index": index, "route": route,
                           "start_ms": origin + interval * index, "scenario_start_ms": origin})
            points.append({"type": "Point", "metric": "iterations", "data": {"value": 1,
                           "tags": {"arm": arm, "run_id": RUN, "trace": VERSION, "scenario": phase}}})
    return events, points


def options_for(pair_id, arm="A"):
    trace = selected_pair(pair_id)["schedule"]
    durations = {"L1": ("59s", "1m59s"), "L2": ("59.5s", "1m59.5s"),
                 "L3": ("59.75s", "1m59.75s")}
    options = {key: None for key in ("hosts", "httpDebug", "tlsAuth", "executionSegment",
               "executionSegmentSequence", "ext", "vus", "duration", "iterations", "stages",
               "rps", "noSetup", "noTeardown")}
    options.update({"tags": {"arm": arm, "run_id": RUN, "trace": VERSION}, "maxRedirects": 0,
                    "insecureSkipTLSVerify": False, "throw": False, "discardResponseBodies": True,
                    "noConnectionReuse": False, "noVUConnectionReuse": False, "noCookiesReset": False,
                    "systemTags": ["status", "method", "name", "check", "error_code", "proto",
                                   "tls_version", "scenario", "expected_response"], "scenarios": {}})
    for phase, start, duration in zip(("warmup", "measurement"), ("0s", "1m0s"),
                                      durations[trace["level"]]):
        options["scenarios"][phase] = {"executor": "constant-arrival-rate", "startTime": start,
            "gracefulStop": "15s", "env": None, "exec": "observeSlot", "tags": None,
            "rate": trace["rate"], "timeUnit": f'{trace["time_unit_s"]}s', "duration": duration,
            "preAllocatedVUs": 4, "maxVUs": 4}
    return options


class SchedulerTests(unittest.TestCase):
    def test_all_levels_and_arms(self):
        for pair in PROBES:
            for arm in ("A", "B"):
                verify_options(options_for(pair, arm), pair, arm, RUN)
                workload = options_for(pair, arm)
                for scenario in workload["scenarios"].values():
                    scenario["exec"] = "sendE1"
                verify_options(workload, pair, arm, RUN, exec_name="sendE1")
                result = verify_records(*probe_data(pair, arm), pair, arm, RUN)
                trace = selected_pair(pair)["schedule"]
                self.assertEqual([result[p]["iterations"] for p in ("warmup", "measurement")],
                                 [len(trace[p]) for p in ("warmup", "measurement")])

    def test_l3_pilot_window_denied(self):
        options = options_for("L3-P1")
        options["scenarios"]["warmup"]["duration"] = "59.5s"
        with self.assertRaisesRegex(SafetyError, "main_inspect_scenario_options"):
            verify_options(options, "L3-P1", "A", RUN)

    def test_unsafe_options_denied(self):
        for key, value in (("hosts", {"test": "127.0.0.1"}), ("insecureSkipTLSVerify", True),
                           ("maxRedirects", 1)):
            options = options_for("L1-P1")
            options[key] = value
            with self.assertRaises(SafetyError):
                verify_options(options, "L1-P1", "A", RUN)

    def test_http_or_network_denied(self):
        events, points = probe_data("L2-P1")
        for metric, value in (("http_reqs", 1), ("http_req_duration", 1), ("data_sent", 1)):
            with self.assertRaisesRegex(SafetyError, "main_scheduler_network"):
                verify_records(events, points + [{"type": "Point", "metric": metric,
                    "data": {"value": value}}], "L2-P1", "A", RUN)

    def test_missing_duplicate_and_dropped_denied(self):
        events, points = probe_data("L3-P1")
        dropped = deepcopy(points[-1])
        dropped["metric"] = "dropped_iterations"
        for ev, pts in ((events[:-1], points), (events + [events[-1]], points),
                        (events, points + [dropped])):
            with self.assertRaises(SafetyError):
                verify_records(ev, pts, "L3-P1", "A", RUN)

    def test_trace_and_route_denied(self):
        events, points = probe_data("L1-P1")
        for key, value in (("route", "R99"), ("index", -1)):
            invalid = deepcopy(events)
            invalid[1][key] = value
            with self.assertRaises(SafetyError):
                verify_records(invalid, points, "L1-P1", "A", RUN)
        events[0]["trace"]["seed"] += 1
        with self.assertRaisesRegex(SafetyError, "main_scheduler_header"):
            verify_records(events, points, "L1-P1", "A", RUN)

    def test_jitter_boundary_and_phase_origin(self):
        events, points = probe_data("L3-P1")
        events[-1]["start_ms"] += 250
        verify_records(events, points, "L3-P1", "A", RUN)
        events[-1]["start_ms"] += 1
        with self.assertRaisesRegex(SafetyError, "main_scheduler_jitter"):
            verify_records(events, points, "L3-P1", "A", RUN)
        events, points = probe_data("L3-P1")
        for row in events[1:]:
            if row["phase"] == "measurement":
                row["start_ms"] += 251
                row["scenario_start_ms"] += 251
        with self.assertRaisesRegex(SafetyError, "main_scheduler_phase_offset"):
            verify_records(events, points, "L3-P1", "A", RUN)

    def test_metric_identity_denied(self):
        events, points = probe_data("L2-P1")
        points[0]["data"]["tags"]["trace"] = "E1-MAIN-v1"
        with self.assertRaisesRegex(SafetyError, "metric_identity"):
            verify_records(events, points, "L2-P1", "A", RUN)

    def test_inherited_overrides_denied(self):
        with patch.dict("os.environ", {"ASG_E1_PAIR": "L1-P1"}, clear=True):
            with self.assertRaisesRegex(SafetyError, "inherited_workload_override"):
                verify_sources()

    def test_main_still_not_authorized(self):
        for level in ("L1", "L2", "L3"):
            with self.assertRaisesRegex(SafetyError, "scenario_not_enabled"):
                validate_plan(E1Plan("A", level, purpose="main"))


class MainManifestTests(unittest.TestCase):
    def test_all_rates(self):
        for pair, rate in zip(PROBES, (.5, 1, 2)):
            report = reconcile_main(*synthetic(pair), "A", RUN, pair_id=pair, exit_code=0)
            manifest = client_manifest(report)
            self.assertEqual(manifest["purpose"], "main")
            self.assertEqual(manifest["pair_id"], pair)
            self.assertEqual(manifest["workload"]["rate_rps"], rate)
            self.assertFalse(manifest["workload_authorized"])

    def test_mutated_report_denied(self):
        report = reconcile_main(*synthetic("L3-P1"), "A", RUN, pair_id="L3-P1", exit_code=0)
        for field, value in (("schedule_sha256", "a" * 64), ("seed", 1), ("level", "L2")):
            with self.assertRaises(SafetyError):
                client_manifest({**report, field: value})

    def test_write_main_evidence_without_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory).resolve()
            events, points = synthetic("L1-P1")
            for name, rows in (("request-outcomes.jsonl", events), ("k6-raw.jsonl", points)):
                (folder / name).write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            report = process_client_evidence(folder, "A", RUN, pair_id="L1-P1", exit_code=0)
            self.assertEqual(report["kind"], "main_client_accounting_candidate")
            self.assertEqual(json.loads((folder / "draft-client-manifest.json").read_text())["pair_id"],
                             "L1-P1")
            with self.assertRaisesRegex(SafetyError, "derived_evidence_exists"):
                process_client_evidence(folder, "A", RUN, pair_id="L1-P1", exit_code=0)


class MainBatchIntegrityTests(unittest.TestCase):
    def write_tree(self, root):
        design = build_design()
        (root / "design.json").write_text(json.dumps(design), encoding="utf-8")
        count = 0
        for pair in design["pairs"]:
            for arm in pair["order"]:
                count += 1
                run = root / pair["pair_id"] / arm
                run.mkdir(parents=True)
                report = reconcile_main(*synthetic(pair["pair_id"], arm), arm, RUN,
                                        pair_id=pair["pair_id"], exit_code=0)
                report["run_id"] = f"20261205T000000Z-{count:016x}"
                for name, value in (("client-report.json", report),
                                    ("draft-client-manifest.json", client_manifest(report))):
                    (run / name).write_text(json.dumps(value), encoding="utf-8")
                (run / "synthetic-padding.bin").write_bytes(b"x" * 12000)
                seal(run)
        index = main_client_index(root)
        (root / "client-index.json").write_text(json.dumps(index), encoding="utf-8")
        return index

    def test_complete_index_and_distinct_batch_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            index = self.write_tree(root)
            self.assertEqual(len(index["runs"]), 18)
            self.assertEqual([(r["pair_id"], r["arm"]) for r in index["runs"]],
                             [(p["pair_id"], a) for p in build_design()["pairs"] for a in p["order"]])
            self.assertFalse(index["workload_authorized"])
            # Simulate the budget distinction without allocating hundreds of MiB.
            with patch("evidence_manifest.MIB", 1024):
                seal_main_batch(root)
                verify_main_batch_seal(root)
                with self.assertRaisesRegex(SafetyError, "evidence_budget"):
                    verify_seal(root)
            with patch("evidence_manifest.GIB", 1024):
                with self.assertRaisesRegex(SafetyError, "evidence_budget"):
                    verify_main_batch_seal(root)

    def test_partial_or_extra_pair_denied(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            self.write_tree(root)
            extra = root / "extra"
            extra.mkdir()
            with self.assertRaisesRegex(SafetyError, "main_batch_pair_inventory"):
                main_client_index(root)
            extra.rmdir()
            (root / "L1-P1/B").rename(root / "L1-P1/C")
            with self.assertRaisesRegex(SafetyError, "main_batch_arm_inventory"):
                main_client_index(root)

    def test_index_and_child_tamper_denied(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            index = self.write_tree(root)
            index["runs"].reverse()
            (root / "client-index.json").write_text(json.dumps(index), encoding="utf-8")
            with self.assertRaisesRegex(SafetyError, "main_batch_index_mismatch"):
                seal_main_batch(root)
            (root / "L1-P1/A/synthetic-padding.bin").write_bytes(b"tamper")
            with self.assertRaisesRegex(SafetyError, "evidence_checksum_mismatch"):
                main_client_index(root)

    def test_duplicate_run_identity_denied_even_if_resealed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            index = self.write_tree(root)
            run = root / "L1-P1/B"
            report = json.loads((run / "client-report.json").read_text())
            report["run_id"] = index["runs"][0]["run_id"]
            (run / "client-report.json").write_text(json.dumps(report), encoding="utf-8")
            (run / "draft-client-manifest.json").write_text(json.dumps(client_manifest(report)),
                                                            encoding="utf-8")
            (run / "SHA256SUMS").unlink()  # Synthetic test copy, never real evidence.
            seal(run)
            with self.assertRaisesRegex(SafetyError, "main_batch_duplicate_run"):
                main_client_index(root)


class SchedulerReceiptTests(unittest.TestCase):
    def test_sealed_probe_replay_and_tamper(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory).resolve()
            pair = "L1-P1"
            events, points = probe_data(pair)
            phases = verify_records(events, points, pair, "A", RUN)
            receipt = {"pair_id": pair, "arm": "A", "run_id": RUN, "exit_code": 0,
                       "schedule_sha256": selected_pair(pair)["schedule_sha256"],
                       "phases": phases, "workload_authorized": False}
            for arm in ("A", "B"):
                options = options_for(pair, arm)
                (folder / f"inspect-{arm}.json").write_text(json.dumps(options), encoding="utf-8")
                for scenario in options["scenarios"].values():
                    scenario["exec"] = "sendE1"
                (folder / f"inspect-workload-{arm}.json").write_text(json.dumps(options), encoding="utf-8")
            for name, rows in (("request-outcomes.jsonl", events), ("k6-raw.jsonl", points)):
                (folder / name).write_text("".join(json.dumps(row) + "\n" for row in rows),
                                           encoding="utf-8")
            (folder / "receipt.json").write_text(json.dumps(receipt), encoding="utf-8")
            (folder / "stderr.log").touch()
            seal(folder)
            self.assertEqual(verify_probe(folder, pair), receipt)
            (folder / "receipt.json").write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(SafetyError, "evidence_checksum_mismatch"):
                verify_probe(folder, pair)
