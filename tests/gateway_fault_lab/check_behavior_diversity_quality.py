#!/usr/bin/env python3
"""Read-only batch audit: preserve slot accounting; never execute traffic or admit data."""

import argparse
from datetime import datetime
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

import benign_profile_contract as contract
import benign_capture_handoff as handoff
import check_behavior_application_quality as quality


HERE = Path(__file__).resolve().parent
OUTPUT = contract.BASE / "diversity"
RUNNER_SHA = "c3afe7ba9afff55728f172921bcc9f37b965294eb4faeea574aa2ba151d4583e"
HANDOFF_SHA = "3fb61258a989ce3360d3215921ae52f43ffa9bf673659ae4a91a0d641772c9b7"
CONTRACT_SHA = handoff.CONTRACT_SHA
DELETE_BY = "2027-01-31T16:59:59Z"
SHARED = ("source_lineage_id", "purpose", "backend", "feature_contract", "baseline_head",
          "fixture_sha256", "fixture_receipt_sha256", "gateway_image_id", "app_image_id",
          "redis_image_id", "mysql_image_id", "provenance", "retention")
require = contract.require
digest = contract.digest


def regular(path, directory=False):
    info = path.lstat()
    require(not path.is_symlink() and not getattr(info, "st_file_attributes", 0) & 0x400,
            "linked_input")
    require(path.is_dir() if directory else path.is_file(), "input_type")
    return path


def read(path):
    return contract.read(regular(path))


def json_file(path):
    return quality.decode(read(path))


def lines(raw):
    require(raw.endswith(b"\n") and b"\r" not in raw, "journal_framing")
    return [quality.decode(line) for line in raw.splitlines()]


def check_start(start, profile, repetition):
    require(start["profile_id"] == profile.profile_id and type(start["repetition"]) is int
            and start["repetition"] == repetition and start["planned_fixture_ids"] == list(profile.route_ids)
            and re.fullmatch(r"diversity-[0-9a-f]{24}", start["run_id"]) is not None
            and start["plan_sha256"] == contract.PLAN_SHA and start["runner_sha256"] == RUNNER_SHA
            and start["retention_delete_by_utc"] == DELETE_BY
            and start["retention_enforcement"] == "owner_managed"
            and start["confirmed_training_label"] is None and start["dataset_eligible"] is False,
            "attempt_start_identity")
    approved = datetime.fromisoformat(start["approved_at_utc"])
    require(approved.utcoffset() is not None
            and approved < datetime.fromisoformat(DELETE_BY.replace("Z", "+00:00")), "approval_time")


def check_journal(profile, rows):
    require(len(rows) <= len(profile.route_ids), "journal_count")
    statuses = []
    for index, row in enumerate(rows, 1):
        require(type(row) is dict and set(row) == {"index", "fixture_id", "status", "render_valid"}
                and type(row["index"]) is int and row["index"] == index
                and row["fixture_id"] == profile.route_ids[index - 1]
                and handoff.integer(row["status"], 200, 599)
                and type(row["render_valid"]) is bool, "journal_row")
        statuses.append(row["status"])
    return statuses


def completed(folder, profile, receipt, start, start_raw, journal, journal_raw, parent):
    regular(folder, directory=True)
    require({p.name for p in folder.iterdir()} == contract.FILES | {"manifest.json"}, "run_inventory")
    manifest_raw = read(folder / "manifest.json")
    manifest = quality.decode(manifest_raw)
    raw = {name: read(folder / name) for name in contract.FILES}
    quality.verify_hashes(manifest, raw)
    require(manifest["schema_version"] == "benign-diversity-development-v1"
            and manifest["run_id"] == receipt["run_id"] and manifest["profile_id"] == profile.profile_id
            and type(manifest["repetition"]) is int and manifest["repetition"] == receipt["repetition"]
            and manifest["scenario_id"] == profile.profile_id
            and manifest["attempt_receipt"] == receipt
            and manifest["plan_sha256"] == contract.PLAN_SHA
            and manifest["parent_manifest_sha256"] == contract.MANIFEST_SHA
            and manifest["diversity_runner_sha256"] == RUNNER_SHA
            and manifest["handoff_sha256"] == HANDOFF_SHA and manifest["profile_contract_sha256"] == CONTRACT_SHA
            and manifest["attempt_start_sha256"] == digest(start_raw)
            and manifest["response_journal_sha256"] == digest(journal_raw), "manifest_identity")
    require(all(manifest[key] == parent[key] for key in SHARED)
            and quality.token(manifest["config_sha256"], 64), "shared_provenance")
    require(all(manifest[key] is True for key in
                ("cleanup_verified", "runtime_identity_unchanged", "fixture_revalidated"))
            and manifest["fresh_redis_epoch"] is False and manifest["dataset_eligible"] is False
            and manifest["confirmed_training_label"] is None
            and manifest["authorization"] == {"approved": True, "approved_at_utc": start["approved_at_utc"]},
            "manifest_scope")
    require(all(r["status"] != 200 or r["render_valid"] for r in journal), "render_evidence")
    execution = quality.decode(raw["execution.json"])
    capture = quality.decode(raw["capture.json"])
    rows = lines(raw["observations.jsonl"])
    assessment = handoff.assess_attempt((profile,), receipt, execution, capture, rows)
    require(assessment["quality"] == "recorded_evidence_consistent", "handoff_quality")
    require(capture["label_reference_candidate"] == {
        "confirmed_label": 0, "reason": "confirmed_interval", "source_lineage_id": contract.LINEAGE,
        "execution_sha256": digest(raw["execution.json"]),
    }, "label_candidate")
    return {"manifest_sha256": digest(manifest_raw), "artifact_hashes_verified": 3,
            "events": len(rows), "feature_vector": assessment["feature_vector"],
            "window_end_ms": capture["window_end_ms"], "generation": capture["generation"],
            "event_ids": [r["event_id"] for r in rows]}


def audit(directory, profiles, parent):
    regular(directory, directory=True)
    slots = {f"{p.profile_id}-r{r}": (p, r) for p in profiles for r in range(1, p.repetitions + 1)}
    attempts = directory / "attempts"
    if attempts.exists():
        regular(attempts, directory=True)
        names = {p.name for p in attempts.iterdir()}
    else:
        names = set()
    require(names <= slots.keys(), "unknown_slot")
    receipts, reports, ids, runs, generations, windows = [], [], set(), set(), set(), []
    incomplete = 0
    journal_classes = dict.fromkeys(("2xx", "3xx", "4xx", "5xx"), 0)
    for slot in slots:
        if slot not in names:
            continue
        profile, repetition = slots[slot]
        folder = regular(attempts / slot, directory=True)
        files = {p.name for p in folder.iterdir()}
        require(files <= {"started.json", "responses.jsonl", "receipt.json", "result.json"}, "attempt_inventory")
        # A crash before started.json is written still reserves the slot.
        if "started.json" not in files:
            require(not files, "missing_start")
            incomplete += 1
            reports.append({"slot": slot, "disposition": "unfinalized", "responses": 0})
            continue
        start_raw = read(folder / "started.json")
        start = quality.decode(start_raw)
        check_start(start, profile, repetition)
        run_id = start["run_id"]
        require(run_id not in runs, "duplicate_run")
        runs.add(run_id)
        journal_raw = read(folder / "responses.jsonl") if "responses.jsonl" in files else b""
        journal = lines(journal_raw) if journal_raw else []
        statuses = check_journal(profile, journal)
        for status in statuses:
            journal_classes[f"{status // 100}xx"] += 1
        report = {"slot": slot, "run_id": run_id, "responses": len(statuses)}
        if "receipt.json" not in files or "result.json" not in files:
            require("result.json" not in files or "receipt.json" in files, "missing_receipt")
            incomplete += 1
            reports.append(dict(report, disposition="unfinalized"))
            continue
        receipt = json_file(folder / "receipt.json")
        require(receipt["profile_id"] == profile.profile_id and receipt["repetition"] == repetition
                and receipt["run_id"] == run_id and receipt["response_statuses"] == statuses,
                "receipt_journal_mismatch")
        contract.summarize_attempts((profile,), [receipt])
        receipts.append(receipt)
        result = json_file(folder / "result.json")
        require(set(result) == {"reason", "dataset_eligible"} and result["dataset_eligible"] is False
                and type(result["reason"]) is str, "result_scope")
        report["disposition"] = receipt["disposition"]
        if receipt["disposition"] == "completed":
            require(result["reason"] == "recorded_evidence_consistent", "completed_result")
            evidence = completed(directory / run_id, profile, receipt, start, start_raw,
                                 journal, journal_raw, parent)
            generation = evidence.pop("generation")
            event_ids = evidence.pop("event_ids")
            end = evidence["window_end_ms"]
            require(generation not in generations and not ids.intersection(event_ids), "duplicate_observations")
            require(all(abs(end - old) >= 60000 for old in windows), "overlapping_windows")
            generations.add(generation)
            ids.update(event_ids)
            windows.append(end)
            report.update(evidence)
            report["quality"] = "recorded_evidence_consistent"
        else:
            require(not (directory / run_id).exists(), "noncompleted_artifacts_present")
        reports.append(report)
    published = {p.name for p in directory.iterdir() if p.name.startswith("diversity-")}
    accepted = {r["run_id"] for r in reports if r.get("quality") == "recorded_evidence_consistent"}
    orphaned = sorted(published - accepted)
    summary = contract.summarize_attempts(profiles, receipts)
    return {"quality": "review_required" if incomplete or orphaned else "scoped_diversity_quality_pass",
            "planned_slots": len(slots), "reserved_slots": len(names), "unattempted_slots": len(slots) - len(names),
            "unfinalized_slots": incomplete, "finalized_dispositions": summary["dispositions"],
            "reported_http_status_classes": journal_classes, "consistent_candidates": len(accepted),
            "verified_observations": len(ids), "orphaned_or_unfinalized_runs": orphaned,
            "attempts": reports, "source_lineage_id": contract.LINEAGE,
            "execution_authorized": False, "admitted_samples": 0, "dataset_eligible": False}


def inputs():
    for name, expected in (("run_behavior_diversity_capture.py", RUNNER_SHA),
                           ("benign_capture_handoff.py", HANDOFF_SHA),
                           ("benign_profile_contract.py", CONTRACT_SHA),
                           ("check_behavior_application_quality.py", contract.CHECKER_SHA)):
        require(digest(read(HERE / name)) == expected, "source_identity")
    return handoff.load_plan()


class ValidationTests(unittest.TestCase):
    profiles = ()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.attempts = self.root / "attempts"
        self.attempts.mkdir()
        self.profile = self.profiles[0]
        self.slot = self.attempts / "ben-nav-01-r1"
        self.run_id = "diversity-" + "a" * 24

    def save(self, path, obj):
        path.write_bytes(quality.json_bytes(obj))

    def seed(self, statuses, disposition=None):
        self.slot.mkdir()
        start = dict(profile_id=self.profile.profile_id, repetition=1, run_id=self.run_id,
                     planned_fixture_ids=list(self.profile.route_ids), approved_at_utc="2026-12-11T12:00:00+00:00",
                     plan_sha256=contract.PLAN_SHA, runner_sha256=RUNNER_SHA, retention_delete_by_utc=DELETE_BY,
                     retention_enforcement="owner_managed", confirmed_training_label=None, dataset_eligible=False)
        self.save(self.slot / "started.json", start)
        journal = [dict(index=i, fixture_id=route, status=s, render_valid=True)
                   for i, (route, s) in enumerate(zip(self.profile.route_ids, statuses), 1)]
        if journal:
            (self.slot / "responses.jsonl").write_bytes(b"".join((json.dumps(r) + "\n").encode() for r in journal))
        if disposition:
            receipt = dict(profile_id=self.profile.profile_id, repetition=1, run_id=self.run_id,
                           disposition=disposition, response_statuses=statuses,
                           confirmed_training_label=None, dataset_eligible=False)
            self.save(self.slot / "receipt.json", receipt)
            self.save(self.slot / "result.json", dict(reason="offline_failure", dataset_eligible=False))

    def test_empty(self):
        self.assertEqual(audit(self.root, self.profiles, {})["unattempted_slots"], 8)

    def test_failed_outcomes(self):
        self.seed([200, 429, 503], "failed")
        result = audit(self.root, self.profiles, {})
        self.assertEqual(result["finalized_dispositions"]["failed"], 1)
        self.assertEqual(result["reported_http_status_classes"]["4xx"], 1)
        self.assertEqual(result["reported_http_status_classes"]["5xx"], 1)
        self.assertEqual(result["consistent_candidates"], 0)

    def test_unfinalized(self):
        self.seed([200, 429])
        result = audit(self.root, self.profiles, {})
        self.assertEqual(result["quality"], "review_required")
        self.assertEqual(result["unfinalized_slots"], 1)
        self.assertEqual(result["unattempted_slots"], 7)

    def test_receipt_mismatch(self):
        self.seed([200, 429], "failed")
        path = self.slot / "receipt.json"
        row = json_file(path)
        row["response_statuses"] = [200, 200]
        self.save(path, row)
        with self.assertRaisesRegex(ValueError, "receipt_journal_mismatch"):
            audit(self.root, self.profiles, {})

    def test_unknown_slot(self):
        (self.attempts / "unknown").mkdir()
        with self.assertRaisesRegex(ValueError, "unknown_slot"):
            audit(self.root, self.profiles, {})

    def test_orphan(self):
        (self.root / self.run_id).mkdir()
        result = audit(self.root, self.profiles, {})
        self.assertEqual(result["quality"], "review_required")
        self.assertEqual(result["orphaned_or_unfinalized_runs"], [self.run_id])

    def test_completed(self):
        self.seed([200, 429, 503, 302], "completed")
        self.save(self.slot / "result.json", dict(reason="recorded_evidence_consistent", dataset_eligible=False))
        # Reuse the earlier explicitly synthetic handoff test fixture, never live records.
        example = handoff.ValidationTests()
        example.profiles = self.profiles
        receipt, execution, capture, rows = example.example(statuses=[200, 429, 503, 302])
        receipt["run_id"] = execution["run_id"] = self.run_id
        execution_raw = quality.json_bytes(execution)
        capture["label_reference_candidate"] = dict(confirmed_label=0, reason="confirmed_interval",
                                                    source_lineage_id=contract.LINEAGE,
                                                    execution_sha256=digest(execution_raw))
        folder = self.root / self.run_id
        folder.mkdir()
        raw = {"execution.json": execution_raw, "capture.json": quality.json_bytes(capture),
               "observations.jsonl": b"".join((json.dumps(r) + "\n").encode() for r in rows)}
        for name, value in raw.items():
            (folder / name).write_bytes(value)
        parent = {key: "offline-test" for key in SHARED}
        start = json_file(self.slot / "started.json")
        manifest = dict(parent, schema_version="benign-diversity-development-v1", run_id=self.run_id,
                        profile_id=self.profile.profile_id, repetition=1, scenario_id=self.profile.profile_id,
                        attempt_receipt=receipt, plan_sha256=contract.PLAN_SHA,
                        parent_manifest_sha256=contract.MANIFEST_SHA, diversity_runner_sha256=RUNNER_SHA,
                        handoff_sha256=HANDOFF_SHA, profile_contract_sha256=CONTRACT_SHA,
                        attempt_start_sha256=digest(read(self.slot / "started.json")),
                        response_journal_sha256=digest(read(self.slot / "responses.jsonl")),
                        artifacts_sha256={k: digest(v) for k, v in raw.items()}, config_sha256="f" * 64,
                        cleanup_verified=True, runtime_identity_unchanged=True, fixture_revalidated=True,
                        fresh_redis_epoch=False, dataset_eligible=False, confirmed_training_label=None,
                        authorization={"approved": True, "approved_at_utc": start["approved_at_utc"]})
        self.save(folder / "manifest.json", manifest)
        result = audit(self.root, self.profiles, parent)
        self.assertEqual(result["consistent_candidates"], 1)
        self.assertEqual(result["verified_observations"], 8)
        self.assertEqual(result["attempts"][0]["feature_vector"]["http_4xx_ratio"], 0.25)
        (folder / "capture.json").write_bytes(b"{}\n")
        with self.assertRaisesRegex(ValueError, "artifact_digest"):
            audit(self.root, self.profiles, parent)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    try:
        profiles, _ = inputs()
        if args.self_test:
            ValidationTests.profiles = profiles
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(ValidationTests)
            return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
        contract.readiness()
        parent = json_file(contract.BASE / "application" / contract.PARENT / "manifest.json")
        require(digest(read(contract.BASE / "application" / contract.PARENT / "manifest.json"))
                == contract.MANIFEST_SHA, "parent_manifest_identity")
        result = audit(OUTPUT, profiles, parent)
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0 if result["quality"] == "scoped_diversity_quality_pass" else 1
    except (ValueError, OSError, KeyError, TypeError, AttributeError) as exc:
        reason = str(exc) if isinstance(exc, ValueError) and re.fullmatch(r"[a-z_]+", str(exc)) else type(exc).__name__
        print(f"FAIL diversity audit: {reason}; preserve artifacts", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
