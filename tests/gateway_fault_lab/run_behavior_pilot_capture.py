#!/usr/bin/env python3
"""Persist one bounded benign, loopback-only pilot; never a training dataset.

Reuse the qualified window lab. No external destinations, production data,
credential collection, or modification of Gateway source/configuration.
"""

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
IMAGE = "sha256:97b8f9d21c3e97722087ed4186608dbe3d65e58fc5dc34d5e89a83aceb1fc13f"
HEAD = "3bf8ef9f9dbf52a7306a24dda4f9a80b8db003fa"
SOURCE_SHA = "034ded1b2af19983c572186db8cad16c2f30d9b553d49979e2110edd2248362c"
TEMPLATE_SHA = "eb161d44e3d792e11313e6283ba87c5dc26763362adc24631e6a19c66638f37f"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def utc_now():
    return datetime.now(timezone.utc)


def deletion_date(value, now):
    require(re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value), "retention_format")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(result > now, "retention_expired")
    return result


def verify_inventory(raw, root):
    require(digest(raw) == SOURCE_SHA, "source_manifest_identity")
    rows = raw.decode("ascii").splitlines()
    require(len(rows) == 43, "source_manifest_count")
    seen = set()
    for row in rows:
        match = re.fullmatch(r"([0-9a-f]{64}) [ *]([A-Za-z0-9_./-]+)", row)
        require(match is not None, "source_manifest_schema")
        checksum, name = match.groups()
        path = (root / name).resolve()
        require(path.is_relative_to(root.resolve()) and name not in seen, "source_manifest_path")
        require(digest(path.read_bytes()) == checksum, "source_mismatch")
        seen.add(name)


def json_bytes(value):
    return (json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode()


def clock_record(clock, timestamps):
    """Record the exact clock sample returned to the reference boundary."""
    value = clock()
    timestamps.append(value)
    return value


def event_row(generation, worker, event, available):
    """Only after strict boundary validation. Never include producer PID or raw inputs."""
    identity = f"{generation}:{worker}:{event['sequence']}".encode("ascii")
    require(event["at_ms"] <= available, "event_availability")
    return {"generation": generation, "worker": worker, "event_id": digest(identity)[:32],
            "available_at_ms": available, **event}


def validate_cutoff(cutoff, end, certificate_at, records):
    require(end <= certificate_at < cutoff <= end + 2000, "cutoff_deadline")
    require(len(records) == 48 and len({r["event_id"] for r in records}) == 48, "event_inventory")
    require(all(r["available_at_ms"] <= certificate_at for r in records), "availability_order")
    require(all(r["available_at_ms"] < cutoff for r in records), "cutoff_availability")


def collect():
    # Import only after source manifest verification; self-tests need no runtime modules.
    import run_behavior_window_lab as window
    from run_behavior_capture_smoke import PEER, docker, verify_sources
    from ml.behavioral.capture_boundary import CaptureBoundary, WorkerCheckpoint, epoch_ms, scoped_token
    from ml.behavioral.collector_reference import Collector, Limits
    from ml.behavioral.feature_reference import Coverage, previous_window

    verify_sources()
    inspected = docker("image", "inspect", IMAGE, "--format", "{{.Id}}", timeout=15)
    require(inspected.returncode == 0 and inspected.stdout.decode().strip() == IMAGE, "image_identity")
    generation, key, start = secrets.token_hex(16), secrets.token_bytes(32), epoch_ms()
    # Digest of exact generated fixture config, never store the config or key itself.
    config_sha = digest(window.config(key, generation, start).encode())
    with window.Lab(IMAGE, key, generation, start) as lab:
        roster = lab.roster()
        end = ((epoch_ms() + 65000 + 59999) // 60000) * 60000
        planned_at = epoch_ms()
        print("PILOT: waiting for aligned benign fixture window", flush=True)
        phases = [window.probe(lab, end - 55000, end - 11000),
                  window.probe(lab, end - 8000, end - 1000)]
        require(lab.roster() == roster, "worker_instance_changed")
        window.wait_until(end)
        trigger = epoch_ms()
        lab.call(f"touch {window.PREFIX}checkpoint", "checkpoint_request")
        envelopes = lab.export(True)
        received = epoch_ms()
        group, ordered = window.validate_live(envelopes, roster, generation, key, start, end,
                                              phases, trigger, received)
        workers = [window.worker_id(generation, s, roster[s]) for s in window.SLOTS]
        ticks = []
        limits = Limits(max_groups=1, max_events=128, max_events_per_group=128, max_capture_ms=300000)
        boundary = CaptureBoundary(Collector(generation, [group], start, limits), workers,
                                   clock=lambda: clock_record(epoch_ms, ticks))
        require(window.require_same_roster(boundary, roster, lab.roster()), "worker_instance_changed")
        records = []
        for slot in window.SLOTS:
            for event in ordered[slot]["events"]:
                before = len(ticks)
                require(boundary.ingest(generation, workers[slot], [event]), "ingest")
                require(len(ticks) == before + 1, "clock_sample_count")
                records.append(event_row(generation, workers[slot], event, ticks[-1]))
        require(boundary.snapshot(group).coverage == Coverage(), "premature_coverage")
        certificates = [WorkerCheckpoint(workers[s], generation, len(ordered[s]["events"]),
                                         end, end, True) for s in window.SLOTS]
        require(boundary.certify(certificates), "certificate_rejected")
        certificate_at = ticks[-1]
        # Actual clock sample; never backdate or shift the window to make it pass.
        window.wait_until(epoch_ms() + 5)
        snap = boundary.snapshot(group)
        validate_cutoff(snap.cutoff_ms, end, certificate_at, records)
        require(snap.coverage == Coverage(True, True, True), "coverage_missing")
        require(set(snap.event_ids) == {r["event_id"] for r in records}, "snapshot_inventory")
        require(all(previous_window(snap.cutoff_ms, w)[1] == end for w in (10000, 60000)),
                "window_changed")
        require(window.require_same_roster(boundary, roster, lab.roster()), "worker_instance_changed")
        lab.call(f'kill -QUIT "$(cat {window.PREFIX}logs/nginx.pid)"', "graceful_drain")
        final = lab.export(False)
        window.verify_final(final, ordered, generation, roster, epoch_ms())
        drained = [WorkerCheckpoint(c.worker, c.generation, c.through_sequence, end, end, True, True)
                   for c in certificates]
        require(boundary.certify(drained), "drained_certificate_rejected")
        drained_at = ticks[-1]
        require(boundary.close() and boundary.eligible, "final_close")
        closed_at = ticks[-1]
        execution = {"fixture": "fixed_benign_loopback_v1", "scenario_family": "normal",
                     "planned_at_ms": planned_at,
                     "planned_phases": [{"earliest_ms": end - 55000, "latest_ms": end - 11000},
                                        {"earliest_ms": end - 8000, "latest_ms": end - 1000}],
                     "planned_requests": 24, "confirmed_emitted_requests": 24,
                     "successful_fixture_responses": 24, "group_token": group,
                     "phases": [{"first_ms": a, "last_ms": b,
                                 "requests_by_slot": [counts[s] for s in window.SLOTS]}
                                for a, b, counts in phases],
                     "label_basis": "coordinator-controlled benign fixture, not HTTP status",
                     "fixture_class": 0, "training_window_label": None}
        capture = {"generation": generation, "start_ms": start, "window_end_ms": end,
                   "cutoff_ms": snap.cutoff_ms, "checkpoint_trigger_ms": trigger,
                   "export_received_ms": received, "certificate_available_at_ms": certificate_at,
                   "certificates": [asdict(c) for c in certificates],
                   "worker_exports": [{"worker": workers[s], "slot": s,
                                       "exported_at_ms": ordered[s]["exported_at_ms"],
                                       "event_count": len(ordered[s]["events"]), "loss": False,
                                       "pending": 0} for s in window.SLOTS],
                   "coverage": asdict(snap.coverage), "snapshot_event_ids": list(snap.event_ids),
                   "final_certificates": [asdict(c) for c in drained],
                   "final_worker_exports": [{"worker": workers[row["slot"]],
                                              "closed_at_ms": row["closed_at_ms"],
                                              "event_count": len(row["events"]),
                                              "event_stream_sha256": digest(json_bytes(row["events"]))}
                                             for row in final],
                   "final_certificate_available_at_ms": drained_at, "closed_at_ms": closed_at,
                   "final_reconciled": True, "clock": "consumer epoch milliseconds",
                   "event_count": len(records), "dataset_eligible": False}
    # Lab.__exit__ has verified cleanup before returning evidence.
    return records, execution, capture, config_sha


def publish(directory, manifest, records, execution, capture):
    """Publish only after successful capture and cleanup; no overwrite of past runs."""
    target = directory / manifest["run_id"]
    require(not target.exists(), "run_exists")
    artifacts = {
        "observations.jsonl": b"".join((json.dumps(r, allow_nan=False) + "\n").encode() for r in records),
        "execution.json": json_bytes(execution),
        "capture.json": json_bytes(capture),
    }
    manifest["artifacts_sha256"] = {name: digest(data) for name, data in artifacts.items()}
    artifacts["manifest.json"] = json_bytes(manifest)
    with tempfile.TemporaryDirectory(prefix=".pilot-", dir=directory) as temporary:
        staging = Path(temporary) / "complete"
        staging.mkdir(mode=0o700)
        for name, data in artifacts.items():
            with (staging / name).open("xb") as handle:
                handle.write(data)
        staging.rename(target)
    return target


def run(args):
    require(args.approve_isolated_pilot, "owner_approval_required")
    approval = utc_now()
    deletion_date(args.delete_by_utc, approval)
    output = args.directory.resolve()
    require(output.is_dir() and not output.is_relative_to(ROOT), "external_directory_required")
    raw = (output / "P2_3_PILOT_MANIFEST.template.json").read_bytes()
    require(digest(raw) == TEMPLATE_SHA, "template_identity")
    manifest = json.loads(raw)
    verify_inventory((output / "P2_SOURCE_SHA256.txt").read_bytes(), ROOT)
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, timeout=10).decode().strip()
    require(head == HEAD, "baseline_identity")
    run_id = "pilot-" + secrets.token_hex(12)
    manifest.update(run_id=run_id, source_lineage_id="fixed-benign-loopback-v1",
                    synthetic_actor_id="fixture-actor-01", seed=0, status="authorized_pilot")
    manifest["authorization"].update(approved=True, approval_reference="owner_cli_approval",
                                     approved_at_utc=approval.isoformat())
    manifest["retention"].update(approved=True, delete_by_utc=args.delete_by_utc)
    manifest["provenance"].update(source_manifest_sha256=SOURCE_SHA, fixture_version="benign-loopback-v1",
                                  pilot_script_sha256=digest(Path(__file__).read_bytes()))
    records, execution, capture, config_sha = collect()
    # Recheck sources before publishing evidence; the mounted tree must not have drifted.
    verify_inventory((output / "P2_SOURCE_SHA256.txt").read_bytes(), ROOT)
    deletion_date(args.delete_by_utc, utc_now())
    manifest["provenance"]["config_sha256"] = config_sha
    manifest["planned"].update(start_ms=capture["window_end_ms"] - 60000,
                               end_ms=capture["window_end_ms"])
    manifest.update(status="pilot_capture_reconciled", execution_evidence="execution.json",
                    capture_evidence="capture.json", label_evidence="execution.json",
                    confirmed_label=None, dataset_eligible=False,
                    retention_enforcement="owner_managed", seed_semantics="fixed deterministic fixture")
    target = publish(output, manifest, records, execution, capture)
    print(json.dumps({"run_id": run_id, "artifact_directory": str(target), "requests": 24,
                      "events": len(records), "coverage": capture["coverage"],
                      "cutoff_offset_ms": capture["cutoff_ms"] - capture["window_end_ms"],
                      "final_reconciled": True, "cleanup_verified": True,
                      "fixture_class": 0, "confirmed_training_label": None,
                      "dataset_eligible": False}, indent=2))


class ValidationTests(unittest.TestCase):
    def test_retention(self):
        now = datetime(2026, 12, 11, tzinfo=timezone.utc)
        self.assertGreater(deletion_date("2027-01-31T16:59:59Z", now), now)
        with self.assertRaises(ValueError):
            deletion_date("2026-12-10T00:00:00Z", now)
        with self.assertRaises(ValueError):
            deletion_date("2027-01-31", now)

    def test_clock_record(self):
        ticks = []
        self.assertEqual(clock_record(lambda: 123, ticks), 123)
        self.assertEqual(ticks, [123])

    def test_event_identity(self):
        event = {"sequence": 1, "at_ms": 100, "kind": "arrival", "group": "a" * 32}
        first = event_row("a" * 32, "b" * 32, event, 110)
        second = event_row("a" * 32, "c" * 32, event, 110)
        self.assertNotEqual(first["event_id"], second["event_id"])
        self.assertEqual(first["available_at_ms"], 110)
        with self.assertRaises(ValueError):
            event_row("a" * 32, "b" * 32, event, 99)

    def test_cutoff(self):
        rows = [{"event_id": str(i), "available_at_ms": 60001} for i in range(48)]
        validate_cutoff(60003, 60000, 60002, rows)
        for cutoff in (60002, 62001):
            with self.assertRaises(ValueError):
                validate_cutoff(cutoff, 60000, 60002, rows)
        with self.assertRaises(ValueError):
            validate_cutoff(60003, 60000, 60002, rows[:-1])
        rows[-1]["available_at_ms"] = 60003
        with self.assertRaises(ValueError):
            validate_cutoff(60003, 60000, 60002, rows)

    def test_publish(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest = {"run_id": "pilot-test", "dataset_eligible": False}
            target = publish(Path(directory), manifest, [{"kind": "arrival"}], {}, {})
            self.assertEqual(len(list(target.iterdir())), 4)
            saved = json.loads((target / "manifest.json").read_bytes())
            for name, checksum in saved["artifacts_sha256"].items():
                self.assertEqual(digest((target / name).read_bytes()), checksum)
            with self.assertRaises(ValueError):
                publish(Path(directory), manifest, [], {}, {})

    def test_manifest_inventory_count(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rows = []
            for index in range(44):
                name = f"source_{index}.py"
                data = f"# Source {index}\n".encode()
                (root / name).write_bytes(data)
                rows.append(f"{digest(data)} *{name}\n")

            for count in (42, 43, 44):
                with self.subTest(count=count):
                    raw = "".join(rows[:count]).encode("ascii")
                    with patch(f"{__name__}.SOURCE_SHA", digest(raw)):
                        if count == 43:
                            verify_inventory(raw, root)
                        else:
                            with self.assertRaisesRegex(ValueError, "^source_manifest_count$"):
                                verify_inventory(raw, root)

    def test_manifest_rejects_changed_content(self):
        with self.assertRaises(ValueError):
            verify_inventory(b"changed", ROOT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--approve-isolated-pilot", action="store_true")
    parser.add_argument("--delete-by-utc")
    args = parser.parse_args()
    if args.self_test:
        return int(not unittest.TextTestRunner(verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(ValidationTests)).wasSuccessful())
    if args.directory is None or args.delete_by_utc is None or not args.approve_isolated_pilot:
        parser.error("--directory, --approve-isolated-pilot and --delete-by-utc are required")
    try:
        run(args)
    except (Exception, KeyboardInterrupt) as exc:
        # Avoid printing keys, raw exports, environment details, or container logs.
        reason = str(exc) if type(exc) is ValueError and re.fullmatch(r"[a-z_]+", str(exc)) else "runtime"
        print(f"FAIL pilot: {reason}; no accepted pilot published")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
