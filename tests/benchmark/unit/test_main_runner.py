"""Mocked lifecycle and completed-main evidence tests; no HTTP or Docker commands."""

from dataclasses import asdict, replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch, DEFAULT

from app_candidate import EVIDENCE_FILES, HTTP_HARNESS, HTTP_SHA, BROWSER_HARNESS, BROWSER_SHA, app_receipt
from evidence_manifest import main_client_index, process_client_evidence, seal, seal_main_batch
from fixture_contract import expected_fixture, validate_fixture
from fresh_state_acceptance import REFERENCE_DB, expected_mounts, write_json
from gateway_candidate import candidate_receipt
from main_plan import build_design, digest, selected_pair
from main_predecessor import final_owners, verify_main_predecessor
from main_runner import (MainRunner, admission, require_approval, run_batch, verify_backup,
                         verify_frozen_sources, verify_live_source)
from pilot_recovery import PROM_ID
from predecessor_receipt import inspect_predecessor
from runtime_inspector import normalize
from safety_guards import (
    APP_V3_ID, APP_V3_REF, GATEWAY_V2_ID, GATEWAY_V2_REF, E1Plan, PROJECT, TLS_TARGET,
    SafetyError, validate_main_plan, validate_plan,
)
from state_preparation import REFERENCE_VOLUME, compose_override
from test_fresh_state_acceptance import service_row
from test_main_native import options_for
from test_main_plan import RUN, synthetic
from test_runtime_inspector import volume


class LifecycleChecks(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.runner = MainRunner.__new__(MainRunner)
        self.runner.directory = self.root
        self.runner.sequence = [(p["pair_id"], a) for p in build_design()["pairs"] for a in p["order"]]
        self.runner.completed = []
        self.runner.run_ids = set()
        self.runner.active = {}
        self.runner.verify_frozen_sources = Mock()
        self.count = 0

        def arm(name):
            self.count += 1
            self.runner.reports[name] = {"client_accounting_complete": True,
                                         "intended_load_delivered": True}
            return {"run_id": f"20261205T000000Z-{self.count:016x}", "fixture": {"same": True},
                    "redis_after_app": {"run_id": f"{self.count:040x}"}}

        self.runner.arm = Mock(side_effect=arm)

    def test_complete_exact_sequence(self):
        self.runner.execute()
        self.assertEqual(self.runner.completed, self.runner.sequence)
        self.assertEqual(len(self.runner.run_ids), 18)
        self.assertEqual(self.runner.completed[-1], ("L2-P3", "A"))
        self.assertEqual(len(list(self.root.iterdir())), 9)

    def test_out_of_order_denied_before_arm(self):
        with self.assertRaisesRegex(SafetyError, "main_execution_order"):
            self.runner.run_one("L1-P1", "B")
        self.runner.arm.assert_not_called()

    def test_incomplete_load_stops_before_next_arm(self):
        def incomplete(arm):
            self.runner.reports[arm] = {"client_accounting_complete": True,
                                        "intended_load_delivered": False}
            return {"run_id": RUN}

        self.runner.arm.side_effect = incomplete
        with self.assertRaisesRegex(SafetyError, "main_incomplete_client_accounting"):
            self.runner.execute()
        self.runner.arm.assert_called_once_with("A")
        self.assertEqual(self.runner.completed, [("L1-P1", "A")])

    def test_arm_exception_does_not_retry(self):
        self.runner.arm.side_effect = SafetyError("test_abort")
        with self.assertRaisesRegex(SafetyError, "test_abort"):
            self.runner.execute()
        self.runner.arm.assert_called_once_with("A")
        self.assertEqual(self.runner.completed, [])

    def test_main_plan_exact_budget_and_pilot_denial(self):
        for level, slots in (("L1", 90), ("L2", 180), ("L3", 360)):
            plan = E1Plan("B", level, purpose="main")
            self.assertEqual(validate_main_plan(plan), slots)
            self.assertEqual(len(compose_override(plan, RUN)["volumes"]), 3)
            with self.assertRaises(SafetyError):
                validate_plan(plan)
            for change in ({"scenario": "E2"}, {"warmup_vus": 5}, {"redirects": 1},
                           {"insecure_tls": True}, {"watchdog_s": 241}):
                with self.assertRaises(SafetyError):
                    validate_main_plan(replace(plan, **change))

    def test_approval_requires_exact_freeze_before_marker(self):
        freeze = {"design": build_design()}
        evidence = {"freeze": freeze, "freeze_sha256": digest(freeze)}
        with patch("main_runner.RunMarker") as marker:
            with self.assertRaisesRegex(SafetyError, "main_freeze_approval_mismatch"):
                run_batch(Mock(), self.root, evidence, "0" * 64)
            marker.assert_not_called()
        require_approval(evidence, digest(freeze))
        with patch("main_runner.MAIN_EXECUTION_POLICY_ENABLED", False):
            with self.assertRaisesRegex(SafetyError, "main_execution_policy_disabled"):
                require_approval(evidence, digest(freeze))

    def test_source_or_private_env_drift_denied(self):
        freeze = {"sources": {"x": "a"}, "private_env_sha256": "b", "live_sha256": "c"}
        with patch("main_runner.fingerprints", return_value={"x": "a"}), \
                patch("main_runner.private_env_digest", return_value="d"), \
                patch("main_runner.verify_live_source", return_value="c"):
            with self.assertRaisesRegex(SafetyError, "main_frozen_sources_changed"):
                verify_frozen_sources(freeze)

    def test_owned_start_journal_before_start(self):
        self.runner.pair = selected_pair("L1-P1")
        self.runner.current_arm = "A"
        folder = self.runner.run_folder("A")
        folder.mkdir(parents=True)
        self.runner.record_owned_start("db", {"Id": REFERENCE_DB, "Image": "image"})
        self.assertEqual(self.runner.active, {"db": REFERENCE_DB})
        record = json.loads((folder / "owned-start-db.json").read_text())
        self.assertEqual(record["container_id"], REFERENCE_DB)
        with self.assertRaises(SafetyError):
            self.runner.record_owned_start("db", {"Id": "other", "Image": "image"})

    def test_live_source_diff_is_only_latch_and_comment(self):
        with patch("main_runner.verify_sources"):
            self.assertRegex(verify_live_source(), r"^[a-f0-9]{64}$")

    def test_main_command_uses_exact_pair_and_no_pilot_latch(self):
        self.runner.pair = selected_pair("L3-P1")
        plan = self.runner.make_plan("B")
        args, env = self.runner.workload_command(plan, RUN, self.root)
        self.assertIn("ASG_E1_EXECUTE=GUARDED_MAIN", args)
        self.assertIn("ASG_E1_PAIR=L3-P1", args)
        self.assertNotIn("ASG_E1_EXECUTE=GUARDED_PILOT", args)
        self.assertTrue(args[-1].endswith("e1_main_live.js"))
        self.assertEqual(env["GODEBUG"], "http2client=0")

    def test_backup_disk_denied_before_hash(self):
        with patch("main_runner._safe_existing_directory", side_effect=lambda p: p), \
                patch("main_runner.subprocess.run", return_value=Mock(returncode=0,
                      stdout='{"source":0,"backup":0}')), patch("main_runner.verify_seal") as verify:
            with self.assertRaisesRegex(SafetyError, "main_backup_disk_changed"):
                verify_backup(self.root)
            verify.assert_not_called()


class BatchChecks(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.predecessor = {"app_variant": "static-v3", "gateway_variant": "v2",
                            "development_ids": {"app": "dev"}}
        self.evidence = {"predecessor": self.predecessor, "gateway_candidate": {},
                         "app_candidate": {}, "tls": {}, "trust": {}, "native": {}}
        self.freeze = {"backup": {}}
        self.evidence.update(freeze=self.freeze, freeze_sha256=digest(self.freeze))

    def test_read_only_admission_inspects_all_18_and_excludes_volatile_probe(self):
        with patch.multiple("main_runner", verify_backup=DEFAULT, verify_receipt=DEFAULT,
                            verify_live_source=DEFAULT, preflight=DEFAULT, fingerprints=DEFAULT,
                            private_env_digest=DEFAULT, native_inspect=DEFAULT, seal_sha=DEFAULT) as mocks, \
                patch("main_runner.shutil.disk_usage", return_value=Mock(free=10 * 1024**3)):
            mocks["verify_backup"].return_value = {"backup": "ok"}
            mocks["verify_receipt"].return_value = {"result": "PASS"}
            mocks["verify_live_source"].return_value = "a" * 64
            mocks["fingerprints"].return_value = {"file": "b" * 64}
            mocks["private_env_digest"].return_value = "c" * 64
            mocks["seal_sha"].return_value = "d" * 64
            mocks["preflight"].side_effect = [{**self.evidence, "resource_source_probe": {"ram": 2000}},
                                              {**self.evidence, "resource_source_probe": {"ram": 1900}}]
            first = admission(Mock(), self.root)
            second = admission(Mock(), self.root)
            self.assertEqual(first["freeze_sha256"], second["freeze_sha256"])
            self.assertEqual(mocks["native_inspect"].call_count, 36)
            self.assertTrue(all(c.kwargs == {"workload": True, "live": True}
                                for c in mocks["native_inspect"].call_args_list))
            self.assertFalse(first["workload_authorized"])

    def batch_mock(self, *, fail=False):
        names = ("RunMarker", "inspect_predecessor", "development_rows", "verify_candidate",
                 "verify_app_candidate", "verify_lab", "verify_backup", "port_open", "generator_idle",
                 "windows_preflight_sample", "verify_frozen_sources", "DevelopmentSession",
                 "scheduler_disabled", "MainRunner", "main_client_index", "seal_main_batch")
        mocks = patch.multiple("main_runner", **{name: DEFAULT for name in names})
        with mocks as mocked:
            marker = mocked["RunMarker"].return_value
            folder = self.root / "batch"
            folder.mkdir()
            marker.create_run_directory.return_value = folder
            marker.run_id = RUN
            mocked["inspect_predecessor"].return_value = self.predecessor
            mocked["development_rows"].return_value = {"app": {"Id": "dev"}}
            for name in ("verify_candidate", "verify_app_candidate", "verify_lab", "verify_backup"):
                mocked[name].return_value = {}
            mocked["port_open"].return_value = False
            mocked["windows_preflight_sample"].return_value = {"available_mib": 2048}
            dev = mocked["DevelopmentSession"].return_value
            runner = mocked["MainRunner"].return_value
            runner.completed = []
            mocked["main_client_index"].return_value = {"runs": [
                {"accounting_complete": True, "intended_load_delivered": True}] * 18}
            order = Mock()
            order.attach_mock(dev.stop, "stop")
            order.attach_mock(runner.execute, "execute")
            order.attach_mock(dev.restore, "restore")
            order.attach_mock(mocked["seal_main_batch"], "seal")
            order.attach_mock(marker.release, "release")
            if fail:
                runner.execute.side_effect = SafetyError("synthetic_abort")
                with self.assertRaisesRegex(SafetyError, "synthetic_abort"):
                    run_batch(Mock(), self.root, self.evidence, self.evidence["freeze_sha256"])
                runner.stop_owned_after_failure.assert_called_once()
                marker.release.assert_not_called()
                dev.restore.assert_not_called()
                mocked["seal_main_batch"].assert_not_called()
                self.assertTrue((folder / "failure.json").exists())
                self.assertEqual([c[0] for c in order.mock_calls], ["stop", "execute"])
            else:
                result = run_batch(Mock(), self.root, self.evidence, self.evidence["freeze_sha256"])
                self.assertEqual(result["runs"], 18)
                self.assertEqual(result["validity"], "pending_review")
                self.assertEqual([c[0] for c in order.mock_calls],
                                 ["stop", "execute", "restore", "seal", "release"])

    def test_completed_batch_restores_then_seals_then_releases(self):
        self.batch_mock()

    def test_failed_batch_keeps_marker_no_retry_or_unsafe_restore(self):
        self.batch_mock(fail=True)


class CompletedMainChecks(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.batch = "20261205T100000Z-0123456789abcdef"
        self.folder = self.root / self.batch
        self.folder.mkdir()
        self.tls = {"server_sha256": "a" * 64}
        self.tls_dir = Path("D:/ASG-Tools/asg-benchmark-tls-v1/server")
        self.volumes = {REFERENCE_VOLUME: volume(REFERENCE_VOLUME, "mysql_data")}
        self.images = {}
        self.receipts = []
        self.current = {}
        design = build_design()
        write_json(self.folder / "design.json", design)
        fixture = {**validate_fixture(expected_fixture()), "operation": "validated",
                   "database": "asg_benchmark", "committed_projection_verified": True}
        hashes = {name: "d" * 64 for name in EVIDENCE_FILES}
        hashes.update({HTTP_HARNESS: HTTP_SHA, BROWSER_HARNESS: BROWSER_SHA})
        freeze = {"design": design}
        preflight = {"kind": "e1_main_preflight", "freeze": freeze,
                     "freeze_sha256": digest(freeze), "tls": self.tls, "app_candidate": app_receipt(hashes),
                     "gateway_candidate": candidate_receipt("c" * 64), "previous_epochs": ["f" * 40],
                     "workload_authorized": False}
        write_json(self.folder / "preflight.json", preflight)
        counter = 0
        for pair in design["pairs"]:
            for arm in pair["order"]:
                counter += 1
                run_id = f"20261205T100000Z-{counter:016x}"
                run = self.folder / pair["pair_id"] / arm
                run.mkdir(parents=True)
                services = {}
                run_volumes = {}
                for key, spec in compose_override(E1Plan(arm, pair["level"], purpose="main"),
                                                  run_id)["volumes"].items():
                    meta = volume(spec["name"], key)
                    meta["Labels"].update(spec["labels"])
                    self.volumes[spec["name"]] = meta
                    run_volumes[key] = meta
                for name in ("app", "redis", "db") + (("gateway",) if arm == "B" else ()):
                    row, images, _ = service_row(name, arm, True)
                    self.images.update(images)
                    self.images.update(app=APP_V3_ID, gateway=GATEWAY_V2_ID)
                    if name in ("app", "gateway"):
                        row["Image"] = self.images[name]
                        row["Config"]["Image"] = APP_V3_REF if name == "app" else GATEWAY_V2_REF
                    if name != "db":
                        row["Id"] = f"{counter*10 + ('app','redis','gateway').index(name):064x}"
                    row["State"].update(StartedAt=f"start-{counter}-{name}", Health={"Status": "healthy"})
                    row["Mounts"] = [{"Type": t, "Name": v, "Destination": d, "RW": rw,
                                      "Source": str(self.tls_dir) if d == TLS_TARGET else self.volumes[v]["Mountpoint"]}
                                     for t, v, d, rw in expected_mounts(name, run_id,
                                                                     self.tls_dir if arm == "B" else None)]
                    services[name] = asdict(normalize(row))
                    row["State"].update(Status="exited", Running=False, ExitCode=0, OOMKilled=False)
                    row["NetworkSettings"]["Ports"] = {}
                    self.current[name] = row
                result = {"arm": arm, "run_id": run_id, "services": services, "fixture": fixture,
                          "started_at": {n: self.current[n]["State"]["StartedAt"] for n in services},
                          "volumes": run_volumes, "redis_before_app": {"run_id": f"{counter:040x}"},
                          "redis_after_app": {"run_id": f"{counter:040x}"}, "own_port_open": True,
                          "opposing_port_closed": True, "workload_authorized": False}
                self.receipts.append(result)
                write_json(run / "runtime-acceptance.json", result)
                write_json(run / "manifest.json", {"kind": "main_run_candidate", "arm": arm,
                           "run_id": run_id, "pair_id": pair["pair_id"],
                           "schedule_sha256": pair["schedule_sha256"], "preflight": preflight,
                           "workload_authorized": False})
                for name, observed in services.items():
                    write_json(run / f"owned-start-{name}.json", {"service": name,
                               "container_id": observed["container_id"], "image_id": observed["image_id"],
                               "pair_id": pair["pair_id"], "arm": arm})
                (run / "resources.jsonl").write_text("".join(json.dumps({"phase": phase,
                    "policy_sample": {}})+"\n" for phase in
                    ("idle", "launch_gate", "warmup_measurement_drain", "settle")))
                for name in ("k6-stdout.log", "k6-stderr.log"):
                    (run / name).touch()
                write_json(run / "fixture-after.json", fixture)
                write_json(run / "stopped.json", {"all_containers_stopped": True,
                                                   "exit_codes": {n: 0 for n in services}})
                events, points = synthetic(pair["pair_id"], arm)
                for row in events:
                    row["run_id"] = run_id
                for row in points:
                    row["data"]["tags"]["run_id"] = run_id
                for filename, records in (("request-outcomes.jsonl", events), ("k6-raw.jsonl", points)):
                    (run / filename).write_text("".join(json.dumps(row)+"\n" for row in records))
                process_client_evidence(run, arm, run_id, exit_code=0, pair_id=pair["pair_id"])
                options = options_for(pair["pair_id"], arm)
                options["tags"]["run_id"] = run_id
                for scenario in options["scenarios"].values():
                    scenario["exec"] = "sendE1"
                write_json(run / "native-inspect.json", options)
                t = counter * 300
                write_json(run / "timeline.json", {"idle_start_utc_s": t, "generator_start_utc_s": t+30,
                           "generator_end_utc_s": t+210, "settle_end_utc_s": t+220})
                if arm == "A":
                    write_json(run / "health-tls.json", {"arm": "A", "verification": "not_applicable"})
                if arm == "B":
                    for name in ("metrics-before.prom", "metrics-after.prom", "security.v2.json.log",
                                 "security.events.json.log"):
                        (run / name).touch()
                    write_json(run / "health-tls.json", {"arm": "B", "verification": "chain_hostname_and_pin",
                               "server_sha256": self.tls["server_sha256"]})
                    probe = run / "tls-probe"
                    probe.mkdir()
                    (probe / "request-outcomes.jsonl").write_text(json.dumps({"event": "tls_probe",
                        "status": 200, "protocol": "HTTP/1.1", "tls_version": "tls1.3", "healthy": True})+"\n")
                seal(run)
        before = {"container_ids": {"app": "dev"}, "scheduler": {"state": "Ready"}}
        write_json(self.folder / "development-before.json", before)
        write_json(self.folder / "development-restored.json", {**before, "restored": True})
        write_json(self.folder / "client-index.json", main_client_index(self.folder))
        write_json(self.folder / "summary.json", {"kind": "main_candidate_batch", "batch_id": self.batch,
                   "freeze_sha256": digest(freeze), "runs": 18, "accounting_complete": True,
                   "intended_load_delivered": True, "validity": "pending_review",
                   "development_restoration": "PASS", "workload_authorized": False})
        seal_main_batch(self.folder)
        self.docker = Mock()
        rows = list(self.current.values()) + [{"Id": PROM_ID, "Config": {"Labels": {
            "com.docker.compose.project": PROJECT, "com.docker.compose.service": "prometheus"}},
            "State": {"Status": "exited", "Running": False, "ExitCode": 0, "OOMKilled": False}, "Mounts": []}]
        self.docker.containers.return_value = rows
        self.docker.inspect.side_effect = lambda kind, op, name: [self.volumes[name]]

    def inspect(self):
        with patch("main_predecessor.approved_images", return_value=dict(self.images)):
            return verify_main_predecessor(self.docker, self.root, self.batch, self.tls_dir, self.tls)

    def test_complete_adoption_uses_final_a_and_last_b(self):
        result = self.inspect()
        self.assertEqual(result["owners"], {"redis": self.receipts[-1]["run_id"],
                                            "gateway": self.receipts[-2]["run_id"]})
        self.assertEqual(len(result["previous_epochs"]), 19)
        self.assertFalse(result["workload_authorized"])
        self.assertEqual(result["container_ids"]["gateway"], self.current["gateway"]["Id"])

    def test_gateway_restart_denied(self):
        self.current["gateway"]["State"]["StartedAt"] = "changed"
        with self.assertRaisesRegex(SafetyError, "main_predecessor_start_epoch"):
            self.inspect()

    def test_legacy_launch_path_denies_main(self):
        with self.assertRaisesRegex(SafetyError, "main_predecessor_requires_dedicated_review"):
            inspect_predecessor(self.docker, self.root, self.batch, self.tls_dir, self.tls, sealed=True)

    def test_wrong_final_arm_denied(self):
        with self.assertRaisesRegex(SafetyError, "main_final_arm"):
            final_owners(self.receipts[:-1])


if __name__ == "__main__":
    unittest.main()
