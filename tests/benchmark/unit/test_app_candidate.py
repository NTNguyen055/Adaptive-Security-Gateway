"""Offline App v3 candidate and migration contracts; no Docker or HTTP actions."""

from dataclasses import replace
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import app_candidate as candidate
from fresh_state_acceptance import validate_service
from pilot_runner import Pilot, app_image_transition_preflight
from runtime_inspector import approved_images
from safety_guards import (
    APP_LOCAL, APP_V3, APP_V3_COMMAND, APP_V3_ID, APP_V3_REF, GATEWAY_V2, GATEWAY_V2_ID,
    GATEWAY_V2_REF, IMAGE_IDS, IMAGE_REFS, E1Plan, SafetyError, app_identity, validate_runtime,
)
from test_fresh_state_acceptance import RUN, service_row
import test_safety_guards as guard_tests
from waf_live_enforcement import LiveIntegration


class AppEvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.folder = self.root / candidate.BUILD_FOLDER
        self.folder.mkdir()
        self.http_source = b"synthetic http harness\n"
        self.browser_source = b"synthetic browser harness\n"
        for name, raw in (("HTTP_SHA", self.http_source), ("BROWSER_SHA", self.browser_source)):
            mock = patch.object(candidate, name, hashlib.sha256(raw).hexdigest())
            mock.start()
            self.addCleanup(mock.stop)
        self.write(candidate.HTTP_HARNESS, self.http_source)
        self.write(candidate.BROWSER_HARNESS, self.browser_source)
        self.write("source-commit.txt", (candidate.SOURCE_REVISION + "\n").encode())
        self.write("candidate-image-id.txt", (APP_V3_ID + "\n").encode())
        hashes = {f"docappsystem/static/f{i}.css": "a" * 64 for i in range(187)}
        hashes.update({f"docappsystem/templates/f{i}.html": "b" * 64 for i in range(35)})
        self.parity = {"source_commit": candidate.SOURCE_REVISION, "candidate_image_id": APP_V3_ID,
                       "algorithm": "SHA-256", "status": "PASS", "expected_files": 222,
                       "actual_files": 222, "matched_files": 222, "missing_files": [],
                       "unexpected_files": [], "hash_mismatches": [], "source_hashes": hashes,
                       "image_hashes": dict(hashes)}
        self.write_json(candidate.PARITY, self.parity)
        results = []
        for group, count in candidate.GROUPS.items():
            status = 404 if group in ("negative_control", "removed_original", "historical_manifest") else 200
            for i in range(count):
                results.append({"group": group, "path": f"/static/{group}/{i}", "pass": True,
                                "expected_status": status, "expected_sha256": "b" * 64,
                                "expected_content_types": ["text/css"],
                                "actual": {"status": status, "sha256": "b" * 64,
                                           "content_encoding": "identity", "content_type": "text/css"}})
        self.http = {"source_commit": candidate.SOURCE_REVISION, "image_id": APP_V3_ID,
                     "predecessor_image_id": candidate.V2_ID, "project": candidate.PROJECT_NAME,
                     "base_url": "http://127.0.0.1:28001", "container_id": "a" * 64,
                     "parity_evidence_sha256": self.digest(candidate.PARITY),
                     "summary": {k: {"passed": n, "total": n} for k, n in candidate.GROUPS.items()},
                     "historical_manifest": {str(i): f"historical_manifest/{i}" for i in range(5)},
                     "results": results}
        self.write_json(candidate.HTTP, self.http)
        self.browser = {"source_commit": candidate.SOURCE_REVISION, "project": candidate.PROJECT_NAME,
                        "origin": candidate.ORIGIN, "channel": "msedge",
                        "http_evidence_sha256": self.digest(candidate.HTTP),
                        "identity": {"app": {"container": "a" * 64, "image": APP_V3_ID},
                                     "gateway": {"container": "c" * 64, "image": GATEWAY_V2_ID},
                                     "tls_sha256": "d" * 64}, "roles": []}
        for role in ("admin", "doctor"):
            media = ([{"url": candidate.MEDIA, "status": 404, "type": "image"}]
                     if role == "doctor" else [])
            self.browser["roles"].append({"role": role, "automated_status": "PASS_WITH_LIMITATIONS",
                "checks": dict.fromkeys(candidate.BROWSER_CHECKS, True), "page_errors": [],
                "unexpected_http_errors": [], "unexpected_console_errors": [], "known_media_404": media,
                "known_limitations": [candidate.EXTERNAL_LIMIT] + ([candidate.MEDIA_LIMIT] if media else []),
                "external_blocked": ["https://fonts.googleapis.com/css2"]})
        self.write_json(candidate.BROWSER, self.browser)
        for name in candidate.SCREENSHOTS:
            self.write(name, b"\x89PNG\r\n\x1a\nfixture")
        self.parent = {"Id": IMAGE_IDS["app"], "RootFS": {"Layers": ["base"]}}
        self.image = {"Id": APP_V3_ID, "RootFS": {"Layers": ["base", "frontend"]},
                      "Config": {"User": "appuser", "Labels": {
                          "org.opencontainers.image.revision": candidate.SOURCE_REVISION}}}
        self.docker = Mock()
        self.docker.inspect.side_effect = lambda *args: [
            self.parent if args[-1] == IMAGE_REFS["app"] else self.image]

    def write(self, name, raw):
        path = self.folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)

    def write_json(self, name, value):
        self.write(name, json.dumps(value).encode())

    def digest(self, name):
        return hashlib.sha256((self.folder / name).read_bytes()).hexdigest()

    def test_candidate_receipt_and_lineage(self):
        receipt = candidate.verify_app_candidate(self.docker, self.root)
        candidate.validate_app_receipt(receipt)
        self.assertEqual(receipt["http_checks"], 357)
        self.assertEqual(receipt["browser_checks"], 34)
        self.docker.call.assert_not_called()
        for key, value in (("variant", APP_LOCAL), ("image_id", IMAGE_IDS["app"]),
                           ("http_checks", 356)):
            with self.subTest(key=key), self.assertRaises(SafetyError):
                candidate.validate_app_receipt({**receipt, key: value})

    def test_changed_image_or_parent_denied(self):
        self.image["Id"] = IMAGE_IDS["app"]
        with self.assertRaisesRegex(SafetyError, "app_image_changed"):
            candidate.verify_app_candidate(self.docker, self.root)
        self.image["Id"] = APP_V3_ID
        self.image["RootFS"]["Layers"] = ["different", "frontend"]
        with self.assertRaisesRegex(SafetyError, "app_candidate_lineage"):
            candidate.verify_app_candidate(self.docker, self.root)

    def test_parity_hash_mismatch_denied(self):
        self.parity["image_hashes"]["docappsystem/static/f0.css"] = "c" * 64
        self.write_json(candidate.PARITY, self.parity)
        with self.assertRaisesRegex(SafetyError, "app_parity_hashes"):
            candidate.verify_app_evidence(self.root)

    def test_http_wrong_status_denied(self):
        self.http["results"][0]["actual"]["status"] = 200
        self.write_json(candidate.HTTP, self.http)
        with self.assertRaisesRegex(SafetyError, "app_http_probe_failed"):
            candidate.verify_app_evidence(self.root)

    def test_http_browser_binding_denied(self):
        self.browser["http_evidence_sha256"] = "f" * 64
        self.write_json(candidate.BROWSER, self.browser)
        with self.assertRaisesRegex(SafetyError, "app_browser_identity"):
            candidate.verify_app_evidence(self.root)

    def test_browser_failed_check_denied(self):
        self.browser["roles"][1]["checks"]["javascript"] = False
        self.write_json(candidate.BROWSER, self.browser)
        with self.assertRaisesRegex(SafetyError, "app_browser_checks"):
            candidate.verify_app_evidence(self.root)

    def test_unexpected_limitation_denied(self):
        self.browser["roles"][0]["known_limitations"].append(candidate.MEDIA_LIMIT)
        self.write_json(candidate.BROWSER, self.browser)
        with self.assertRaisesRegex(SafetyError, "app_browser_limitations"):
            candidate.verify_app_evidence(self.root)

    def test_harness_mutation_denied(self):
        self.write(candidate.HTTP_HARNESS, b"changed")
        with self.assertRaisesRegex(SafetyError, "app_harness_digest"):
            candidate.verify_app_evidence(self.root)


class AppPolicyTests(unittest.TestCase):
    def test_exact_app_variant_both_arms(self):
        self.assertEqual(app_identity(APP_LOCAL), (IMAGE_REFS["app"], IMAGE_IDS["app"]))
        self.assertEqual(app_identity(APP_V3), (APP_V3_REF, APP_V3_ID))
        with self.assertRaisesRegex(SafetyError, "app_variant_not_approved"):
            app_identity("arbitrary")
        for arm in ("A", "B"):
            services, flags = guard_tests.RuntimeTests().evidence(arm)
            active = tuple(replace(s, image_id=APP_V3_ID, image_ref=APP_V3_REF)
                           if s.service == "app" else
                           replace(s, image_id=GATEWAY_V2_ID, image_ref=GATEWAY_V2_REF)
                           if s.service == "gateway" else s for s in services)
            images = {s.service: s.image_id for s in active}
            active_flags = dict(flags, expected_images=images, app_variant=APP_V3,
                                gateway_variant=GATEWAY_V2)
            validate_runtime(arm, guard_tests.RUN, active, **active_flags)
            with self.assertRaisesRegex(SafetyError, "image_identity_mismatch"):
                validate_runtime(arm, guard_tests.RUN, services, **active_flags)
            arbitrary = "sha256:" + "f" * 64
            wrong = tuple(replace(s, image_id=arbitrary) if s.service == "app" else s for s in active)
            with self.assertRaisesRegex(SafetyError, "image_identity_mismatch"):
                validate_runtime(arm, guard_tests.RUN, wrong, **dict(active_flags,
                                 expected_images=dict(images, app=arbitrary)))
            if arm == "B":
                with self.assertRaisesRegex(SafetyError, "app_gateway_pair_not_approved"):
                    validate_runtime(arm, guard_tests.RUN, active,
                                     **dict(active_flags, gateway_variant="v1"))

    def test_approved_images_keeps_legacy_and_rejects_retag(self):
        docker = Mock()
        rows = {IMAGE_REFS[name]: {"Id": "sha256:" + "a" * 64, "RepoDigests": [IMAGE_REFS[name]]}
                for name in ("db", "redis")}
        rows[IMAGE_REFS["app"]] = {"Id": IMAGE_IDS["app"]}
        rows[APP_V3_REF] = {"Id": APP_V3_ID}
        docker.inspect.side_effect = lambda *args: [rows[args[-1]]]
        self.assertEqual(approved_images(docker)["app"], IMAGE_IDS["app"])
        self.assertEqual(approved_images(docker, app_variant=APP_V3)["app"], APP_V3_ID)
        rows[APP_V3_REF]["Id"] = IMAGE_IDS["app"]
        with self.assertRaisesRegex(SafetyError, "candidate_image_changed"):
            approved_images(docker, app_variant=APP_V3)

    def test_current_container_and_command(self):
        row, images, config = service_row("app", "A", False)
        with self.assertRaisesRegex(SafetyError, "fresh_app_image_policy"):
            validate_service(row, "app", "A", RUN, images, config, running=False, app_variant=APP_V3)
        images["app"] = APP_V3_ID
        row["Image"] = APP_V3_ID
        row["Config"]["Image"] = APP_V3_REF
        config["command"] = row["Config"]["Cmd"] = list(APP_V3_COMMAND)
        validate_service(row, "app", "A", RUN, images, config, running=False, app_variant=APP_V3)
        config["command"] = ["sh", "-c", "python manage.py collectstatic"]
        with self.assertRaisesRegex(SafetyError, "fresh_app_command_contract"):
            validate_service(row, "app", "A", RUN, images, config, running=False, app_variant=APP_V3)

    def test_historical_replacement_does_not_change_active_images(self):
        row, images, _ = service_row("app", "A", False)
        row["State"]["Status"] = "exited"
        pilot = Pilot.__new__(Pilot)
        pilot.images = dict(images, app=APP_V3_ID)
        pilot.predecessor_ids = {}
        pilot.gateway_lab_tls = False
        pilot.previous_app_variant = APP_LOCAL
        pilot.validate_replacement(row, "app", RUN)
        self.assertEqual(pilot.images["app"], APP_V3_ID)
        pilot.previous_app_variant = APP_V3
        with self.assertRaisesRegex(SafetyError, "replacement_identity_mismatch"):
            pilot.validate_replacement(row, "app", RUN)
        row["Image"], row["Config"]["Image"] = APP_V3_ID, APP_V3_REF
        pilot.validate_replacement(row, "app", RUN)

    def test_pair_override_and_legacy_live_integration(self):
        pilot = Pilot.__new__(Pilot)
        with patch("pilot_runner.verify_lab"):
            a = pilot.run_override(E1Plan("A", "L2"), RUN)
            b = pilot.run_override(E1Plan("B", "L2"), RUN)
            legacy = LiveIntegration.__new__(LiveIntegration).run_override(E1Plan("B", "L2"), RUN)
        self.assertEqual(a["services"]["app"], {"image": APP_V3_REF, "command": list(APP_V3_COMMAND)})
        self.assertEqual(a["services"]["app"], b["services"]["app"])
        self.assertEqual(b["services"]["gateway"]["image"], GATEWAY_V2_REF)
        self.assertNotIn("app", legacy["services"])

    def test_transition_is_read_only(self):
        docker = Mock()
        root = Path("unused")
        receipt = {"image_id": APP_V3_ID, "image_ref": APP_V3_REF}
        with patch("pilot_runner.image_transition_preflight", return_value={"workload_authorized": False}), \
                patch("pilot_runner.verify_app_candidate", return_value=receipt):
            result = app_image_transition_preflight(docker, root, RUN)
        self.assertFalse(result["workload_authorized"])
        self.assertEqual(result["arms"]["A"], result["arms"]["B"])
        docker.call.assert_not_called()


if __name__ == "__main__":
    unittest.main()
