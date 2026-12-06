"""Offline WAF v2 qualification and migration tests; no Docker/HTTP calls."""

from dataclasses import replace
import hashlib
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from evidence_manifest import inventory
from fresh_state_acceptance import validate_service
from gateway_candidate import (
    BUILD_FILES, BUILD_FOLDER, PROVENANCE_MARKERS, SOURCE_REVISION, candidate_receipt,
    validate_candidate_receipt, verify_build_evidence, verify_candidate,
)
from pilot_runner import Pilot, image_transition_preflight, main
from safety_guards import (
    ACTIVE_GATEWAY, E1Plan, GATEWAY_V1, GATEWAY_V2, GATEWAY_V2_ID, GATEWAY_V2_REF,
    IMAGE_IDS, IMAGE_REFS, SafetyError, gateway_identity, validate_runtime,
)
from test_fresh_state_acceptance import RUN, service_row
import test_safety_guards as old_guards


class CandidateEvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.folder = self.root / BUILD_FOLDER
        self.folder.mkdir()
        (self.folder / "build").mkdir()
        detector = b"synthetic fixture; not production detector\n"
        self.digest = hashlib.sha256(detector).hexdigest()
        mock = patch("gateway_candidate.DETECTOR_SHA", self.digest)
        mock.start()
        self.addCleanup(mock.stop)
        for name in BUILD_FILES:
            (self.folder / name).write_bytes(b"fixture\n")
        (self.folder / "build/waf_sqli_xss.lua").write_bytes(detector)
        (self.folder / "source-commit.txt").write_text(SOURCE_REVISION + "\n", encoding="utf-8")
        (self.folder / "base-image-id.txt").write_text(IMAGE_IDS["gateway"] + "\n", encoding="utf-8")
        (self.folder / "image-id.txt").write_text(GATEWAY_V2_ID + "\n", encoding="utf-8")
        self.log = self.folder / "provenance-recheck.log"
        self.log.write_text("\n".join((*PROVENANCE_MARKERS,
                                      *(f"PASS /fixture/{i}" for i in range(47)))) + "\n",
                            encoding="utf-8")
        self.seal()
        self.parent = {"Id": IMAGE_IDS["gateway"], "RootFS": {"Layers": ["layer-a"]}}
        self.candidate = {"Id": GATEWAY_V2_ID, "RootFS": {"Layers": ["layer-a", "layer-b"]},
                          "Config": {"Labels": {"org.opencontainers.image.revision": SOURCE_REVISION,
                              "org.opencontainers.image.version": "benchmark-waf-v2",
                              "asg.benchmark.parent-image": IMAGE_IDS["gateway"]}}}
        self.docker = Mock()
        self.docker.inspect.side_effect = lambda *args: [
            self.parent if args[-1] == IMAGE_REFS["gateway"] else self.candidate]

    def seal(self, binary=True):
        hashes = inventory(self.folder)
        separator = " *" if binary else "  "
        content = "".join(f"{digest}{separator}{name}\n" for name, digest in hashes.items())
        (self.folder / "SHA256SUMS").write_bytes(content.encode("ascii"))

    def test_gnu_binary_and_text_manifests(self):
        for mode in (True, False):
            with self.subTest(binary=mode):
                self.seal(mode)
                receipt = verify_candidate(self.docker, self.root)
                validate_candidate_receipt(receipt)
                self.assertEqual(receipt["image_id"], GATEWAY_V2_ID)
                self.assertEqual(receipt["runtime_source_parity"], 47)
                self.assertEqual(receipt["evidence_manifest_sha256"], hashlib.sha256(
                    (self.folder / "SHA256SUMS").read_bytes()).hexdigest())
        self.docker.call.assert_not_called()

    def test_changed_evidence_denied_before_image_inspection(self):
        (self.folder / "build.log").write_text("changed", encoding="utf-8")
        with self.assertRaisesRegex(SafetyError, "candidate_evidence_checksum"):
            verify_candidate(self.docker, self.root)
        self.docker.inspect.assert_not_called()

    def test_duplicate_manifest_entry_denied(self):
        manifest = self.folder / "SHA256SUMS"
        content = manifest.read_bytes()
        manifest.write_bytes(content + content.splitlines()[0] + b"\n")
        with self.assertRaisesRegex(SafetyError, "candidate_manifest_inventory"):
            verify_build_evidence(self.root)

    def test_extra_file_denied(self):
        (self.folder / "extra.log").touch()
        with self.assertRaisesRegex(SafetyError, "candidate_evidence_checksum"):
            verify_build_evidence(self.root)

    def test_wrong_detector_denied_even_with_new_checksum(self):
        (self.folder / "build/waf_sqli_xss.lua").write_bytes(b"changed")
        self.seal()
        with self.assertRaisesRegex(SafetyError, "candidate_evidence_identity"):
            verify_build_evidence(self.root)

    def test_incomplete_provenance_denied_even_with_new_checksum(self):
        self.log.write_text("\n".join(PROVENANCE_MARKERS) + "\n", encoding="utf-8")
        self.seal()
        with self.assertRaisesRegex(SafetyError, "candidate_provenance_accounting"):
            verify_build_evidence(self.root)

    def test_candidate_retag_denied(self):
        self.candidate["Id"] = IMAGE_IDS["gateway"]
        with self.assertRaisesRegex(SafetyError, "gateway_image_changed"):
            verify_candidate(self.docker, self.root)

    def test_development_retag_denied(self):
        self.parent["Id"] = GATEWAY_V2_ID
        with self.assertRaisesRegex(SafetyError, "gateway_image_changed"):
            verify_candidate(self.docker, self.root)

    def test_revision_label_drift_denied(self):
        self.candidate["Config"]["Labels"]["org.opencontainers.image.revision"] = "wrong"
        with self.assertRaisesRegex(SafetyError, "candidate_image_labels"):
            verify_candidate(self.docker, self.root)

    def test_extra_filesystem_layer_denied(self):
        self.candidate["RootFS"]["Layers"].append("extra")
        with self.assertRaisesRegex(SafetyError, "candidate_image_lineage"):
            verify_candidate(self.docker, self.root)

    def test_invalid_receipt_denied(self):
        receipt = candidate_receipt("a" * 64)
        for key, value in (("image_id", IMAGE_IDS["gateway"]), ("variant", GATEWAY_V1),
                           ("source_revision", "wrong"), ("runtime_source_parity", 46),
                           ("evidence_manifest_sha256", "bad")):
            with self.subTest(key=key), self.assertRaises(SafetyError):
                validate_candidate_receipt({**receipt, key: value})


class ImagePolicyTests(unittest.TestCase):
    def test_roles_are_distinct(self):
        self.assertEqual(ACTIVE_GATEWAY, GATEWAY_V2)
        self.assertEqual(gateway_identity(GATEWAY_V1), (IMAGE_REFS["gateway"], IMAGE_IDS["gateway"]))
        self.assertEqual(gateway_identity(GATEWAY_V2), (GATEWAY_V2_REF, GATEWAY_V2_ID))
        with self.assertRaisesRegex(SafetyError, "gateway_variant_not_approved"):
            gateway_identity("arbitrary")

    def test_v2_runtime_exact_pair_and_historical_v1_denied(self):
        services, flags = old_guards.RuntimeTests().evidence("B")
        active = tuple(replace(s, image_ref=GATEWAY_V2_REF, image_id=GATEWAY_V2_ID)
                       if s.service == "gateway" else s for s in services)
        images = dict(flags["expected_images"], gateway=GATEWAY_V2_ID)
        validate_runtime("B", old_guards.RUN, active,
                         **dict(flags, expected_images=images, gateway_variant=GATEWAY_V2))
        with self.assertRaisesRegex(SafetyError, "image_identity_mismatch"):
            validate_runtime("B", old_guards.RUN, services, **dict(flags, gateway_variant=GATEWAY_V2))
        # Even a caller-supplied expected image cannot authorize a third identity.
        arbitrary = "sha256:" + "f" * 64
        changed = tuple(replace(s, image_id=arbitrary) if s.service == "gateway" else s for s in active)
        with self.assertRaisesRegex(SafetyError, "image_identity_mismatch"):
            validate_runtime("B", old_guards.RUN, changed, **dict(flags,
                             expected_images=dict(images, gateway=arbitrary), gateway_variant=GATEWAY_V2))

    def test_created_candidate_must_match_active_pair(self):
        row, images, config = service_row("gateway", "B", False)
        with self.assertRaisesRegex(SafetyError, "fresh_gateway_image_policy"):
            validate_service(row, "gateway", "B", RUN, images, config, running=False,
                             gateway_variant=GATEWAY_V2)
        images["gateway"] = GATEWAY_V2_ID
        row["Image"] = GATEWAY_V2_ID
        row["Config"]["Image"] = GATEWAY_V2_REF
        validate_service(row, "gateway", "B", RUN, images, config, running=False,
                         gateway_variant=GATEWAY_V2)
        row["Config"]["Image"] = IMAGE_REFS["gateway"]
        with self.assertRaisesRegex(SafetyError, "fresh_service_identity"):
            validate_service(row, "gateway", "B", RUN, images, config, running=False,
                             gateway_variant=GATEWAY_V2)

    def test_historical_replacement_is_not_active_runtime(self):
        row, images, _ = service_row("gateway", "B", False)
        row["State"]["Status"] = "exited"
        pilot = Pilot.__new__(Pilot)
        pilot.images = dict(images, gateway=GATEWAY_V2_ID)
        pilot.predecessor_ids = {}
        pilot.gateway_lab_tls = False
        pilot.previous_gateway_variant = GATEWAY_V1
        pilot.validate_replacement(row, "gateway", RUN)
        self.assertEqual(pilot.images["gateway"], GATEWAY_V2_ID)
        pilot.previous_gateway_variant = GATEWAY_V2
        with self.assertRaisesRegex(SafetyError, "replacement_identity_mismatch"):
            pilot.validate_replacement(row, "gateway", RUN)
        row["Image"] = GATEWAY_V2_ID
        row["Config"]["Image"] = GATEWAY_V2_REF
        pilot.validate_replacement(row, "gateway", RUN)

    def test_override_selects_v2_only_for_b(self):
        pilot = Pilot.__new__(Pilot)
        with patch("pilot_runner.verify_lab"):
            a = pilot.run_override(E1Plan("A", "L2"), RUN)
            b = pilot.run_override(E1Plan("B", "L2"), RUN)
        self.assertEqual(set(a["services"]), {"app"})
        self.assertEqual(a["services"]["app"], b["services"]["app"])
        self.assertEqual(b["services"]["gateway"]["image"], GATEWAY_V2_REF)
        self.assertTrue(b["services"]["gateway"]["volumes"][0]["read_only"])

    def test_transition_preflight_read_only(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            docker = Mock()
            with patch("pilot_runner.verify_inputs"), patch("pilot_runner.reference_receipt"), \
                    patch("pilot_runner.verify_candidate", return_value=candidate_receipt("a" * 64)), \
                    patch("pilot_runner.verify_lab", return_value={"server_sha256": "a" * 64}), \
                    patch("pilot_runner.inspect_predecessor",
                        return_value={"development_ids": {"app": "id"}}), \
                    patch("pilot_runner.development_rows", return_value={"app": {"Id": "id"}}), \
                    patch("pilot_runner.task_action", return_value={"state": "Ready"}) as task, \
                    patch("pilot_runner.port_open", return_value=False), patch("pilot_runner.generator_idle"):
                result = image_transition_preflight(docker, root, RUN)
                self.assertFalse(result["workload_authorized"])
                self.assertTrue(result["development_preserved"])
                task.assert_called_once_with("inspect")
            docker.call.assert_not_called()
            self.assertEqual(list(root.iterdir()), [])

    def test_missing_predecessor_denied(self):
        with self.assertRaisesRegex(SafetyError, "explicit_predecessor_required"):
            image_transition_preflight(Mock(), Path("unused"), None)

    def test_workload_approval_blocked_until_integration(self):
        with patch.object(sys, "argv", ["pilot_runner.py", "--approve-pilot"]), \
                patch("pilot_runner.WAF_V2_INTEGRATION_ACCEPTED", False), \
                patch("pilot_runner.validate_evidence_root"), patch("pilot_runner.Docker"), \
                patch("pilot_runner.preflight") as preflight, patch("builtins.print"):
            self.assertEqual(main(), 1)
            preflight.assert_not_called()

    def test_reviewed_activation_still_denies_failed_preflight(self):
        args = ["pilot_runner.py", "--approve-pilot", "--predecessor-batch", RUN]
        with patch.object(sys, "argv", args), \
                patch("pilot_runner.WAF_V2_INTEGRATION_ACCEPTED", True), \
                patch("pilot_runner.validate_evidence_root"), patch("pilot_runner.Docker"), \
                patch("pilot_runner.preflight", side_effect=SafetyError("preflight_denied")) as preflight, \
                patch("pilot_runner.native_capture") as capture, \
                patch("pilot_runner.RunMarker") as marker, patch("builtins.print"):
            self.assertEqual(main(), 1)
            preflight.assert_called_once()
            capture.assert_not_called()
            marker.assert_not_called()


if __name__ == "__main__":
    unittest.main()
