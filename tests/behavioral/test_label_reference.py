"""Metadata-only tests; no traffic generation, real identities or training data."""

from dataclasses import replace
import unittest

from ml.behavioral.label_reference import LabelEvidence, window_label


RUN = "research-run-01"
GROUP = "a" * 32
CUTOFF = 120518
BASE = LabelEvidence(RUN, GROUP, "lineage-01", "normal", 60000, 130000, "b" * 64, True, True)


def decision(evidence, origins=(), count=None, cutoff=CUTOFF, group=GROUP):
    return window_label(RUN, group, cutoff, evidence, origins, len(origins) if count is None else count)


class LabelReferenceTests(unittest.TestCase):
    def test_confirmed_normal_and_legitimate_burst(self):
        for family in ("normal", "legitimate_burst"):
            with self.subTest(family=family):
                result = decision([replace(BASE, scenario_family=family)])
                self.assertEqual(result.confirmed_label, 0)
                self.assertEqual(result.execution_sha256, BASE.execution_sha256)

    def test_confirmed_positive_metadata(self):
        result = decision([replace(BASE, scenario_family="controlled_abuse")])
        self.assertEqual(result.confirmed_label, 1)
        self.assertEqual(result.source_lineage_id, BASE.source_lineage_id)

    def test_no_execution_or_mapping(self):
        for evidence in (replace(BASE, execution_confirmed=False), replace(BASE, group_mapping_verified=False)):
            self.assertIsNone(decision([evidence]).confirmed_label)

    def test_half_open_boundaries(self):
        self.assertEqual(decision([BASE]).confirmed_label, 0)
        self.assertIsNone(decision([replace(BASE, start_ms=60001)]).confirmed_label)
        self.assertIsNone(decision([replace(BASE, end_ms=CUTOFF)]).confirmed_label)
        self.assertEqual(decision([replace(BASE, end_ms=CUTOFF + 1)]).confirmed_label, 0)

    def test_cutoff_not_on_sixty_second_boundary(self):
        self.assertEqual(decision([BASE], cutoff=135000).reason, "unstable_scenario_interval")
        self.assertEqual(decision([replace(BASE, end_ms=140000)], cutoff=135000).confirmed_label, 0)

    def test_mixed_and_duplicate_evidence(self):
        mixed = replace(BASE, scenario_family="controlled_abuse", start_ms=120000)
        for evidence in ([BASE, mixed], [BASE, BASE]):
            self.assertEqual(decision(evidence).reason, "overlapping_or_mixed_evidence")

    def test_missing_and_other_group_or_run(self):
        for evidence in ([], [replace(BASE, run_id="other-run")], [replace(BASE, group="c" * 32)]):
            self.assertEqual(decision(evidence).reason, "missing_evidence")

    def test_completion_dependency_before_window(self):
        self.assertIsNone(decision([BASE], origins=(59999,)).confirmed_label)
        earlier = replace(BASE, start_ms=59999)
        self.assertEqual(decision([earlier], origins=(59999,)).confirmed_label, 0)
        self.assertEqual(decision([BASE], count=1).reason, "incomplete_completion_provenance")

    def test_ambiguous_and_login_provenance(self):
        self.assertIsNone(decision([replace(BASE, scenario_family="ambiguous")]).confirmed_label)
        login = replace(BASE, scenario_family="login_abuse")
        self.assertIsNone(decision([login]).confirmed_label)
        self.assertEqual(decision([replace(login, login_provenance_verified=True)]).confirmed_label, 1)

    def test_invalid_input_types(self):
        for changes in ({"execution_confirmed": 1}, {"group": "raw-peer"}, {"end_ms": True},
                        {"scenario_family": []}, {"execution_sha256": "invalid"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(BASE, **changes)
        with self.assertRaises(ValueError):
            decision([BASE], origins=(CUTOFF,))
        with self.assertRaises(ValueError):
            decision([BASE], count=True)


if __name__ == "__main__":
    unittest.main()
