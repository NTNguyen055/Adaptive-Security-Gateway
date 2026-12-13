"""Structural split-plan regression; all blocks below are unit-test fixtures."""

from dataclasses import replace
import unittest

from ml.behavioral.split_contract import PlannedBlock, validate_plan


class SplitPlanTests(unittest.TestCase):
    def setUp(self):
        self.blocks = [
            PlannedBlock(f"run-{i}-{j}", f"source-{i}-{j}", f"group-{i}-{j}", i * 10 + j,
                         partition, family, 60000 + i * 300000 + j * 60000,
                         120000 + i * 300000 + j * 60000)
            for i, partition in enumerate(("train", "validation", "test"))
            for j, family in enumerate(("normal", "legitimate_burst", "controlled_abuse"))
        ]

    def test_valid_plan_is_not_admission(self):
        result = validate_plan(self.blocks)
        self.assertEqual(result["status"], "plan_structure_valid")
        for key in ("execution_verified", "dataset_eligible", "test_dataset_locked"):
            self.assertIs(result[key], False)
        self.assertEqual(sum(p["runs"] for p in result["partitions"].values()), 9)

    def test_digest_order_and_content(self):
        baseline = validate_plan(self.blocks)["plan_sha256"]
        self.assertEqual(baseline, validate_plan(list(reversed(self.blocks)))["plan_sha256"])
        changed = [replace(self.blocks[0], seed=100), *self.blocks[1:]]
        self.assertNotEqual(baseline, validate_plan(changed)["plan_sha256"])

    def test_duplicate_run(self):
        with self.assertRaisesRegex(ValueError, "duplicate_run"):
            validate_plan([*self.blocks, self.blocks[0]])

    def test_cross_partition_lineage_and_seed(self):
        for field in ("source_lineage_id", "group_lineage_id", "seed"):
            changed = replace(self.blocks[3], **{field: getattr(self.blocks[0], field)})
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "cross_partition_" + field):
                validate_plan([*self.blocks[:3], changed, *self.blocks[4:]])

    def test_missing_partition(self):
        with self.assertRaisesRegex(ValueError, "empty_partition"):
            validate_plan(self.blocks[:6])

    def test_missing_family(self):
        for index in (0, 1, 2):
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "missing_scenario_coverage"):
                validate_plan([block for i, block in enumerate(self.blocks) if i != index])

    def test_chronology(self):
        changed = replace(self.blocks[3], start_ms=100000, end_ms=170000)
        with self.assertRaisesRegex(ValueError, "nonchronological_partitions"):
            validate_plan([*self.blocks[:3], changed, *self.blocks[4:]])

    def test_invalid_scalar_and_ambiguous_family(self):
        for change in ({"seed": True}, {"scenario_family": "ambiguous"},
                       {"start_ms": -1}, {"partition": "development"}, {"run_id": "raw/path"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                replace(self.blocks[0], **change)

    def test_related_sources_allowed_within_one_partition(self):
        changed = replace(self.blocks[1], source_lineage_id=self.blocks[0].source_lineage_id)
        result = validate_plan([self.blocks[0], changed, *self.blocks[2:]])
        self.assertEqual(result["partitions"]["train"]["source_lineages"], 2)


if __name__ == "__main__":
    unittest.main()
