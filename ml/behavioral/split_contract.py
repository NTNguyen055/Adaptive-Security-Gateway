"""Validate preassigned research blocks before capture; never admit observations.

The caller owns source authorization, independent group/lineage verification,
actual execution evidence, and final event-dependency checks. A valid plan is
not proof of execution or a dataset lock.
"""

from dataclasses import dataclass
from hashlib import sha256
import json
import re


PARTITIONS = ("train", "validation", "test")
FAMILIES = {"normal": 0, "legitimate_burst": 0, "controlled_abuse": 1, "login_abuse": 1}
IDENTIFIER = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
MAX_MS = 9007199254740991
MAX_BLOCKS = 4096


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _identifier(value):
    return type(value) is str and IDENTIFIER.fullmatch(value) is not None


def _integer(value, low, high):
    return type(value) is int and low <= value <= high


@dataclass(frozen=True)
class PlannedBlock:
    """One planned run; IDs are opaque research metadata, not predictors."""

    run_id: str
    source_lineage_id: str
    group_lineage_id: str
    seed: int
    partition: str
    scenario_family: str
    start_ms: int
    end_ms: int

    def __post_init__(self):
        _require(all(_identifier(v) for v in (self.run_id, self.source_lineage_id,
                                              self.group_lineage_id)), "invalid_identifier")
        _require(_integer(self.seed, 0, 2**32 - 1), "invalid_seed")
        _require(type(self.partition) is str and self.partition in PARTITIONS, "invalid_partition")
        _require(type(self.scenario_family) is str and self.scenario_family in FAMILIES,
                 "invalid_family")
        _require(_integer(self.start_ms, 60000, MAX_MS)
                 and _integer(self.end_ms, self.start_ms + 1, MAX_MS), "invalid_interval")


def validate_plan(blocks):
    """Return deterministic plan identity and counts, without granting admission.

    This deliberately validates planned intervals, not actual event supports.
    Final admission must independently check actual lineage, dependencies,
    quality, labels, and locked dataset membership.
    """
    _require(type(blocks) in (list, tuple) and 0 < len(blocks) <= MAX_BLOCKS, "invalid_inventory")
    _require(all(type(block) is PlannedBlock for block in blocks), "invalid_block")
    owners = {key: {} for key in ("source_lineage_id", "group_lineage_id", "seed")}
    seen = set()
    grouped = {name: [] for name in PARTITIONS}
    for block in blocks:
        _require(block.run_id not in seen, "duplicate_run")
        seen.add(block.run_id)
        for key, mapping in owners.items():
            value = getattr(block, key)
            owner = mapping.setdefault(value, block.partition)
            _require(owner == block.partition, "cross_partition_" + key)
        grouped[block.partition].append(block)

    previous_end = None
    counts = {}
    for name in PARTITIONS:
        members = grouped[name]
        _require(bool(members), "empty_partition")
        families = {block.scenario_family for block in members}
        _require("normal" in families and "legitimate_burst" in families
                 and any(FAMILIES[family] == 1 for family in families), "missing_scenario_coverage")
        start = min(block.start_ms for block in members)
        end = max(block.end_ms for block in members)
        _require(previous_end is None or previous_end <= start, "nonchronological_partitions")
        previous_end = end
        counts[name] = {"runs": len(members),
                        "source_lineages": len({block.source_lineage_id for block in members}),
                        "families": sorted(families)}

    payload = {"schema": "asg-split-plan-v1", "blocks": [vars(block) for block in
               sorted(blocks, key=lambda block: block.run_id)]}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return {"status": "plan_structure_valid", "plan_sha256": sha256(raw).hexdigest(),
            "partitions": counts, "execution_verified": False, "dataset_eligible": False,
            "test_dataset_locked": False}
