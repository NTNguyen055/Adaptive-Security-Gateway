"""Offline label-join reference for validated, independently attributable research runs.

This module does not generate traffic, authenticate evidence, certify capture quality,
or grant dataset eligibility. Its caller must verify the execution evidence digest,
source rights, authorization, group mapping and complete event dependencies first.
Labels and provenance must never enter the feature matrix or Gateway policy.
"""

from dataclasses import dataclass
import re


MAX_MS = 9007199254740991
MAX_EVIDENCE = 4096
MAX_COMPLETIONS = 512
LABELS = {"normal": 0, "legitimate_burst": 0, "controlled_abuse": 1, "login_abuse": 1}
IDENTIFIER = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
TOKEN = re.compile(r"[0-9a-f]{32}")
DIGEST = re.compile(r"[0-9a-f]{64}")


def _matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _time(value, minimum=0):
    return type(value) is int and minimum <= value <= MAX_MS


@dataclass(frozen=True)
class LabelEvidence:
    """Verified-coordinator claim; the flags do not constitute proof by themselves."""

    run_id: str
    group: str
    source_lineage_id: str
    scenario_family: str
    start_ms: int
    end_ms: int
    execution_sha256: str
    execution_confirmed: bool
    group_mapping_verified: bool
    login_provenance_verified: bool = False

    def __post_init__(self):
        if not _matches(IDENTIFIER, self.run_id) or not _matches(IDENTIFIER, self.source_lineage_id):
            raise ValueError("Invalid run or lineage ID")
        if not _matches(TOKEN, self.group) or not _matches(DIGEST, self.execution_sha256):
            raise ValueError("Invalid group or evidence digest")
        if type(self.scenario_family) is not str or self.scenario_family not in (*LABELS, "ambiguous"):
            raise ValueError("Invalid scenario family")
        if not _time(self.start_ms) or not _time(self.end_ms) or self.start_ms >= self.end_ms:
            raise ValueError("Invalid evidence interval")
        if any(type(flag) is not bool for flag in (
            self.execution_confirmed, self.group_mapping_verified, self.login_provenance_verified
        )):
            raise ValueError("Invalid evidence verification flag")


@dataclass(frozen=True)
class LabelDecision:
    confirmed_label: int | None
    reason: str
    source_lineage_id: str | None = None
    execution_sha256: str | None = None


def window_label(run_id, group, cutoff_ms, evidence, completion_origins_ms, completion_count):
    """Conservative join for the behavioral-v1 10s/60s windows and cutoff.

    `completion_origins_ms` must contain the verified original arrival timestamp
    for every completion in the 60s feature support, even if it precedes that
    window. `completion_count` is the count from the separately validated snapshot.
    Callers must not omit unmatched dependencies or conflicting evidence records.
    All times are epoch milliseconds. Evidence intervals are half-open.
    This function assigns a class only, not quality or split eligibility.
    """
    if not _matches(IDENTIFIER, run_id) or not _matches(TOKEN, group) or not _time(cutoff_ms, 60000):
        raise ValueError("Invalid snapshot identity or cutoff")
    if not isinstance(evidence, (list, tuple)) or len(evidence) > MAX_EVIDENCE:
        raise ValueError("Invalid evidence inventory")
    if any(not isinstance(item, LabelEvidence) for item in evidence):
        raise ValueError("Invalid evidence record")
    if type(completion_count) is not int or not 0 <= completion_count <= MAX_COMPLETIONS:
        raise ValueError("Invalid completion count")
    if not isinstance(completion_origins_ms, (list, tuple)):
        raise ValueError("Invalid completion dependencies")
    if len(completion_origins_ms) != completion_count:
        return LabelDecision(None, "incomplete_completion_provenance")
    if any(not _time(value) or value >= cutoff_ms for value in completion_origins_ms):
        raise ValueError("Invalid completion origin time")

    # The previous 60s window starts no later than the previous 10s window.
    # Require a single stable scenario over both supports and through cutoff,
    # plus any earlier original arrival for a contributing completion.
    support_start = cutoff_ms // 60000 * 60000 - 60000
    support_start = min((support_start, *completion_origins_ms))
    candidates = [item for item in evidence if item.run_id == run_id and item.group == group
                  and item.start_ms <= cutoff_ms and item.end_ms > support_start]
    if not candidates:
        return LabelDecision(None, "missing_evidence")
    if len(candidates) != 1:
        return LabelDecision(None, "overlapping_or_mixed_evidence")
    item = candidates[0]
    if item.start_ms > support_start or item.end_ms <= cutoff_ms:
        return LabelDecision(None, "unstable_scenario_interval")
    if not item.execution_confirmed or not item.group_mapping_verified:
        return LabelDecision(None, "unconfirmed_execution_or_mapping")
    if item.scenario_family == "ambiguous":
        return LabelDecision(None, "ambiguous_scenario")
    if item.scenario_family == "login_abuse" and not item.login_provenance_verified:
        return LabelDecision(None, "unqualified_login_provenance")
    return LabelDecision(LABELS[item.scenario_family], "confirmed_interval", item.source_lineage_id,
                         item.execution_sha256)
