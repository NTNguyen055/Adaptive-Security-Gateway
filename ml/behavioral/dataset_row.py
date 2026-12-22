"""Offline behavioral-v1 row review; never grant dataset admission.

The caller supplies a complete pre-cutoff prefix, recorded snapshot and evidence
claims. This module checks structural consistency and arithmetic, not source
rights, execution authenticity, independent coverage or the actual split lock.
No network, traffic generation, imputation, model fitting or enforcement.
"""

from dataclasses import dataclass
from math import isclose

from .feature_reference import Arrival, Completion, Coverage, features_at
from .feature_reference import FEATURE_NAMES as REFERENCE_NAMES
from .label_reference import LabelDecision, window_label
from .model_input import COUNT_FEATURES, FEATURE_NAMES, SCHEMA_VERSION, project_features
from .snapshot_dependencies import SnapshotDependencies, reconcile_dependencies


@dataclass(frozen=True)
class RowReview:
    """Immutable technical review; candidate labels are not training labels."""

    run_id: str
    purpose: str
    schema_version: str
    dependencies: SnapshotDependencies
    coverage_claims: Coverage
    predictor_values: tuple[int | float | None, ...]
    missing_features: tuple[str, ...]
    label_decision: LabelDecision
    quality_reasons: tuple[str, ...]
    feature_parity_verified: bool = True
    coverage_independently_certified: bool = False
    ground_truth_verified: bool = False
    confirmed_training_label: None = None
    dataset_eligible: bool = False


def _compare_features(recorded, recomputed):
    expected = project_features(recomputed)
    observed = project_features(recorded)
    for name, left, right in zip(FEATURE_NAMES, observed, expected):
        if left is None or right is None or name in COUNT_FEATURES:
            equal = left == right
        else:
            equal = isclose(left, right, rel_tol=1e-12, abs_tol=1e-9)
        if not equal:
            raise ValueError("feature_parity_mismatch: " + name)
    return expected


def review_row(rows, *, run_id, purpose, generation, workers, group, cutoff_ms,
               snapshot_event_ids, coverage, recorded_features, label_evidence=()):
    """Recompute a recorded snapshot and check the label support separately.

    Coverage and LabelEvidence are caller claims, not independent attestations.
    Purpose is review metadata only. Even a fully matching candidate remains
    ineligible until independent evidence and dataset-level admission are verified.
    Pass the entire ordered pre-cutoff prefix, not only feature event IDs.
    """
    if type(purpose) is not str or purpose not in ("development_only", "research_candidate"):
        raise ValueError("invalid_review_purpose")
    if type(coverage) is not Coverage:
        raise ValueError("invalid_coverage_claims")
    if REFERENCE_NAMES != FEATURE_NAMES:
        raise ValueError("feature_contract_drift")

    dependencies = reconcile_dependencies(
        rows, generation=generation, workers=workers, group=group,
        cutoff_ms=cutoff_ms, snapshot_event_ids=snapshot_event_ids,
    )
    selected = set(dependencies.feature_event_ids)
    arrivals, completions = [], []
    # Validate scalar semantics for the entire prefix, including other groups.
    for row in rows:
        if row["kind"] == "arrival":
            event = Arrival(row["at_ms"], row.get("uri_token"), row.get("ua_token"))
            if row["event_id"] in selected:
                arrivals.append(event)
        else:
            event = Completion(row["at_ms"], row.get("status"), row.get("request_bytes"),
                               row["login_outcome"])
            if row["event_id"] in selected:
                completions.append(event)
    if len(completions) != dependencies.completion_count:
        raise ValueError("completion_dependency_count")

    recomputed = features_at(cutoff_ms, arrivals, completions, coverage)
    values = _compare_features(recorded_features, recomputed)
    missing = tuple(name for name, value in zip(FEATURE_NAMES, values) if value is None)
    decision = window_label(run_id, group, cutoff_ms, label_evidence,
                            dependencies.completion_origins_ms, len(completions))
    reasons = []
    if not all((coverage.arrivals_10s, coverage.arrivals_60s, coverage.completions_60s)):
        reasons.append("incomplete_coverage_claims")
    if not dependencies.feature_event_ids:
        reasons.append("empty_feature_support")
    if purpose == "development_only":
        reasons.append("development_only")
    if decision.confirmed_label is None:
        reasons.append("no_label_candidate")
    return RowReview(run_id, purpose, SCHEMA_VERSION, dependencies, coverage, values,
                     missing, decision, tuple(reasons))
