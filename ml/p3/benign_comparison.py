"""Fit and calibrate the two frozen P3 candidates on disjoint ASG dev partitions."""
import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
from hashlib import sha256
from importlib.metadata import version
import json
from math import floor, isfinite
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess
import sys

import joblib
from sklearn.ensemble import IsolationForest

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ml.behavioral.model_input import FEATURE_NAMES, SCHEMA_VERSION, project_features


RATE_FEATURES = ("requests_per_10s", "requests_per_60s")
ARRIVAL_FEATURES = (*RATE_FEATURES, "avg_interarrival_ms", "interarrival_std_ms")
PROFILES = {"rate": RATE_FEATURES, "isolation_forest": ARRIVAL_FEATURES}
FIT_PARAMETERS = {
    "n_estimators": 100,
    "max_samples": "auto",
    "max_features": 1.0,
    "contamination": "auto",
    "random_state": 20261218,
    "n_jobs": 1,
}
LIBRARIES = ("numpy", "scipy", "scikit-learn", "joblib", "threadpoolctl")
BUDGET = 0.10
CONFIDENCE = 0.95
EXPECTED = {"train": 18, "validation": 6, "locked_test": 29}
FORMAT_VERSION = "asg-p3-benign-comparison-v1"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def read_json(path):
    return json.loads(path.read_bytes())


def write_json(path, document):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(document, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")


def principal_sid():
    output = subprocess.run(
        [str(Path(os.environ["SystemRoot"]) / "System32" / "whoami.exe"), "/user", "/fo", "csv", "/nh"],
        capture_output=True, check=True, text=True,
    ).stdout.strip()
    _, sid = next(csv.reader([output]))
    return sid


def dependency_versions():
    return {"python": platform.python_version(), **{name: version(name) for name in LIBRARIES}}


def load_dev(archive, manifest, partition):
    expected_prefix = {"train": "train", "validation": "val"}[partition]
    selected = [row for row in manifest["blocks"] if row["partition"] == partition]
    require(len(selected) == EXPECTED[partition], "development partition count mismatch")
    accepted = []
    exclusions = []
    for row in selected:
        slot = row["slot"]
        run = row["run_id"]
        require(re.fullmatch(rf"{expected_prefix}-monotonic-[0-9]{{2}}", slot) is not None
                and re.fullmatch(r"formal-benign-v2-[0-9a-f]{24}", run) is not None
                and row["dataset_eligible"] is True
                and row["confirmed_training_label"] == 0
                and row["role"] in {"user", "doctor"}
                and row["family"] in {"normal", "legitimate_burst"}, "invalid admitted development block")
        payload = (archive / slot / "captures" / slot / run / "feature-review.json").read_bytes()
        require(digest(payload) == row["feature_content_sha256"], f"feature content changed: {slot}")
        feature = json.loads(payload)
        require(feature["feature_contract"] == SCHEMA_VERSION and feature["feature_parity_verified"] is True,
                f"feature projection unqualified: {slot}")
        try:
            vector = project_features(feature["features"])
        except ValueError:
            exclusions.append({"slot": slot, "reason": "invalid_behavioral_v1_vector"})
            continue
        profile = {name: vector[FEATURE_NAMES.index(name)] for name in ARRIVAL_FEATURES}
        if any(value is None for value in profile.values()):
            exclusions.append({"slot": slot, "reason": "missing_required_arrival_feature"})
            continue
        accepted.append({**{key: row[key] for key in ("slot", "role", "family", "feature_content_sha256")},
                         "arrival": list(profile.values())})
    require(len({row["slot"] for row in selected}) == len(selected), "duplicate development slot")
    require({(row["role"], row["family"]) for row in accepted} ==
            {(role, family) for role in ("user", "doctor") for family in ("normal", "legitimate_burst")},
            "common eligible cohort must cover all four registered strata")
    return accepted, exclusions


def profile_matrix(blocks):
    return [row["arrival"] for row in blocks]


def score_rate(blocks, scales):
    return [max(value / scale for value, scale in zip(row[:2], scales, strict=True))
            for row in profile_matrix(blocks)]


def score_forest(blocks, forest):
    return [-float(value) for value in forest.score_samples(profile_matrix(blocks))]


def score_stats(scores):
    require(scores and all(isfinite(score) for score in scores), "invalid score distribution")
    return {"minimum": min(scores), "median": statistics.median(scores), "maximum": max(scores),
            "distinct": len(set(scores))}


def summary(eligible, excluded):
    return {"registered_blocks": len(eligible) + len(excluded), "eligible_blocks": len(eligible),
            "abstentions": excluded,
            "strata": dict(Counter(f"{row['role']}:{row['family']}" for row in eligible))}


def fit(blocks, excluded, output, context):
    vectors = profile_matrix(blocks)
    scales = [max(1, max(row[column] for row in vectors)) for column in range(2)]
    require(len({tuple(row) for row in vectors}) >= 2, "arrival profile has no training variation")
    forest = IsolationForest(**FIT_PARAMETERS).fit(vectors)
    model_path = output / "isolation-forest.joblib"
    with model_path.open("xb") as stream:
        joblib.dump(forest, stream, compress=3)
    rate_path = output / "rate-baseline.json"
    write_json(rate_path, {"features": RATE_FEATURES, "scales": scales,
                           "formula": "max(count_10s / train_scale_10s, count_60s / train_scale_60s)"})
    receipt = {
        **context, "stage": "fit", "partition": "train", "cohort": summary(blocks, excluded),
        "feature_order": PROFILES, "fit_parameters": FIT_PARAMETERS,
        "train_score_distributions": {"rate": score_stats(score_rate(blocks, scales)),
                                      "isolation_forest": score_stats(score_forest(blocks, forest))},
        "training_slots": [row["slot"] for row in blocks],
        "artifacts_sha256": {path.name: digest(path.read_bytes()) for path in (model_path, rate_path)},
    }
    write_json(output / "fit-receipt.json", receipt)


def operating_point(blocks, scores, excluded):
    distribution = score_stats(scores)
    # Strict comparison handles tied scores at the threshold without arbitrary tie breaks.
    allowed = floor(BUDGET * len(scores))
    threshold = sorted(scores, reverse=True)[allowed]
    decisions = [{"slot": row["slot"], "role": row["role"], "family": row["family"],
                  "score": score, "false_alert": score > threshold}
                 for row, score in zip(blocks, scores, strict=True)]
    by_stratum = {}
    for stratum in sorted({f"{row['role']}:{row['family']}" for row in decisions}):
        selected = [row for row in decisions if f"{row['role']}:{row['family']}" == stratum]
        by_stratum[stratum] = {"scored": len(selected), "false_alerts": sum(row["false_alert"] for row in selected)}
    alerts = sum(row["false_alert"] for row in decisions)
    return {
        "threshold": threshold, "comparison": "score > threshold",
        "score_distribution": distribution, "false_alert_blocks": alerts, "scored_blocks": len(scores),
        "abstained_blocks": len(excluded), "empirical_false_alert_rate": alerts / len(scores),
        "one_sided_95_upper_if_zero_at_fixed_threshold": 1 - (1 - CONFIDENCE) ** (1 / len(scores))
        if alerts == 0 else None,
        "independent_validation_confidence_claim": False,
        "max_leave_one_validation_out_score_range": [sorted(scores)[-2], max(scores)],
        "strata": by_stratum, "decisions": decisions,
    }


def calibrate(blocks, excluded, output, context, fit_directory, plan):
    receipt_path = fit_directory / "fit-receipt.json"
    fit_receipt = read_json(receipt_path)
    require(fit_receipt["stage"] == "fit" and fit_receipt["partition"] == "train"
            and fit_receipt["principal_sid"] == plan["principals"]["fit"]
            and fit_receipt["plan_sha256"] == context["plan_sha256"]
            and fit_receipt["dependencies"] == context["dependencies"]
            and fit_receipt["feature_order"] == {key: list(value) for key, value in PROFILES.items()},
            "fit receipt identity, dependencies, or schema mismatch")
    artifacts = fit_receipt["artifacts_sha256"]
    require(set(artifacts) == {"isolation-forest.joblib", "rate-baseline.json"}, "unexpected fit artifacts")
    for name, expected in artifacts.items():
        require(digest((fit_directory / name).read_bytes()) == expected, "fitted artifact digest changed")
    rate = read_json(fit_directory / "rate-baseline.json")
    # This package is produced by the bound training account and sealed before validation.
    forest = joblib.load(fit_directory / "isolation-forest.joblib")
    models = {
        "rate": operating_point(blocks, score_rate(blocks, rate["scales"]), excluded),
        "isolation_forest": operating_point(blocks, score_forest(blocks, forest), excluded),
    }
    write_json(output / "calibration-receipt.json", {
        **context, "stage": "calibrate", "partition": "validation", "fit_receipt_sha256": digest(receipt_path.read_bytes()),
        "fitted_artifacts_sha256": artifacts, "cohort": summary(blocks, excluded),
        "prespecified_primary": "isolation_forest", "comparator": "rate", "per_model": models,
        "uncertainty_note": "Validation selects thresholds. Its observed rates and nominal zero-alert bounds do not certify generalization.",
    })


def main(fit_stage=fit, calibration_stage=calibrate, runner_path=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("fit", "calibrate"))
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--fit-directory", type=Path)
    args = parser.parse_args()
    require((args.fit_directory is not None) == (args.stage == "calibrate"), "fit directory required only for calibration")
    plan_bytes = args.plan.read_bytes()
    plan = json.loads(plan_bytes)
    sid = principal_sid()
    require(plan["schema_version"] == FORMAT_VERSION
            and sid == plan["principals"][args.stage]
            and plan["principals"]["fit"] != plan["principals"]["calibrate"],
            "wrong Windows identity for requested stage")
    require(digest(Path(runner_path or __file__).read_bytes()) == plan["runner_sha256"]
            and dependency_versions() == plan["dependencies"], "runner or dependency version drift")
    payload = (args.archive / "fdc05-benign-admission-manifest-v2.json").read_bytes()
    require(digest(payload) == plan["manifest_sha256"], "frozen dataset digest changed")
    manifest = json.loads(payload)
    require(manifest["dataset_eligible"] is True and manifest["partition_membership_frozen"] is True
            and manifest["test_scoring_performed"] is False and manifest["block_counts"] == EXPECTED,
            "frozen dataset status incompatible with P3")
    expiration = datetime.fromisoformat(manifest["retention_delete_by_utc"].replace("Z", "+00:00"))
    now = datetime.now(timezone.utc)
    require(now < expiration, "dataset retention deadline has elapsed")
    partition = "train" if args.stage == "fit" else "validation"
    blocks, excluded = load_dev(args.archive, manifest, partition)
    context = {"schema_version": FORMAT_VERSION, "principal_sid": sid, "recorded_at_utc": now.isoformat(),
               "plan_sha256": digest(plan_bytes), "manifest_sha256": plan["manifest_sha256"],
               "dependencies": plan["dependencies"], "feature_schema": SCHEMA_VERSION}
    if args.stage == "fit":
        fit_stage(blocks, excluded, args.output, context)
    else:
        calibration_stage(blocks, excluded, args.output, context, args.fit_directory, plan)


if __name__ == "__main__":
    main()
