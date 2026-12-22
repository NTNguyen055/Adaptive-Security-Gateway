"""Evaluate the frozen ASG benign holdout once, as its archive custodian."""
import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from math import isfinite
import os
from pathlib import Path
import re
import sys
import tempfile

import joblib
from scipy.stats import beta


EXPECTED_FREEZE = "a0e2e68f0e63419624d998d41fc5ac48827eac916423eebf02969c8c39826d90"
PARTITIONS = {"train": 18, "validation": 6, "locked_test": 29}
MODELS = ("rate", "isolation_forest")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_bytes())


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def pairs_digest(pairs):
    return sha256(json.dumps(pairs, separators=(",", ":")).encode()).hexdigest()


def now():
    return datetime.now(timezone.utc)


def exclusive_write(path, document):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(document, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def preflight(run, archive, output):
    require(output == run / "holdout-evaluation-v1", "use the fixed evaluation directory")
    require(not (output / "consumed-claim.json").exists(), "holdout claim already consumed")
    model_path = run / "frozen-model-thresholds.json"
    require(digest(model_path) == EXPECTED_FREEZE, "unexpected frozen model configuration")
    frozen = read(model_path)
    require(frozen["status"] == "FROZEN_DEV_CANDIDATES_HOLDOUT_LOCKED"
            and frozen["test_scoring_performed"] is False and frozen["alert_if"] == "score > threshold"
            and frozen["primary"] == "isolation_forest" and frozen["comparator"] == "rate",
            "wrong frozen model scope")
    for relative, binding in (("development-plan.json", "plan_sha256"),
                              ("fit/fit-receipt.json", "fit_receipt_sha256"),
                              ("calibration/calibration-receipt.json", "calibration_receipt_sha256"),
                              ("dataset-acl-after.json", "dataset_acl_after_sha256")):
        require(digest(run / relative) == frozen[binding], f"freeze binding: {relative}")
    artifact_digests = frozen["model_artifacts_sha256"]
    require(set(artifact_digests) == {"isolation-forest.joblib", "rate-baseline.json"}, "frozen artifact list")
    for name, expected in artifact_digests.items():
        require(digest(run / "fit" / name) == expected, f"frozen model changed: {name}")

    plan = read(run / "development-plan.json")
    for name in ("ml/__init__.py", "ml/behavioral/__init__.py", "ml/behavioral/model_input.py",
                 "ml/p3/benign_comparison.py"):
        require(digest(run / "source" / name) == plan["source_sha256"][name], f"frozen source changed: {name}")
    sys.path.insert(0, str(run / "source"))
    from ml.p3 import benign_comparison as scoring

    require(scoring.dependency_versions() == plan["dependencies"]
            and frozen["feature_order"] == {key: list(value) for key, value in scoring.PROFILES.items()},
            "scoring dependency or feature order drift")
    custodian = read(archive / "fdc05-ntfs-custodian-probe-freeze-v2.json")["principal_sid"]
    require(scoring.principal_sid() == custodian and custodian not in plan["principals"].values(),
            "evaluation must run under the distinct authorized custodian")
    audit = read(output / "dataset-acl-before.json")
    require(audit["status"] == "PASS_SCOPED" and audit["manifest_sha256"] == frozen["dataset_manifest_sha256"]
            and audit["counts"]["locked_test"] == read(run / "dataset-acl-after.json")["counts"]["locked_test"]
            and audit["counts"]["locked_test"]["files"] == 899, "holdout custody preflight")

    manifest_path = archive / "fdc05-benign-admission-manifest-v2.json"
    require(digest(manifest_path) == frozen["dataset_manifest_sha256"], "frozen dataset manifest changed")
    manifest = read(manifest_path)
    require(manifest["block_counts"] == PARTITIONS and manifest["dataset_eligible"] is True
            and manifest["partition_membership_frozen"] is True and manifest["test_scoring_performed"] is False,
            "frozen dataset scope changed")
    prereg_path = archive / "fdc05-prospective-locked-test-extension-plan-v1.json"
    require(digest(prereg_path) == manifest["evidence_sha256"]["holdout_plan"], "preregistration digest changed")
    prereg = read(prereg_path)
    criterion = prereg["primary_acceptance"]
    selected = [row for row in manifest["blocks"] if row["partition"] == "locked_test"]
    planned = {item["slot"]: (item["role"], item["family"]) for item in prereg["slots"]}
    require(len(selected) == 29 and len(planned) == 29
            and {row["slot"]: (row["role"], row["family"]) for row in selected} == planned
            and dict(Counter(f"{row['role']}:{row['family']}" for row in selected)) == prereg["sample"]["strata"]
            and prereg["sample"]["fixed_denominator"] is True
            and criterion["target_units"] == 29 and criterion["max_allowed_observed_false_alerts"] == 0
            and criterion["confidence"] == 0.95 and criterion["max_rate"] == 0.10
            and criterion["requires_qualified_independent_units_and_complete_registered_scores"] is True,
            "locked cohort or acceptance rule changed")
    require(pairs_digest([[row["slot"], row["run_id"]] for row in selected])
            == manifest["locked_test_membership_sha256"] == frozen["locked_test_membership_sha256"]
            and pairs_digest([[row["slot"], row["feature_content_sha256"]] for row in selected])
            == manifest["locked_test_feature_content_sha256"] == frozen["locked_test_feature_content_sha256"],
            "locked membership or content list changed")
    for row in selected:
        require(re.fullmatch(r"test-(0[7-9]|[12][0-9]|3[0-5])", row["slot"]) is not None
                and re.fullmatch(r"formal-benign-v2-[0-9a-f]{24}", row["run_id"]) is not None
                and row["dataset_eligible"] is True and row["confirmed_training_label"] == 0,
                "invalid frozen block record")
    expiration = datetime.fromisoformat(manifest["retention_delete_by_utc"].replace("Z", "+00:00"))
    require(now() < expiration, "retention deadline elapsed")
    rate = read(run / "fit" / "rate-baseline.json")
    require(rate["features"] == list(scoring.RATE_FEATURES) and len(rate["scales"]) == 2
            and all(type(v) is int and v >= 1 for v in rate["scales"]), "invalid frozen count scales")
    forest = joblib.load(run / "fit" / "isolation-forest.joblib")
    require(forest.n_features_in_ == len(scoring.ARRIVAL_FEATURES), "invalid frozen forest feature count")
    require(all(isfinite(frozen["thresholds"][model]) for model in MODELS), "invalid frozen threshold")
    return frozen, criterion, selected, custodian, expiration, scoring, rate, forest


def load_once(archive, row, scoring, deadline):
    require(now() < deadline, "custodial scoring authorization expired")
    slot, run_id = row["slot"], row["run_id"]
    try:
        bundle, = (archive / slot).glob(f"captures*/test-*/{run_id}")
        payload = (bundle / "feature-review.json").read_bytes()
    except (OSError, ValueError):
        return None, "frozen_feature_unavailable"
    if sha256(payload).hexdigest() != row["feature_content_sha256"]:
        return None, "frozen_feature_digest_mismatch"
    try:
        feature = json.loads(payload)
        if feature["feature_contract"] != scoring.SCHEMA_VERSION or feature["feature_parity_verified"] is not True:
            return None, "feature_contract_unverified"
        vector = scoring.project_features(feature["features"])
        arrival = [vector[scoring.FEATURE_NAMES.index(name)] for name in scoring.ARRIVAL_FEATURES]
    except (KeyError, TypeError, ValueError):
        return None, "invalid_feature_vector"
    if any(value is None for value in arrival):
        return None, "missing_required_arrival_feature"
    return {"arrival": arrival}, None


def outcome(score, threshold, reason):
    if reason is not None or score is None or not isfinite(score):
        return {"score": None, "false_alert": None, "status": "ABSTAIN", "reason": reason or "invalid_score"}
    return {"score": score, "false_alert": score > threshold, "status": "SCORED"}


def model_summary(entries, model, threshold, criterion):
    decisions = [row["models"][model] for row in entries]
    alerts = sum(item["false_alert"] is True for item in decisions)
    scored = sum(item["status"] == "SCORED" for item in decisions)
    n = len(decisions)
    complete = scored == n
    confidence = criterion["confidence"]
    upper = (1.0 if alerts == n else float(beta.ppf(confidence, alerts + 1, n - alerts))) if complete else None
    passes = (complete and alerts <= criterion["max_allowed_observed_false_alerts"]
              and upper <= criterion["max_rate"])
    strata = {}
    for row in entries:
        group = strata.setdefault(f"{row['role']}:{row['family']}",
                                  {"registered": 0, "scored": 0, "abstentions": 0, "false_alerts": 0})
        decision = row["models"][model]
        group["registered"] += 1
        group["scored"] += decision["status"] == "SCORED"
        group["abstentions"] += decision["status"] == "ABSTAIN"
        group["false_alerts"] += decision["false_alert"] is True
    return {"threshold": threshold, "registered_blocks": n, "scored_blocks": scored,
            "false_alerts": alerts, "abstentions": n - scored,
            "empirical_false_alert_rate_among_scored": alerts / scored if scored else None,
            "exact_one_sided_95_upper_full_cohort": upper, "registered_10_percent_criterion_met": passes,
            "strata_descriptive": strata}


def evaluate(run, archive, output):
    frozen, criterion, selected, custodian, expiration, scoring, rate, forest = preflight(run, archive, output)
    started = now()
    deadline = min(expiration, started + timedelta(minutes=15))
    claim_path = output / "consumed-claim.json"
    claim = {"schema_version": "asg-p3-one-use-holdout-claim-v1",
             "evaluator_sid": custodian, "opened_at_utc": started.isoformat(),
             "expires_at_utc": deadline.isoformat(), "frozen_model_sha256": EXPECTED_FREEZE,
             "membership_sha256": frozen["locked_test_membership_sha256"],
             "content_sha256": frozen["locked_test_feature_content_sha256"],
             "evaluator_source_sha256": digest(Path(__file__)),
             "custody_preflight_sha256": digest(output / "dataset-acl-before.json"),
             "max_reads_per_block": 1, "max_scores_per_model_per_block": 1, "registered_blocks": 29}
    exclusive_write(claim_path, claim)
    entries = []
    thresholds = frozen["thresholds"]
    # The exclusive claim precedes the first feature read. Each decision is flushed before proceeding.
    with (output / "block-journal.jsonl").open("x", encoding="utf-8", newline="\n") as journal:
        for row in selected:
            block, reason = load_once(archive, row, scoring, deadline)
            model_decisions = {}
            for model in MODELS:
                value = None
                score_error = reason
                if block is not None:
                    require(now() < deadline, "custodial scoring authorization expired")
                    try:
                        value = (scoring.score_rate([block], rate["scales"])[0] if model == "rate"
                                 else scoring.score_forest([block], forest)[0])
                    except (ValueError, TypeError, ArithmeticError):
                        score_error = "invalid_model_score"
                model_decisions[model] = outcome(value, thresholds[model], score_error)
            entry = {key: row[key] for key in ("slot", "role", "family")}
            entry["models"] = model_decisions
            journal.write(json.dumps(entry, sort_keys=True, allow_nan=False) + "\n")
            journal.flush()
            os.fsync(journal.fileno())
            entries.append(entry)
    report = {"schema_version": "asg-p3-holdout-evaluation-v1", "status": "ONE_REGISTERED_PASS_COMPLETED",
              "completed_at_utc": now().isoformat(), "claim_sha256": digest(claim_path),
              "block_journal_sha256": digest(output / "block-journal.jsonl"),
              "frozen_model_sha256": EXPECTED_FREEZE, "evaluator_role": "archive_custodian",
              "primary": frozen["primary"], "comparator": frozen["comparator"],
              "registered_rule": criterion, "test_scoring_performed": True,
              "results": {model: model_summary(entries, model, thresholds[model], criterion) for model in MODELS},
              "paired_false_alert_counts": dict(Counter(
                  f"rate={row['models']['rate']['false_alert']},forest={row['models']['isolation_forest']['false_alert']}"
                  for row in entries))}
    with tempfile.TemporaryDirectory(prefix=".report-", dir=output) as temporary:
        path = Path(temporary) / "evaluation.json"
        exclusive_write(path, report)
        path.rename(output / path.name)
    print(json.dumps(report["results"], indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--check-only", action="store_true", help="Validate metadata, model, and custody without reading holdout features.")
    args = parser.parse_args()
    run, archive = args.run.resolve(strict=True), args.archive.resolve(strict=True)
    output = run / "holdout-evaluation-v1"
    if args.check_only:
        preflight(run, archive, output)
        print("Frozen evaluation preflight passed; holdout features untouched.")
    else:
        evaluate(run, archive, output)


if __name__ == "__main__":
    main()
