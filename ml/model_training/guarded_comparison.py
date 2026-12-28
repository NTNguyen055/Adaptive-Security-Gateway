"""P3 v2. Gate the fitted arrival forest with train-supported benign timing ranges."""
from collections import defaultdict
from pathlib import Path
import sys

import joblib
from sklearn.ensemble import IsolationForest

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ml.model_training import benign_comparison as shared


PADDING_MS = 500.0
GUARD_VERSION = "asg-arrival-count-context-envelope-v1"


def count_context(arrival):
    return f"{arrival[0]}/{arrival[1]}"


def fit_envelope(blocks):
    groups = defaultdict(list)
    for row in blocks:
        arrival = row["arrival"]
        groups[count_context(arrival)].append(arrival[2:])
    return {
        "schema_version": GUARD_VERSION, "padding_ms": PADDING_MS,
        "contexts": {
            key: {
                "train_blocks": len(timing),
                "intervals_ms": [[max(0, min(column) - PADDING_MS), max(column) + PADDING_MS]
                                 for column in zip(*timing, strict=True)],
                "observed_extrema_ms": [[min(column), max(column)] for column in zip(*timing, strict=True)],
            }
            for key, timing in sorted(groups.items())
        },
    }


def supported_timing(arrival, envelope):
    context = envelope["contexts"].get(count_context(arrival))
    return context is not None and all(
        low <= value <= high for value, (low, high) in zip(arrival[2:], context["intervals_ms"], strict=True)
    )


def guarded_false_alert(score, threshold, supported):
    return score > threshold and not supported


def fit(blocks, excluded, output, context):
    vectors = shared.profile_matrix(blocks)
    shared.require(len({tuple(row) for row in vectors}) >= 2, "arrival profile has no training variation")
    scales = [max(1, max(row[column] for row in vectors)) for column in range(2)]
    forest = IsolationForest(**shared.FIT_PARAMETERS).fit(vectors)
    envelope = fit_envelope(blocks)
    model_path = output / "isolation-forest.joblib"
    with model_path.open("xb") as stream:
        joblib.dump(forest, stream, compress=3)
    rate_path = output / "rate-baseline.json"
    shared.write_json(rate_path, {"features": shared.RATE_FEATURES, "scales": scales,
                                  "formula": "max(count_10s / train_scale_10s, count_60s / train_scale_60s)"})
    envelope_path = output / "timing-envelope.json"
    shared.write_json(envelope_path, envelope)
    shared.write_json(output / "fit-receipt.json", {
        **context, "stage": "fit", "partition": "train", "cohort": shared.summary(blocks, excluded),
        "feature_order": shared.PROFILES, "fit_parameters": shared.FIT_PARAMETERS,
        "train_score_distributions": {"rate": shared.score_stats(shared.score_rate(blocks, scales)),
                                      "isolation_forest": shared.score_stats(shared.score_forest(blocks, forest))},
        "train_envelope": envelope, "training_slots": [row["slot"] for row in blocks],
        "artifacts_sha256": {path.name: shared.digest(path.read_bytes())
                             for path in (model_path, rate_path, envelope_path)},
    })


def calibrate(blocks, excluded, output, context, fit_directory, plan):
    receipt = fit_directory / "fit-receipt.json"
    fit_receipt = shared.read_json(receipt)
    shared.require(fit_receipt["stage"] == "fit" and fit_receipt["partition"] == "train"
                   and fit_receipt["principal_sid"] == plan["principals"]["fit"]
                   and fit_receipt["plan_sha256"] == context["plan_sha256"]
                   and fit_receipt["dependencies"] == context["dependencies"], "invalid fit receipt")
    artifacts = fit_receipt["artifacts_sha256"]
    shared.require(set(artifacts) == {"isolation-forest.joblib", "rate-baseline.json", "timing-envelope.json"},
                   "unexpected fit artifacts")
    for name, expected in artifacts.items():
        shared.require(shared.digest((fit_directory / name).read_bytes()) == expected, "fit artifact changed")
    rate = shared.read_json(fit_directory / "rate-baseline.json")
    forest = joblib.load(fit_directory / "isolation-forest.joblib")
    envelope = shared.read_json(fit_directory / "timing-envelope.json")
    baseline = shared.operating_point(blocks, shared.score_rate(blocks, rate["scales"]), excluded)
    raw = shared.operating_point(blocks, shared.score_forest(blocks, forest), excluded)
    supported = [supported_timing(row["arrival"], envelope) for row in blocks]
    alerts = [guarded_false_alert(decision["score"], raw["threshold"], within)
              for decision, within in zip(raw["decisions"], supported, strict=True)]
    guarded = {
        "threshold": raw["threshold"], "false_alert_blocks": sum(alerts),
        "scored_blocks": len(alerts), "abstained_blocks": len(excluded), "inside_train_envelope": sum(supported),
        "decisions": [{**decision, "within_train_envelope": within, "false_alert": alert}
                      for decision, within, alert in zip(raw["decisions"], supported, alerts, strict=True)],
    }
    shared.write_json(output / "calibration-receipt.json", {
        **context, "stage": "calibrate", "partition": "validation",
        "fit_receipt_sha256": shared.digest(receipt.read_bytes()), "fitted_artifacts_sha256": artifacts,
        "cohort": shared.summary(blocks, excluded), "prespecified_primary": "guarded_isolation_forest",
        "comparator": "rate", "per_model": {"rate": baseline, "isolation_forest": guarded},
        "raw_forest_diagnostic": raw,
        "guard": {"schema_version": GUARD_VERSION, "padding_ms": PADDING_MS,
                  "basis": "registered 500 ms benign session start tolerance; fixed before v2 fit",
                  "rule": "score > raw threshold AND outside train timing envelope; unseen count context is outside"},
    })


if __name__ == "__main__":
    shared.main(fit, calibrate, __file__)
