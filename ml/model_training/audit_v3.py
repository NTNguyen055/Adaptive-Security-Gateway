"""Verify v3 development lineage. Never load a pickle or read holdout rows."""
import argparse
from collections import Counter
from hashlib import sha256
import json
import math
from pathlib import Path
from statistics import median, quantiles

FREEZE = "a6447c7e6ddd45c8153d689962cae760bc148c550cec7c9c0ed43cf9520ad349"
BUNDLE = Path(__file__).resolve().parents[1] / "inference/models/p3-benign-run-v3"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def checked(path, digest):
    data = path.read_bytes()
    require(sha256(data).hexdigest() == digest, path.name + " digest mismatch")
    return data


def audit(root):
    run = root / "p3-benign-run-v3"
    freeze = "frozen-model-thresholds.json"
    model = json.loads(checked(BUNDLE / freeze, FREEZE))
    checked(run / freeze, FREEZE)
    for name, digest in model["model_artifacts_sha256"].items():
        for base in (run, BUNDLE):
            checked(base / "fit" / name, digest)
    fit = json.loads(checked(run / "fit/fit-receipt.json", model["fit_receipt_sha256"]))
    cal = json.loads(checked(run / "calibration/calibration-receipt.json",
                             model["calibration_receipt_sha256"]))
    dev = json.loads(checked(run / "dev-dataset-v3.json", model["dev_dataset_sha256"]))
    require(fit["dev_dataset_sha256"] == model["dev_dataset_sha256"]
            and cal["fit_receipt_sha256"] == model["fit_receipt_sha256"]
            and cal["thresholds"] == model["thresholds"], "receipt linkage")
    lab = root / "formal-benign/independent-blocks-v1"
    manifest = json.loads((lab / dev["sources"]["asg_manifest_v2"]).read_bytes())
    external = root / "public-datasets/cse-cic-ids2018/processed/external-arrival-v1"
    groups = set()
    for part, label in (("train", "train"), ("validation", "val")):
        expected = Counter()
        for source in dev["sources"]["cse2018_" + label + "_members"]:
            data = json.loads(checked(external / source["file"], source["sha256"]))
            for row in data["candidates"]:
                expected[(row["group_token"], row["window_start_ms"], row["window_end_ms"],
                          tuple(row["arrival"]))] += 1
        actual = Counter((r["group_token"], r["window_start_ms"], r["window_end_ms"],
                          tuple(r["arrival"])) for r in dev[part] if r["origin"] == "cse2018_workstation")
        require(expected == actual, part + " external mismatch")
        tokens = {k[0] for k in actual}
        require(not groups.intersection(tokens), "overlapping group tokens")
        groups.update(tokens)
        slots = {}
        for block in manifest["blocks"]:
            if block["partition"] != part:
                continue
            slot = block["slot"]
            require(slot.isidentifier() or slot.replace("-", "").isalnum(), "unsafe slot")
            run_id = block["run_id"]
            require(run_id.replace("-", "").isalnum(), "unsafe run")
            path = lab / slot / "captures" / slot / run_id / "feature-review.json"
            review = json.loads(checked(path, block["feature_content_sha256"]))
            slots[slot] = [review["features"][k] for k in model["feature_order"]]
        require(slots == {r["slot"]: r["arrival"] for r in dev[part]
                          if r["origin"] == "asg_lab_synthetic"}, part + " lab mismatch")
        require(len(dev[part]) == len(slots) + actual.total()
                == (fit if part == "train" else cal)[part + "_count"], "row count")
        print(part, len(slots), "lab", actual.total(), "external", len(tokens), "groups")
    scaler = json.loads((BUNDLE / "fit/scaler.json").read_bytes())
    rate = json.loads((BUNDLE / "fit/rate-baseline.json").read_bytes())
    require(scaler["features"] == model["feature_order"], "order mismatch")
    for i, col in enumerate(zip(*(r["arrival"] for r in dev["train"]), strict=True)):
        if i < 2:
            require(max(col) == rate["scales"][i], "rate mismatch")
        values = [math.log1p(x) for x in col]
        low, _, high = quantiles(values, method="inclusive")
        require(math.isclose(median(values), scaler["medians"][i])
                and math.isclose(high - low, scaler["iqr_scales"][i]), "scaler mismatch")
    print("Verified frozen artifacts, receipts, training scaler and rate guard")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    audit(parser.parse_args().root)
