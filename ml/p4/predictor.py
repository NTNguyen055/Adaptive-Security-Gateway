"""Pure Model v3 predictor with SHA-256 artifact verification and schema guardrails."""
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path
import time

import joblib
import numpy as np

FEATURE_NAMES = (
    "requests_per_10s",
    "requests_per_60s",
    "avg_interarrival_ms",
    "interarrival_std_ms",
)
MODEL_VERSION = "p3-benign-run-v3"
FEATURE_SCHEMA = "behavioral-v1"
EXPECTED_FREEZE_SCHEMA = "asg-p3-hybrid-arrival-freeze-v3"
DEFAULT_MODEL_DIR = Path(r"D:\ASG-Benchmark\P2.3\p3-benign-run-v3")


def _sha256_bytes(data: bytes) -> str:
    return sha256(data).hexdigest()


def _is_valid_non_negative_number(value) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and isfinite(value)
        and value >= 0.0
    )


class FrozenModelV3Predictor:
    """Loads frozen Model v3 artifacts, verifies integrity, and scores arrival windows."""

    def __init__(self, model_dir: Path | str = DEFAULT_MODEL_DIR, expected_freeze_sha256: str | None = None):
        self.model_dir = Path(model_dir)
        frozen_path = self.model_dir / "frozen-model-thresholds.json"
        if not frozen_path.is_file():
            raise FileNotFoundError(f"Missing frozen config: {frozen_path}")

        frozen_bytes = frozen_path.read_bytes()
        self.freeze_sha256 = _sha256_bytes(frozen_bytes)
        if expected_freeze_sha256 and self.freeze_sha256 != expected_freeze_sha256:
            raise ValueError(
                f"Frozen config SHA-256 mismatch: {self.freeze_sha256} != {expected_freeze_sha256}"
            )

        frozen = json.loads(frozen_bytes)
        if frozen.get("schema_version") != EXPECTED_FREEZE_SCHEMA:
            raise ValueError(f"Unexpected freeze schema: {frozen.get('schema_version')}")
        if tuple(frozen.get("feature_order", ())) != FEATURE_NAMES:
            raise ValueError(f"Unexpected feature order: {frozen.get('feature_order')}")

        fit_dir = self.model_dir / "fit"
        artifacts_sha = frozen.get("model_artifacts_sha256", {})
        required_files = ("isolation-forest.joblib", "scaler.json", "rate-baseline.json")
        if set(artifacts_sha.keys()) != set(required_files):
            raise ValueError(f"Unexpected artifact manifest keys: {set(artifacts_sha.keys())}")

        for name in required_files:
            path = fit_dir / name
            if not path.is_file():
                raise FileNotFoundError(f"Missing model artifact: {path}")
            actual = _sha256_bytes(path.read_bytes())
            if actual != artifacts_sha[name]:
                raise ValueError(f"Artifact SHA-256 mismatch for {name}: {actual} != {artifacts_sha[name]}")

        self.forest = joblib.load(fit_dir / "isolation-forest.joblib")
        scaler_cfg = json.loads((fit_dir / "scaler.json").read_bytes())
        rate_cfg = json.loads((fit_dir / "rate-baseline.json").read_bytes())

        self.medians = np.asarray(scaler_cfg["medians"], dtype=np.float64)
        self.iqr_scales = np.asarray(scaler_cfg["iqr_scales"], dtype=np.float64)
        self.rate_scales = [float(rate_cfg["scales"][0]), float(rate_cfg["scales"][1])]
        self.if_threshold = float(frozen["thresholds"]["isolation_forest"])
        self.rate_threshold = float(frozen["thresholds"]["rate"])

    def extract_vector(self, payload: dict) -> tuple[list[float] | None, str | None]:
        """Validate arrival payload and return ordered 4-element float vector or abstention reason."""
        if not isinstance(payload, dict):
            return None, "invalid_payload_type"

        if "arrival" in payload and isinstance(payload["arrival"], list):
            raw_vec = payload["arrival"]
            if len(raw_vec) != len(FEATURE_NAMES):
                return None, "invalid_arrival_length"
        else:
            raw_vec = []
            for name in FEATURE_NAMES:
                if name not in payload:
                    return None, f"missing_feature:{name}"
                raw_vec.append(payload[name])

        if not all(_is_valid_non_negative_number(v) for v in raw_vec):
            return None, "invalid_feature_value"

        return [float(v) for v in raw_vec], None

    def predict(self, payload: dict) -> dict:
        """Score a single behavioral-v1 arrival payload without raising on bad numeric inputs."""
        started = time.perf_counter()
        vector, err = self.extract_vector(payload)
        if err is not None:
            return {
                "status": "abstention",
                "reason": err,
                "anomaly": False,
                "if_score": None,
                "rate_score": None,
                "model_version": MODEL_VERSION,
                "feature_schema": FEATURE_SCHEMA,
                "latency_ms": round((time.perf_counter() - started) * 1000.0, 3),
            }

        arr = np.asarray([vector], dtype=np.float64)
        scaled = (np.log1p(arr) - self.medians) / self.iqr_scales
        if_score = float(-self.forest.score_samples(scaled)[0])
        rate_score = max(vector[0] / self.rate_scales[0], vector[1] / self.rate_scales[1])

        if_alert = if_score > self.if_threshold
        rate_alert = rate_score > self.rate_threshold
        anomaly = bool(if_alert or rate_alert)

        if if_alert and rate_alert:
            reason = "hybrid_if_and_rate"
        elif if_alert:
            reason = "scaled_isolation_forest"
        elif rate_alert:
            reason = "monotonic_rate_guard"
        else:
            reason = "within_benign_thresholds"

        return {
            "status": "ok",
            "reason": reason,
            "anomaly": anomaly,
            "if_score": if_score,
            "rate_score": rate_score,
            "if_alert": if_alert,
            "rate_alert": rate_alert,
            "model_version": MODEL_VERSION,
            "feature_schema": FEATURE_SCHEMA,
            "latency_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }
