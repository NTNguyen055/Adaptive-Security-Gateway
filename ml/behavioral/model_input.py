"""Strict behavioral-v1 predictor projection; no imputation or data admission.

Only call on features already extracted and qualified by the caller. This
module checks the scalar contract, not the observation or label provenance.
"""

from math import isfinite


SCHEMA_VERSION = "behavioral-v1"
FEATURE_NAMES = (
    "requests_per_10s", "requests_per_60s", "avg_interarrival_ms",
    "interarrival_std_ms", "unique_uri_count", "http_4xx_ratio",
    "http_5xx_ratio", "avg_request_size", "user_agent_change_count",
    "login_failure_count",
)
COUNT_FEATURES = frozenset({
    "requests_per_10s", "requests_per_60s", "unique_uri_count",
    "user_agent_change_count", "login_failure_count",
})
RATIO_FEATURES = frozenset({"http_4xx_ratio", "http_5xx_ratio"})
MAX_SAFE_INTEGER = 9007199254740991


def project_features(vector):
    """Return ten values in canonical order, preserving None and numeric types.

    Reject missing or extra keys, booleans, nonfinite values and out-of-range
    scalars. Do not infer coverage, perform imputation or assign a class.
    """
    if type(vector) is not dict or set(vector) != set(FEATURE_NAMES):
        raise ValueError("feature_keys_mismatch")
    result = []
    for name in FEATURE_NAMES:
        value = vector[name]
        if value is None:
            result.append(None)
            continue
        if name in COUNT_FEATURES:
            valid = type(value) is int and 0 <= value <= MAX_SAFE_INTEGER
        else:
            valid = (type(value) in (int, float) and 0 <= value <= MAX_SAFE_INTEGER
                     and isfinite(value))
            if valid and name in RATIO_FEATURES:
                valid = value <= 1
            if valid and name == "avg_request_size":
                valid = value >= 1
        if not valid:
            raise ValueError("invalid_feature_value: " + name)
        result.append(value)
    return tuple(result)
