#!/usr/bin/env bash
# Offline research regressions against the exact Jenkins-built App image.
# No live benchmark, Docker socket inside the test container, or lab credentials.
set -Eeuo pipefail

: "${APP_IMAGE:?Jenkins must supply APP_IMAGE}"
: "${IMAGE_TAG:?Jenkins must supply IMAGE_TAG}"
: "${SOURCE_COMMIT:?Jenkins must supply SOURCE_COMMIT}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

HEAD_SHA=$(git rev-parse HEAD)
[[ "$HEAD_SHA" == "$SOURCE_COMMIT" ]] || {
    echo 'FAIL: research CI source revision mismatch' >&2
    exit 1
}
git diff --quiet HEAD --

IMAGE_INFO=$(docker image inspect \
    --format '{{.Id}} {{index .Config.Labels "org.opencontainers.image.revision"}}' \
    "${APP_IMAGE}:${IMAGE_TAG}")
read -r IMAGE_ID IMAGE_REVISION EXTRA <<< "$IMAGE_INFO"
[[ "$IMAGE_ID" =~ ^sha256:[0-9a-f]{64}$ && \
    "$IMAGE_REVISION" == "$HEAD_SHA" && -z "$EXTRA" ]] || {
    echo 'FAIL: research CI image identity mismatch' >&2
    exit 1
}

printf '\n=== Research offline regression ===\n'
printf 'Source: %s\nApp image: %s\n' "$HEAD_SHA" "$IMAGE_ID"

# Stream only committed files; no Jenkins host-path translation or host mounts.
# The source copy is disposable and never modifies the checkout.
git archive --format=tar "$HEAD_SHA" | docker run --rm -i \
    --pull=never \
    --network none \
    --no-healthcheck \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --memory 384m \
    --pids-limit 128 \
    --tmpfs /repo:rw,nosuid,nodev,size=64m,mode=1777 \
    --tmpfs /tmp:rw,nosuid,nodev,size=128m,mode=1777 \
    --workdir /repo \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -e PYTHONPATH=/repo/tests/benchmark/harness \
    --entrypoint sh \
    "$IMAGE_ID" -c '
        set -eu
        tar -xf - -C /repo
        python --version
        python - << "PY"
import unittest
from pathlib import Path


SUITES = (
    ("Benchmark Python", "tests/benchmark/unit", "test_*.py", 32, 563),
    ("Behavioral Feature Reference", "tests/behavioral", "test_feature_reference.py", 1, 13),
)


def run_suite(label, directory, pattern, module_floor, test_floor):
    modules = sorted(Path(directory).glob(pattern))
    if len(modules) < module_floor:
        raise SystemExit(f"FAIL: {label}: module inventory below {module_floor}")

    loader = unittest.TestLoader()
    suite = loader.discover(directory, pattern=pattern)
    count = suite.countTestCases()
    if loader.errors or count < test_floor:
        raise SystemExit(f"FAIL: {label}: discovery error or fewer than {test_floor} tests")

    print(f"=== {label}: {len(modules)} modules, {count} discovered ===", flush=True)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if (
        not result.wasSuccessful()
        or result.testsRun != count
        or result.skipped
        or result.expectedFailures
        or result.unexpectedSuccesses
    ):
        raise SystemExit(f"FAIL: {label}: incomplete or unsuccessful regression")

    print(f"{label}: {result.testsRun}/{count} PASS", flush=True)


for args in SUITES:
    run_suite(*args)

print("RESEARCH OFFLINE REGRESSION: PASS", flush=True)
PY
    '
