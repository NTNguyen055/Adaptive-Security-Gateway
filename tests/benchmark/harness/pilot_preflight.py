"""Read-only native k6 inspection; never executes k6 run or changes Docker state."""

import hashlib
import json
import os
from pathlib import Path
import subprocess

from e1_evidence import BENCHMARK_ROOT, TRACE_SHA
from safety_guards import E1Plan, SafetyError, require, validate_environment, validate_plan


K6 = Path("D:/ASG-Tools/k6/v2.4.0/k6-v2.4.0-windows-amd64/k6.exe")
K6_SHA = "6b68dbae8de12ae761da8722f1a182ee3ff47fe68e829b89e74a2796ded83fcb"
INSPECT_ID = "20261203T000000Z-0123456789abcdef"
SOURCE_SHA = {
    "e1_contract.js": "f9c8d8b4528027d1a0e399f8c2782153199708bf0a0614641a9fdbf0b1de451a",
    "e1_schedule.json": TRACE_SHA,
    "e1_workload.js": "4abb37b2aa121967e34772f28b2b2e9783b9b00ca8e305f4918f12b002c87364",
    "k6-local-config.json": "ca3d163bab055381827226140568f3bef7eaac187cebd76878e0b63e9e442356",
}


def verify_options(options, arm, run_id):
    require(validate_plan(E1Plan(arm, "L2")) == 180, "plan_budget")
    require(options["tags"] == {"arm": arm, "run_id": run_id, "trace": "E1-MAIN-v1"}, "inspect_tags")
    require(set(options["scenarios"]) == {"warmup", "measurement"}, "inspect_scenarios")
    for phase, start, duration in (("warmup", "0s", "59.5s"), ("measurement", "1m0s", "1m59.5s")):
        require(options["scenarios"][phase] == {
            "executor": "constant-arrival-rate", "startTime": start, "gracefulStop": "15s",
            "env": None, "exec": "sendE1", "tags": None, "rate": 1, "timeUnit": "1s",
            "duration": duration, "preAllocatedVUs": 4, "maxVUs": 4}, "inspect_scenario_options")
    for key, expected in {"maxRedirects": 0, "insecureSkipTLSVerify": False, "throw": False,
                          "discardResponseBodies": True, "noConnectionReuse": False,
                          "noVUConnectionReuse": False, "noCookiesReset": False}.items():
        require(type(options[key]) is type(expected) and options[key] == expected, "inspect_option_mismatch")
    for key in ("hosts", "httpDebug", "tlsAuth", "executionSegment", "executionSegmentSequence", "ext",
                "vus", "duration", "iterations", "stages", "rps", "noSetup", "noTeardown"):
        require(key in options and options[key] is None, "inspect_override")
    require(set(options["systemTags"]) == {"check", "error_code", "expected_response", "method", "name",
                                          "proto", "scenario", "status", "tls_version"}, "inspect_system_tags")


def inspect_native():
    validate_environment(os.environ)
    require(not any(k.upper().startswith("ASG_E1_") or k.upper() == "GODEBUG" for k in os.environ),
            "inherited_workload_override")
    require(hashlib.sha256(K6.read_bytes()).hexdigest() == K6_SHA, "k6_binary_changed")
    for name, digest in SOURCE_SHA.items():
        raw = (BENCHMARK_ROOT / "k6" / name).read_bytes().replace(b"\r\n", b"\n")
        require(hashlib.sha256(raw).hexdigest() == digest, "workload_source_changed")
    env = dict(os.environ)
    env["K6_NO_USAGE_REPORT"] = "true"
    def call(*args):
        result = subprocess.run([str(K6), *args], env=env, shell=False, capture_output=True,
                                text=True, encoding="utf-8", timeout=30, check=False)
        require(result.returncode == 0, "native_k6_inspection_failed")
        return result.stdout
    version = call("version").strip()
    require("v2.4.0 (commit/dd9395906d, go1.26.11, windows/amd64)" in version, "k6_version_changed")
    for arm in ("A", "B"):
        result = json.loads(call("inspect", "--env", f"ASG_E1_ARM={arm}", "--env",
                                 f"ASG_E1_RUN_ID={INSPECT_ID}", str(BENCHMARK_ROOT / "k6/e1_workload.js")))
        verify_options(result, arm, INSPECT_ID)
    return {"kind": "read_only_preflight", "native_inspect": "PASS", "arms": ["A", "B"],
            "k6_sha256": K6_SHA, "source_sha256": SOURCE_SHA, "workload_authorized": False}


if __name__ == "__main__":
    try:
        print(json.dumps(inspect_native(), indent=2))
    except (SafetyError, OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, SafetyError) else type(exc).__name__))
        raise SystemExit(1)
