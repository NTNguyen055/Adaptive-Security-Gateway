"""Run/verify bounded zero-HTTP main scheduler probes. No Docker mutations or live E1."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import time

from e1_evidence import json_lines, metric_counts, safe_file
from evidence_manifest import seal, verify_seal
from fresh_state_acceptance import generator_idle, new_id, write_json
from main_plan import VERSION, build_design, canonical_bytes, digest, selected_pair, verify_design
from pilot_preflight import K6, K6_SHA, SOURCE_SHA as PILOT_SOURCE_SHA, inspect_native
from runtime_inspector import APPROVED_ROOT, BENCHMARK_ROOT, ROOT
from safety_guards import GIB, SafetyError, require, validate_environment, validate_run_id
from safety_state import RunMarker, _safe_existing_directory, validate_evidence_root


SOURCE_SHA = {
    "e1_main_contract.js": "68d7266bf9c1a01afd5ebdf04ff8ccb0b5b46e3f81a8c0f401eb8a76e817a99c",
    "e1_main_scheduler.js": "7b3b1b3f6c1109e8c7deff712837b0d1d4c9a2533f4ea0524aa5cabef46aaf42",
    "e1_main_workload.js": "0ae096e7adf3fbfd2186e6a5ee021685c13ea2612b7cebea48b8fdcdd9a85f6b",
}
DESIGN_SHA = "d2c190461bfbe26c2cadf76ad0ef1f20d6485a7f95866dc9d6b14afe2957915d"
PROBES = ("L1-P1", "L2-P1", "L3-P1")


def source_digest(path):
    return hashlib.sha256(safe_file(path).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def verify_sources():
    validate_environment(os.environ)
    require(not any(k.upper().startswith("ASG_E1_") or k.upper() == "GODEBUG" for k in os.environ),
            "inherited_workload_override")
    require(digest(build_design()) == DESIGN_SHA, "main_design_changed")
    for name, sha in SOURCE_SHA.items():
        require(source_digest(BENCHMARK_ROOT / "k6" / name) == sha, "main_native_source_changed")
    for name in ("k6-local-config.json", "e1_contract.js"):
        require(source_digest(BENCHMARK_ROOT / "k6" / name) == PILOT_SOURCE_SHA[name],
                "main_shared_native_source_changed")
    require(hashlib.sha256(safe_file(K6).read_bytes()).hexdigest() == K6_SHA,
            "k6_binary_changed")


def verify_options(options, pair_id, arm, run_id, *, exec_name="observeSlot"):
    require(exec_name in ("observeSlot", "sendE1"), "main_inspect_executor")
    trace = selected_pair(pair_id)["schedule"]
    require(options["tags"] == {"arm": arm, "run_id": run_id, "trace": VERSION},
            "main_inspect_tags")
    durations = {"L1": ("59s", "1m59s"), "L2": ("59.5s", "1m59.5s"),
                 "L3": ("59.75s", "1m59.75s")}
    require(set(options["scenarios"]) == {"warmup", "measurement"}, "main_inspect_scenarios")
    for phase, start, duration in zip(("warmup", "measurement"), ("0s", "1m0s"),
                                      durations[trace["level"]]):
        expected = {"executor": "constant-arrival-rate", "startTime": start, "gracefulStop": "15s",
                    "env": None, "exec": exec_name, "tags": None, "rate": trace["rate"],
                    "timeUnit": f'{trace["time_unit_s"]}s', "duration": duration,
                    "preAllocatedVUs": 4, "maxVUs": 4}
        require(canonical_bytes(options["scenarios"][phase]) == canonical_bytes(expected),
                "main_inspect_scenario_options")
    for key, expected in {"maxRedirects": 0, "insecureSkipTLSVerify": False, "throw": False,
                          "discardResponseBodies": True, "noConnectionReuse": False,
                          "noVUConnectionReuse": False, "noCookiesReset": False}.items():
        require(type(options[key]) is type(expected) and options[key] == expected,
                "main_inspect_option_mismatch")
    for key in ("hosts", "httpDebug", "tlsAuth", "executionSegment", "executionSegmentSequence", "ext",
                "vus", "duration", "iterations", "stages", "rps", "noSetup", "noTeardown"):
        require(key in options and options[key] is None, "main_inspect_override")
    require(set(options["systemTags"]) == {"check", "error_code", "expected_response", "method", "name",
                                          "proto", "scenario", "status", "tls_version"},
            "main_inspect_system_tags")


def arguments(pair_id, arm, run_id):
    selected_pair(pair_id)
    validate_run_id(run_id)
    require(arm in ("A", "B"), "main_arm_invalid")
    return ["--env", f"ASG_E1_PAIR={pair_id}", "--env", f"ASG_E1_ARM={arm}",
            "--env", f"ASG_E1_RUN_ID={run_id}"]


def native_inspect(pair_id, arm, run_id, *, workload=False, live=False):
    env = dict(os.environ, K6_NO_USAGE_REPORT="true", GODEBUG="http2client=0")
    require(not live or workload, "main_inspect_live_mode")
    script = BENCHMARK_ROOT / "k6" / ("e1_main_live.js" if live else
                                      "e1_main_workload.js" if workload else "e1_main_scheduler.js")
    result = subprocess.run([str(K6), "inspect", *arguments(pair_id, arm, run_id), str(script)],
                            env=env, shell=False, capture_output=True, text=True,
                            encoding="utf-8", timeout=30, check=False)
    require(result.returncode == 0, "main_native_inspect_failed")
    options = json.loads(result.stdout)
    verify_options(options, pair_id, arm, run_id, exec_name="sendE1" if workload else "observeSlot")
    return options


def verify_records(events, points, pair_id, arm, run_id):
    validate_run_id(run_id)
    require(arm in ("A", "B"), "main_arm_invalid")
    trace = selected_pair(pair_id)["schedule"]
    observed = {phase: {} for phase in ("warmup", "measurement")}
    header = False
    for row in events:
        if row.get("event") == "schedule":
            expected = {"event": "schedule", "pair_id": pair_id, "arm": arm,
                        "run_id": run_id, "trace": trace}
            require(not header and canonical_bytes(row) == canonical_bytes(expected),
                    "main_scheduler_header")
            header = True
            continue
        require(header and set(row) == {"event", "phase", "index", "route", "start_ms",
                                        "scenario_start_ms"} and row["event"] == "slot",
                "main_scheduler_record")
        phase, index = row["phase"], row["index"]
        require(phase in observed and type(index) is int and 0 <= index < len(trace[phase])
                and index not in observed[phase], "main_scheduler_slot")
        require(row["route"] == trace[phase][index], "main_scheduler_route")
        require(all(type(row[k]) is int and row[k] > 0 for k in ("start_ms", "scenario_start_ms")),
                "main_scheduler_clock")
        observed[phase][index] = (row["start_ms"], row["scenario_start_ms"])
    require(header, "main_scheduler_header_missing")
    points = list(points)
    for row in points:
        if row.get("type") != "Point":
            continue
        metric = row["metric"]
        value = row["data"]["value"]
        require(not metric.startswith("http_") and metric not in ("checks", "ws_sessions", "grpc_req_duration")
                and (metric not in ("data_sent", "data_received") or value == 0), "main_scheduler_network")
        if metric == "iterations":
            require(type(value) in (int, float) and value == 1, "main_scheduler_iteration_value")
    counts = metric_counts(points, arm, run_id, version=VERSION)
    interval = 1000 * trace["time_unit_s"] / trace["rate"]
    result = {}
    for phase, entries in observed.items():
        slots = len(trace[phase])
        require(set(entries) == set(range(slots)) and counts[phase]["iterations"] == slots
                and counts[phase]["dropped_iterations"] == 0, "main_scheduler_count")
        times = [entries[i][0] for i in range(slots)]
        origins = {entries[i][1] for i in range(slots)}
        require(len(origins) == 1 and all(b >= a for a, b in zip(times, times[1:])),
                "main_scheduler_clock_order")
        origin = origins.pop()
        jitter = max(abs(timestamp - origin - index * interval) for index, timestamp in enumerate(times))
        # Declared before native execution: at most half a scheduled interval.
        require(jitter <= interval / 2, "main_scheduler_jitter")
        result[phase] = {"iterations": slots, "scenario_start_ms": origin,
                         "first_ms": times[0], "last_ms": times[-1], "max_abs_jitter_ms": jitter}
    delta = result["measurement"]["scenario_start_ms"] - result["warmup"]["scenario_start_ms"]
    require(abs(delta - 60000) <= interval / 2, "main_scheduler_phase_offset")
    return result


def run_probe(marker, folder, pair_id):
    marker.verify()
    verify_sources()
    generator_idle()
    require(not os.path.lexists(marker.root / "STOP-PILOT"), "operator_stop")
    folder.mkdir(exist_ok=False)
    run_id = new_id()
    # Scheduling is arm-independent. Inspect both arm tags, execute only A (no HTTP).
    for arm in ("A", "B"):
        write_json(folder / f"inspect-{arm}.json", native_inspect(pair_id, arm, run_id))
        write_json(folder / f"inspect-workload-{arm}.json",
                   native_inspect(pair_id, arm, run_id, workload=True))
    args = [str(K6), "run", "--no-usage-report", "--no-color", "--quiet", "--log-format", "raw",
            "--include-system-env-vars=false", "--config", str(BENCHMARK_ROOT / "k6/k6-local-config.json"),
            "--console-output", str(folder / "request-outcomes.jsonl"), "--out",
            "json=" + str(folder / "k6-raw.jsonl"), "--env", "GODEBUG=http2client=0", "--env",
            "ASG_E1_EXECUTE=MAIN_ZERO_HTTP", *arguments(pair_id, "A", run_id),
            str(BENCHMARK_ROOT / "k6/e1_main_scheduler.js")]
    env = dict(os.environ, K6_NO_USAGE_REPORT="true", GODEBUG="http2client=0")
    with (folder / "stdout.log").open("xb") as out, (folder / "stderr.log").open("xb") as err:
        process = subprocess.Popen(args, env=env, stdout=out, stderr=err, shell=False)
        try:
            deadline = time.monotonic() + 240
            while process.poll() is None:
                marker.verify()
                require(not os.path.lexists(marker.root / "STOP-PILOT"), "operator_stop")
                require(time.monotonic() < deadline, "main_scheduler_timeout")
                time.sleep(.5)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
    require(process.returncode == 0 and (folder / "stderr.log").stat().st_size == 0,
            "main_scheduler_process_failed")
    phases = verify_records(json_lines(folder / "request-outcomes.jsonl"),
                            json_lines(folder / "k6-raw.jsonl"), pair_id, "A", run_id)
    receipt = {"pair_id": pair_id, "arm": "A", "run_id": run_id, "exit_code": 0,
               "schedule_sha256": selected_pair(pair_id)["schedule_sha256"], "phases": phases,
               "workload_authorized": False}
    write_json(folder / "receipt.json", receipt)
    seal(folder)
    return receipt


def verify_probe(folder, pair_id):
    folder = _safe_existing_directory(folder)
    verify_seal(folder)
    receipt = json.loads(safe_file(folder / "receipt.json").read_text(encoding="utf-8"))
    run_id = receipt["run_id"]
    for arm in ("A", "B"):
        options = json.loads(safe_file(folder / f"inspect-{arm}.json").read_text(encoding="utf-8"))
        verify_options(options, pair_id, arm, run_id)
        path = safe_file(folder / f"inspect-workload-{arm}.json")
        verify_options(json.loads(path.read_text(encoding="utf-8")), pair_id, arm, run_id,
                       exec_name="sendE1")
    phases = verify_records(json_lines(folder / "request-outcomes.jsonl"),
                            json_lines(folder / "k6-raw.jsonl"), pair_id, "A", run_id)
    require(receipt == {"pair_id": pair_id, "arm": "A", "run_id": run_id, "exit_code": 0,
            "schedule_sha256": selected_pair(pair_id)["schedule_sha256"], "phases": phases,
            "workload_authorized": False} and safe_file(folder / "stderr.log").stat().st_size == 0,
            "main_scheduler_receipt_changed")
    return receipt


def verify_receipt(root, run_id):
    validate_run_id(run_id)
    verify_sources()
    folder = _safe_existing_directory(root / run_id)
    verify_seal(folder)
    verify_design(json.loads(safe_file(folder / "design.json").read_text(encoding="utf-8")))
    receipt = json.loads(safe_file(folder / "summary.json").read_text(encoding="utf-8"))
    probes = [verify_probe(folder / pair, pair) for pair in PROBES]
    require(receipt == {"kind": "main_zero_http_scheduler", "batch_id": run_id, "result": "PASS",
            "design_sha256": DESIGN_SHA, "k6_sha256": K6_SHA, "source_sha256": SOURCE_SHA,
            "probes": probes, "workload_authorized": False}, "main_scheduler_summary_changed")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify-scheduler", action="store_true", help="Explicit zero-HTTP probe approval")
    mode.add_argument("--verify-receipt", metavar="BATCH_ID", help="Read existing sealed scheduler evidence")
    args = parser.parse_args()
    marker = None
    folder = None
    try:
        root = validate_evidence_root(APPROVED_ROOT, ROOT, APPROVED_ROOT)
        verify_sources()
        if args.verify_receipt:
            print(json.dumps(verify_receipt(root, args.verify_receipt), indent=2))
            return 0
        require(not os.path.lexists(root / "STOP-PILOT"), "operator_stop")
        require(shutil.disk_usage(root).free >= 5 * GIB, "disk_headroom_low")
        generator_idle()
        inspect_native()
        marker = RunMarker(root, ROOT, root, new_id())
        marker.acquire()
        folder = marker.create_run_directory()
        write_json(folder / "design.json", build_design())
        print(f"Zero-HTTP main scheduler evidence: {folder}", flush=True)
        probes = []
        for pair_id in PROBES:
            print(f"Checking {pair_id} (no HTTP)", flush=True)
            probes.append(run_probe(marker, folder / pair_id, pair_id))
        summary = {"kind": "main_zero_http_scheduler", "batch_id": marker.run_id, "result": "PASS",
                   "design_sha256": DESIGN_SHA, "k6_sha256": K6_SHA, "source_sha256": SOURCE_SHA,
                   "probes": probes, "workload_authorized": False}
        write_json(folder / "summary.json", summary)
        seal(folder)
        require(verify_receipt(root, marker.run_id) == summary, "main_scheduler_replay_mismatch")
        marker.release(closed=True, restored=True)
        print(json.dumps(summary, indent=2))
        return 0
    except (Exception, KeyboardInterrupt) as exc:
        # No Docker actions occurred. Release only after generator closure and a sealed failure receipt.
        reason = str(exc) if isinstance(exc, SafetyError) else type(exc).__name__
        print(f"DENIED: {reason}; preserve evidence; no retry", flush=True)
        if marker is not None and marker.identity is not None:
            try:
                marker.verify()
                generator_idle()
                require(folder is not None and not os.path.lexists(folder / "SHA256SUMS"),
                        "main_scheduler_failure_seal_unavailable")
                write_json(folder / "failure.json", {"kind": "main_zero_http_scheduler_failure",
                           "reason": reason, "workload_authorized": False})
                seal(folder)
                marker.release(closed=True, restored=True)
                print("Failed zero-HTTP evidence sealed; marker released", flush=True)
            except Exception:
                print("Scheduler marker retained; verify owned process closure before recovery", flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
