"""Prospective E2-L benign repetitions only; preserve P1 and closed archives."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import time

from e1_evidence import safe_file
from evidence_manifest import seal
from fresh_state_acceptance import REFERENCE_DB, fixture_readback, generator_idle, new_id, write_json
from lab_tls import verify_lab
from main_native import source_digest
from pilot_runner import DevelopmentSession, k6_command, trust_receipt
from resource_collector import Watchdog, windows_preflight_sample
from runtime_inspector import APPROVED_ROOT, BENCHMARK_ROOT, ROOT, Docker, approved_images
from safety_guards import APP_V3, GATEWAY_V2, MIB, SafetyError, gateway_identity, require, validate_run_id
from safety_state import RunMarker, validate_evidence_root
import security_load_e2_first as old
import security_load_live_review as wp
from security_load_handoff import USB, disk_check, idle, read_json, verify_archive, verify_sources
from security_load_live_qualification import LiveQualification, Preparation, QualificationCollector
from security_load_plan import candidate, validate_candidate
from security_load_qualification import validate_created


KIND = "e2_benign_repeat_v2"
WP_SHA = "d6b8c0196fcd18624abf033ac2328306112a29ea219dae9abbda532c006ebcd5"
DESIGNS = {
    2: "c38b486db0f397edfee1f1b0ef7a51e6191d4e8fbaac6bddbd4667042eb68ab0",
    3: "1745a1164f63755f072ff26c31a514da45c1b5cadc39b698995d76b51d6cc104",
}
SCRIPTS = {
    2: "375bad443e917dffe1075ab31382a7377998b105a19f5ed8ebb9b80aaf082f9b",
    3: "0a3c2efd0c7d040e6b371955579174d54a4e7c5ef6d36d0171a539056693e9ca",
}


def script(rep):
    require(type(rep) is int and rep in DESIGNS, "repeat_repetition")
    return BENCHMARK_ROOT / f"k6/security_load_e2_benign_p{rep}.js"


def sources(rep):
    wp.verify_review_sources()
    require(source_digest(BENCHMARK_ROOT / "harness/security_load_live_review.py") == WP_SHA,
            "repeat_wp2_source")
    require(source_digest(script(rep)) == SCRIPTS[rep]
            and validate_candidate(candidate("E2-L", rep)) == DESIGNS[rep], "repeat_source")
    return source_digest(BENCHMARK_ROOT / "harness/security_load_e2_repeat.py")


def native_arguments(rep, run_id):
    validate_run_id(run_id)
    script(rep)
    return ["--env", "ASG_SL_MODE=BENIGN_E2_ONLY", "--env", "ASG_SL_DESIGN=" + DESIGNS[rep],
            "--env", "ASG_SL_RUN_ID=" + run_id]


def check_options(options, rep, run_id):
    require(options["tags"] == {"arm": "B", "run_id": run_id, "design_sha256": DESIGNS[rep]},
            "repeat_native_tags")
    # Validate all unchanged native options using the existing P1 validator. The copy
    # is temporary; original native inspection evidence is never changed.
    old.check_options({**options, "tags": {**options["tags"], "design_sha256": old.DESIGN_SHA}}, run_id)


def native_inspect(rep, run_id):
    env = dict(os.environ, K6_NO_USAGE_REPORT="true", GODEBUG="http2client=0")
    result = subprocess.run([str(old.K6), "inspect", *native_arguments(rep, run_id), str(script(rep))],
                            env=env, shell=False, capture_output=True, text=True,
                            encoding="utf-8", timeout=30, check=False)
    require(result.returncode == 0, "repeat_native_inspect")
    options = json.loads(result.stdout)
    check_options(options, rep, run_id)
    return options


def select_predecessor(rep, batch, digest):
    script(rep)
    if rep == 2:
        require(batch is None and digest is None, "repeat_p2_pinned_predecessor")
        return wp.BATCH, wp.SEAL
    require(isinstance(batch, str), "repeat_p3_batch_required")
    validate_run_id(batch)
    require(batch != wp.BATCH and isinstance(digest, str)
            and re.fullmatch(r"[a-f0-9]{64}", digest) is not None, "repeat_p3_seal_required")
    return batch, digest


def closure_report(folder, run_id, rep):
    arm = folder / "B"
    plan = read_json(arm / "design.json")
    require(validate_candidate(plan) == DESIGNS[rep], "repeat_closed_design")
    check_options(read_json(arm / "native-inspect.json"), rep, run_id)
    return wp.review_bundle(arm, plan, run_id, read_json(arm / "timeline.json"),
                            read_json(folder / "capture-bounds.json"))


def accounting_complete(report):
    data = report["accounting"]
    return (report["generator_exit_code"] == 0 and report["native_counts_consistent"] is True
            and all(data[k] is True for k in ("slot_accounting_complete", "full_offered_load",
                                             "http_correlation_complete", "http_decision_coverage_complete"))
            and data["unmatched_terminal_records"] == data["duplicate_terminal_ids"] == 0
            and all(not row["transport"] and not row["missing_success_latency"]
                    for row in data["groups"]))


def p2_identity(folder, pf, owner, runtime, restored, images, own_sha):
    summary = read_json(folder / "summary.json")
    run_id = owner["run_id"]
    expected = {"kind": KIND, "batch_id": folder.name, "run_id": run_id,
                "cell": "E2-L", "repetition": 2, "design_sha256": DESIGNS[2],
                "result": "ACCOUNTING_COMPLETE", "development_restoration": "PASS",
                "workload_authorized": False}
    require(all(type(summary.get(k)) is type(v) and summary[k] == v for k, v in expected.items()),
            "repeat_p2_summary")
    require(pf["predecessor_batch"] == wp.BATCH and pf["predecessor_seal"] == wp.SEAL
            and pf["predecessor"]["run_id"] == wp.RUN and pf["runner_sha256"] == own_sha
            and pf["script_sha256"] == SCRIPTS[2] and pf["review_adapter_sha256"] == WP_SHA
            and pf["design_sha256"] == DESIGNS[2] and pf["workload_authorized"] is False,
            "repeat_p2_link")
    ids = owner["container_ids"]
    require(set(ids) == set(owner["started_at"]) == set(images) == wp.SERVICES
            and owner["images"] == images and len(set(ids.values())) == 4 and ids["db"] == REFERENCE_DB
            and owner["owners"] == {"redis": run_id, "gateway": run_id}, "repeat_p2_owner")
    require(runtime["run_id"] == run_id and runtime["arm"] == "B"
            and runtime["workload_authorized"] is False and runtime["started_at"] == owner["started_at"]
            and runtime["fixture"] == read_json(folder / "B/fixture-after.json")
            and set(runtime["services"]) == wp.SERVICES, "repeat_p2_runtime")
    for name, cid in ids.items():
        require(runtime["services"][name]["container_id"] == cid
                and runtime["services"][name]["image_id"] == images[name], "repeat_p2_service")
    require(restored["restored"] is True and restored["scheduler"]["state"] == "Ready"
            and restored["container_ids"] == pf["development_ids"] ==
            read_json(folder / "development-before.json")["container_ids"], "repeat_p2_restore")
    epoch = runtime["redis_after_app"]["run_id"]
    require(isinstance(epoch, str) and re.fullmatch(r"[a-f0-9]{40}", epoch) is not None
            and epoch == runtime["redis_before_app"]["run_id"]
            and epoch not in pf["previous_epochs"], "repeat_p2_epoch")
    validate_created(candidate("E2-L", 2), run_id, runtime["volumes"])
    audit = read_json(folder / "B/audit-source-receipt.json")
    require(audit["run_id"] == run_id and audit["container_id"] == ids["gateway"]
            and audit["volume"] == runtime["volumes"]["gateway_audit"]["Name"]
            and audit["source_path"] == wp.AUDIT_PATH and audit["raw_exported"] is False
            and audit["state"] in {"EMPTY", "PRESENT", "UNAVAILABLE"}
            and summary["audit_source_state"] == audit["state"], "repeat_p2_audit_link")
    report = closure_report(folder, run_id, 2)
    require(accounting_complete(report) and report == read_json(folder / "replay-v2.json"),
            "repeat_p2_replay")
    return epoch


def predecessor(docker, root, rep, batch, digest, own_sha):
    # Always authenticate P1, including when using P2 as the immediate predecessor.
    for base in (root, USB):
        verify_archive(base / wp.BATCH, wp.SEAL)
    p1 = root / wp.BATCH
    base_pf = read_json(p1 / "preflight.json")
    verify_sources(ROOT, base_pf["historical_sources"])
    for base in (root, USB):
        verify_archive(base / old.BATCH)
    env_sha = read_json(root / old.BATCH / "preflight.json")["freeze"]["private_env_sha256"]
    require(old.private_env_sha() == env_sha, "repeat_env_changed")
    images = approved_images(docker, app_variant=APP_V3)
    images["gateway"] = gateway_identity(GATEWAY_V2)[1]
    owner, runtime = (read_json(p1 / "B" / name) for name in (
        "final-ownership.json", "runtime-acceptance.json",
    ))
    restored = read_json(p1 / "development-restored.json")
    epoch = wp.identity(read_json(p1 / "summary.json"), base_pf, owner, runtime, restored,
                        read_json(p1 / "development-before.json"), read_json(p1 / "B/design.json"),
                        read_json(p1 / "B/fixture-after.json"), images)
    epochs = list(dict.fromkeys(base_pf["previous_epochs"] + [epoch]))
    pf = base_pf
    folder = p1
    if rep == 3:
        for base in (root, USB):
            verify_archive(base / batch, digest)
        folder = root / batch
        pf = read_json(folder / "preflight.json")
        require(pf["previous_epochs"] == epochs and pf["private_env_sha256"] == env_sha
                and all(pf["predecessor"][k] == owner[k] for k in owner)
                and all(pf[k] == base_pf[k] for k in (
                    "historical_sources", "gateway_candidate", "app_candidate", "tls", "trust",
                    "development_ids",
                )), "repeat_p2_chain")
        owner, runtime = (read_json(folder / "B" / name) for name in (
            "final-ownership.json", "runtime-acceptance.json"))
        restored = read_json(folder / "development-restored.json")
        epochs.append(p2_identity(folder, pf, owner, runtime, restored, images, own_sha))
    for name, cid in owner["container_ids"].items():
        require(read_json(folder / "B" / f"owned-start-{name}.json") == {
            "service": name, "container_id": cid, "image_id": images[name],
        }, "repeat_journal")
    wp.current_owner(docker, owner, runtime, restored, pf)
    return {"kind": KIND, "predecessor_batch": batch, "predecessor_seal": digest,
            "adapter_sha256": old.ADAPTER_SHA, "review_adapter_sha256": WP_SHA,
            **{k: base_pf[k] for k in ("historical_sources", "gateway_candidate", "app_candidate", "tls", "trust")},
            "private_env_sha256": env_sha,
            "previous_epochs": epochs, "predecessor": {**owner, "gateway_lab_tls": True,
                "gateway_variant": GATEWAY_V2, "app_variant": APP_V3},
            "development_ids": restored["container_ids"], "runner_sha256": own_sha,
            "script_sha256": SCRIPTS[rep], "design_sha256": DESIGNS[rep], "workload_authorized": False}


class Repeat(LiveQualification):
    def __init__(self, docker, marker, directory, evidence, rep):
        super().__init__(docker, marker, directory, evidence)
        self.rep = rep
        self.env_sha = evidence["private_env_sha256"]
        require(old.private_env_sha() == self.env_sha, "repeat_env_changed")

    def make_plan(self, arm):
        require(arm == "B", "repeat_b_only")
        return Preparation(candidate("E2-L", self.rep))

    def guard(self):
        rows = super().guard()
        require(source_digest(script(self.rep)) == SCRIPTS[self.rep]
                and source_digest(BENCHMARK_ROOT / "harness/security_load_e2_repeat.py") ==
                self.evidence["runner_sha256"] and old.private_env_sha() == self.env_sha,
                "repeat_runtime_sources_changed")
        return rows

    def before_stop(self, plan, run_id, folder, config, running, result):
        require(self.active == {n: r["Id"] for n, r in running.items()}, "e2_ownership")
        sources(self.rep)
        generator_idle()
        write_json(folder / "design.json", plan.design)
        write_json(folder / "native-inspect.json", native_inspect(self.rep, run_id))
        collector = QualificationCollector(self, plan, run_id, config, running,
                                           result["redis_after_app"]["run_id"], folder)
        gw = self.active["gateway"]
        with (folder / "resources.jsonl").open("x", encoding="utf-8", newline="\n") as handle:
            watchdog = Watchdog(collector, handle)
            watchdog.run_phase("idle", 30)
            self.metrics(folder, gw, "before")
            write_json(folder / "clock-before.json", old.gateway_clock(self.docker, gw))
            sample, detail = collector.collect()
            watchdog.accept_sample("launch_gate", sample, detail, time.monotonic())
            require(sample.windows_available >= 1536 * MIB and sample.vm_available >= 768 * MIB,
                    "e2_launch_memory_floor")
            generator_idle()
            require(verify_lab() == self.evidence["tls"] and
                    trust_receipt(self.evidence["tls"]) == self.evidence["trust"], "e2_launch_tls")
            sources(self.rep)
            self.guard()
            watchdog.policy.check_freshness()
            args, env = k6_command(script(self.rep), folder)
            args = args[:-1] + native_arguments(self.rep, run_id) + [args[-1]]
            launch = old.now_ms()
            with (folder / "k6-stdout.log").open("xb") as out, (folder / "k6-stderr.log").open("xb") as err:
                process = subprocess.Popen(args, env=env, stdout=out, stderr=err, shell=False)
                try:
                    watchdog.run_phase("before_event_recovery_drain", 220, process)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=10)
            exit_ms = old.now_ms()
            watchdog.run_phase("settle", 10)
        write_json(folder / "timeline.json", {"launch_ms": launch, "exit_ms": exit_ms,
                                              "exit_code": process.returncode})
        self.metrics(folder, gw, "after")
        write_json(folder / "clock-after.json", old.gateway_clock(self.docker, gw))
        _, final, _ = self.snapshot(plan, run_id, config, set(running))
        require(all(final[n]["Id"] == self.active[n] and final[n]["State"]["StartedAt"] ==
                    running[n]["State"]["StartedAt"] for n in final), "e2_post_runtime_identity")
        fixture = fixture_readback(self.docker, final)
        require(fixture == result["fixture"], "e2_fixture_changed")
        write_json(folder / "fixture-after.json", fixture)


def run(rep, batch=None, digest=None):
    require(os.name == "nt", "repeat_windows_only")
    batch, digest = select_predecessor(rep, batch, digest)
    root = validate_evidence_root(APPROVED_ROOT, ROOT, APPROVED_ROOT)
    own_sha = sources(rep)
    idle(root)
    disk_check(root)
    docker = Docker()
    evidence = predecessor(docker, root, rep, batch, digest, own_sha)
    native_inspect(rep, new_id())
    require(windows_preflight_sample()["available_mib"] >= 1536, "repeat_pre_stop_floor")
    marker = RunMarker(root, ROOT, root, new_id())
    marker.acquire()
    folder = marker.create_run_directory()
    print(f"E2-L P{rep} candidate evidence: {folder}", flush=True)
    adapter = None
    try:
        require(sources(rep) == own_sha, "repeat_source_changed")
        require(predecessor(docker, root, rep, batch, digest, own_sha) == evidence,
                "repeat_predecessor_changed")
        write_json(folder / "preflight.json", evidence)
        dev = DevelopmentSession(docker, marker, folder)
        require(dev.ids == evidence["development_ids"], "repeat_development_identity")
        dev.stop()
        result = {"kind": KIND, "batch_id": marker.run_id, "cell": "E2-L", "repetition": rep,
                  "design_sha256": DESIGNS[rep], "workload_authorized": False,
                  "topology_verified": False, "experimental_validity": "pending_review",
                  "temporal_recovery_verified": False}
        if windows_preflight_sample()["available_mib"] >= 1536:
            adapter = Repeat(docker, marker, folder, evidence, rep)
            capture_start = old.now_ms()
            adapter.arm("B")
            capture_end = old.now_ms()
            owner = read_json(folder / "B/final-ownership.json")
            run_id = owner["run_id"]
            write_json(folder / "capture-bounds.json", {"start_ms": capture_start, "end_ms": capture_end})
            result["run_id"] = run_id
        else:
            result.update(result="DEFERRED", reason="repeat_post_stop_floor")
        dev.restore()
        result["development_restoration"] = "PASS"
        if adapter is not None:
            arm = folder / "B"
            receipt = wp.audit_receipt(docker, owner, read_json(arm / "runtime-acceptance.json"),
                                       read_json(folder / "development-restored.json"), evidence)
            write_json(arm / "audit-source-receipt.json", receipt)
            result["audit_source_state"] = receipt["state"]
            try:
                report = closure_report(folder, run_id, rep)
                write_json(folder / "replay-v2.json", report)
                result.update(result="ACCOUNTING_COMPLETE" if accounting_complete(report) else "INCOMPLETE",
                              groups=report["accounting"]["groups"], clock=report["clock"],
                              metrics=report["metrics"],
                              native_counts_consistent=report["native_counts_consistent"])
            except (SafetyError, OSError, ValueError, KeyError, TypeError) as exc:
                result.update(result="INCOMPLETE", reason=str(exc) if isinstance(exc, SafetyError)
                              else type(exc).__name__)
        require(sources(rep) == own_sha, "repeat_source_changed")
        write_json(folder / "summary.json", result)
        seal(folder)
        checksum = safe_file(folder / "SHA256SUMS").read_bytes()
        seal_sha = hashlib.sha256(checksum).hexdigest()
        disk_check(root)
        backup = USB / marker.run_id
        require(not os.path.lexists(backup), "repeat_backup_exists")
        shutil.copytree(folder, backup)
        verify_archive(folder, seal_sha)
        verify_archive(backup, seal_sha)
        marker.release(closed=True, restored=True)
        return {**result, "seal_sha256": seal_sha, "usb_copy_verified": True, "marker_retired": True}
    except (Exception, KeyboardInterrupt) as exc:
        try:
            # Never invalidate a sealed archive if backup or marker retirement fails.
            if not os.path.lexists(folder / "SHA256SUMS"):
                write_json(folder / "failure.json", {"reason": str(exc) if isinstance(exc, SafetyError)
                           else type(exc).__name__, "workload_authorized": False})
            if adapter is not None:
                adapter.stop_owned_after_failure()
        except Exception:
            print("Closure unverified; preserve marker and evidence", flush=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approve-benign-only", action="store_true", required=True)
    parser.add_argument("--repetition", type=int, choices=(2, 3), required=True)
    parser.add_argument("--predecessor-batch")
    parser.add_argument("--predecessor-seal")
    args = parser.parse_args()
    try:
        result = run(args.repetition, args.predecessor_batch, args.predecessor_seal)
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0 if result["result"] == "ACCOUNTING_COMPLETE" else 1
    except (Exception, KeyboardInterrupt) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, SafetyError) else type(exc).__name__))
        print("Preserve evidence and marker if created. No automatic retry.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
