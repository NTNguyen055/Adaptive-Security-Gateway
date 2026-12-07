"""One explicitly approved B-only local integration; never launch the performance workload."""

import argparse
import hashlib
import http.client
import json
import os
import shutil
import ssl
import subprocess
import time
from urllib.parse import urlencode

from evidence_manifest import seal
from fresh_state_acceptance import failure_diagnostic, fixture_readback, generator_idle, new_id, write_json
from gateway_candidate import SOURCE_REVISION, verify_candidate
from lab_tls import TLS_ROOT, verify_lab
from pilot_runner import (
    LOG_PATHS, DevelopmentSession, Pilot, development_rows, image_transition_preflight,
    scheduler_disabled, source_probe, verified_health,
)
from predecessor_receipt import inspect_predecessor
from resource_collector import ResourceCollector, windows_preflight_sample
from runtime_inspector import APPROVED_ROOT, ROOT, Docker
from safety_guards import APP_LOCAL, GIB, SafetyError, require
from safety_state import ResourcePolicy, RunMarker, validate_evidence_root
from waf_live_contract import CASES, PRIVACY_MARKER, REQUEST_ID, evaluate


# These are already reviewed regression controls, not new holdout samples.
FIXTURES = {
    "WAF-101": "nginx/tests/fixtures/waf_attack_corpus.json",
    "WAF-117": "nginx/tests/fixtures/waf_attack_corpus.json",
    "WAF-1021": "tests/benchmark/corpus/waf_independent_candidate.json",
}
UA = "Mozilla/5.0 ASGLivePrivacy20261204"


def controls():
    """Read only exact case IDs from the committed candidate source; no operator payload argument."""
    values = {"benign": "Synthetic control"}
    for source_id, path in FIXTURES.items():
        raw = subprocess.check_output(["git", "show", f"{SOURCE_REVISION}:{path}"], cwd=ROOT,
                                      timeout=10)
        matches = [row for row in json.loads(raw)["cases"] if row["id"] == source_id]
        require(len(matches) == 1, "live_control_identity")
        case = matches[0]
        expected = "xss" if source_id == "WAF-117" else "sqli"
        require(case["label"] == "attack" and case["expected_class"] == expected
                and case["request"]["method"] == "GET"
                and case["request"]["uri"] == "/waf-fixture/", "live_control_contract")
        query = case["request"]["query"]
        require(set(query) == {"q"} and isinstance(query["q"], str)
                and 0 < len(query["q"].encode("utf-8")) <= 256, "live_control_query")
        values[source_id] = query["q"]
    return values


def request_control(case, values, tls):
    """Exactly one non-mutating GET to the reviewed loopback homepage; no redirect or retry."""
    case_id, source_id, _, _ = case
    require(case in CASES and source_id in values, "live_case_not_approved")
    context = ssl.create_default_context(cafile=str(TLS_ROOT / "ca.pem"))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = http.client.HTTPSConnection("127.0.0.1", 18443, context=context, timeout=10)
    try:
        conn.connect()
        pin = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        require(pin == tls["server_sha256"], "live_tls_pin")
        version = conn.sock.version()
        require(version in ("TLSv1.2", "TLSv1.3"), "live_tls_version")
        target = "/?" + urlencode({"q": values[source_id], "lab": PRIVACY_MARKER})
        conn.request("GET", target, headers={"User-Agent": UA, "Connection": "close"})
        response = conn.getresponse()
        ids = [v for k, v in response.getheaders() if k.lower() == "x-request-id"]
        require(len(ids) == 1 and REQUEST_ID.fullmatch(ids[0]) is not None, "live_request_id")
        require(len(response.read(1024 * 1024 + 1)) <= 1024 * 1024, "live_response_budget")
        return {"case_id": case_id, "source_id": source_id, "status": response.status,
                "request_id": ids[0], "server_sha256": pin, "tls_version": version}
    finally:
        conn.close()


def reputation(docker, redis, epoch):
    def cli(*args):
        return docker.call("exec", redis, "redis-cli", "--raw", "-n", "0", *args, timeout=10)

    def current_epoch():
        return next((line.partition(":")[2].strip() for line in cli("INFO", "server").splitlines()
                     if line.startswith("run_id:")), None)

    require(current_epoch() == epoch, "live_redis_epoch")
    # Fresh isolated DB0, read-only SCAN. Never print keys or values.
    counts = {}
    for name, pattern in (("risk", "risk:v1:*"), ("legacy_ban", "blacklist:*"),
                          ("authorized_ban", "ban:v2:*")):
        raw = cli("--scan", "--pattern", pattern)
        require(len(raw) <= 65536 and all(line for line in raw.splitlines()), "live_redis_scan_budget")
        keys = raw.splitlines()
        require(all(key.startswith(pattern[:-1]) for key in keys), "live_redis_scan_shape")
        counts[name] = len(set(keys))
    manual = cli("SCARD", "blacklist_ips").strip()
    require(manual.isdigit(), "live_redis_manual_shape")
    counts["manual_ban"] = int(manual)
    require(current_epoch() == epoch, "live_redis_epoch")
    return {"redis_epoch": epoch, "counts": counts}


class LiveIntegration(Pilot):
    """Preserve the historical WAF live-integration App contract."""

    app_variant = APP_LOCAL

    def arm(self, arm):
        require(arm == "B", "live_b_only")
        return super().arm(arm)

    def before_stop(self, plan, run_id, folder, config, running, result):
        require(plan.arm == "B", "live_b_only")
        self.active = {n: row["Id"] for n, row in running.items()}
        epoch = result["redis_after_app"]["run_id"]
        tls = self.evidence["tls"]
        collector = ResourceCollector(self, plan, run_id, config, running, epoch, folder)

        def sample(name):
            self.guard()
            generator_idle()
            observed, detail = collector.collect()
            write_json(folder / f"resource-{name}.json", detail)
            # Each admission uses the stricter launch floor; no performance sampling claim.
            ResourcePolicy().preflight(observed, time.monotonic())

        sample("before")
        write_json(folder / "health-tls.json", verified_health("B", tls))
        before = reputation(self.docker, self.active["redis"], epoch)
        write_json(folder / "reputation-before.json", before)
        require(all(n == 0 for n in before["counts"].values()), "live_reputation_not_fresh")
        self.metrics(folder, self.active["gateway"], "before")
        with (folder / "live-responses.jsonl").open("x", encoding="utf-8", newline="\n") as handle:
            for case in CASES:
                sample(case[0])
                require(verify_lab() == tls, "live_tls_material_changed")
                self.marker.verify()
                row = request_control(case, self.controls, tls)
                handle.write(json.dumps(row, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
                print(f"{case[0]}: HTTP {row['status']}", flush=True)
                if row["status"] != case[2]:
                    break  # Do not retry or send later controls after an adverse HTTP outcome.
        time.sleep(2)  # Allow worker metric synchronization; not a load-test measurement window.
        sample("after")
        self.metrics(folder, self.active["gateway"], "after")
        write_json(folder / "reputation-after.json", reputation(self.docker, self.active["redis"], epoch))
        _, final, _ = self.snapshot(plan, run_id, config, set(running))
        require(all(final[n]["Id"] == self.active[n] for n in final), "live_final_identity")
        fixture = fixture_readback(self.docker, final)
        write_json(folder / "fixture-after.json", fixture)
        require(fixture == result["fixture"], "live_fixture_changed")
        self.epoch = epoch

    def after_stop(self, plan, run_id, folder, stopped):
        require(plan.arm == "B" and all(stopped[n]["Id"] == cid for n, cid in self.active.items()),
                "live_closed_identity")
        for name, path in LOG_PATHS.items():
            self.docker.call("cp", self.active["gateway"] + ":" + path, str(folder / name), timeout=30)
        try:
            self.report = evaluate(folder, self.evidence["tls"]["server_sha256"], self.epoch)
        except SafetyError as exc:
            self.report = {"kind": "waf_live_control_report", "accepted": False,
                           "reason": str(exc), "workload_authorized": False}
        write_json(folder / "live-report.json", self.report)
        seal(folder)
        self.active = {}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approve-live-integration", action="store_true")
    parser.add_argument("--predecessor-batch", required=True)
    args = parser.parse_args(argv)
    folder = None
    adapter = None
    try:
        require(args.approve_live_integration, "live_integration_not_approved")
        root = validate_evidence_root(APPROVED_ROOT, ROOT, APPROVED_ROOT)
        docker = Docker()
        values = controls()
        evidence = image_transition_preflight(docker, root, args.predecessor_batch)
        evidence["kind"] = "waf_live_integration_preflight"
        evidence["previous_epochs"] = evidence["predecessor"]["previous_epochs"]
        evidence["resource_source_probe"] = source_probe(docker)
        evidence["control_source_revision"] = SOURCE_REVISION
        evidence["control_value_sha256"] = {name: hashlib.sha256(value.encode("utf-8")).hexdigest()
                                             for name, value in values.items()}
        evidence["harness_sha256"] = {
            path.name: hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            for path in sorted((ROOT / "tests/benchmark/harness").glob("*.py"))
        }
        require(all(shutil.disk_usage(p).free >= 5 * GIB for p in (root, "C:/")), "disk_headroom_low")
        marker = RunMarker(root, ROOT, root, new_id())
        marker.acquire()
        folder = marker.create_run_directory()
        print(f"Live integration evidence: {folder}", flush=True)
        write_json(folder / "preflight.json", evidence)
        current = inspect_predecessor(docker, root, args.predecessor_batch, TLS_ROOT / "server",
                                      verify_lab(), sealed=True)
        require(current == evidence["predecessor"], "live_predecessor_changed")
        require(verify_candidate(docker, root) == evidence["gateway_candidate"], "live_candidate_changed")
        require({n: r["Id"] for n, r in development_rows(docker, running=True).items()}
                == current["development_ids"], "live_development_changed")
        dev = DevelopmentSession(docker, marker, folder)
        dev.stop()
        scheduler_disabled()
        require(windows_preflight_sample()["available_mib"] >= 1536, "post_stop_memory_floor")
        adapter = LiveIntegration(docker, marker, folder, evidence)
        adapter.controls = values
        b = adapter.arm("B")
        dev.restore()
        summary = {"kind": "waf_live_integration", "batch_id": marker.run_id, "B": b["run_id"],
                   "integration_status": "PASS" if adapter.report["accepted"] else "FAIL",
                   "development_restoration": "PASS", "workload_authorized": False}
        write_json(folder / "summary.json", summary)
        seal(folder)
        marker.release(closed=True, restored=True)
        print(json.dumps({**summary, "report": adapter.report}, indent=2), flush=True)
        return 0 if adapter.report["accepted"] else 1
    except (Exception, KeyboardInterrupt) as exc:
        if folder is not None:
            try:
                write_json(folder / "failure.json", {"reason": str(exc) if isinstance(exc, SafetyError)
                           else "live_integration_failed", **failure_diagnostic(exc),
                           "workload_authorized": False})
            except Exception:
                pass
        if adapter is not None:
            try:
                adapter.stop_owned_after_failure()
            except Exception:
                print("OWNED STOP UNVERIFIED; inspect inventory before recovery", flush=True)
        print(f"DENIED: {str(exc) if isinstance(exc, SafetyError) else 'live_integration_failed'}; "
              "preserve evidence; no retry", flush=True)
        print(json.dumps(failure_diagnostic(exc)), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
