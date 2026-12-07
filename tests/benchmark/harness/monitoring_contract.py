"""WP4 matched monitoring design and evidence predicates; no runtime mutations."""

from datetime import datetime, timezone
import math
from pathlib import Path
from statistics import median

from main_native import source_digest
from main_plan import digest, selected_pair
from safety_guards import (
    APP_V3, GATEWAY_V2, NETWORK, PROJECT, require, validate_run_id,
    validate_runtime, validate_volume, volume_name,
)
from runtime_inspector import normalize
from fresh_state_acceptance import check_attachments, validate_network, validate_service


VERSION = "ASG-MONITORING-v1"
CORE = frozenset({"app", "db", "redis", "gateway"})
PROM_IMAGE = "sha256:3b1d5be5c3eef4f027665ddaa3b1a7de8a58d96a0a6de5dd45629afd267ecaf0"
PROM_REF = "prom/prometheus@" + PROM_IMAGE
PROM_CONFIG = "10e06027dbda64bc26141d4639db9e06c09d1df1866c8587818ce7e9f059b39b"
COMPOSE_SHA = "9b788c47c1424ff81b3154445a8f2809f937549a0d1b6a003655382db0241818"
LIVE_SCRIPT_SHA = "61ac9c61488707651b5b2cc9291db2916eb8f4ac773f1e783ee937485a2e5fb9"
COMMAND = ["--config.file=/etc/prometheus/prometheus.yml", "--storage.tsdb.path=/prometheus",
           "--storage.tsdb.retention.time=1d", "--storage.tsdb.retention.size=128MB"]
JOB = "adaptive_security_gateway"
TARGET = "openresty_gateway:9145"
ORDERS = (("OFF", "ON"), ("ON", "OFF"), ("OFF", "ON"))


def design():
    pairs = []
    for index, order in enumerate(ORDERS, 1):
        pair = selected_pair(f"L2-P{index}")
        pairs.append({"pair_id": f"MON-P{index}", "reference_pair": pair["pair_id"],
                      "schedule_sha256": pair["schedule_sha256"], "order": list(order)})
    return {"version": VERSION, "pairs": pairs, "runs": 6, "warmup_slots": 360,
            "measurement_slots": 720, "warmup_s": 60, "measurement_s": 120,
            "scrape_interval_s": 15, "scrape_timeout_s": 5, "arm": "B",
            "scrape_evidence_minimum": {"measurement_distinct": 7, "max_gap_s": 20,
                                        "post_drain_deadline_s": 30},
            "vm_total_bytes": 4107378688, "vm_cpus": 2, "windows_floor_mib": 1536,
            "vm_floor_mib": 768, "workload_authorized": False}


def verify_source_files(root):
    paths = {"docker-compose.benchmark.yml": COMPOSE_SHA,
             "prometheus/prometheus.yml": PROM_CONFIG,
             "tests/benchmark/k6/e1_main_live.js": LIVE_SCRIPT_SHA}
    for name, expected in paths.items():
        require(source_digest(Path(root) / name) == expected, "monitor_source_changed:" + name)
    return paths


def fresh_volume(run_id):
    return {"name": volume_name(run_id, "prometheus"), "driver": "local",
            "labels": {"asg.benchmark.run_id": run_id, "asg.benchmark.purpose": "prometheus"}}


def validate_fresh_volume(run_id, existing, attached, *, inventory_complete):
    require(inventory_complete is True, "monitor_volume_inventory_incomplete")
    spec = fresh_volume(run_id)
    require(spec["name"] not in existing and spec["name"] not in attached, "monitor_volume_conflict")
    return spec


def expected_names(treatment):
    require(treatment in ("OFF", "ON"), "monitor_treatment")
    return CORE | ({"prometheus"} if treatment == "ON" else set())


def validate_prometheus(row, run_id, volume, config_source, *, running, expected_id):
    """Validate one exact Compose service including bind source and fresh named volume."""
    validate_run_id(run_id)
    validate_volume(volume, run_id, "prometheus", compose_key="prometheus_data")
    require(isinstance(expected_id, str) and len(expected_id) == 64
            and all(c in "0123456789abcdef" for c in expected_id), "monitor_container_id")
    observed = normalize(row)
    require(observed.container_id == expected_id and observed.project == PROJECT
            and observed.service == "prometheus" and observed.image_ref == PROM_REF
            and observed.image_id == PROM_IMAGE, "monitor_image_or_identity")
    require(observed.networks == (NETWORK,) or (not running and observed.networks == ()),
            "monitor_network")
    require(sorted(observed.mounts) == sorted((
        ("bind", "", "/etc/prometheus/prometheus.yml", False),
        ("volume", volume["Name"], "/prometheus", True),
    )), "monitor_mounts")
    source = str(config_source).replace("\\", "/")
    require(source.lower().startswith("d:/") and source.endswith("/prometheus/prometheus.yml"),
            "monitor_config_path")
    allowed = {source.casefold(), ("/run/desktop/mnt/host/d/" + source[3:]).casefold()}
    bind = [m for m in row["Mounts"] if m["Destination"] == "/etc/prometheus/prometheus.yml"]
    require(len(bind) == 1 and bind[0]["Source"].replace("\\", "/").casefold() in allowed,
            "monitor_config_mount_source")
    host = row["HostConfig"]
    bindings = tuple(sorted((b["HostIp"], int(b["HostPort"]), port)
                            for port, entries in (host.get("PortBindings") or {}).items()
                            for b in entries or []))
    require(bindings == (("127.0.0.1", 19090, "9090/tcp"),), "monitor_port_binding")
    require(host["NetworkMode"] == NETWORK and host["Privileged"] is False
            and not host.get("PublishAllPorts") and not host.get("Devices")
            and host.get("PidMode", "") != "host" and host.get("IpcMode", "") != "host"
            and host.get("RestartPolicy", {}).get("Name") in ("", "no"), "monitor_host_config")
    log = host["LogConfig"]
    require(log["Type"] == "json-file" and log["Config"].get("max-size") == "20m"
            and log["Config"].get("max-file") == "5", "monitor_logging")
    require(row["Config"]["Cmd"] == COMMAND and row["State"]["Running"] is running
            and observed.restart_count == 0 and observed.oom_killed is False, "monitor_process")
    if running:
        # The pinned Compose service has no healthcheck. API scrape evidence is separate.
        require(observed.status == "running" and observed.bindings == bindings, "monitor_not_running")
    else:
        require(observed.status in ("created", "exited"), "monitor_not_stopped")
        if observed.status == "exited":
            require(row["State"]["ExitCode"] == 0, "monitor_nonzero_exit")
    return observed


def validate_inventory(rows, network, config, images, run_id, treatment, ids, started_at,
                       *, tls_directory, config_source, inventory_complete, opposing_port_closed,
                       host_binding_verified, prom_volume=None):
    """Check complete running inventory; the core guard remains unchanged and is reused."""
    require(inventory_complete is True and opposing_port_closed is True
            and host_binding_verified is True, "monitor_inventory_provenance")
    names = expected_names(treatment)
    require(set(ids) == set(started_at) == names and len(set(ids.values())) == len(names),
            "monitor_expected_inventory")
    running = {}
    for row in rows:
        if not row["State"]["Running"]:
            continue
        label = row["Config"]["Labels"] or {}
        service = label.get("com.docker.compose.service")
        require(label.get("com.docker.compose.project") == PROJECT and service in names
                and service not in running, "monitor_unexpected_running_container")
        require(row["Id"] == ids[service] and row["State"]["StartedAt"] == started_at[service],
                "monitor_epoch_changed")
        running[service] = row
    require(set(running) == names, "monitor_missing_running_service")
    validate_network(network, running)
    # Explicitly check the real five-service network above; the old four-core predicate below
    # is only for the core subset and is not presented as complete network evidence.
    core = {n: running[n] for n in CORE}
    for name, row in core.items():
        validate_service(row, name, "B", run_id, images, config[name], running=True,
                         tls_directory=tls_directory, app_variant=APP_V3, gateway_variant=GATEWAY_V2)
    validate_runtime("B", run_id, tuple(normalize(r) for r in core.values()),
                     expected_images={n: images[n] for n in CORE},
                     network_member_ids=tuple(ids[n] for n in CORE), inventory_complete=True,
                     other_running_containers=0, opposing_port_closed=True,
                     host_binding_verified=True, lab_tls=True, app_variant=APP_V3,
                     gateway_variant=GATEWAY_V2)
    aliases = {n for n, row in running.items()
               if "openresty_gateway" in (row["NetworkSettings"]["Networks"][NETWORK].get("Aliases") or [])}
    require(aliases == {"gateway"}, "monitor_gateway_alias")
    if treatment == "ON":
        require(prom_volume is not None, "monitor_volume_missing")
        validate_prometheus(running["prometheus"], run_id, prom_volume, config_source,
                            running=True, expected_id=ids["prometheus"])
        check_attachments(rows, {prom_volume["Name"]: prom_volume},
                          {prom_volume["Name"]: ids["prometheus"]})
    else:
        require(prom_volume is None, "monitor_off_has_volume")
    return {"treatment": treatment, "container_ids": dict(ids), "started_at": dict(started_at),
            "network_membership_verified": True, "workload_authorized": False}


def epoch_seconds(value):
    require(isinstance(value, str), "monitor_scrape_timestamp")
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(stamp.tzinfo is not None, "monitor_scrape_timezone")
    return stamp.astimezone(timezone.utc).timestamp()


def number(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def scrape_observation(payload, *, acquired_at, epoch_start):
    """Parse a single /api/v1/targets response. Does not contact the endpoint."""
    require(number(acquired_at) and number(epoch_start) and acquired_at >= epoch_start,
            "monitor_scrape_capture_clock")
    require(payload.get("status") == "success", "monitor_targets_api")
    data = payload["data"]
    targets = data["activeTargets"]
    require(len(targets) == 1 and not data.get("droppedTargets"), "monitor_target_inventory")
    target = targets[0]
    require(target["labels"] == {"job": JOB, "instance": TARGET}
            and target["scrapeUrl"] == "http://" + TARGET + "/metrics"
            and target["scrapePool"] == JOB, "monitor_target_identity")
    require(target["health"] == "up" and target["lastError"] == "", "monitor_scrape_failed")
    stamp = epoch_seconds(target["lastScrape"])
    duration = target["lastScrapeDuration"]
    require(number(duration) and duration <= 5 and epoch_start <= stamp <= acquired_at
            and acquired_at - stamp <= 20, "monitor_scrape_stale")
    return {"scrape_s": stamp, "acquired_s": acquired_at, "duration_s": duration}


def scrape_coverage(observations, *, measurement_start, measurement_end, drain_end):
    require(all(number(x) for x in (measurement_start, measurement_end, drain_end))
            and measurement_end > measurement_start and drain_end >= measurement_end,
            "monitor_scrape_window")
    require(all(set(r) == {"scrape_s", "acquired_s", "duration_s"} for r in observations),
            "monitor_scrape_observation_schema")
    require(all(all(number(v) for v in r.values()) and r["scrape_s"] <= r["acquired_s"]
                and r["acquired_s"] - r["scrape_s"] <= 20 and r["duration_s"] <= 5
                for r in observations), "monitor_scrape_observation_values")
    times = sorted({r["scrape_s"] for r in observations})
    before = any(x < measurement_start and measurement_start - x <= 30 for x in times)
    during = [x for x in times if measurement_start <= x < measurement_end]
    after = any(drain_end <= x <= drain_end + 30 for x in times)
    # Frozen candidate: at least seven distinct samples within 120 seconds,
    # with gaps no larger than interval + timeout around the measurement window.
    preceding = [x for x in times if x < measurement_start]
    following = [x for x in times if x >= measurement_end]
    span = preceding[-1:] + during + following[:1]
    gaps = [b - a for a, b in zip(span, span[1:])]
    gap_ok = bool(preceding and following and gaps) and max(gaps) <= 20
    return {"before_measurement_observed": before, "measurement_distinct_scrapes": len(during),
            "post_drain_observed": after, "max_observed_gap_s": max(gaps) if gaps else None,
            "coverage_minimum_met": before and len(during) >= 7 and after and gap_ok,
            "continuous_scrape_coverage_verified": False, "workload_authorized": False}


def pair_summary(pair_id, off, on):
    """Compare validated run summaries; not a substitute for archive/client replay."""
    pairs = {row["pair_id"]: row for row in design()["pairs"]}
    require(pair_id in pairs, "monitor_pair")
    pair = pairs[pair_id]
    for treatment, run in (("OFF", off), ("ON", on)):
        validate_run_id(run["run_id"])
        require(run["pair_id"] == pair_id and run["treatment"] == treatment
                and run["schedule_sha256"] == pair["schedule_sha256"], "monitor_pair_identity")
        require(run["accounting_complete"] is True and run["full_offered_load"] is True
                and run["runtime_verified"] is True and run["resource_samples_valid"] is True
                and run["measurement_scheduled"] == 120, "monitor_pair_evidence_incomplete")
        require(type(run["measurement_successful"]) is int
                and 0 <= run["measurement_successful"] <= 120, "monitor_success_count")
        require(set(run["services"]) == expected_names(treatment), "monitor_pair_resources")
        for sample in run["services"].values():
            require(set(sample) == {"cpu_mean", "ram_mean_mib"}
                    and all(number(x) for x in sample.values()), "monitor_pair_resource_value")
        latency = run["latency_ms"]
        require(set(latency) == {"mean", "p50", "p95", "p99"}
                and all(v is None or number(v) for v in latency.values()), "monitor_pair_latency")
    require(off["run_id"] != on["run_id"] and off["matched_context"] == on["matched_context"]
            and bool(off["matched_context"]), "monitor_pair_context")
    ordered = {"OFF": off, "ON": on}
    first, second = (ordered[name] for name in pair["order"])
    require(all(number(r["start_s"]) and number(r["end_s"]) and r["start_s"] < r["end_s"]
                for r in (first, second)) and first["end_s"] <= second["start_s"],
            "monitor_pair_order")
    require(on["scrape_coverage_minimum_met"] is True and off["scrape_coverage_minimum_met"] is None,
            "monitor_pair_scrape_evidence")
    values = {}
    for key in ("mean", "p50", "p95", "p99"):
        a, b = off["latency_ms"][key], on["latency_ms"][key]
        # If either arm fails a request, keep availability but avoid survivor-only comparisons.
        values[key] = b - a if a is not None and b is not None and (
            off["measurement_successful"] == on["measurement_successful"] == 120) else None

    def total(run, key):
        return sum(v[key] for v in run["services"].values())

    return {"pair_id": pair_id, "latency_on_minus_off_ms": values,
            "goodput_on_minus_off_rps": (on["measurement_successful"] - off["measurement_successful"]) / 120,
            "cpu_on_minus_off_docker_pct": total(on, "cpu_mean") - total(off, "cpu_mean"),
            "ram_on_minus_off_mib": total(on, "ram_mean_mib") - total(off, "ram_mean_mib"),
            "prometheus_resource_mean": on["services"]["prometheus"],
            "experimental_validity": "pending_review", "workload_authorized": False}


def aggregate_pairs(rows):
    require(len(rows) == 3 and {r["pair_id"] for r in rows} == {p["pair_id"] for p in design()["pairs"]},
            "monitor_pair_set_incomplete")
    result = {}
    keys = ("goodput_on_minus_off_rps", "cpu_on_minus_off_docker_pct", "ram_on_minus_off_mib")
    for name in keys + tuple("latency_" + k for k in ("mean", "p50", "p95", "p99")):
        vals = [r[name] if name in keys else r["latency_on_minus_off_ms"][name[8:]] for r in rows]
        result[name] = {"n": sum(v is not None for v in vals),
                        "median": median(vals) if None not in vals else None,
                        "min": min(vals) if None not in vals else None,
                        "max": max(vals) if None not in vals else None}
    return {"pairs": 3, "statistics": result, "experimental_validity": "pending_review",
            "workload_authorized": False}


if __name__ == "__main__":
    import json
    value = design()
    sources = verify_source_files(Path(__file__).resolve().parents[3])
    print(json.dumps({**value, "design_sha256": digest(value),
                      "source_fingerprints_lf": sources}, indent=2))
