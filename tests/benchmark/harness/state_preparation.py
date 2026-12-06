"""Offline preparation predicates and Compose override generation; no Docker actions."""

from dataclasses import dataclass
import re
from typing import Mapping

from safety_guards import (
    MIB, PROJECT, E1Plan, integer, require, validate_main_plan, validate_plan, validate_run_id,
    validate_volume, volume_name,
)


REFERENCE_VOLUME = f"{PROJECT}_mysql_data"
VOLUME_KEYS = {
    "redis": "redis_data",
    "gateway_logs": "gateway_logs",
    "gateway_audit": "gateway_audit",
}


def disposable_purposes(arm: str) -> tuple[str, ...]:
    require(arm in ("A", "B"), "arm_not_allowed")
    return ("redis",) if arm == "A" else tuple(VOLUME_KEYS)


def compose_override(plan: E1Plan, run_id: str) -> dict:
    """JSON-compatible Compose document; no services, credentials or actions added."""
    (validate_main_plan if plan.purpose == "main" else validate_plan)(plan)
    validate_run_id(run_id)
    volumes = {}
    for purpose in disposable_purposes(plan.arm):
        key = VOLUME_KEYS[purpose]
        volumes[key] = {
            "name": volume_name(run_id, purpose),
            "driver": "local",
            "labels": {"asg.benchmark.run_id": run_id, "asg.benchmark.purpose": purpose},
        }
    return {"volumes": volumes}


def validate_new_volume_names(plan: E1Plan, run_id: str, *, existing_names: tuple[str, ...],
                              attached_names: tuple[str, ...], inventory_complete: bool) -> None:
    """Inputs must come from complete Docker inventory including stopped containers."""
    require(inventory_complete is True, "volume_inventory_incomplete")
    expected = {entry["name"] for entry in compose_override(plan, run_id)["volumes"].values()}
    require(not expected.intersection(existing_names) and not expected.intersection(attached_names),
            "run_volume_conflict")


def validate_reference_volume(volume: Mapping) -> None:
    require(volume.get("Name") == REFERENCE_VOLUME and volume.get("Driver") == "local"
            and volume.get("Scope") == "local" and volume.get("Options") in ({}, None),
            "reference_volume_mismatch")
    labels = volume.get("Labels")
    require(type(labels) is dict and labels.get("com.docker.compose.project") == PROJECT
            and labels.get("com.docker.compose.volume") == "mysql_data"
            and not any(key.startswith("asg.benchmark.") for key in labels),
            "reference_volume_ownership_mismatch")


def validate_created_volumes(plan: E1Plan, run_id: str, volumes: Mapping[str, Mapping]) -> None:
    """Check post-creation inspect records, not a proposed configuration."""
    expected = compose_override(plan, run_id)["volumes"]
    require(set(volumes) == set(expected), "created_volume_inventory_mismatch")
    for purpose in disposable_purposes(plan.arm):
        key = VOLUME_KEYS[purpose]
        validate_volume(volumes[key], run_id, purpose, compose_key=key)


@dataclass(frozen=True)
class RedisState:
    run_id: str
    ping: str
    loading: int
    aof_enabled: int
    aof_last_write_status: str
    maxmemory: int
    maxmemory_policy: str
    appendfsync: str
    # Exact key counts from complete INFO keyspace and explicit DB0/DB1 checks.
    key_counts: Mapping[int, int]
    # Future adapter checks known health key without exporting key names or values.
    db1_health_key_only: bool


def validate_redis_state(state: RedisState, *, previous_run_ids: tuple[str, ...],
                         expected_run_id: str | None = None) -> None:
    """Before app: require empty DBs. After app: same epoch, only health cache allowed."""
    require(type(state.run_id) is str and re.fullmatch(r"[a-f0-9]{40}", state.run_id) is not None,
            "redis_run_id_invalid")
    require(state.run_id not in previous_run_ids, "redis_epoch_reused")
    require(state.ping == "PONG" and integer(state.loading, 0, 0)
            and integer(state.aof_enabled, 1, 1) and state.aof_last_write_status == "ok",
            "redis_not_ready")
    require(integer(state.maxmemory, 128 * MIB, 128 * MIB)
            and state.maxmemory_policy == "noeviction" and state.appendfsync == "everysec",
            "redis_configuration_mismatch")
    counts = state.key_counts
    require(isinstance(counts, Mapping) and 0 in counts and 1 in counts
            and all(integer(db, 0, 1023) and integer(count, 0, 2**63 - 1)
                    for db, count in counts.items()), "redis_keyspace_incomplete")
    require(all(count == 0 for db, count in counts.items() if db != 1),
            "unexpected_redis_security_state")
    if expected_run_id is None:
        require(counts[1] == 0, "redis_not_fresh")
    else:
        require(state.run_id == expected_run_id, "redis_epoch_changed")
        require(counts[1] == 0 or (counts[1] == 1 and state.db1_health_key_only is True),
                "unexpected_redis_cache_state")
