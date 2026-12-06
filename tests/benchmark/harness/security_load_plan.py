"""Finite E2/E3 offline design candidate; never starts a generator or authorizes traffic."""

import hashlib
import json

from safety_guards import require
from security_load_evidence import LABELS, slot_index


VERSION = "E2-E3-POLICY-CANDIDATE-v1"
CELLS = ("E2-L", "E3-F", "E3-M-S", "E3-M-D")
REPETITIONS = (1, 2, 3)
PHASES = ("before", "event", "recovery")
ROUTE_BLOCK = ("R01",) * 5 + ("R02",) * 3 + ("R03",) * 2
# A deterministic, bounded design for the isolated lab only. No execution API.
EVENT_SECONDS = {"E2-L": 20, "E3-F": 60, "E3-M-S": 60, "E3-M-D": 60}
MAX_ATTEMPTS = 270
MAX_SCHEDULED_RPS = 3


def digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def route_at(seed, phase, cohort, index):
    """Stable 50/30/20 mix in every complete block of ten, without mutable RNG state."""
    block, offset = divmod(index, len(ROUTE_BLOCK))
    order = sorted(range(len(ROUTE_BLOCK)), key=lambda i: hashlib.sha256(
        f"{seed}:{phase}:{cohort}:{block}:{i}".encode("ascii")
    ).digest())
    return ROUTE_BLOCK[order[offset]]


def candidate(cell, repetition):
    require(cell in CELLS, "load_plan_cell")
    require(type(repetition) is int and repetition in REPETITIONS, "load_plan_repetition")
    # Both mixed cells deliberately share all timing/route choices; only peer mapping differs.
    family = "E3-M" if cell.startswith("E3-M-") else cell
    seed = f"{VERSION}:{family}:P{repetition}"
    duration = {"before": 60, "event": EVENT_SECONDS[cell], "recovery": 120}
    slots, timing, phase_bounds = [], [], {}
    elapsed_ms = 0
    for phase in PHASES:
        phase_ms = duration[phase] * 1000
        phase_bounds[phase] = {"start_ms": elapsed_ms, "end_ms": elapsed_ms + phase_ms}
        rate = MAX_SCHEDULED_RPS if phase == "event" else 0.5
        count = int(duration[phase] * rate)
        cohort_index = {name: 0 for name in LABELS}
        for i in range(count):
            cohort = "legitimate"
            if phase == "event" and cell != "E2-L":
                if cell == "E3-F" or i % 6 != 0:
                    cohort = "abnormal"
            peer = "P2" if cell == "E3-M-D" and cohort == "abnormal" else "P1"
            route = route_at(seed, phase, cohort, cohort_index[cohort])
            cohort_index[cohort] += 1
            slot_id = len(slots)
            slots.append({"slot_id": slot_id, "phase": phase, "cohort": cohort,
                          "label": LABELS[cohort], "route_id": route, "peer_group": peer})
            timing.append({"slot_id": slot_id,
                           "offset_ms": elapsed_ms + i * phase_ms // count})
        elapsed_ms += phase_ms
    slot_index(cell, slots)
    require(len(slots) <= MAX_ATTEMPTS, "load_plan_budget")
    # Timing is separate from the exact schema accepted by security_load_evidence.
    return {"kind": "security_load_design_candidate", "version": VERSION,
            "cell": cell, "repetition": repetition, "seed": seed,
            "phase_bounds_ms": phase_bounds, "slots": slots, "timing": timing,
            "slot_sha256": digest(slots), "planned_attempts": len(slots),
            "planned_duration_s": elapsed_ms // 1000,
            "topology_requirement": "distinct_verified" if cell == "E3-M-D" else "shared_verified",
            "topology_verified": False, "workload_authorized": False}


def validate_candidate(plan):
    """Exact canonical design equality, not admission. Any edited input is denied."""
    require(isinstance(plan, dict), "load_plan_shape")
    expected = candidate(plan.get("cell"), plan.get("repetition"))
    require(digest(plan) == digest(expected), "load_plan_changed")
    return digest(expected)


def inventory():
    """Small review summary with no network or filesystem operations."""
    result = []
    for repetition in REPETITIONS:
        for cell in CELLS:
            plan = candidate(cell, repetition)
            result.append({"cell": cell, "repetition": repetition,
                           "planned_attempts": plan["planned_attempts"],
                           "planned_duration_s": plan["planned_duration_s"],
                           "design_sha256": validate_candidate(plan),
                           "slot_sha256": plan["slot_sha256"]})
    return {"kind": "security_load_offline_design_inventory", "version": VERSION,
            "candidates": result, "planned_attempts": sum(r["planned_attempts"] for r in result),
            "distinct_peer_conditional": True, "workload_authorized": False}


if __name__ == "__main__":
    print(json.dumps(inventory(), indent=2))
