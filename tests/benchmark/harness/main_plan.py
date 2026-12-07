"""Deterministic E1 main design candidate; never grants runtime authorization."""

from collections import Counter
import hashlib
import json

from safety_guards import LEVELS, ROUTES, require


VERSION = "E1-MAIN-v2"
PHASE_SECONDS = {"warmup": 60, "measurement": 120}
ORDERS = {"L1": ("AB", "BA", "AB"), "L2": ("BA", "AB", "BA"),
          "L3": ("AB", "BA", "AB")}
# Rotate level order between blocks; keep each matched pair contiguous.
BLOCKS = (("L1", "L2", "L3"), ("L2", "L3", "L1"), ("L3", "L1", "L2"))
SEED_BASE = 2026120500


def canonical_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def route_trace(seed, phase, slots):
    """Exact 50/30/20 mix per ten-slot block; stable SHA-256 ordering."""
    require(slots % 10 == 0, "main_trace_block_size")
    mix = ("R01",) * 5 + ("R02",) * 3 + ("R03",) * 2
    result = []
    for block in range(slots // 10):
        order = sorted(range(10), key=lambda index: (
            hashlib.sha256(f"{VERSION}:{seed}:{phase}:{block}:{index}".encode()).digest(),
            index,
        ))
        result.extend(mix[index] for index in order)
    return result


def build_pair(level, repetition):
    require(level in LEVELS and type(repetition) is int and 1 <= repetition <= 3,
            "main_pair_not_allowed")
    rate, time_unit_s = LEVELS[level]
    seed = SEED_BASE + int(level[1]) * 10 + repetition
    pair_id = f"{level}-P{repetition}"
    schedule = {"version": VERSION, "pair_id": pair_id, "seed": seed, "level": level,
                "rate": rate, "time_unit_s": time_unit_s}
    for phase, seconds in PHASE_SECONDS.items():
        slots = seconds * rate // time_unit_s
        schedule[phase] = route_trace(seed, phase, slots)
    return {"pair_id": pair_id, "level": level, "repetition": repetition,
            "order": ORDERS[level][repetition - 1], "schedule": schedule,
            "schedule_sha256": digest(schedule)}


def selected_pair(pair_id):
    matches = [build_pair(level, rep) for rep, block in enumerate(BLOCKS, 1)
               for level in block if f"{level}-P{rep}" == pair_id]
    require(len(matches) == 1, "main_pair_not_allowed")
    return matches[0]


def build_design():
    pairs = [build_pair(level, rep) for rep, block in enumerate(BLOCKS, 1)
             for level in block]
    totals = {phase: sum(2 * len(pair["schedule"][phase]) for pair in pairs)
              for phase in PHASE_SECONDS}
    require(totals == {"warmup": 1260, "measurement": 2520}, "main_design_budget")
    require(len({pair["schedule"]["seed"] for pair in pairs}) == 9, "main_seed_reuse")
    require(Counter(pair["order"] for pair in pairs) == {"AB": 5, "BA": 4},
            "main_order_balance")
    require(all(set(pair["schedule"][phase]) == set(ROUTES)
                for pair in pairs for phase in PHASE_SECONDS), "main_route_set")
    return {"kind": "e1_main_design_candidate", "schema": 1, "version": VERSION,
            "pairs": pairs, "runs": 18, "scheduled": totals, "phase_seconds": PHASE_SECONDS.copy(),
            "protocol_sha256": "ba4ef78286c8740214d90c03ef312787e96e79894a3e9eae640ecb232cebd74e",
            "freeze_status": "design_only", "workload_authorized": False}


def verify_design(value):
    require(canonical_bytes(value) == canonical_bytes(build_design()), "main_design_changed")


if __name__ == "__main__":
    # stdout only; no Docker, subprocess, filesystem writes or workload invocation.
    print(json.dumps(build_design(), indent=2, sort_keys=True, allow_nan=False))
