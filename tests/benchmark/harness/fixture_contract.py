"""Deterministic E1 logical fixture. No database or filesystem mutations."""

import hashlib
import json
import random

from safety_guards import SafetyError, require


FIXTURE_ID = "asg-synthetic-v1"
SEED = 20261203
COUNTS = {
    "Specialization": 4,
    "CustomUser": 12,
    "DoctorReg": 12,
    "Page": 1,
    "Appointment": 0,
}


def expected_fixture() -> dict:
    """Stable logical identities; seed only determines specialization assignment."""
    specializations = [f"Synthetic Specialty {index:02d}" for index in range(1, 5)]
    assignment = specializations * 3
    random.Random(SEED).shuffle(assignment)
    users = []
    doctors = []
    for index, specialization in enumerate(assignment, 1):
        username = f"asg_synthetic_doctor_{index:02d}"
        users.append({
            "username": username,
            "email": f"{username}@example.invalid",
            "first_name": "Synthetic",
            "last_name": f"Doctor {index:02d}",
            "user_type": "2",
            "profile_pic": "media/profile_pic/asg-synthetic.png",
            "is_active": True,
            "is_staff": False,
            "is_superuser": False,
            "password_usable": False,
            "last_login_present": False,
            "groups": [],
            "user_permissions": [],
        })
        doctors.append({
            "username": username,
            "specialization": specialization,
            "mobilenumber": f"DUMMY{index:05d}",
        })
    return {
        "fixture_id": FIXTURE_ID,
        "seed": SEED,
        "Specialization": [{"sname": name} for name in specializations],
        "CustomUser": users,
        "DoctorReg": doctors,
        "Page": [{
            "pagetitle": "ASG Synthetic Clinic",
            "address": "Synthetic address - laboratory only",
            "aboutus": "Fictional clinic for controlled benchmark experiments.",
            "email": "clinic@example.invalid",
            "mobilenumber": "DUMMY00000",
        }],
        "Appointment": [],
    }


def canonical_bytes(document: dict) -> bytes:
    """Canonical JSON: sorted keys and logical row order, no implicit type conversion."""
    require(type(document) is dict, "fixture_not_object")
    require(set(document) == {"fixture_id", "seed", *COUNTS}, "fixture_schema_mismatch")
    ordered = dict(document)
    try:
        for model in COUNTS:
            rows = document[model]
            require(type(rows) is list and all(type(row) is dict for row in rows),
                    "fixture_rows_invalid")
            ordered[model] = sorted(rows, key=lambda row: json.dumps(
                row, sort_keys=True, ensure_ascii=True, allow_nan=False))
        return json.dumps(ordered, sort_keys=True, ensure_ascii=True,
                          separators=(",", ":"), allow_nan=False).encode("ascii")
    except (ValueError, TypeError, OverflowError):
        raise SafetyError("fixture_serialization_failed") from None


def fixture_digest(document: dict) -> str:
    return hashlib.sha256(canonical_bytes(document)).hexdigest()


def validate_fixture(document: dict) -> dict:
    """Require exact logical content, not counts alone; return minimized evidence."""
    require(canonical_bytes(document) == canonical_bytes(expected_fixture()),
            "fixture_content_mismatch")
    return {"fixture_id": FIXTURE_ID, "seed": SEED, "counts": dict(COUNTS),
            "sha256": fixture_digest(document)}


if __name__ == "__main__":
    print(json.dumps(validate_fixture(expected_fixture()), indent=2, sort_keys=True))
