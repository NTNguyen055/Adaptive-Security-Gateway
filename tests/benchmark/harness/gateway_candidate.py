"""Read-only qualification of the exact WAF v2 candidate and its local evidence."""

import hashlib
import re

from e1_evidence import safe_file
from evidence_manifest import inventory
from safety_guards import GATEWAY_V1, GATEWAY_V2, HEX64, gateway_identity, require
from safety_state import _safe_existing_directory


BUILD_FOLDER = "waf-v2-image-build"
SOURCE_REVISION = "a6bee40328e5dc839e855d2e90899fbc086fdd2f"
DETECTOR_SHA = "66608bd53fef1b98da844efc784c765f3c9a9b970398f817f35a5b150bc76478"
BUILD_FILES = frozenset({
    "source-commit.txt", "base-image-id.txt", "image-id.txt", "build/Dockerfile",
    "build/waf_sqli_xss.lua", "build.log", "provenance.log", "provenance-recheck.log",
})
PROVENANCE_MARKERS = (
    "SOURCE CHECKPOINT IDENTITY: PASS",
    "IMAGE IDENTITIES: PASS",
    "BASE FILESYSTEM LAYERS: PASS",
    "IMAGE PROVENANCE LABELS: PASS",
    "COMMITTED DETECTOR IDENTITY: PASS",
    "RUNTIME SOURCE PARITY: 47/47",
    "SOURCE-TO-IMAGE PROVENANCE: PASS",
)


def candidate_receipt(manifest_sha256):
    ref, identity = gateway_identity(GATEWAY_V2)
    return {"kind": "qualified_gateway_candidate", "variant": GATEWAY_V2,
            "image_ref": ref, "image_id": identity, "parent_image_id": gateway_identity(GATEWAY_V1)[1],
            "source_revision": SOURCE_REVISION, "detector_sha256": DETECTOR_SHA,
            "runtime_source_parity": 47, "evidence_manifest_sha256": manifest_sha256}


def validate_candidate_receipt(receipt):
    require(isinstance(receipt, dict), "candidate_receipt_invalid")
    digest = receipt.get("evidence_manifest_sha256")
    require(isinstance(digest, str) and HEX64.fullmatch(digest) is not None,
            "candidate_manifest_digest_invalid")
    require(receipt == candidate_receipt(digest), "candidate_receipt_identity")


def verify_build_evidence(root):
    """Accept the exact eight-file GNU sha256sum manifest, including binary mode markers."""
    folder = _safe_existing_directory(root / BUILD_FOLDER)
    manifest = safe_file(folder / "SHA256SUMS").read_bytes()
    declared = {}
    for line in manifest.decode("ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64}) [ *]([A-Za-z0-9_./-]+)", line)
        require(match is not None, "candidate_manifest_shape")
        digest, name = match.groups()
        require(name in BUILD_FILES and name not in declared, "candidate_manifest_inventory")
        declared[name] = digest
    require(set(declared) == BUILD_FILES, "candidate_manifest_inventory")
    require(inventory(folder) == declared, "candidate_evidence_checksum")

    def text(name):
        return safe_file(folder / name).read_text(encoding="utf-8").strip()

    require(text("source-commit.txt") == SOURCE_REVISION
            and text("base-image-id.txt") == gateway_identity(GATEWAY_V1)[1]
            and text("image-id.txt") == gateway_identity(GATEWAY_V2)[1]
            and declared["build/waf_sqli_xss.lua"] == DETECTOR_SHA, "candidate_evidence_identity")
    lines = text("provenance-recheck.log").splitlines()
    require(all(lines.count(marker) == 1 for marker in PROVENANCE_MARKERS),
            "candidate_provenance_not_accepted")
    paths = [line[5:] for line in lines if line.startswith("PASS /")]
    require(len(paths) == len(set(paths)) == 47 and not any(line.startswith("FAIL ") for line in lines),
            "candidate_provenance_accounting")
    require(safe_file(folder / "SHA256SUMS").read_bytes() == manifest, "candidate_manifest_changed")
    return candidate_receipt(hashlib.sha256(manifest).hexdigest())


def verify_candidate(docker, root):
    """Do not build, pull, start or retag. Pin both tag-to-ID mappings and recorded lineage."""
    receipt = verify_build_evidence(root)
    rows = {}
    for variant in (GATEWAY_V1, GATEWAY_V2):
        ref, identity = gateway_identity(variant)
        result = docker.inspect("image", "inspect", ref)
        require(len(result) == 1 and result[0]["Id"] == identity, "gateway_image_changed")
        rows[variant] = result[0]
    parent, candidate = rows[GATEWAY_V1], rows[GATEWAY_V2]
    labels = candidate["Config"]["Labels"] or {}
    require(labels.get("org.opencontainers.image.revision") == SOURCE_REVISION
            and labels.get("org.opencontainers.image.version") == "benchmark-waf-v2"
            and labels.get("asg.benchmark.parent-image") == receipt["parent_image_id"],
            "candidate_image_labels")
    base_layers = parent["RootFS"]["Layers"]
    candidate_layers = candidate["RootFS"]["Layers"]
    require(isinstance(base_layers, list) and bool(base_layers)
            and isinstance(candidate_layers, list) and candidate_layers[:-1] == base_layers,
            "candidate_image_lineage")
    return receipt
