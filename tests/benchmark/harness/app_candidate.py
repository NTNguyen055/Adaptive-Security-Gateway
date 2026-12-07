"""Read-only qualification of the reviewed Static v3 App and local evidence."""

from collections import Counter
import hashlib
import json

from e1_evidence import safe_file
from safety_guards import (
    APP_LOCAL, APP_V3, GATEWAY_V2_ID, HEX64, app_identity, require,
)
from safety_state import _safe_existing_directory


BUILD_FOLDER = "frontend-app-image-v3"
PROJECT_NAME = "asg-static-v3-smoke-20261205101114"
SOURCE_REVISION = "82cfbbb2797110583b8affe4cbcc9016afc73153"
V2_ID = "sha256:49ff8208d5e0e8f8cdbafbd447f60c72d58e8beb92e12106d3248f9d7959f916"
HTTP_HARNESS = "qualify_frontend_http_v3.py"
BROWSER_HARNESS = "qualify_frontend_browser_v3.py"
HTTP_SHA = "fee864ea698f3a7d6ff11c65b5209bf5584f3b0854cfc017867f2aa7245e59ad"
BROWSER_SHA = "02b5b6b0b26e59f56292250039e32f6f8be88de44674f886651560c62c91d4c7"
PARITY = "source-image-parity.json"
HTTP = PROJECT_NAME + "/http-qualification.json"
BROWSER_DIR = PROJECT_NAME + "/browser-qualification/"
BROWSER = BROWSER_DIR + "browser-qualification.json"
SCREENSHOTS = frozenset(BROWSER_DIR + role + "-" + page + ".png"
                        for role in ("admin", "doctor") for page in ("dashboard", "sidebar"))
EVIDENCE_FILES = frozenset({"source-commit.txt", "candidate-image-id.txt", HTTP_HARNESS,
                            BROWSER_HARNESS, PARITY, HTTP, BROWSER}) | SCREENSHOTS
GROUPS = {"negative_control": 1, "removed_original": 293, "historical_manifest": 5,
          "retained_css_js": 46, "new_font_original": 3, "new_font_manifest": 3,
          "public_page": 5, "health_after": 1}
BROWSER_CHECKS = frozenset({"login_post", "dashboard", "font_faces", "font_icons", "dropdown",
                            "sidebar", "native_table", "profile_form", "password_form",
                            "logout_post", "logout_session", "woff2_network", "css_js_network",
                            "removed_references", "javascript", "font_decode_console", "mixed_content"})
ORIGIN = "https://localhost:28444"
MEDIA = ORIGIN + "/media/media/profile_pic/smoke-avatar.png"
EXTERNAL_LIMIT = "External resources blocked by lab policy"
MEDIA_LIMIT = "FE-07: synthetic avatar HTTP 404"


def app_receipt(digests):
    ref, identity = app_identity(APP_V3)
    return {"kind": "qualified_app_candidate", "variant": APP_V3,
            "image_ref": ref, "image_id": identity, "parent_image_id": app_identity(APP_LOCAL)[1],
            "source_revision": SOURCE_REVISION, "runtime_source_parity": 222,
            "http_checks": 357, "browser_checks": 34, "smoke_project": PROJECT_NAME,
            "qualification": "PASS_WITH_LIMITATIONS", "evidence_sha256": digests}


def digest(value):
    return hashlib.sha256(value).hexdigest()


def digest_shape(value):
    return isinstance(value, str) and HEX64.fullmatch(value) is not None


def validate_app_receipt(receipt):
    """Validate exact receipt shape without rewriting or re-reading historical evidence."""
    require(isinstance(receipt, dict), "app_receipt_invalid")
    hashes = receipt.get("evidence_sha256")
    require(isinstance(hashes, dict) and set(hashes) == EVIDENCE_FILES
            and all(digest_shape(value) for value in hashes.values()), "app_receipt_digests")
    require(hashes[HTTP_HARNESS] == HTTP_SHA and hashes[BROWSER_HARNESS] == BROWSER_SHA,
            "app_harness_digest")
    require(receipt == app_receipt(hashes), "app_receipt_identity")


def verify_parity(data):
    require(data.get("source_commit") == SOURCE_REVISION
            and data.get("candidate_image_id") == app_identity(APP_V3)[1]
            and data.get("algorithm") == "SHA-256" and data.get("status") == "PASS"
            and all(data.get(key) == 222 for key in ("expected_files", "actual_files", "matched_files"))
            and all(data.get(key) == [] for key in ("missing_files", "unexpected_files", "hash_mismatches")),
            "app_parity_identity")
    hashes = data.get("source_hashes")
    require(isinstance(hashes, dict) and hashes == data.get("image_hashes") and len(hashes) == 222
            and all(digest_shape(value) for value in hashes.values()), "app_parity_hashes")
    static = {name for name in hashes if name.startswith("docappsystem/static/")}
    templates = {name for name in hashes if name.startswith("docappsystem/templates/")
                 and name.endswith(".html")}
    require(len(static) == 187 and len(templates) == 35 and static | templates == set(hashes)
            and all("datatable" not in name.lower() and ".." not in name.split("/") for name in hashes),
            "app_parity_inventory")


def verify_http(data, parity_sha):
    require(data.get("source_commit") == SOURCE_REVISION
            and data.get("image_id") == app_identity(APP_V3)[1]
            and data.get("predecessor_image_id") == V2_ID and data.get("project") == PROJECT_NAME
            and data.get("base_url") == "http://127.0.0.1:28001"
            and data.get("parity_evidence_sha256") == parity_sha
            and digest_shape(data.get("container_id")), "app_http_identity")
    require(data.get("summary") == {key: {"passed": n, "total": n} for key, n in GROUPS.items()},
            "app_http_summary")
    results = data.get("results")
    require(isinstance(results, list) and len(results) == 357, "app_http_count")
    require(Counter(row["group"] for row in results) == GROUPS
            and len({row["path"] for row in results}) == len(results), "app_http_inventory")
    for row in results:
        absent = row["group"] in ("negative_control", "removed_original", "historical_manifest")
        status = 404 if absent else 200
        actual = row["actual"]
        require(row["pass"] is True and row["expected_status"] == actual.get("status") == status,
                "app_http_probe_failed")
        if row["group"] in ("retained_css_js", "new_font_original", "new_font_manifest"):
            require(digest_shape(row.get("expected_sha256"))
                    and row["expected_sha256"] == actual.get("sha256")
                    and actual.get("content_encoding") == "identity"
                    and actual.get("content_type") in row["expected_content_types"], "app_http_asset_hash")
    historical = data.get("historical_manifest")
    require(isinstance(historical, dict) and len(historical) == 5
            and {"/static/" + path for path in historical.values()} ==
            {row["path"] for row in results if row["group"] == "historical_manifest"},
            "app_http_historical_inventory")


def verify_browser(data, http, http_sha):
    identity = data["identity"]
    require(data.get("source_commit") == SOURCE_REVISION and data.get("project") == PROJECT_NAME
            and data.get("origin") == ORIGIN and data.get("channel") == "msedge"
            and data.get("http_evidence_sha256") == http_sha and not data.get("run_error")
            and identity["app"] == {"container": http["container_id"], "image": app_identity(APP_V3)[1]}
            and identity["gateway"]["image"] == GATEWAY_V2_ID
            and digest_shape(identity["gateway"]["container"]) and digest_shape(identity["tls_sha256"]),
            "app_browser_identity")
    roles = data.get("roles")
    require(isinstance(roles, list) and [row["role"] for row in roles] == ["admin", "doctor"],
            "app_browser_role_inventory")
    for row in roles:
        require(row.get("automated_status") in ("PASS", "PASS_WITH_LIMITATIONS")
                and "execution_error" not in row and set(row["checks"]) == BROWSER_CHECKS
                and all(value is True for value in row["checks"].values())
                and all(row.get(key) == [] for key in ("page_errors", "unexpected_http_errors",
                                                       "unexpected_console_errors")), "app_browser_checks")
        allowed = {EXTERNAL_LIMIT} | ({MEDIA_LIMIT} if row["role"] == "doctor" else set())
        limits = row.get("known_limitations")
        require(isinstance(limits, list) and set(limits) <= allowed
                and (bool(limits) == (row["automated_status"] == "PASS_WITH_LIMITATIONS")),
                "app_browser_limitations")
        media = row.get("known_media_404")
        require(isinstance(media, list) and (not media or row["role"] == "doctor")
                and all(item["url"] == MEDIA and item["status"] == 404 and item["type"] == "image"
                        for item in media), "app_browser_media_scope")
        require(bool(media) == (MEDIA_LIMIT in limits) and bool(row.get("external_blocked")) ==
                (EXTERNAL_LIMIT in limits), "app_browser_limit_accounting")


def verify_app_evidence(root):
    """Read the exact local reports and hash them; no network or evidence mutation."""
    folder = _safe_existing_directory(root / BUILD_FOLDER)
    _safe_existing_directory(folder / PROJECT_NAME)
    _safe_existing_directory(folder / BROWSER_DIR)
    data = {name: safe_file(folder / name).read_bytes() for name in sorted(EVIDENCE_FILES)}
    hashes = {name: digest(raw) for name, raw in data.items()}
    require(data["source-commit.txt"].decode("utf-8").strip() == SOURCE_REVISION
            and data["candidate-image-id.txt"].decode("utf-8").strip() == app_identity(APP_V3)[1],
            "app_build_identity")
    receipt = app_receipt(hashes)
    validate_app_receipt(receipt)
    verify_parity(json.loads(data[PARITY]))
    http = json.loads(data[HTTP])
    verify_http(http, hashes[PARITY])
    verify_browser(json.loads(data[BROWSER]), http, hashes[HTTP])
    require(all(data[name].startswith(b"\x89PNG\r\n\x1a\n") for name in SCREENSHOTS),
            "app_screenshot_format")
    return receipt


def verify_app_candidate(docker, root):
    """Pin exact tag mappings, parent layer lineage and the qualified local reports."""
    receipt = verify_app_evidence(root)
    images = []
    for variant in (APP_LOCAL, APP_V3):
        ref, identity = app_identity(variant)
        rows = docker.inspect("image", "inspect", ref)
        require(len(rows) == 1 and rows[0]["Id"] == identity, "app_image_changed")
        images.append(rows[0])
    parent, candidate = images
    config = candidate["Config"]
    require(config["User"] == "appuser" and (config.get("Labels") or {}).get(
        "org.opencontainers.image.revision") == SOURCE_REVISION, "app_candidate_image_config")
    base, layers = parent["RootFS"]["Layers"], candidate["RootFS"]["Layers"]
    require(isinstance(base, list) and bool(base) and isinstance(layers, list)
            and len(layers) > len(base) and layers[:len(base)] == base, "app_candidate_lineage")
    return receipt
