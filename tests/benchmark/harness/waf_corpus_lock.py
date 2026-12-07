"""Prepare a source-pinned, author-reviewed WAF diagnostic corpus; no execution."""

import argparse
from collections import Counter
import hashlib
import html
import json
from pathlib import Path
import subprocess
from urllib.parse import unquote


ROOT = Path(__file__).resolve().parents[3]
CANDIDATE = ROOT / "tests/benchmark/corpus/waf_independent_candidate.json"
CANDIDATE_SHA = "46d8dc67684ed451a0946d982bfa2d63734551d31ea2e45d7416c27784fd03ac"
CONTEXTS = ("query", "form", "json", "multipart")
EXCLUDED = {"SQLI-05", "SQLI-06", "SQLI-09", "SQLI-10"}
BLOBS = {
    "nginx/lua/waf_sqli_xss.lua": "0b8f4eae473939165acc28839d5b9ba1ad45949e",
    "nginx/lua/waf_multipart.lua": "8c641e743cb015216be47b438aacd366614932de",
    "nginx/tests/fixtures/waf_benign_corpus.json": "27de63f692f4a632c64b376c4d7f628e9358d27f",
    "nginx/tests/fixtures/waf_attack_corpus.json": "275acfd5fe25e209de0e887a4d11ca9413a6051d",
    "nginx/tests/fixtures/waf_context_controls.json": "227f5b5ae2306a45f601313caf85266f57ac8202",
    "nginx/tests/test_waf_normalization.lua": "53d267fd50bb6876d63851eb07cd4465a300dd41",
    "nginx/tests/test_waf_inspection_safety.lua": "e36d3ea290461f0a33d314de27cfbfa3b7db7ad0",
    "nginx/tests/test_waf_multipart_auth.lua": "f2fd0f0320f89f91a9df3dac1a0985fd0e2b9905",
    "nginx/tests/test_waf_multipart_parser.lua": "bff5d536fa1c7b09881a78fe574becea6145a38f",
    "nginx/tests/test_waf_multipart_compatibility.py": "3f86d7069f7d752cad4eb7bf1e727c9e24f88c0d",
    "nginx/tests/test_waf_multipart_compatibility.sh": "44911daf34204c2de5bbbd1026766fd08e941b6d",
    "nginx/tests/test_waf_reputation_isolation.lua": "d0d67ae460b826bb7ef2096e74545c7595c37cb0",
    "nginx/tests/test_waf_resource_budget.lua": "ea31f496b114f8d65b36074618a2fd29627c01b8",
    "nginx/tests/test_waf_sqli_xss.lua": "468f9ff72266f594e00c017a9f79b8984a496a7c",
}


def require(condition, reason):
    if not condition:
        raise SystemExit(f"DENIED: {reason}")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True, timeout=15).strip()


def normalized(text):
    return " ".join(html.unescape(unquote(unquote(text))).casefold().split())


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def target(case):
    context = case["context"]
    request = case["request"]
    key = "q" if context == "query" else "note"
    fields = request[context]
    if context == "multipart":
        fields = fields["text"]
    require(set(fields) == {key}, "unexpected_field_layout")
    value = fields[key]
    require(isinstance(value, str) and 0 < len(value.encode()) <= 8192, "invalid_text")
    require("\r" not in value and "\n" not in value, "unsupported_multiline_text")
    require(request["uri"] == "/waf-fixture/", "fixture_uri")
    require(request["method"] == ("GET" if context == "query" else "POST"), "fixture_method")
    require(set(request) == {"method", "uri", context}, "unexpected_request_fields")
    return value


def prepare(candidate, previous_values, inline_sources):
    require(candidate["status"] == "DRAFT_NOT_AUTHORIZED", "candidate_status")
    cases = candidate["cases"]
    require(len(cases) == 160 and len({c["id"] for c in cases}) == 160, "candidate_count")
    retained = []
    excluded = []
    overlaps = []
    for case in cases:
        value = target(case)
        if case["template_id"] in EXCLUDED:
            excluded.append(case["id"])
            continue
        folded = normalized(value)
        require(bool(folded), "empty_normalized_text")
        if folded in previous_values or any(folded in source for source in inline_sources):
            overlaps.append(case["id"])
        retained.append({**case, "label_status": "author_reviewed_contextual"})
    require(not overlaps, "literal_overlap:" + ",".join(overlaps))
    require(len(excluded) == 16, "exclusion_count")
    counts = Counter((c["context"], c.get("expected_class", "benign")) for c in retained)
    expected = Counter({(ctx, label): n for ctx in CONTEXTS
                        for label, n in (("benign", 20), ("sqli", 6), ("xss", 10))})
    require(counts == expected, "quota_mismatch")
    require(len({json.dumps(c["request"], sort_keys=True) for c in retained}) == 144,
            "duplicate_request")
    return retained, excluded


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
                    newline="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--approve-contextual-labels", action="store_true")
    parser.add_argument("--verify-lock", action="store_true")
    args = parser.parse_args()
    if args.verify_lock:
        output = args.output.resolve()
        receipt = json.loads((output / "lock.json").read_bytes())
        inputs = output / "inputs"
        actual = {p.relative_to(inputs).as_posix(): digest(p.read_bytes())
                  for p in sorted(inputs.rglob("*")) if p.is_file()}
        require(receipt["kind"] == "contextual_author_heldout_lock", "lock_kind")
        require(receipt["candidate_sha256"] == CANDIDATE_SHA, "lock_candidate")
        require(actual == receipt["input_sha256"], "input_hash_mismatch")
        print("LOCK INPUT VERIFICATION: PASS")
        return
    require(args.approve_contextual_labels, "operator_label_approval_required")
    raw = CANDIDATE.read_bytes()
    require(digest(raw) == CANDIDATE_SHA, "candidate_hash")
    previous_values = set()
    inline_sources = []
    source_hashes = {}
    for path, blob in BLOBS.items():
        require(git("hash-object", path) == blob, "source_blob:" + path)
        data = (ROOT / path).read_bytes()
        source_hashes[path] = digest(data)
        if "/fixtures/" in path:
            for case in json.loads(data)["cases"]:
                previous_values.update(normalized(v) for v in strings(case["request"]))
        elif path.startswith("nginx/tests/"):
            inline_sources.append(normalized(data.decode("utf-8")))
    retained, excluded = prepare(json.loads(raw), previous_values, inline_sources)
    output = args.output.resolve()
    require(not output.exists() and not output.is_relative_to(ROOT), "output_not_new_external")
    output.mkdir(parents=True, exist_ok=False)
    inputs = output / "inputs"
    (inputs / "lua").mkdir(parents=True)
    for name in ("waf_sqli_xss.lua", "waf_multipart.lua"):
        data = (ROOT / "nginx/lua" / name).read_bytes()
        require(digest(data) == source_hashes["nginx/lua/" + name], "source_changed")
        (inputs / "lua" / name).write_bytes(data)
    harness = Path(__file__).with_name("waf_held_out.lua")
    (inputs / harness.name).write_bytes(harness.read_bytes())
    write_json(inputs / "corpus.json", {
        "schema_version": 1, "corpus_id": "asg-contextual-holdout-v1",
        "evaluation_mode": "held_out", "status": "LOCKED_CONTEXTUAL",
        "cases": retained,
    })
    # Self-checks use previously reviewed regression inputs, not held-out cases.
    controls = []
    old = json.loads((ROOT / "nginx/tests/fixtures/waf_attack_corpus.json").read_bytes())
    values = {"sqli": old["cases"][0]["request"]["query"]["q"],
              "xss": old["cases"][16]["request"]["query"]["q"], "benign": "Synthetic control"}
    for context in CONTEXTS:
        for label, value in values.items():
            request = {"method": "GET" if context == "query" else "POST", "uri": "/waf-fixture/"}
            fields = {"q" if context == "query" else "note": value}
            request[context] = ({"text": fields, "file_name": "fixture.txt", "file_text": "fixture"}
                                if context == "multipart" else fields)
            controls.append({"id": f"CONTROL-{len(controls) + 1}", "context": context,
                             "label": "benign" if label == "benign" else "attack",
                             "expected_class": label, "request": request})
    write_json(inputs / "controls.json", {
        "schema_version": 1, "corpus_id": "asg-excluded-regression-controls-v1",
        "evaluation_mode": "control", "status": "CONTROL_ONLY", "cases": controls,
    })
    hashes = {p.relative_to(inputs).as_posix(): digest(p.read_bytes())
              for p in sorted(inputs.rglob("*")) if p.is_file()}
    write_json(output / "lock.json", {
        "kind": "contextual_author_heldout_lock", "git_head": git("rev-parse", "HEAD"),
        "candidate_sha256": CANDIDATE_SHA, "source_git_blobs": BLOBS,
        "source_sha256": source_hashes, "input_sha256": hashes, "excluded_ids": excluded,
        "count": 144, "benign": 80, "sqli": 24, "xss": 40,
        "literal_overlap_check": "PASS", "family_independence": False,
        "detector_executed": False,
    })
    print(json.dumps({"kind": "contextual_author_heldout_lock", "output": str(output),
                      "counts": {"benign": 80, "sqli": 24, "xss": 40},
                      "corpus_sha256": hashes["corpus.json"], "detector_executed": False}, indent=2))


if __name__ == "__main__":
    main()
