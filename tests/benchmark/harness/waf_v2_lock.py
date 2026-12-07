"""Prepare reviewed v2 evaluation inputs offline; never execute the detector."""

import argparse
from collections import Counter
import json
from pathlib import Path
import shutil

from waf_corpus_lock import BLOBS, CANDIDATE, CANDIDATE_SHA, CONTEXTS, ROOT
from waf_corpus_lock import digest, git, normalized, require, strings, target, write_json

V2 = "66608bd53fef1b98da844efc784c765f3c9a9b970398f817f35a5b150bc76478"
SNAPSHOT = {
    "controls.json": "37a7522ec78a6a283001e3110a515e1812dd125b5af49b4655d8214c7968709b",
    "corpus.json": "1c1d9bb04296b1974941db3c6c66aae3ed685e0925b57fd42bbd7d3045e79e1b",
    "lua/waf_multipart.lua": "2503ae75d305b5da4ac898df265fee923c96ee9400242f0ce59b8e3fa18a5ff7",
    "lua/waf_sqli_xss.lua": V2,
    "waf_held_out.lua": "e07cff8f4ddee96082b074c362ce1cc48029f0fcd196250c2720e50be1e821e6",
}
BENIGN = ROOT / "tests/benchmark/corpus/waf_v2_benign_candidate.json"


def hashes(folder):
    return {p.relative_to(folder).as_posix(): digest(p.read_bytes())
            for p in sorted(folder.rglob("*")) if p.is_file()}


def read(path):
    return json.loads(path.read_bytes())


def case_for(context, value, label, template, index):
    field = {"q" if context == "query" else "note": value}
    if context == "multipart":
        field = {"text": field, "file_name": "fixture.txt", "file_text": "fixture"}
    case = {
        "id": f"WAF-{2000 + index}",
        "context": context,
        "template_id": template,
        "label": "benign" if label == "benign" else "attack",
        "expected_class": label,
        "request": {"uri": "/waf-fixture/", "method": "GET" if context == "query" else "POST",
                    context: field},
    }
    target(case)
    return case


def prepare(benign, review, excluded, inline):
    require(review.get("status") == "REVIEWED", "external_review_required")
    require(all(isinstance(review.get(k), str) and review[k].strip()
                for k in ("reviewer", "review_date")), "review_identity")
    require(review.get("benign_reviewed") is True, "benign_review_required")
    require(review.get("semantic_overlap_reviewed") is True, "semantic_review_required")
    templates = review["templates"]
    require(Counter(t["label"] for t in templates) == {"sqli": 10, "xss": 5}, "attack_quota")
    require(len({t["template_id"] for t in templates}) == 15, "duplicate_template")
    require(len({(t["source_url"], t["source_revision"], t["source_case_id"])
                 for t in templates}) == 15, "duplicate_source_case")
    seen = set()

    def check(value, ident):
        require(isinstance(value, str), "invalid_text:" + ident)
        folded = normalized(value)
        require(bool(folded) and folded not in seen and folded not in excluded
                and not any(folded in source for source in inline), "literal_overlap:" + ident)
        seen.add(folded)

    for t in templates:
        require(t.get("approved") is True, "unapproved:" + t["template_id"])
        require(all(isinstance(t.get(k), str) and t[k].strip() for k in
                    ("source_url", "source_revision", "source_case_id", "hypothetical_sink",
                     "review_reason", "value")), "incomplete_provenance:" + t["template_id"])
        check(t["value"], t["template_id"])
    require(set(benign["contexts"]) == set(CONTEXTS), "benign_contexts")
    cases = []
    for ctx in CONTEXTS:
        values = benign["contexts"][ctx]
        require(len(values) == 15, "benign_quota:" + ctx)
        for i, value in enumerate(values, 1):
            ident = f"BENIGN-V2-{ctx.upper()}-{i:02d}"
            check(value, ident)
            cases.append(case_for(ctx, value, "benign", ident, len(cases) + 1))
        for t in templates:
            cases.append(case_for(ctx, t["value"], t["label"], t["template_id"], len(cases) + 1))
    require(len(cases) == 120, "total_quota")
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--regression", type=Path)
    parser.add_argument("--review", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--verify-lock", action="store_true")
    args = parser.parse_args()
    out = args.output.resolve()
    if args.verify_lock:
        receipt = read(out / "lock.json")
        require(receipt["kind"] == "external_source_contextual_v2", "lock_kind")
        require(hashes(out / "inputs") == receipt["input_sha256"], "input_hash_mismatch")
        require(digest((ROOT / "nginx/lua/waf_sqli_xss.lua").read_bytes()) == V2,
                "local_detector_changed")
        require(receipt["input_sha256"]["lua/waf_sqli_xss.lua"] == V2, "detector_hash")
        require(digest((out / "review.json").read_bytes()) == receipt["review_sha256"],
                "review_hash")
        print("V2 LOCK INPUT VERIFICATION: PASS")
        return
    require(args.regression and args.review, "regression_and_review_required")
    require(not out.exists() and not out.is_relative_to(ROOT), "output_not_new_external")
    source = args.regression.resolve() / "inputs"
    require(hashes(source) == SNAPSHOT, "regression_snapshot_changed")
    require(digest((ROOT / "nginx/lua/waf_sqli_xss.lua").read_bytes()) == V2, "local_detector_changed")
    require(digest(CANDIDATE.read_bytes()) == CANDIDATE_SHA, "v1_candidate_changed")
    excluded = {normalized(v) for c in read(CANDIDATE)["cases"] for v in strings(c["request"])}
    excluded.update(normalized(v) for c in read(source / "controls.json")["cases"]
                    for v in strings(c["request"]))
    inline = []
    for name, blob in BLOBS.items():
        if name == "nginx/lua/waf_sqli_xss.lua":
            continue
        require(git("hash-object", name) == blob, "source_blob:" + name)
        if "/fixtures/" in name:
            excluded.update(normalized(v) for c in read(ROOT / name)["cases"]
                            for v in strings(c["request"]))
        elif name.startswith("nginx/tests/"):
            inline.append(normalized((ROOT / name).read_text(encoding="utf-8")))
    review = read(args.review)
    cases = prepare(read(BENIGN), review, excluded, inline)
    harness = (source / "waf_held_out.lua").read_text(encoding="utf-8")
    old = "#corpus.cases == (control and 12 or 144)"
    require(harness.count(old) == 1, "unexpected_harness_contract")
    out.mkdir(parents=True, exist_ok=False)
    shutil.copytree(source, out / "inputs")
    write_json(out / "inputs/corpus.json", {"schema_version": 1, "corpus_id": "asg-contextual-v2",
               "evaluation_mode": "held_out", "status": "LOCKED_CONTEXTUAL", "cases": cases})
    (out / "inputs/waf_held_out.lua").write_text(harness.replace(old, old.replace("144", "120")),
                                                 encoding="utf-8", newline="\n")
    write_json(out / "review.json", review)
    write_json(out / "lock.json", {"kind": "external_source_contextual_v2", "git_head": git("rev-parse", "HEAD"),
               "input_sha256": hashes(out / "inputs"), "review_sha256": digest((out / "review.json").read_bytes()),
               "benign_candidate_sha256": digest(BENIGN.read_bytes()), "prior_snapshot_sha256": SNAPSHOT,
               "counts": {"benign": 60, "sqli": 40, "xss": 20}, "attack_templates": 15,
               "family_independence": False, "detector_executed": False})
    print("V2 CONTEXTUAL CORPUS LOCKED: 120; detector_executed=false")


if __name__ == "__main__":
    main()
