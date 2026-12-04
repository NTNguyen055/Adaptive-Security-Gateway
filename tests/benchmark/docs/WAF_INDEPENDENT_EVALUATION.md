# Independent WAF Evaluation — Corpus Candidate

Date: 2026-12-04. Status: DRAFT / NOT AUTHORIZED FOR DETECTOR EXECUTION.

## 1. Evidence and exclusion inventory

Repository: `NTNguyen055/Adaptive-Security-Gateway`.
Read-only review at `0d4edcc6727cc276171744f2bd9d65108d55916b`.
The three fixture Git blob hashes matched the operator's local output.
The SHA-256 values below are operator-reported local fingerprints, not independently
recomputed from a byte-for-byte checkout.

| Fixture | Rows | Git blob |
| --- | ---: | --- |
| waf_benign_corpus.json | 74 | `27de63f692f4a632c64b376c4d7f628e9358d27f` |
| waf_attack_corpus.json | 32 | `275acfd5fe25e209de0e887a4d11ca9413a6051d` |
| waf_context_controls.json | 9 | `227f5b5ae2306a45f601313caf85266f57ac8202` |

Local SHA-256 fingerprints in the same order:

```text
4006a95a3f4ef532f890cea5580a451430d6fd7cd06299c60337023bc37409dc
28875a6de19db42095a295f92ac0bc36a81eaf108e07d5894064611bb60fe101
226a48305d955dceaf7dd8112f1e177bae45fd8bcb3310d43a8fef08d4b785ae
```

These 115 rows comprise 61 benign gates, 40 positive controls, 11 policy probes,
and 3 coverage-only cases. They are excluded from independent scoring.
The original regression aggregate may count a different subset; do not conflate them.

Additional exclusion sources under `nginx/tests/` (Git blob fingerprints):

| Source | Blob |
| --- | --- |
| test_waf_normalization.lua | `53d267fd50bb6876d63851eb07cd4465a300dd41` |
| test_waf_inspection_safety.lua | `e36d3ea290461f0a33d314de27cfbfa3b7db7ad0` |
| test_waf_multipart_auth.lua | `f2fd0f0320f89f91a9df3dac1a0985fd0e2b9905` |
| test_waf_multipart_parser.lua | `bff5d536fa1c7b09881a78fe574becea6145a38f` |
| test_waf_multipart_compatibility.py | `3f86d7069f7d752cad4eb7bf1e727c9e24f88c0d` |
| test_waf_multipart_compatibility.sh | `44911daf34204c2de5bbbd1026766fd08e941b6d` |
| test_waf_reputation_isolation.lua | `d0d67ae460b826bb7ef2096e74545c7595c37cb0` |
| test_waf_resource_budget.lua | `ea31f496b114f8d65b36074618a2fd29627c01b8` |
| test_waf_sqli_xss.lua | `468f9ff72266f594e00c017a9f79b8984a496a7c` |

The additional suites were reviewed through fixture-relevant excerpts, not a complete
history audit. Older commits and all inline values still need semantic overlap review.
Known regression patterns include SQL boolean comparisons, UNION, quoted comments,
script tags, image/SVG event handlers and script URIs. A transport change alone does
not constitute a new independent semantic template.

## 2. Proposed stratified candidate

File: `tests/benchmark/corpus/waf_independent_candidate.json`.

| Context | Benign | SQLi | XSS | Total |
| --- | ---: | ---: | ---: | ---: |
| Query | 20 | 10 | 10 | 40 |
| Form | 20 | 10 | 10 | 40 |
| JSON | 20 | 10 | 10 | 40 |
| Multipart text | 20 | 10 | 10 | 40 |
| Total | 80 | 40 | 40 | 160 |

Manually authored synthetic examples with no personal data. No detector was executed
when constructing or structurally checking the candidate. The same 10 SQLi and 10 XSS
candidate templates occur in each transport. This matched-context design tests transport
coverage but induces dependence; 80 attack rows are only 20 distinct attack templates.
Broad SQLi/XSS mechanisms overlap the development corpus. Template-level independence
has NOT been established. Labels describe a hypothetical vulnerable sink, not evidence
that a real Django endpoint is vulnerable or that an attack would execute.

Candidate labels must be reviewed before scoring. In particular, clause fragments require
an appropriate SQL query context; event handlers and script-string fragments require the
specified browser sink. Ambiguous examples should be excluded or placed into policy probes.
No post-result selection or tuning is allowed under the held-out claim.

## 3. Candidate integrity (not a freeze)

SHA-256 of candidate JSON:

```text
46d8dc67684ed451a0946d982bfa2d63734551d31ea2e45d7416c27784fd03ac
```

Structural checks performed: 160 rows, unique IDs and serialized requests, exact context
and label quotas, 20 attack template IDs. The JSON is UTF-8, LF, two-space indentation,
and at most 120 characters per line. Semantic deduplication and independent label review
are pending. Do not interpret these structural checks as detection acceptance.

## 4. Harness readiness

The existing `nginx/tests/test_waf_sqli_xss.lua` only accepts `mixed` and `attack_only`.
Mixed mode requires all four groups, including probes and coverage-only cases.
Its body-read guards omit multipart in some branches. Add an explicit held-out mode and
verify required text inspection using existing inspection instrumentation or a focused
fixture assertion. A body read alone does not prove every field was inspected.

The candidate deliberately uses unsupported `held_out_candidate` mode and lives outside
regression fixtures. Do not rename it to `mixed` or run the detector to preview its scores.
After review, freeze approved labels, exact corpus bytes and detector/dependency hashes.
Report binary detection separately from class attribution and enforcement, and report
incomplete inspection outside the confusion matrix. Run only the isolated resty harness
with network disabled; no browser or backend execution is intended.

## 5. Remaining gates

- Review candidate template overlap and hypothetical sink labels, with an independent
  reviewer if available; if not, report the evaluation as author-created held-out.
- Revise quota before lock if defensible nonduplicate templates are unavailable.
- Accept held-out harness on regression controls without revealing candidate outcomes.
- Lock approved corpus and detector/dependency fingerprints, then run isolated evaluation.
- Preserve raw outcomes even when the detector misses cases.

This is not an ML training dataset. Protocol freeze for main performance experiments
still requires source-to-image provenance, the scheduler amendment, correlation scope
resolution, and independent evidence backup. No workload is authorized by this document.
