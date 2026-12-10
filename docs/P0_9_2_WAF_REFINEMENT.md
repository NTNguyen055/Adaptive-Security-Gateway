# P0.9.2 — WAF False Negative & False Positive Refinement

- **Date:** 2026-12-10
- **Disposition:** SCOPED REVIEW COMPLETE; residual findings OPEN; owner acceptance pending.
- **Branch:** `feature/p0.9-rule-based-refinement`
- **Local checkpoint (operator-reported):** `ab90e4651f3a3b7dd7e9b48a2f07ea4352e36f56`
- **GitHub source reviewed:** `ac797ac9760250719d3f93ba22710f87618f7dc5`

This consolidated report replaces the initial P0.9.2 working report. It records a
no-detector-change scope decision, not a claim of improved accuracy or complete
remediation. The proposed acceptance requires owner approval and local source
identity confirmation. It does not authorize live workloads or deployment.

## 1. Research scope

Retain bounded WAF inspection, credential privacy, mandatory denials, request
isolation and fault handling. Preserve the historical Rule-Based baseline
`v0.1.0-rule-based-baseline` and all locked evaluation evidence. Do not add a
parallel WAF, another parser or a new benchmark harness merely to increase
coverage counts. Any future detector change requires justification, existing
regression gates and an independent evaluation appropriate to the revised design.

## 2. Historical evidence inherited from P0.7

Source: `docs/P0_7_RULE_BASED_SECURITY_BENCHMARK_ACCEPTANCE_2026-12-07.md`, section 3.1.

| Evaluation | TP | TN | FP | FN | Recall | Observed FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| v1 holdout before remediation | 40 | 80 | 0 | 24 | 62.50% | 0/80 |
| v2 known regression on v1 corpus | 64 | 80 | 0 | 0 | 100% | 0/80 |
| v2 independent contextual holdout | 48 | 60 | 0 | 12 | 80% | 0/60 |

The v2 holdout recorded 90% accuracy, 100% observed precision and 88.89% F1.
The 60 attack rows represent 15 templates in four contexts; 12/15 templates
were detected. Repeated contexts are not independent attack mechanisms. The
v1 corpus became known development regression data after remediation. No
population false positive rate, exploitability or production prevalence follows.

| Finding | Historical evidence | Disposition |
| --- | --- | --- |
| WAF-EVAL-01 | Remediated in P0.7 | Retain evidence |
| WAF-EVAL-02 | 4 SQLi FN rows | OPEN; residual detector limitation |
| WAF-EVAL-03 | 8 XSS FN rows | OPEN; residual detector limitation |
| Policy probes | 4 diagnostic matches | Retain context-dependent observations |
| Parser consistency | JSON duplicate keys LAST_WINS | Diagnostic; cross-layer proof absent |

Do not tune against the locked v2 holdout and subsequently claim a fresh
independent estimate from it. Preserve original results, including all FN/FP.

## 3. Inherited final regression

P0.9.1 final evidence was operator-reported. A recount of the first log confirms
564 successful mandatory cases across 24 completed suites, then a source-load
harness failure. The retry completed 17 cases in one suite. The last log recorded
159 cases across five suites and seven invocations. Thus 740 successful cases,
30 suites and 32 successful invocations in aggregate, plus one failed invocation.
The original harness error was not reproduced; its cause remains unknown.

| WAF regression scope | Mandatory PASS |
| --- | ---: |
| Inspection safety | 21 |
| Multipart/auth | 17 |
| Multipart parser | 21 |
| Normalization | 18 |
| Resource budget | 11 |
| Reputation isolation | 8 |
| Benign fixture | 62 |
| Attack fixture | 32 |
| Context controls | 7 |
| Total | 197 |

The three detector fixtures contain 101 mandatory classified/control rows:
61 benign gates and 40 positive controls, all successful in this known suite.
Fourteen other rows are diagnostic/coverage-only. The observed 0/61 benign
rejections and 40/40 control matches are not independent population estimates.
Do not combine these counts with historical holdout results for an accuracy claim.
No fresh test execution was performed for this P0.9.2 review.

## 4. Source identity and architecture

| GitHub source path | Git blob |
| --- | --- |
| `nginx/lua/waf_sqli_xss.lua` | `39425880e73364331c78524e4559dfab908cf821` |
| `nginx/lua/waf_multipart.lua` | `8c641e743cb015216be47b438aacd366614932de` |
| `nginx/tests/fixtures/waf_benign_corpus.json` | `27de63f692f4a632c64b376c4d7f628e9358d27f` |
| `nginx/nginx.conf` | `bb4a7c0ca5ed7abf4d2dfa6d2198131dfcfc7909` |

The local commit is not independently fetched. The operator's P0.9.1 staging
inventory did not include these paths. Confirm locally before closing the scope.
The two existing Lua modules remain the WAF implementation; do not change
inspection budgets, credential protections or mandatory controls in this review.

## 5. Business-context and defense-in-depth review

Fixture metadata and the final regression identify WAF-050 (literal Unicode
escape), WAF-064/065/066 (technical literals) as diagnostic matches. WAF-067
was a diagnostic non-match; WAF-060–063 were credential-policy non-matches.
These are not mandatory business allow gates. The historical credential notes
refer to an earlier checkpoint; do not use them as current route documentation.
No broad field exemption or allowlist is justified by these diagnostics.

`docappsystem/dasapp/models.py` contains personal/contact fields and appointment
text including `additional_msg`, `remark`, `prescription` and `recommendedtest`.
Legitimate medical text, Unicode and ordinary punctuation require appropriate
business validation, safe rendering and privacy protection. Free-text fields
must not be exempted from WAF simply because they are legitimate business fields.

The previous lexical review of `views.py`, `userviews.py`, `docviews.py` and
`adminviews.py` found ORM and form access, and no direct `json.loads`,
`request.body`, `request.data`, raw SQL execution or `mark_safe` calls in those
files. `urls.py` contains a constant database health-check query.

Additional targeted lexical review at the pinned revision covered:

- `docappsystem/templates/appointment.html` and `profile.html`;
- `docappsystem/templates/doc/patient_appointment_details.html`;
- `docappsystem/templates/admin/patient_appointment_details.html`;
- `docappsystem/templates/user_appointment-details.html` and `search-appointment.html`;
- `docappsystem/static/assets/js/script.js` and `static/js/main.js`.

No `safe`/`safeseq` filter, explicit `autoescape off`, searched DOM HTML API
or template interpolation inside a script block was found in these selected
files. This is a lexical scan, not an end-to-end data-flow audit or proof of
safe rendering in all contexts. A broader scan exceeded the connector call
limit; only the successful targeted reads are counted. Keep parameterized data
access, contextual escaping, authorization and input validation independent
of detector results. Do not infer backend exploitability from detector FN.

The duplicate JSON-key diagnostic is retained. The inspected main views do not
establish a production parser disagreement. Do not add a second JSON parser
solely to change a diagnostic. Review parser consistency if JSON-consuming
endpoints are introduced or independently confirmed.

## 6. Refinement decision

No signature change is proposed on the evidence available in this checkpoint.
The historical holdout is not a fresh development dataset, and aggregate FN
counts do not justify claiming a corrected detector. There is no demonstrated
business requirement to allow the four diagnostic literals unconditionally.
This decision protects known controls and avoids arbitrary rule tuning; it
also means actual FN/FP improvement has NOT been established.

A future revised candidate must use a separately reviewed development set,
predeclared legitimate business expectations, independent labels and a fresh
locked evaluation. Preserve historical holdouts; report TP/TN/FP/FN and UNKNOWN
separately, both request and template units, with uncertainty and legitimate
user impact. Use the existing isolated evaluation infrastructure. No live
workload is authorized by this report. Do not treat detector decisions or HTTP
status as ground truth for ML.

## 7. Acceptance gates

| Gate | Disposition |
| --- | --- |
| WAF-R01 source and frozen evidence identity | GitHub reviewed; local check pending |
| WAF-R02 business-context review | Scoped static review complete |
| WAF-R03 justified detector change | No change proposed; refinement not demonstrated |
| WAF-R04 regression after change | Not applicable to no-change review; inherited evidence |
| WAF-R05 independent evaluation of revised candidate | NOT PERFORMED; no new candidate |
| WAF-R06 scientific reporting | Historical counts retained; no new accuracy estimate |
| WAF-R07 safety and privacy | Inherited contract evidence; no new runtime verification |

Proposed stage disposition: P0.9.2.1 and P0.9.2.2 reviewed; P0.9.2.3 no-change
scope decision; P0.9.2.4 inherited regression only, independent new evaluation
not performed; P0.9.2.5 owner scoped acceptance pending. Do not label P0.9.2
full technical refinement PASS or close WAF-EVAL-02/03.

## 8. Local closure and follow-up

Verify the current WAF source and fixture blobs against the reviewed revision,
confirm WAF paths and relevant configuration remain unchanged, and preserve the
P0.9.1 commit. Replace `docs/P0_9_2_WAF_REFINEMENT.md` with this report. The
owner may accept the reduced scope and commit the document only. No repeat of
unchanged suites is required merely for this review. If identities differ,
review the differences and run only the appropriate qualification before closure.

Recommended residual disposition: keep WAF-EVAL-02/03 in the research register;
revisit during P5 independent comparative evaluation, conditional on an adequate
new dataset and available time. This is a proposed scheduling decision, not
an assertion that ML fixes content-detector gaps. If the thesis requires new
WAF detection improvement before P0.9.3, the full refinement gate remains open.
P0.9.3 may proceed after owner acceptance of the scoped review. No repository,
production, Redis or configuration changes were performed by this review.
