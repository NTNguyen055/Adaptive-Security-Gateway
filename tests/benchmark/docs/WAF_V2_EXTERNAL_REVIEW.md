# WAF v2 — External-source contextual evaluation

Status: candidate, not authorized. No ASG detector result was used in selecting new inputs.
The 60 benign texts are newly authored synthetic candidates. The 15 external attack template
slots must be populated and reviewed before the corpus can be locked; the supplied JSON is
not a completed attack corpus. Do not fill slots by selecting examples based on ASG outputs.

## Review contract

- Suggested upstream source: OWASP CRS v4.29.0, `tests/regression/tests/` (SQLi and XSS groups).
  https://github.com/coreruleset/coreruleset/tree/v4.29.0/tests/regression/tests
- Retain original upstream revision, test identifier, source URL and original source evidence.
  Check licensing and attribution before redistribution. A positive CRS rule test is not by itself
  sufficient attack ground truth. Reject ambiguous, multi-field, non-text and malformed cases.
- Record the decoded, nonempty single text-field value (not a whole HTTP request), a hypothetical
  vulnerable sink and the independent reason for the label. Do not execute values at a backend.
- Review against all 160 original candidates, all three P0.6 fixtures, inline suites and controls.
  Reject repeated literal or encoding-only variants of existing examples; document family overlap.
  Source identities and reviewer declarations are recorded but not independently authenticated.
- Approve all 60 benign texts as benign in the intended context. Set `benign_reviewed` and
  `semantic_overlap_reviewed` true only after review. Fill reviewer/date, every template's metadata,
  and `approved: true`, then set `status` to `REVIEWED`. Do not claim independent human review if
  the author performs it. Preserve the review file outside Git if it includes restricted content.
- 10 SQLi + 5 XSS templates are reused across query, form, JSON and multipart; 60 distinct benign
  values (15 per context) complete 120 rows. Report template-level dependence explicitly.

## Execution

The lock script reuses `waf_corpus_lock.py` validators and the exact v2 remediation input snapshot.
It leaves the original evidence and source files unchanged, adapting only the fixed corpus count
in a private copy of the evaluation harness. It checks normalized literal overlap, not semantic
independence, and does not verify the truth of reviewer-supplied labels or external source URLs.
Run only the existing isolated OpenResty container workflow against the new snapshot, with no
network, read-only inputs and the same pinned engine image. Run 12 old controls first, then 120
reviewed cases once. Preserve all FP, FN, UNKNOWN and class/state results; controls excluded from
metrics. Save source revision, upstream selection evidence, lock, results, stderr and checksums.
The resulting metrics describe this sample, not production prevalence or exploitability.
