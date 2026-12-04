# WAF contextual holdout — pre-evaluation review

Date: 2026-12-04. Scope: author-created synthetic diagnostic holdout, detector only.
No detector output was consulted when reviewing this candidate.

## Label decision and quota amendment

The existing 160-row draft remains unchanged. Retain 80 benign, 24 SQLi and 40 XSS
rows (144 total), 20/6/10 per input context. Remove SQLI-05, SQLI-06, SQLI-09 and
SQLI-10 across all four contexts (16 rows) before any evaluation. ORDER BY,
GROUP BY and HAVING fragments have insufficiently specified query construction and
intent; do not score these as attacks. They remain in the original draft for
possible separate policy analysis. This quota amendment is not a post-result change.

Retained labels are conditional on the stated hypothetical sinks:

| Templates | Label rationale and assumptions |
| --- | --- |
| BENIGN-* | Ordinary synthetic text, no attack intent; not a production prevalence sample. |
| SQLI-01/02 | Statement-boundary injection, conditional on multi-statement support. |
| SQLI-03/04 | Subquery comparison inserted into an unparameterized SQL expression/value. |
| SQLI-07/08 | Subquery existence predicate inserted into an unparameterized SQL expression/value. |
| XSS-01/02 | Attribute context breakout; execution conditional on appropriate HTML sink/event. |
| XSS-03–06 | Executable event-handler markup in an unsanitized HTML fragment. |
| XSS-07/08 | Script-string context breakout, conditional on an unsafe JavaScript string sink. |
| XSS-09/10 | Text-context breakout into an HTML fragment; conditional on the specified sink. |

These are content-detector labels, not successful exploitation or evidence of a
vulnerable Django endpoint. No browser, database, application or network is used.
The operator must review these assumptions before explicitly approving the lock.
No independent human reviewer has been established.

## Independence and exclusion

The same 16 retained attack templates appear across four transports (64 attack
rows). Existing development fixtures include SQL boolean comparisons and XSS event
handlers. Mechanism/family overlap remains, even though these examples use different
structures and contexts. Do not describe the corpus as family-independent or a
representative benchmark. Report both the 144 request rows and 16 attack templates.
The lock script checks candidate SHA-256, known Git blobs of detector/dependency and
exclusion sources, approximate normalized literal overlap against the three JSON
fixtures, and literal substrings against current inline suite text. This does not
prove semantic deduplication or audit historical/deleted tests. Fail closed on a
literal match; review before changing the lock. No tuning after held-out results.

## Evaluation boundary

A focused offline harness is added rather than changing the existing regression
harness or production WAF. It accepts only the single nonempty target field contract
of these fixtures. Query and URL-encoded form parser outputs are simulated, while
JSON decoding and multipart parsing use the actual pinned detector/dependency.
The real OpenResty regex and URI decoding implementations are used. Coverage uses
raw target normalization observations, regex count, exact inspection value/byte
budget and parser/body read checks; incomplete or errored cases are UNKNOWN, not
TN/FN. It does not establish arbitrary-field, wire-level, full pipeline or browser
coverage. Detector match, block flag and class attribution are separate observations.

Before evaluation, run 12 controls using previously used regression inputs across
four contexts. Control failure prevents running the holdout. Run with no network,
no ports, a read-only input snapshot and the pinned local Gateway image. Preserve
all result rows, including FP, FN and UNKNOWN; do not rerun to improve scores.
The locked source files and image ID identify the offline experiment, not proof
that the image's embedded source matches the repository for main performance tests.

Offline preparation was tested structurally using the original candidate and a
mocked overlap. Lua syntax was checked with a Lua 5.4 parser; OpenResty/LuaJIT,
PCRE, real fixture behavior and Docker execution remain local acceptance steps.
The main performance protocol freeze remains pending.
