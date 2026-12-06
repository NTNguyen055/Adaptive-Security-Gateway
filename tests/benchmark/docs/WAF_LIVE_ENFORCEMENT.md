# WAF v2 live enforcement acceptance

## Scope

B-only functional integration, not a performance experiment or additional independent
holdout. Use the qualified incremental WAF v2 image and the existing guarded benchmark
lifecycle. The Development stack is temporarily stopped and restored by exact container IDs;
the log lifecycle scheduled task is temporarily disabled and restored. The benchmark DB
fixture is preserved, with fresh owned Redis, Gateway logs and audit volumes. No volume
removal, Redis flush, image retag or AWS traffic. Do not run another generator concurrently.

The explicit approval is limited to five sequential, non-mutating GET controls to the
reviewed local homepage, plus the existing health probe and container health/metrics
operations. The homepage ignores the query parameter. The runner reads existing case IDs
from the immutable WAF source checkpoint, never from CLI-supplied payloads. No redirects,
retries, browser execution, credential guessing, DB writes or k6 workload. Stop sending
controls after an unexpected HTTP result. The performance authorization gate stays closed.

| ID | Source case | Expected HTTP | Terminal reason |
| --- | --- | ---: | --- |
| LIVE-01 | benign control | 200 | none |
| LIVE-02 | WAF-101 (known SQLi) | 403 | waf_sqli |
| LIVE-03 | WAF-1021 (known SQLi remediation regression) | 403 | waf_sqli |
| LIVE-04 | WAF-117 (known XSS) | 403 | waf_xss |
| LIVE-05 | benign control after blocks | 200 | none |

The original known corpus and holdout counts are not changed by these repetitions.
This integration covers the main route/query context, not every parser, route, or client.

## Execution (Windows Git Bash)

Run from repository root after offline unit regression. Verify the exact intended predecessor
batch; no automatic selection is supported.

```bash
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/waf_live_enforcement.py \
    --approve-live-integration \
    --predecessor-batch 20261204T065845Z-4e29ad6fc9484a2a
```

Admission verifies the existing evidence seals, image identity, TLS material, development
inventory, ports, idle generator, scheduler state, disk and resource headroom. Each control
uses chain/IP verification and the exact certificate pin. A fresh resource admission sample
is taken before each control (and after the sequence); this is not a continuous load watchdog.

## Acceptance

- Five response IDs joined uniquely to schema 3 terminal records; three WAF 403 responses
  must have no upstream response time, correct reason and security-policy provenance.
- Three corresponding schema 1 restricted audit events, no benign audit events, no additional
  audit events, no event-issued ban. Retain the raw audit only as restricted lab evidence.
- Security counter deltas: SQLi block +2 and XSS block +1. Behavioral main arrivals and size
  samples at least five, 2xx completions at least two, 4xx completions exactly three,
  observation errors delta zero. Allow extra successful background health probes.
- Exact access/audit field sets and absence of the synthetic privacy marker in those two
  streams and metric snapshots. This does NOT certify Nginx error logs, application logs,
  every possible payload encoding, or all privacy properties.
- Read-only namespace counts before/after in the same Redis epoch: risk:v1, legacy and
  authorized ban keys and manual blacklist membership count all zero. This is a bounded
  before/after observation, not proof that no transient writes ever occurred.
- Canonical fixture unchanged, clean shutdown, both ports closed, exact Development restoration,
  inner B and outer batch SHA256SUMS verified. `workload_authorized` remains false.

The runner writes a new batch directory under `D:/ASG-Benchmark`; no old evidence is overwritten.
A successful B-only receipt is adoptable as a predecessor by the existing guarded pilot runner,
without representing it as a paired A/B result. An adverse HTTP result stops further controls;
if normal shutdown/restore succeeds, archive a failed report. Infrastructure failures retain
the cooperative lock and preserve evidence; the runner only stops already validated owned
containers. Do not retry, delete the lock, remove volumes, or start services manually without
reviewing the failure inventory. Live acceptance remains an operator review decision.

## BENCH-EXEC-16: corrected acceptance of closed evidence

The original batch `20261204T134336Z-14956ace16c840b2`, Group B run
`20261204T134353Z-3ca8efdd20844975`, completed all five HTTP controls and restored
Development. Its original evaluator rejected empty JSON upstream timing for
blocked requests (`live_block_reached_upstream`). Keep both original seals and
its FAIL summary unchanged. The corrected evaluator accepts an empty string or
`-` for blocked requests and requires numeric nonnegative timing for benign
requests. A separate receipt records the reviewed correction, not a new live run.

From the repository root, after applying the receipt patch and passing the unit
suite, execute once:

```bash
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/waf_live_acceptance.py \
    --approve-correction --batch 20261204T134336Z-14956ace16c840b2
```

The receipt is written exclusively in the sibling evidence directory
`waf-live-acceptance-20261204T134336Z-14956ace16c840b2`, with its own
`acceptance.json` and `SHA256SUMS`. It binds the batch and B seals, the original
and corrected evaluator fingerprints (LF normalized), the qualified candidate,
TLS pin, Redis epoch, exact corrected report and original failure reason.
It requires the original three empty upstream timings to reproduce the error.
No other failed batch is eligible. A receipt is not a performance authorization.
Do not overwrite a failed or partial receipt directory; retain it for review.

Verify receipt adoption against the actual stopped runtime with:

```bash
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/pilot_runner.py \
    --verify-image-transition \
    --predecessor-batch 20261204T134336Z-14956ace16c840b2
```

The existing predecessor checks remain mandatory (exact container and startup
identity, stopped status, ownership, mounts, fixture, TLS, unique Redis epochs,
Development restoration). The corrected receipt is recomputed from sealed input
on adoption; ordinary successful integration receipts keep their original path.
The correction does not start services, send HTTP, edit old evidence, or change
`WAF_V2_INTEGRATION_ACCEPTED`. Local SHA-256 seals are integrity records, not
signatures or independent authentication of the original experiment.
