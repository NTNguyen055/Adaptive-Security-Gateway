# P0.7.4 — WP2 Final Integration and WP3 E2-L Repeatability

Date: 2026-12-06

Status: implementation and offline tests; live execution pending.

## Scope

Preserve P1 (`20261206T090331Z-e8addae05cc74136`, run
`20261206T090349Z-8b89d6b506df42c9`, seal
`50db3e2d86f15a805df5fd490a79f04b1a190a06626306a5fbb3940f97144372`).
WP2's local read-only verification reported 22/22 tests, current ownership verified,
150/150 correlated responses, an empty stopped-volume audit source, and missing
baseline metric series. P1 remains historically INCOMPLETE; its planned-cohort
accounting is accepted with limitations. No old source or archive is edited.

The new runner supports only the already reviewed benign E2-L repetitions 2 and 3.
Each uses 150 read-only GET requests on the existing loopback lab, the canonical
repetition-specific route sequence, unchanged timing and VU budget, unchanged
security policy, TLS validation, resource watchdog, fixture and disposable state.
The two JS files differ from P1 in the repetition comment, design digest and route
sequence. No arbitrary target, abnormal cohort, retries or automatic progression.

## Design and integration

- `security_load_e2_repeat.py`: selects exactly P2 or P3. P2 pins P1's archive seal;
  P3 requires an explicit P2 batch ID and seal. Both verify the historical source
  chain, current image/container ownership, startup epochs, attachments, environment
  and development identity before mutation. P3 verifies its P2 predecessor link,
  closure, archived replay, audit receipt link and distinct Redis epoch.
- `security_load_e2_benign_p2.js`, `security_load_e2_benign_p3.js`: fixed benign
  schedules for the two canonical design candidates. No parameter for a URL or rate.
- `test_security_load_e2_repeat.py`: targeted offline regression for both schedules,
  native options, closure accounting and P2 handoff.

Lifecycle reuses `LiveQualification.arm`, `QualificationCollector`, existing
DevelopmentSession and watchdog. The native inspect check is performed before
acquiring the marker and repeated before measurement. The Windows admission floor
remains 1536 MiB; the VM floor remains 768 MiB. Docker capacity is unchanged.

After closing Benchmark services, Development is restored. The WP2 metadata-only
read captures `B/audit-source-receipt.json` before the new archive is sealed. The
receipt binds the stopped container and volume, size and digest; it never exports
raw audit. This is not proof of historical rotation completeness or full audit
coverage. An unavailable source remains UNAVAILABLE, not EMPTY.

The runner calls `review_bundle` to produce `replay-v2.json`. Clock origins and
boundary deviations are retained, missing metric endpoints remain null, and no
clock/metric epoch or peer topology proof is fabricated. The original nominal-end
check is diagnostic only. Request accounting is scoped to planned slot cohorts.
`ACCOUNTING_COMPLETE` means complete offered slot accounting, native consistency,
HTTP correlation and decision coverage, no transport errors or missing success
latency and no unmatched/duplicate terminals; it does not require every response to
be successful, nor does it certify temporal recovery, attack mitigation, metric
coverage, or audit completeness. Adverse outcomes must be reported. P3 will only
adopt a closed ACCOUNTING_COMPLETE P2 with verified local and USB seals. It will not
choose an archive automatically. The runner preserves failure evidence and the
marker on unverified closure. A sealed archive is not modified on backup failure.

## Local execution

Extract at repository root. Keep Development healthy, Benchmark stopped and E:
connected. Use the distinct checksum manifest, not the WP1 manifest. First run:

```bash
sha256sum -c SHA256SUMS_WP3 && \
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
python -m unittest discover -s tests/benchmark/unit \
  -p 'test_security_load_e2_repeat.py' -v
```

After all 17 tests pass, and with stable available RAM (prefer at least 3072 MiB
before starting; recommendation, not a changed threshold), explicitly run P2:

```bash
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
python tests/benchmark/harness/security_load_e2_repeat.py \
  --repetition 2 --approve-benign-only
```

Review the returned result, batch ID, seal, audit state, groups, clock, metrics,
restoration, USB verification and marker status. Do not run P3 if P2 is denied,
deferred or incomplete. Do not remove a retained marker or retry blindly. Only
after reviewing a closed P2, substitute its actual batch and seal for the two
shell variables and run P3 separately:

```bash
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
python tests/benchmark/harness/security_load_e2_repeat.py \
  --repetition 3 --approve-benign-only \
  --predecessor-batch "$P2_BATCH" --predecessor-seal "$P2_SEAL"
```

## Validation and next evaluation

17 targeted tests passed in the reconstructed harness. These use synthetic
request/native evidence and mocked identity checks. Both JS files passed Node
syntax checks; actual native inspect and Windows lifecycle are not tested here.
No historical files were edited. The cumulative local count remains 151 until the
new tests pass locally. A successful P2/P3 closure is still not a full temporal
validity certificate.

For E2-L consolidation compare each repetition independently, by planned cohort.
Report success/limit/block/reject/unknown counts, native completeness, latency
statistics and median/min/max across repetitions. Do not pool per-run percentiles
as if they were request-level quantiles. Do not add repeated replay as new requests.

WP3 security effectiveness: use existing authenticated WAF held-out results,
brute-force and rate-policy regression, terminal provenance and recorded defensive
traces. Keep offline decision coverage distinct from live mitigation under load.
E3-F/E3-M-S/E3-M-D live results and topology are not established by this package;
record them as not evaluated until appropriate evidence is available. Do not
reinterpret E2 legitimate traffic or synthetic traces as attack mitigation.
Monitoring ON/OFF, final consolidation and P0.8 acceptance remain open.
