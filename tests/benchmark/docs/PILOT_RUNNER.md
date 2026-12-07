# E1 Pilot Runner — candidate integration

> **WAF v2 transition:** see [GATEWAY_IMAGE_TRANSITION.md](GATEWAY_IMAGE_TRANSITION.md).
> The original v1 pilot procedure below is retained for historical interpretation.
> Do not reprovision TLS or rerun the scheduler probe. Active preflight now requires
> an explicit sealed predecessor. The historical instructions below are not
> authorization to replay old batches.
>
> **App Static v3 transition (2026-12-05):** the Pilot selects the same exact
> qualified App image in A and B and preserves the Gateway WAF v2 contract.
> Generated run overrides skip startup collectstatic to preserve qualified assets.
> Development, historical receipts and the earlier WAF live-integration adapter
> retain their original App identity. Base Compose and protocol hashes are unchanged.
> Use `--verify-app-transition --predecessor-batch 20261204T134336Z-14956ace16c840b2`
> for the read-only gate. It checks the linked local App parity/HTTP/browser evidence,
> the existing Gateway candidate and the explicitly selected predecessor. No traffic,
> container recreation, retagging or workload activation is authorized by this command.
> **Reviewed LOCAL pilot activation (2026-12-05):** see
> [P0.7 Benchmark Acceptance](../../../docs/P0_7_RULE_BASED_SECURITY_BENCHMARK_ACCEPTANCE_2026-12-07.md).
> After activation verification, use the current predecessor below. A live run
> requires explicit `--approve-pilot` and a maintenance window; it temporarily
> stops Development and disables the scheduled task. All existing gates remain.
> No main-run, attack-workload or production authorization is granted.
>
> Current read-only admission check (one zero-HTTP native capture):
> `python tests/benchmark/harness/pilot_runner.py --predecessor-batch 20261204T134336Z-14956ace16c840b2`
>
> Current candidate live pair, only after admission PASS and owner approval:
> `python tests/benchmark/harness/pilot_runner.py --approve-pilot --predecessor-batch 20261204T134336Z-14956ace16c840b2`

Base: `0d4edcc` (`feature/p0-security-baseline`). Protocol v0.5 and the reviewed base
Compose files remain byte-identical (LF-normalized). This is a one-pair E1 L2 candidate,
not main-run or attack-workload authorization. Previous accepted batch is
`20261203T092848Z-91745b9a3d58480d`; later failed A is
`20261204T044108Z-cd998aa941b742f4`. This correction requires the recovered failed batch
and a sealed scheduler probe before any live run. Runner refuses unknown/replaced predecessors.

## Implementation map

- `harness/lab_tls.py`: local CA and server certificate, 31/30 days, IP SAN 127.0.0.1 and
  DNS SAN localhost. Generates in a new protected Windows directory outside Git; CA private key
  unlinked after issuance (not forensic erasure). Does not import a certificate into Windows.
- `harness/resource_collector.py`: 5s nominal samples, OS available memory, CPU, Docker stats,
  Redis epoch/memory/persistence/operation counters, C/D and VM filesystem free space,
  cumulative observed positive lab-file growth, evidence size. Docker CLI memory/CPU strings
  preserve original units. MemTotal must match inventoried Docker VM total; sample duration and
  monotonic timestamp are explicit. Observer overhead and actual cadence require pilot review.
- `harness/pilot_runner.py`: previous receipt verification, native console/metric capture check,
  read-only source probe, exact Dev/scheduler lifecycle, one A/B pair, scoped TLS overlay,
  owned k6 watchdog, fixture revalidation, raw gateway logs/metrics, manifests and checksums.
- `k6/tls_probe.js`: one verified B readiness GET; no redirects or insecure override.
- `unit/test_pilot_runner.py`: offline contracts and failure paths, no real workload.
- Changes to existing `fresh_state_acceptance.py` and `safety_guards.py`: optional TLS mount
  contract, exact mount source, per-service predecessor ownership and lifecycle extension
  points. Default Fresh State Acceptance remains no-workload.

## 1. LOCAL verification (no Development outage)

From repository root, after `git apply --check` and `git apply`:

```bash
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
python -m unittest discover -s tests/benchmark/unit -p 'test_pilot_runner.py' -v

PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/lab_tls.py --provision
```

Provisioning refuses an existing `D:/ASG-Tools/asg-benchmark-tls-v1` directory. If already
created successfully, omit `--provision` to verify it. If incomplete, preserve it and inspect
before any regeneration. Git for Windows OpenSSL executable is expected at
`C:/Program Files/Git/usr/bin/openssl.exe`; native Windows ACL/command behavior is not yet
verified. A leaf key is required in `server/` but never copied to evidence or Git.
The server directory contains only the two files mounted read-only by Group B. CA files
are outside that mount. The old Development TLS certificate and image remain unchanged.

## 2. Explicit Windows trust approval

Importing a CA affects the current Windows user's trust store, not just k6. The CA is
lab-specific and constrained, but platform trust-anchor treatment can vary. Import only if
owner accepts this risk; never import the server private key or use LocalMachine/Root.
Verify the DER hash against the public receipt and review the Windows confirmation dialog.

```bash
powershell.exe -NoProfile -Command '
    $ErrorActionPreference = "Stop"
    $root = "D:/ASG-Tools/asg-benchmark-tls-v1"
    $receipt = Get-Content -Raw "$root/public-receipt.json" | ConvertFrom-Json
    $hash = (Get-FileHash "$root/ca.cer" -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash -ne $receipt.ca_sha256) { throw "CA fingerprint mismatch" }
    Import-Certificate -FilePath "$root/ca.cer" -CertStoreLocation "Cert:\CurrentUser\Root" |
        Select-Object Subject, Thumbprint
'
```

After completing the recovered-predecessor and scheduler gate below, run the default
preflight, while Dev is running and the scheduler is Ready:

```bash
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/pilot_runner.py
```

Default mode never runs an HTTP workload, stops/starts containers, changes the task or
imports trust. It performs one zero-network k6 unit iteration to check native raw console
and JSON metric formats (not a repeated HTTP experiment), verifies source/CA/predecessor
receipts and samples the live Development stack read-only. Expected `kind`:
`pilot_read_only_preflight`, `native.native_inspect: PASS`, `workload_authorized: false`.
If DENIED, stop; provide the sanitized diagnostic. Do not lower thresholds or enable insecure TLS.

## 3. Candidate live pair (only after successful native preflight and explicit owner approval)

**Development outage and scheduled-task state change:** this flag explicitly authorizes
stopping the six known Development containers and temporarily disabling the exact
ASG-Local-LogLifecycle task if Ready. Owner must close other unnecessary applications, allow
an uninterrupted maintenance window, verify evidence permissions and ensure no other
maintenance/generator is active. Default mode is recommended first on a new host.

```bash
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/pilot_runner.py --approve-pilot
```

All gates are rechecked before any state change. Marker covers Development stop through
restoration and archive. E1 A then B: 30s idle, nominal 60s warm-up and 120s measurement
at 1 RPS (executor admission 59.5s/119.5s; measurement starts at t=60s),
up to 15s drain, at least 10s settle; 8 max allocated VUs across both scenarios, 180 scheduled
attempts per arm, no redirects, fixed loopback origins, no attack/mutation workload. A/B each
receive fresh Redis; B receives fresh Gateway log/audit volumes and the lab TLS mount. The
separate readiness budget uses one Python health GET per arm and one native k6 B health GET.
The verified Python handshake pins the server certificate, and the native B probe validates
Windows k6 trust before that arm's E1 workload. Internal Docker healthchecks retain their
existing local behavior and are not part of the k6 measured cohort.

The 240s watchdog is measured from launching k6 (conservative versus first scheduled arrival).
The sampler checks critical and sustained memory thresholds, evidence/log budgets, Redis
persistence/epoch, exact running service IDs, scheduler state, disk and marker. Invalid or
stale data deny or abort rather than invent a sample. On abort kill only the launched k6
Popen handle and attempt to stop already validated owned lab IDs. A failure during startup
before IDs are registered or during restoration can require operator recovery. No retries,
volume deletion, reset, prune, repair, or arbitrary process kill. Do not run the same command
again after a failed or successful pair; predecessor contract is deliberately one-shot.
To request an operator stop during a run, create `D:/ASG-Benchmark/STOP-PILOT` from another
terminal; retain it until failure evidence has been reconciled. On success, restore exact
Dev IDs and the enabled task state, then seal and release the marker. On failure retain lock,
partial raw data and receipts; inspect all container/task states before manual recovery.

## 4. Evidence and limits

Evidence: `D:/ASG-Benchmark/<batch-id>/A/` and `/B/`, runtime/state receipts,
`resources.jsonl`, `k6-raw.jsonl`, `request-outcomes.jsonl`, `client-report.json`,
`manifest.json`, `timeline.json`, `fixture-after.json`, and per-arm `SHA256SUMS`.
B additionally has native TLS probe, `metrics-before.prom`, `metrics-after.prom` and two
reviewed Gateway JSON log files copied after shutdown. Parent summary, restoration receipts
and batch checksum follow. Whole batch seal currently uses a conservative 128 MiB cap
in the existing integrity helper; per-run cap also applies. Retain all named volumes.
Raw tool output and gateway logs remain restricted on the local evidence filesystem; do not
commit, paste unreviewed logs, or share secrets/identifiers. Verify owner access before running.
Report `validity: pending_review` even when process execution completes. Request accounting
is iteration-level, not proof of wire-level Go transport retry behavior. Gateway request-ID
correlation, complete resource sampling overhead, native TLS/mount behavior, image/source
parity, independent backup, and exact restoration on actual Windows remain pilot-review
items. The runner collects raw metrics/logs but does not yet claim a full telemetry join or
production performance. No protocol freeze or P0.7.1.5 PASS before evidence review.

After the pilot/review, remove only the imported lab CA if owner no longer needs it. Verify
SHA-256 against the public receipt, match exact thumbprint and current-user store; do not
remove any other certificate. Keep public fingerprint receipts and restricted experiment data.

## Recovered predecessor and scheduler gate

BENCH-EXEC-12 was fixed in the collector. First pilot batch
`20261204T044053Z-63de0ea3596b4738` completed 180 HTTP attempts in A, but k6 reported
181 iterations, and stderr recorded `attempt_budget`. Group B did not run. This is
invalid for paired comparison, not a successful pilot. Do not replace the original
failure receipt or treat the inferred k6 exit code as an independent observation.

BENCH-EXEC-13 candidate correction: retain the open arrival-rate model, the exact route
trace/fixture, 1 RPS and 60/120 nominal slots/windows. Close admission 0.5s before the
next out-of-budget tick in each cohort. The measurement start stays at 60s, and the
reported throughput/goodput denominators stay nominal. Explicitly record the changed
admission durations in the preflight and manifest. The protocol file is preserved as
v0.5; incorporate this candidate amendment into the eventual protocol freeze after
native verification. This is not proof of k6 internal behavior or a guarantee that
future runs cannot have drops. Unexpected spec rejection aborts the entire test.

After applying the patch and passing the offline regression:

```bash
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/pilot_runner.py --seal-recovered
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/pilot_runner.py --verify-scheduler
```

The first command verifies the old successful B receipt, recovered A receipts, original
failure and raw accounting, exact stopped identities, start epochs, volume metadata and
attachments, restored Development and Ready task, closed benchmark ports, dead marker owner
and idle k6. It writes an archive of the original marker, a recovered client report and
an operator-resolution receipt, seals the failed batch, verifies the current state again,
and only then retires the exact marker. It neither deletes volumes nor changes containers
or the scheduled task. A failed or partial archive is preserved; do not rerun blindly.

The second command runs the same two scenario definitions in a pure k6 script that does
not import HTTP. It uses the approved k6 binary and exact source fingerprints, validates
all 180 indexed route records and native iterations (60/120), no drops, no HTTP and no
stderr errors. Development stays up. The full-duration probe is necessary to exercise the
observed end boundary. The sealed receipt is required by subsequent preflight. It proves
only one native no-network execution, not performance or scheduler behavior under real
HTTP load. The candidate correction remains unaccepted until that receipt is verified.
If either command is DENIED, keep all evidence, do not remove the marker or retry by hand.

After PASS for both, use default preflight or the approved live command. Do not combine
failed A with later B; run a new matched A/B pair. The next runner remains bound to the
reviewed current predecessor (A Redis/app, historical B Gateway, canonical DB).

## BENCH-EXEC-11 — separate Windows admission timeout

Repeated Windows PowerShell/CIM timeout occurred in `source_probe()` before the scheduler
probe creates its evidence directory. Use `windows_preflight_sample()` only for read-only
source and pre/post-Development-stop memory admission checks (15s command timeout). Keep
`windows_sample(pid)` at 5s for live resource collection, with the existing watchdog,
missing-sample, staleness, memory and disk policies unchanged. Record the Windows command
duration and budget in resource samples and source-probe receipts. No retry or fallback
is allowed; a 15s admission timeout denies with `windows_preflight_timeout`. This addresses
preflight sensitivity, not a guarantee of live sampling cadence. After a successful recovered
batch seal and this specific early timeout, verify the scheduler directory is absent, the
exclusive marker is absent and Development is healthy before invoking `--verify-scheduler`.
Do not rerun the seal or delete evidence. A later denial after directory creation requires
inspection of that directory before another probe.

## Receipt-based predecessor adoption (B-ready pilot)

Use the explicit predecessor batch ID, not a directory chosen by modification time.
This path supports the recovered pre-workload Group B runtime-drift failure and a
sealed, closed A/B pilot candidate. It does not make arbitrary partial batches
eligible for replacement. The older one-time failed-A recovery path is retained.

For the recovered second pilot, after Development and Scheduler restoration:

```bash
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/pilot_runner.py \
    --seal-recovered --predecessor-batch 20261204T053729Z-6620c0a0b48147a1
```

The new seal verifies the existing Group A seal, fixture, runtime receipts, native
TLS probe, current stopped container identities and start epochs, run-specific
volume metadata and attachments, canonical database ownership, restored
Development, idle generator, Scheduler and closed benchmark ports. It rejects
Group B E1 workload output in this specific pre-workload failure path. It copies
the dead marker into the batch, writes an invalid-pair resolution, seals the
batch and rechecks before retiring the marker. Raw files are never rewritten.
A failed or partially written seal requires operator review; do not retry blindly.

With the recovered predecessor sealed, use:

```bash
PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/pilot_runner.py \
    --approve-pilot --predecessor-batch 20261204T053729Z-6620c0a0b48147a1
```

The existing scheduler receipt is reused; no scheduler source or workload
fingerprint changes. The runner verifies the selected seal and actual runtime
again, including after marker acquisition and before stopping Development.
The previous Gateway TLS directory is permitted only as the expected read-only
bind with the fixed lab source. The per-service identities and start epochs are
checked before replacement and updated after each arm closes. No volumes are
removed. A later closed A/B candidate can be explicitly selected using its
batch ID; its experimental validity remains subject to review. Other partial
states are deliberately unsupported. Local SHA-256 seals are integrity checks,
not signed provenance or independent backups.
