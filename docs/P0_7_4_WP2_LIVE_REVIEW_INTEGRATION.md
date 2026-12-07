# P0.7.4 — WP2 Live Review Integration

- Date: 2026-12-06.
- Scope: closed E2-L P1 review, read-only Docker ownership handoff, audit source metadata.
- Historical disposition: `INCOMPLETE / e2_phase_clock_mapping`; unchanged.
- Execution authority: none. No new benchmark requests are issued.

## 1. Source baseline

The adapter adds a separate module, `tests/benchmark/harness/security_load_live_review.py`,
without modifying the P1 runner, v2 contract, historical helper modules or archives.
It pins the P1 batch `20261206T090331Z-e8addae05cc74136`, run
`20261206T090349Z-8b89d6b506df42c9`, and the existing seal:

```text
50db3e2d86f15a805df5fd490a79f04b1a190a06626306a5fbb3940f97144372
```

The historical P1 runner and review contract must match their accepted source digests.
The adapter verifies both P1 archives, historical source fingerprints, E1 predecessor
archive and private-environment fingerprint. It verifies the P1 summary and original
memory-recovery link, runtime receipt, startup journal, fixture readback, Redis epoch
and k6 inspect evidence. The accepted old recovery receipts are not adopted as the
current owner; P1's final ownership is used instead.

## 2. Integration interfaces

- `identity(...)`: checks the pinned P1 closure, previous ownership link, images,
  fixture consistency, Redis epoch novelty and development-restoration receipt.
- `current_owner(...)`: reads Docker inventory and verifies exact stopped container IDs,
  images, startup epochs, exit status, mounts, volume metadata and exclusive attachment.
  Also checks TLS identity, Development health/identity and scheduled task readiness.
- `review_bundle(...)`: reconciles closed benign client, native and terminal evidence;
  applies v2 `clock_review`, `compare_metrics`, and `audit_inventory` independently.
  The caller must authenticate the archive and native options before use. Malformed metric
  evidence does not erase valid request accounting. Missing/ambiguous phase origins are
  retained as incomplete timing evidence; no new temporal acceptance rule is introduced.
- `audit_receipt(...)`: after Development restoration, verifies the stopped owner before
  and after a bounded, read-only source attempt. It reads the exact audit file via Docker's
  tar stream into memory, without extracting or persisting the raw file. The source is
  `/var/log/asg-audit/security.events.json.log` in the owned Gateway.

For subsequent runners, the integration point is after verified stop and Development
restoration, before writing the new seal. The prospective runner must supply its own
validated ownership, runtime and restoration receipts, and independently validate the new
native script/options/design. Store only the returned minimized review and audit receipt
in the new evidence directory. Do not retrofit the original P1 runner, archive or seal.
No new prospective launcher is supplied in this package.

## 3. Audit privacy and limits

The read attempt is bounded to 4 MiB of file content and 4 MiB + 64 KiB of tar bytes,
with bounded subprocess waiting. Only a single regular member with the expected basename
is accepted; symlink, wrong-name and oversized evidence is rejected. The result contains
source identity, volume, size, digest and state (`EMPTY`, `PRESENT`, or `UNAVAILABLE`).
A failed copy is not proof that the file is absent or empty. Raw content is never written
to a host file, printed, or put in Git, USB or a dataset by this adapter. The code does
not provide secure memory erasure, prove Windows ACLs, verify the audit schema or prove
that earlier rotations or writes are complete. The current stopped-volume observation is
retrospective and is not the original sealed audit evidence. P1's original audit artifact
remains `ABSENT`. This metadata-only approach deliberately does not meet a requirement
for retaining a restricted raw audit artifact. That requirement remains open if needed.

## 4. Execution on the approved Windows lab

Extract the ZIP at the repository root. Its checksum file has a unique name to avoid
replacing the WP1 `SHA256SUMS`. Keep Docker Desktop and Development running, keep USB E:
connected, and leave the Benchmark containers stopped. No RAM thresholds are changed.

```bash
sha256sum -c SHA256SUMS_WP2 && \
PYTHONPATH=tests/benchmark/harness \
PYTHONDONTWRITEBYTECODE=1 \
python -m unittest discover -s tests/benchmark/unit \
  -p 'test_security_load_live_review.py' -v && \
PYTHONPATH=tests/benchmark/harness \
PYTHONDONTWRITEBYTECODE=1 \
python tests/benchmark/harness/security_load_live_review.py
```

The command does not acquire a new marker, restart services, start k6, or alter archive
contents. Existing idle checks may probe local listening ports; they do not send benchmark
HTTP requests. The adapter validates the exact current stopped owner twice around the audit
read and rechecks archive seals. This is an observational handoff, not a lock or authorization
for a future workload; the next runner must revalidate admission and ownership.

Expected: 22 unit tests pass. The final JSON reports the current owner, archived epoch history,
clock review, accounting, native consistency, metric presence and retrospective audit receipt.
For P1 the prior reported evidence predicts 150 successful requests, recovery origin delta
+1 ms, absent before-series, and original archived audit state `ABSENT`. The actual audit
source state is unknown until the Windows command runs. If the command returns `DENIED`,
retain the current containers and archives; do not remove markers or restart anything to
force a pass.

## 5. Validation and disposition

The new module was tested using synthetic closed evidence and mocked owner checks. The 22
unit tests cover replay with clock drift, request identity, missing completion, native count
mismatch, missing/invalid metrics, archive audit absence, tar shape/budget, metadata-only
export, failed source reads, owner-change rejection, and the pinned predecessor/closure
contract. The Docker binary tar-read path and Windows ownership checks have not been exercised
in the authoring environment. Local output is required to confirm them.

WP1's 13 tests and previous historical tests are not rerun here. WP2 integration code is
ready for read-only local validation. Future live-runner wiring and native phase-clock
provenance, prospective audit capture, E2-L repetitions 2/3, E3 security-effectiveness evaluation
and matched Monitoring ON/OFF experiments are still open. This work package does not authorize
or establish the results of those experiments, and does not close P0.7.4 or P0.7.5.
