# Gateway image transition — WAF v2

> Historical transition procedure. For the current App v3 / WAF v2 pilot
> admission and reviewed activation, follow [PILOT_RUNNER.md](PILOT_RUNNER.md).
> Do not replay the historical predecessor or scheduler procedure below.

## Qualified experimental candidate

- Source revision: `a6bee40328e5dc839e855d2e90899fbc086fdd2f`.
- Development/historical image: `adaptive-security-gateway:local`, ID
  `sha256:565033e94352cd0548b806809fd0d1caa72c53369d69207241a258107fa4f8c3`.
- Active candidate: `adaptive-security-gateway:benchmark-waf-v2`, ID
  `sha256:00337adb9644f51e6a39b1c747b7eedb4733b0baa59cc22ff0556acc39b89d64`.
- Detector SHA-256:
  `66608bd53fef1b98da844efc784c765f3c9a9b970398f817f35a5b150bc76478`.
- Operator evidence: `D:/ASG-Benchmark/waf-v2-image-build/`, 47/47 source parity,
  eight checksums and retained initial failed path-mapping log.

The incremental image and its parent layers are retained, not rebuilt or retagged.
The source revision names the image content, not the later harness revision.
The local evidence guard rechecks the exact eight-file GNU sha256sum manifest,
recorded acceptance markers, fixed source/detector/image IDs, OCI labels and layer
lineage. It does not rerun detector tests or the 47-file source parity operation.
Evidence is owner-controlled, unsigned local evidence, not a signed attestation.

## Identity policy

The original image maps remain valid for Development and historical v1 validation.
The Pilot class selects v2 explicitly. Its generated B-only override selects the
qualified image reference and retains the reviewed read-only TLS mount. The base
Compose files, protocol hash, direct arm, non-Gateway images and resource/volume
constraints are unchanged. Both resolved image reference and actual image ID are
validated before start and during sampling. Replacing a stopped predecessor uses
that predecessor's verified variant, not the new candidate ID. A v2 receipt carries
its exact candidate metadata; old receipts retain their previous schema. Unknown
variants or cross-version identities are rejected. Legacy state acceptance/recovery
is not a general workload authorization.

## Local unit and read-only transition acceptance

Run from repository root with Development running normally. Do not alter an old
batch or the build evidence directory. No new container or workload is authorized.

```bash
PYTHONPATH=tests/benchmark/harness PYTHONDONTWRITEBYTECODE=1 \
python -m unittest discover -s tests/benchmark/unit -p 'test_*.py' -v

PYTHONDONTWRITEBYTECODE=1 python tests/benchmark/harness/pilot_runner.py \
    --verify-image-transition \
    --predecessor-batch 20261204T065845Z-4e29ad6fc9484a2a
```

The transition check inspects the two image identities and existing build seal,
checks the chosen sealed B-ready predecessor and current stopped runtime IDs,
volumes, fixture and TLS receipts, checks the exact Development inventory,
requires the scheduler Ready, both benchmark ports closed, no marker/STOP-PILOT
and an idle k6 generator. It only reads local evidence and runtime metadata;
loopback TCP probes do not send HTTP. Do not run `--approve-pilot` yet.
Expected: `kind: gateway_image_transition_preflight`, `gateway_candidate` with the
qualified v2 identity and `runtime_source_parity: 47`, the explicit predecessor,
`development_preserved: true`, `benchmark_ports_closed: true` and
`workload_authorized: false`. A denial requires operator review, not relaxed guards,
a changed hash, deleted volumes, a new CA or a repeat of the completed v1 pilot.

Live enforcement and a later reviewed activation gate are separate milestones.
Image qualification alone does not establish production security, benchmark
validity, application-image provenance, signed supply-chain provenance or backup.
