# P0.7.4 — E3-F Fixed Policy P1: Scoped Technical Acceptance

- **Ngày review:** 07/12/2026 (ICT).
- **Phạm vi:** LOCAL, Group B, Monitoring OFF, E3-F repetition 1.
- **Trạng thái đề xuất:** `SCOPED_TECHNICAL_ACCEPTANCE_WITH_LIMITATIONS`.
- **Runner result (nguyên trạng):** `ACCOUNTING_CANDIDATE_COMPLETE`.
- **Formal full E3 / P0.7.4 acceptance:** OPEN.
- **Owner approval:** PENDING. Không cấp quyền chạy workload hoặc repetition mới.

## 1. Mục tiêu và ranh giới

Thực nghiệm quan sát phản ứng của Fixed Policy P1 trong isolated benchmark lab,
trên ba route ứng dụng đã được qualify, bằng ordinary read-only GET. Không sử
dụng attack payload, không kiểm tra DDoS/saturation capacity, không thay đổi policy.
Nhãn abnormal là nhãn thiết kế workload, không phải nhãn payload độc hại.

Nguồn contract: `docs/P0_7_4_E3_F_POLICY_P1_CANDIDATE.md`, phần Scope,
Evidence and interpretation, Lifecycle and source identity. Contract quy định
candidate completion dựa trên accounting, resource acceptance và closure,
không đặt mức mitigation tối thiểu. Không đồng nhất candidate completion với
mitigation efficacy PASS hoặc full E3 acceptance.

## 2. Evidence identity và integrity

| Thuộc tính | Giá trị |
|---|---|
| Batch | `20261206T190416Z-4946a05308154d16` |
| Run | `20261206T190444Z-39d81773dd104b77` |
| Primary archive | `D:/ASG-Benchmark/<batch>` |
| Secondary archive | `E:/ASG-Backup/<batch>` |
| ZIP | `E3-F_FINAL_EVIDENCE_REVIEW_20261206T193315Z.zip` |
| ZIP size / entries | 324305 bytes / 85 (38 evidence + 47 source) |
| ZIP SHA-256 | `3d27ada8a1daf9f74bdfa921551528cbf73621d493cf65b86d19aa2e3ba84cf9` |
| Evidence seal | `857177cf87a5ad2527ea915d3a6c597dd3bcddb006968150320daa64f15592f7` |
| Canonical design | `69395681848f52db54a6285eed7e7d3e7d218440d982b8b68f984464e00cce5d` |
| Slot schedule | `4066d53829d4d4fe521335d5562e5aeadcb5e15d9e283ada067f236f67bdf005` |
| Raw design file | `9301fe0eff7c87dd78949102b60ded6fa0d016568448c53a345bc9dfe279acfb` |

Offline review trực tiếp ZIP: CRC, SHA-256, 37/37 evidence checksums,
4/4 delivery source checksums, canonical JSON hash, slot hash, hai design copies,
summary/review equality đều khớp. Raw file hash khác canonical hash do serialization.
Hai archive D:/E: đã được Local review độc lập 37/37 mỗi bản; manifest giống nhau,
Disk 0 NVMe và Disk 1 USB theo Windows inventory. Không coi SHA-256 là chữ ký số
hoặc backup bất biến. Sandbox không trực tiếp truy cập hai physical disks.

## 3. Consolidated verification matrix

| Hạng mục | Quyết định | Evidence / giới hạn |
|---|---|---|
| Evidence integrity | PASS | Manifest, seal, ZIP kiểm tra lại trực tiếp |
| Design identity | PASS | Canonical hash, slot hash, JS route arrays khớp design |
| P1 runner/script identity | PASS | SHA-256 khớp `preflight.json` |
| Evaluator source pins | PASS | 4/4 plan/evidence/windows/replay source pins |
| Historical source provenance | PARTIAL | 27/27 file có mặt khớp; 13/40 references thiếu trong ZIP |
| Native options | MATCH | Inspect phù hợp source và fixed schedule |
| Native counter arithmetic | PASS | 270 HTTP, 270 iterations; 3988 points đúng identity tags |
| Native producer provenance | NOT FULLY VERIFIED | Thiếu dependency/config/binary provenance đầy đủ |
| Slot/terminal correlation | PASS | 270 slots, 540 client records, 270 unique terminal IDs |
| HTTP decision correlation | PASS | 270/270 ID joins, không status mismatch |
| Native phase/route/status | PASS | Đối chiếu độc lập khớp client records |
| Audit receipt identity | MATCH | Gateway ID và audit volume khớp; raw audit EMPTY |
| Runtime archive consistency | PASS | Core ID/image/started_at, start receipts, fixture, epoch chain |
| Live ownership reinspection | NOT PERFORMED | Runner báo PASS; không truy cập Docker từ sandbox |
| Lab binding/topology receipts | MATCH | Loopback 18443, isolated network, opposing port closed |
| Actual peer topology | UNVERIFIED | Planned P1 không chứng minh actual shared peer |
| Coarse gateway clock probes | PASS theo contract | 128/120 ms acquisition; không đồng bộ per-request clock |
| Cross-source clock mapping | UNVERIFIED | Phase origin delta 0/1/1 ms; nominal observations only |
| Resource sampling | PASS (scoped) | 60/60, 47 selected, 0 warnings, IDs match |
| Development closure | PASS (reported + receipt consistency) | All core exit 0; same Development IDs/scheduler restored |
| Full experimental validity | NOT ESTABLISHED | Giữ `pending_review` và original flags |

Native raw stream có 15 Metric declarations, 3988 Point records; tất cả points
khớp arm B, run ID và canonical design. Counter points là unit increments.
Không có `dropped_iterations` point; 270/270 distinct scheduled slots, native
counts và stdout nhất quán với không có dropped slot. Không diễn giải absence
thành một metric point zero đã quan sát trực tiếp. HTTP/1.1 và TLS 1.3: 270/270.

Policy P1 source hashes khớp preflight:

- Runner: `02708e49964e4574df3d04694ec15294c745315f31726859dad8e52c1c645492`.
- Workload: `cacafeaae0d53c2ba14585e5f48a7c0b413dd57fb961c45dfdf559544fbc5898`.

Thiếu các historical references gồm 2 Compose files, 2 protocol/design docs,
9 k6 dependencies/configs (bao gồm `e1_contract.js`). Không gọi full provenance
VERIFIED. Không cần gửi lại chỉ để thay đổi các flags candidate.

## 4. Kết quả measurement và research observations

Nominal schedule 240 s: Before 60 s, Event 60 s, Recovery 120 s. Native run
reported 239.0011319 s; process launch-to-exit 239.235 s. Sự khác biệt phù hợp
với bounded executor durations 59 s / 59.833 s / 119 s và start offsets.

| Metric | Before | Event | Recovery | Total |
|---|---:|---:|---:|---:|
| Scheduled/started/HTTP | 30 | 180 | 60 | 270 |
| HTTP 200 / PASS | 30 | 145 | 54 | 229 |
| HTTP 429 / LIMIT | 0 | 35 | 6 | 41 |
| Transport errors / unaccounted | 0 | 0 | 0 | 0 |
| Legitimate success | 100% | N/A | 90% | N/A |
| Legitimate rejection | 0% | N/A | 10% | N/A |
| Abnormal mitigation | N/A | 19.44% | N/A | N/A |

All 41 LIMIT decisions: `redis_rate_exceeded`; all 229 PASS decisions: `none`.
All 229 successful client responses contain the expected application marker.
All terminal records: schema 3, GET, route_class main, risk_score 20.0,
risk_state final, decision_source security_policy. Không kết luận ML/WAF
attack detection rate hoặc mixed-cohort FPR từ workload này.

Metrics after: 270 behavioral arrivals, 229 2xx completions, 41 4xx completions,
41 limit decisions, 0 metric errors. Generic HTTP counter tăng 284, khác scope
workload. Các series chưa xuất hiện ở metrics-before không tự động coi là zero.
Audit-source receipt EMPTY (0 bytes, raw_exported false), không phải bằng chứng
đã kiểm thử đầy đủ attack audit; không mâu thuẫn với terminal stream 270 records.

### 4.1. Nominal timing

- Event windows (20 s): 0/60, 0/60, 35/60 LIMIT.
- First mitigation delay: 48.337 s, tính từ first observed abnormal start đến
  first completed policy mitigation; tái tính từ client records khớp summary.
- Sustained mitigation: right-censored, horizon 60 s; không suy ra đúng 60 s.
- Recovery windows: 4/10 success ở window 0–20 s, 10/10 ở mỗi 5 window sau.
- First qualified recovery window: 20–40 s; confirmation 60 s, horizon 120 s.
- Max nominal start jitter 3 ms; actual phase origin delta 0/1/1 ms.
- Clock probes: gateway timestamp có độ phân giải giây; acquisition 128/120 ms,
  nằm trong coarse tolerance của source (5 s acquisition, +/- 2 s).
- Chỉ báo cáo timing dưới dạng nominal client observations. Không nâng
  `clock_mapping_verified` hoặc `temporal_recovery_verified` lên true.

### 4.2. Successful request latency (nearest rank)

| Phase | n | Mean ms | P50 ms | P95 ms | P99 ms |
|---|---:|---:|---:|---:|---:|
| Before | 30 | 59.06 | 44.93 | 227.73 | 397.62 |
| Event | 145 | 45.80 | 35.12 | 161.38 | 277.12 |
| Recovery | 54 | 47.59 | 44.53 | 88.91 | 312.79 |

Tái tính độc lập từ client duration. Recovery latency limit: 455.4654 ms.
P99 Before/Recovery và per-window percentiles có độ phân giải thấp; chỉ tính
contract-success, không dùng để suy ra toàn bộ user latency hoặc speedup.
Một repetition không đủ ước lượng biến thiên giữa các run.

## 5. Resource pressure và runtime closure

| Service | Mean CPU % | Mean RAM MiB |
|---|---:|---:|
| app | 5.45 | 112.92 |
| db | 1.73 | 436.17 |
| gateway | 0.84 | 11.82 |
| redis | 2.18 | 4.04 |

Tái tính trên 47 samples được chọn theo cùng interval rule của resource review.
60/60 raw records chứa policy samples; container ID sets khớp final ownership;
OFF treatment và scrape/storage observation null nhất quán; không có warning.
Maximum sampling gap 5.059573 s, maximum acquisition 3.547 s (reported).
Redis sampled evictions, error replies, rejected connections, delayed fsync: 0.
Không suy ra không bao giờ xảy ra lỗi giữa các samples.

| Memory | Final preflight (MiB) | Recorded minimum (MiB) | Floor (MiB) |
|---|---:|---:|---:|
| Windows | 2392 | 1627 | 1536 |
| VM | 2522.87 | 2477.38 | 768 |

Windows minimum headroom 91 MiB: host capacity là residual operational risk.
Resource footprint không phải per-control overhead hoặc Prometheus overhead.
Không đổi WSL/Windows/threshold để hợp thức hóa kết quả.

Archive receipts: 4 core IDs, images và started_at khớp final ownership;
fixture trước/sau và preflight khớp; runtime acceptance ghi loopback binding,
core services healthy, no OOM/restart. Redis epoch trước/sau giống nhau và bằng
phần tử cuối của 47 unique epochs; 46 historical epochs chính xác là prefix của
final list. Chưa tái xác minh 46 epochs từ tất cả predecessor archives riêng.
Prometheus historical owner được runner giữ, không khởi chạy trong OFF treatment.
Development before/restored IDs và scheduler khớp; restored true; all core exit 0.
Runner báo runtime owner verified, USB verified và marker retired. Không có
live Docker reinspection hoặc thử lại safe-deferral runtime trong review này.

## 6. Acceptance decision và giới hạn

Chấp nhận E3-F P1 repetition 1 ở phạm vi accounting candidate, bounded policy
observation và archival technical evidence. Không sửa sealed summary/review,
không đổi original `workload_authorized: false`, `experimental_validity:
pending_review`, `topology_verified: false`, `temporal_recovery_verified: false`
hoặc các provenance flags. Approval flag chỉ dành cho lần chạy đã diễn ra;
không cấp quyền chạy lại. Các flag false có chủ đích trong runner/evaluator.

Research observations: mitigation 19.44% trong abnormal-intent phase,
late first mitigation, sustained mitigation right-censored, 10% rejection
trong legitimate recovery. Đây là baseline observations, không phải lỗi cần
tuning để đạt PASS. Giả thuyết residual rate-limit state chưa được chứng minh
ở cấp key/expiration/peer. Dữ liệu có ích cho Adaptive/ML study nhưng chưa phải
training dataset, model evaluation hoặc proof of efficacy.

## 7. Handoff WP-D — Phạm vi còn mở

Kế hoạch tổng thể trên branch `feature/p0-security-baseline`, file
`docs/Ke_hoach_tong_the_ASG_ML.md` (GitHub blob
`5f42ce707f0605643466d4e117f6acff9369ab3c`, dòng 129–135, 157–159) yêu cầu
mixed traffic, legitimate availability/collateral, shared vs distinct peer nếu
mô phỏng được, mitigation/recovery và variation qua các run.

- WP-C.3.2.3 consolidated E3-F evidence review: COMPLETE (scoped review).
- WP-C.3.2.4 E3-F candidate: TECHNICAL ACCEPTANCE WITH LIMITATIONS,
  pending owner confirmation.
- E3-M-S/E3-M-D mixed-cohort live comparison: OPEN / not demonstrated here.
- Full timing/topology/provenance and repeated-run scientific inference: OPEN.
- WP-D P0.7.4: OPEN; consolidate prior E2/monitoring and compare against scope.
- P0.7.5/.6 and P0.8: do not infer closure from this single E3-F report.

Next: owner review of scope; either preserve planned mixed-cohort/repetition
requirements and qualify them separately, or explicitly approve a reduced
P0.7.4 scope with exclusions. No automatic workload execution or policy change.
Do not rerun E3-F or integrity/unit tests solely for report preparation.

**Implementation/source/evidence changes in this review:** none. This report
is a separate proposed documentation artifact; user decides placement/commit.
