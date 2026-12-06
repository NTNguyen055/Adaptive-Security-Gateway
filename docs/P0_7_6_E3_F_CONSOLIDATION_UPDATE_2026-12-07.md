## Bổ sung kết quả P0.7.4 — E3-F Fixed Policy P1 (07/12/2026)

> Documentation synchronization only. Không thay đổi experimental design,
> sealed evidence, security policy hoặc workload authorization.

### Phạm vi và trạng thái

E3-F repetition 1 (LOCAL, Group B, Monitoring OFF) đã hoàn thành measurement
và consolidated offline evidence review. Runner result nguyên trạng là
`ACCOUNTING_CANDIDATE_COMPLETE`. Đề xuất scoped technical acceptance with
limitations; owner confirmation còn pending. Không đồng nhất accounting
completion với mitigation efficacy PASS hoặc full P0.7.4 acceptance.

Nguồn chi tiết: [E3-F Policy P1 Acceptance](P0_7_4_E3_F_POLICY_P1_ACCEPTANCE_2026-12-07.md).
Experimental contract: [E3-F Candidate](P0_7_4_E3_F_POLICY_P1_CANDIDATE.md).

### Evidence identity

| Thuộc tính | Giá trị |
|---|---|
| Batch | `20261206T190416Z-4946a05308154d16` |
| Run | `20261206T190444Z-39d81773dd104b77` |
| Seal SHA-256 | `857177cf87a5ad2527ea915d3a6c597dd3bcddb006968150320daa64f15592f7` |
| Primary/secondary archive | 37/37 checksums mỗi bản; D: NVMe, E: USB |
| Design/source | Canonical design và slot hashes khớp; P1 source 4/4 checksums |
| Native/accounting | 270 slots, 270 HTTP requests, 270 terminal joins |
| Runtime closure | Development restoration PASS theo runner và archived receipts |

### Fixed policy observations

| Metric | Before | Event | Recovery |
|---|---:|---:|---:|
| Nominal duration (s) | 60 | 60 | 120 |
| Scheduled / started / HTTP | 30 | 180 | 60 |
| HTTP 200 / PASS | 30 | 145 | 54 |
| HTTP 429 / LIMIT | 0 | 35 | 6 |
| Legitimate success | 100% | N/A | 90% |
| Legitimate policy rejection | 0% | N/A | 10% |
| Abnormal mitigation | N/A | 19.44% | N/A |
| Successful latency p50 (ms) | 44.93 | 35.12 | 44.53 |
| Successful latency p95 (ms) | 227.73 | 161.38 | 88.91 |

All 41 LIMIT decisions: `redis_rate_exceeded`. All 270 terminal records:
risk score 20.0, final risk state, decision source `security_policy`.
Không có transport errors, unaccounted slots hoặc unmatched terminal IDs.
Không có dropped metric points; full slot accounting và native totals nhất quán
với không có dropped slots.

Nominal first mitigation delay: 48.337 s. Sustained mitigation: right-censored
at 60 s observation horizon. Recovery window đầu 4/10 successful; năm window
sau 10/10. First qualified recovery window 20–40 s; confirmation 60 s.
Cross-source clock mapping và verified temporal recovery vẫn UNVERIFIED.

### Resource observations và operational limitations

| Service | Mean CPU (%) | Mean RAM (MiB) |
|---|---:|---:|
| app | 5.45 | 112.92 |
| db | 1.73 | 436.17 |
| gateway | 0.84 | 11.82 |
| redis | 2.18 | 4.04 |

60/60 resource records, 47 measurement samples, 0 warnings theo evidence review.
Windows minimum 1627 MiB (floor 1536 MiB, headroom 91 MiB); VM minimum
2477.38 MiB (floor 768 MiB). Không suy ra continuous memory safety giữa samples.
Đây là resource footprint của E3-F OFF treatment, không phải phép đo
Monitoring ON/OFF overhead mới hoặc per-control overhead.

### Scientific interpretation và residual gates

- Abnormal là workload-intent label, không phải malicious payload label.
  E3-F không chứng minh WAF/ML detection rate, DDoS capacity hoặc population FPR.
- Late mitigation, 10% recovery rejection và constant risk score là quan sát
  phục vụ giả thuyết behavioral features/adaptive response; không phải bằng
  chứng ML chắc chắn cải thiện kết quả. 270 requests chưa phải training dataset.
- Một repetition; chưa xác định run-to-run variation. Latency chỉ tính
  contract-success, không diễn giải thành overall speedup.
- Actual shared peer và mixed-cohort collateral chưa được chứng minh.
  E3-M-S/E3-M-D live comparison vẫn OPEN.
- Historical source provenance PARTIAL: 27/27 references có mặt khớp;
  13/40 thiếu trong ZIP. Full native producer provenance chưa xác minh.
- Archived runtime/ownership consistency không thay thế live reinspection.
- Giữ nguyên `experimental_validity: pending_review`,
  `workload_authorized: false`, `topology_verified: false`,
  `temporal_recovery_verified: false` và các original provenance flags.

### Consolidation state after E3-F update

| Hạng mục | Trạng thái / hành động |
|---|---|
| P0.7.3 | Giữ nguyên acceptance và limitations đã ghi trong hồ sơ gốc |
| P0.7.4 E2-L | Giữ nguyên acceptance và limitations đã ghi trong hồ sơ gốc |
| P0.7.4 E3-F | Scoped technical acceptance proposed; owner confirmation pending |
| P0.7.4 E3-M-S/D | OPEN; qualification hoặc scope decision riêng |
| P0.7.4 E4/E5 | Giữ optional/historical scope; không suy diễn historical faults thành recovery under load |
| P0.7.4 WP-D | OPEN; final scope reconciliation và owner decision |
| P0.7.5 | Giữ nguyên Monitoring ON/OFF acceptance; không rerun |
| P0.7.6 | Consolidation complete theo phạm vi đã review; incremental E3-F update |
| P0.8 / Baseline Ready | OPEN; không suy ra từ E3-F hoặc consolidation |

Next: WP-C.4.1 — review existing E3 mixed-cohort experimental design và
peer topology qualification, không tự động cấp quyền workload mới. Sau WP-D,
đồng bộ lần cuối P0.7.6 và kế hoạch tổng thể trước P0.8. Không chạy lại E2-L,
E3-F, monitoring pairs hoặc regression chỉ vì cập nhật tài liệu.
