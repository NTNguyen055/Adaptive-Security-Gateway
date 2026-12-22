# P0 — Báo cáo Hợp nhất Nghiệm thu Nền tảng Rule-Based (`P0.2–P0.9`)

- **Đề tài:** Nghiên cứu giải pháp Adaptive Security Gateway phòng chống tấn công lớp 7 dựa trên OpenResty và Machine Learning
- **Trạng thái Gate P0:** **`COMPLETE WITH FINDINGS AND LIMITATIONS (research scope)`**
- **Refined source:** `70875e7d0894b053255bf800cfc94444193fd0a7` (`develop`, PR #36)
- **Research tags:**
  - `v0.1.0-rule-based-baseline` (`ba57696354ac9f9d9f25cf680b00e4bc886c5615`, Jenkins PR-29 #12)
  - `v0.2.0-rule-based-refined` (`70875e7d0894b053255bf800cfc94444193fd0a7`, remote verified)

> **Lưu ý lưu trữ:** Các báo cáo chi tiết gốc từ `P0.2` đến `P0.9` vẫn được giữ nguyên trong `docs/` để bảo toàn lịch sử Git và đối chiếu từng checkpoint. Tài liệu này là bản hợp nhất chính thức của toàn bộ giai đoạn P0.

---

## 1. Tổng hợp các mốc nghiệm thu P0.2 đến P0.9

| Giai đoạn | Trọng tâm kỹ thuật | Kết luận | Tài liệu gốc |
| --- | --- | --- | --- |
| **P0.2** | Authorization, NAT-aware Ban Policy, Security Correlator (Shadow) | `PASS (LOCAL/SHADOW)` | [P0_2](archive/P0_2_SECURITY_ACCEPTANCE_2026-11-21.md) |
| **P0.3** | CSRF, JWT Authentication & HTTP Method Inventory | `PASS (LOCAL)` (`b510488`) | [P0_3](archive/P0_3_SECURITY_ACCEPTANCE_2026-11-22.md) |
| **P0.4** | Jenkins CI & Regression Pipeline (Offline Unit + Fail-Closed) | `PASS` | [P0_4](archive/P0_4_SECURITY_ACCEPTANCE_2026-11-22.md) |
| **P0.5** | Risk Engine, Reputation, Fault Handling & Observability | `PASS` (`71eafdf`, Jenkins PR-29 #6) | [P0_5](archive/P0_5_SECURITY_ACCEPTANCE_2026-11-27.md) |
| **P0.6** | WAF False Positives, Log Privacy & Behavioral Telemetry Contract v1 | `PASS (SCOPED LOCAL + CI)` (`6dccf96` / `207da318`) | [P0_6](archive/P0_6_SECURITY_ACCEPTANCE_2026-12-02.md) |
| **P0.7** | Rule-Based Security Benchmark (WAF v2, E1, E2-L, E3-F) | `SCOPED ACCEPTANCE WITH FINDINGS` (`a9db30f`) | [P0_7](archive/P0_7_RULE_BASED_SECURITY_BENCHMARK_ACCEPTANCE_2026-12-07.md) |
| **P0.8** | Frozen Rule-Based Security Baseline (`v0.1.0-rule-based-baseline`) | `BASELINE READY (research)` (`ba57696`) | [P0_8](archive/P0_8_SECURITY_BASELINE_ACCEPTANCE_2026-12-07.md) |
| **P0.9** | Final Request-Scoped Refinement (loại bỏ persistent IP reputation) | `COMPLETE WITH FINDINGS AND LIMITATIONS` (`70875e7`) | [P0_9](archive/P0_9_RESEARCH_ACCEPTANCE_2026-12-10.md) |

---

## 2. Kết quả kỹ thuật & Benchmark cốt lõi của P0
- **Kiến trúc phòng vệ tuyến đầu (Mandatory Controls):** `xff_guard`, `ip_blacklist`, `geo_block`, `bad_bot`, `rate_limit`, `rate_limit_redis`, `waf_sqli_xss`, `jwt_auth`, `brute_force_login`, `gateway_fault_guard`.
- **Behavioral Telemetry Contract v1 (`P0.6`):** Bao phủ 6 access pipeline (`main`, `admin`, `login`, `dologin`, `static`, `media`) qua `behavior_observer.lua` không lưu PII.
- **Benchmark Rule-Based (`P0.7`):**
  - **WAF v2 Holdout (`120` mẫu):** `48 TP`, `60 TN`, `0 FP`, `12 FN` (Recall `80,00%`, F1 `88,89%`).
  - **E1:** `3.780/3.780` contract successes.
  - **E2-L (`benign-only`):** `450/450` yêu cầu hợp lệ đạt contract qua 3 lần chạy.
  - **E3-F (`local candidate`):** `270/270` yêu cầu được đối soát (`229 PASS`, `41 LIMIT` từ Redis rate-limit; không dùng làm nhãn ML).
- **Refinement `P0.9`:** Loại bỏ persistent IP reputation khỏi Risk Engine (`ab90e46`..`70875e7`), giữ request-scoped evaluation; `747` single-run CI cases PASS và `47/47` security policy contract tests PASS.

---

## 3. Giới hạn & Ràng buộc chuyển giao sang P2–P5
1. **Không phải Production Release cho ML:** P0 xác nhận nền tảng Rule-Based phục vụ nghiên cứu; các kiểm soát bắt buộc (`WAF`, `JWT`, `CSRF`) luôn chạy độc lập và không thể bị ML ghi đè.
2. **Bảo toàn hợp đồng `M.evaluate`:** Mọi tích hợp ML/Adaptive ở P4–P5 phải giữ nguyên `47/47` contract test của `security_policy.lua`.
3. **Carry-over sang P5:** Các biến thể E3 mixed/repetition và E4-B được chuyển sang giai đoạn thực nghiệm đối chứng P5.
