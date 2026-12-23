# Danh mục Tài liệu Nghiên cứu & Nghiệm thu (`docs/`)

**Đề tài:** Nghiên cứu giải pháp Adaptive Security Gateway phòng chống tấn công lớp 7 dựa trên OpenResty và Machine Learning.

## 1. Lộ trình tổng thể & Hướng dẫn phát triển
- [Ke_hoach_tong_the_ASG_ML.md](Ke_hoach_tong_the_ASG_ML.md) — Kế hoạch tổng thể P0–P5 và nhật ký cập nhật.
- [LOCAL_DEVELOPMENT.md](LOCAL_DEVELOPMENT.md) — Hướng dẫn thiết lập và chạy môi trường local.
- [OBSERVABILITY_ROADMAP.md](OBSERVABILITY_ROADMAP.md) — Kiểm chứng EC2, xử lý P0 và triển khai 5 dashboard Prometheus/Grafana.
- [P1_DASHBOARD_PLAN.md](observability/P1_DASHBOARD_PLAN.md) — Kiểm kê metric, 46 panel vận hành và tiêu chí kiểm thử 5 dashboard.

## 2. Hồ sơ nghiệm thu theo giai đoạn (P0–P5)

| Giai đoạn | Tài liệu chính | Trạng thái |
| --- | --- | --- |
| **P0 — Rule-Based Baseline** | [**P0_RULE_BASED_ACCEPTANCE.md**](P0_RULE_BASED_ACCEPTANCE.md) *(hợp nhất)* · [archive P0.2–P0.9](archive/) | `COMPLETE WITH FINDINGS AND LIMITATIONS` (`v0.2.0-rule-based-refined`) |
| **P1 — AWS & Operations** | [**P1_PRODUCTION_ACCEPTANCE_2026-12-08.md**](P1_PRODUCTION_ACCEPTANCE_2026-12-08.md) | `COMPLETE WITH LIMITATIONS` (research scope) |
| **P2 — Dataset & Features** | [**P2_DATASET_ACCEPTANCE.md**](P2_DATASET_ACCEPTANCE.md) *(hợp nhất)* · [archive P2 protocols](archive/) | `DATASET_READY (PASS_SCOPED)` |
| **P3 — ML Model Training & Eval** | [**P3_ML_MODEL_ACCEPTANCE.md**](P3_ML_MODEL_ACCEPTANCE.md) | `MODEL_READY (PASS_SCOPED)` (Model v3) |
| **P4 — Hybrid & Adaptive** | [P4_HYBRID_ADAPTIVE_ACCEPTANCE.md](P4_HYBRID_ADAPTIVE_ACCEPTANCE.md) | `HYBRID_READY (PASS_SCOPED)` |
| **P5 — Comparative Experiments** | [P5_RESEARCH_ACCEPTANCE.md](P5_RESEARCH_ACCEPTANCE.md) | `RESEARCH_VALIDATED (PASS_SCOPED)` |
