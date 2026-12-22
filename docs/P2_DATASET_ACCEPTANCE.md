# P2 — Báo cáo Hợp nhất Nghiệm thu Dataset & Feature Engineering (`Gate P2`)

- **Đề tài:** Nghiên cứu giải pháp Adaptive Security Gateway phòng chống tấn công lớp 7 dựa trên OpenResty và Machine Learning
- **Ngày nghiệm thu:** 18/12/2026 (benign nội bộ) · 19/12/2026 (FDC-03 external)
- **Trạng thái Gate P2:** **`DATASET_READY (PASS_SCOPED)`**
- **Tài liệu thiết kế & protocol đã đồng bộ vào báo cáo này:**
  - [P2_DATASET_PROTOCOL.md](archive/P2_DATASET_PROTOCOL.md) (`1.0-draft` — giao thức nền, schema `behavioral-v1`, privacy & ground-truth invariants)
  - [P2_HYBRID_DATASET_PROTOCOL_ADDENDUM.md](archive/P2_HYBRID_DATASET_PROTOCOL_ADDENDUM.md) (`1.1-hybrid-draft` — chiến lược kết hợp dữ liệu nội bộ ASG và nguồn công khai có kiểm định riêng)
  - [P2_ISOLATION_FOREST_PROTOCOL_ADDENDUM.md](archive/P2_ISOLATION_FOREST_PROTOCOL_ADDENDUM.md) (`1.2-isolation-forest-draft` — chuyển hướng P2-IF-00 benign novelty, hồ sơ FDC-05 precollected holdout)
  - [ASG_P2_P5_ISOLATION_FOREST_MIGRATION_HANDOFF.md](archive/ASG_P2_P5_ISOLATION_FOREST_MIGRATION_HANDOFF.md) (hồ sơ chuyển hướng ban đầu ngày 16/12)

---

## 1. Hợp đồng Dữ liệu, Privacy & Phân vùng kế thừa từ Protocol P2
- **Schema chuẩn `behavioral-v1` (10 đặc trưng):** `requests_per_10s`, `requests_per_60s`, `avg_interarrival_ms`, `interarrival_std_ms`, `unique_uri_count`, `http_4xx_ratio`, `http_5xx_ratio`, `avg_request_size`, `user_agent_change_count`, `login_failure_count`.
- **Source reference (`ml/behavioral/`):** `feature_reference.py`, `model_input.py`, `label_reference.py`, `split_contract.py`; kiểm thử đơn vị `tests/behavioral` (`104/104` PASS).
- **Quy tắc chống rò rỉ & Privacy:** Không dùng dữ liệu bệnh nhân thật, credential, cookie, raw URI/UA hay IP thô; chỉ dùng token giả danh 32-hex và dữ liệu tổng hợp/công khai hợp lệ; không gộp chung lớp dương ngoài lab với lớp âm nội bộ trong cùng một tập đánh giá chưa kiểm định domain shift; giữ nguyên ngoại lệ precollected holdout (`test-07..test-35`) theo `P2-IF-00`.

---

## 2. Tổng hợp các cổng kiểm định FDC-01 đến FDC-06

| Cổng FDC | Nội dung | Kết luận | Bằng chứng chính |
| --- | --- | --- | --- |
| **FDC-01** | Thu thập dữ liệu benign tổng hợp (user/doctor normal & legitimate burst) | `PASS_SCOPED` | `D:/ASG-Benchmark/P2.3/FDC_01_FORMAL_BENIGN_ACQUISITION.md` |
| **FDC-02** | Đối soát nguồn, coverage, actor/group, timing monotonic & independent journal | `PASS_SCOPED` | 424 request / 848 event trong 53 block, 0 loss/pending, độ rộng ánh xạ Gateway ≤ 13 ms |
| **FDC-03** | Nguồn lớp dương HTTP Flood (External Benchmark CSE-CIC-IDS2018) | `PASS_SCOPED` | `D:/ASG-Benchmark/P2.3/positive/FDC_03_EXTERNAL_ACCEPTANCE_V3_2026-12-19.md` |
| **FDC-04** | Trích xuất & đối khớp 10/10 đặc trưng `behavioral-v1` (10s/60s UTC) | `PASS_SCOPED` | 10/10 feature khớp reference trên 53 block, missing features = 0; `tests/behavioral` (104/104 PASS) |
| **FDC-05** | Phân vùng dataset, kiểm tra tách biệt 1.378 cặp block, lineage & ACL | `PASS_SCOPED` | Manifest v2: 18 train, 6 validation, 29 locked test; 899/899 tệp holdout bị từ chối đọc từ role dev |
| **FDC-06** | Dataset card & nghiệm thu tập dữ liệu benign nội bộ | `BENIGN_NOVELTY_DATASET_READY` | `D:/ASG-Benchmark/P2.3/ASG_P2_BENIGN_DATASET_CARD_V2.md` (SHA-256 FDC-06: `6ae535588b67a4b8152b7ac39c1920973636b75b9759dd19f3dc58fe8facc4b4`) |

---

## 3. Cấu trúc phân vùng Dataset & Xử lý Nguồn công khai

### 3.1. Tập benign nội bộ ASG Research Lab (`53 block`, nhãn `benign_synthetic = 0`)
- **Train (`18` block):** 5 user normal, 5 doctor normal, 4 user burst, 4 doctor burst.
- **Validation (`6` block):** 2 user normal, 2 doctor normal, 1 user burst, 1 doctor burst.
- **Locked Test (`29` block):** 8 user normal, 7 doctor normal, 7 user burst, 7 doctor burst.
*(24 block dev cũ và `test-01..06` nằm ngoài membership v2.)*

### 3.2. Xử lý các nguồn công khai (`P2_HYBRID_DATASET_PROTOCOL_ADDENDUM.md` & `FDC-03`)

| Nguồn công khai | Phạm vi & Ghi nhận | Disposition chính thức |
| --- | --- | --- |
| **CSE-CIC-IDS2018 (PCAP HTTP Arrival)** | 29 dương (17 GoldenEye + 12 Hulk) + 29 benign (`member-01..29`) khóa trong `locked-external-manifest-v1.json`; `member-30..35` (`734` train + `350` val) dùng cho dev v3 (`CLEAN_NO_LEAKAGE`). | **`PASS_SCOPED`** (4 đặc trưng `arrival`, chốt FDC-03) |
| **AIT (`ait-http-window-v1`)** | 3.158 cửa sổ (30 dương), Random Forest LOTO M3 F1 `0,787`. | Exploratory only |
| **CICIDS2017 Friday & HTTP-GET CCE** | DDoS mixed với BENIGN, thiếu UA. | Exploratory only |
| **CSE-CIC-IDS2018 host logs / HOIC** | Không khớp mẫu HTTP / quá ít mẫu (`5` frame). | Not admitted / Quarantined |

---

## 4. Giới hạn phạm vi & Lưu giữ
- **External PCAP vs. Live ASG:** Tập CSE-CIC-IDS2018 chỉ kiểm định 4 đặc trưng `arrival`, không thay thế chứng nhận live Collector của ASG (đã kiểm chứng tiếp ở P4/P5 và đề xuất thu thập 10 đặc trưng tấn công live trong hướng phát triển).
- **Lưu giữ:** Hạn lưu giữ archive restricted P2 đã đăng ký là `2027-01-31 23:59:59 ICT`.
