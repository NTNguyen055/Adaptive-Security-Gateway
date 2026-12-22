# P2 — Báo cáo Nghiệm thu Dataset & Feature Engineering (`Gate P2`)

- **Đề tài:** Nghiên cứu giải pháp Adaptive Security Gateway phòng chống tấn công lớp 7 dựa trên OpenResty và Machine Learning
- **Ngày nghiệm thu:** 18/12/2026 (benign nội bộ) · 19/12/2026 (FDC-03 external)
- **Trạng thái Gate P2:** **`DATASET_READY (PASS_SCOPED)`**
- **Tài liệu thiết kế liên quan:**
  - `docs/P2_DATASET_PROTOCOL.md`
  - `docs/P2_HYBRID_DATASET_PROTOCOL_ADDENDUM.md`
  - `docs/P2_ISOLATION_FOREST_PROTOCOL_ADDENDUM.md`

---

## 1. Tổng hợp các cổng kiểm định FDC-01 đến FDC-06

| Cổng FDC | Nội dung | Kết luận | Bằng chứng chính |
| --- | --- | --- | --- |
| **FDC-01** | Thu thập dữ liệu benign tổng hợp (user/doctor normal & legitimate burst) | `PASS_SCOPED` | `D:/ASG-Benchmark/P2.3/FDC_01_FORMAL_BENIGN_ACQUISITION.md` |
| **FDC-02** | Đối soát nguồn, coverage, actor/group, timing monotonic & independent journal | `PASS_SCOPED` | 424 request / 848 event trong 53 block, 0 loss/pending, độ rộng ánh xạ Gateway ≤ 13 ms |
| **FDC-03** | Nguồn lớp dương HTTP Flood (External Benchmark CSE-CIC-IDS2018) | `PASS_SCOPED` | `D:/ASG-Benchmark/P2.3/positive/FDC_03_EXTERNAL_ACCEPTANCE_V3_2026-12-19.md` |
| **FDC-04** | Trích xuất & đối khớp 10/10 đặc trưng `behavioral-v1` (10s/60s UTC) | `PASS_SCOPED` | 10/10 feature khớp reference trên 53 block, missing features = 0; `tests/behavioral` (104/104 PASS) |
| **FDC-05** | Phân vùng dataset, kiểm tra tách biệt 1.378 cặp block, lineage & ACL | `PASS_SCOPED` | Manifest v2: 18 train, 6 validation, 29 locked test; 899/899 tệp holdout bị từ chối đọc từ role dev |
| **FDC-06** | Dataset card & nghiệm thu tập dữ liệu benign nội bộ | `BENIGN_NOVELTY_DATASET_READY` | `D:/ASG-Benchmark/P2.3/ASG_P2_BENIGN_DATASET_CARD_V2.md` (SHA-256 FDC-06: `6ae535588b67a4b8152b7ac39c1920973636b75b9759dd19f3dc58fe8facc4b4`) |

---

## 2. Cấu trúc phân vùng Dataset đã nghiệm thu

### 2.1. Tập benign nội bộ ASG Research Lab (`53 block`, nhãn `benign_synthetic = 0`)
- **Train (`18` block):** 5 user normal, 5 doctor normal, 4 user burst, 4 doctor burst.
- **Validation (`6` block):** 2 user normal, 2 doctor normal, 1 user burst, 1 doctor burst.
- **Locked Test (`29` block):** 8 user normal, 7 doctor normal, 7 user burst, 7 doctor burst.

### 2.2. Tập External Benchmark CSE-CIC-IDS2018 (`58 cửa sổ`, 4 đặc trưng `arrival`)
- **Dev mở rộng cho Model v3 (`member-30..35`, `Wednesday-14-02-2018`):** 734 cửa sổ train (4 workstation) + 350 cửa sổ validation (2 workstation), `CLEAN_NO_LEAKAGE` (0 trùng lặp với `locked-external-manifest-v1.json`).
- **Locked External Evaluation (`locked-external-manifest-v1.json`, SHA-256 `a37d04902cb295cbb28fcb26f2b75a7ea9ce644b90fc17183d321dbd2fc2263f`):** 29 cửa sổ dương (17 GoldenEye + 12 Hulk từ 2 campaign) + 29 cửa sổ benign (29 workstation độc lập `member-01..29`).

---

## 3. Giới hạn phạm vi & Lưu giữ
- **External PCAP vs. Live ASG:** Tập CSE-CIC-IDS2018 chỉ kiểm định 4 đặc trưng `arrival`, không thay thế chứng nhận live Collector của ASG (kiểm chứng trực tiếp ở P4/P5).
- **Privacy:** Không lưu payload, credential, cookie, raw URI/UA hay IP thô trong projection đã kiểm tra. Hạn lưu giữ archive restricted P2 đã đăng ký: `2027-01-31 23:59:59 ICT`.
