# P3 — Báo cáo Nghiệm thu Huấn luyện, Hiệu chuẩn & Đánh giá ML (`Gate P3`)

- **Đề tài:** Nghiên cứu giải pháp Adaptive Security Gateway phòng chống tấn công lớp 7 dựa trên OpenResty và Machine Learning
- **Ngày nghiệm thu:** 18/12/2026 (v1, v2) · 19/12/2026 (v3 & FDC-03 `PASS_SCOPED`)
- **Trạng thái Gate P3:** **`MODEL_READY (PASS_SCOPED)`**
- **Mã nguồn P3:** `ml/model_training/` (`benign_comparison.py`, `guarded_comparison.py`, `evaluate_frozen_holdout.py`)
- **Tái lập kết quả cũ:** `evaluate_frozen_holdout.py` kiểm tra checksum và nạp mã từ `source/ml/p3/` trong bản lưu thực nghiệm. Giữ nguyên cấu trúc bản lưu và dùng đúng phiên bản mã đã khóa khi đối chiếu kết quả.
- **Model chính được chọn cho P4/P5:** **Model v3 Hybrid** (`p3-benign-run-v3`)
  - Freeze SHA-256: `a6447c7e6ddd45c8153d689962cae760bc148c550cec7c9c0ed43cf9520ad349`
  - Đường dẫn artifact khóa: `D:/ASG-Benchmark/P2.3/p3-benign-run-v3/frozen-model-thresholds.json`

---

## 1. Tiến trình phát triển & phản biện mô hình (`v1 → v2 → v3`)

### 1.1. Đánh giá trên Benign Holdout nội bộ ASG (`29` block độc lập mỗi phiên)

| Phiên bản | Cơ chế | Cảnh báo sai | FPR | Cận trên 95% | Tiêu chí `≤ 10%` |
| --- | --- | ---: | ---: | ---: | --- |
| **Baseline đếm request** | `max(c10/s10, c60/s60) > 1,0` | 0/29 | 0,00% | 9,81% | Đạt (đối chứng) |
| **Isolation Forest v1** | Raw 4 đặc trưng `arrival`, ngưỡng `0,569309` | 9/29 | 31,03% | 47,90% | Không đạt |
| **Isolation Forest v2** | Raw + timing envelope `±500 ms` theo count context | **0/29** | **0,00%** | **9,81%** | **Đạt** (trong lab) |

### 1.2. Đánh giá One-Shot trên External CSE-CIC-IDS2018 (`58` cửa sổ: 29 Dương + 29 Benign)

| Mô hình | TP | FP | TN | FN | Recall | Precision | F1 | FPR | Kết luận |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Baseline đếm request | 28 | 0 | 29 | 1 | 96,55% | 100,00% | 0,9825 | 0,00% | Đối chứng |
| Isolation Forest v2 (có guard) | 14 | 29 | 0 | 15 | 48,28% | 32,56% | 0,3889 | 100,00% | Không đạt (domain shift + bão hòa Hulk) |
| **Model v3 — Scaled IF đơn lẻ** | 26 | 0 | 29 | 3 | 89,66% | 100,00% | 0,9455 | 0,00% | Đạt |
| **Model v3 — Hybrid (chính)** | **28** | **0** | **29** | **1** | **96,55%** | **100,00%** | **0,9825** | **0,00%** | **Đạt (chốt FDC-03)** |

---

## 2. Đặc tả Model v3 (`p3-benign-run-v3`)
- **Đầu vào (4 đặc trưng `arrival`, schema `behavioral-v1`):** `requests_per_10s`, `requests_per_60s`, `avg_interarrival_ms`, `interarrival_std_ms`.
- **Tiền xử lý:** `log1p(max(0, x))` kết hợp `RobustScaler` (fit median & IQR trên 752 mẫu Train v3 sạch).
- **Quy tắc quyết định:** `(if_score > 0,7302623067933338) OR (rate_score > 1,0)` với `rate_scales = [9, 63]`.
- **Hiệu chuẩn Validation v3 (`356` mẫu = `6` ASG lab + `350` CSE workstation `member-34..35`):** `0/356` cảnh báo sai (`0,00%` FPR).
- **Phân tách nguồn trên tập chấm 58 cửa sổ:** GoldenEye `16/17` (`Scaled IF` `14/17`), Hulk `12/12` (`Scaled IF` `12/12`), Benign Background `0/29`.

---

## 3. Giới hạn phạm vi bắt buộc
1. **External PCAP vs. Live ASG:** Kết quả CSE-CIC-IDS2018 chỉ kiểm định 4 đặc trưng `arrival` trích từ PCAP, không thay thế chứng nhận live Collector hoặc availability của ASG.
2. **Đơn vị độc lập:** 29 cửa sổ dương thuộc 2 chiến dịch tấn công (17 GoldenEye + 12 Hulk), không phải 29 lần chạy độc lập.
3. **Kỷ luật holdout:** Cả holdout nội bộ v1/v2 và `locked-external-manifest-v1.json` đều đã dùng hết lượt chấm đăng ký, không mở lại để tinh chỉnh ngưỡng.
