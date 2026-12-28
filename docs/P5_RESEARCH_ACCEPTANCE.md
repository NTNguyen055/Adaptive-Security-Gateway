# P5 — Báo cáo Nghiệm thu Thực nghiệm Đối chứng & Hoàn thiện Nghiên cứu (`Gate P5`)

- **Đề tài:** Nghiên cứu giải pháp Adaptive Security Gateway phòng chống tấn công lớp 7 dựa trên OpenResty và Machine Learning
- **Ngày nghiệm thu:** 19/12/2026 (ICT)
- **Trạng thái Gate P5:** **`RESEARCH_VALIDATED (PASS_SCOPED)`**
- **Tài liệu liên quan:**
  - P0.9: `docs/P0_9_RESEARCH_ACCEPTANCE_2026-12-10.md` (`v0.2.0-rule-based-refined`)
  - P1: `docs/P1_PRODUCTION_ACCEPTANCE_2026-12-08.md`
  - P2/P3 FDC-03 (Model v3): `D:/ASG-Benchmark/P2.3/positive/FDC_03_EXTERNAL_ACCEPTANCE_V3_2026-12-19.md`
  - P4: `docs/P4_HYBRID_ADAPTIVE_ACCEPTANCE.md` (`HYBRID_READY`)

---

## 1. Thiết lập Thực nghiệm Đối chứng Full Stack (`tests/gateway_experiments/`)

- **Hạ tầng:** `tests/gateway_experiments/compose.lab.yml` chạy full stack thật gồm **MySQL 8 + Redis + Django/Gunicorn (`adaptive-security-app:benchmark-static-v3`) + ML Inference v3 (`asg-ml-inference:v3`) + OpenResty (`adaptive-security-gateway:local`)**.
- **Cô lập trạng thái:** Thực hiện `redis-cli FLUSHALL` trước mỗi cấu hình (`B`, `C0`, `C1`, `D`) để đảm bảo các cấu hình không kế thừa bộ đếm rate-limit của nhau.
- **Kịch bản & Nguồn tái lập:** `tests/gateway_experiments/run_policy_comparison.py` (seed `20261219`) và `tests/gateway_experiments/run_below_rate_limit.py`.
- **Dữ liệu đo thô:**
  - `D:/ASG-Benchmark/P5/p5-comparative-results-v2.json`
  - `D:/ASG-Benchmark/P5/p5-ml-capability-test-v1.json`

---

## 2. Kết quả Đối chứng `A / B / C0 / C1 / D` trên `E1–E5`

### 2.1. Tổng hợp HTTP Status, RPS & Độ trễ (`E1–E4`)

| Kịch bản | Cấu hình | Tổng req | Phân bố HTTP Status | RPS | Độ trễ TB | `p95` | `p99` |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: |
| **E1 — Normal** *(~1 req/s)* | **A** (Django Direct) | 15 | `200`: 15 | 0,94 | 39,18 ms | 122,45 ms | 122,45 ms |
| | **B** (Rule-Based) | 15 | `200`: 15 | 0,95 | 34,73 ms | 45,32 ms | 45,32 ms |
| | **C0** (ML Static `1/2`) | 15 | `200`: 8, `429`: 3, `403`: 4 | 0,95 | 32,45 ms | 44,95 ms | 44,95 ms |
| | **C1** (ML Adaptive `2/4`) | 15 | `200`: 11, `429`: 2, `403`: 2 | 0,94 | 35,86 ms | 45,61 ms | 45,61 ms |
| **E2 — Burst** *(2 cụm 6 req)* | **A** (Django Direct) | 12 | `200`: 12 | 7,10 | 39,60 ms | 54,88 ms | 54,88 ms |
| | **B** (Rule-Based) | 12 | `200`: 2, `429`: 10 | 7,62 | 16,17 ms | 29,72 ms | 29,72 ms |
| | **C0** (ML Static `1/2`) | 12 | `429`: 10, `403`: 2 | 7,64 | 14,02 ms | 17,46 ms | 17,46 ms |
| | **C1** (ML Adaptive `2/4`) | 12 | `429`: 10, `403`: 2 | 7,26 | 30,93 ms | 48,99 ms | 48,99 ms |
| **E3 — HTTP Flood** *(90 req)* | **A** (Django Direct) | 90 | `200`: 90 *(không chặn)* | 63,73 | 28,60 ms | 64,04 ms | 98,92 ms |
| | **B** (Rule-Based) | 90 | **`429`: 90** *(chặn 100%)* | 64,89 | 26,01 ms | 49,17 ms | 56,11 ms |
| | **C0** (ML Static `1/2`) | 90 | **`429`: 90** *(chặn 100%)* | 64,67 | 26,00 ms | 51,41 ms | 60,22 ms |
| | **C1** (ML Adaptive `2/4`) | 90 | **`429`: 90** *(chặn 100%)* | 69,35 | 17,69 ms | 27,49 ms | 33,19 ms |
| **E4 — Bot & Login Abuse** | **A** (Django Direct) | 10 | `403`: 10 *(CSRF Django)* | 13,95 | 21,24 ms | 31,30 ms | 31,30 ms |
| | **B** (Rule-Based) | 10 | `403`: 5, `429`: 5 | 12,39 | 30,17 ms | 44,77 ms | 44,77 ms |
| | **C0** (ML Static `1/2`) | 10 | `403`: 5, `429`: 5 | 12,61 | 28,95 ms | 33,11 ms | 33,11 ms |
| | **C1** (ML Adaptive `2/4`) | 10 | `403`: 5, `429`: 5 | 12,76 | 27,85 ms | 33,12 ms | 33,12 ms |

### 2.2. Kết quả `E5 — Outage Fallback & Recovery` (Cấu hình `D`)

| Pha | Tổng req | HTTP Status | RPS | Độ trễ TB | `p95` | Đánh giá |
| --- | ---: | --- | ---: | ---: | ---: | --- |
| **Outage** *(tắt `ml-inference`)* | 15 | **`200`: 15** (`0` lỗi 5xx) | 6,67 | 38,43 ms | 76,43 ms | Fallback an toàn về Rule-Based |
| **Recovery** *(bật lại `ml-inference`)* | 15 | `200`: 2, `429`: 2, `403`: 11 | 1,05 | 30,85 ms | 35,88 ms | Tự động phục hồi kết nối ML |

### 2.3. Kiểm thử Chuyên biệt Vùng xám dưới ngưỡng Rate-Limit (`B` vs. `C1`)

| Kịch bản | Cấu hình | Tổng req | HTTP Status | Kết quả | Độ trễ TB | `p95` |
| --- | --- | ---: | --- | --- | ---: | ---: |
| **Người dùng thật** *(~0,28 req/s)* | **B** (Rule-Based) | 10 | `200`: 10 | **`0%` FPR** | 46,62 ms | 77,40 ms |
| | **C1** (ML Adaptive) | 10 | `200`: 10 | **`0%` FPR** | 40,90 ms | 49,68 ms |
| **Bot né Rate-Limit** *(~1,85 req/s < 25 RPS, < 120/60s, UA Chrome)* | **B** (Rule-Based) | 30 | `200`: 30 | **Bỏ lọt `100%`** | 35,01 ms | 58,85 ms |
| | **C1** (ML Adaptive) | 30 | `200`: 11, `429`: 2, `403`: 17 | **Chặn `19/30` (`63,3%`; `19/19` sau pha warm-up)** | 45,93 ms | 73,30 ms |

### 2.4. Tài nguyên Hệ thống (`docker stats`)

| Container | CPU (%) | RAM sử dụng |
| --- | --- | --- |
| `gateway` (OpenResty + Lua) | `0,01% – 0,05%` | `12,37 – 18,02 MiB` |
| `ml-inference` (Model v3) | `0,20% – 29,39%` | `90,14 – 105,00 MiB / 512 MiB` |
| `redis` | `0,33% – 0,66%` | `5,25 – 5,83 MiB` |
| `app` (Django + Gunicorn) | `0,04% – 27,66%` | `118,20 – 118,30 MiB` |
| `db` (MySQL 8) | `0,50% – 0,89%` | `447,80 – 448,00 MiB` |

---

## 3. Phân tích Trung thực, Privacy & Hướng phát triển

1. **Đóng góp đã xác minh:**
   - Kiến trúc Hybrid bổ sung ML v3 vào OpenResty gần như không gây overhead (`p95 ~45 ms` trên `E1`), bảo toàn 100% kiểm soát bắt buộc (`E4`), fail-safe khi ML sự cố (`E5`), giảm báo nhầm so với ML tĩnh (`C1` giảm từ `46,67%` xuống `26,67%` trên `E1`), và phát hiện hiệu quả bot vùng xám dưới ngưỡng Rate-Limit cứng (`19/19` sau warm-up so với `0/30` ở Rule-Based).
2. **Kết quả chưa cải thiện & giới hạn:**
   - Trên `E1` (`~1 req/s`), `C0` (`46,67%`) và `C1` (`26,67%`) vẫn phát sinh cảnh báo sai do `rate_scales = [9, 63]` học từ tập dev ngoại tuyến nhỏ hơn `10 req/10s`; khuyến nghị giữ `SHADOW` hoặc hiệu chuẩn `rate_scales` theo tải nền của ứng dụng mục tiêu trước khi bật `ENFORCE`.
   - Model v3 sử dụng 4 đặc trưng `arrival`, không thay thế WAF/JWT/CSRF cho tấn công payload/xác thực gửi chậm và chưa bao phủ DDoS phân tán siêu chậm.
3. **Privacy Review:** Toàn bộ cache `ml_window_cache` và `ml_verdict_cache` chỉ lưu khóa băm MD5 và mốc thời gian epoch-ms ngắn hạn (TTL `120s`), không lưu IP thô, payload, cookie hay PII.
4. **Hướng phát triển tiếp theo:**
   - **Thử nghiệm thu thập & kiểm định dữ liệu tấn công trên live ASG (đủ 10 đặc trưng `behavioral-v1`) trong lab cô lập** (quét URI `4xx`, brute-force `login_failure`, đổi `User-Agent`, HTTP flood ≤ 256 req/block phù hợp cap 512 sự kiện của Collector) để phát triển Model v4.
   - **Tương quan toàn cục (Global Correlation)** cho DDoS phân tán siêu chậm (Distributed Low-and-Slow).

---

## 4. Đồng bộ Tài liệu Luận văn
- `D:/ASG-Benchmark/P2.3/CHUONG_THUC_NGHIEM_ASG.docx` (đã cập nhật số liệu P2–P5; bản gốc sao lưu tại `.docx.bak`).
- `D:/ASG-Benchmark/P2.3/KET_LUAN_VA_HUONG_PHAT_TRIEN_ASG.docx` (đã cập nhật kết luận & hướng phát triển; bản gốc sao lưu tại `.docx.bak`).
- `D:/ASG-Benchmark/P2.3/ASG_THESIS_COMPLETION_SCOPE.md` (đã cập nhật toàn bộ P0–P5).
