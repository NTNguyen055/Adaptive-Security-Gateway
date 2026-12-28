# P4 — Báo cáo Nghiệm thu Hybrid & Adaptive Decision Engine (`Gate P4`)

- **Đề tài:** Nghiên cứu giải pháp Adaptive Security Gateway phòng chống tấn công lớp 7 dựa trên OpenResty và Machine Learning
- **Ngày nghiệm thu:** 19/12/2026 (ICT)
- **Trạng thái Gate P4:** **`HYBRID_READY (PASS_SCOPED)`**
- **Model ML tích hợp:** `p3-benign-run-v3` (Hybrid Scaled Isolation Forest + Monotonic Rate Guard)
  - Freeze SHA-256: `a6447c7e6ddd45c8153d689962cae760bc148c550cec7c9c0ed43cf9520ad349`
  - Nguồn nghiệm thu FDC-03: `D:/ASG-Benchmark/P2.3/positive/FDC_03_EXTERNAL_ACCEPTANCE_V3_2026-12-19.md`

---

## 1. Kiến trúc & Thành phần đã triển khai (Bước 1–4)

| Bước | Thành phần | Tệp nguồn chính | Chức năng cốt lõi |
| --- | --- | --- | --- |
| **Bước 1** | Internal ML Inference Service | `ml/inference/predictor.py`, `ml/inference/app.py`, `ml/inference/Dockerfile` | Cung cấp `GET /health` & `POST /predict` nội bộ; kiểm tra SHA-256 artifact Model v3 khi khởi động; validate 4 đặc trưng `arrival` (trả `abstention` nếu input lỗi). |
| **Bước 2** | Sliding Window & Async Cache | `nginx/lua/ml_window_tracker.lua`, `nginx/lua/ml_inference_client.lua`, `nginx/nginx.conf` | Theo dõi cửa sổ trượt `10s`/`60s` với bounded history (tối đa `256` mẫu/group, TTL `120s`, không lưu PII); đọc verdict `O(1)` từ `ngx.shared.DICT`, cập nhật bất đồng bộ qua `ngx.timer.at` (timeout `80 ms`). |
| **Bước 3** | Adaptive Decision Engine | `nginx/lua/adaptive_policy.lua`, `nginx/lua/security_policy.lua` | Hỗ trợ `ML_MODE=off|shadow|enforce`; bảo toàn quyền tối cao của WAF/JWT/CSRF; hysteresis (`2` lần $\rightarrow$ `THROTTLE` 429, `4` lần $\rightarrow$ `BLOCK_REQUEST` 403 tạm thời, `create_ip_ban=false`), cooldown (`2` lần sạch hoặc idle `60s`), và outage fallback về Rule-Based. |
| **Bước 4** | Gateway Hook & Docker Compose | `nginx/lua/ml_adaptive_hook.lua`, `docker-compose.research.yml`, `tests/ml_integration/compose.lab.yml` | Nối vào luồng `location /` của `nginx.conf`; đóng gói `ml-inference` (mount `:ro`, giới hạn `512m` RAM, `0.5` CPU) và kiểm thử tích hợp E2E. |

---

## 2. Kết quả Kiểm thử & Xác minh

### 2.1. Kiểm tra cú pháp & Unit Test

| Bộ kiểm thử | Lệnh / Phạm vi | Kết quả |
| --- | --- | --- |
| Cấu hình Nginx | `openresty -t` trên `nginx/nginx.conf` | **PASS** (syntax ok) |
| ML Inference Service | `tests/ml_integration/test_ml_inference_service.py` | **5/5 PASS** (SHA-256, parity 58/58 cửa sổ v3 tới `1e-12`, abstention, HTTP `/health` & `/predict`) |
| Sliding Window & Cache | `nginx/tests/test_ml_window_and_cache.lua` | **8/8 PASS** (đếm `10s/60s`, bounded cap 256, debounce, async timer, outage error) |
| Adaptive Policy | `nginx/tests/test_adaptive_policy.lua` | **7/7 PASS** (`off`/`shadow` parity, mandatory controls, hysteresis, cooldown, fallback) |
| Regression P0.9 | `nginx/tests/test_security_policy.lua` | **47/47 PASS** (bảo toàn 100% hợp đồng Rule-Based P0.9) |

### 2.2. Kiểm thử tích hợp End-to-End Docker Compose (`tests/ml_integration/run_adaptive_e2e.py`)

| Kịch bản | Số request | HTTP Status | Độ trễ TB (`mean`) | Độ trễ `p95` | Đánh giá |
| --- | ---: | --- | ---: | ---: | --- |
| **1. `OFF` mode** | 15 | `200`: 15 | `21,60 ms` | `37,04 ms` | Thuần Rule-Based, không phát sinh log `[ML_ADAPTIVE]` |
| **2. `SHADOW` mode** | 25 | `200`: 25 | `33,42 ms` | `49,82 ms` | Parity 100% với `OFF`, ghi log `model=p3-benign-run-v3` |
| **3. `ENFORCE` mode** | 30 | `200`: 2, `429`: 5, `403`: 23 | `24,74 ms` | `35,97 ms` | Tự động leo thang hysteresis `200 → 429 → 403` khi flood |
| **4. `OUTAGE FALLBACK`** | 11 | `200`: 11 | — | — | Tắt `ml-inference` $\rightarrow$ Gateway fallback về Rule-Based, ghi `fallback=true` |

---

## 3. Ràng buộc an toàn & Chuyển tiếp sang P5

1. **Ràng buộc an toàn đã xác minh:**
   - WAF, JWT, CSRF và các luật bắt buộc luôn chạy trước và không bị ML ghi đè.
   - Điểm ML đơn lẻ không tạo IP blacklist dài hạn (`create_ip_ban = false`).
   - Khi `ml-inference` gặp sự cố hoặc timeout (`80 ms`), Gateway tự động fallback về Rule-Based mà không trả `502`/`503`.
2. **Phạm vi kiểm chứng tiếp theo tại P5:**
   - Chạy thực nghiệm đối chứng các cấu hình (`Backend A`, `Rule-Based B`, `ML Static C0`, `Adaptive C1`, `ML Outage D`) trên bộ kịch bản `E1–E5` để thu thập số liệu so sánh chính thức cho luận văn.
