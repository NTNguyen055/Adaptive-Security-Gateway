# P1.0 · Kế hoạch giám sát vận hành ASG

**P1.4 · Production Readiness & Integration** · [Quy trình vận hành và kết quả kiểm thử](../../monitoring/release/README.md). Probe tự động tại 01.1 chuyển sang HTTPS /health/ để tránh làm sai lệch traffic ứng dụng. Kiểm tra HTML trang chủ là phép thử riêng. Reader dùng UID/GID 65532:101. Đã bổ sung chuẩn hóa quyền log khi CD, lịch xoay log tùy chọn và cấu hình Grafana theo commit. Chưa kích hoạt trên production. Các mục trước P1.4 bên dưới giữ nguyên làm lịch sử.

**P1.3 · Grafana Dashboard Redesign** · Đã triển khai trên nhánh P1. [Hướng dẫn, cấu hình nguồn và ánh xạ panel](../../grafana/README.md). Năm UID, 46 panel chính và bốn hàng Diagnostics thu gọn. Cấu hình mặc định dùng 33 panel truy vấn và 13 trạng thái Not configured cho các nguồn chưa bật. Đã kiểm tra Grafana cục bộ ở 1366×768 và 1920×1080 với phản hồi giả lập. Chưa triển khai production. Các bảng P1.0 bên dưới là mốc khảo sát ban đầu.

**Điều kiện vận hành** · Commit a15acd0 đã khôi phục fingerprint WP4 mà không đổi cấu hình YAML. Chưa chạy workload WP4. Giữ probe ngoài benchmark, chưa bật probe hay Loki trên production. Cần xử lý quyền rotation, kiểm chứng reboot, retention và độ trễ khởi động trên staging trước khi bật các nguồn tương ứng.

**Mốc rà soát** · 23/12/2026, nhánh `codex/observability-p1` từ Main #15 `c7fd80b`. P1.0 chốt phạm vi, nguồn và tiêu chí nghiệm thu. Chưa triển khai dashboard mới, exporter, rule cảnh báo hay thay đổi production.

**P1.1** · Đã bổ sung [metric Gateway](../../nginx/lua/gateway_telemetry.lua) cho 02.8 và 04.8, kiểm thử local. Bảng dưới và trạng thái Có/Thiếu trong từng trang vẫn mô tả production tại P1.0. Xem [cách đối soát](#p11-validation) sau khi triển khai.

**Mục tiêu vận hành** · Từ trang 01, trong 10–15 giây người trực xác định được website có phục vụ được không, dấu hiệu nào bất thường và cần mở trang nào. Trong tối đa hai lần bấm, truy cập được biểu đồ hoặc bảng sự kiện liên quan ở cùng khoảng thời gian. Đây là tiêu chí kiểm thử giao diện.

| Trang | Câu hỏi | Dùng ngay | Cần bổ sung | Tổng |
|---|---|---:|---:|---:|
| 01 — System Overview | Website có vấn đề gì cần xử lý? | 5 | 3 | 8 |
| 02 — Traffic & Performance | Lỗi và độ trễ nằm ở đâu? | 7 | 1 | 8 |
| 03 — Security Monitoring | Gateway đã can thiệp vì sao? | 11 | 1 | 12 |
| 04 — ML & Adaptive Security | ML có phục vụ được và có can thiệp không? | 6 | 2 | 8 |
| 05 — Infrastructure & Services | Dịch vụ hoặc tài nguyên nào có vấn đề? | 1 | 9 | 10 |
| **Tổng** | **Panel chính, không tính hàng Diagnostics thu gọn** | **30** | **16** | **46** |

**Có** nghĩa là đủ nguồn cho truy vấn thiết kế, chưa khẳng định panel mới đã triển khai. **Thiếu** bao gồm nguồn một phần cần tích hợp. Nhiều panel dùng chung một nguồn. Không cần tạo 16 metric mới riêng biệt.

## 1. Bằng chứng từ production

Đọc qua SSM và Prometheus tại T = 14:24:11 UTC+7, Unix 1798010651. SHA EC2 trùng Main #15. Một target Gateway UP, 234 mẫu ở lần scrape gần nhất, `nginx_metric_errors_total=0`. Gateway và Prometheus có StartedAt 13:16:59, RestartCount 0. Không suy ra nguyên nhân khởi động từ các trường này.

| Đối soát | Kết quả tại T | Hệ quả cho giao diện |
|---|---|---|
| Độ phủ theo lịch 15 giây | 30 phút có 120/120 mẫu đều UP. 6 giờ có 268/1.440 mẫu. 24 giờ có 2.146/5.760 mẫu | Tách độ phủ khỏi trạng thái hiện tại. Không suy ra uptime website từ up. |
| HTTP | 105 application + 200 health + 267 metrics + 2 other = 574. Chênh lệch từng status, count, sum và 8 bucket bằng 0 tại độ chính xác kiểm tra | Chỉ application làm mẫu số ở 01/02. Probe có thể lấn át traffic nếu vẽ chung. |
| Security | 1 block, lý do waf_xss | Một hành động và một lý do của cùng lượt. Chưa xác nhận một cuộc tấn công riêng biệt. |
| ML Shadow | 43 outcome = 15 benign + 22 anomaly + 6 fallback. 37 hit + 6 miss. 18 predict success, 0 timeout và 0 lỗi gọi quan sát được. 6 fallback đều no_verdict | Không đồng nhất một lần inference với một request. Không coi anomaly là ground truth. |
| Hành vi | 101 arrivals gồm main 42, static 57, login 2 | Luồng quan sát hành vi có phạm vi hẹp hơn 105 application. Không dùng thay mẫu số HTTP. |

Các số đếm trên là snapshot counter đang chạy, không phải tổng kể từ CD hoặc tổng trong 6 giờ. So với [baseline Main #14](EC2_BASELINE_2026-12-23_main-14.md), đã xác minh có traffic ứng dụng và ML sau P0. Chưa đủ lịch sử liên tục để nghiệm thu 24 giờ.

## 2. Danh mục nguồn hiện có

Các mã dưới đây chỉ dùng để tham chiếu giữa các bảng kế hoạch. Mọi tiêu đề, mô tả, legend, tooltip, trạng thái, đơn vị, liên kết và thông báo trên Grafana dùng tiếng Anh.

| Mã | Nguồn tại Main #15 | Phạm vi |
|---|---|---|
| H | [Gateway](../../nginx/nginx.conf) · `asg_http_requests_total{traffic_class,status}`, `asg_http_request_duration_seconds{traffic_class}` | Counter và histogram. Application gồm bot, redirect, static, media, lỗi và request bị chặn. Không phải số người dùng. |
| H0 | `nginx_http_requests_total{status}`, `nginx_http_request_duration_seconds` | Toàn bộ traffic. Giữ nguyên cho ASG-Benchmark và đối soát. |
| S | [Quyết định cuối](../../nginx/lua/security_terminal.lua) và [nhãn](../../nginx/lua/metrics_labels.lua) · `nginx_security_decisions_total{action,reason}`, `nginx_security_risk_score{action}` | Bỏ qua pass/not_evaluated trong counter. Một reason theo ưu tiên. Histogram chỉ nhận điểm cuối đủ điều kiện. |
| M | [ML hook](../../nginx/lua/ml_adaptive_hook.lua) · `nginx_ml_decisions_total{mode,outcome,fallback}`, `nginx_ml_if_score`, `nginx_ml_inference_latency_seconds` | Số lượt đánh giá và giá trị từ verdict, có thể dùng lại. Request bị chặn sớm có thể chưa vào hook. |
| C | [ML telemetry](../../nginx/lua/ml_telemetry.lua) · `asg_ml_mode`, `asg_ml_cache_lookups_total{result}`, `asg_ml_refresh_total{result}`, `asg_ml_refresh_errors_total{stage}`, `asg_ml_fallback_total{mode,reason}` | Mode hiện tại 0/1/2 tương ứng Off/Shadow/Enforce. previous_* là lỗi đã lưu từ trước. |
| P | `asg_ml_predict_total{result}`, `asg_ml_predict_duration_seconds` | Lần gọi HTTP đã hoàn tất, gồm cả lỗi. Timeout thuộc tập lỗi. Abstention tách riêng. |
| B | [Behavior observer](../../nginx/lua/behavior_observer.lua) · `nginx_behavior_arrivals_total`, `nginx_behavior_completions_total`, `nginx_behavior_request_bytes_total`, `nginx_behavior_size_samples_total`, `nginx_behavior_login_outcomes_total`, `nginx_behavior_observation_errors_total` | Bốn họ đầu có mẫu tại T. Hai họ cuối có trong code, chưa thấy chuỗi tại T. Dùng cho chẩn đoán. Request bytes không đo lưu lượng mạng EC2. |
| T | [Prometheus](../../prometheus/prometheus.yml) · `up`, `scrape_duration_seconds`, `scrape_samples_scraped`, `scrape_samples_post_metric_relabeling`, `scrape_series_added`, `nginx_metric_errors_total` | Hiện chỉ có job adaptive_security_gateway. Không dùng up làm health của Django, MySQL hoặc ML. |
| L | [Log Gateway](../../nginx/nginx.conf) · security_json_v3 trong security.v2.json.log | Có timestamp, action, reason, route_class, status và upstream_response_time, có đường dẫn không ghi log. Chưa có datasource sự kiện. Không dùng stream audit chứa IP. |

## 3. Danh sách panel và đường điều tra

Quy ước chung cho H/S/M/C/P. Lọc đúng job Gateway và môi trường. Tổng khoảng chọn dùng Instant tại cuối khoảng, `sum(increase(...[$__range]))` theo từng chuỗi trước khi cộng. Hiển thị số nguyên ước tính, giải thích trong tooltip. Tốc độ dùng `sum(rate(...[5m])) * 60` đơn vị req/min hoặc events/min. Tỷ lệ dùng cùng tập, cùng cửa sổ, mẫu số dương. Phân vị dùng `histogram_quantile` trên rate 5 phút cộng theo le, hiển thị ms. Không lấy trung bình các p95. Khi thiếu mẫu, không thay bằng 0.

### 01 — System Overview

| ID | Panel | Dạng | Nguồn, cách đọc và đích |
|---|---|---|---|
| 01.1 | Website Availability | Status | Thiếu · probe HTTPS bên ngoài EC2 trên trang công khai ổn định. Kiểm tra TLS, status và nội dung kỳ vọng → 05.1 |
| 01.2 | Service Health | Status | Thiếu · tổng hợp số dịch vụ healthy/expected từ 05.1, nêu tên dịch vụ gặp lỗi hoặc mất mẫu → 05.1 |
| 01.3 | Request Rate | Stat | Có · H application, req/min → 02.5 |
| 01.4 | HTTP Error Rate | Stat | Có · H application 5xx / application, 5 phút → 02.6 |
| 01.5 | Response Time — P95 | Stat | Có · H application p95, 5 phút → 02.7 |
| 01.6 | Security Interventions | Stat | Có · S block + limit + reject, loại unavailable → 03.10 |
| 01.7 | Traffic Overview | Time series | Có · H tổng application và phần 5xx cùng đơn vị req/min, đánh dấu CD → 02.5 |
| 01.8 | Active Alerts | Alert list | Thiếu · rule và trạng thái Grafana Alerting, severity, service, since, link → panel gốc. Chưa có rule thì Not configured. |

### 02 — Traffic & Performance

| ID | Panel | Dạng | Nguồn, cách đọc và đích |
|---|---|---|---|
| 02.1 | Total Application Requests | Stat | Có · H tổng application trong khoảng |
| 02.2 | HTTP Success Rate | Stat | Có · H 2xx / application trong khoảng. 3xx hiển thị riêng ở 02.6 |
| 02.3 | Client Error Rate | Stat | Có · H 4xx / application, gồm cả phản hồi chính sách → 03.10 |
| 02.4 | Server Error Rate | Stat | Có · H 5xx / application trong khoảng → 05.1 |
| 02.5 | Request Rate Over Time | Time series | Có · H application. Mở Diagnostics để so với health, metrics, other và H0 |
| 02.6 | HTTP Status Breakdown | Bar chart | Có · H theo status, chỉ nhóm có phát sinh, drill-down 403/429 → 03, 503 → 05 |
| 02.7 | Response Time — P50/P95/P99 | Time series | Có · H application. Hiển thị số mẫu cùng tooltip, đánh dấu Low sample size khi không đủ dữ liệu |
| 02.8 | Gateway & Backend Latency | Time series | Thiếu · histogram cho cùng tập request đã proxy hợp lệ, so p95 end-to-end và p95 upstream → 05. Không trừ hai phân vị để suy ra overhead |

### 03 — Security Monitoring

Các ô 03.4–03.9 là bộ lọc reason trên cùng tập can thiệp của 01.6. Mỗi ô độc lập, liên kết đến 03.12 có bộ lọc. Không cộng chúng với tổng theo action.

| ID | Panel | Dạng | Nguồn, cách đọc và đích |
|---|---|---|---|
| 03.1 | Blocked Requests | Stat | Có · S action=block, không suy ra từ tất cả HTTP 403 |
| 03.2 | Rate-Limited Requests | Stat | Có · S action=limit |
| 03.3 | Inspection Rejections | Stat | Có · S action=reject |
| 03.4 | Bad Bot | Stat | Có · S bad_bot_scanner hoặc bad_bot_headless |
| 03.5 | Brute Force | Stat | Có · S brute_force_attack |
| 03.6 | IP Blacklist | Stat | Có · S ip_blacklist, manual, auto, cached |
| 03.7 | SQL Injection | Stat | Có · S waf_sqli |
| 03.8 | Cross-Site Scripting | Stat | Có · S waf_xss |
| 03.9 | Geo Blocking | Stat | Có · S geo_block |
| 03.10 | Security Actions Over Time | Time series | Có · S theo action, tách unavailable → 05.1 |
| 03.11 | Security Reasons Breakdown | Bar chart | Có · S theo nhóm loại trừ nhau, gồm JWT, XFF, rate limit, risk, inspection và other. Tổng không cộng lại từ Stat đã làm tròn |
| 03.12 | Recent Security Events | Table | Thiếu · L đã lọc, mới nhất trước. Time, Reason, Action, HTTP, Route. Tối đa 50 dòng, lọc theo action/reason. Ghi rõ phạm vi log |

### 04 — ML & Adaptive Security

| ID | Panel | Dạng | Nguồn, cách đọc và đích |
|---|---|---|---|
| 04.1 | ML Service Health | Status | Thiếu · probe trực tiếp /health của ML, kiểm tra status và model_version → 05.1 |
| 04.2 | Operating Mode | Status | Có · C tại cuối khoảng. Mode hiện tại khác lịch sử trên 04.6 |
| 04.3 | ML Evaluations | Stat | Có · M tổng outcome trong khoảng |
| 04.4 | Anomaly Rate | Stat | Có · M shadow anomaly / (shadow anomaly + shadow benign), ghi rõ Shadow only. Ngoài phạm vi hiển thị N/A. Không suy ra độ chính xác hay tỷ lệ tấn công |
| 04.5 | Fallback Rate | Stat | Có · M fallback / mọi outcome cùng mode và khoảng → ML Diagnostics theo C |
| 04.6 | ML Decision Breakdown | Bar chart | Có · M theo mode và outcome, phân biệt benign, anomaly, fallback, throttle, block |
| 04.7 | Inference Latency — P50/P95 | Time series | Có · P mỗi lần gọi thực tế gồm lỗi, số mẫu trong tooltip, mở kết quả predict khi chậm |
| 04.8 | Adaptive Security Actions | Time series | Thiếu · đếm hành động cuối có nguồn adaptive, đối chiếu 03.10. Nếu chỉ Shadow thì Monitor only, Off thì Disabled. Giữ dữ liệu Enforce lịch sử nếu có |

### 05 — Infrastructure & Services

| ID | Panel | Dạng | Nguồn, cách đọc và đích |
|---|---|---|---|
| 05.1 | Service Status | Status table | Thiếu · probe và kết quả health có dấu thời gian cho Gateway, Django, Redis, MySQL, ML. Phân biệt Down và Unknown |
| 05.2 | CPU Utilization | Time series | Thiếu · CPU EC2 trung bình theo phút, % toàn máy |
| 05.3 | Memory Utilization | Time series | Thiếu · RAM host theo available/total, % và GiB |
| 05.4 | Disk Usage | Bar gauge | Thiếu · % và GiB còn lại trên root và volume dữ liệu thực, loại mount ảo/trùng |
| 05.5 | Network Traffic | Time series | Thiếu · RX/TX byte/s trên interface EC2 chính, không cộng bridge/veth |
| 05.6 | Container Resource Usage | Table | Thiếu · theo service, CPU theo core, working set MiB, giới hạn nếu có |
| 05.7 | Container Restarts | Table | Thiếu · restart theo service, thời điểm start và dấu CD, phân biệt recreate |
| 05.8 | Redis Performance | Time series | Thiếu · latency lệnh, memory, connections từ nguồn Redis. Tránh trộn đơn vị trên một trục |
| 05.9 | MySQL Performance | Time series | Thiếu · DB connections và query/read-write latency từ nguồn DB được xác nhận |
| 05.10 | Monitoring Health | Table | Có · T theo job/instance, UP, sample age, scrape coverage, duration, exporter errors. Bổ sung target mới khi kết nối |

## 4. Công việc để lấp khoảng trống

| Đợt | Thay đổi và phạm vi | Điều kiện chuyển bước |
|---|---|---|
| P1.1 · Gateway | Bổ sung phép đo cho 02.8 và 04.8 trong log phase. Giữ nguyên H0, H, S, M, C, P, B và hành vi enforcement | Kiểm thử proxy thành công, cache hit, retry, redirect, chặn sớm, thiếu timing, off/shadow/enforce và lỗi exporter. Chạy regression ASG-Benchmark |
| P1.2a · Website và dịch vụ | Kết nối probe ngoài EC2, health nội bộ, EC2, container, Redis và MySQL. Đo chi phí từng nguồn trước khi thêm nguồn kế tiếp | Từng giá trị đối soát được với nguồn gốc cùng T. Thử mất target ở local. Không mở cổng monitoring công khai |
| P1.2b · Sự kiện và alert | Nạp log v3 đã lọc cho 03.12. Kiểm tra alert rules hiện có, chuẩn bị nguồn trạng thái cho 01.8 và liên kết panel | Không lộ dữ liệu nhận dạng. Phân biệt chưa cấu hình, không kết nối và không có alert. P2 mới hiệu chỉnh rule, bật thông báo |
| P1.3 · Grafana | Cập nhật generator, fixture PromQL và JSON. Tạo trang 02, 05. Tinh gọn 01, 03, 04. Giữ liên kết cũ và ánh xạ panel | Đủ 5 UID, 46 panel chính, English UI. Không hiển thị Healthy giả. Mỗi nguồn thiếu có trạng thái rõ |
| P1.4 · Kiểm thử | Kiểm tra dữ liệu, điều hướng, khả năng đọc, tải và hồi quy | Đạt ma trận bên dưới, ghi cả mục chưa kiểm được |
| P1.5 · Jenkins và EC2 | PR vào develop, CI, publish dev, PR main, Main CI/CD. Xác minh SHA và digest, health, target, dashboard, metric, log ngay sau deploy, +30 phút và +24 giờ | So sánh cùng khoảng đo và mức tải. Báo cáo các giới hạn về độ phủ hoặc dữ liệu thưa |
| P1.6 · Dọn cấu hình | Kiểm kê dashboard import cũ, datasource trùng, alert, link, quyền và phụ thuộc. Sao lưu, thử phục hồi rồi mới gỡ phần đã xác nhận thừa | Không mất dashboard, rule hoặc lịch sử. Quay lui bằng bản cấu hình và image tương thích, không xóa volume |

### Quyết định kỹ thuật đề xuất, chưa áp dụng

- **02.8** · `asg_proxied_request_duration_seconds` dùng bucket đồng nhất trên cùng request application có một upstream timing hợp lệ. Đánh giá độ phân giải bucket trước khi diễn giải p99.
- **04.8** · `asg_final_decisions_total{source,action}` phân loại từng quyết định S sau khi kiểm tra HTTP cuối tại log phase. Giữ nguyên nhãn S và luồng inference.
- **01.1, 01.2, 04.1, 05.1** · Probe ngoài EC2 từ vị trí độc lập, ví dụ blackbox exporter riêng hoặc dịch vụ đã có. Chọn URL kiểm tra đại diện website, kiểm soát tần suất và phân loại probe để tránh lẫn traffic ứng dụng. [Django /health/](../../docappsystem/docappsystem/urls.py) dùng SELECT 1 và ghi/đọc cache TTL ngắn. Đọc checks riêng để khoanh vùng lỗi. [ML /health](../../ml/inference/app.py) trả trạng thái và phiên bản model. [Compose](../../docker-compose.yml) có healthcheck app, redis, gateway, ml-inference. Cần chuyển kết quả thành chuỗi thời gian có thời điểm cuối. Không lấy lỗi dependency làm bằng chứng process Django đã dừng.
- **05.2–05.9** · Đối chiếu nguồn CloudWatch hiện có và vị trí DB trước. [Hồ sơ P1 AWS](../P1_PRODUCTION_ACCEPTANCE_2026-12-08.md) có RDS MySQL, cần xác minh DB hiện hành. Ưu tiên nguồn AWS sẵn có khi phù hợp, node exporter cho host nếu thiếu, collector container giới hạn quyền, Redis exporter và MySQL exporter khi cần. Đánh giá quyền đọc, chi phí API, RAM, disk và số series. Không trao Docker socket cho Grafana. Không bật cùng lúc nhiều collector đo cùng đối tượng.
- **03.12** · Đánh giá Grafana Alloy → Loki hoặc nguồn log hiện có. Chỉ giữ 5 trường hiển thị trong bảng, loại IP, request ID, raw URI, token và thông tin tài khoản trước khi gửi. Chỉ dùng nhãn hữu hạn. Kiểm tra timezone, độ trễ, log rotation, thời hạn lưu, quyền truy cập và sự kiện bị thiếu. Chưa có nguồn thì Not configured.
- **01.8** · Dùng Grafana Alert list lọc theo ASG, gắn nhãn service và severity, liên kết tới UID và panel ID ổn định. Chỉ hiện No active alerts khi xác minh có rule hoạt động và nguồn khả dụng. Chưa thiết lập rule thì Not configured, chưa nghiệm thu cảnh báo đầu cuối.

## 5. Bố cục và điều hướng

- Giữ UID 01 `asg-security-overview`, 03 `asg-rule-based-detections`, 04 `asg-ml-adaptive-detections`. Đề xuất 02 `asg-traffic-performance`, 05 `asg-infrastructure-services`. Giữ datasource `asg-prometheus`. Lập bảng ánh xạ ID trước khi sắp xếp lại vì [generator](../../grafana/generate.py) đang gán ID theo thứ tự.
- Thanh liên kết chung giữ from/to và timezone. Các panel nêu đích ở mục 3 mở đúng panel và chuyển filter hợp lệ. Ví dụ chọn Bad Bot chỉ lọc hai reason bad_bot tại 03.12. Có đường về 01 và thao tác bỏ lọc. Dùng liên kết thời gian tuyệt đối khi điều tra incident.
- 01 đặt availability, service health, rate, 5xx, p95 và interventions trên cùng vùng nhìn đầu. Bên dưới là Traffic Overview và Active Alerts. Các trang còn lại đưa chỉ số chính lên trước, biểu đồ theo thời gian tiếp theo. Nền trung tính, xanh lá cho trạng thái tốt đã xác minh, cam khi cần chú ý, đỏ cho sự cố rõ ràng, xám cho trạng thái thiếu dữ liệu. Có chữ kèm màu. Không tô cảnh báo cho 0 bình thường.
- Giữ mặc định 6h, 30s và browser timezone. Chỉ báo Partial data khi thiếu độ phủ. Không lấy up của Gateway làm điều kiện ẩn dữ liệu hạ tầng và probe độc lập. Không hiện p95 như kết luận chắc chắn từ 1–2 mẫu. Ngưỡng số mẫu và cảnh báo cần hiệu chỉnh từ dữ liệu đo thực tế.
- **Diagnostics** mặc định thu gọn. 02 chứa traffic nội bộ, đối soát H0/H, số mẫu. 03 chứa risk, reset và mốc zero. 04 chứa cache, refresh, inference errors, timeout, fallback reasons, IF score. 05 chứa scrape, chi phí series và telemetry errors. Không lặp bảng health trên 03, 04.
- Tổng, thành phần và tỷ lệ có tooltip nêu phạm vi, mẫu số và đơn vị. Không cộng 403 với block, timeout với predict errors hoặc anomaly với block. Không hiển thị số liệu giả trong production.

## 6. Kiểm thử nghiệm thu

| Tình huống local hoặc fixture | Kỳ vọng quan sát |
|---|---|
| Website không đạt kiểm tra HTTPS, Gateway vẫn UP | 01.1 báo lỗi, 05.10 vẫn phản ánh scrape thực. Link mở đúng trạng thái dịch vụ |
| Backend chậm, lỗi 5xx | 01.4/01.5 → 02.6/02.8 → 05.1 cùng cửa sổ. Phân biệt mẫu proxy hợp lệ và chặn sớm |
| Chỉ có probe, ít mẫu hoặc reset | Application không tăng do probe đã phân loại. Tỷ lệ mẫu số 0 để trống. Có cảnh báo độ phủ và mốc zero phù hợp |
| 3 Bad Bot + 1 Geo Block có mốc 0 | Tổng 4, hai nhóm 3 và 1, Brute Force và IP Blacklist riêng. Bảng sự kiện khớp với log đủ độ phủ |
| Cache lạnh, timeout còn verdict, Shadow, Enforce | Fallback và lỗi gọi độc lập. Không phát sinh block do Shadow. 04.8 khớp nguồn cuối, không cộng lặp với 03 |
| DB/Redis/ML lỗi, target mất, log trễ, không có rule | Hiển thị đúng dependency, Down, Unknown, dữ liệu trễ hoặc Not configured. 01 vẫn điều hướng được khi Gateway mất scrape |
| Trình duyệt và hồi quy | Kiểm tra 1366×768, 1920×1080, link thời gian, tên tiếng Anh, UID/ID, dashboard provisioning. Chạy generator --check, promtool, suite Gateway và benchmark offline |
| Chi phí | So sánh CPU, RAM, series, samples/scrape, scrape duration, dung lượng dữ liệu/ngày, thời gian truy vấn và latency ứng dụng ở tải tương đương. Không suy rộng từ snapshot |

**P1.2 · Khảo sát** · [Kết quả production và đề xuất nguồn](P1_2_PRODUCTION_BASELINE.md). Đã xác minh nguồn hiện có, chưa kết nối exporter, log hoặc probe định kỳ. Cần đo chi phí, kiểm thử mất nguồn và chốt quyền, thời hạn lưu trước khi triển khai. Các hạng mục chuyên sâu về độ chính xác model, rule/ML agreement và traffic theo route nằm ngoài 46 panel chính.

**P1.2.1 · Website Availability và Service Health** · [Collector, lịch chạy và truy vấn](../../monitoring/health/README.md) cho 01.1, 01.2, 04.1 và 05.1 đã kiểm thử local. Tách nguồn khỏi Prometheus một target của ASG-Benchmark. Cần Node Exporter textfile P1.2.2, máy probe độc lập và nghiệm thu trước khi bật. Chưa thay đổi production.

**P1.2.2 · Node Exporter và Container Monitoring** · Đã bổ sung [unit, collector và truy vấn 05.2–05.7](../../monitoring/health/README.md) ở local. Sáu container dùng chung lượt inspect P1.2.1, giữ năm trạng thái dịch vụ. Chưa bật trên EC2. Cần xác minh cgroup v2, ens5, root, giới hạn và chi phí thu thập trên host thực trước nghiệm thu.

**P1.2.3 · Redis Exporter** · Đã thử [Redis INFO qua textfile](../../monitoring/health/README.md) cho 05.8 ở local. Đề xuất bảng với đơn vị riêng cho memory pressure, connections và GET/SET latency. Dùng throughput và lỗi làm chẩn đoán. Chưa bật lịch trên EC2, cần đo chi phí và kiểm tra quyền trước khi triển khai.

**P1.2.4 · RDS CloudWatch** · Đã kiểm thử [datasource và truy vấn cho 05.9](../../monitoring/rds/README.md) bằng Grafana 12.0.2 cách ly và đối soát RDS qua AWS CLI. 05.9 dùng connections và độ trễ I/O đọc/ghi, hai trục đơn vị riêng. Đề xuất refresh 60 giây cho 05. Đã xác nhận quyền GetMetricData bằng SDK trên EC2, chờ nghiệm thu Grafana sau CD.

**P1.2.5 · Security Events & Alerting Readiness** · [Nguồn sự kiện và trạng thái alert](../../monitoring/events/README.md) đã thử local. Ngày 23/12/2026 tại 19:53 UTC+7, Grafana production có 0 rule và 2 datasource Prometheus, Prometheus có 0 nhóm rule. Bộ lọc thử tại EC2 chỉ xuất số đếm trên 500 dòng v3, nhận 118 can thiệp, bỏ qua 382 và 0 dòng lỗi. Chưa bật Loki hay gửi thông báo. 01.8 và 03.12 dùng Not configured khi đã xác minh chưa có nguồn tương ứng. P1.2.6 cần kiểm tra chi phí, quyền, rotation và reboot trước khi triển khai.

**P1.2.6 · Regression & Resource Overhead** · [Đo trên lab và đối chiếu EC2](P1_2_6_REGRESSION.md). Bốn container bổ sung dùng trung bình tổng cộng 1,415% một core và tổng đỉnh working set lấy mẫu 122,92 MiB trong cửa sổ ngắn. Tiếp tục P1.3 với trạng thái nguồn thiếu. Trước CD cần xác minh dao động latency, quyền rotation, reboot, rollback và dung lượng lưu trên staging. Giữ probe ngoài benchmark. WP4 bị chặn bởi fingerprint Compose có sẵn trên main.

<a id="p11-validation"></a>
## P1.1 · Đối soát sau triển khai

**02.8 · Gateway & Backend Latency** — Hai đường p95 tính bằng giây. `total` đo từ khi Gateway nhận request đến log phase, bao gồm upstream. `upstream` đo thời gian trao đổi với backend, gồm cả mạng. Không trừ hai p95 để tính chi phí Gateway.

```promql
histogram_quantile(0.95, sum by (phase, le) (
  rate(asg_proxied_request_duration_seconds_bucket{job="adaptive_security_gateway"}[5m])
))
```

Chấp nhận 0 giây thực đo và cả 5xx nếu có timing header hợp lệ. Mỗi request application còn lại tăng một lần `asg_proxy_timing_exclusions_total{reason}` theo thứ tự ưu tiên sau.

| reason | Ý nghĩa |
|---|---|
| cache | HIT, STALE, UPDATING hoặc REVALIDATED |
| no_upstream / missing | Thiếu response time, phân biệt theo sự hiện diện của địa chỉ upstream |
| retry | Nhiều lần thử hoặc nhiều nhóm upstream |
| invalid | Thời gian tổng hoặc response time không hợp lệ |
| no_header | Thiếu timing header hợp lệ, có thể do lỗi kết nối |

**Final Decision Source** — Dùng cho 04.8 với bộ lọc `source="adaptive"`. Truy vấn dưới đây đối soát toàn bộ nguồn theo lượt ước tính trong khoảng chọn.

```promql
sum by (source, action) (
  increase(asg_final_decisions_total{job="adaptive_security_gateway"}[$__range])
)
```

`rule` ghi nhận block/limit từ policy thông thường. `adaptive` cần nhánh Enforce thực sự kết thúc request và không fallback. `inspection` ghi nhận reject/unavailable khi kiểm tra đầu vào. `fault` gồm fault guard và login accounting, kể cả khi giữ nguyên block/limit trước đó. `unknown` dành cho quyết định đã xác nhận nhưng thiếu bằng chứng nguồn. Bỏ qua pass, chưa đánh giá và mã lỗi đơn thuần từ backend.

**Kiểm tra trên từng instance** sau khi các worker đồng bộ, cùng vòng đời counter và cùng mốc scrape ổn định.

- Hai `_count` của histogram phải bằng nhau. Một trong hai cộng tổng exclusions phải bằng tổng `asg_http_requests_total{traffic_class="application"}`. Histogram chỉ xuất hiện sau quan sát đầu tiên. Khi thiếu mẫu, giữ trạng thái thiếu dữ liệu.
- Cộng theo action của counter nguồn phải khớp `nginx_security_decisions_total` cộng theo action. Hai góc nhìn cùng sự kiện, tránh cộng chồng. Kiểm tra reset, thiếu mẫu đầu và lỗi ghi metric khi có sai lệch.
- [Kiểm thử OpenResty](../../nginx/tests/check_http_traffic.py) chạy trong container cách ly với backend giả lập, so sánh HTTP và counter hiện có khi cả hai hàm ghi mới phát sinh lỗi. Cần đo thêm chi phí dưới tải thực tế.
