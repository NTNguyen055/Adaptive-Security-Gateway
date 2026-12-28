# P0.0 · Hiện trạng EC2, Prometheus và Grafana sau main #14

**Mốc T** · 23/12/2026 01:19:17 UTC+7, tương ứng 22/12 18:19:17 UTC, Unix 1797963557. Tất cả giờ dưới đây theo Việt Nam. Khoảng đo bắt đầu ngày 22/12 trừ khi ghi khác.

**Kết luận** · Đã kiểm tra trực tiếp production qua AWS API và SSM. Một target Gateway đang hoạt động. Grafana có hai datasource cùng đích và một dashboard cũ. Bốn request bị chặn được mô tả theo hai cách. Dữ liệu hiện có chưa đủ để phân loại chính xác traffic nền hoặc quy nguyên nhân bốn fallback cho sự cố ML. Có thể bắt đầu P0.1 và P0.2. Chưa nghiệm thu bản sửa.

## 1. Phạm vi và độ tin cậy

- Đọc trạng thái EC2, Docker, cấu hình mount, log tổng hợp, HTTP API Prometheus, Grafana health và metadata dashboard/datasource bằng SQLite chỉ đọc. Không deploy, reload, restart, tạo request thử vào website hay thay đổi lưu trữ production. Không đưa IP khách, request ID hoặc log thô vào báo cáo.
- Truy vấn Prometheus cố định tại T. Log giới hạn đến T. Trạng thái container, tài nguyên và metadata là các ảnh chụp gần T trong phiên kiểm tra. Các counter là giá trị Prometheus đã thu được, có độ trễ so với log.
- Khoảng 30 phút từ 00:49:17 đến 01:19:17 ngày 23/12. Khoảng 157 phút từ 22:42:17 sau khi Gateway khởi động. Cửa sổ 6 giờ và 24 giờ không phủ đủ thời gian. Không suy rộng ra uptime cả ngày.

## 2. EC2 và bản phát hành

ASG App EC2 là Ubuntu t3.medium tại ap-southeast-1, running, system và instance checks đều OK, SSM Online. Máy khởi chạy lúc 21:56:42. HEAD trên EC2 và local cùng `8bdb858f77cb271c48912a334e726728dad5a2a4`. Ba image mang tag `ci-main-14-8bdb858f77cb`. Không thấy khác biệt tracked so với HEAD ở Compose, nginx.conf, Lua, Prometheus và Grafana. SHA-256 của nginx.conf và prometheus.yml trong container khớp file trên EC2.

| Container | Bắt đầu | Trạng thái | RestartCount | CPU tức thời | RAM dùng |
|---|---|---|---:|---:|---:|
| Prometheus | 21:57:04 | Running, API trả lời | 0 | 0,11% | 94,2 MiB |
| ML inference | 22:41:58 | Healthy | 0 | 0,33% | 89,64 MiB |
| Grafana | 22:41:58 | Running, DB OK | 0 | 0,29% | 94,15 MiB |
| Redis | 22:41:58 | Healthy | 0 | 0,54% | 3,89 MiB |
| Django | 22:42:04 | Healthy | 0 | 0,04% | 136,5 MiB |
| Gateway | 22:42:10 | Healthy | 0 | 0,07% | 14,65 MiB |

Máy có 3.832 MiB RAM, 2.782 MiB available, swap dùng 0. Phân vùng gốc dùng 39%, còn khoảng 24 GiB. Volume Prometheus khoảng 1,4 MiB tại lúc kiểm tra. Đây là mẫu tức thời, chưa đánh giá tải cao hoặc khả năng lưu trữ dài hạn.

| Image | RepoDigest SHA-256 đang chạy |
|---|---|
| Gateway | `aa9a18a8f537317ac82c39001536c468adcbd9818484a3af2cc88cbe97abdbec` |
| Django | `a3228ea7732a91595bf0e4a6bb908c56349e4c36138a77263d109691630ee3fc` |
| ML | `a0d551e73b6e7ca773a62699cff0b9e84a1834ba7f164bf43145129fe32cfeb1` |

Tag xác định build trên runtime. Chưa đối chiếu với manifest registry hay thời điểm kết thúc job trong Jenkins. RestartCount chỉ áp dụng cho container hiện tại. Khi CD tạo lại container, counter có thể về đầu dù RestartCount vẫn bằng 0.

## 3. Prometheus và thời điểm CD

Một target duy nhất `adaptive_security_gateway` tại `openresty_gateway:9145/metrics`. Chu kỳ 15 giây, lần scrape cuối lúc 01:19:03, tuổi mẫu 13,388 giây, 63 mẫu scrape, `nginx_metric_errors_total=0`. Không thấy cùng endpoint bị scrape bởi job thứ hai trong Prometheus này.

| Cửa sổ | Mẫu up thu được / dự kiến | Mẫu UP | Nhận định |
|---|---:|---:|---|
| 30 phút | 120 / 120 | 120 | Đầy đủ |
| 157 phút | 628 / 628 | 628 | Ổn định sau khi Gateway mới lên |
| 6 giờ | 808 / 1.440 | 807 | Mẫu đầu lúc 21:57:18 |
| 24 giờ | 1.566 / 5.760 | 1.565 | Lịch sử gián đoạn, chưa xác định nguyên nhân toàn bộ khoảng thiếu |

Trong 6 giờ, scrape lúc 22:42:03 thất bại và 22:42:18 thành công. Trùng khoảng thay container. Không thể suy ra website gián đoạn đúng 15 giây. HTTP 200 giảm từ 310 lúc 22:41:40 xuống 3 ở mẫu 22:42:18. Chuỗi 301 giảm từ 2 về 1 khi xuất hiện lại lúc 22:53:03. Hai chuỗi giảm không đồng nghĩa hai lần restart.

## 4. Traffic và độ trễ

| HTTP | Counter tại T | Delta hai snapshot 30 phút | Log JSON v3 từ khi Gateway mới chạy |
|---|---:|---:|---:|
| 200 | 1.125 | 210 | 7 |
| 301 | 8 | 0 | 8 |
| 400 | 3 | 0 | 3 |
| 403 | 4 | 0 | 4 |
| Tổng | 1.140 | 210 | 22 |

Histogram HTTP cũng có 1.140 quan sát. Không có series 429 hoặc 503 trong snapshot hiện tại. Log v3 có 20 main, 1 admin và 1 doctor_signup. Log không phủ mọi request, nên 22 là số dòng quan sát được, không phải tổng traffic người dùng. Có 31 điểm risk hợp lệ (27 pass, 4 block), khác phạm vi với log v3 và tổng HTTP.

**Bằng chứng traffic nền.** Trong 30 phút, 120 scrape thành công và healthcheck cấu hình 20 giây dự kiến khoảng 90 lượt. Tổng lý thuyết 210 khớp delta 200 từ 915 lên 1.125. Log v3 không có dòng mới. Tốc độ trung bình trượt 5 phút tại T là 0,1158 req/s, dao động 0,1158–0,1193 trong 30 phút. `increase` HTTP 200 ước lượng 209,7483. Cả /metrics và /health/ tắt access log nhưng vẫn đi qua đoạn ghi HTTP chung trong [nginx.conf](../../nginx/nginx.conf). Không có nhãn đường dẫn trong counter, nên chưa thể gán từng request cho nguồn. Không trừ hằng số hoặc kết luận không có người dùng.

HTTP p50/p95 ước lượng 4,4/40,6 ms cho 30 phút và 4,4/42,1 ms cho 157 phút. Dữ liệu gồm cả probe, không đại diện riêng cho Django hay người dùng bên ngoài. Không có phép đo độc lập từ Internet trong đợt này.

## 5. Bốn quyết định bảo mật

Log quyết định, log JSON v3 và counter cùng cho thấy **4 HTTP 403, 4 request ID phân biệt, 4 block**. Không suy ra số người hay số chiến dịch tấn công.

| Thời điểm | Lượt | Lý do cuối | Mẫu Prometheus đầu tiên tương ứng |
|---|---:|---|---|
| 23:01:44 | 2 | bad_bot_scanner | 23:01:48, giá trị 2 |
| 23:40:29 | 1 | bad_bot_scanner | 23:40:33, giá trị 3 |
| 00:05:47 ngày 23/12 | 1 | geo_block | 00:05:48, giá trị 1 |

Hai ô cùng hiện 4 vì ô theo action lấy cả 4 block và ô gộp theo reason bao gồm cả geo_block. Không cộng thành 8. Khi tách panel, Bad Bot có 3 và Geo Block có 1. Không có Brute Force hoặc IP Blacklist trong 4 lý do cuối. Không suy ra mọi tín hiệu khác đều vắng mặt.

## 6. ML Shadow

| Giờ Việt Nam | Outcome | Lượt |
|---|---|---:|
| 22:52:57 và 22:56:32 | fallback | 2 |
| 22:58:27 và 22:58:46 | anomaly | 2 |
| 22:58:51, 22:58:55, 22:58:59 | benign | 3 |
| 23:38:32 và 00:26:56 ngày 23/12 | fallback | 2 |

9 lượt hook trong Shadow, 5 có kết quả benign/anomaly, 4 fallback (44,4%), không ghi nhận outcome block/throttle. Histogram ML latency có 5 quan sát. Không đồng nhất số lượt hook, số verdict cache và số lần gọi /predict.

Cả 4 log đều có lý do gộp `ml_cache_miss_or_outage`. Container ML healthy khi kiểm tra, không thấy traceback trong log container đã xét. [Client](../../nginx/lua/ml_inference_client.lua) đọc cache, [hook](../../nginx/lua/ml_adaptive_hook.lua) lập lịch refresh bất đồng bộ và quyết định với verdict đã đọc. [Dịch vụ](../../ml/inference/app.py) tắt access log Uvicorn. Không đủ bằng chứng xác định cache lạnh, timeout hay lỗi dịch vụ ở từng lần. Không đổi ML_MODE, timeout hay TTL dựa trên tỷ lệ này.

## 7. Grafana

Grafana 12.0.2, database OK. Trong org 1 có hai datasource Prometheus cùng URL nội bộ `http://prometheus:9090`. Nguồn mặc định `asg-prometheus` phục vụ ba dashboard mới. Nguồn cũ `dg6kt3ie2603ke` được dashboard cũ tham chiếu. Đây là cấu hình hiển thị chồng lấn, không tạo thêm lượt scrape Gateway.

| Dashboard UID | Panel | Cấu hình mặc định | Nguồn |
|---|---:|---|---|
| asg-security-overview | 10 | 1 giờ, 15 giây | Provision |
| asg-rule-based-detections | 8 | 1 giờ, 10 giây | Provision |
| asg-ml-adaptive-detections | 8 | 1 giờ, 10 giây | Provision |
| asg-prod-observability-v1 | 12 | 6 giờ, 30 giây | Bản cũ ngoài provision |

So sánh tiêu đề và biểu thức của 26 panel provision với file trên EC2 đều khớp. Chạy lại 31 biểu thức qua API Prometheus tại T, 31 truy vấn chạy được, 23 có giá trị số, 8 không có giá trị hữu hạn. Cụ thể là 4 phân vị risk, 2 IF score và 2 latency ML do không có quan sát mới trong cửa sổ 5 phút. Đây là kiểm tra Instant, chưa kiểm thử giao diện trình duyệt hoặc 12 panel cũ.

Hai dòng lỗi lúc 22:41:59 cùng báo plugin `table` đã đăng ký khi Grafana khởi động. Provision hoàn tất lúc 22:42:00. Chưa có bằng chứng lỗi này làm mất dữ liệu. Kiểm thử Table khi triển khai dashboard mới. Giữ bản cũ và datasource cũ cho tới khi kiểm kê tham chiếu, sao lưu và xác nhận chuyển đổi.

## 8. Điều chỉnh cách nghiệm thu P0.3

**Không thay hàng loạt counter bằng increase rồi coi là số đếm chính xác.** Các series mới đã có giá trị dương ở mẫu đầu tiên. Prometheus chỉ quan sát phần tăng tiếp theo. Cửa sổ 157 phút cho kết quả sau.

| Nhóm | Log sau CD | Tổng increase xấp xỉ | Phần chưa quan sát được từ mẫu 0 |
|---|---:|---:|---|
| Bad Bot | 3 | 1,0025 | 2 lượt đầu |
| Geo Block | 1 | 0 | 1 lượt đầu |
| ML fallback | 4 | 3,0072 | 1 lượt đầu |
| ML anomaly | 2 | 1,0025 | 1 lượt đầu |
| ML benign | 3 | 0 | 3 lượt đầu |

Kết quả 6 giờ cũng tương tự cho các nhóm trên. Làm tròn không khôi phục được lượt thiếu. Cần thử khởi tạo zero cho tổ hợp nhãn hữu hạn hợp lệ, kiểm tra thứ tự scrape đầu và sự kiện đầu, theo dõi chi phí series. Với số đếm đối soát chính xác dùng nguồn sự kiện đủ độ phủ, ghi rõ khi thiếu dữ liệu. Không nối counter qua CD bằng phép trừ đơn giản.

## 9. Truy vấn tái kiểm và thứ tự xử lý

Chạy Instant tại T nếu còn dữ liệu. Với lịch sử mẫu gốc dùng range vector tại cùng T. Xem Targets riêng để xác nhận endpoint.

~~~promql
count by (job, instance) (up)
count_over_time(up{job="adaptive_security_gateway"}[30m])
sum_over_time(up{job="adaptive_security_gateway"}[6h])
resets(nginx_http_requests_total[6h])
nginx_http_requests_total - nginx_http_requests_total offset 30m
sum(rate(nginx_http_requests_total[5m]))
nginx_security_decisions_total[157m]
sum by (action, reason) (increase(nginx_security_decisions_total[157m]))
nginx_ml_decisions_total[157m]
sum by (mode, outcome) (increase(nginx_ml_decisions_total[157m]))
~~~

1. **P0.1** · Tách metrics, health, application và other cho cả request lẫn latency, giữ counter cũ để đối soát.
2. **P0.2** · Ghi riêng cache lookup, refresh, kết quả client, thời gian gọi và fallback. Kiểm tra bằng fixture trước khi sửa hành vi.
3. **P0.3** · Kiểm thử series xuất hiện muộn bằng dữ liệu trên, tách riêng Bad Bot, Brute Force, IP Blacklist, Geo Block và XFF. Hiển thị độ phủ, số mẫu và trạng thái thiếu dữ liệu. Kiểm kê dashboard cũ trước khi dọn.
4. **P0.4** · Lặp lại cùng truy vấn sau CD, đối soát log và so sánh cửa sổ tương đương theo [kế hoạch](../OBSERVABILITY_ROADMAP.md).
