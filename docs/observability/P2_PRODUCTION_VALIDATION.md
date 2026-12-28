# P2.1 · Kiểm chứng dữ liệu giám sát production

Ngày 24/12/2026, UTC+7 • EC2 t3.medium • `main` tại `a3367cd`. Đo chỉ đọc qua SSM, Grafana Viewer, Prometheus và CloudWatch. Không phát sinh tải thử, không gửi thông báo. Xem [mốc đầu và phương pháp lấy mẫu](../../monitoring/validation/README.md).

## Đoạn đề xuất cho báo cáo

Trong phiên quan sát từ 15:37:37 đến 15:46:15, hệ thống ghi nhận 35 lần thu thập thành công từ Gateway. Cả 34 mẫu trạng thái dịch vụ đều cho thấy 5/5 dịch vụ hoạt động. CPU trung bình đạt 8,38% và bộ nhớ sử dụng trung bình đạt 31,52%. Một sự kiện chặn theo vị trí địa lý xuất hiện ở cả Prometheus và Loki. Khi mở rộng đối chiếu sang cửa sổ 6 giờ, 75 truy vấn Prometheus chính qua Grafana cho kết quả trùng với truy vấn trực tiếp tại cùng thời điểm. Ba chuỗi RDS hiển thị trên Grafana khớp 76/76 điểm dữ liệu CloudWatch trong khoảng 30 phút riêng. Các kết quả cho thấy tính nhất quán của dữ liệu được kiểm tra. Lưu lượng ứng dụng thấp và thời gian quan sát ngắn chưa cho phép kết luận về hiệu năng khi tải cao hoặc độ sẵn sàng dài hạn.

## 1. Phiên P2 đầu tiên · 518 giây

Tại 15:46:15, truy vấn các chuỗi host theo cửa sổ 518 giây với `min_over_time`, `avg_over_time`, `max_over_time`. Các giá trị CPU là mẫu từ recording rule cửa sổ một phút. Mẫu CPU một giây trong P2.0 có cách đo khác.

| Chỉ số | Số mẫu | Thấp nhất | Trung bình | Cao nhất |
|---|---:|---:|---:|---:|
| CPU (%) | 34 | 6,51 | 8,38 | 10,34 |
| RAM (%) | 34 | 31,02 | 31,52 | 32,15 |
| Đĩa (%) | 34 | 48,101 | 48,102 | 48,102 |
| Thời gian probe (ms) | 35 | 124,39 | 345,66 | 443,80 |

Probe HTTPS kiểm tra `/health/`. Có 34/34 mẫu sức khỏe website thành công, 34/34 mẫu Redis INFO thành công. Một lần đo probe có thể được scrape nhiều lần. Trung bình trên các mẫu lưu trữ không đại diện cho độ trễ trang chủ hoặc giao dịch đặt lịch.

| Chỉ số Gateway | Kết quả trong 518 giây |
|---|---|
| Application | Khoảng 3 request, gồm 2 HTTP 400 và 1 HTTP 403. Không có 5xx. Histogram tăng khoảng 3 mẫu |
| Health / metrics / other | Khoảng 35 / 35 / 0 request, tách khỏi application |
| Security | Prometheus tăng 1,009 block do geo_block, Loki đếm đúng 1 log cùng lý do |
| ML | Shadow, 0 đánh giá mới và 0 lượt predict mới |
| Lỗi ghi metric | 0 |

**Đối chiếu trực tiếp trên máy.** Lúc 15:46:30, EC2 có 2.627 MiB RAM khả dụng trên 3.832 MiB, tương ứng khoảng 31,45% sử dụng. Đĩa dùng 19.456.876.544 trên 40.483.942.400 byte, khoảng 48,06%. Mẫu Grafana lúc 15:46:25 lần lượt là 31,64% và 48,10%. Hai phép đo lệch thời điểm, sai khác dưới 0,2 điểm phần trăm. Cả 8 container đang chạy, 6 container thuộc phạm vi theo dõi có dữ liệu mới. Bộ đếm restart bằng 0 và không có cờ OOM. Website trả HTTP 200, thời gian gần nhất 382 ms, tuổi mẫu 37 giây. Redis ghi nhận 3 kết nối.

## 2. Đối chiếu Grafana, Prometheus và Loki

Truy vấn tức thời tại Unix `1798101975` (15:46:15). Cửa sổ 6 giờ gồm cả thời gian trước P2. Đọc target trực tiếp từ JSON của 5 dashboard, bao gồm Diagnostics. Thay biến khoảng thời gian bằng 6h và 21600 giây, giữ nguyên cửa sổ cố định của từng biểu thức. So sánh toàn bộ danh sách kết quả qua proxy `asg-prometheus` với API Prometheus cổng 9090 trên EC2. Không so sánh từng điểm của toàn bộ biểu đồ lịch sử.

| Dashboard | Khớp Prometheus chính | Truy vấn health/website qua Grafana | Kết quả rỗng trên mọi nguồn Prometheus |
|---|---:|---:|---:|
| 01 System Overview | 6/6 | 3 | 1 |
| 02 Traffic & Performance | 19/19 | 0 | 2 |
| 03 Security Monitoring | 16/16 | 0 | 0 |
| 04 ML & Adaptive Security | 23/23 | 1 | 7 |
| 05 Infrastructure & Services | 11/11 | 18 | 0 |
| **Tổng** | **75/75** | **22** | **10** |

Trong 75 cặp có 9 cặp cùng rỗng. Chuỗi liệt kê dịch vụ lỗi trên Overview cũng rỗng khi cả 5 dịch vụ khỏe. Hai chuỗi latency Gateway/Backend thiếu mẫu đủ điều kiện. Bảy chuỗi ML liên quan tỷ lệ bất thường, phân vị latency, điểm Isolation Forest và trạng thái hành động không áp dụng. Không quy đổi chuỗi rỗng thành giá trị 0.

- **Coverage** đạt 1.330/1.440 = 92,36% theo lịch 15 giây. Cả 1.330 mẫu hiện có đều thành công. Không thể suy ra trạng thái của 110 lần thiếu dữ liệu.
- **HTTP** có khoảng 36 request ứng dụng, gồm 13 HTTP 301, 6 HTTP 400, 16 HTTP 403 và 1 HTTP 405. Tại mốc đối chiếu, counter cũ và tổng counter phân lớp đều bằng 581 trên tất cả nhóm traffic. Đây là giá trị tích lũy hiện tại.
- **ML** có khoảng 2 fallback do `no_verdict` và 2 predict thành công. Đánh giá tại request và kết quả dự đoán bất đồng bộ là hai loại sự kiện riêng.
- **Alerting** đã kiểm tra 13 rule và cấu hình nhận Telegram bằng Viewer. Tất cả đều inactive. Không kiểm thử gửi tin trong phiên này.

| Quyết định trong 6 giờ | Prometheus ước tính | Loki đếm |
|---|---:|---:|
| block / geo_block | 15,004 | 15 |
| block / jwt_missing | 1,000 | 1 |

Prometheus dùng `increase` có ngoại suy biên. Loki đếm toàn cửa sổ. Số liệu khớp sau làm tròn theo lý do, chưa chứng minh từng request không bị ghi trùng. Không cộng hai nguồn.

```promql
sum by (action,reason) (increase(nginx_security_decisions_total{job="adaptive_security_gateway"}[6h])) > 0
```

```logql
sum by (action,reason) (count_over_time({service_name="asg-gateway",schema="security_v3"} | json [6h]))
```

## 3. Đối chiếu RDS CloudWatch

Dùng [truy vấn RDS](../../monitoring/rds/rds.py) với AWS GetMetricData và chạy target thực của panel 05.9 qua Grafana `/api/ds/query`. So khớp theo timestamp trong khoảng [15:13, 15:43), lấy trung bình từng phút, chừa 3 phút cuối để dữ liệu cập nhật. Cả 5 metric gốc đều có 30 điểm. So sánh các giá trị hiển thị bằng math.isclose với sai số tuyệt đối 1e-9 và tương đối 1e-9.

| Chuỗi hiển thị | Điểm khớp | Thấp nhất | Cao nhất |
|---|---:|---:|---:|
| Database Connections | 30/30 | 2 | 2 |
| Read I/O latency (ms) | 16/16 | 0 | 7,692 |
| Write I/O latency (ms) | 30/30 | 0 | 2,903 |

Không có timestamp lệch giữa hai nguồn. Biểu thức chỉ xuất latency khi có IOPS tương ứng và mẫu latency hợp lệ. 14 phút không có kết quả đọc không được tính là 0 ms. Đây là độ trễ I/O của RDS, không phải thời gian chạy truy vấn SQL.

## Kết luận và công việc tiếp nối

Đạt đối chiếu ngắn hạn trên dữ liệu hiện có. Chuyển sang P2.2 để đánh giá ngưỡng bằng fixture. P2.4 tiếp tục thu thập đến 21:00, cần xác nhận số dòng, khoảng trống, lỗi và số đo cuối trước khi chốt bảng tài nguyên cả phiên. Chưa đánh giá retention 72 giờ, tải cao hoặc chất lượng phát hiện của ML.
