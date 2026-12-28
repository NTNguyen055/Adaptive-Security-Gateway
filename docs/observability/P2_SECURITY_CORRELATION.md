# P2.6.3 · Đối chiếu sự kiện bảo mật trên production

## Kết quả đưa vào báo cáo

Từ 10:53 đến 16:53 ngày 24/12/2026 (UTC+7), Gateway ghi nhận 19 quyết định chặn, gồm 18 theo chính sách địa lý và 1 do thiếu JWT. Loki và truy vấn Recent Security Events qua Grafana trả đủ 19 sự kiện, khớp cả số lần xuất hiện theo từng nhóm. Prometheus ước tính 19,013 lượt chặn. Trong 22 phản hồi HTTP 403, có 3 request được Gateway cho qua. Vì vậy, đếm mọi HTTP 403 như một lần chặn của Gateway sẽ tính thừa 3 lượt trong phiên này. Số lần chặn cũng không đại diện cho số cuộc tấn công độc lập.

## Bằng chứng và phương pháp

Đọc qua SSM trên EC2, không tạo traffic thử. Mốc kết thúc Unix 1798105980, cửa sổ 6 giờ. Không có 403 tại hai biên. Dữ liệu này chồng lấn với [P2.1](P2_PRODUCTION_VALIDATION.md), không cộng hai phiên.

| Chỉ số | Gateway | Prometheus | Loki trực tiếp | Grafana |
|---|---:|---:|---:|---|
| block / geo_block | 18 | 18,01251 | 18 | Geo Blocking 18,01251 và 18 log |
| block / jwt_missing | 1 | 1,00022 | 1 | JWT 1,00022 và 1 log |
| Tổng block | 19 | 19,01272 | 19 | Blocked Requests 19,01272 và 19 log |
| HTTP 403 ứng dụng | 22 | 22,01529 | Ngoài phạm vi log chỉ ghi can thiệp | Đối chiếu riêng với HTTP counter |

- **Gateway** đọc security.v2.json.log từ volume đang gắn vào openresty_gateway. Cả 22 phản hồi 403 có request_id riêng. Ba bản ghi pass / none gồm hai main và một admin. Chưa quy nguyên nhân cho backend cụ thể. Không lưu ID, IP, URL hoặc dòng log gốc.
- **Loki** so sánh số lần xuất hiện theo timestamp UTC đến giây, action, reason, status và route_class. Kết quả có 15 nhóm đơn và một nhóm gồm 4 request khác ID. Không thừa hoặc thiếu lần xuất hiện ở cả hai chiều. Loki không giữ request_id nên không thể ghép duy nhất từng request trong nhóm trùng. Không loại trùng theo giây.
- **Prometheus** có 1.440/1.440 mẫu up thành công theo chu kỳ 15 giây. Có 2 lần giảm counter geo_block và 1 lần giảm counter jwt_missing. Đây là số reset theo chuỗi, chưa xác định số lần restart. Dùng increase trên từng chuỗi trước khi cộng để xử lý reset. Ngoại suy biên tạo phần thập phân. Tổng tính độc lập trước khi làm tròn.
- **Grafana** đọc dashboard asg-rule-based-detections phiên bản 4 qua Viewer. Chạy 11 biểu thức chính của panel 1–11 trực tiếp và qua proxy asg-prometheus tại mốc cuối, khớp 11/11 đến 5 chữ số thập phân. Rate-Limited Requests và Inspection Rejections đều bằng 0. Security Actions Over Time có tốc độ 0 ở cửa sổ 5 phút cuối, phù hợp với các lượt chặn xảy ra trước 16:00. Không kiểm tra từng điểm đồ thị hoặc giao diện trình duyệt.
- **Recent Security Events** dùng panel 12 qua asg-events và Loki trực tiếp, hai biến action và reason chọn All, giới hạn 50 dòng đủ cho phiên này. Grafana hiển thị lại nguồn dữ liệu, không tính thêm sự kiện. Khi đạt giới hạn cần phân trang hoặc chia nhỏ thời gian.

## Truy vấn đối chiếu tại cùng mốc

```promql
sum by (action, reason) (increase(nginx_security_decisions_total{job="adaptive_security_gateway"}[6h])) > 0
sum by (action, reason) (resets(nginx_security_decisions_total{job="adaptive_security_gateway"}[6h])) > 0
sum(increase(asg_http_requests_total{job="adaptive_security_gateway",traffic_class="application",status="403"}[6h]))
```

```logql
{service_name="asg-gateway",schema="security_v3"} | json | action=~"^(.*)$" | reason=~"^(.*)$"
```

**Nghiệm thu đạt trong cửa sổ quan sát** cho hai lý do có phát sinh. Các cơ chế khác giữ phạm vi bằng chứng [P2.6.2](P2_SECURITY_ENFORCEMENT.md). Chưa đánh giá việc chuyển tin Telegram trong bước này.
