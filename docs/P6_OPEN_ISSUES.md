# P6 đến P13 — Sổ vấn đề

Tất cả mục dưới đây còn mở. Số liệu từ [P6.4H](P6_4H_INDEPENDENT_VALIDATION.md) là kết quả tốt nhất từng nhóm trong lab, không đại diện cho một cấu hình phát hành. P7 thu dữ liệu, P8 đối chứng, P9 kiểm chứng chính sách. Chỉ đóng từng dòng khi có SHA, giao thức, mẫu độc lập, kết quả và đường dẫn bằng chứng. P13 công bố cả mục chưa đạt.

| ID | Quan sát | Giai đoạn và điều kiện đóng |
|---|---|---|
| ML-01 | E1-A ngắn 4/360 (1,11%) | P7–9 bổ sung phiên ngắn, can thiệp ≤1% |
| ML-02 | E1-B liên tục 1603/2160 (74,21%), cả 24 lịch | P7–9 ưu tiên ghép nhịp với ngữ cảnh, so với đếm request, ≤1% |
| ML-03 | E1-D nghiệp vụ 12/480 (2,50%) | P7–9 theo dõi từng bước, ≤1% và kiểm tra ML-08 |
| ML-04 | E1-F chung NAT 59/720 (8,19%) | P7–9 tách phiên, ≤1% |
| ML-05 | NAT JWT khác tài khoản 48/336 (14,29%) | P7–9 ≤3%, đo riêng cùng tài khoản JWT 312/336 và Django 296–312/336, khóa tiêu chí riêng trước thử |
| ML-06 | Không phiên 296/336 (88,10%) | P7–9 ≤15%, kiểm tra riêng khách có phiên và Django khác tài khoản (tốt nhất 48/336 mỗi nhóm), P12 kiểm chứng hết hạn và thu hồi thật thay cho snapshot [P6.4F](P6_4F_LAB.md) |
| ML-07 | Rất nhanh 1260/1680 (75%) | P8–9 ≥85%, giữ kết quả luồng dày |
| ML-08 | Đặt lịch 19/24 (79,17%), 5 lịch bị ngăn trước view | P7–9 ≥99%, P12 xác minh giao dịch HTTPS có đăng nhập, CSRF và đúng một bản ghi |
| ML-09 | Rất nhanh lọt trung vị 18 request, dày trở lại 15 và chỉ can thiệp 512/864 | P9 rất nhanh ≤8, khóa mục tiêu riêng cho nhịp trở lại, đo cả thời gian và số request |
| ML-10 | Cache ấm khi mất ML còn can thiệp 1040/1040, callback chồng lấn, có thể còn 429 sau nghỉ | P6.6 quan sát tuổi verdict, P9 kiểm tra TTL, idle, callback muộn, backoff và giới hạn ảnh hưởng cache cũ, P12 phục hồi 100% không restart, đo cả cache nóng và lạnh |
| ML-11 | Tách phiên Django tăng lượt gọi 257 lên 451, can thiệp dày giảm 1200 xuống 1104/1344 | P9/P11 định ngân sách trước thử, đo đồng thời CPU, RAM, p95, số gọi và tác động hai luồng |
| ML-12 | Train v3 gồm 734 cửa sổ máy trạm và 18 lab, 4 đặc trưng, chưa có chu kỳ retrain | [P7](P7_DATASET_ENTRY.md) phân tách theo nguồn, phiên và thời gian, đánh giá nhóm URI, lỗi, UA, đăng nhập thất bại đã giảm định danh. P8 so IF, Rate Guard, Hybrid và đếm request trên cùng tập, kiểm tra parity, hiệu chuẩn. P12 có cảnh báo drift, điều kiện retrain và rollback |
| REL-01 | Workspace chưa qua CI theo SHA | P6.5 chạy Jenkins trên commit sạch, xác minh revision, image, smoke, fault lab và kiểm thử tích hợp DB/Redis |
| REL-02 | Chưa có theo dõi đúng bản mới | P6.6 thu 72 giờ Shadow cùng SHA, ghi gián đoạn, tài nguyên, lỗi, cảnh báo, fallback, kiểm tra không can thiệp từ ML. Tách main #23 |
| SEC-01 | Báo cáo cũ ghi WAF bỏ sót 12/60, chưa xác nhận lại | P10 tái đo bộ phòng thủ cô lập, bổ sung lưu lượng chậm và đăng nhập phân tán, báo cáo bỏ sót và chặn nhầm theo nhóm |
| PERF-01 | Thiếu thử tải dài và HA | P11 khóa SLO, đo p95/p99, lỗi, tải, tài nguyên, nhất quán nhiều instance và phục hồi khi mất thành phần |
| OPS-01 | Một ứng dụng Django, ENFORCE chỉ ở lab | P12 xác định phạm vi khái quát, thử ứng dụng thứ hai hoặc giới hạn kết luận, diễn tập rollback và duyệt riêng trước ENFORCE |
| RES-01 | Thiếu kiểm chứng cuối | P13 khóa một cấu hình, tập độc lập mới, chạy lặp, báo khoảng bất định, hash và giới hạn trong báo cáo, slide |

Hồi quy bắt buộc sau mỗi thay đổi chính sách gồm E1-C 0/432 và E1-E 0/2904 (mỗi nhóm ≤1%), E2 0/288 (≤5%), dày 1496/1680 (≥85%) và trung vị 8 (≤8). Báo cả số lịch chịu ảnh hưởng. Không dùng lại tập H để chọn ngưỡng.
