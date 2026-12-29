# Chuẩn bị P7 — Dataset & Features

Dùng thứ tự kỹ thuật trong [lộ trình P6–P13](P6_P13_ROADMAP.md). Đây là kế hoạch, chưa thu thập dữ liệu mới hay thay model.

## Điểm xuất phát

- [Kiểm toán v3](P6_3_DECISION_AUDIT.md) có 752 cửa sổ train và 356 cửa sổ hiệu chuẩn. Giữ nguyên để tái lập. Không dùng tập hiệu chuẩn để báo cáo tỷ lệ can thiệp nhầm độc lập.
- Đầu vào v3 có bốn giá trị theo thời gian. [Hợp đồng behavioral-v1](../ml/behavioral/model_input.py) đã có mười trường. Cần kiểm tra độ phủ khi đưa sáu trường bổ sung vào thực nghiệm.
- [P6.4D](P6_4D_LAB.md) là tập phát triển chính sách. Giữ seed 97400–97402 và 99000–99029 ngoài tập xác nhận độc lập. Kết quả can thiệp của gateway không phải nhãn hành vi.

## P7.1 — Kiểm kê và chốt đơn vị quan sát

1. Lập bảng nguồn theo ứng dụng, khoảng thời gian, phiên thu, số nhóm độc lập, nhãn có bằng chứng, dữ liệu thiếu và tỷ trọng từng nguồn. Tách lưu lượng thao tác ứng dụng khỏi hoạt động nền máy trạm, lab và health check.
2. Ghi riêng nhóm ẩn danh, cùng tài khoản và tài khoản đã xác thực khác nhau chung IP. Không suy diễn số người thật từ số IP. Ghi rõ request dừng ở L1/L2 và request đến hook để đo thiên lệch chọn mẫu.
3. Kiểm tra quyền sử dụng, phạm vi lưu trữ và thời hạn giữ trước khi thu thêm. Dùng token theo phạm vi như [capture boundary](../ml/behavioral/capture_boundary.py). Không đưa IP, định danh tài khoản, JWT, cookie, query string, nội dung đăng nhập hoặc User-Agent thô vào tập huấn luyện.
4. Xuất manifest phiên bản, checksum, số bản ghi đủ điều kiện và lý do loại. Dừng nếu không truy được nguồn nhãn hoặc không tách được phiên phụ thuộc.

## P7.2 — Kiểm chứng đặc trưng

| Nhóm | Kiểm tra |
|---|---|
| Số request 10/60 giây và hai thống kê khoảng cách | Cùng mốc quyết định, quy tắc biên và độ dài lịch sử với serving. |
| Số URI và số lần đổi User-Agent | Chuẩn hóa trước khi tạo token. Tách thiếu dữ liệu khỏi giá trị 0. |
| Tỷ lệ 4xx/5xx và kích thước request | Chỉ dùng completion đã biết trước cutoff. Phân biệt lỗi ứng dụng với mã do gateway sinh. |
| Số đăng nhập thất bại | Dùng kết quả xác thực xác nhận được, phân biệt route chưa được đo và không có thất bại. |

Đối chiếu [reference offline](../ml/behavioral/feature_reference.py) và [serving v3](../ml/behavioral/serving_reference.py) trên cùng chuỗi sự kiện. Kiểm tra biên, trùng timestamp, completion đến muộn, thiếu dữ liệu và lịch sử bị cắt. Ghi tỷ lệ có dữ liệu theo nguồn và theo trường trước khi quyết định chọn feature.

## P7.3 — Bàn giao cho P8 và P9

- Kiểm tra [nhãn](../ml/behavioral/label_reference.py) và [phân tập](../ml/behavioral/split_contract.py). Tách theo thời gian và nhóm phụ thuộc, loại giao nhau giữa các cửa sổ chia sẻ sự kiện. Khóa tập xác nhận trước khi hiệu chỉnh.
- P8 so sánh đếm request, Rate Guard, Isolation Forest v3 và mô hình mở rộng trên cùng phân tập. Báo cáo hiệu quả từng nhóm feature và chi phí suy luận.
- P9 giữ cố định model khi so chính sách. Đo riêng lỗi L1, L2 và Adaptive, tỷ lệ phục vụ người dùng, số request trước can thiệp, p95, số lần gọi ML, độ trễ phục hồi và ảnh hưởng NAT. Công bố trước tiêu chí chấp nhận và dùng lịch độc lập.
