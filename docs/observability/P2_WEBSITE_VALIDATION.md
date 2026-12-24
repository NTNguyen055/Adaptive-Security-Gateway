# P2.6.1 · Kiểm tra website production

Ngày 24/12/2026, UTC+7, [website production](https://asg-datn.duckdns.org/). Kiểm tra bằng trình duyệt ở trạng thái khách và một lượt GET độc lập cho từng địa chỉ công khai. Không tạo tài khoản, lịch hẹn hoặc thay đổi hồ sơ. Không lưu cookie, token, URL chứa token hoặc thông tin bệnh nhân.

## Bằng chứng HTTP

Đợt GET bắt đầu 16:36:40 từ máy kiểm thử. Mỗi hàng là một lần đo curl riêng, không tự theo redirect. Tất cả 7 yêu cầu HTTPS có ssl_verify_result bằng 0. Thời gian toàn yêu cầu gồm kết nối và tải phản hồi, không phải thời gian xử lý backend hoặc thời gian render.

| Mã | Địa chỉ | HTTP | ms | Byte nội dung |
|---|---|---:|---:|---:|
| WEB-01 | HTTP / | 301 đến https://asg-datn.duckdns.org/ | — | — |
| WEB-02 | HTTPS / | 200 | 714 | 27061 |
| WEB-03 | /health/ | 200 | 171 | 60 |
| WEB-04 | /userappointment/ | 200 | 196 | 14696 |
| WEB-05 | /User_SearchAppointment/ | 200 | 155 | 10317 |
| WEB-06 | /User_SearchAppointment/ với query tổng hợp ASG-P261-TEST-20261224 | 403 | 161 | 50 |
| WEB-07 | /login/ | 200 | 204 | 3159 |
| WEB-08 | /doctor/signup/ | 200 | 184 | 6304 |

## Bằng chứng thao tác trình duyệt

| Bước | Kết quả quan sát | Phạm vi kết luận |
|---|---|---|
| Mở trang chủ, chọn Đặt Lịch Hẹn | Hiện biểu mẫu và danh sách có một bác sĩ chuyên khoa Internal Medicine | Điều hướng và nạp danh sách hoạt động |
| Chọn bác sĩ, mở lịch December 2026, bấm ngày 25 và chuyển sang giờ | Khi đọc lại, ô ngày trống | Cần tái kiểm tra thao tác chọn ngày bằng chuột |
| Nhập trực tiếp vào hai ô date/time rồi chuyển sang mô tả | Giá trị giữ nguyên 2026-12-25 và 09:30 | Nhập liệu thành công. Chưa gửi biểu mẫu, chưa xác nhận lưu DB |
| Mở Tìm kiếm lịch hẹn và gửi mã thử | Trang trả “Appointment lookup requires identity verification.”, không thấy dữ liệu lịch hẹn | Từ chối đúng theo mã nguồn. Chưa có luồng tra cứu thành công tại đây |
| Mở đăng ký bác sĩ | Có tải ảnh, họ tên, email, biệt danh, điện thoại, chuyên khoa, mật khẩu và nút đăng ký | Chỉ xác nhận biểu mẫu |
| Mở đăng nhập và chọn Về lại trang chủ | Hiện email và mật khẩu, quay lại đúng tiêu đề trang chủ | Chưa kiểm tra phiên đăng nhập và quyền bác sĩ/quản trị |

## Các điểm cần xử lý

1. [View tra cứu](../../docappsystem/docappsystem/userviews.py) trả 403 khi query sau khi bỏ khoảng trắng có nội dung. Đây là phản hồi chủ động của ứng dụng. Không tính là bằng chứng WAF đã chặn tấn công. Nên giải thích điều kiện xác minh trên giao diện trước khi người dùng nhập dữ liệu.
2. [Form GET](../../docappsystem/templates/search-appointment.html) đưa trường CSRF vào URL. Đã quan sát tham số này khi dùng trình duyệt. Nên loại trường này khỏi form GET, giữ bảo vệ CSRF cho thao tác ghi. Không dùng tên bệnh nhân thật trong URL hoặc ảnh minh chứng.
3. [Biểu mẫu lịch](../../docappsystem/templates/appointment.html) dùng input ngày giờ gốc cùng thuộc tính datetimepicker. Kiểm tra lại khả năng tương thích trước khi kết luận nguyên nhân mất ngày.

## Đoạn đưa vào báo cáo

Trong phiên kiểm tra công khai trên production, website chuyển hướng HTTP sang HTTPS và trả HTTP 200 cho sáu địa chỉ HTTPS gồm trang chủ, kiểm tra sức khỏe, đặt lịch, tra cứu trống, đăng nhập và đăng ký bác sĩ. Trình duyệt cho phép chọn bác sĩ và nhập trực tiếp ngày giờ. Khi tra cứu bằng mã tổng hợp, ứng dụng trả HTTP 403 và yêu cầu xác minh danh tính. Kết quả xác nhận phạm vi truy cập công khai và hành vi từ chối tra cứu. Chưa đủ bằng chứng để kết luận giao dịch đặt lịch, tra cứu có xác minh và quản lý lịch theo vai trò hoạt động đầu cuối.
