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
| Mở đăng nhập và chọn Về lại trang chủ | Hiện email và mật khẩu, quay lại đúng tiêu đề trang chủ | Phiên bác sĩ được kiểm tra riêng bên dưới |

## Phiên bác sĩ thử nghiệm · 24/12/2026, khoảng 16:41–16:42 UTC+7

Người vận hành tự đăng nhập. Kiểm tra qua trình duyệt trên cùng phiên production. Bằng chứng dưới đây ghi nhận nội dung giao diện, không suy diễn mã HTTP từ văn bản. Không lưu thông tin bệnh nhân, mã lịch thật, hình ảnh hồ sơ hay thông tin xác thực.

| Mã | Thao tác | Kết quả quan sát |
|---|---|---|
| DOC-01 | Mở Dashboard bác sĩ | Tổng 1, mới 1, đã duyệt 0, hủy 0, hoàn thành 0 |
| DOC-02 | Từ thẻ Lịch hẹn mới mở danh sách và chọn Xem | Một liên kết Xem. Trang chi tiết có trạng thái và nút Hành động |
| DOC-03 | Mở Hành động rồi chọn Đóng | Có Phê duyệt và Hủy bỏ. Không bấm Cập nhật. Khi quay lại Dashboard, số đếm không đổi |
| DOC-04 | Mở các trang đã duyệt, đã hủy, hoàn tất và danh sách bệnh nhân | Các trang tải được, không thấy liên kết Xem. Trang hoàn tất hiển thị tiêu đề Danh sách bệnh nhân |
| DOC-05 | Tìm mã tổng hợp ASG-P261-TEST-20261224 | Trang bác sĩ báo No records found cho mã đã nhập. Chỉ kiểm tra nhánh không có kết quả |
| DOC-06 | Mở báo cáo lịch hẹn | Hiển thị hai ô chọn ngày và nút gửi. Chưa đối chiếu kết quả lọc |
| DOC-07 | Mở Hồ sơ cá nhân | Hiện biểu mẫu có dữ liệu, chọn tệp và nút Cập nhật. Không chỉnh sửa |
| DOC-08 | Mở /admin/ với phiên bác sĩ | Trang hiển thị Forbidden. Mở lại /doctor/home/ vẫn thấy Dashboard bác sĩ |
| DOC-09 | Chọn Đăng xuất | Trở về /login/ với biểu mẫu đăng nhập |
| DOC-10 | Mở lại /doctor/home/, /profile/ và /doctor/appointments/new/ | Cả ba đều chuyển về trang đăng nhập, không hiển thị nội dung phiên trước |

Phạm vi kiểm tra quyền gồm ranh giới bác sĩ và quản trị tại một trang, cùng ba trang sau đăng xuất. Chưa kiểm tra cô lập dữ liệu giữa hai bác sĩ, quyền ghi, duyệt/hủy lịch, cập nhật hồ sơ hay vô hiệu hóa token độc lập.

## Các điểm cần xử lý

1. [View tra cứu](../../docappsystem/docappsystem/userviews.py) trả 403 khi query sau khi bỏ khoảng trắng có nội dung. Đây là phản hồi chủ động của ứng dụng. Không tính là bằng chứng WAF đã chặn tấn công. Nên giải thích điều kiện xác minh trên giao diện trước khi người dùng nhập dữ liệu.
2. [Form GET](../../docappsystem/templates/search-appointment.html) đưa trường CSRF vào URL. Đã quan sát tham số này khi dùng trình duyệt. Nên loại trường này khỏi form GET, giữ bảo vệ CSRF cho thao tác ghi. Không dùng tên bệnh nhân thật trong URL hoặc ảnh minh chứng.
3. [Biểu mẫu lịch](../../docappsystem/templates/appointment.html) dùng input ngày giờ gốc cùng thuộc tính datetimepicker. Kiểm tra lại khả năng tương thích trước khi kết luận nguyên nhân mất ngày.

## Xác nhận bổ sung ngày 24/12/2026

Người vận hành xác nhận đã tự kiểm tra và toàn bộ các mục được yêu cầu ở P2.6.1 đều PASS. Đóng P2.6.1 dựa trên xác nhận này và bằng chứng trực tiếp bên trên. Chưa có biên bản từng giao dịch thủ công. Đoạn dưới chỉ mô tả phạm vi quan sát trực tiếp.

## Đoạn đưa vào báo cáo

Trong phiên kiểm tra công khai trên production, website chuyển hướng HTTP sang HTTPS và trả HTTP 200 cho sáu địa chỉ HTTPS. Khi tra cứu bằng mã tổng hợp, ứng dụng trả HTTP 403 và yêu cầu xác minh danh tính. Với phiên bác sĩ thử nghiệm, hệ thống hiển thị một lịch mới khớp danh sách, cho phép xem chi tiết và hồ sơ cá nhân, đồng thời từ chối truy cập trang quản trị. Sau đăng xuất, cả ba trang được kiểm tra đều yêu cầu đăng nhập lại. Kết quả xác nhận các luồng đọc và giới hạn truy cập đã thử. Chưa đánh giá giao dịch tạo, duyệt hoặc hủy lịch đầu cuối.
