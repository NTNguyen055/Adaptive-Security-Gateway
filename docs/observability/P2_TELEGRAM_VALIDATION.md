# P2.6.4 · Kiểm tra thông báo Telegram

Ngày 24/12/2026, giờ Việt Nam (UTC+7). Kiểm tra qua SSM trên EC2. Chỉ gửi ba tin TEST đã được cho phép. Không thay đổi cấu hình, tạo sự cố hoặc phát sinh request thử vào website. Không lưu token, chat ID, IP, mã tin nhắn hay nội dung log thô.

## Kết luận đưa vào báo cáo

Hai bot sử dụng token khác nhau và xác thực thành công với Telegram. Từ EC2, Telegram Bot API trả về mã tin và nội dung khớp cho cả ba thông báo thử. Trong môi trường cô lập, Security Bot đạt 44/44 ca kiểm thử. Hai cảnh báo Grafana phát đúng một lần khi có sự cố và một lần khi phục hồi cho từng mã nhận diện. Bằng chứng này xác nhận đường truyền tới Telegram và hành vi chống trùng trong lab. Chưa đo được số tin tự động thực nhận cho từng sự kiện production hoặc độ trễ đến thiết bị người nhận.

## Kiểm tra thực tế

| Giờ | Bot | Tin TEST trực tiếp từ EC2 | Kết quả |
|---|---|---|---|
| 17:08:53 | Security | Notification check | Telegram chấp nhận |
| 17:09:00 | ASG Operations | FIRING mô phỏng | Telegram chấp nhận |
| 17:09:00 | ASG Operations | RESOLVED mô phỏng | Telegram chấp nhận |

Kiểm tra getMe và getChat cho cả hai bot trước khi gửi tới chat riêng. Dùng cấu hình của container Gateway và file asg-operations.env. Các lệnh sendMessage trực tiếp bỏ qua cơ chế gửi của Gateway và Grafana. Hai tin Operations cùng giây không đo thời gian phục hồi. Người vận hành xác nhận nhận đủ 3/3 tin TEST trên thiết bị qua hai ảnh Telegram. Chỉ tính các tin có nhãn P2.6.4.

### Security Bot

Trong 6 giờ kết thúc lúc 17:07:29, audit security.events.json.log ghi nhận 4 sự kiện waf_xss bị chặn HTTP 403 từ cùng nguồn, 4 request ID khác nhau trong 16:54:45–16:54:58. Nhóm này xuất hiện sau mốc kết thúc 16:53 của [P2.6.3](P2_SECURITY_CORRELATION.md). Trong cửa sổ P2.6.3 không có bản ghi audit loại này. Geo Block và JWT Missing không thuộc danh sách sự kiện chính của [security_event.lua](../../nginx/lua/security_event.lua).

[Security Bot](../../nginx/lua/telegram_alert.lua) dùng khóa loại sự kiện và IP trong 600 giây, ngân sách 20 lượt mỗi cửa sổ cố định 60 giây trên bộ nhớ chia sẻ của Gateway. Khi khóa mới được nhận và giữ thành công, bốn request trên chỉ cần một lần lên lịch gửi. Audit độc lập với gửi tin. Log Gateway ở mức warn bỏ qua xác nhận thành công mức INFO, nên chưa thể khẳng định có đúng một tin thực tế. Bot này thông báo sự kiện đơn lẻ, không quản lý vòng đời FIRING/RESOLVED.

### ASG Operations

Grafana Viewer ghi nhận 13/13 rule inactive, health ok. Cả 13 trỏ tới ASG Telegram, contact point asg-telegram có disableResolveMessage=false. Nhóm theo project, service, severity. Chờ nhóm 30 giây, khoảng cập nhật 5 phút, nhắc lại sau 1 giờ với 4 rule critical và 4 giờ với 9 rule warning. Nhắc lại khi sự cố kéo dài là hành vi dự kiến.

## Kiểm thử cô lập

- [Bộ chạy Gateway](../../tests/ci/gateway-suite-runtime.sh) với test_telegram_alert và test_telegram_admission_runtime đạt 41 + 3 ca, không lỗi. Dùng token giả, shared dictionary và timer OpenResty thật, HTTP giả lập. Kiểm tra khóa trùng, ngân sách và tính độc lập của audit.
- Chạy `python -B monitoring/alerts/check_delivery.py` với webhook nội bộ. Sau tạo lại container Grafana vẫn có đủ 13 rule và receiver lab. Chờ 46 giây từ khi bật tín hiệu và 40 giây từ khi hạ. Tổng cộng 2 FIRING và 2 RESOLVED, khớp tên và fingerprint, không có bản sao trong phiên.

| Rule | Từ bật tới FIRING | Từ hạ tới RESOLVED |
|---|---:|---:|
| ProbeMissing | 22,39 s | 16,07 s |
| WebsiteDown | 24,72 s | 18,40 s |

Lab dùng group_wait 15 giây, group_interval 10 giây, repeat_interval 2 phút. Chưa kiểm tra hết chu kỳ nhắc lại production. Xem thêm [P2.3](P2_INCIDENT_VALIDATION.md) cho lần kiểm thử cả 13 cặp qua webhook.
