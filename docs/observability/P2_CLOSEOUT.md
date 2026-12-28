# P2 · Tổng kết kiểm chứng vận hành ngắn hạn

**Ngày 24/12/2026 · Đã chốt phiên 22:30 UTC+7.** Phạm vi là kiểm chứng khả năng quan sát và cảnh báo của ASG trên bản production `a3367cd`, EC2 t3.medium. Không thay thế đánh giá hiệu quả phòng thủ hay benchmark tải.

## Biên bản nghiệm thu

| Hạng mục | Bằng chứng và kết quả | Trạng thái |
|---|---|---|
| [P2.0 · Mốc đầu](../../monitoring/validation/README.md) | Mẫu đầu 15:37:37, sau đó mỗi 10 phút từ 15:40. 43/43 mẫu đến 22:30 | Hoàn thành |
| [P2.1 · Dữ liệu thực](P2_PRODUCTION_VALIDATION.md) | 5 dashboard, 5 datasource. 75/75 cặp truy vấn chính khớp, gồm 9 cặp cùng rỗng. RDS khớp 76/76 điểm trong 30 phút | Đạt đối chiếu |
| [P2.2 · Ngưỡng](P2_ALERT_VALIDATION.md) | Đối chiếu 13 rule, phát lại 6 giờ. Promtool đạt 46 ca âm và 18 ca dương. Giữ ngưỡng hiện tại | Đạt trong tập thử |
| [P2.3 · Sự cố](P2_INCIDENT_VALIDATION.md) | 14 kịch bản logic với 508 phép kiểm tra và 2 kịch bản giao nhận. 13 cặp FIRING/RESOLVED qua webhook lab, không lặp trong cửa sổ thử | Đạt trong lab |
| [P2.4 · Dung lượng](P2_RESOURCE_STORAGE.md) | Prometheus 15 ngày, Loki 72 giờ. Chưa có lịch xoay Gateway riêng. Đĩa tăng 6.483.968 byte, còn 21.004.201.984 byte. Không lỗi thu thập | Đạt trong phiên |
| [P2.5 · Vận hành](P2_OPERATIONS_RUNBOOK.md) | Quy trình tiếp nhận, xác minh, phục hồi và kiểm tra sau CD | Hoàn thành |

## P2.6 · Nghiệm thu bổ sung ngày 24/12

- [Website](P2_WEBSITE_VALIDATION.md) đạt theo kiểm tra trình duyệt và xác nhận bổ sung của người vận hành.
- [Gateway](P2_SECURITY_ENFORCEMENT.md) đạt 793/793 ca hồi quy cô lập, đã bao gồm 44 ca Telegram.
- [Đối chiếu](P2_SECURITY_CORRELATION.md) từ 10:53 đến 16:53 có 19 lượt chặn trong 22 phản hồi 403. Gateway, Loki và Grafana khớp số lượng, Prometheus khớp sau làm tròn. Không cộng thêm cửa sổ P2.1 chồng lấn.
- [Telegram](P2_TELEGRAM_VALIDATION.md) người nhận xác nhận 3/3 tin TEST trực tiếp. Chống trùng và phục hồi được kiểm tra trong lab. Chưa kiểm chứng tự động đầu cuối từng loại sự kiện production.

## Đoạn đề xuất cho báo cáo

Trên môi trường EC2 t3.medium, nhóm kiểm tra dữ liệu vận hành bằng cách đối chiếu các nguồn tại cùng thời điểm hoặc cùng cửa sổ thời gian. Các truy vấn Prometheus chính từ Grafana cho kết quả nhất quán với API trực tiếp. Số lượt chặn theo hai lý do quan sát được khớp giữa Prometheus và Loki sau khi làm tròn. Trong môi trường cô lập, 64 trường hợp kiểm tra ngưỡng và 16 kịch bản kiểm tra sự cố đạt kỳ vọng. Thử nghiệm giao nhận ghi nhận 13 cặp thông báo phát và phục hồi, không phát hiện gửi trùng trong thời gian quan sát. Kết quả hỗ trợ đánh giá khả năng giám sát và vận hành. Hiệu quả phân loại của ML, tỷ lệ cảnh báo giả dài hạn và hiệu năng khi chịu tải cần được đánh giá bằng các thí nghiệm riêng.

## Kết luận

Đóng P2 trong phạm vi quan sát ngắn hạn. Phiên 15:37:37–22:30:00 không thiếu mẫu, timer thu thập đã ngừng. Bản gốc nằm trên EC2 tại `/var/lib/asg-p2-20261224/samples.jsonl`. Chưa sao lưu riêng về máy cá nhân.

Theo dõi dài hạn gồm xác minh xoay log Gateway và checkpoint, retention thực tế qua đủ chu kỳ, nhắc lại Telegram 1 giờ/4 giờ, lỗi giao nhận và cảnh báo khi EC2 mất kết nối. Đánh giá ML và ASG-Benchmark WP4 thuộc phạm vi riêng.
