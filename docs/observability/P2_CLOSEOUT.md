# P2 · Tổng kết kiểm chứng vận hành ngắn hạn

**Ngày 24/12/2026 · Chờ số liệu P2.4 lúc 21:00 UTC+7.** Bản tổng kết trước khi chốt phiên. Phạm vi là kiểm chứng khả năng quan sát và cảnh báo của ASG trên bản production `a3367cd`, EC2 t3.medium. Không thay thế đánh giá hiệu quả phòng thủ hay benchmark tải.

## Biên bản nghiệm thu

| Hạng mục | Bằng chứng và kết quả | Trạng thái |
|---|---|---|
| [P2.0 · Mốc đầu](../../monitoring/p2/README.md) | Mẫu đầu 15:37:37, sau đó mỗi 10 phút từ 15:40. Dự kiến 34 mẫu đến 21:00 | Đã thiết lập |
| [P2.1 · Dữ liệu thực](P2_PRODUCTION_VALIDATION.md) | 5 dashboard, 5 datasource. 75/75 cặp truy vấn chính khớp, gồm 9 cặp cùng rỗng. RDS khớp 76/76 điểm trong 30 phút | Đạt đối chiếu |
| [P2.2 · Ngưỡng](P2_ALERT_VALIDATION.md) | Đối chiếu 13 rule, phát lại 6 giờ. Promtool đạt 46 ca âm và 18 ca dương. Giữ ngưỡng hiện tại | Đạt trong tập thử |
| [P2.3 · Sự cố](P2_INCIDENT_VALIDATION.md) | 14 kịch bản logic với 508 phép kiểm tra và 2 kịch bản giao nhận. 13 cặp FIRING/RESOLVED qua webhook lab, không lặp trong cửa sổ thử | Đạt trong lab |
| [P2.4 · Dung lượng](P2_RESOURCE_STORAGE.md) | Prometheus 15 ngày, Loki 72 giờ. Chưa có lịch xoay Gateway riêng. Cần bổ sung kết quả cuối phiên | Đang theo dõi |
| [P2.5 · Vận hành](P2_OPERATIONS_RUNBOOK.md) | Quy trình tiếp nhận, xác minh, phục hồi và kiểm tra sau CD | Đã soạn, chờ kết luận cuối |

## Phạm vi bằng chứng bảo mật và Telegram

| Câu hỏi | Đã xác minh | Chưa thể kết luận |
|---|---|---|
| Gateway có thực thi chính sách không? | [Nghiệm thu Gateway ngày 08/12](../P1_PRODUCTION_ACCEPTANCE_2026-12-08.md) ghi nhận 6/6 probe HTTP ban đầu, 6/6 kiểm tra xác thực sau v3 và 30/30 nhóm hoặc ca cô lập | Bằng chứng lịch sử không chứng minh mọi chính sách trên bản 24/12 |
| Sự kiện thật có lên giám sát không? | P2.1 ghi nhận khoảng 15 geo_block và 1 jwt_missing trong 6 giờ. Số đếm Loki khớp Prometheus sau làm tròn theo lý do. Phiên đầu P2 có 1 geo_block nằm trong khoảng này | Không xác lập 16 cuộc tấn công, tính duy nhất từng request hay tỷ lệ chặn đúng |
| Bot Security có giao tin không? | Ngày 08/12 đã đối chiếu 2 tin WAF theo request ID và quan sát thêm 1 tin scanner. Từng có 1 lỗi gửi chưa rõ nguyên nhân | Chưa xác minh lại đầu cuối trên bản hiện tại. Không suy từ tổng block ra số tin |
| Bot Operations có giao tin không? | Người vận hành xác nhận đã nhận cặp TEST FIRING và RESOLVED qua Telegram ngày 24/12 trước CD. Sau CD kiểm tra cấu hình và 13 rule bằng Viewer | Chưa gửi lại sau CD. Webhook P2.3 dùng thời gian rút ngắn, không đo độ trễ Telegram |

## Đoạn đề xuất cho báo cáo

Trên môi trường EC2 t3.medium, nhóm kiểm tra dữ liệu vận hành bằng cách đối chiếu các nguồn tại cùng thời điểm hoặc cùng cửa sổ thời gian. Các truy vấn Prometheus chính từ Grafana cho kết quả nhất quán với API trực tiếp. Số lượt chặn theo hai lý do quan sát được khớp giữa Prometheus và Loki sau khi làm tròn. Trong môi trường cô lập, 64 trường hợp kiểm tra ngưỡng và 16 kịch bản kiểm tra sự cố đạt kỳ vọng. Thử nghiệm giao nhận ghi nhận 13 cặp thông báo phát và phục hồi, không phát hiện gửi trùng trong thời gian quan sát. Kết quả hỗ trợ đánh giá khả năng giám sát và vận hành. Hiệu quả phân loại của ML, tỷ lệ cảnh báo giả dài hạn và hiệu năng khi chịu tải cần được đánh giá bằng các thí nghiệm riêng.

## Chốt phiên và bàn giao

1. Sau 21:00, đối chiếu số mẫu thực nhận với 34 mẫu dự kiến, mốc đầu/cuối, lỗi và khoảng trống. Lưu bản sao riêng trước khi tắt EC2. Nếu thiếu mẫu, ghi rõ phạm vi bị ảnh hưởng.
2. Bổ sung bảng tài nguyên và dung lượng trong P2.4, phân biệt CPU lấy mẫu một giây với chuỗi Prometheus. Đối chiếu lại Docker logs và trạng thái rotation. Không ngoại suy thời gian đầy đĩa từ vài giờ.
3. Cập nhật trạng thái biên bản này sau khi kiểm tra. Dùng số liệu cuối từ P2.4 trong báo cáo khoa, ghi riêng mọi giới hạn. Không cộng các phép kiểm tra con với số kịch bản.
4. Trước khi nộp, ưu tiên bổ sung bằng chứng một sự kiện đủ điều kiện trên bản hiện tại đi từ Gateway tới log, Grafana và bot Security nếu có thể đối chiếu an toàn. Dùng lab có kiểm soát nếu cần tạo tình huống. Không gây sự cố trên production. Tách kết quả đánh giá ML và ASG-Benchmark WP4 khỏi P2.

**Theo dõi dài hạn:** kiểm chứng xoay log và checkpoint trên staging, chính sách lưu archive trước khi bật timer, retention thực tế qua đủ chu kỳ, nhắc lại Telegram 1 giờ/4 giờ, lỗi giao nhận và cảnh báo ngoài EC2 khi máy chủ mất kết nối.
