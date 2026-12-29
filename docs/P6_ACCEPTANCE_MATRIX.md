# P6 — Ma trận nghiệm thu

| Phạm vi | Bằng chứng | Kết luận |
|---|---|---|
| P6.1 và P6.2 | [Risk](P6_1_RISK_ACCEPTANCE.md), [Shadow](P6_2_PRODUCTION_VALIDATION.md) | Bằng chứng lịch sử theo phiên bản |
| P6.3 và P6.4I | 1377 snapshot parity gồm 51 abstention, đối chiếu scaler và dữ liệu v3 train 734+18, validation 350+6 | Đạt local về tính nhất quán |
| Gateway | 34 suite, 36 lượt gọi, 816/816 gồm 33 ca window/cache | Đạt local |
| Django và ML | CI local và dev mỗi lần 131 ca Django, 12 bỏ qua, ML offline đạt | Còn tích hợp MySQL/Redis |
| Nghiên cứu chạy riêng | benchmark 563, behavioral 104, monitoring 3, fault wiring 10 đều đạt | Chưa chạy fault lab Jenkins trên SHA mới |
| Runner | parity 34 suite, fail-closed 5/5 | tests/run-ci.sh dừng tại SOURCE_COMMIT khi vào research CI, chưa đạt toàn pipeline |
| Image local | Build ba Dockerfile production, kiểm tra đường dẫn 1424 file app, 35 Gateway, 14 ML | Đạt phạm vi [review](P6_4I_RELEASE_REVIEW.md) |
| Adaptive E2E local với mock upstream | OFF 15/15, Shadow 25/25, Simulation 65/65 HTTP 200, Simulation có 0 quyết định Adaptive thực | Đạt các lịch đã thử |
| ENFORCE lab | 65 request gồm 14 HTTP 200, 14 HTTP 429, 37 HTTP 403. ML dừng khi cache lạnh 11/11 HTTP 200, phục hồi không restart | Đạt kiểm tra chức năng |
| P6.4H | 84/84 hash phục dựng, không cấu hình đạt mọi mục tiêu | Chất lượng chưa đạt, [theo dõi đến P13](P6_OPEN_ISSUES.md) |
| P6.5 | Commit sạch, Jenkins, revision image, smoke, tích hợp, fault lab, CD | Chờ |
| P6.6 | 72 giờ Shadow đúng SHA, phân tích gián đoạn và sai lệch | Chờ |
| P12 | Duyệt chất lượng, vận hành, rollback | Khóa ENFORCE production |

Log local tại D:/ASG-Benchmark/P64I-01 (ci.log, bench.log, django-retry.log). Không cộng hai lần chạy Django. Chưa có bằng chứng production cho bản này.
