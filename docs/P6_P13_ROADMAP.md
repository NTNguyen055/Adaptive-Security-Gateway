# ASG · Lộ trình kỹ thuật P6–P13

Cập nhật ngày 28/12/2026. Dùng số giai đoạn dưới đây cho công việc kỹ thuật tiếp theo. Mục X trong bản kế hoạch nghiên cứu cũ dùng cách đánh số khác. Giữ các nhiệm vụ nghiên cứu R01–R28 để đối chiếu theo nội dung. P6.1 ở đây là sửa điểm Risk Engine. P6.1 trong bản cũ là đối chiếu giả thuyết với đề cương.

## Mốc Jenkins trước P6.2

- [PR #52](https://github.com/NTNguyen055/Adaptive-Security-Gateway/pull/52) đưa `03a8d51` vào develop tại `0082fb1`. [PR #53](https://github.com/NTNguyen055/Adaptive-Security-Gateway/pull/53) đưa develop vào [main tại b7867de](https://github.com/NTNguyen055/Adaptive-Security-Gateway/commit/b7867de390dc412f75239f6805cb4eef5ffd35c5). Git tree của nhánh tính năng và main giống nhau.
- GitHub Checks do người vận hành cung cấp ghi 13 thành công, 1 bỏ qua. Theo [Jenkinsfile](../Jenkinsfile), main bỏ qua Publish Develop Images. Các bước phát hành, migration và deploy trên main báo thành công. Đã đối chiếu EC2 sau main #21.
- Artifact Jenkins `archive.zip` có 142 tệp, SHA-256 `ac945feb3ff46987725e21bee8127d888cd6fb2fe1fa1ac2d5ce642e03ec5637`. Cả `ci-unit.log` và `source-commit.txt` đều xác nhận mã nguồn `b7867de`.
- Gateway đạt 793 ca trong 34 bộ, 36 lượt chạy. Django báo 131 ca, 12 bỏ qua phù hợp với 9 + 3 ca yêu cầu Redis DB0 thật. ML offline đạt. Benchmark Python đạt 563/563, Behavioral đạt 104/104.
- HTTPS Fault Lab đạt 17/17 và dọn dẹp thành công. Cả 12 ca trả 403, 429 hoặc 503 đều có số lượt chuyển tiếp tới backend bằng 0 và đạt đối chiếu quan sát.

## P6 · Tính đúng đắn của quyết định

- [x] P6.1 loại bỏ cộng điểm trùng giữa detector và Risk Engine, kiểm tra hồi quy trên main. Chưa đo lại tác động đến hiệu quả phòng thủ.
- [x] Sau CD, đối chiếu SHA, image, health, ML_MODE, dashboard và cảnh báo trong [biên bản P6.1](P6_1_RISK_ACCEPTANCE.md).
- [x] P6.2A tái hiện cùng một dự đoán được đọc nhiều lần ở cả nhánh bất thường và bình thường. Giữ ngưỡng 2/4, refresh 1 giây, Rate Guard 9/63 làm đối chứng. Ghi cấu hình thực tế từng lab vì E2E có thể ghi đè refresh.
- [x] Gán thứ tự lúc tạo snapshot. Kiểm soát ghi cache và cập nhật trạng thái giữa các worker. Mỗi dự đoán hợp lệ chỉ cập nhật một lần. Kết quả trùng giữ mức hiện hành, không kéo dài TTL. Kiểm tra kết quả muộn, hết hạn, thay model, mất cache và timeout.
- [x] Kiểm tra OFF, SHADOW và ENFORCE trong lab. SHADOW hiện trả về trước cập nhật trạng thái.
- [x] [P6.2B · Nghiệm thu local](P6_2B_SHADOW_SIMULATION.md) tách mô phỏng tùy chọn khỏi sửa lỗi đếm lặp, dùng trạng thái và metric riêng. Giữ quyết định bắt buộc và fallback khi ML không khả dụng.
- [ ] P6.3 rà luồng quyết định và đối chiếu đặc trưng runtime với offline. P6.4 đo lại E1, E2, vùng dưới ngưỡng, outage và recovery trên cùng cấu hình. Phân biệt số request, số dự đoán và cửa sổ chồng lấn. P6.5–6.6 chạy CI/CD, đối chiếu Shadow và chốt bằng chứng.

### P6.2A · Kiểm chứng local

[Xem biên bản P6.2A](P6_2A_ADAPTIVE_ACCEPTANCE.md) về vòng đời cache, worker, E2E và chi phí CPU. Bản sửa dùng thời điểm snapshot theo nhóm thay cho bộ đếm toàn cục. Mốc CI và EC2 ở trên chỉ áp dụng cho P6.1. P6.2A chờ Jenkins và kiểm chứng sau triển khai.

## Các giai đoạn tiếp theo

| Giai đoạn | Ưu tiên | Kết quả cần có |
|---|---|---|
| P7 · Dataset & Features | Rất cao | Bổ sung dữ liệu ứng dụng và đặc trưng hành vi, ngữ cảnh. Kiểm tra nhãn, quyền riêng tư và rò rỉ giữa các tập. |
| P8 · ML Improvement | Rất cao | Huấn luyện, hiệu chuẩn và so sánh đếm request, Rate Guard, IF và Hybrid trên cùng tập đánh giá. |
| P9 · Adaptive Improvement | Rất cao | Đo can thiệp nhầm, độ trễ, tác động NAT và hiệu quả thích ứng theo tải nền. |
| P10 · Security Coverage | Cao | Cải thiện WAF và đánh giá phạm vi phòng thủ trên tập độc lập. |
| P11 · Performance | Cao | Đo tải, độ bền, tài nguyên và khả năng mở rộng. |
| P12 · Production Readiness | Cao | Theo dõi Shadow dài hạn, xác định điều kiện ENFORCE và kiểm chứng rollback. |
| P13 · Research Validation | Bắt buộc | Chạy lại benchmark, tổng hợp bằng chứng, đối chiếu giả thuyết và cập nhật báo cáo, slide. |
