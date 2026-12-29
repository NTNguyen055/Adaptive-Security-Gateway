# ASG · Lộ trình kỹ thuật P6–P13

Cập nhật ngày 29/12/2026. Dùng số giai đoạn dưới đây cho công việc kỹ thuật tiếp theo. Mục X trong bản kế hoạch nghiên cứu cũ dùng cách đánh số khác. Giữ các nhiệm vụ nghiên cứu R01–R28 để đối chiếu theo nội dung. P6.1 ở đây là sửa điểm Risk Engine. P6.1 trong bản cũ là đối chiếu giả thuyết với đề cương.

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
- [x] [P6.3](P6_3_DECISION_AUDIT.md) rà luồng quyết định, truy vết v3, sửa cửa sổ và kiểm chứng replay local. Chưa triển khai P6.3.
- [ ] [Quan sát EC2 72 giờ](../monitoring/validation/README.md) trên main #23, ghi nhận riêng từng khoảng liên tục.
- [x] [P6.4 · Đối chứng local](P6_4_PAIRED_VALIDATION.md) đo lặp E1/E2, độ trễ, vùng dưới ngưỡng và replay NAT, outage, recovery. Chưa chọn chính sách ENFORCE.
- [x] [P6.4B · Confirm trong lab](P6_4B_CONFIRM_LAB.md) đã phân nguồn E2 và kiểm tra lịch độc lập. Chưa đạt tiêu chí NAT, giữ Confirm trong lab.
- [x] [P6.4C · Burst, NAT-aware & Backoff](P6_4C_LAB.md) hoàn tất đối chứng lab. Cần giảm 429 E2, giữ khả năng can thiệp với luồng dày và giới hạn thời gian phát hiện ML phục hồi trước khi xét ENFORCE.
- [x] [P6.4D · Hiệu chỉnh và đối chứng lab](P6_4D_LAB.md) so sánh trần chờ, nhịp ML và backoff với L2 150/105. Giữ các biến thể trong lab.
- [x] [P6.4E · Truy vết E2 và đối chứng lab](P6_4E_LAB.md) chọn gap để kiểm chứng tiếp. E2 đạt trên lịch phát triển, chưa nghiệm thu độc lập.
- [x] [P6.4E · Đối chứng E1 và Rate Guard 9/63](P6_4E_E1_LAB.md) kiểm tra nguồn ngưỡng, replay ngắn và dài, HTTPS, hồi quy. Chỉ đánh giá confirm_rate trong lab.
- [ ] E1 chưa nghiệm thu. HTTPS còn 3/45 và lịch dài còn 4120/5400. Đối chiếu thời gian hạ mức tại P6.4G, dùng lịch mới tại P6.4H và bổ sung dữ liệu phiên dài cho P7–P8.
- [x] [P6.4F · Đối chứng NAT local](P6_4F_LAB.md) đã đo JWT, phiên Django, khách và phiên không hợp lệ. Chưa đạt điều kiện triển khai. Khách không phiên và cùng tài khoản vẫn chịu ảnh hưởng chung.
- [x] [P6.4G · Độ trễ, cache và phục hồi](P6_4G_LAB.md) đã đối chứng local. Giữ gap làm baseline. Chưa chấp nhận thay đổi cooldown hoặc backoff cho production.
- [x] [P6.4H · Xác nhận độc lập](P6_4H_INDEPENDENT_VALIDATION.md) đã khóa 456 lịch và đo ba cấu hình. Không cấu hình nào đạt toàn bộ tiêu chí. Giữ chính sách thử nghiệm trong lab, P6.5 chỉ xét thay đổi tính đúng đắn và Shadow.
- [x] [P6.4I · Rà soát local](P6_4I_RELEASE_REVIEW.md) và [ma trận nghiệm thu](P6_ACCEPTANCE_MATRIX.md). Chất lượng P6.4H còn mở. Theo dõi [từng vấn đề đến P13](P6_OPEN_ISSUES.md).
- [ ] P6.5 xác nhận CI/CD trên SHA phát hành và đối chiếu Shadow trên đúng bản triển khai.
- [ ] P6.6 chốt bằng chứng 72 giờ riêng theo phiên bản và nghiệm thu P6.

### P6.2A · Kiểm chứng local

[Xem biên bản P6.2A](P6_2A_ADAPTIVE_ACCEPTANCE.md) về vòng đời cache, worker, E2E và chi phí CPU. Bản sửa dùng thời điểm snapshot theo nhóm thay cho bộ đếm toàn cục. Mốc CI và EC2 ở trên chỉ áp dụng cho P6.1. [P6.2A và P6.2B](P6_2_PRODUCTION_VALIDATION.md) đạt smoke EC2 main #23. [P6.3](P6_3_DECISION_AUDIT.md) đang rà soát khác biệt đặc trưng.

## E1 · Theo dõi ưu tiên rất cao đến khi nghiệm thu

Giữ [baseline E1](P6_4E_E1_LAB.md) và chạy hồi quy sau mỗi thay đổi ảnh hưởng đến quyết định ML. Ghi riêng tỷ lệ request bị can thiệp, tỷ lệ phiên hợp lệ có ít nhất một lần bị can thiệp và tỷ lệ giao dịch hợp lệ hoàn tất theo kết quả nghiệp vụ. Không suy ra thành công nghiệp vụ từ HTTP 200.

- [x] P6.4F đối chiếu E1 riêng và cùng NAT. Hai tài khoản cùng IP còn 300/900 lần can thiệp trong replay định kỳ.
- [x] P6.4G đo thời gian về ALLOW, tuổi verdict và độ trễ sau chia nhóm. E1 dài còn 4254/5400 trên gap có điều chỉnh, tiếp tục theo dõi tại P6.4H và P7–P9.
- [x] P6.4H đã đối chiếu E1-A đến F. C và E đạt trên lịch thử, D hoàn tất 19/24 giao dịch ghép thành phần. A, B, D và F còn vượt ngưỡng. Không dùng lại tập xác nhận để chọn ngưỡng.
- [ ] P7 thu phiên sử dụng ứng dụng hợp lệ có nhãn, gồm cả phiên dài. Kiểm tra độ phủ sáu feature bổ sung và tách phiên phụ thuộc.
- [ ] P8 hiệu chuẩn lại IF và Rate Guard, so sánh đếm request, IF, Rate Guard và Hybrid trên tập độc lập.
- [ ] P9 chốt E1 ở cấp Adaptive. Mục tiêu đề xuất trước khi khóa bộ xác nhận gồm E1 ngắn và dài ≤ 1% mỗi nhóm, E2 ≤ 5%, NAT JWT ≤ 3%, NAT ẩn danh ≤ 15%, can thiệp luồng dày ≥ 85%, trung vị trước can thiệp ≤ 8 request và hoàn tất nghiệp vụ ≥ 99%. Báo cáo cả tỷ lệ theo phiên.
- [ ] P12 kiểm chứng lại bằng chứng Shadow, rollback và điều kiện vận hành. Không bật ENFORCE production khi vấn đề can thiệp nhầm chưa được giải quyết và xác nhận đầy đủ.

## Các giai đoạn tiếp theo

| Giai đoạn | Ưu tiên | Kết quả cần có |
|---|---|---|
| [P7 · Dataset & Features](P7_DATASET_ENTRY.md) | Rất cao | Bổ sung dữ liệu ứng dụng và đặc trưng hành vi, ngữ cảnh. Kiểm tra nhãn, quyền riêng tư và rò rỉ giữa các tập. |
| P8 · ML Improvement | Rất cao | Huấn luyện, hiệu chuẩn và so sánh đếm request, Rate Guard, IF và Hybrid trên cùng tập đánh giá. |
| P9 · Adaptive Improvement | Rất cao | Đo can thiệp nhầm, độ trễ, tác động NAT và hiệu quả thích ứng theo tải nền. |
| P10 · Security Coverage | Cao | Cải thiện WAF và đánh giá phạm vi phòng thủ trên tập độc lập. |
| P11 · Performance | Cao | Đo tải, độ bền, tài nguyên và khả năng mở rộng. |
| P12 · Production Readiness | Cao | Theo dõi Shadow dài hạn, xác định điều kiện ENFORCE và kiểm chứng rollback. |
| P13 · Research Validation | Bắt buộc | Chạy lại benchmark, tổng hợp bằng chứng, đối chiếu giả thuyết và cập nhật báo cáo, slide. |
