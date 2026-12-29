# P6.4I — Rà soát trước phát hành

**Đạt phần kiểm tra local có điều kiện.** Chưa phát hành. Xem [ma trận](P6_ACCEPTANCE_MATRIX.md) và [vấn đề mở](P6_OPEN_ISSUES.md).

## Phạm vi

- Ứng viên production gồm các sửa đổi tính đúng đắn trong [P6.3](P6_3_DECISION_AUDIT.md), kiểm tra phản hồi và cache ở nginx/lua/ml_inference_client.lua, lọc lý do ghi log ở ml_adaptive_hook.lua và cách đóng gói image. Giữ model v3, ngưỡng 9/63, hysteresis 2/4 và Shadow. Cần rà lại diff commit thực tế ở P6.5.
- Chỉ lab gồm Confirm, Burst, phân nhóm bằng bảng phiên, nhịp gọi nhanh, backoff và guarded của [P6.4G](P6_4G_LAB.md), replay, mock, fixture và ENFORCE thử nghiệm. Không chọn biến thể từ [P6.4H](P6_4H_INDEPENDENT_VALIDATION.md).
- Rule độc lập vẫn có thể trả 429/403 trong Shadow. Kiểm tra nguồn quyết định trước khi quy lỗi cho ML. Simulation chỉ tính kết quả giả lập. Phạm vi kiểm tra side effect gồm đọc mã, unit và metric quyết định, chưa so sánh toàn bộ Redis trước và sau.

## Lỗi đã sửa

HTTP 200 từng có thể mang verdict sai kiểu vào cache. Nay chấp nhận abstention hợp lệ hoặc ok có anomaly boolean, kiểm tra số hữu hạn không âm nếu có và giới hạn định danh model. Cache cần timestamp hợp lệ và prediction_seq khớp cached_at_ms theo hợp đồng publish. Phản hồi hỏng không thay kết quả tốt. Lý do ngoài danh sách được ghi thành other. Đã bổ sung ca hồi quy và sửa fixture cho đúng hợp đồng.

Đã rà thứ tự publish, chống tiêu thụ lặp theo nhóm và khóa refresh. Tuổi cache dưới 60 giây, mốc thứ tự giữ 120 giây và trạng thái 180 giây là ba giới hạn khác nhau. Hạ từng mức sau cooldown có thể để lại 429 sau nghỉ. Không suy ra mất ML luôn dẫn đến ALLOW. Callback chồng lấn, cache ấm và phục hồi thuộc ML-10.

Django COPY từng mang test vào image. Loại test, fixture và settings_test qua .dockerignore, mount chỉ đọc khi chạy tests/run-ci.sh và tests/run-unit.sh. Dockerfile.prod.dockerignore của ML chỉ cho phép mã phục vụ, requirements và artifact v3 cần thiết. Gateway dùng COPY chọn lọc. Kiểm tra đường dẫn trong image chỉ phát hiện tên đáng ngờ trong cây đã xét, chưa quét toàn bộ nội dung, layer hoặc biến môi trường.

## Tái kiểm tra local

Chạy từ gốc repo với Docker, Python có PyYAML và dependency của harness. Dùng tag riêng để tránh thay image dev.

~~~sh
docker build --pull=false -t asg-p64i-app:review -f docappsystem/Dockerfile docappsystem
docker build --pull=false -t asg-p64i-ml:review -f ml/inference/Dockerfile.prod .
docker build --pull=false -t asg-p64i-gw:review -f nginx/Dockerfile nginx
python -B tests/release/check_review_images.py
python -B tests/release/verify_p64h_archive.py
python -B tests/ml_integration/check_serving_parity.py
bash tests/ci/check-ci-suite-parity.sh
bash tests/ci/test-ci-fail-closed.sh
~~~

Hai file Lua thay đổi sau khi khóa H. Verify trực tiếp H trên mã mới sẽ báo lệch như thiết kế. verify_p64h_archive.py dùng restore_p64h.patch trong thư mục tạm để kiểm tra 84/84 đầu vào lịch sử. Khi tái lập H chỉ áp dụng bản vá phục dựng trong bản sao dùng một lần rồi theo hướng dẫn H. Tuyệt đối không áp dụng vào bản phát hành hoặc khóa lại manifest. Kiểm tra hash không phải lượt đo KPI mới.

## Triển khai và quay lui dự kiến

P6.5 xác nhận SHA sạch và mount trên Jenkins, đối chiếu digest, cấu hình hiệu lực và tương thích migration. Lưu tag, profile và cấu hình trước deploy. P6.6 kiểm tra health, tỷ lệ lỗi, fallback, tuổi cache và nguồn 429/403 theo SHA. Nếu Simulation gây bất thường, tắt Simulation và giữ Shadow. Nếu ML vẫn gây lỗi, chuyển OFF theo quy trình thay đổi được duyệt. Khi cần quay lui, khôi phục đồng bộ image và profile đã xác minh tương thích, kiểm tra lại HTTPS, đăng nhập, đặt lịch, cảnh báo và nguồn quyết định. Chưa diễn tập trên EC2.
