# P6.3 · Rà soát luồng quyết định

Nhánh local `codex/p63-decision-audit`, đối chứng main #23, `0e56c2b`. Đạt hồi quy chức năng local. Chưa đề nghị chuyển ENFORCE vì cần định lượng độ trễ. Production vẫn chạy P6.2B.

## Đường đi của request

Trong [nginx.conf](../nginx/nginx.conf#L1185), location / khởi tạo observer trước chuỗi xff_guard → ip_blacklist → geo_block → bad_bot → rate_limit → rate_limit_redis → waf → jwt_auth. Gateway fault guard điều phối các module và risk engine. Nhánh lỗi hoặc quyết định 403/429 trả về trước hook ML. Có call site ở /admin/, /login/, /doLogin/ và /, không có ở /health/, /static/ và /media/. Cần kiểm tra tập dữ liệu offline có lọc theo cùng điều kiện vào hook hay không.

[Hook](../nginx/lua/ml_adaptive_hook.lua#L124) nhóm theo remote_addr, ghi mẫu, đọc cache rồi lên lịch inference bất đồng bộ. Quyết định dùng verdict đã đọc. Không ghép dự đoán vừa lên lịch với hành động cùng request khi phân tích log.

| Route | Kiểm soát trước ML |
|---|---|
| / và /admin/ | Chuỗi đầy đủ nêu trên |
| /login/ | IP blacklist, bad bot, WAF |
| /doLogin/ | Kiểm tra accounting, chuỗi đầy đủ trừ JWT |
| /static/ và /media/ | IP blacklist, bad bot, không gọi ML |

Gateway fault guard ngắt vòng khi block hoặc khi module trả lỗi, kiểm tra degraded trước risk engine. Risk lấy tổng detector đã tính một lần và cộng các bonus tương tác theo policy. Rate-only ưu tiên 429. Các lệnh gọi ML được bọc pcall, lỗi hook không được phép thay quyết định bắt buộc đã kết thúc. Shadow không phát security_alert. ENFORCE đánh dấu nguồn adaptive, sau đó security_terminal đối chiếu action với HTTP status và gateway_telemetry phân nguồn. JSON giữ security_policy theo hợp đồng cũ. Cần dùng nguồn event khi đối chiếu metric. Không thử giao nhận Telegram trên production.

## Đối chiếu feature trước khi sửa

Chạy [tracker Lua](../nginx/lua/ml_window_tracker.lua) qua LuaJIT trong Docker local không mạng, với shared dict mô phỏng và một nhóm mới mỗi ca. Đối chiếu [features_at](../ml/behavioral/feature_reference.py#L98) với Coverage(True, True, False), không có completion, thời điểm cuối làm cutoff. Mỗi vector gồm số request 10 s, số request 60 s, trung bình và độ lệch chuẩn khoảng cách (ms).

| Timestamp tổng hợp (ms) | Runtime Lua | Offline Python |
|---|---|---|
| 60000, 110000, 115000, 120000 | 3, 4, 20000, 21213.20 | 2, 3, 27500, 22500 |
| 61000, 119000, 120100, 121000 | 3, 4, 20000, 26870.18 | 1, 2, 58000, thiếu |
| 119999, 120000 | 2, 2, 1, 0 | 1, 1, thiếu, thiếu |
| 119743 đến 120000 mỗi 1 ms | 256, 256, 1, 0 | 257, 257, 1, 0 |

Lua dùng cửa sổ trượt gồm request hiện tại, tối đa 256 mẫu và điền 0 khi thiếu khoảng cách. Python chọn cửa sổ hoàn tất căn theo epoch, loại biên phải và giữ giá trị thiếu. 13/13 test feature_reference đạt. Bốn ca cố ý chọn biên, không đại diện tỷ lệ sai lệch thực tế.

[Scaler v3](../ml/inference/models/p3-benign-run-v3/fit/scaler.json) xác nhận thứ tự bốn đặc trưng trên và phép log1p, median, IQR. [Mã huấn luyện](../ml/model_training/benign_comparison.py#L103) loại profile thiếu đặc trưng bắt buộc. Vì vậy cần kiểm tra riêng trường hợp ít hơn ba lần đến khi Lua vẫn gửi số 0. Đây là khác biệt về điều kiện đưa mẫu vào mô hình, chưa chứng minh tác động đến quyết định.

## Dữ liệu và model v3 đã xác minh

Chạy `python -B ml/model_training/audit_v3.py D:/ASG-Benchmark/P2.3`. Đối chiếu SHA-256 của freeze, dev dataset, fit và calibration receipts và ba artifact cả trong kho gốc lẫn gói inference. Kiểm tra từng vector lab theo feature-review có hash trong manifest và multiset vector ngoài theo token, khoảng thời gian cùng hash tệp nguồn. Không đọc hay chấm lại holdout. Dữ liệu gốc ở ngoài Git.

| Phần | Lab | CSE-CIC-IDS2018 | Nhóm máy trạm | Tổng |
|---|---:|---:|---:|---:|
| Train | 18 | 734 | 4 | 752 |
| Validation dùng hiệu chuẩn | 6 | 350 | 2 | 356 |

Không có token máy trạm trùng giữa hai phần. Đối chiếu đến vector nguồn, chưa tái dựng từ PCAP. 513/752 mẫu train có count10 = 0, min count60 = 3. Không thể giả định mọi nguồn đi qua cùng chuỗi rule như EC2. Không dùng trực tiếp script benign_comparison của đời trước để kết luận nguồn v3.

Tính lại median và IQR trên log1p và hai scale 9/63 đều khớp. Biên nhận fit và forest thực tế có **100 cây**, random_state 20261218 theo biên nhận, khác thiết kế ghi 200. Predictor dùng so sánh nghiêm ngặt IF > 0,7302623067933338 hoặc max(n10/9,n60/63) > 1. Tái chấm bằng predictor trong Docker không mạng, train 0/752 cảnh báo (IF lớn nhất 0,72508565), validation 0/356 (max bằng ngưỡng). Đây là dữ liệu hiệu chuẩn, không phải ước lượng FPR độc lập.

## Hợp đồng phục vụ P6.3

Chỉ replay cùng một nhóm và các lần đến đã qua rule theo thứ tự xử lý. Lua ghi request hiện tại để dùng cho lần sau, tính [t−10s,t) và [t−60s,t) trên lịch sử tối đa 256 timestamp, loại cả timestamp bằng t. Ít hơn 3 mẫu trước đó thì bỏ qua lookup/inference và dùng rule, tách lý do insufficient_history và window_error. Bỏ verdict tương lai hoặc tuổi từ 60 s dù TTL lưu trữ 120 s. Không thay model và ngưỡng. Trước đây vector lạnh [1,1,0,0] cho IF 0,7522, vượt ngưỡng.

[Replay offline](../ml/behavioral/serving_reference.py) cho luồng request và chuẩn cửa sổ hoàn tất cũ có mục đích khác nhau. Vẫn dùng mốc request khi phục vụ để tránh chờ hết phút. Không tuyên bố xóa mọi sai lệch với tập train cũ. Khi cutoff, tập mẫu và giới hạn khớp thì kiểm tra trực tiếp với chuẩn cũ. P7 cần lưu bằng chứng admission và tái tạo đúng các snapshot trước khi train lại.

## Kiểm chứng local

- `python -B tests/ml_integration/check_serving_parity.py` đạt 1377 snapshot, gồm 51 lần không tính điểm. Đối chiếu thêm 9 ca biên chung với reference cũ.
- Gateway 813/813 (34 suite, 36 lượt), cửa sổ/cache 30/30. Behavioral 104/104, fault wiring 10/10. OpenResty telemetry pass. Bốn worker có 80 updates, 80 refresh claims, 6783 duplicates, 1137 busy, qua expiry, đầy bộ nhớ và reload. Median cập nhật cửa sổ 26,55 µs so với 18,96 µs của P6.1, không phải độ trễ HTTP.
- Adaptive E2E loopback, model v3, refresh 1000 ms. Cả hai bản đạt OFF 15/15, Shadow 25/25 và mô phỏng 65/65 HTTP 200. Outage 11/11 HTTP 200, recovery không restart Gateway.

| Một lượt mỗi bản | Shadow kể cả readiness (allow/throttle/block/fallback) | ENFORCE (200/429/403) |
|---|---|---|
| main #23 | 7/14/43/2 | 7/14/44 |
| P6.3 | 7/15/40/4 | 18/15/32 |

Trong lượt này có thêm 11 HTTP 200 trước giới hạn. Replay đều 130, 145, 160 ms cho thấy dự đoán đầu tiên dịch từ lần đến 1 sang 4, chưa giải thích toàn bộ chênh lệch E2E. P6.4 cần chạy lặp có ghép cặp, ghi thời điểm snapshot, inference và quyết định đầu tiên, so can thiệp nhầm và request lọt qua. Không điều chỉnh ngưỡng từ một lượt đo.
