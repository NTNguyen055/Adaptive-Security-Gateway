# P6.2B · Mô phỏng quyết định Adaptive trong Shadow

Mốc đối chứng là [P6.2A](P6_2A_ADAPTIVE_ACCEPTANCE.md) tại `1d5128f`. Mục tiêu là đo những hành động ML dự kiến trên lưu lượng được phép đi qua hook. Phản hồi HTTP và quyết định bảo vệ bắt buộc vẫn do luồng đang thực thi quyết định.

## Điều kiện chạy

| ML_MODE | ASG_ML_SHADOW_SIMULATION_ENABLED | Hành vi |
|---|---|---|
| off | bất kỳ | Bỏ qua hook ML |
| shadow | bỏ trống, false hoặc giá trị khác true | Quan sát ML như P6.2A |
| shadow | true | Chạy hysteresis và cooldown trên trạng thái mô phỏng, trả lại quyết định gốc |
| enforce | bất kỳ | Sử dụng trạng thái thực thi và chính sách P6.2A |

Gateway chỉ nhận chuỗi `true` viết thường để bật. Cờ này độc lập với `SECURITY_SHADOW_ENABLED`. Hai file mẫu đặt mặc định `false`. Với Compose dev, dùng `--env-file .env.local` và tạo lại Gateway khi thay đổi cấu hình. Kiểm tra cả biến môi trường shell vì Compose có thể ưu tiên chúng. Để dừng mô phỏng, giữ `ML_MODE=shadow`, đặt cờ về `false` và tạo lại Gateway.

## Cách ly

- [Hook](../nginx/lua/ml_adaptive_hook.lua) tách khóa cửa sổ thời gian, refresh, timer, kết quả và lỗi dự đoán bằng tiền tố `shadow:v2:`. [Policy](../nginx/lua/adaptive_policy.lua) sử dụng cùng quy ước cho state và khóa đồng bộ. Callback đã lên lịch giữ nguyên khóa của chế độ ban đầu.
- Không đưa mức giả lập vào `ml_adaptive_level`, không gắn nguồn can thiệp Adaptive, không gọi cảnh báo cho quyết định mô phỏng. Log có hậu tố `simulated=allow|throttle|block|fallback` khi bật. Metric HTTP thực tế vẫn theo kết quả cuối của Gateway.
- Các nhóm khóa cùng dùng dung lượng shared dict của một instance. Chuyển sang mô phỏng cần làm nóng cache riêng. Quay lại ENFORCE có thể gặp lịch sử ENFORCE trước đó nếu shared dict còn được giữ và chưa hết TTL. Muốn có mốc trắng, dùng container lab mới.

## Đọc Prometheus

Tổng theo hành động dự kiến trong 15 phút:

```promql
sum by (action) (increase(asg_ml_shadow_decisions_total[15m]))
```

Đối chiếu số lần cập nhật thật sự với số request sử dụng lại verdict:

```promql
sum by (result) (increase(asg_ml_shadow_state_total[15m]))
```

Các nhãn gồm `processed`, `duplicate_or_older`, `busy`, `stale` và `fallback`. Mỗi request đủ điều kiện có một hành động và một kết quả xử lý state. Nhiều request nhận cùng hành động có thể cùng đọc một verdict.

```promql
sum by (from_level, to_level) (increase(asg_ml_shadow_transitions_total[15m]))
histogram_quantile(0.95, sum by (le) (rate(asg_ml_shadow_verdict_age_seconds_bucket[15m])))
```

Chạy hai biểu thức riêng. Counter chuyển mức chỉ đếm thay đổi do xử lý một dự đoán mới sau bước giảm mức khi nghỉ. Histogram đo tuổi snapshot theo giây lúc đọc. Không gắn IP, định danh dự đoán hoặc chuỗi lỗi làm label. Nếu không bật mô phỏng, các chuỗi này có thể vắng mặt.

Đối chiếu với `asg_final_decisions_total{source="adaptive"}` trên cùng instance và thời gian. Không cộng số hành động mô phỏng vào số chặn thật. Cần nhãn hành vi độc lập để tính tỷ lệ can thiệp nhầm. Lưu lượng sau một quyết định chặn thực có thể khác lưu lượng được quan sát trong Shadow.

## Tái lập trong lab

Từ thư mục gốc, dùng image và điều kiện Docker trong [hướng dẫn P6.2A](P6_2A_ADAPTIVE_ACCEPTANCE.md). Chỉ dùng project lab riêng trống, Redis và backend mô phỏng. Runner sẽ tạo lại container, dừng ML rồi hạ stack.

```powershell
$env:COMPOSE_PROJECT_NAME = 'asg-p62b-local'
$env:ASG_LAB_ML_IMAGE = 'asg-ml-inference:precommit-path-check'
$env:ASG_ML_REFRESH_MS = '1000'
python -B tests/ml_integration/run_adaptive_e2e.py
```

Runner bật cờ riêng cho pha mô phỏng, kiểm tra cả log và metric qua cổng nội bộ 9145. Các pha khác ép cờ về false. Kiểm tra chuyển chế độ trong cùng shared dict dùng test Lua riêng vì Compose tạo lại container giữa các pha.

## Kết quả nghiệm thu local

Gateway regression (`bash tests/run-unit.sh gateway`) đạt 810/810 ca trong 34 bộ kiểm thử, 36 lượt chạy. Trong đó Adaptive Policy đạt 14/14. Cả 5 cấu hình Compose đã kiểm tra đều truyền đúng giá trị mặc định và giá trị bật cho Gateway.

Adaptive E2E chạy với ML v3 và chu kỳ refresh 1.000 ms. OFF trả 15/15 HTTP 200, Shadow thường trả 25/25 HTTP 200 và Shadow mô phỏng trả 65/65 HTTP 200. Prometheus ghi 66 quyết định gồm cả lần kiểm tra sẵn sàng của Gateway.

| Hành động mô phỏng | Số lần |
|---|---:|
| allow | 7 |
| throttle | 14 |
| block | 44 |
| fallback | 1 |

Đã quan sát chuyển lên mức 2 và histogram tuổi dự đoán. Không có quyết định thực tế do Adaptive trong pha mô phỏng. Pha ENFORCE đạt kiểm tra can thiệp. Khi dừng ML, 11/11 request nhận HTTP 200 và log ghi fallback. Sau khi ML phục hồi, Gateway thực thi lại mà không cần khởi động lại.

Số lần theo hành động phụ thuộc thời điểm refresh. Lab dùng backend mô phỏng và chưa có nhãn lưu lượng người dùng thật để tính tỷ lệ can thiệp nhầm. Kết quả này chỉ xác nhận hành vi local.
