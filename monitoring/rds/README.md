# P1.2.4 · RDS CloudWatch Integration

[Grafana provisioning](../../grafana/provisioning/datasources/cloudwatch.yml) thêm ASG CloudWatch, UID `asg-cloudwatch`, theo [AWS SDK default](https://grafana.com/docs/grafana/latest/datasources/aws-cloudwatch/configure/). Grafana dùng role của EC2 khi SDK không có nguồn khác ưu tiên hơn. Không đặt khóa AWS trong Git, Compose, Grafana hoặc Jenkins. Giữ Prometheus mặc định và cấu hình một target của ASG-Benchmark. Không truy vấn SQL, không chạy exporter DB.

## Bằng chứng và giới hạn

Ngày 23/12/2026, UTC+7, AWS CLI máy làm việc đọc được cả 8 metric RDS trong khảo sát. RDS MySQL asg-mysql-prod ở ap-southeast-1 báo available. Khi đối soát 05.9, mốc cuối 15:46 có 4 connections trung bình, đọc 0 ms với ReadIOPS > 0 và ghi khoảng 0,175 ms. Mỗi metric gốc có 30 mẫu một phút. Biểu thức trả 17 điểm đọc và 30 điểm ghi. Đối soát theo timestamp, bỏ điểm không có I/O, không nối qua khoảng trống.

Grafana trên EC2 phiên bản 12.0.2 có plugin CloudWatch tích hợp. EC2 yêu cầu IMDSv2, hop limit 2. Ban đầu role EC2 thiếu GetMetricData. Sau khi chủ tài khoản gắn ASG-Grafana-CloudWatch-Read-SG ngày 23/12/2026, IAM Simulator cho phép GetMetricData ở Singapore, implicitDeny ở us-east-1 và implicitDeny với ListMetrics, PutMetricData ở cả hai vùng. Boto3 chạy trên EC2 xác nhận provider iam-role, STS xác nhận asg-app-ec2-role và cả 7 truy vấn gốc/biểu thức trả Complete. Cửa sổ 30 phút đầu bao gồm thời điểm RDS recovery và availability khoảng 19:39–19:41 UTC+7, chỉ có 9–10 mẫu. Kiểm tra lại 10 phút kết thúc lúc 19:59 UTC+7 có đủ 10/10 mẫu cho từng metric gốc. Chưa kiểm tra luồng Grafana production đến AWS sau CD.

## Tham chiếu cấu hình quyền đã áp dụng

Không cần cấp lại cho role hiện tại. Các bước sau dành cho triển khai mới.

1. Trước khi kích hoạt, xác nhận role gắn với EC2 ứng dụng vẫn là `asg-app-ec2-role`. Quyền cấp cho role này có thể được dùng bởi workload khác lấy được cùng danh tính EC2. Kiểm tra quyền người dùng Grafana có thể truy vấn datasource.
2. Nếu chấp nhận phạm vi trên, mở AWS Console → IAM → Roles → asg-app-ec2-role → Permissions → Add permissions → Create inline policy → JSON. Dán [get-metric-data.json](get-metric-data.json), đặt tên `ASG-Grafana-CloudWatch-Read-SG`, xem lại và tạo. Không thay policy sẵn có. Nếu cần cô lập quyền riêng cho Grafana, hoãn bước này và thiết kế danh tính workload riêng.
3. Policy chỉ thêm cloudwatch:GetMetricData khi aws:RequestedRegion là ap-southeast-1. Theo [AWS Service Authorization](https://docs.aws.amazon.com/service-authorization/latest/reference/list_cloudwatch.html), thao tác này không có resource type để giới hạn theo ARN RDS. Resource * cho phép đọc dữ liệu metric khác trong vùng theo phạm vi tài khoản. Điều kiện DBInstanceIdentifier trong code là bộ lọc truy vấn. Không cấp thêm quyền quản trị DB, ghi metric, Logs hoặc liệt kê metric. IAM SimulateCustomPolicy xác nhận GetMetricData allowed ở Singapore và implicitDeny ở us-east-1, ListMetrics và PutMetricData implicitDeny ở cả hai.
4. Sau CD kiểm tra Grafana đã nạp UID trên. Nếu Grafana dùng lại container cũ, việc mount file mới chưa chắc đã kích hoạt provisioning. Lên lịch reload provisioning hoặc restart riêng Grafana nếu cần. Xác minh bằng truy vấn cố định. Khám phá metric, dropdown tự động và kiểm tra datasource tổng quát có thể yêu cầu quyền khác. Không mở rộng quyền tự động khi các thao tác đó thất bại.

## Truy vấn 05.9 · MySQL Performance

Dùng `targets()` trong [rds.py](rds.py) khi tạo dashboard 05 ở P1.3. Mỗi target dùng AWS/RDS, DBInstanceIdentifier cố định, Average 60 giây, không dùng SEARCH. Grafana hiển thị A (Connections, trục trái), F và G (Read I/O latency và Write I/O latency, trục phải ms). B–E là dữ liệu trung gian. [RDS metrics](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-metrics.html) đo độ trễ I/O ổ đĩa. Không suy ra độ trễ câu SQL hoặc thời gian phản hồi Django. IF và FILL loại điểm thiếu latency hoặc có IOPS bằng 0. Giữ giá trị 0 hợp lệ nếu có thao tác. Khi không có mẫu, kiểm tra IOPS, độ mới và lỗi API trước khi diễn giải. Không coi việc thiếu mẫu là MySQL Down. 05.1 vẫn dùng healthcheck ứng dụng.

Dùng khoảng mặc định 6 giờ và refresh ít nhất 60 giây cho dashboard 05 vì độ phân giải RDS là một phút. Không thêm truy vấn lặp trên 01. AWS Price List API tại Singapore ngày kiểm tra cho APS1-CW:GMD-Metrics là 0,01 USD/1.000 metric yêu cầu. Ví dụ 5 metric × 60 lần/giờ × 24 × 30 × 0,00001 = 2,16 USD cho một phiên mở liên tục trong 30 ngày, hoặc 4,32 USD nếu làm mới 30 giây. Đây là ước tính theo 5 metric gốc, không phải trần hóa đơn. Thời gian mở, số phiên, truy vấn bổ sung và retry ảnh hưởng chi phí. Kiểm tra [bảng giá CloudWatch](https://aws.amazon.com/cloudwatch/pricing/) và chi phí thực sau khi bật.

## Kiểm thử từ thư mục gốc

```sh
python -B -m unittest discover -s monitoring/rds -p 'test_*.py'
python -B monitoring/rds/rds.py
python -B monitoring/rds/check_grafana.py
python -B monitoring/rds/rds.py --check-aws
```

Lệnh đầu được Jenkins chạy offline. Lệnh thứ hai in target JSON. Lệnh thứ ba dùng image Grafana theo digest Compose và python:3.12-slim có sẵn, Docker network none, endpoint giả lập và thông tin SDK giả trong container tạm. Kiểm tra truy vấn thực do plugin gửi và ba chuỗi kết quả. Lệnh cuối gọi AWS CLI bằng danh tính hiện tại, có phí, lấy thêm dữ liệu trung gian để đối soát trong 30 phút, bỏ 2 phút mới nhất. Không dùng kết quả CLI để thay nghiệm thu role production.

Sau triển khai, so panel 05.9 với CLI tại đúng UTC, period và statistic, kiểm tra trạng thái AccessDenied, mất dữ liệu, nguồn mặc định và chi phí. Nếu phải quay lui, gỡ tham chiếu của panel mới, thu hồi đúng inline policy vừa tạo khi không còn phụ thuộc và dùng deleteDatasources theo tên ASG CloudWatch trong đúng tổ chức khi cần xóa datasource đã provision. Không xóa volume hoặc chỉnh datasource Prometheus.
